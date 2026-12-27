// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{json, Value};

use super::*;

fn gitops() -> &'static Expected {
    &EXPECTED[0]
}

fn status() -> &'static Expected {
    &EXPECTED[1]
}

fn policy_with(name: &str, rules: Value) -> ValidatingAdmissionPolicy {
    serde_json::from_value(json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": name },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": { "resourceRules": rules },
            "validations": [{ "expression": "false" }]
        }
    }))
    .unwrap()
}

/// The policy as shipped: one rule naming every expected resource.
fn shipped(expected: &Expected) -> ValidatingAdmissionPolicy {
    policy_with(
        expected.policy,
        json!([{
            "apiGroups": [GROUP],
            "apiVersions": ["*"],
            "operations": expected.operations,
            "resources": expected.resources,
        }]),
    )
}

fn binding(name: &str, policy: &str, actions: &[&str]) -> ValidatingAdmissionPolicyBinding {
    serde_json::from_value(json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": name },
        "spec": { "policyName": policy, "validationActions": actions }
    }))
    .unwrap()
}

fn deny_binding(expected: &Expected) -> ValidatingAdmissionPolicyBinding {
    binding(expected.policy, expected.policy, &["Deny"])
}

#[test]
fn the_shipped_shape_is_installed() {
    for e in &EXPECTED {
        assert_eq!(
            assess(e, Some(&shipped(e)), Some(&deny_binding(e))),
            vec![],
            "{}",
            e.policy
        );
    }
}

#[test]
fn nothing_installed_reports_both_halves_missing() {
    assert_eq!(
        assess(gitops(), None, None),
        vec![Finding::BindingMissing, Finding::PolicyMissing]
    );
}

#[test]
fn a_policy_without_its_binding_enforces_nothing() {
    assert_eq!(
        assess(gitops(), Some(&shipped(gitops())), None),
        vec![Finding::BindingMissing]
    );
}

#[test]
fn a_binding_without_its_policy_is_not_installed() {
    assert_eq!(
        assess(gitops(), None, Some(&deny_binding(gitops()))),
        vec![Finding::PolicyMissing]
    );
}

#[test]
fn a_warn_or_audit_binding_does_not_count() {
    for actions in [&["Warn"][..], &["Audit"], &["Warn", "Audit"], &[]] {
        let b = binding(gitops().policy, gitops().policy, actions);
        assert_eq!(
            assess(gitops(), Some(&shipped(gitops())), Some(&b)),
            vec![Finding::BindingDoesNotDeny],
            "{actions:?}"
        );
    }
}

#[test]
fn a_binding_of_another_policy_does_not_count() {
    let b = binding(gitops().policy, "something-else", &["Deny"]);
    assert_eq!(
        assess(gitops(), Some(&shipped(gitops())), Some(&b)),
        vec![Finding::BindingNamesOtherPolicy("something-else".into())]
    );
}

#[test]
fn a_binding_narrowed_to_some_namespaces_does_not_count() {
    let mut b = deny_binding(gitops());
    b.spec.match_resources = Some(
        serde_json::from_value(json!({
            "namespaceSelector": { "matchLabels": { "team": "a" } }
        }))
        .unwrap(),
    );
    assert_eq!(
        assess(gitops(), Some(&shipped(gitops())), Some(&b)),
        vec![Finding::BindingNarrowed]
    );
    // An empty selector selects everything, so it narrows nothing.
    b.spec.match_resources =
        Some(serde_json::from_value(json!({ "namespaceSelector": {} })).unwrap());
    assert_eq!(assess(gitops(), Some(&shipped(gitops())), Some(&b)), vec![]);
}

#[test]
fn a_policy_missing_the_trap_catalogue_kind_is_not_installed() {
    // A copy older than SandboxTrapCatalogue: every other kind, all three operations.
    let older: Vec<&str> = gitops()
        .resources
        .iter()
        .copied()
        .filter(|r| *r != "sandboxtrapcatalogues")
        .collect();
    let p = policy_with(
        GITOPS_ONLY,
        json!([{
            "apiGroups": [GROUP], "apiVersions": ["*"],
            "operations": ["CREATE", "UPDATE", "DELETE"], "resources": older,
        }]),
    );
    assert_eq!(
        assess(gitops(), Some(&p), Some(&deny_binding(gitops()))),
        ["CREATE", "UPDATE", "DELETE"]
            .into_iter()
            .map(|operation| Finding::NotMatched {
                resource: "sandboxtrapcatalogues",
                operation
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_policy_missing_an_operation_is_not_installed() {
    let p = policy_with(
        GITOPS_ONLY,
        json!([{
            "apiGroups": [GROUP], "apiVersions": ["*"],
            "operations": ["CREATE", "UPDATE"], "resources": gitops().resources,
        }]),
    );
    let findings = assess(gitops(), Some(&p), Some(&deny_binding(gitops())));
    assert_eq!(findings.len(), gitops().resources.len());
    assert!(findings.iter().all(|f| matches!(
        f,
        Finding::NotMatched {
            operation: "DELETE",
            ..
        }
    )));
}

#[test]
fn wildcards_cover_what_they_name() {
    let p = policy_with(
        GITOPS_ONLY,
        json!([{ "apiGroups": ["*"], "apiVersions": ["*"], "operations": ["*"], "resources": ["*"] }]),
    );
    assert_eq!(
        assess(gitops(), Some(&p), Some(&deny_binding(gitops()))),
        vec![]
    );
    let p = policy_with(
        STATUS_NOTAIO_ONLY,
        json!([{ "apiGroups": [GROUP], "apiVersions": ["*"], "operations": ["UPDATE"], "resources": ["*/status"] }]),
    );
    assert_eq!(
        assess(status(), Some(&p), Some(&deny_binding(status()))),
        vec![]
    );
}

#[test]
fn the_main_resource_does_not_cover_its_status() {
    // Admission matches `sandboxpolicies/status` only by that name, `*/status` or `*`.
    let main_only: Vec<String> = status()
        .resources
        .iter()
        .map(|r| r.trim_end_matches("/status").to_string())
        .collect();
    let p = policy_with(
        STATUS_NOTAIO_ONLY,
        json!([{ "apiGroups": [GROUP], "apiVersions": ["*"], "operations": ["UPDATE"], "resources": main_only }]),
    );
    assert_eq!(
        assess(status(), Some(&p), Some(&deny_binding(status()))).len(),
        status().resources.len()
    );
}

#[test]
fn another_group_or_named_objects_only_do_not_count() {
    let p = policy_with(
        GITOPS_ONLY,
        json!([{
            "apiGroups": ["other.example.com"], "apiVersions": ["*"],
            "operations": ["*"], "resources": ["*"],
        }]),
    );
    assert!(!assess(gitops(), Some(&p), Some(&deny_binding(gitops()))).is_empty());
    let p = policy_with(
        GITOPS_ONLY,
        json!([{
            "apiGroups": [GROUP], "apiVersions": ["*"], "operations": ["*"],
            "resources": ["*"], "resourceNames": ["one-object"],
        }]),
    );
    assert!(!assess(gitops(), Some(&p), Some(&deny_binding(gitops()))).is_empty());
}

#[test]
fn an_excluded_resource_is_not_matched() {
    let mut p = shipped(gitops());
    p.spec
        .as_mut()
        .unwrap()
        .match_constraints
        .as_mut()
        .unwrap()
        .exclude_resource_rules = Some(
        serde_json::from_value(json!([{
            "apiGroups": [GROUP], "apiVersions": ["*"],
            "operations": ["DELETE"], "resources": ["exposureceilings"],
        }]))
        .unwrap(),
    );
    assert_eq!(
        assess(gitops(), Some(&p), Some(&deny_binding(gitops()))),
        vec![Finding::NotMatched {
            resource: "exposureceilings",
            operation: "DELETE"
        }]
    );
}

#[test]
fn match_conditions_are_reported() {
    let mut p = shipped(gitops());
    p.spec.as_mut().unwrap().match_conditions =
        Some(serde_json::from_value(json!([{ "name": "skip", "expression": "false" }])).unwrap());
    assert_eq!(
        assess(gitops(), Some(&p), Some(&deny_binding(gitops()))),
        vec![Finding::PolicyHasMatchConditions]
    );
}

#[test]
fn report_sets_the_gauge_and_remembers_what_it_found() {
    let counters = Counters::default();
    let mut last = BTreeMap::new();
    report(
        &counters,
        &[
            (GITOPS_ONLY, Ok(vec![])),
            (STATUS_NOTAIO_ONLY, Ok(vec![Finding::PolicyMissing])),
        ],
        &mut last,
    );
    assert_eq!(last.get(GITOPS_ONLY), Some(&true));
    assert_eq!(last.get(STATUS_NOTAIO_ONLY), Some(&false));
    let text = crate::metrics::render(
        &counters,
        &crate::metrics::Snapshot {
            policies: &[],
            profiles: &[],
            grants: &[],
            audiences: &[],
            trap_catalogues: &[],
            now: jiff::Timestamp::UNIX_EPOCH,
            bundle_lifetime: jiff::SignedDuration::from_hours(1),
        },
    );
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-policy-gitops-only\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-status-notaio-only\"} 0"),
        "{text}"
    );
}
