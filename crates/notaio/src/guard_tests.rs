// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use jiff::SignedDuration;
use sandboxpolicy_core::lint::{Finding, Severity};

use sandboxpolicy_api::ExposureCeilingSpec;
use sandboxpolicy_types::{Access, DataScope};

use super::*;

fn now() -> Timestamp {
    "2026-10-23T12:00:00Z".parse().unwrap()
}

fn finding(severity: Severity) -> Finding {
    Finding {
        code: "L001",
        severity,
        path: "spec.knobs".to_string(),
        message: "test".to_string(),
    }
}

fn good() -> Evaluated<'static> {
    Evaluated {
        not_after: now() + SignedDuration::from_hours(1),
        has_ceiling: true,
        coverage: None,
        findings: &[],
        active_grant_expiries: &[],
        signed_groups: &[],
        policy_groups: &[],
    }
}

#[test]
fn a_sound_evaluation_passes() {
    assert!(check(&good(), now()).is_empty());
}

#[test]
fn warnings_and_live_grants_pass() {
    let findings = [finding(Severity::Warning)];
    let grants = [("g".to_string(), now() + SignedDuration::from_mins(5))];
    let e = Evaluated {
        // Clamped to the grant's expiry, as the evaluator does.
        not_after: now() + SignedDuration::from_mins(5),
        findings: &findings,
        active_grant_expiries: &grants,
        ..good()
    };
    assert!(check(&e, now()).is_empty());
}

#[test]
fn each_check_fails_on_its_own() {
    let errors = [finding(Severity::Error)];
    // Expiring exactly now counts as expired, as it does for the evaluator and the consumers.
    let lapsed = [("g".to_string(), now())];
    let cases: [(Evaluated<'_>, &[&str]); 4] = [
        (
            Evaluated {
                has_ceiling: false,
                ..good()
            },
            &["no-ceiling"],
        ),
        (
            Evaluated {
                findings: &errors,
                ..good()
            },
            &["error-findings"],
        ),
        (
            Evaluated {
                active_grant_expiries: &lapsed,
                ..good()
            },
            // A bundle that outlives a lapsed relaxation was never clamped to it either.
            &["expired-relaxation", "grant-clamp"],
        ),
        (
            Evaluated {
                not_after: now(),
                ..good()
            },
            &["already-expired"],
        ),
    ];
    for (e, want) in cases {
        assert_eq!(check(&e, now()), want.to_vec());
    }
}

#[test]
fn every_check_name_is_a_metric_label() {
    // A check the metric does not pre-register would be absent rather than 0 until it fired.
    let errors = [finding(Severity::Error)];
    // Lapsed before `notAfter`: expired, and not clamped.
    let lapsed = [("g".to_string(), now() - SignedDuration::from_mins(1))];
    let signed = ["somebody-else".to_string()];
    let (content, mut ceiling) = compiled();
    ceiling.tools.clear();
    let all = Evaluated {
        not_after: now(),
        has_ceiling: false,
        coverage: Some(Coverage {
            content: &content,
            ceiling: &ceiling,
            profile_scope: DataScope::Internal,
        }),
        findings: &errors,
        active_grant_expiries: &lapsed,
        signed_groups: &signed,
        policy_groups: &[],
    };
    assert_eq!(
        check(&all, now()),
        crate::metrics::FAIL_OPEN_CHECKS.to_vec()
    );
}

// subjects-mismatch (ADR-0026 decision 7): the signed groups are the policy's, sorted.

fn groups(g: &[&str]) -> Vec<String> {
    g.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn groups_equal_to_the_policys_sorted_pass() {
    let (policy, signed) = (groups(&["sre", "algo-devs"]), groups(&["algo-devs", "sre"]));
    let e = Evaluated {
        signed_groups: &signed,
        policy_groups: &policy,
        ..good()
    };
    assert!(check(&e, now()).is_empty());
}

#[test]
fn signed_groups_wider_narrower_or_unsorted_are_refused() {
    let policy = groups(&["algo-devs", "sre"]);
    for signed in [
        groups(&["algo-devs", "sre", "all-staff"]),
        groups(&["algo-devs"]),
        groups(&["sre", "algo-devs"]),
        groups(&[]),
    ] {
        let e = Evaluated {
            signed_groups: &signed,
            policy_groups: &policy,
            ..good()
        };
        assert_eq!(check(&e, now()), ["subjects-mismatch"], "{signed:?}");
    }
}

#[test]
fn a_policy_with_no_groups_signs_none_and_passes() {
    // `[]` means nobody (ADR-0024), and is what an audience bundle passes too.
    let e = Evaluated {
        signed_groups: &[],
        policy_groups: &[],
        ..good()
    };
    assert!(check(&e, now()).is_empty());
}

#[test]
fn groups_on_the_policy_but_none_signed_are_refused() {
    // Since v3 is gone every bundle signs its groups, so an empty signed list is checked too.
    let policy = groups(&["algo-devs"]);
    let e = Evaluated {
        signed_groups: &[],
        policy_groups: &policy,
        ..good()
    };
    assert_eq!(check(&e, now()), ["subjects-mismatch"]);
}

// grant-clamp and ceiling-coverage (ADR-0010 decision 4, amended by ADR-0048): checked from the
// compiled content, not from what the evaluator found.

/// A policy on `standard` with one Read audience, one egress entry and one tool, evaluated by
/// `sandboxpolicy-core` under a ceiling that covers exactly that and lists the profile. Returns
/// the compiled content and the ceiling.
fn compiled() -> (sandboxpolicy_bundle::BundleContent, ExposureCeilingSpec) {
    use sandboxpolicy_api::{
        Approval, CeilingAudience, ExposureCeiling, SandboxPolicy, SandboxPolicySpec,
        SandboxProfile, Subjects,
    };
    use sandboxpolicy_core::{builtin, ceilings::Ceilings, evaluate, EvalInput};
    use sandboxpolicy_types::{AudienceGrant, EgressRule, EndpointRule, Role, ToolRef};

    let profile = SandboxProfile::new("standard", builtin::profile("standard").unwrap());
    let mut policy = SandboxPolicy::new(
        "agent",
        SandboxPolicySpec {
            profile_ref: "standard".into(),
            subjects: Subjects {
                groups: vec!["devs".into()],
            },
            audiences: vec![AudienceGrant {
                name: "git".into(),
                access: Access::Read,
                scopes: vec![],
                ttl_seconds: Some(300),
                endpoints: vec!["git.example.com:443".into()],
                rules: vec![EndpointRule {
                    method: "GET".into(),
                    path: "/**".into(),
                }],
            }],
            egress: vec![EgressRule {
                endpoint: "pkgs.example.com:443".into(),
                rules: vec![],
                key_exchange: Default::default(),
            }],
            tools: vec![ToolRef {
                name: "fmt".into(),
                manifest_digest: format!("sha256:{}", "a".repeat(64)),
            }],
            lease: None,
            budgets: None,
            includes: vec![],
            publish: true,
        },
    );
    policy.metadata.namespace = Some("sandboxes".into());
    policy.metadata.uid = Some("uid-1".into());
    let spec = ExposureCeilingSpec {
        audiences: vec![CeilingAudience {
            name: "git".into(),
            access: Access::Read,
            max_ttl_seconds: 300,
            endpoints: vec!["git.example.com:443".into()],
            data_scope: None,
            traps: Default::default(),
        }],
        egress_hosts: vec!["pkgs.example.com:443".into()],
        tools: vec!["fmt".into()],
        profiles: vec!["standard".into()],
        max_lease_seconds: u32::MAX,
        approvals: vec![Approval {
            role: Role::Security,
            reference: "https://example.invalid/pr/1".into(),
        }],
    };
    let mut ceiling = ExposureCeiling::new("agent", spec.clone());
    ceiling.metadata.namespace = Some("sandboxes".into());
    let ceilings = Ceilings::default();
    let out = evaluate(&EvalInput {
        now: now(),
        policy: &policy,
        profile: Some(&profile),
        exposure_ceiling: Some(&ceiling),
        grants: &[],
        prev_version: None,
        prev_digest: None,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    });
    let bundle = out.bundle.unwrap_or_else(|| panic!("{:?}", out.findings));
    (bundle.content, spec)
}

fn coverage_of(
    content: &sandboxpolicy_bundle::BundleContent,
    ceiling: &ExposureCeilingSpec,
    scope: DataScope,
) -> Vec<&'static str> {
    let e = Evaluated {
        coverage: Some(Coverage {
            content,
            ceiling,
            profile_scope: scope,
        }),
        ..good()
    };
    check(&e, now())
}

#[test]
fn content_inside_its_ceiling_passes() {
    let (content, ceiling) = compiled();
    assert!(coverage_of(&content, &ceiling, DataScope::Internal).is_empty());
}

#[test]
fn exposure_above_the_ceiling_is_refused_even_if_evaluate_missed_it() {
    // Each case is something the evaluator's gate refuses; here the evaluator "missed" it, and
    // the findings are clean, so only the guard's own reading of the content stops it.
    type Widen = fn(&mut sandboxpolicy_bundle::BundleContent, &mut ExposureCeilingSpec);
    let cases: [(&str, Widen); 12] = [
        ("no Security approval", |_, c| c.approvals.clear()),
        ("a Security approval with a blank reference", |_, c| {
            c.approvals[0].reference = " ".into()
        }),
        ("profile not listed", |_, c| {
            c.profiles = vec!["hardened".into()]
        }),
        ("audience not approved", |_, c| c.audiences.clear()),
        ("write above Read", |b, _| {
            b.audiences[0].grant.access = Access::Write
        }),
        ("token too long", |b, _| {
            b.audiences[0].grant.ttl_seconds = Some(301)
        }),
        ("endpoint not approved", |b, _| {
            b.audiences[0]
                .grant
                .endpoints
                .push("admin.example.com:443".into())
        }),
        ("a write rule under Read", |b, _| {
            b.audiences[0].grant.rules[0].method = "POST".into()
        }),
        ("egress not approved", |_, c| c.egress_hosts.clear()),
        ("tool not approved", |_, c| c.tools.clear()),
        ("lease too long", |_, c| c.max_lease_seconds = 1),
        ("no profiles and a lab scope", |_, c| c.profiles.clear()),
    ];
    for (what, widen) in cases {
        let (mut content, mut ceiling) = compiled();
        widen(&mut content, &mut ceiling);
        let scope = if what.contains("lab") {
            DataScope::LabOnly
        } else {
            DataScope::Internal
        };
        assert_eq!(
            coverage_of(&content, &ceiling, scope),
            ["ceiling-coverage"],
            "{what}"
        );
    }
}

#[test]
fn a_lab_profile_needs_lab_audiences_and_a_listing() {
    let (content, mut ceiling) = compiled();
    ceiling.profiles = vec!["standard".into()];
    // Listed, but the audience is not classified LabOnly.
    assert_eq!(
        coverage_of(&content, &ceiling, DataScope::LabOnly),
        ["ceiling-coverage"]
    );
    ceiling.audiences[0].data_scope = Some(DataScope::LabOnly);
    assert!(coverage_of(&content, &ceiling, DataScope::LabOnly).is_empty());
    // No profiles listed: none is approved, LabOnly or not.
    ceiling.profiles.clear();
    for scope in [DataScope::LabOnly, DataScope::Internal] {
        assert_eq!(
            coverage_of(&content, &ceiling, scope),
            ["ceiling-coverage"],
            "{scope:?}"
        );
    }
}

#[test]
fn not_after_past_a_relaxation_it_applies_is_refused() {
    let grants = [("g".to_string(), now() + SignedDuration::from_mins(5))];
    let clamped = Evaluated {
        not_after: now() + SignedDuration::from_mins(5),
        active_grant_expiries: &grants,
        ..good()
    };
    assert!(check(&clamped, now()).is_empty());
    let past = Evaluated {
        not_after: now() + SignedDuration::from_mins(6),
        active_grant_expiries: &grants,
        ..good()
    };
    assert_eq!(check(&past, now()), ["grant-clamp"]);
}
