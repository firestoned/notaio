// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use std::sync::Arc;

use serde_json::json;

use super::*;

fn now() -> Timestamp {
    "2026-10-23T12:00:00Z".parse().unwrap()
}

fn ready(reason: &str, ok: bool) -> serde_json::Value {
    json!({
        "type": "Ready", "status": if ok { "True" } else { "False" }, "reason": reason,
        "message": "m", "lastTransitionTime": "2026-10-23T11:00:00Z"
    })
}

fn policy(name: &str, status: serde_json::Value) -> Arc<SandboxPolicy> {
    Arc::new(
        serde_json::from_value(json!({
            "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "SandboxPolicy",
            "metadata": { "name": name, "namespace": "sandboxes" },
            "spec": { "profileRef": "hardened" },
            "status": status,
        }))
        .unwrap(),
    )
}

fn grant(name: &str, phase: &str, expires_at: &str) -> Arc<KnobGrant> {
    Arc::new(
        serde_json::from_value(json!({
            "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "KnobGrant",
            "metadata": {
                "name": name, "namespace": "sandboxes",
                "creationTimestamp": "2026-10-23T10:00:00Z"
            },
            "spec": {
                "policyRef": "p", "knob": "K1.1", "step": "R1", "owner": "o", "reason": "r",
                "expiresAt": expires_at, "approvals": []
            },
            "status": { "phase": phase },
        }))
        .unwrap(),
    )
}

fn scrape(policies: &[Arc<SandboxPolicy>], grants: &[Arc<KnobGrant>], c: &Counters) -> String {
    render(
        c,
        &Snapshot {
            policies,
            profiles: &[],
            grants,
            audiences: &[],
            trap_catalogues: &[],
            now: now(),
            bundle_lifetime: SignedDuration::from_hours(1),
        },
    )
}

fn has(out: &str, line: &str) {
    assert!(
        out.lines().any(|l| l == line),
        "missing {line:?} in:\n{out}"
    );
}

#[test]
fn the_must_be_zero_series_exist_when_nothing_happened() {
    // An alert on "must be 0" needs a series to compare, not an absence.
    let out = scrape(&[], &[], &Counters::default());
    has(&out, "notaio_relaxations_past_expiry 0");
    for check in FAIL_OPEN_CHECKS {
        has(
            &out,
            &format!("notaio_fail_open_total{{check=\"{check}\"}} 0"),
        );
    }
    has(&out, "notaio_bundles_published_total 0");
    assert!(out.ends_with("# EOF\n"), "{out}");
}

#[test]
fn policies_are_counted_by_ready_reason() {
    let out = scrape(
        &[
            policy("a", json!({ "conditions": [ready("Published", true)] })),
            policy("b", json!({ "conditions": [ready("Published", true)] })),
            policy(
                "c",
                json!({ "conditions": [ready("SigningFailed", false)] }),
            ),
            policy("d", json!({})),
        ],
        &[],
        &Counters::default(),
    );
    has(&out, "notaio_policies{reason=\"Published\"} 2");
    has(&out, "notaio_policies{reason=\"SigningFailed\"} 1");
    has(&out, "notaio_policies{reason=\"Pending\"} 1");
}

#[test]
fn relaxations_by_phase_age_and_expiry() {
    let out = scrape(
        &[],
        &[
            grant("live", "Active", "2026-10-23T13:00:00Z"),
            grant("old", "Expired", "2026-10-22T13:00:00Z"),
            grant("bad", "Rejected", "2026-10-23T13:00:00Z"),
        ],
        &Counters::default(),
    );
    has(&out, "notaio_relaxations{phase=\"Active\"} 1");
    has(&out, "notaio_relaxations{phase=\"Expired\"} 1");
    has(&out, "notaio_relaxations{phase=\"Pending\"} 0");
    has(
        &out,
        "notaio_relaxation_age_seconds{namespace=\"sandboxes\",grant=\"live\"} 7200.0",
    );
    has(
        &out,
        "notaio_relaxation_expires_in_seconds{namespace=\"sandboxes\",grant=\"live\"} 3600.0",
    );
    has(&out, "notaio_lint_failures{kind=\"KnobGrant\"} 1");
    // Only active grants get per-grant series.
    assert!(!out.contains("grant=\"old\""), "{out}");
    has(&out, "notaio_relaxations_past_expiry 0");
}

#[test]
fn an_active_grant_past_its_expiry_is_counted() {
    let out = scrape(
        &[],
        &[grant("late", "Active", "2026-10-23T11:59:00Z")],
        &Counters::default(),
    );
    has(&out, "notaio_relaxations_past_expiry 1");
}

#[test]
fn bundle_age_follows_from_not_after_and_the_lifetime() {
    let out = scrape(
        &[policy(
            "p",
            json!({
                "conditions": [ready("Published", true)],
                "bundleVersion": 4,
                "bundleNotAfter": "2026-10-23T12:40:00Z",
            }),
        )],
        &[],
        &Counters::default(),
    );
    // Issued at 11:40 for an hour: 20 minutes old, 40 to go.
    has(
        &out,
        "notaio_bundle_age_seconds{namespace=\"sandboxes\",policy=\"p\"} 1200.0",
    );
    has(
        &out,
        "notaio_bundle_expires_in_seconds{namespace=\"sandboxes\",policy=\"p\"} 2400.0",
    );
}

#[test]
fn counters_accumulate_across_scrapes() {
    let c = Counters::default();
    c.bundles_published.inc();
    c.signing_failure(crate::published::KIND_POLICY);
    c.fail_open("no-ceiling");
    let _ = scrape(&[], &[], &c);
    c.bundles_published.inc();
    let out = scrape(&[], &[], &c);
    has(&out, "notaio_bundles_published_total 2");
    has(
        &out,
        "notaio_signing_failures_total{kind=\"SandboxPolicy\"} 1",
    );
    has(&out, "notaio_fail_open_total{check=\"no-ceiling\"} 1");
    has(&out, "notaio_fail_open_total{check=\"already-expired\"} 0");
}

#[test]
fn the_configured_lifetime_is_a_series() {
    // ADR-0018, decision 5: alerts compare time left with the lifetime, not a fixed number.
    let out = scrape(&[], &[], &Counters::default());
    has(&out, "notaio_bundle_lifetime_seconds 3600");
}

#[test]
fn every_watched_kind_has_an_undecodable_series_from_the_start() {
    let c = Counters::default();
    let out = scrape(&[], &[], &c);
    for kind in WATCHED_KINDS {
        has(
            &out,
            &format!("notaio_undecodable_objects_total{{kind=\"{kind}\"}} 0"),
        );
    }
    c.undecodable("SandboxPolicy");
    c.undecodable("SandboxPolicy");
    let out = scrape(&[], &[], &c);
    has(
        &out,
        "notaio_undecodable_objects_total{kind=\"SandboxPolicy\"} 2",
    );
    has(
        &out,
        "notaio_undecodable_objects_total{kind=\"KnobGrant\"} 0",
    );
}

#[test]
fn ignored_version_annotations_are_counted_by_kind_from_zero() {
    // ADR-0038, decision 6: every kind is a series from the start, and counts what it is told.
    let c = Counters::default();
    let out = scrape(&[], &[], &c);
    for kind in crate::published::KINDS {
        has(
            &out,
            &format!("notaio_version_annotation_ignored_total{{kind=\"{kind}\"}} 0"),
        );
    }
    c.version_annotation_ignored(crate::published::KIND_POLICY);
    c.version_annotation_ignored(crate::published::KIND_POLICY);
    let out = scrape(&[], &[], &c);
    has(
        &out,
        "notaio_version_annotation_ignored_total{kind=\"SandboxPolicy\"} 2",
    );
    has(
        &out,
        "notaio_version_annotation_ignored_total{kind=\"SandboxAudience\"} 0",
    );
}

#[test]
fn admission_gauge_is_zero_for_both_policies_until_a_check_finds_them() {
    let c = Counters::default();
    let text = scrape(&[], &[], &c);
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-policy-gitops-only\"} 0"),
        "{text}"
    );
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-status-notaio-only\"} 0"),
        "{text}"
    );

    c.set_admission_installed("sandbox-policy-gitops-only", true);
    let text = scrape(&[], &[], &c);
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-policy-gitops-only\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-status-notaio-only\"} 0"),
        "{text}"
    );

    c.set_admission_installed("sandbox-policy-gitops-only", false);
    let text = scrape(&[], &[], &c);
    assert!(
        text.contains("notaio_admission_installed{policy=\"sandbox-policy-gitops-only\"} 0"),
        "a policy removed after it was found must go back to 0: {text}"
    );
}

fn published(not_after: &str) -> serde_json::Value {
    json!({ "bundleVersion": 3, "bundleNotAfter": not_after })
}

fn audience(name: &str, status: serde_json::Value) -> Arc<SandboxAudience> {
    Arc::new(
        serde_json::from_value(json!({
            "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "SandboxAudience",
            "metadata": { "name": name, "namespace": "platform" },
            "spec": {
                "credential": { "backend": "secret", "placement": "gateway", "format": "bearer",
                                "source": { "secretRef": { "name": "s", "tokenKey": "token" } } },
                "endpoints": ["git.foo.io:443"], "rules": [{ "method": "GET", "path": "/r" }],
                "maxTtlSeconds": 300
            },
            "status": status,
        }))
        .unwrap(),
    )
}

fn catalogue(name: &str, status: serde_json::Value) -> Arc<SandboxTrapCatalogue> {
    Arc::new(
        serde_json::from_value(json!({
            "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "SandboxTrapCatalogue",
            "metadata": { "name": name, "namespace": "notaio-system" },
            "spec": { "ports": [47311] },
            "status": status,
        }))
        .unwrap(),
    )
}

#[test]
fn audience_and_catalogue_expiry_are_exported() {
    let audiences = [
        audience("git", published("2026-10-23T12:40:00Z")),
        // Never published: no series, as for a policy.
        audience("draft", json!({})),
    ];
    let catalogues = [catalogue("deployment", published("2026-10-23T11:59:00Z"))];
    let out = render(
        &Counters::default(),
        &Snapshot {
            policies: &[],
            profiles: &[],
            grants: &[],
            audiences: &audiences,
            trap_catalogues: &catalogues,
            now: now(),
            bundle_lifetime: SignedDuration::from_hours(1),
        },
    );
    has(
        &out,
        "notaio_audience_bundle_expires_in_seconds{namespace=\"platform\",audience=\"git\"} 2400.0",
    );
    assert!(!out.contains("audience=\"draft\""), "{out}");
    // Past notAfter is negative, so an alert on `< 0` or a fraction of the lifetime sees it.
    has(
        &out,
        "notaio_trap_catalogue_bundle_expires_in_seconds{namespace=\"notaio-system\",catalogue=\"deployment\"} -60.0",
    );
}

#[test]
fn signing_failures_are_counted_by_kind_from_zero() {
    let c = Counters::default();
    let out = scrape(&[], &[], &c);
    for kind in crate::published::KINDS {
        has(
            &out,
            &format!("notaio_signing_failures_total{{kind=\"{kind}\"}} 0"),
        );
    }
    c.signing_failure(crate::published::KIND_AUDIENCE);
    c.signing_failure(crate::published::KIND_TRAP_CATALOGUE);
    c.signing_failure(crate::published::KIND_TRAP_CATALOGUE);
    let out = scrape(&[], &[], &c);
    has(
        &out,
        "notaio_signing_failures_total{kind=\"SandboxAudience\"} 1",
    );
    has(
        &out,
        "notaio_signing_failures_total{kind=\"SandboxTrapCatalogue\"} 2",
    );
    has(
        &out,
        "notaio_signing_failures_total{kind=\"SandboxPolicy\"} 0",
    );
}

#[test]
fn the_signer_kind_is_exported() {
    let c = Counters::default();
    let out = scrape(&[], &[], &c);
    for kind in SIGNER_KINDS {
        has(
            &out,
            &format!("notaio_signer_configured{{kind=\"{kind}\"}} 0"),
        );
    }
    c.set_signer(SIGNER_DEVELOPMENT);
    let out = scrape(&[], &[], &c);
    has(&out, "notaio_signer_configured{kind=\"development\"} 1");
    has(&out, "notaio_signer_configured{kind=\"openbao\"} 0");
    has(&out, "notaio_signer_configured{kind=\"none\"} 0");
    // Exactly one kind is 1, whichever was set last.
    c.set_signer(SIGNER_OPENBAO);
    let out = scrape(&[], &[], &c);
    has(&out, "notaio_signer_configured{kind=\"openbao\"} 1");
    has(&out, "notaio_signer_configured{kind=\"development\"} 0");
}

#[test]
fn republished_objects_are_counted_by_kind_from_zero() {
    let c = Counters::default();
    let out = scrape(&[], &[], &c);
    for kind in crate::published::KINDS {
        has(
            &out,
            &format!("notaio_bundles_republished_total{{kind=\"{kind}\"}} 0"),
        );
    }
    c.republished(crate::published::KIND_POLICY);
    let out = scrape(&[], &[], &c);
    has(
        &out,
        "notaio_bundles_republished_total{kind=\"SandboxPolicy\"} 1",
    );
}

#[test]
fn the_audience_catalog_mode_is_a_series() {
    let c = Counters::default();
    has(&scrape(&[], &[], &c), "notaio_audience_catalog_enabled 0");
    c.audience_catalog_enabled.set(1);
    has(&scrape(&[], &[], &c), "notaio_audience_catalog_enabled 1");
}
