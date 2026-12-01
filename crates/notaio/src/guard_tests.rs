// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use jiff::SignedDuration;
use sandboxpolicy_core::lint::{Finding, Severity};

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
    let cases: [(Evaluated<'_>, &str); 4] = [
        (
            Evaluated {
                has_ceiling: false,
                ..good()
            },
            "no-ceiling",
        ),
        (
            Evaluated {
                findings: &errors,
                ..good()
            },
            "error-findings",
        ),
        (
            Evaluated {
                active_grant_expiries: &lapsed,
                ..good()
            },
            "expired-relaxation",
        ),
        (
            Evaluated {
                not_after: now(),
                ..good()
            },
            "already-expired",
        ),
    ];
    for (e, want) in cases {
        assert_eq!(check(&e, now()), vec![want]);
    }
}

#[test]
fn every_check_name_is_a_metric_label() {
    // A check the metric does not pre-register would be absent rather than 0 until it fired.
    let errors = [finding(Severity::Error)];
    let lapsed = [("g".to_string(), now())];
    let signed = ["somebody-else".to_string()];
    let all = Evaluated {
        not_after: now(),
        has_ceiling: false,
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
