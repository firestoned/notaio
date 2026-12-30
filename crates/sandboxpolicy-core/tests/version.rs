#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The previous version the evaluator is handed is never trusted to be small (ADR-0038, decision
//! 7): whatever it is, no bundle is compiled above 2^53 - 1, for a policy, an audience or the trap
//! catalogue. Which previous version the controller hands in is `notaio::published`'s question.

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_api::*;
use sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
use sandboxpolicy_core::ceilings::Ceilings;
use sandboxpolicy_core::{builtin, evaluate, EvalInput, EvalOutput};
use sandboxpolicy_types::*;

fn now() -> Timestamp {
    "2026-09-30T12:00:00Z".parse().unwrap()
}

fn policy(groups: &[&str]) -> SandboxPolicy {
    let mut p = SandboxPolicy::new(
        "agent-default",
        SandboxPolicySpec {
            profile_ref: "hardened".into(),
            subjects: Subjects {
                groups: groups.iter().map(|g| g.to_string()).collect(),
            },
            audiences: vec![],
            egress: vec![],
            tools: vec![],
            lease: None,
            budgets: None,
            includes: vec![],
            publish: true,
        },
    );
    p.metadata.namespace = Some("sandboxes".into());
    p.metadata.uid = Some("uid-1".into());
    p.metadata.generation = Some(1);
    p
}

fn ceiling() -> ExposureCeiling {
    let mut c = ExposureCeiling::new(
        "agent-default",
        ExposureCeilingSpec {
            audiences: vec![],
            egress_hosts: vec![],
            tools: vec![],
            profiles: vec!["hardened".into()],
            max_lease_seconds: u32::MAX,
            approvals: vec![Approval {
                role: Role::Security,
                reference: "https://example.invalid/pr/2".into(),
            }],
        },
    );
    c.metadata.namespace = Some("sandboxes".into());
    c
}

fn run(p: &SandboxPolicy, prev: Option<(u64, &str)>) -> EvalOutput {
    let mut profile = SandboxProfile::new("hardened", builtin::profile("hardened").unwrap());
    profile.metadata.generation = Some(1);
    let c = ceiling();
    let ceilings = Ceilings::default();
    evaluate(&EvalInput {
        now: now(),
        policy: p,
        profile: Some(&profile),
        exposure_ceiling: Some(&c),
        grants: &[],
        prev_version: prev.map(|x| x.0),
        prev_digest: prev.map(|x| x.1),
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    })
}

#[test]
fn a_previous_version_above_max_safe_is_never_signed_with_or_without_a_change() {
    let p = policy(&["algo-devs"]);
    let digest = run(&p, None).status.bundle_digest.unwrap();
    for forged in [MAX_SAFE_INTEGER + 1, u64::MAX] {
        // Unchanged content: the version would be kept, and is refused instead.
        let same = run(&p, Some((forged, digest.as_str())));
        assert!(
            same.bundle.is_none(),
            "unchanged content signed at {forged}"
        );
        // Changed content: the next version would pass the bound, and is refused too.
        let changed = run(&policy(&[]), Some((forged, digest.as_str())));
        assert!(
            changed.bundle.is_none(),
            "changed content signed past {forged}"
        );
        for o in [&same, &changed] {
            assert!(o
                .status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.reason == "VersionExhausted"));
        }
    }
}
