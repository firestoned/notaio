// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::builtin;
use crate::ceilings::Ceilings;
use sandboxpolicy_api::{
    Approval, ExposureCeiling, ExposureCeilingSpec, SandboxPolicy, SandboxPolicySpec,
    SandboxProfile, Subjects,
};
use sandboxpolicy_types::Role;

fn now() -> Timestamp {
    "2026-09-30T12:00:00Z".parse().unwrap()
}

fn policy() -> SandboxPolicy {
    let mut p = SandboxPolicy::new(
        "agent-default",
        SandboxPolicySpec {
            profile_ref: "hardened".into(),
            subjects: Subjects {
                groups: vec!["algo-devs".into()],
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

fn run(prev: Option<(u64, &str)>) -> EvalOutput {
    let p = policy();
    let mut profile = SandboxProfile::new("hardened", builtin::profile("hardened").unwrap());
    profile.metadata.generation = Some(1);
    let c = ceiling();
    let ceilings = Ceilings::default();
    evaluate(&EvalInput {
        now: now(),
        policy: &p,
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
    })
}

fn ready_reason(o: &EvalOutput) -> String {
    o.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .map(|c| c.reason.clone())
        .unwrap_or_default()
}

#[test]
fn a_matching_digest_never_keeps_a_version_above_max_safe() {
    let digest = run(None).status.bundle_digest.expect("a digest");
    for prev in [MAX_SAFE_INTEGER + 1, u64::MAX] {
        let o = run(Some((prev, digest.as_str())));
        assert!(
            o.bundle.is_none(),
            "a bundle was compiled at {prev}, above MAX_SAFE_INTEGER"
        );
        assert_eq!(ready_reason(&o), REASON_VERSION_EXHAUSTED);
    }
}

#[test]
fn a_matching_digest_keeps_the_largest_safe_version() {
    let digest = run(None).status.bundle_digest.expect("a digest");
    let o = run(Some((MAX_SAFE_INTEGER, digest.as_str())));
    assert_eq!(o.bundle.expect("a bundle").meta.version, MAX_SAFE_INTEGER);
}

#[test]
fn keepable_version_is_bounded_by_max_safe() {
    assert_eq!(keepable_version(0), Some(0));
    assert_eq!(keepable_version(MAX_SAFE_INTEGER), Some(MAX_SAFE_INTEGER));
    assert_eq!(keepable_version(MAX_SAFE_INTEGER + 1), None);
    assert_eq!(keepable_version(u64::MAX), None);
}
