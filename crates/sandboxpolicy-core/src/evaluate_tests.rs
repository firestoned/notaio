// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::builtin;
use crate::ceilings::Ceilings;
use sandboxpolicy_api::{
    Approval, ExposureCeiling, ExposureCeilingSpec, SandboxPolicy, SandboxPolicySpec,
    SandboxProfile, Subjects, ANN_CEILING_SERIAL,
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

fn run(prev: Option<(u64, &str)>) -> EvalOutput {
    run_serial(&policy(), prev, None, None)
}

/// `now()` in Unix seconds: the least version a changed content is signed at (ADR-0055).
fn clock() -> u64 {
    u64::try_from(now().as_second()).unwrap()
}

/// Evaluate `p` with `recorded` as the highest ceiling serial status holds and `serial` as the
/// ceiling's annotation, if any (ADR-0043).
fn run_serial(
    p: &SandboxPolicy,
    prev: Option<(u64, &str)>,
    recorded: Option<u64>,
    serial: Option<&str>,
) -> EvalOutput {
    let mut profile = SandboxProfile::new("hardened", builtin::profile("hardened").unwrap());
    profile.metadata.generation = Some(1);
    let mut c = ceiling();
    if let Some(s) = serial {
        c.metadata.annotations = Some(std::collections::BTreeMap::from([(
            ANN_CEILING_SERIAL.to_string(),
            s.to_string(),
        )]));
    }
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
        prev_ceiling_serial: recorded,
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

// ADR-0055: a changed content's version is never below the clock.

#[test]
fn a_first_version_is_the_clock() {
    let o = run(None);
    assert_eq!(o.bundle.expect("a bundle").meta.version, clock());
    assert_eq!(o.status.bundle_version, Some(clock()));
}

#[test]
fn a_changed_content_moves_to_the_clock_or_the_next_version_whichever_is_higher() {
    assert_eq!(next_version(Some(7), now()), Some(clock()));
    assert_eq!(next_version(Some(clock()), now()), Some(clock() + 1));
    assert_eq!(
        next_version(Some(clock() + 41), now()),
        Some(clock() + 42),
        "a clock behind the series never moves it back"
    );
    assert_eq!(next_version(None, now()), Some(clock()));
}

#[test]
fn a_clock_before_the_epoch_moves_the_series_by_one() {
    let before: Timestamp = "1969-12-31T23:59:00Z".parse().unwrap();
    assert_eq!(next_version(None, before), Some(1));
    assert_eq!(next_version(Some(4), before), Some(5));
}

#[test]
fn the_clock_never_takes_a_version_past_max_safe() {
    assert_eq!(
        next_version(Some(MAX_SAFE_INTEGER - 1), now()),
        Some(MAX_SAFE_INTEGER)
    );
    assert_eq!(next_version(Some(MAX_SAFE_INTEGER), now()), None);
    assert_eq!(next_version(Some(u64::MAX), now()), None);
}

#[test]
fn a_restored_status_still_yields_a_version_above_the_last_published() {
    // Before the restore: the content changed at `published_at` and consumers' floors hold that
    // version. The backup is older: status holds an earlier version and digest.
    let published_at = now() - SignedDuration::from_hours(2);
    let last_published = version_for(Some(3), false, published_at).unwrap();
    let restored = (3, "sha256:before-the-restore");

    // After the restore the content changes again: its version passes every floor.
    let o = run(Some(restored));
    let v = o.bundle.expect("a bundle").meta.version;
    assert!(
        v > last_published,
        "version {v} after the restore is not above {last_published}, published before it"
    );
}

#[test]
fn an_unchanged_content_keeps_its_version_whatever_the_clock() {
    // The clock moves a version only with the content: a refresh re-signs at the same version.
    let digest = run(None).status.bundle_digest.expect("a digest");
    let o = run(Some((5, digest.as_str())));
    assert_eq!(o.bundle.expect("a bundle").meta.version, 5);
}

// ADR-0043: a ceiling's serial never goes backwards.

#[test]
fn a_ceiling_with_a_lower_serial_than_recorded_publishes_nothing() {
    let o = run_serial(&policy(), None, Some(7), Some("6"));
    assert!(
        o.bundle.is_none(),
        "a ceiling that went backwards signed a bundle"
    );
    assert_eq!(ready_reason(&o), REASON_CEILING_SERIAL_BELOW_RECORDED);
    assert_eq!(
        o.status.ceiling_serial,
        Some(7),
        "the record never moves down"
    );
    assert!(
        o.status.max_exposure.is_some(),
        "the exposure is still reported"
    );
}

#[test]
fn a_ceiling_with_no_serial_after_a_recorded_one_publishes_nothing() {
    // An artifact from before the serial was adopted holds ceilings with none.
    let o = run_serial(&policy(), None, Some(1), None);
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), REASON_CEILING_SERIAL_BELOW_RECORDED);
    assert_eq!(o.status.ceiling_serial, Some(1));
}

#[test]
fn a_ceiling_with_the_recorded_serial_publishes_and_keeps_the_record() {
    let o = run_serial(&policy(), None, Some(7), Some("7"));
    assert!(o.bundle.is_some(), "{:?}", o.status.conditions);
    assert_eq!(o.status.ceiling_serial, Some(7));
}

#[test]
fn a_higher_ceiling_serial_raises_the_record() {
    let o = run_serial(&policy(), None, Some(7), Some("8"));
    assert!(o.bundle.is_some(), "{:?}", o.status.conditions);
    assert_eq!(o.status.ceiling_serial, Some(8));
}

#[test]
fn a_first_ceiling_serial_starts_the_record() {
    let o = run_serial(&policy(), None, None, Some("3"));
    assert!(o.bundle.is_some(), "{:?}", o.status.conditions);
    assert_eq!(o.status.ceiling_serial, Some(3));
}

#[test]
fn no_serial_and_no_record_publishes_as_before() {
    let o = run_serial(&policy(), None, None, None);
    assert!(o.bundle.is_some(), "{:?}", o.status.conditions);
    assert_eq!(o.status.ceiling_serial, None);
}

#[test]
fn a_malformed_ceiling_serial_publishes_nothing() {
    let o = run_serial(&policy(), None, None, Some("01"));
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), "CeilingNotApproved");
    assert!(
        o.findings.iter().any(|f| f.code == "L045"),
        "{:?}",
        o.findings
    );
    assert_eq!(o.status.ceiling_serial, None);
}

#[test]
fn a_malformed_ceiling_serial_keeps_the_record() {
    let o = run_serial(&policy(), None, Some(4), Some("x"));
    assert!(o.bundle.is_none());
    assert_eq!(o.status.ceiling_serial, Some(4));
}

#[test]
fn an_invalid_policy_keeps_the_recorded_serial() {
    let mut p = policy();
    p.spec.tools = vec![sandboxpolicy_types::ToolRef {
        name: "t".into(),
        manifest_digest: "not-a-digest".into(),
    }];
    let o = run_serial(&p, None, Some(5), Some("9"));
    assert!(o.bundle.is_none());
    assert_eq!(
        o.status.ceiling_serial,
        Some(5),
        "only a ceiling that was compared moves it"
    );
}

#[test]
fn a_raised_record_survives_a_ceiling_that_does_not_cover_the_policy() {
    // The serial is the ceiling's freshness, decided before coverage: a newer ceiling that is
    // narrower than the policy still raises the record, so the older, wider one cannot return.
    let mut p = policy();
    p.spec.audiences = vec![sandboxpolicy_types::AudienceGrant {
        name: "not-approved".into(),
        access: sandboxpolicy_types::Access::Read,
        scopes: vec![],
        ttl_seconds: None,
        endpoints: vec![],
        rules: vec![sandboxpolicy_types::EndpointRule {
            method: "GET".into(),
            path: "/".into(),
        }],
    }];
    let o = run_serial(&p, None, Some(2), Some("3"));
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), "ExposureAboveCeiling");
    assert_eq!(o.status.ceiling_serial, Some(3));
}

// ADR-0047: a grant's lifetime is measured from its creation.

/// A K2.3 R1 grant on `agent-default`, created at `created` and expiring `days` after `now()`.
fn long_grant(created: Option<Timestamp>, days: i64) -> sandboxpolicy_api::KnobGrant {
    let mut g = sandboxpolicy_api::KnobGrant::new(
        "long",
        sandboxpolicy_api::KnobGrantSpec {
            policy_ref: "agent-default".into(),
            knob: KnobId::new("K2.3"),
            step: Step::R1,
            owner: "o".into(),
            reason: "r".into(),
            expires_at: now() + SignedDuration::from_hours(24 * days),
            approvals: vec![Approval {
                role: Role::PlatformOwner,
                reference: "https://example.invalid/pr/1".into(),
            }],
        },
    );
    // The core crate does not name k8s-openapi's `Time`; it is read as the API server writes it.
    g.metadata.creation_timestamp =
        serde_json::from_value(serde_json::json!(created.map(|t| t.to_string()))).unwrap();
    g
}

fn grant_at(at: Timestamp, g: &sandboxpolicy_api::KnobGrant) -> GrantResult {
    let p = policy();
    let mut profile = SandboxProfile::new("hardened", builtin::profile("hardened").unwrap());
    profile.metadata.generation = Some(1);
    let c = ceiling();
    let ceilings = Ceilings::default();
    let out = evaluate(&EvalInput {
        now: at,
        policy: &p,
        profile: Some(&profile),
        exposure_ceiling: Some(&c),
        grants: std::slice::from_ref(g),
        prev_version: None,
        prev_digest: None,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    });
    out.grants.into_iter().next().expect("one grant")
}

#[test]
fn a_grant_rejected_for_l012_stays_rejected_as_time_passes() {
    // R1 grants may last 90 days; this one, created now, asks for 100.
    let g = long_grant(Some(now()), 100);
    for days_on in [0, 11, 50, 99] {
        let at = now() + SignedDuration::from_hours(24 * days_on);
        let r = grant_at(at, &g);
        assert_eq!(
            r.phase,
            GrantPhase::Rejected,
            "day {days_on}: {}",
            r.message
        );
        assert!(r.message.contains("L012"), "day {days_on}: {}", r.message);
    }
    // Inside the cap from creation, it applies.
    assert_eq!(
        grant_at(now(), &long_grant(Some(now()), 90)).phase,
        GrantPhase::Active
    );
}

#[test]
fn a_creation_time_in_the_future_is_not_trusted() {
    // Created "30 days from now" would allow an expiry 120 days out; it is measured from now.
    let g = long_grant(Some(now() + SignedDuration::from_hours(24 * 30)), 100);
    let r = grant_at(now(), &g);
    assert_eq!(r.phase, GrantPhase::Rejected, "{}", r.message);
    assert!(r.message.contains("L012"), "{}", r.message);
}

#[test]
fn a_grant_with_no_creation_time_is_measured_from_now() {
    assert_eq!(
        grant_issued_at(&long_grant(None, 100), now()),
        now(),
        "no creationTimestamp: notaio lint, measured from the check"
    );
    let r = grant_at(now(), &long_grant(None, 100));
    assert_eq!(r.phase, GrantPhase::Rejected, "{}", r.message);
}

// ADR-0056: every approval reference is a link to a review, under the operator's prefixes.

/// Evaluate one grant under `c` and `ceilings`, at `now()`.
fn eval_with(
    g: &sandboxpolicy_api::KnobGrant,
    c: &ExposureCeiling,
    ceilings: &Ceilings,
) -> EvalOutput {
    let p = policy();
    let mut profile = SandboxProfile::new("hardened", builtin::profile("hardened").unwrap());
    profile.metadata.generation = Some(1);
    evaluate(&EvalInput {
        now: now(),
        policy: &p,
        profile: Some(&profile),
        exposure_ceiling: Some(c),
        grants: std::slice::from_ref(g),
        prev_version: None,
        prev_digest: None,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    })
}

fn with_reference(reference: &str) -> sandboxpolicy_api::KnobGrant {
    let mut g = long_grant(Some(now()), 30);
    g.spec.approvals[0].reference = reference.into();
    g
}

#[test]
fn a_grant_whose_approval_cites_no_link_is_rejected_with_l048() {
    let o = eval_with(
        &with_reference("approved in chat"),
        &ceiling(),
        &Ceilings::default(),
    );
    let g = &o.grants[0];
    assert_eq!(g.phase, GrantPhase::Rejected, "{g:?}");
    assert!(g.findings.iter().any(|f| f.code == "L048"), "{g:?}");
    let ok = eval_with(
        &with_reference("https://bar.foo.io/org/policy-repo/pull/45"),
        &ceiling(),
        &Ceilings::default(),
    );
    assert_eq!(ok.grants[0].phase, GrantPhase::Active, "{:?}", ok.grants[0]);
}

#[test]
fn a_grant_citing_a_review_outside_the_allowed_prefixes_is_rejected() {
    let ceilings = Ceilings {
        approval_reference_prefixes: vec!["https://bar.foo.io/org/policy-repo/pull/".into()],
        ..Ceilings::default()
    };
    let mut c = ceiling();
    c.spec.approvals[0].reference = "https://bar.foo.io/org/policy-repo/pull/2".into();
    let inside = eval_with(
        &with_reference("https://bar.foo.io/org/policy-repo/pull/45"),
        &c,
        &ceilings,
    );
    assert_eq!(
        inside.grants[0].phase,
        GrantPhase::Active,
        "{:?}",
        inside.grants[0]
    );
    let outside = eval_with(
        &with_reference("https://bar.foo.io/someone/else/pull/1"),
        &c,
        &ceilings,
    );
    assert_eq!(outside.grants[0].phase, GrantPhase::Rejected);
    assert!(outside.grants[0].findings.iter().any(|f| f.code == "L048"));
}

#[test]
fn a_ceiling_whose_approval_cites_no_link_publishes_nothing() {
    let mut c = ceiling();
    c.spec.approvals[0].reference = "ok".into();
    let o = eval_with(
        &with_reference("https://bar.foo.io/org/policy-repo/pull/45"),
        &c,
        &Ceilings::default(),
    );
    assert!(
        o.bundle.is_none(),
        "a bundle under a ceiling with a free-text approval"
    );
    assert!(
        o.findings.iter().any(|f| f.code == "L048"),
        "{:?}",
        o.findings
    );
    assert_eq!(ready_reason(&o), "CeilingNotApproved");
}

#[test]
fn a_ceiling_whose_security_approval_has_no_reference_publishes_nothing() {
    let mut c = ceiling();
    c.spec.approvals[0].reference = String::new();
    let o = eval_with(
        &with_reference("https://bar.foo.io/org/policy-repo/pull/45"),
        &c,
        &Ceilings::default(),
    );
    assert!(o.bundle.is_none());
    assert!(
        o.findings.iter().any(|f| f.code == "L016"),
        "{:?}",
        o.findings
    );
    assert_eq!(ready_reason(&o), "CeilingNotApproved");
}
