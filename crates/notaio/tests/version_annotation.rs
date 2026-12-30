#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The previous version comes from status, or from a published envelope that verifies, never from
//! the published object's annotations alone (ADR-0038). This drives the controller's decision
//! (`notaio::published`) and the evaluator together, offline, as the reconcile does: the
//! annotations a ConfigMap writer in the namespace can set do not move the version.

use jiff::{SignedDuration, Timestamp};
use notaio::published::{backed_policy_version, needs_check, Annotated, Ignored, Subject};
use sandboxpolicy_api::*;
use sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
use sandboxpolicy_bundle::{
    sign_bundle_with, Ed25519Signer, MlDsa65Signer, Signer as _, TrustedKeys,
};
use sandboxpolicy_core::ceilings::Ceilings;
use sandboxpolicy_core::{builtin, evaluate, EvalInput, EvalOutput};
use sandboxpolicy_types::*;

const NS: &str = "sandboxes";
const NAME: &str = "agent-default";
const UID: &str = "uid-1";

fn now() -> Timestamp {
    "2026-12-21T12:00:00Z".parse().unwrap()
}

fn policy(groups: &[&str]) -> SandboxPolicy {
    let mut p = SandboxPolicy::new(
        NAME,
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
    p.metadata.namespace = Some(NS.into());
    p.metadata.uid = Some(UID.into());
    p.metadata.generation = Some(1);
    p
}

fn ceiling() -> ExposureCeiling {
    let mut c = ExposureCeiling::new(
        NAME,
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
    c.metadata.namespace = Some(NS.into());
    c
}

fn run(p: &SandboxPolicy, prev: (Option<u64>, Option<String>)) -> EvalOutput {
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
        prev_version: prev.0,
        prev_digest: prev.1.as_deref(),
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_mins(15),
        ceilings: &ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    })
}

fn ed() -> Ed25519Signer {
    Ed25519Signer::from_seed("notaio:v1", [7u8; 32])
}

fn ml() -> MlDsa65Signer {
    MlDsa65Signer::from_seed("notaio-mldsa:v1", [9u8; 32])
}

fn own_keys() -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert(ed().key_id(), ed().verifying_key_bytes()).unwrap();
    k.insert_ml_dsa_65(ml().key_id(), &ml().verifying_key_bytes())
        .unwrap();
    k
}

/// What the reconcile hands the evaluator: status, unless the published envelope backs a higher
/// version than status holds.
fn previous(
    status: (Option<u64>, Option<String>),
    annotated: Option<(u64, String)>,
    envelope: &str,
) -> ((Option<u64>, Option<String>), Option<Ignored>) {
    let Some((version, digest)) = annotated.filter(|(v, _)| needs_check(status.0, Some(*v))) else {
        return (status, None);
    };
    let subject = Subject {
        namespace: NS,
        name: NAME,
        uid: UID,
    };
    let claim = Annotated {
        version,
        digest: Some(&digest),
    };
    match backed_policy_version(Some(envelope), &own_keys(), subject, claim) {
        Ok(p) => ((Some(p.meta.version), Some(p.content_digest)), None),
        Err(why) => (status, Some(why)),
    }
}

#[test]
fn a_raised_annotation_with_a_matching_digest_does_not_move_the_version() {
    // The honest state: a first version published and recorded in status.
    let p = policy(&["algo-devs"]);
    let first = run(&p, (None, None));
    let bundle = first.bundle.expect("a first bundle");
    let v1 = bundle.meta.version;
    let digest = bundle.content_digest.clone();
    let envelope =
        serde_json::to_string(&sign_bundle_with(&bundle, &[&ed(), &ml()]).unwrap()).unwrap();
    let status = (Some(v1), Some(digest.clone()));

    for forged in [v1 + 1, MAX_SAFE_INTEGER, u64::MAX] {
        // A ConfigMap writer raises the version annotation and copies the digest from status.
        let (prev, ignored) = previous(status.clone(), Some((forged, digest.clone())), &envelope);
        assert!(
            matches!(ignored, Some(Ignored::Disagrees { .. })),
            "{forged}: {ignored:?}"
        );
        assert_eq!(prev, status, "the forged {forged} reached the evaluator");

        // Unchanged content stays at the first version, never at the forged one.
        let again = run(&p, prev.clone());
        assert_eq!(again.bundle.expect("a bundle").meta.version, v1);

        // A tightening is delivered at the next version, not refused as VersionExhausted.
        let tighter = run(&policy(&[]), prev);
        assert_eq!(tighter.bundle.expect("a bundle").meta.version, v1 + 1);
    }
}

#[test]
fn a_lost_status_recovers_from_the_envelope_that_verifies() {
    // Status was lost; the published envelope at 5 is genuine and agrees with its annotations,
    // so the series carries on from 5 and does not restart below what consumers hold.
    let p = policy(&["algo-devs"]);
    let mut at5 = run(&p, (None, None)).bundle.unwrap();
    at5.meta.version = 5;
    let digest = at5.content_digest.clone();
    let envelope =
        serde_json::to_string(&sign_bundle_with(&at5, &[&ed(), &ml()]).unwrap()).unwrap();
    let (prev, ignored) = previous((None, None), Some((5, digest.clone())), &envelope);
    assert_eq!(ignored, None);
    assert_eq!(prev, (Some(5), Some(digest)));
    assert_eq!(run(&p, prev.clone()).bundle.unwrap().meta.version, 5);
    // A change moves on from 5: to the clock, which is above 6 (ADR-0055).
    let clock = u64::try_from(now().as_second()).unwrap();
    assert_eq!(
        run(&policy(&[]), prev).bundle.unwrap().meta.version,
        clock.max(6)
    );
}

#[test]
fn an_annotation_at_or_below_status_is_not_even_checked() {
    // After a key rotation the published envelope may no longer verify; with the annotation at
    // status's version nothing is reported and nothing changes.
    let status = (Some(3), Some("sha256:abc".to_string()));
    let (prev, ignored) = previous(status.clone(), Some((3, "sha256:abc".into())), "garbage");
    assert_eq!((prev, ignored), (status, None));
}
