// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use jiff::SignedDuration;
use sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
use sandboxpolicy_bundle::{
    sign_audience_bundle_with, sign_bundle_with, sign_trap_catalogue_bundle_with,
    AudienceBundleContent, AudienceRef, BundleContent, Ed25519Signer, MlDsa65Signer, PolicyRef,
    ProfileRef, Signer, Subjects, TrapCatalogueContent, TrapCatalogueRef,
};
use sandboxpolicy_types::{
    AudienceCredential, AudienceDefinition, Backend, Budgets, CredentialFormat, CredentialSource,
    EndpointRule, Lease, Placement, SecretRef, TrapCatalogue, TrapGenerator, TrapVariable,
};

use super::*;

const ED_ID: &str = "notaio:v1";
const ML_ID: &str = "notaio-mldsa:v1";
const NS: &str = "team-a";
const NAME: &str = "agent";
const UID: &str = "uid-1";

fn now() -> Timestamp {
    "2026-12-21T12:00:00Z".parse().unwrap()
}

fn ed() -> Ed25519Signer {
    Ed25519Signer::from_seed(ED_ID, [7u8; 32])
}

fn ml() -> MlDsa65Signer {
    MlDsa65Signer::from_seed(ML_ID, [9u8; 32])
}

/// The controller's own keys, both halves.
fn keys() -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert(ED_ID, ed().verifying_key_bytes()).unwrap();
    k.insert_ml_dsa_65(ML_ID, &ml().verifying_key_bytes())
        .unwrap();
    k
}

fn meta(version: u64, issued_at: Timestamp) -> BundleMeta {
    BundleMeta {
        version,
        issued_at,
        not_after: issued_at + SignedDuration::from_mins(15),
    }
}

fn content(uid: &str) -> BundleContent {
    BundleContent {
        policy: PolicyRef {
            namespace: NS.into(),
            name: NAME.into(),
            uid: uid.into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: "sha256:abc".into(),
        },
        knobs: BTreeMap::new(),
        audiences: vec![],
        egress: vec![],
        tools: vec![],
        lease: Lease {
            max_duration_seconds: 3600,
            max_concurrent: 1,
        },
        budgets: Budgets {
            max_tool_calls: 10,
            max_wall_clock_seconds: 3600,
            max_egress_bytes: 1024,
        },
        subjects: Subjects {
            groups: vec!["devs".into()],
        },
        includes: vec![],
        resources: None,
        sources: None,
    }
}

/// A policy envelope at `version`, signed by `signers`, as the published ConfigMap holds it.
fn policy_env(version: u64, uid: &str, issued_at: Timestamp, signers: &[&dyn Signer]) -> String {
    let p = BundlePayload::new(meta(version, issued_at), content(uid)).unwrap();
    serde_json::to_string(&sign_bundle_with(&p, signers).unwrap()).unwrap()
}

fn digest_of(version: u64) -> String {
    BundlePayload::new(meta(version, now()), content(UID))
        .unwrap()
        .content_digest
}

fn subject() -> Subject<'static> {
    Subject {
        namespace: NS,
        name: NAME,
        uid: UID,
    }
}

fn check(env: Option<&str>, version: u64, digest: &str) -> Result<BundlePayload, Ignored> {
    backed_policy_version(
        env,
        &keys(),
        subject(),
        Annotated {
            version,
            digest: Some(digest),
        },
    )
}

#[test]
fn only_an_annotation_above_status_is_checked() {
    assert!(!needs_check(Some(5), None));
    assert!(!needs_check(None, None));
    assert!(!needs_check(Some(5), Some(5)));
    assert!(!needs_check(Some(5), Some(4)));
    assert!(needs_check(Some(5), Some(6)));
    assert!(needs_check(None, Some(1)));
}

#[test]
fn a_genuine_envelope_backs_its_own_version() {
    let env = policy_env(7, UID, now(), &[&ed(), &ml()]);
    let p = check(Some(&env), 7, &digest_of(7)).unwrap();
    assert_eq!(p.meta.version, 7);
}

#[test]
fn a_raised_annotation_with_the_digest_copied_is_ignored() {
    // The genuine envelope says 7; the annotation was raised and the digest copied from status.
    let env = policy_env(7, UID, now(), &[&ed(), &ml()]);
    for forged in [8, MAX_SAFE_INTEGER, u64::MAX] {
        let err = check(Some(&env), forged, &digest_of(7)).unwrap_err();
        assert!(
            matches!(
                err,
                Ignored::Disagrees {
                    signed_version: 7,
                    ..
                }
            ),
            "{forged}: {err}"
        );
    }
}

#[test]
fn an_annotated_digest_other_than_the_signed_one_is_ignored() {
    let env = policy_env(7, UID, now(), &[&ed(), &ml()]);
    let err = check(Some(&env), 7, "sha256:0000").unwrap_err();
    assert!(matches!(err, Ignored::Disagrees { .. }), "{err}");
}

#[test]
fn an_envelope_signed_by_other_keys_is_ignored() {
    let stranger_ed = Ed25519Signer::from_seed(ED_ID, [1u8; 32]);
    let stranger_ml = MlDsa65Signer::from_seed(ML_ID, [2u8; 32]);
    let env = policy_env(9, UID, now(), &[&stranger_ed, &stranger_ml]);
    let err = check(Some(&env), 9, &digest_of(9)).unwrap_err();
    assert_eq!(err, Ignored::NotVerified(BundleError::NoValidSignature));
}

#[test]
fn an_envelope_with_one_half_of_the_hybrid_is_ignored() {
    // Both halves are required, as the verifier's defaults require them (ADR-0030).
    let env = policy_env(9, UID, now(), &[&ed()]);
    let err = check(Some(&env), 9, &digest_of(9)).unwrap_err();
    assert!(
        matches!(
            err,
            Ignored::NotVerified(BundleError::HybridIncomplete { .. })
        ),
        "{err}"
    );
}

#[test]
fn another_incarnations_envelope_is_ignored() {
    // A genuine envelope of the same name but another uid: a recreated policy starts afresh.
    let env = policy_env(9, "uid-old", now(), &[&ed(), &ml()]);
    let digest = BundlePayload::new(meta(9, now()), content("uid-old"))
        .unwrap()
        .content_digest;
    let err = check(Some(&env), 9, &digest).unwrap_err();
    assert!(matches!(err, Ignored::WrongSubject { .. }), "{err}");
}

#[test]
fn an_expired_envelope_still_backs_its_version() {
    // Issued a week ago and long expired: it still proves notaio signed version 4.
    let week_ago = now() - SignedDuration::from_hours(24 * 7);
    let env = policy_env(4, UID, week_ago, &[&ed(), &ml()]);
    let p = check(Some(&env), 4, &digest_of(4)).unwrap();
    assert_eq!(p.meta.version, 4);
}

#[test]
fn a_signed_version_above_max_safe_is_ignored() {
    let env = policy_env(u64::MAX, UID, now(), &[&ed(), &ml()]);
    let err = check(Some(&env), u64::MAX, &digest_of(u64::MAX)).unwrap_err();
    assert!(
        matches!(
            err,
            Ignored::NotVerified(BundleError::VersionOutOfRange { .. })
        ),
        "{err}"
    );
}

#[test]
fn a_missing_or_unreadable_envelope_is_ignored() {
    assert_eq!(check(None, 3, "sha256:x").unwrap_err(), Ignored::NoEnvelope);
    assert!(matches!(
        check(Some("not json"), 3, "sha256:x").unwrap_err(),
        Ignored::NotAnEnvelope(_)
    ));
}

#[test]
fn an_audience_envelope_backs_its_version_and_names_its_audience() {
    let c = AudienceBundleContent {
        audience: AudienceRef {
            namespace: NS.into(),
            name: NAME.into(),
            uid: UID.into(),
        },
        definition: AudienceDefinition {
            role: Default::default(),
            credential: AudienceCredential {
                backend: Backend::Secret,
                placement: Placement::Gateway,
                format: CredentialFormat::Basic,
                source: Some(CredentialSource::SecretRef(SecretRef {
                    name: "svc".into(),
                    token_key: "token".into(),
                    username_key: Some("username".into()),
                })),
                header: None,
                extra_headers: vec![],
                refresh: None,
            },
            endpoints: vec!["af.example.com:443".into()],
            rules: vec![EndpointRule {
                method: "GET".into(),
                path: "/v2/**".into(),
            }],
            max_ttl_seconds: 3600,
            ca_ref: None,
            key_exchange: Default::default(),
        },
    };
    let p = AudienceBundlePayload::new(meta(5, now()), c).unwrap();
    let digest = p.content_digest.clone();
    let env =
        serde_json::to_string(&sign_audience_bundle_with(&p, &[&ed(), &ml()]).unwrap()).unwrap();
    let annotated = Annotated {
        version: 5,
        digest: Some(&digest),
    };
    let got = backed_audience_version(Some(&env), &keys(), subject(), annotated).unwrap();
    assert_eq!(got.meta.version, 5);
    let other = Subject {
        name: "other",
        ..subject()
    };
    assert!(matches!(
        backed_audience_version(Some(&env), &keys(), other, annotated).unwrap_err(),
        Ignored::WrongSubject { .. }
    ));
    // A policy envelope never backs an audience's version, nor the reverse.
    let policy = policy_env(5, UID, now(), &[&ed(), &ml()]);
    assert!(matches!(
        backed_audience_version(Some(&policy), &keys(), subject(), annotated).unwrap_err(),
        Ignored::NotVerified(BundleError::PayloadType(_))
    ));
}

#[test]
fn a_trap_catalogue_envelope_backs_its_version() {
    let c = TrapCatalogueContent {
        catalogue: TrapCatalogueRef {
            namespace: NS.into(),
            name: NAME.into(),
            uid: UID.into(),
        },
        traps: TrapCatalogue {
            ports: vec![47311],
            host_stems: vec!["acme-artifacts".into()],
            host_suffixes: vec![".acme-corp.internal".into()],
            variables: vec![TrapVariable {
                name: "ACME_DEPLOY_TOKEN".into(),
                generator: TrapGenerator::JwtSecretHex,
            }],
            counts: None,
        },
    };
    let p = TrapCatalogueBundlePayload::new(meta(2, now()), c).unwrap();
    let digest = p.content_digest.clone();
    let env = serde_json::to_string(&sign_trap_catalogue_bundle_with(&p, &[&ed(), &ml()]).unwrap())
        .unwrap();
    let ok = Annotated {
        version: 2,
        digest: Some(&digest),
    };
    assert_eq!(
        backed_trap_catalogue_version(Some(&env), &keys(), subject(), ok)
            .unwrap()
            .meta
            .version,
        2
    );
    let raised = Annotated {
        version: 3,
        digest: Some(&digest),
    };
    assert!(matches!(
        backed_trap_catalogue_version(Some(&env), &keys(), subject(), raised).unwrap_err(),
        Ignored::Disagrees { .. }
    ));
}

#[test]
fn the_note_is_a_warning_naming_the_reason_kind_and_version() {
    let n = ignored_note(KIND_POLICY, 42, &Ignored::NoEnvelope);
    assert!(n.warning);
    assert_eq!(n.reason, REASON_VERSION_ANNOTATION_IGNORED);
    assert!(n.note.contains("SandboxPolicy"), "{}", n.note);
    assert!(n.note.contains("42"), "{}", n.note);
    assert!(n.note.contains("no envelope"), "{}", n.note);
}
