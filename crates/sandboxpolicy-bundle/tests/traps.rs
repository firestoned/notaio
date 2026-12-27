#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The signed trap catalogue bundle (ADR-0033, decisions 4 and 5): its own payload type and
//! schema, canonical bytes pinned by a golden digest, never interchangeable with a policy or an
//! audience bundle, the consumer's bounds checked at verification, and the floor.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as STANDARD_SIG;
use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::floor::{
    accept_trap_catalogue, accept_trap_catalogue_with, trap_catalogue_floor_name, MemoryFloor,
    VersionFloor,
};
use sandboxpolicy_bundle::*;
use sandboxpolicy_types::{
    AudienceCredential, AudienceDefinition, AudienceRole, Backend, Budgets, CountRange,
    CredentialFormat, CredentialSource, Lease, Placement, SecretRef, TrapCatalogue, TrapCounts,
    TrapGenerator, TrapVariable,
};

fn traps() -> TrapCatalogue {
    TrapCatalogue {
        ports: vec![47311],
        host_stems: vec!["acme-artifacts".into()],
        host_suffixes: vec![".acme-corp.internal".into()],
        variables: vec![TrapVariable {
            name: "ACME_DEPLOY_TOKEN".into(),
            generator: TrapGenerator::JwtSecretHex,
        }],
        counts: Some(TrapCounts {
            credentials: Some(CountRange { min: 3, max: 4 }),
            ..TrapCounts::default()
        }),
    }
}

fn content_with(uid: &str) -> TrapCatalogueContent {
    TrapCatalogueContent {
        catalogue: TrapCatalogueRef {
            namespace: "notaio-system".into(),
            name: "deployment".into(),
            uid: uid.into(),
        },
        traps: traps(),
    }
}

fn now() -> Timestamp {
    "2026-12-04T12:00:00Z".parse().unwrap()
}

fn meta(version: u64, issued_at: Timestamp) -> BundleMeta {
    BundleMeta {
        version,
        issued_at,
        not_after: issued_at + SignedDuration::from_mins(15),
    }
}

fn payload(version: u64) -> TrapCatalogueBundlePayload {
    TrapCatalogueBundlePayload::new(meta(version, now()), content_with("uid-t1")).unwrap()
}

fn signer() -> Ed25519Signer {
    Ed25519Signer::from_seed("test-key", [7u8; 32])
}

/// The ML-DSA-65 half of the hybrid (ADR-0030): a catalogue is a new signed artifact, so there
/// has never been one signed with Ed25519 alone.
fn ml_signer() -> MlDsa65Signer {
    MlDsa65Signer::from_seed("test-key-mldsa", [3u8; 32])
}

/// Both of the test signer's public keys, as a consumer configures them.
fn trusted(s: &Ed25519Signer) -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert("test-key", s.verifying_key_bytes()).unwrap();
    k.insert_ml_dsa_65("test-key-mldsa", &ml_signer().verifying_key_bytes())
        .unwrap();
    k
}

/// The defaults: both halves of the hybrid required.
fn opts() -> VerifyOptions {
    VerifyOptions::at(now())
}

/// `payload` signed as notaio signs it: Ed25519 and ML-DSA-65.
fn sign(payload: &TrapCatalogueBundlePayload, s: &Ed25519Signer) -> Envelope {
    sign_trap_catalogue_bundle_with(payload, &[s, &ml_signer()]).unwrap()
}

fn policy_payload() -> BundlePayload {
    BundlePayload::new(
        meta(1, now()),
        BundleContent {
            policy: PolicyRef {
                namespace: "notaio-system".into(),
                name: "deployment".into(),
                uid: "uid-t1".into(),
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
                max_tool_calls: 1,
                max_wall_clock_seconds: 1,
                max_egress_bytes: 1,
            },
            subjects: Subjects { groups: vec![] },
            includes: vec![],
            resources: None,
            sources: None,
        },
    )
    .unwrap()
}

fn audience_payload() -> AudienceBundlePayload {
    AudienceBundlePayload::new(
        meta(1, now()),
        AudienceBundleContent {
            audience: AudienceRef {
                namespace: "notaio-system".into(),
                name: "deployment".into(),
                uid: "uid-t1".into(),
            },
            definition: AudienceDefinition {
                role: AudienceRole::Api,
                credential: AudienceCredential {
                    backend: Backend::Secret,
                    placement: Placement::Gateway,
                    format: CredentialFormat::Bearer,
                    header: None,
                    extra_headers: vec![],
                    source: Some(CredentialSource::SecretRef(SecretRef {
                        name: "s".into(),
                        token_key: "token".into(),
                        username_key: None,
                    })),
                    refresh: None,
                },
                endpoints: vec!["api.example.com:443".into()],
                rules: vec![],
                max_ttl_seconds: 900,
                ca_ref: None,
                key_exchange: Default::default(),
            },
        },
    )
    .unwrap()
}

#[test]
fn a_catalogue_bundle_round_trips() {
    let s = signer();
    let env = sign(&payload(2), &s);
    assert_eq!(env.payload_type, TRAP_CATALOGUE_PAYLOAD_TYPE);
    let out = verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()).unwrap();
    assert_eq!(out.meta.version, 2);
    assert_eq!(out.content.traps, traps());
    assert_eq!(out.schema, TRAP_CATALOGUE_SCHEMA);
}

#[test]
fn payload_type_and_schema_are_the_adrs() {
    assert_eq!(
        TRAP_CATALOGUE_PAYLOAD_TYPE,
        "application/vnd.firestoned.sandboxtrapcatalogue.bundle.v1+json"
    );
    assert_eq!(
        TRAP_CATALOGUE_SCHEMA,
        "sandbox.firestoned.io/trap-catalogue-bundle/v1"
    );
    for other in [PAYLOAD_TYPE, PAYLOAD_TYPE_V4, AUDIENCE_PAYLOAD_TYPE] {
        assert_ne!(TRAP_CATALOGUE_PAYLOAD_TYPE, other);
    }
    assert_eq!(trap_catalogue_floor_name("deployment"), "traps/deployment");
}

/// The canonical bytes are a contract with every consumer (ADR-0005): the `traps` member is the
/// consumer's `TrapCatalogue` exactly. A change here is a schema change: bump
/// `TRAP_CATALOGUE_SCHEMA` and amend ADR-0033.
#[test]
fn canonical_bytes_are_pinned() {
    let c = content_with("uid-t1");
    let bytes = String::from_utf8(c.canonical_bytes().unwrap()).unwrap();
    assert_eq!(
        bytes,
        r#"{"catalogue":{"name":"deployment","namespace":"notaio-system","uid":"uid-t1"},"traps":{"counts":{"credentials":{"max":4,"min":3}},"host_stems":["acme-artifacts"],"host_suffixes":[".acme-corp.internal"],"ports":[47311],"variables":[{"generator":"jwt_secret_hex","name":"ACME_DEPLOY_TOKEN"}]}}"#
    );
    assert_eq!(c.digest().unwrap(), GOLDEN_DIGEST);
}

/// The SHA-256 of the pinned bytes above.
const GOLDEN_DIGEST: &str =
    "sha256:7a7b2f7827aa31bc7c0ad28b65244d935be28d33656c12fa04b40e2a69855c01";

#[test]
fn a_policy_or_audience_bundle_never_verifies_as_a_catalogue() {
    let s = signer();
    for env in [
        sign_bundle_with(&policy_payload(), &[&s]).unwrap(),
        sign_audience_bundle_with(&audience_payload(), &[&s]).unwrap(),
    ] {
        let err = verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()).unwrap_err();
        assert!(matches!(err, BundleError::PayloadType(_)), "{err}");
    }
}

#[test]
fn a_catalogue_bundle_never_verifies_as_a_policy_or_audience_bundle() {
    let s = signer();
    let env = sign(&payload(1), &s);
    let err = verify_bundle(&env, &trusted(&s), &opts()).unwrap_err();
    assert!(matches!(err, BundleError::PayloadType(_)), "{err}");
    let err = verify_audience_bundle(&env, &trusted(&s), &opts()).unwrap_err();
    assert!(matches!(err, BundleError::PayloadType(_)), "{err}");
}

/// Relabelling the envelope does not help: DSSE signs the payload type.
#[test]
fn a_relabelled_envelope_has_no_valid_signature() {
    let s = signer();
    for mut env in [
        sign_bundle_with(&policy_payload(), &[&s]).unwrap(),
        sign_audience_bundle_with(&audience_payload(), &[&s]).unwrap(),
    ] {
        env.payload_type = TRAP_CATALOGUE_PAYLOAD_TYPE.to_string();
        let err = verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()).unwrap_err();
        assert_eq!(err, BundleError::NoValidSignature);
    }
}

#[test]
fn an_untrusted_key_or_a_tampered_catalogue_is_refused() {
    let s = signer();
    let other = Ed25519Signer::from_seed("test-key", [9u8; 32]);
    let env = sign_trap_catalogue_bundle_with(&payload(1), &[&other]).unwrap();
    let err = verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()).unwrap_err();
    assert_eq!(err, BundleError::NoValidSignature);

    let mut p = payload(1);
    let env = sign(&p, &s);
    p.content.traps.ports = vec![];
    let forged = trap_catalogue_envelope(
        &serde_json::to_vec(&p).unwrap(),
        "test-key",
        &STANDARD_SIG.decode(&env.signatures[0].sig).unwrap(),
    );
    let err = verify_trap_catalogue_bundle(&forged, &trusted(&s), &opts()).unwrap_err();
    assert_eq!(err, BundleError::NoValidSignature);
}

/// Signs `payload`, a JSON value, under the catalogue type with both test keys: the DSSE
/// pre-authentication encoding, written out here so the test does not lean on the library's.
fn sign_raw(payload: &serde_json::Value) -> Envelope {
    let bytes = serde_json::to_vec(payload).unwrap();
    let t = TRAP_CATALOGUE_PAYLOAD_TYPE;
    let mut message = format!("DSSEv1 {} {} {} ", t.len(), t, bytes.len()).into_bytes();
    message.extend_from_slice(&bytes);
    let sig = signer().sign(&message).unwrap();
    let ml_sig = ml_signer().sign(&message).unwrap();
    trap_catalogue_envelope(&bytes, "test-key", &sig).with_signature("test-key-mldsa", &ml_sig)
}

#[test]
fn a_wrong_schema_an_unknown_member_or_a_wrong_digest_is_refused() {
    let s = signer();
    let good = serde_json::to_value(payload(1)).unwrap();
    // The signed path itself: the helper's PAE matches the library's.
    assert!(verify_trap_catalogue_bundle(&sign_raw(&good), &trusted(&s), &opts()).is_ok());

    let mut schema = good.clone();
    schema["schema"] = serde_json::json!(AUDIENCE_SCHEMA);
    let err = verify_trap_catalogue_bundle(&sign_raw(&schema), &trusted(&s), &opts()).unwrap_err();
    assert!(matches!(err, BundleError::Schema(_)), "{err}");

    let mut unknown = good.clone();
    unknown["content"]["traps"]["values"] = serde_json::json!(["x"]);
    let err = verify_trap_catalogue_bundle(&sign_raw(&unknown), &trusted(&s), &opts()).unwrap_err();
    assert!(matches!(err, BundleError::Malformed(_)), "{err}");

    let mut null_counts = good.clone();
    null_counts["content"]["traps"]["counts"] = serde_json::Value::Null;
    let err =
        verify_trap_catalogue_bundle(&sign_raw(&null_counts), &trusted(&s), &opts()).unwrap_err();
    assert!(
        matches!(err, BundleError::Malformed(_) | BundleError::DigestMismatch),
        "{err}"
    );

    let mut digest = good;
    digest["contentDigest"] = serde_json::json!("sha256:00");
    let err = verify_trap_catalogue_bundle(&sign_raw(&digest), &trusted(&s), &opts()).unwrap_err();
    assert_eq!(err, BundleError::DigestMismatch);
}

/// A catalogue outside the consumer's bounds never verifies, even signed: the consumer would
/// refuse it anyway, and notaio's lint would not have published it (ADR-0033, decision 4).
#[test]
fn a_catalogue_outside_the_bounds_is_refused_at_verification() {
    let s = signer();
    let mut content = content_with("uid-t1");
    content.traps.ports = vec![0];
    let p = TrapCatalogueBundlePayload::new(meta(1, now()), content).unwrap();
    let env = sign(&p, &s);
    let err = verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()).unwrap_err();
    assert_eq!(
        err,
        BundleError::Malformed("traps.ports[0]: a port is zero".into())
    );
}

#[test]
fn an_expired_catalogue_is_refused() {
    let s = signer();
    let env = sign(&payload(1), &s);
    let later = VerifyOptions::at(now() + SignedDuration::from_hours(1));
    let err = verify_trap_catalogue_bundle(&env, &trusted(&s), &later).unwrap_err();
    assert!(matches!(err, BundleError::Expired(_)), "{err}");
}

#[test]
fn the_floor_refuses_an_older_version_another_subject_and_a_stale_incarnation() {
    let s = signer();
    let keys = trusted(&s);
    let mut floor = MemoryFloor::default();
    let v2 = sign(&payload(2), &s);
    let got = accept_trap_catalogue(&v2, &keys, now(), "notaio-system", "deployment", &mut floor)
        .unwrap();
    assert_eq!(got.meta.version, 2);
    let held = floor
        .get("notaio-system", "traps/deployment")
        .expect("the floor is kept under traps/<name>");
    assert_eq!((held.uid.as_str(), held.version), ("uid-t1", 2));
    assert!(floor.get("notaio-system", "deployment").is_none());

    let v1 = sign(&payload(1), &s);
    let err = accept_trap_catalogue(&v1, &keys, now(), "notaio-system", "deployment", &mut floor)
        .unwrap_err();
    assert_eq!(err, BundleError::Downgrade { got: 1, min: 2 });

    let err =
        accept_trap_catalogue(&v2, &keys, now(), "notaio-system", "other", &mut floor).unwrap_err();
    assert!(matches!(err, BundleError::WrongSubject { .. }), "{err}");

    // A replay from an older incarnation, issued no later than the one held.
    let old = TrapCatalogueBundlePayload::new(
        meta(9, now() - SignedDuration::from_mins(1)),
        content_with("uid-t0"),
    )
    .unwrap();
    let old = sign(&old, &s);
    let err = accept_trap_catalogue(
        &old,
        &keys,
        now(),
        "notaio-system",
        "deployment",
        &mut floor,
    )
    .unwrap_err();
    assert!(matches!(err, BundleError::StaleIncarnation { .. }), "{err}");
    assert_eq!(
        floor
            .get("notaio-system", "traps/deployment")
            .unwrap()
            .version,
        2
    );
}

/// The catalogue is under the same requirement as every bundle (ADR-0030, release N+1): the
/// defaults refuse an envelope with one half, whichever half it is.
#[test]
#[allow(deprecated)] // an Ed25519-only envelope is the point
fn the_default_refuses_a_catalogue_with_one_half_of_the_hybrid() {
    let ed = signer();
    let keys = trusted(&ed);
    assert_eq!(opts().signatures, SignatureRequirement::Hybrid);
    assert!(verify_trap_catalogue_bundle(&sign(&payload(1), &ed), &keys, &opts()).is_ok());

    let ed_only = sign_trap_catalogue_bundle(&payload(1), &ed).unwrap();
    let err = verify_trap_catalogue_bundle(&ed_only, &keys, &opts()).unwrap_err();
    assert!(matches!(err, BundleError::HybridIncomplete { .. }), "{err}");

    let ml_only = sign_trap_catalogue_bundle_with(&payload(1), &[&ml_signer()]).unwrap();
    let err = verify_trap_catalogue_bundle(&ml_only, &keys, &opts()).unwrap_err();
    assert!(matches!(err, BundleError::HybridIncomplete { .. }), "{err}");
}

/// A consumer that trusts the Ed25519 key alone cannot accept a catalogue, hybrid or not.
#[test]
fn a_consumer_without_the_ml_dsa_key_refuses_the_catalogue() {
    let ed = signer();
    let mut ed_keys = TrustedKeys::new();
    ed_keys
        .insert("test-key", ed.verifying_key_bytes())
        .unwrap();
    let err = verify_trap_catalogue_bundle(&sign(&payload(1), &ed), &ed_keys, &opts()).unwrap_err();
    assert!(matches!(err, BundleError::HybridIncomplete { .. }), "{err}");
}

/// The floor's entry point uses the defaults: an Ed25519-only catalogue is refused and the floor
/// is not touched.
#[test]
#[allow(deprecated)] // an Ed25519-only envelope is the point
fn accept_refuses_an_ed25519_only_catalogue_and_keeps_the_floor() {
    let ed = signer();
    let keys = trusted(&ed);
    let mut floor = MemoryFloor::default();
    let ed_only = sign_trap_catalogue_bundle(&payload(3), &ed).unwrap();
    let err = accept_trap_catalogue(
        &ed_only,
        &keys,
        now(),
        "notaio-system",
        "deployment",
        &mut floor,
    )
    .unwrap_err();
    assert!(matches!(err, BundleError::HybridIncomplete { .. }), "{err}");
    assert!(floor.get("notaio-system", "traps/deployment").is_none());
}

/// `Any` is still there for a rollback, asked for by name (ADR-0030).
#[test]
#[allow(deprecated)] // an Ed25519-only envelope is the point
fn any_takes_an_ed25519_only_catalogue_when_asked_by_name() {
    let ed = signer();
    let ed_only = sign_trap_catalogue_bundle(&payload(1), &ed).unwrap();
    let any = opts().with_signatures(SignatureRequirement::Any);
    assert!(verify_trap_catalogue_bundle(&ed_only, &trusted(&ed), &any).is_ok());
}

/// `accept_trap_catalogue_with` is the floor's rollback path, as `accept_with` and
/// `accept_audience_with` are (ADR-0030): the defaults refuse an Ed25519-only catalogue and leave
/// the floor alone; `Any`, asked for by name, takes it and records the floor.
#[test]
#[allow(deprecated)] // an Ed25519-only envelope is the point
fn accept_with_takes_an_ed25519_only_catalogue_only_under_any() {
    let ed = signer();
    let keys = trusted(&ed);
    let ed_only = sign_trap_catalogue_bundle(&payload(2), &ed).unwrap();

    let mut floor = MemoryFloor::default();
    let err = accept_trap_catalogue_with(
        &ed_only,
        &keys,
        &opts(),
        "notaio-system",
        "deployment",
        &mut floor,
    )
    .unwrap_err();
    assert!(matches!(err, BundleError::HybridIncomplete { .. }), "{err}");
    assert!(floor.get("notaio-system", "traps/deployment").is_none());

    let any = opts().with_signatures(SignatureRequirement::Any);
    let got = accept_trap_catalogue_with(
        &ed_only,
        &keys,
        &any,
        "notaio-system",
        "deployment",
        &mut floor,
    )
    .unwrap();
    assert_eq!(got.meta.version, 2);
    assert_eq!(
        floor
            .get("notaio-system", "traps/deployment")
            .unwrap()
            .version,
        2
    );
}

/// A hybrid catalogue is accepted under either requirement.
#[test]
fn accept_with_takes_a_hybrid_catalogue_under_hybrid_and_any() {
    let ed = signer();
    let keys = trusted(&ed);
    let hybrid = sign(&payload(1), &ed);
    for requirement in [SignatureRequirement::Hybrid, SignatureRequirement::Any] {
        let mut floor = MemoryFloor::default();
        let got = accept_trap_catalogue_with(
            &hybrid,
            &keys,
            &opts().with_signatures(requirement),
            "notaio-system",
            "deployment",
            &mut floor,
        )
        .unwrap();
        assert_eq!(got.meta.version, 1, "{requirement:?}");
        assert!(floor.get("notaio-system", "traps/deployment").is_some());
    }
}

#[test]
fn a_catalogue_above_max_safe_or_with_an_inverted_window_is_refused() {
    // The same bounds on `meta` as a policy bundle's (ADR-0038, decision 7).
    let s = signer();
    let max = sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
    let high =
        TrapCatalogueBundlePayload::new(meta(max + 1, now()), content_with("uid-t1")).unwrap();
    let err = verify_trap_catalogue_bundle(&sign(&high, &s), &trusted(&s), &opts()).unwrap_err();
    assert!(
        matches!(err, BundleError::VersionOutOfRange { .. }),
        "{err}"
    );

    let inverted = BundleMeta {
        version: 1,
        issued_at: now() + SignedDuration::from_secs(50),
        not_after: now() + SignedDuration::from_secs(10),
    };
    let p = TrapCatalogueBundlePayload::new(inverted, content_with("uid-t1")).unwrap();
    let err = verify_trap_catalogue_bundle(&sign(&p, &s), &trusted(&s), &opts()).unwrap_err();
    assert!(matches!(err, BundleError::InvertedWindow { .. }), "{err}");
}

/// The envelope bounds hold for the catalogue too (ADR-0044).
#[test]
fn a_catalogue_envelope_over_the_bounds_is_refused() {
    let s = signer();
    let mut env = sign(&payload(1), &s);
    let extra = env.signatures[1].clone();
    env.signatures
        .extend(std::iter::repeat_n(extra, MAX_SIGNATURES - 1));
    assert!(matches!(
        verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()),
        Err(BundleError::TooManySignatures { .. })
    ));
    env.signatures.truncate(MAX_SIGNATURES);
    verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()).unwrap();
    env.payload.push_str(&"A".repeat(MAX_ENVELOPE_BYTES));
    assert!(matches!(
        verify_trap_catalogue_bundle(&env, &trusted(&s), &opts()),
        Err(BundleError::EnvelopeTooLarge { .. })
    ));
}
