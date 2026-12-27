#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Hybrid signatures (ADR-0030): an envelope signed by Ed25519 and ML-DSA-65, verified under
//! `SignatureRequirement::Any` (what every consumer did before) and `Hybrid` (both halves
//! required). Either half removed, forged or untrusted must fail `Hybrid`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::*;
use sandboxpolicy_types::{
    AudienceCredential, AudienceDefinition, Backend, Budgets, CredentialFormat, Lease, Placement,
};

const ED_ID: &str = "notaio:v1";
const ML_ID: &str = "notaio-mldsa:v1";

fn now() -> Timestamp {
    "2026-12-03T12:00:00Z".parse().unwrap()
}

fn meta() -> BundleMeta {
    BundleMeta {
        version: 3,
        issued_at: now(),
        not_after: now() + SignedDuration::from_mins(15),
    }
}

fn payload() -> BundlePayload {
    let content = BundleContent {
        policy: PolicyRef {
            namespace: "team-a".into(),
            name: "p".into(),
            uid: "uid-1".into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: "sha256:abc".into(),
        },
        knobs: Default::default(),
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
        subjects: Subjects { groups: vec![] },
        includes: vec![],
        resources: None,
        sources: None,
    };
    BundlePayload::new(meta(), content).unwrap()
}

fn ed() -> Ed25519Signer {
    Ed25519Signer::from_seed(ED_ID, [7u8; 32])
}

fn ml() -> MlDsa65Signer {
    MlDsa65Signer::from_seed(ML_ID, [9u8; 32])
}

fn keys(ed_trusted: bool, ml_trusted: bool) -> TrustedKeys {
    let mut k = TrustedKeys::new();
    if ed_trusted {
        k.insert(ED_ID, ed().verifying_key_bytes()).unwrap();
    }
    if ml_trusted {
        k.insert_ml_dsa_65(ML_ID, &ml().verifying_key_bytes())
            .unwrap();
    }
    k
}

fn opts(req: SignatureRequirement) -> VerifyOptions {
    let mut o = VerifyOptions::at(now());
    o.signatures = req;
    o
}

fn hybrid() -> Envelope {
    sign_bundle_with(&payload(), &[&ed(), &ml()]).unwrap()
}

fn incomplete(missing: SignatureAlgorithm) -> BundleError {
    BundleError::HybridIncomplete {
        missing: missing.as_str().to_string(),
    }
}

#[test]
fn verify_options_default_to_hybrid() {
    assert_eq!(
        VerifyOptions::at(now()).signatures,
        SignatureRequirement::Hybrid
    );
    assert_eq!(
        SignatureRequirement::default(),
        SignatureRequirement::Hybrid
    );
}

/// Release N+1 (ADR-0030, decision 7, step 4): a consumer that sets nothing refuses the bundle a
/// quantum attacker could forge from the Ed25519 public key.
#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn the_default_refuses_an_ed25519_only_envelope() {
    let env = sign_bundle(&payload(), &ed()).unwrap();
    let err = verify_bundle(&env, &keys(true, true), &VerifyOptions::at(now())).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
}

#[test]
fn the_default_accepts_a_hybrid_envelope() {
    verify_bundle(&hybrid(), &keys(true, true), &VerifyOptions::at(now())).unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn any_is_asked_for_by_name() {
    let env = sign_bundle(&payload(), &ed()).unwrap();
    let opts = VerifyOptions::at(now()).with_signatures(SignatureRequirement::Any);
    assert!(opts.signatures.is_any());
    verify_bundle(&env, &keys(true, true), &opts).unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn accept_refuses_an_ed25519_only_envelope_by_default() {
    let env = sign_bundle(&payload(), &ed()).unwrap();
    let mut floor = floor::MemoryFloor::default();
    let (ns, name) = (
        payload().content.policy.namespace,
        payload().content.policy.name,
    );
    let err = floor::accept(&env, &keys(true, true), now(), &ns, &name, &mut floor).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
    assert_eq!(
        floor::VersionFloor::get(&floor, &ns, &name),
        None,
        "a refused bundle never moves the floor"
    );
    floor::accept(&hybrid(), &keys(true, true), now(), &ns, &name, &mut floor).unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn accept_with_any_takes_an_ed25519_only_envelope() {
    let env = sign_bundle(&payload(), &ed()).unwrap();
    let mut floor = floor::MemoryFloor::default();
    let (ns, name) = (
        payload().content.policy.namespace,
        payload().content.policy.name,
    );
    let opts = VerifyOptions::at(now()).with_signatures(SignatureRequirement::Any);
    floor::accept_with(&env, &keys(true, true), &opts, &ns, &name, &mut floor).unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn accept_audience_refuses_an_ed25519_only_envelope_by_default() {
    let p = audience_payload();
    let env = sign_audience_bundle(&p, &ed()).unwrap();
    let mut floor = floor::MemoryFloor::default();
    let (ns, name) = (
        p.content.audience.namespace.clone(),
        p.content.audience.name.clone(),
    );
    let err =
        floor::accept_audience(&env, &keys(true, true), now(), &ns, &name, &mut floor).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
    let opts = VerifyOptions::at(now()).with_signatures(SignatureRequirement::Any);
    floor::accept_audience_with(&env, &keys(true, true), &opts, &ns, &name, &mut floor).unwrap();
}

#[test]
fn a_hybrid_envelope_carries_both_signatures() {
    let env = hybrid();
    let ids: Vec<&str> = env.signatures.iter().map(|s| s.keyid.as_str()).collect();
    assert_eq!(ids, [ED_ID, ML_ID]);
    let ml_sig = STANDARD.decode(&env.signatures[1].sig).unwrap();
    assert_eq!(ml_sig.len(), ML_DSA_65_SIGNATURE_LEN);
}

#[test]
fn a_hybrid_envelope_is_accepted_under_hybrid() {
    let p = verify_bundle(
        &hybrid(),
        &keys(true, true),
        &opts(SignatureRequirement::Hybrid),
    )
    .unwrap();
    assert_eq!(p.meta.version, 3);
}

/// ADR-0030, decision 7: a consumer that trusts only the Ed25519 key, as every consumer before
/// release N, accepts the hybrid envelope on its Ed25519 signature.
#[test]
fn an_old_consumer_accepts_a_hybrid_envelope_on_its_ed25519_signature() {
    verify_bundle(
        &hybrid(),
        &keys(true, false),
        &opts(SignatureRequirement::Any),
    )
    .unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn an_ml_dsa_signature_alone_verifies_under_any() {
    let env = sign_bundle(&payload(), &ml()).unwrap();
    verify_bundle(&env, &keys(false, true), &opts(SignatureRequirement::Any)).unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn hybrid_refuses_an_ed25519_only_envelope() {
    let env = sign_bundle(&payload(), &ed()).unwrap();
    let err =
        verify_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn hybrid_refuses_an_ml_dsa_only_envelope() {
    let env = sign_bundle(&payload(), &ml()).unwrap();
    let err =
        verify_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::Ed25519));
}

#[test]
fn hybrid_refuses_a_stripped_ml_dsa_signature() {
    let mut env = hybrid();
    env.signatures.retain(|s| s.keyid != ML_ID);
    let err =
        verify_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
}

fn flip_first_bit(sig: &mut Signature) {
    let mut raw = STANDARD.decode(&sig.sig).unwrap();
    raw[0] ^= 1;
    sig.sig = STANDARD.encode(raw);
}

#[test]
fn hybrid_refuses_a_forged_ml_dsa_signature() {
    let mut env = hybrid();
    flip_first_bit(&mut env.signatures[1]);
    let err =
        verify_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
}

#[test]
fn hybrid_refuses_a_forged_ed25519_signature() {
    let mut env = hybrid();
    flip_first_bit(&mut env.signatures[0]);
    let err =
        verify_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::Ed25519));
}

#[test]
fn hybrid_refuses_an_untrusted_ml_dsa_key() {
    let err = verify_bundle(
        &hybrid(),
        &keys(true, false),
        &opts(SignatureRequirement::Hybrid),
    )
    .unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
}

/// The algorithm is the trusted key's (ADR-0030, decision 4): an ML-DSA signature presented under
/// the Ed25519 key id is checked as Ed25519, and fails.
#[test]
fn a_signature_under_another_algorithms_key_id_does_not_verify() {
    let mut env = hybrid();
    env.signatures[1].keyid = ED_ID.into();
    env.signatures.remove(0);
    let err = verify_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Any)).unwrap_err();
    assert_eq!(err, BundleError::NoValidSignature);
}

#[test]
fn nothing_valid_is_no_valid_signature_under_either_requirement() {
    let env = hybrid();
    for req in [SignatureRequirement::Any, SignatureRequirement::Hybrid] {
        let err = verify_bundle(&env, &TrustedKeys::new(), &opts(req)).unwrap_err();
        assert_eq!(err, BundleError::NoValidSignature, "{req:?}");
    }
}

#[test]
fn an_ml_dsa_key_of_the_wrong_length_is_refused() {
    let mut k = TrustedKeys::new();
    let err = k.insert_ml_dsa_65(ML_ID, &[0u8; 32]).unwrap_err();
    assert!(matches!(err, BundleError::Key(_)), "{err}");
}

#[test]
fn one_key_id_is_never_trusted_twice_across_algorithms() {
    let mut k = keys(true, false);
    let err = k
        .insert_ml_dsa_65(ED_ID, &ml().verifying_key_bytes())
        .unwrap_err();
    assert!(matches!(err, BundleError::Key(_)), "{err}");
}

#[test]
fn trusted_keys_report_their_algorithm() {
    let k = keys(true, true);
    assert_eq!(k.algorithm(ED_ID), Some(SignatureAlgorithm::Ed25519));
    assert_eq!(k.algorithm(ML_ID), Some(SignatureAlgorithm::MlDsa65));
    assert_eq!(k.algorithm("other"), None);
}

#[test]
fn insert_key_dispatches_on_the_algorithm() {
    let mut k = TrustedKeys::new();
    k.insert_key(
        ED_ID,
        SignatureAlgorithm::Ed25519,
        &ed().verifying_key_bytes(),
    )
    .unwrap();
    k.insert_key(
        ML_ID,
        SignatureAlgorithm::MlDsa65,
        &ml().verifying_key_bytes(),
    )
    .unwrap();
    verify_bundle(&hybrid(), &k, &opts(SignatureRequirement::Hybrid)).unwrap();
    let err = TrustedKeys::new()
        .insert_key(ED_ID, SignatureAlgorithm::Ed25519, &[0u8; 31])
        .unwrap_err();
    assert!(matches!(err, BundleError::Key(_)), "{err}");
}

#[test]
fn algorithms_have_stable_names() {
    assert_eq!(SignatureAlgorithm::Ed25519.as_str(), "ed25519");
    assert_eq!(SignatureAlgorithm::MlDsa65.as_str(), "ml-dsa-65");
    assert_eq!(
        SignatureAlgorithm::parse("ml-dsa-65"),
        Some(SignatureAlgorithm::MlDsa65)
    );
    assert_eq!(SignatureAlgorithm::parse("ML-DSA-65"), None);
}

#[test]
fn the_ml_dsa_signer_is_deterministic_from_its_seed() {
    assert_eq!(ml().verifying_key_bytes(), ml().verifying_key_bytes());
    assert_eq!(ml().verifying_key_bytes().len(), ML_DSA_65_PUBLIC_KEY_LEN);
    let other = MlDsa65Signer::from_seed(ML_ID, [10u8; 32]);
    assert_ne!(ml().verifying_key_bytes(), other.verifying_key_bytes());
    let b64 = STANDARD.encode([9u8; 32]);
    let same = MlDsa65Signer::from_seed_b64(ML_ID, &b64).unwrap();
    assert_eq!(same.verifying_key_bytes(), ml().verifying_key_bytes());
    assert!(MlDsa65Signer::from_seed_b64(ML_ID, "c2hvcnQ=").is_err());
}

#[test]
fn split_signing_adds_a_second_signature() {
    let input = signing_input(&payload()).unwrap();
    let env = envelope(&input, ED_ID, &ed().sign(&input.message).unwrap())
        .with_signature(ML_ID, &ml().sign(&input.message).unwrap());
    assert_eq!(env, hybrid());
}

// The same requirement governs audience bundles.

fn audience_payload() -> AudienceBundlePayload {
    let content = AudienceBundleContent {
        audience: AudienceRef {
            namespace: "team-a".into(),
            name: "af".into(),
            uid: "uid-a".into(),
        },
        definition: AudienceDefinition {
            role: Default::default(),
            credential: AudienceCredential {
                backend: Backend::None,
                placement: Placement::Gateway,
                format: CredentialFormat::Bearer,
                source: None,
                header: None,
                extra_headers: vec![],
                refresh: None,
            },
            endpoints: vec!["af.example.com:443".into()],
            rules: vec![],
            max_ttl_seconds: 900,
            ca_ref: None,
            key_exchange: Default::default(),
        },
    };
    AudienceBundlePayload::new(meta(), content).unwrap()
}

#[test]
fn a_hybrid_audience_envelope_is_accepted_under_hybrid() {
    let env = sign_audience_bundle_with(&audience_payload(), &[&ed(), &ml()]).unwrap();
    verify_audience_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap();
}

#[test]
#[allow(deprecated)] // a one-signature envelope is the point
fn hybrid_refuses_an_ed25519_only_audience_envelope() {
    let env = sign_audience_bundle(&audience_payload(), &ed()).unwrap();
    let err = verify_audience_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid))
        .unwrap_err();
    assert_eq!(err, incomplete(SignatureAlgorithm::MlDsa65));
}

/// A small-order point is a valid encoding but no key: signatures under it can be made without a
/// private key, so it is never trusted, under either way of inserting it.
#[test]
fn a_small_order_ed25519_key_is_refused() {
    // The identity point: order one.
    let mut identity = [0u8; ED25519_PUBLIC_KEY_LEN];
    identity[0] = 1;
    let mut k = TrustedKeys::new();
    assert!(matches!(
        k.insert("weak", identity),
        Err(BundleError::Key(_))
    ));
    assert!(matches!(
        k.insert_key("weak", SignatureAlgorithm::Ed25519, &identity),
        Err(BundleError::Key(_))
    ));
    assert_eq!(k.ids().count(), 0);
    // A real key is still accepted.
    k.insert(ED_ID, ed().verifying_key_bytes()).unwrap();
}

#[test]
fn an_audience_envelope_with_too_many_signatures_is_refused() {
    let mut env = sign_audience_bundle_with(&audience_payload(), &[&ed(), &ml()]).unwrap();
    let extra = env.signatures[0].clone();
    env.signatures
        .extend(std::iter::repeat_n(extra, MAX_SIGNATURES - 1));
    assert!(matches!(
        verify_audience_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)),
        Err(BundleError::TooManySignatures { .. })
    ));
    env.signatures.truncate(MAX_SIGNATURES);
    verify_audience_bundle(&env, &keys(true, true), &opts(SignatureRequirement::Hybrid)).unwrap();
}
