#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The signed audience bundle (ADR-0020, decision 9): its own payload type and schema, canonical
//! bytes pinned by a golden digest, and never interchangeable with a policy bundle.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as STANDARD_SIG;
use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::floor::{MemoryFloor, VersionFloor};
use sandboxpolicy_bundle::*;
use sandboxpolicy_types::{
    AudienceCredential, AudienceDefinition, AudienceRole, AudienceTraps, Backend, Budgets,
    CredentialFormat, CredentialSource, EndpointRule, Lease, Placement, SecretRef, TrapsBody,
};

fn definition() -> AudienceDefinition {
    AudienceDefinition {
        role: Default::default(),
        credential: AudienceCredential {
            backend: Backend::Secret,
            placement: Placement::Gateway,
            format: CredentialFormat::Basic,
            source: Some(CredentialSource::SecretRef(SecretRef {
                name: "af-team-a-svc".into(),
                token_key: "token".into(),
                username_key: Some("username".into()),
            })),
            header: None,
            extra_headers: vec![],
            refresh: None,
        },
        endpoints: vec!["artifactory.example.com:443".into()],
        rules: vec![EndpointRule {
            method: "GET".into(),
            path: "/artifactory/api/docker/app-team-a-docker/v2/**".into(),
        }],
        max_ttl_seconds: 3600,
        ca_ref: None,
        key_exchange: Default::default(),
    }
}

fn content() -> AudienceBundleContent {
    AudienceBundleContent {
        audience: AudienceRef {
            namespace: "team-a".into(),
            name: "artifactory".into(),
            uid: "uid-a1".into(),
        },
        definition: definition(),
    }
}

fn now() -> Timestamp {
    "2026-11-20T12:00:00Z".parse().unwrap()
}

fn meta(version: u64, issued_at: Timestamp) -> BundleMeta {
    BundleMeta {
        version,
        issued_at,
        not_after: issued_at + SignedDuration::from_mins(15),
    }
}

fn payload(version: u64) -> AudienceBundlePayload {
    AudienceBundlePayload::new(meta(version, now()), content()).unwrap()
}

/// These tests are about everything but the signature requirement, so they sign with one Ed25519
/// key and ask for `Any` by name; `tests/hybrid.rs` covers the requirement and its default.
fn any_at(now: Timestamp) -> VerifyOptions {
    VerifyOptions::at(now).with_signatures(SignatureRequirement::Any)
}

fn signer() -> Ed25519Signer {
    Ed25519Signer::from_seed("test-key", [7u8; 32])
}

fn trusted(s: &Ed25519Signer) -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert("test-key", s.verifying_key_bytes()).unwrap();
    k
}

fn policy_payload() -> BundlePayload {
    BundlePayload::new(
        meta(1, now()),
        BundleContent {
            policy: PolicyRef {
                namespace: "team-a".into(),
                name: "artifactory".into(),
                uid: "uid-p1".into(),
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

#[test]
fn audience_bundle_round_trips() {
    let s = signer();
    let env = sign_audience_bundle_with(&payload(2), &[&s]).unwrap();
    assert_eq!(env.payload_type, AUDIENCE_PAYLOAD_TYPE);
    let out = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap();
    assert_eq!(out.meta.version, 2);
    assert_eq!(out.content.definition, definition());
    assert_eq!(out.schema, AUDIENCE_SCHEMA);
}

#[test]
fn payload_type_and_schema_are_the_adrs() {
    assert_eq!(
        AUDIENCE_PAYLOAD_TYPE,
        "application/vnd.firestoned.sandboxaudience.bundle.v1+json"
    );
    assert_eq!(AUDIENCE_SCHEMA, "sandbox.firestoned.io/audience-bundle/v1");
    assert_ne!(AUDIENCE_PAYLOAD_TYPE, PAYLOAD_TYPE);
}

/// The canonical bytes are a contract with every consumer (ADR-0005). A change here is a schema
/// change: bump `AUDIENCE_SCHEMA` and amend ADR-0020.
#[test]
fn canonical_bytes_are_pinned() {
    let bytes = String::from_utf8(content().canonical_bytes().unwrap()).unwrap();
    assert_eq!(
        bytes,
        r#"{"audience":{"name":"artifactory","namespace":"team-a","uid":"uid-a1"},"definition":{"credential":{"backend":"secret","extraHeaders":[],"format":"basic","placement":"gateway","source":{"secretRef":{"name":"af-team-a-svc","tokenKey":"token","usernameKey":"username"}}},"endpoints":["artifactory.example.com:443"],"maxTtlSeconds":3600,"rules":[{"method":"GET","path":"/artifactory/api/docker/app-team-a-docker/v2/**"}]}}"#
    );
    assert_eq!(
        content().digest().unwrap(),
        "sha256:c7ac3812e5fcf0a9e9b6872e883f02cc2f1467439cb04fb14f0f86dd5ce9e9c0"
    );
}

#[test]
fn a_policy_bundle_never_verifies_as_an_audience_bundle() {
    let s = signer();
    let env = sign_bundle_with(&policy_payload(), &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::PayloadType(_)), "{err}");
}

#[test]
fn an_audience_bundle_never_verifies_as_a_policy_bundle() {
    let s = signer();
    let env = sign_audience_bundle_with(&payload(1), &[&s]).unwrap();
    let err = verify_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::PayloadType(_)), "{err}");
}

/// Relabelling the envelope does not help: DSSE signs the payload type, so the signature fails.
#[test]
fn a_relabelled_envelope_has_no_valid_signature() {
    let s = signer();
    let mut env = sign_bundle_with(&policy_payload(), &[&s]).unwrap();
    env.payload_type = AUDIENCE_PAYLOAD_TYPE.to_string();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert_eq!(err, BundleError::NoValidSignature);
}

#[test]
fn tampered_definition_is_rejected() {
    let s = signer();
    let mut p = payload(1);
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    p.content.definition.endpoints = vec!["elsewhere.example.com:443".into()];
    let forged = audience_envelope(
        &serde_json::to_vec(&p).unwrap(),
        "test-key",
        &STANDARD_SIG.decode(&env.signatures[0].sig).unwrap(),
    );
    let err = verify_audience_bundle(&forged, &trusted(&s), &any_at(now())).unwrap_err();
    assert_eq!(err, BundleError::NoValidSignature);
}

#[test]
fn a_digest_that_does_not_match_the_content_is_rejected() {
    let s = signer();
    let mut p = payload(1);
    p.content_digest = "sha256:00".into();
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert_eq!(err, BundleError::DigestMismatch);
}

#[test]
fn a_wrong_schema_is_rejected() {
    let s = signer();
    let mut p = payload(1);
    p.schema = SCHEMA.to_string();
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::Schema(_)), "{err}");
}

fn registry_content() -> AudienceBundleContent {
    let mut c = content();
    c.definition.role = AudienceRole::Registry;
    c.definition.rules = vec![EndpointRule {
        method: "GET".into(),
        path: "/v2/**".into(),
    }];
    c
}

/// ADR-0022 decision 1: `role` is left out for `api`, so no existing digest moves.
#[test]
fn an_api_definition_serialises_no_role() {
    let bytes = String::from_utf8(content().canonical_bytes().unwrap()).unwrap();
    assert!(!bytes.contains("role"), "{bytes}");
    let back: AudienceDefinition = serde_json::from_str(r#"{"credential":{"backend":"none","placement":"gateway"},"endpoints":[],"maxTtlSeconds":1}"#).unwrap();
    assert_eq!(back.role, AudienceRole::Api);
}

#[test]
fn a_registry_definition_is_signed_as_v2_and_round_trips() {
    let s = signer();
    let p = AudienceBundlePayload::new(meta(2, now()), registry_content()).unwrap();
    assert_eq!(p.schema, AUDIENCE_SCHEMA_V2);
    assert_eq!(
        AUDIENCE_SCHEMA_V2,
        "sandbox.firestoned.io/audience-bundle/v2"
    );
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let out = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap();
    assert_eq!(out.content.definition.role, AudienceRole::Registry);
    assert!(String::from_utf8(out.content.canonical_bytes().unwrap())
        .unwrap()
        .contains(r#""role":"registry""#));
}

#[test]
fn an_api_definition_stays_v1() {
    assert_eq!(payload(1).schema, AUDIENCE_SCHEMA);
}

/// ADR-0022 decision 3: the schema and the role must agree, both ways.
#[test]
fn a_v1_payload_carrying_a_role_is_rejected() {
    let s = signer();
    let mut p = AudienceBundlePayload::new(meta(1, now()), registry_content()).unwrap();
    p.schema = AUDIENCE_SCHEMA.to_string();
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::Schema(_)), "{err}");
}

#[test]
fn a_v2_payload_that_is_not_a_registry_is_rejected() {
    let s = signer();
    let mut p = payload(1);
    p.schema = AUDIENCE_SCHEMA_V2.to_string();
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::Schema(_)), "{err}");
}

#[test]
fn an_expired_audience_bundle_is_rejected() {
    let s = signer();
    let env = sign_audience_bundle_with(&payload(1), &[&s]).unwrap();
    let later = now() + SignedDuration::from_hours(1);
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(later)).unwrap_err();
    assert!(matches!(err, BundleError::Expired(_)), "{err}");
}

#[test]
fn split_signing_produces_the_same_envelope() {
    let s = signer();
    let p = payload(4);
    let input = audience_signing_input(&p).unwrap();
    let sig = s.sign(&input.message).unwrap();
    let split = audience_envelope(&input.payload, s.key_id(), &sig);
    assert_eq!(split, sign_audience_bundle_with(&p, &[&s]).unwrap());
}

/// The floor is per audience namespace and name (ADR-0008), and an audience never shares a floor
/// entry with a policy of the same namespace and name, even in one store.
#[test]
fn the_floor_refuses_an_older_audience_bundle_and_is_apart_from_policies() {
    let s = signer();
    let keys = trusted(&s);
    let mut floor = MemoryFloor::default();

    let v2 = sign_audience_bundle_with(&payload(2), &[&s]).unwrap();
    floor::accept_audience_with(
        &v2,
        &keys,
        &any_at(now()),
        "team-a",
        "artifactory",
        &mut floor,
    )
    .unwrap();

    let v1 = sign_audience_bundle_with(&payload(1), &[&s]).unwrap();
    let err = floor::accept_audience_with(
        &v1,
        &keys,
        &any_at(now()),
        "team-a",
        "artifactory",
        &mut floor,
    )
    .unwrap_err();
    assert_eq!(err, BundleError::Downgrade { got: 1, min: 2 });

    // A policy named like the audience starts from its own floor.
    let policy = sign_bundle_with(&policy_payload(), &[&s]).unwrap();
    floor::accept_with(
        &policy,
        &keys,
        &any_at(now()),
        "team-a",
        "artifactory",
        &mut floor,
    )
    .unwrap();
}

#[test]
fn a_recreated_audience_restarts_its_floor() {
    let s = signer();
    let keys = trusted(&s);
    let mut floor = MemoryFloor::default();
    let v5 = sign_audience_bundle_with(&payload(5), &[&s]).unwrap();
    floor::accept_audience_with(
        &v5,
        &keys,
        &any_at(now()),
        "team-a",
        "artifactory",
        &mut floor,
    )
    .unwrap();

    let mut c = content();
    c.audience.uid = "uid-a2".into();
    let later = now() + SignedDuration::from_mins(1);
    let recreated = AudienceBundlePayload::new(meta(1, later), c).unwrap();
    let env = sign_audience_bundle_with(&recreated, &[&s]).unwrap();
    floor::accept_audience_with(
        &env,
        &keys,
        &any_at(later),
        "team-a",
        "artifactory",
        &mut floor,
    )
    .unwrap();

    // The old incarnation is now a replay.
    let err = floor::accept_audience_with(
        &v5,
        &keys,
        &any_at(later),
        "team-a",
        "artifactory",
        &mut floor,
    )
    .unwrap_err();
    assert!(matches!(err, BundleError::StaleIncarnation { .. }), "{err}");
}

#[test]
fn another_audiences_bundle_is_refused_and_never_touches_the_floor() {
    // ADR-0008, decision 7, for audiences: the consumer asked for team-a/nexus.
    let s = signer();
    let keys = trusted(&s);
    let mut floor = MemoryFloor::default();
    let env = sign_audience_bundle_with(&payload(2), &[&s]).unwrap();
    let err =
        floor::accept_audience_with(&env, &keys, &any_at(now()), "team-a", "nexus", &mut floor)
            .unwrap_err();
    assert_eq!(
        err,
        BundleError::WrongSubject {
            expected: "team-a/nexus".into(),
            got: "team-a/artifactory".into(),
        }
    );
    assert!(floor
        .get("team-a", &floor::audience_floor_name("nexus"))
        .is_none());
    assert!(floor
        .get("team-a", &floor::audience_floor_name("artifactory"))
        .is_none());
}

#[test]
fn an_audience_bundle_signed_to_outlive_the_maximum_lifetime_is_rejected() {
    let s = signer();
    let max = SignedDuration::from_secs(MAX_BUNDLE_LIFETIME_SECONDS);
    let p = AudienceBundlePayload::new(
        BundleMeta {
            version: 1,
            issued_at: now(),
            not_after: now() + max + SignedDuration::from_secs(1),
        },
        content(),
    )
    .unwrap();
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(
        matches!(err, BundleError::LifetimeTooLong { .. }),
        "{err:?}"
    );
}

// ADR-0027: the CA digest is signed beside the content, outside its digest and its schema.

const CA_SHA256: &str = "3b7e72edbcf8ec2b7b3c2f1c4a0f4e3c1a1e6f2d9c8b7a6f5e4d3c2b1a0f9e8d";

fn ca_content() -> AudienceBundleContent {
    let mut c = content();
    c.definition.ca_ref = Some(sandboxpolicy_types::ConfigMapKeyRef {
        name: "artifactory-ca".into(),
        key: "ca.pem".into(),
    });
    c
}

fn sign_and_verify(p: &AudienceBundlePayload) -> Result<AudienceBundlePayload, BundleError> {
    let s = signer();
    let env = sign_audience_bundle_with(p, &[&s]).unwrap();
    verify_audience_bundle(&env, &trusted(&s), &any_at(now()))
}

/// DSSE pre-authentication encoding, written out so a test can sign bytes no payload type
/// serialises to.
fn pae(payload_type: &str, body: &[u8]) -> Vec<u8> {
    let mut m = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        body.len()
    )
    .into_bytes();
    m.extend_from_slice(body);
    m
}

#[test]
fn a_pinned_ca_is_signed_and_verified_under_the_same_schema() {
    let p = AudienceBundlePayload::new(meta(2, now()), ca_content())
        .unwrap()
        .with_ca_sha256(Some(CA_SHA256.into()));
    let out = sign_and_verify(&p).unwrap();
    assert_eq!(out.ca_sha256.as_deref(), Some(CA_SHA256));
    assert_eq!(out.schema, AUDIENCE_SCHEMA, "no new schema for a pinned CA");
}

#[test]
fn the_ca_digest_does_not_move_the_content_digest() {
    let unpinned = AudienceBundlePayload::new(meta(2, now()), ca_content()).unwrap();
    let pinned = unpinned.clone().with_ca_sha256(Some(CA_SHA256.into()));
    assert_eq!(unpinned.content_digest, pinned.content_digest);
    assert_eq!(unpinned.schema, pinned.schema);
}

#[test]
fn an_unpinned_ca_is_accepted_as_not_attested() {
    let p = AudienceBundlePayload::new(meta(2, now()), ca_content()).unwrap();
    let out = sign_and_verify(&p).unwrap();
    assert!(out.content.definition.ca_ref.is_some());
    assert_eq!(out.ca_sha256, None);
}

#[test]
fn an_unpinned_payload_serialises_without_the_field() {
    let p = AudienceBundlePayload::new(meta(2, now()), ca_content()).unwrap();
    let json = serde_json::to_value(&p).unwrap();
    assert!(
        json.get("caSha256").is_none(),
        "byte for byte as before ADR-0027"
    );
}

#[test]
fn a_malformed_ca_digest_is_refused() {
    for bad in [
        CA_SHA256.to_uppercase(),
        CA_SHA256[1..].to_string(),
        format!("{CA_SHA256}0"),
        format!("sha256:{CA_SHA256}"),
        String::new(),
    ] {
        let p = AudienceBundlePayload::new(meta(2, now()), ca_content())
            .unwrap()
            .with_ca_sha256(Some(bad.clone()));
        assert!(
            matches!(sign_and_verify(&p), Err(BundleError::Malformed(_))),
            "{bad:?} must be refused"
        );
        assert!(ca_sha256_problem(&bad).is_some());
    }
    assert_eq!(ca_sha256_problem(CA_SHA256), None);
}

#[test]
fn a_ca_digest_without_a_ca_reference_is_refused() {
    let p = payload(2).with_ca_sha256(Some(CA_SHA256.into()));
    assert!(matches!(
        sign_and_verify(&p),
        Err(BundleError::Malformed(_))
    ));
}

/// The forward rule (ADR-0027, decision 7): a signed top-level field this crate does not know is
/// ignored, and the content digest still verifies.
#[test]
fn an_unknown_top_level_field_is_ignored() {
    let s = signer();
    let mut json = serde_json::to_value(payload(2)).unwrap();
    json["futureFact"] = serde_json::json!("anything");
    let body = serde_json::to_vec(&json).unwrap();
    let sig = s.sign(&pae(AUDIENCE_PAYLOAD_TYPE, &body)).unwrap();
    let env = audience_envelope(&body, s.key_id(), &sig);
    let out = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap();
    assert_eq!(out.content, content());
}

// ADR-0029: the tripwire body mark is signed beside the content, outside its digest and its schema.

fn skip_payload() -> AudienceBundlePayload {
    payload(2).with_traps(AudienceTraps::SKIP_BODY)
}

#[test]
fn a_skip_mark_is_signed_and_round_trips_through_verify() {
    let out = sign_and_verify(&skip_payload()).unwrap();
    assert_eq!(out.traps, AudienceTraps::SKIP_BODY);
    assert!(out.traps.skips_body());
    assert_eq!(out.schema, AUDIENCE_SCHEMA, "no new schema for the mark");
}

#[test]
fn the_skip_mark_does_not_move_the_content_digest() {
    let plain = payload(2);
    let marked = skip_payload();
    assert_eq!(plain.content_digest, marked.content_digest);
    assert_eq!(plain.schema, marked.schema);
}

#[test]
fn the_skip_mark_is_signed_as_traps_body_skip() {
    let json = serde_json::to_value(skip_payload()).unwrap();
    assert_eq!(json["traps"], serde_json::json!({ "body": "skip" }));
}

#[test]
fn a_match_payload_serialises_without_the_field() {
    let p = payload(2).with_traps(AudienceTraps::default());
    let json = serde_json::to_value(&p).unwrap();
    assert!(
        json.get("traps").is_none(),
        "byte for byte as before ADR-0029"
    );
}

#[test]
fn a_bundle_without_the_field_reads_as_match() {
    let out = sign_and_verify(&payload(2)).unwrap();
    assert_eq!(out.traps.body, TrapsBody::Match);
    assert!(!out.traps.skips_body());
}

#[test]
fn an_explicit_match_mark_is_accepted_as_match() {
    let s = signer();
    let mut json = serde_json::to_value(payload(2)).unwrap();
    json["traps"] = serde_json::json!({ "body": "match" });
    let body = serde_json::to_vec(&json).unwrap();
    let sig = s.sign(&pae(AUDIENCE_PAYLOAD_TYPE, &body)).unwrap();
    let env = audience_envelope(&body, s.key_id(), &sig);
    let out = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap();
    assert_eq!(out.traps.body, TrapsBody::Match);
}

/// Acceptance of issue #141: a tampered mark fails verification, whichever way it is flipped.
#[test]
fn a_tampered_mark_fails_verification() {
    let s = signer();
    for (signed, forged) in [(payload(2), skip_payload()), (skip_payload(), payload(2))] {
        let env = sign_audience_bundle_with(&signed, &[&s]).unwrap();
        let forged = audience_envelope(
            &serde_json::to_vec(&forged).unwrap(),
            "test-key",
            &STANDARD_SIG.decode(&env.signatures[0].sig).unwrap(),
        );
        let err = verify_audience_bundle(&forged, &trusted(&s), &any_at(now())).unwrap_err();
        assert_eq!(err, BundleError::NoValidSignature);
    }
}

#[test]
fn a_skip_mark_on_a_registry_is_refused() {
    let p = AudienceBundlePayload::new(meta(2, now()), registry_content())
        .unwrap()
        .with_traps(AudienceTraps::SKIP_BODY);
    assert!(matches!(
        sign_and_verify(&p),
        Err(BundleError::Malformed(_))
    ));
}

#[test]
fn an_unknown_mark_is_refused_as_malformed() {
    let s = signer();
    let mut json = serde_json::to_value(payload(2)).unwrap();
    json["traps"] = serde_json::json!({ "body": "sometimes" });
    let body = serde_json::to_vec(&json).unwrap();
    let sig = s.sign(&pae(AUDIENCE_PAYLOAD_TYPE, &body)).unwrap();
    let env = audience_envelope(&body, s.key_id(), &sig);
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::Malformed(_)), "{err}");
}

#[test]
fn an_audience_bundle_above_max_safe_or_with_an_inverted_window_is_rejected() {
    // The same bounds on `meta` as a policy bundle's (ADR-0038, decision 7).
    let s = signer();
    let max = sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
    let high = AudienceBundlePayload::new(meta(max + 1, now()), content()).unwrap();
    let env = sign_audience_bundle_with(&high, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(
        matches!(err, BundleError::VersionOutOfRange { .. }),
        "{err}"
    );

    let inverted = BundleMeta {
        version: 1,
        issued_at: now() + SignedDuration::from_secs(50),
        not_after: now() + SignedDuration::from_secs(10),
    };
    let p = AudienceBundlePayload::new(inverted, content()).unwrap();
    let env = sign_audience_bundle_with(&p, &[&s]).unwrap();
    let err = verify_audience_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert!(matches!(err, BundleError::InvertedWindow { .. }), "{err}");
}

// ADR-0053: the content digest is taken over the content exactly as signed, and the content holds
// only what its schema models, as for a policy bundle (ADR-0026, decision 8).

/// `json`, an audience payload, signed exactly as it stands: what a misbehaving signer could
/// produce.
fn sign_json(json: &serde_json::Value) -> Envelope {
    let s = signer();
    let body = serde_json::to_vec(json).unwrap();
    let sig = s.sign(&pae(AUDIENCE_PAYLOAD_TYPE, &body)).unwrap();
    audience_envelope(&body, s.key_id(), &sig)
}

fn digest_of(v: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};
    let bytes = sandboxpolicy_bundle::jcs::canonicalize(v).unwrap();
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn verify_json(json: &serde_json::Value) -> Result<AudienceBundlePayload, BundleError> {
    verify_audience_bundle(&sign_json(json), &trusted(&signer()), &any_at(now()))
}

#[test]
fn a_member_the_schema_does_not_model_is_refused() {
    // The digest the types give, which a verifier that re-serialised the content would match.
    let mut json = serde_json::to_value(payload(2)).unwrap();
    json["content"]["definition"]["upstreamOverride"] = serde_json::json!("bar.foo.io:443");
    assert_eq!(
        verify_json(&json).unwrap_err(),
        BundleError::DigestMismatch,
        "the digest of the content as signed differs"
    );
    // Digested with the member: the digest matches, the content still is not what v1 models.
    json["contentDigest"] = serde_json::json!(digest_of(&json["content"]));
    assert!(matches!(
        verify_json(&json).unwrap_err(),
        BundleError::Malformed(_)
    ));
}

#[test]
fn a_member_written_null_is_refused() {
    let mut json = serde_json::to_value(payload(2)).unwrap();
    json["content"]["definition"]["caRef"] = serde_json::Value::Null;
    assert_eq!(verify_json(&json).unwrap_err(), BundleError::DigestMismatch);
    json["contentDigest"] = serde_json::json!(digest_of(&json["content"]));
    assert!(matches!(
        verify_json(&json).unwrap_err(),
        BundleError::Malformed(_)
    ));
}

#[test]
fn content_signed_by_notaio_still_verifies_byte_for_byte() {
    // Every bundle notaio signs serialises its content from the types, so the stricter check
    // refuses none of them: the plain, CA, registry, hybrid-only and skip-mark shapes.
    for p in [
        payload(2),
        AudienceBundlePayload::new(meta(2, now()), ca_content())
            .unwrap()
            .with_ca_sha256(Some("a".repeat(64))),
        AudienceBundlePayload::new(meta(2, now()), registry_content()).unwrap(),
        skip_payload(),
    ] {
        sign_and_verify(&p).unwrap();
        verify_json(&serde_json::to_value(&p).unwrap()).unwrap();
    }
}
