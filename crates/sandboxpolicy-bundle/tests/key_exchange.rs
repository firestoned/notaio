#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The key exchange setting (ADR-0034): `keyExchange: hybrid-only` on a direct egress entry puts a
//! policy bundle under schema v5, and on an audience definition puts its bundle under
//! `audience-bundle/v3`. Absent, nothing changes. The schema must match the content, and an
//! unknown value is refused.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::*;
use sandboxpolicy_types::{
    AudienceCredential, AudienceDefinition, AudienceRole, Backend, Budgets, CredentialFormat,
    EgressRule, EndpointRule, KeyExchange, KnobId, Lease, Placement, Step,
};
use serde_json::{json, Value};

fn now() -> Timestamp {
    "2026-12-06T12:00:00Z".parse().unwrap()
}

fn meta(version: u64) -> BundleMeta {
    BundleMeta {
        version,
        issued_at: now(),
        not_after: now() + SignedDuration::from_hours(1),
    }
}

fn egress(endpoint: &str, key_exchange: KeyExchange) -> BundleEgress {
    EgressRule {
        endpoint: endpoint.into(),
        rules: vec![],
        key_exchange,
    }
    .into()
}

/// A policy with two direct egress entries, neither of them `hybrid-only`.
fn content() -> BundleContent {
    let mut knobs = BTreeMap::new();
    knobs.insert(KnobId::new("K4.1"), Step::R1);
    BundleContent {
        policy: PolicyRef {
            namespace: "sandboxes".into(),
            name: "agent".into(),
            uid: "uid-1".into(),
        },
        profile: ProfileRef {
            name: "standard".into(),
            digest: "sha256:abc".into(),
        },
        knobs,
        audiences: vec![],
        egress: vec![
            egress("api.foo.io:443", KeyExchange::HybridFirst),
            egress("pypi.foo.io:443", KeyExchange::HybridFirst),
        ],
        tools: vec![],
        lease: Lease {
            max_duration_seconds: 3600,
            max_concurrent: 1,
        },
        budgets: Budgets {
            max_tool_calls: 100,
            max_wall_clock_seconds: 3600,
            max_egress_bytes: 1024,
        },
        subjects: Subjects {
            groups: vec!["sre".into()],
        },
        includes: vec![],
        resources: None,
        sources: None,
    }
}

/// The same policy with its first egress entry `hybrid-only`.
fn content_hybrid_only() -> BundleContent {
    let mut c = content();
    c.egress[0].key_exchange = KeyExchange::HybridOnly;
    c
}

fn any_at(now: Timestamp) -> VerifyOptions {
    VerifyOptions::at(now).with_signatures(SignatureRequirement::Any)
}

fn signer() -> Ed25519Signer {
    Ed25519Signer::from_seed("test-key", [7u8; 32])
}

fn trusted() -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert("test-key", signer().verifying_key_bytes())
        .unwrap();
    k
}

fn sign(p: &BundlePayload) -> Envelope {
    sign_bundle_with(p, &[&signer()]).unwrap()
}

fn verify(env: &Envelope) -> Result<BundlePayload, BundleError> {
    verify_bundle(env, &trusted(), &any_at(now()))
}

/// An envelope of `payload_type` around exactly `v`, signed by the trusted key: what a misbehaving
/// signer could produce. DSSE's pre-authentication encoding, written out.
fn forge(payload_type: &str, v: &Value) -> Envelope {
    let bytes = serde_json::to_vec(v).unwrap();
    let mut message = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        bytes.len()
    )
    .into_bytes();
    message.extend_from_slice(&bytes);
    let sig = signer().sign(&message).unwrap();
    Envelope {
        payload_type: payload_type.into(),
        payload: STANDARD.encode(bytes),
        signatures: vec![Signature {
            keyid: "test-key".into(),
            sig: STANDARD.encode(sig),
        }],
    }
}

/// `v` with its `contentDigest` recomputed over its content as it stands.
fn redigest(mut v: Value) -> Value {
    use sha2::{Digest, Sha256};
    let bytes = jcs::canonicalize(&v["content"]).unwrap();
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    v["contentDigest"] = json!(format!("sha256:{hex}"));
    v
}

fn json_of<T: serde::Serialize>(p: &T) -> Value {
    serde_json::to_value(p).unwrap()
}

// Policy bundles: v4 without the setting, v5 with it.

#[test]
fn the_v5_names_are_the_ones_adr_0034_fixes() {
    assert_eq!(SCHEMA_V5, "sandbox.firestoned.io/bundle/v5");
    assert_eq!(
        PAYLOAD_TYPE_V5,
        "application/vnd.firestoned.sandboxpolicy.bundle.v5+json"
    );
    let v = SchemaVersion::V5;
    assert_eq!(v.schema(), SCHEMA_V5);
    assert_eq!(v.payload_type(), PAYLOAD_TYPE_V5);
    assert_eq!(SchemaVersion::from_schema(SCHEMA_V5), Some(v));
    assert_eq!(SchemaVersion::from_payload_type(PAYLOAD_TYPE_V5), Some(v));
    // v4 stays the default schema: every bundle that does not use the setting.
    assert_eq!(SCHEMA, SCHEMA_V4);
    assert_eq!(PAYLOAD_TYPE, PAYLOAD_TYPE_V4);
}

#[test]
fn content_without_the_setting_is_v4_byte_for_byte() {
    let c = content();
    assert_eq!(SchemaVersion::for_content(&c), SchemaVersion::V4);
    let p = BundlePayload::new(meta(1), c.clone()).unwrap();
    assert_eq!(p.schema, SCHEMA_V4);
    let bytes = String::from_utf8(c.canonical_bytes().unwrap()).unwrap();
    assert!(!bytes.contains("keyExchange"), "{bytes}");
    let env = sign(&p);
    assert_eq!(env.payload_type, PAYLOAD_TYPE_V4);
    assert_eq!(verify(&env).unwrap(), p);
}

#[test]
fn a_hybrid_only_egress_entry_makes_the_bundle_v5() {
    let c = content_hybrid_only();
    assert_eq!(SchemaVersion::for_content(&c), SchemaVersion::V5);
    let p = BundlePayload::new(meta(1), c).unwrap();
    assert_eq!(p.schema, SCHEMA_V5);
    assert_eq!(p.schema_version(), Some(SchemaVersion::V5));
    assert_eq!(signing_input(&p).unwrap().payload_type, PAYLOAD_TYPE_V5);
    let env = sign(&p);
    assert_eq!(env.payload_type, PAYLOAD_TYPE_V5);
    let out = verify(&env).unwrap();
    assert_eq!(out.content.egress[0].key_exchange, KeyExchange::HybridOnly);
    assert_eq!(out.content.egress[1].key_exchange, KeyExchange::HybridFirst);
}

#[test]
fn the_setting_is_in_the_content_digest() {
    assert_ne!(
        content().digest().unwrap(),
        content_hybrid_only().digest().unwrap()
    );
}

/// An included entry's setting counts too: the effective content decides (ADR-0034, decision 7).
#[test]
fn an_included_hybrid_only_entry_makes_the_bundle_v5() {
    let mut c = content();
    c.egress.push(BundleEgress {
        rule: EgressRule {
            endpoint: "models.foo.io:443".into(),
            rules: vec![],
            key_exchange: KeyExchange::HybridOnly,
        },
        from: Some("model-access".into()),
    });
    assert_eq!(SchemaVersion::for_content(&c), SchemaVersion::V5);
}

/// The setting under v4 is refused: a v4 consumer's types would read it, but its schema does not
/// carry it, so the schema and the content disagree.
#[test]
fn a_hybrid_only_entry_under_v4_is_refused() {
    let mut v = json_of(&BundlePayload::new(meta(1), content_hybrid_only()).unwrap());
    v["schema"] = json!(SCHEMA_V4);
    assert!(matches!(
        verify(&forge(PAYLOAD_TYPE_V4, &v)),
        Err(BundleError::Schema(s)) if s == SCHEMA_V4
    ));
}

#[test]
fn a_v5_payload_without_the_setting_is_refused() {
    let mut v = json_of(&BundlePayload::new(meta(1), content()).unwrap());
    v["schema"] = json!(SCHEMA_V5);
    assert!(matches!(
        verify(&forge(PAYLOAD_TYPE_V5, &v)),
        Err(BundleError::Schema(s)) if s == SCHEMA_V5
    ));
}

#[test]
fn a_v5_payload_under_the_v4_payload_type_is_refused() {
    let v = json_of(&BundlePayload::new(meta(1), content_hybrid_only()).unwrap());
    assert!(matches!(
        verify(&forge(PAYLOAD_TYPE_V4, &v)),
        Err(BundleError::Schema(_))
    ));
}

/// A v4 consumer, which knows no v5, refuses it by its payload type before reading anything.
#[test]
fn a_v4_payload_under_the_v5_payload_type_is_refused() {
    let v = json_of(&BundlePayload::new(meta(1), content()).unwrap());
    assert!(matches!(
        verify(&forge(PAYLOAD_TYPE_V5, &v)),
        Err(BundleError::Schema(_))
    ));
}

#[test]
fn an_unknown_value_is_malformed() {
    let mut v = json_of(&BundlePayload::new(meta(1), content_hybrid_only()).unwrap());
    v["content"]["egress"][0]["keyExchange"] = json!("classical-only");
    let v = redigest(v);
    assert!(matches!(
        verify(&forge(PAYLOAD_TYPE_V5, &v)),
        Err(BundleError::Malformed(_))
    ));
}

/// Only absent is canonical for `hybrid-first`: written out and signed, it is content the schema
/// does not model, and refused rather than read as absent.
#[test]
fn hybrid_first_written_out_is_malformed() {
    let mut v = json_of(&BundlePayload::new(meta(1), content_hybrid_only()).unwrap());
    v["content"]["egress"][1]["keyExchange"] = json!("hybrid-first");
    let v = redigest(v);
    assert!(matches!(
        verify(&forge(PAYLOAD_TYPE_V5, &v)),
        Err(BundleError::Malformed(_))
    ));
}

/// The setting is inside the signature: removing it from a signed v5 payload breaks it.
#[test]
fn stripping_the_setting_breaks_the_signature() {
    let signed = sign(&BundlePayload::new(meta(1), content_hybrid_only()).unwrap());
    let mut stripped = signed.clone();
    let mut v = json_of(&BundlePayload::new(meta(1), content()).unwrap());
    v["schema"] = json!(SCHEMA_V5);
    stripped.payload = STANDARD.encode(serde_json::to_vec(&v).unwrap());
    assert_eq!(verify(&stripped), Err(BundleError::NoValidSignature));
}

// Audience bundles: v1 or v2 without the setting, v3 with it, whatever the role.

fn definition(role: AudienceRole, key_exchange: KeyExchange) -> AudienceDefinition {
    AudienceDefinition {
        role,
        credential: AudienceCredential {
            backend: Backend::None,
            placement: Placement::Proxy,
            format: CredentialFormat::Bearer,
            source: None,
            header: None,
            extra_headers: vec![],
            refresh: None,
        },
        endpoints: vec!["registry.foo.io:443".into()],
        rules: vec![EndpointRule {
            method: "GET".into(),
            path: "/v2/**".into(),
        }],
        max_ttl_seconds: 900,
        ca_ref: None,
        key_exchange,
    }
}

fn audience(role: AudienceRole, key_exchange: KeyExchange) -> AudienceBundlePayload {
    AudienceBundlePayload::new(
        meta(1),
        AudienceBundleContent {
            audience: AudienceRef {
                namespace: "team-a".into(),
                name: "registry".into(),
                uid: "uid-a1".into(),
            },
            definition: definition(role, key_exchange),
        },
    )
    .unwrap()
}

fn sign_audience(p: &AudienceBundlePayload) -> Envelope {
    sign_audience_bundle_with(p, &[&signer()]).unwrap()
}

fn verify_audience(env: &Envelope) -> Result<AudienceBundlePayload, BundleError> {
    verify_audience_bundle(env, &trusted(), &any_at(now()))
}

/// An audience envelope around exactly `v`, signed by the trusted key.
fn forge_audience(v: &Value) -> Envelope {
    forge(AUDIENCE_PAYLOAD_TYPE, v)
}

#[test]
fn the_v3_audience_schema_is_the_one_adr_0034_fixes() {
    assert_eq!(
        AUDIENCE_SCHEMA_V3,
        "sandbox.firestoned.io/audience-bundle/v3"
    );
}

#[test]
fn an_audience_without_the_setting_keeps_its_schema() {
    assert_eq!(
        audience(AudienceRole::Api, KeyExchange::HybridFirst).schema,
        AUDIENCE_SCHEMA
    );
    assert_eq!(
        audience(AudienceRole::Registry, KeyExchange::HybridFirst).schema,
        AUDIENCE_SCHEMA_V2
    );
}

#[test]
fn a_hybrid_only_audience_is_v3_whatever_its_role() {
    for role in [AudienceRole::Api, AudienceRole::Registry] {
        let p = audience(role, KeyExchange::HybridOnly);
        assert_eq!(p.schema, AUDIENCE_SCHEMA_V3, "{role:?}");
        let out = verify_audience(&sign_audience(&p)).unwrap();
        assert_eq!(out.content.definition.key_exchange, KeyExchange::HybridOnly);
        assert_eq!(out.content.definition.role, role);
    }
}

#[test]
fn a_hybrid_only_audience_under_v1_or_v2_is_refused() {
    for (role, schema) in [
        (AudienceRole::Api, AUDIENCE_SCHEMA),
        (AudienceRole::Registry, AUDIENCE_SCHEMA_V2),
    ] {
        let mut p = audience(role, KeyExchange::HybridOnly);
        p.schema = schema.into();
        assert!(
            matches!(
                verify_audience(&sign_audience(&p)),
                Err(BundleError::Schema(s)) if s == schema
            ),
            "{role:?}"
        );
    }
}

#[test]
fn a_v3_audience_without_the_setting_is_refused() {
    let mut p = audience(AudienceRole::Api, KeyExchange::HybridFirst);
    p.schema = AUDIENCE_SCHEMA_V3.into();
    assert!(matches!(
        verify_audience(&sign_audience(&p)),
        Err(BundleError::Schema(s)) if s == AUDIENCE_SCHEMA_V3
    ));
}

#[test]
fn an_audience_with_an_unknown_value_is_malformed() {
    let mut v = json_of(&audience(AudienceRole::Api, KeyExchange::HybridOnly));
    v["content"]["definition"]["keyExchange"] = json!("classical-only");
    let v = redigest(v);
    assert!(matches!(
        verify_audience(&forge_audience(&v)),
        Err(BundleError::Malformed(_))
    ));
}

/// `hybrid-first` written out under `v1`, digested with it: the digest of the content as signed
/// matches, but only absent is canonical, so the content is not what `v1` models (ADR-0053).
#[test]
fn an_audience_with_hybrid_first_written_out_is_refused() {
    let mut v = json_of(&audience(AudienceRole::Api, KeyExchange::HybridFirst));
    v["content"]["definition"]["keyExchange"] = json!("hybrid-first");
    let v = redigest(v);
    assert!(matches!(
        verify_audience(&forge_audience(&v)),
        Err(BundleError::Malformed(_))
    ));
}
