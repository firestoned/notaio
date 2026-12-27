// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Writes the conformance kit (roadmap 00, phase 0) into a directory: `vectors.json`, signed
//! bundles of schema v4 with the verdict each consumer must reach, and `bundle-v4.schema.json`,
//! the v4 payload's JSON Schema; and the same for audience bundles (ADR-0020),
//! `audience-vectors.json` and `audience-bundle-v1.schema.json`. v3 was removed in release N+2
//! (ADR-0026 decision 9); `v3-refused` shows a v3 bundle refused. A bundle with a `hybrid-only`
//! egress entry is v5, and a `hybrid-only` audience `audience-bundle/v3` (ADR-0034):
//! `bundle-v5.schema.json` and `audience-bundle-v3.schema.json`.
//!
//! ```sh
//! make conformance          # writes crates/sandboxpolicy-bundle/conformance/
//! make conformance-check    # what CI runs: fails if the checked-in files differ
//! ```
//!
//! Everything is fixed: the seeds, the clocks, the content. Every envelope is hybrid, Ed25519 and
//! ML-DSA-65 (ADR-0030), but for the hybrid suite's Ed25519-only and ML-DSA-only cases. Both
//! signatures are deterministic (ML-DSA-65 in its deterministic variant), so the output is byte for
//! byte reproducible. The keys are for these vectors only.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::conformance::{
    AudienceSuite, BundleKind, Expect, HybridKey, HybridSuite, HybridVector, PolicyCoordinates,
    Suite, TrustedKey, Vector, Verdict,
};
use sandboxpolicy_bundle::floor::FloorEntry;
use sandboxpolicy_bundle::{
    audience_envelope, sign_audience_bundle_with, sign_bundle_with,
    sign_trap_catalogue_bundle_with, AudienceBundleContent, AudienceBundlePayload, AudienceRef,
    BundleContent, BundleEgress, BundleMeta, BundlePayload, BundleTool, Ed25519Signer, Envelope,
    IncludeRef, MlDsa65Signer, PolicyRef, ProfileRef, Signature, SignatureAlgorithm,
    SignatureRequirement, Signer as _, Subjects, TrapCatalogueBundlePayload, TrapCatalogueContent,
    TrapCatalogueRef, AUDIENCE_PAYLOAD_TYPE, AUDIENCE_SCHEMA, AUDIENCE_SCHEMA_V2,
    AUDIENCE_SCHEMA_V3, MAX_BUNDLE_LIFETIME_SECONDS, MAX_ENVELOPE_BYTES, PAYLOAD_TYPE,
    PAYLOAD_TYPE_V5, SCHEMA, SCHEMA_V5,
};
use sandboxpolicy_types::{
    Access, AudienceCredential, AudienceDefinition, AudienceGrant, AudienceRole, AudienceTraps,
    Backend, Budgets, ConfigMapKeyRef, CredentialFormat, CredentialSource, EgressRule,
    EndpointRule, KeyExchange, KnobId, Lease, Placement, SecretRef, Step, ToolRef, TrapCatalogue,
};
use serde_json::{json, Value};

const KEY_ID: &str = "conformance:v1";
/// The trusted key's seed. Published on purpose: it signs these vectors and nothing else.
const TRUSTED_SEED: [u8; 32] = [0x11; 32];
/// A key nobody trusts, under the same key id, so a key id alone is shown to be worth nothing.
const UNTRUSTED_SEED: [u8; 32] = [0x22; 32];
const NAMESPACE: &str = "conformance";
const NAME: &str = "agent";
const UID: &str = "00000000-0000-4000-8000-000000000001";
/// The policy's one group (ADR-0024).
const GROUP: &str = "00000000-0000-0000-0000-00000000000a";
/// Schema v3's payload type and schema (ADR-0013), which this crate no longer has: only for the
/// vectors that show v3 refused.
const PAYLOAD_TYPE_V3: &str = "application/vnd.firestoned.sandboxpolicy.bundle.v3+json";
const SCHEMA_V3: &str = "sandbox.firestoned.io/bundle/v3";

fn at(h: u32, m: u32) -> Timestamp {
    format!("2026-01-01T{h:02}:{m:02}:00Z")
        .parse()
        .unwrap_or_default()
}

fn content(uid: &str) -> BundleContent {
    let knobs: BTreeMap<KnobId, Step> =
        [("K4.1", Step::R0), ("K5.1", Step::R0), ("K5.3", Step::R1)]
            .into_iter()
            .map(|(k, s)| (KnobId::new(k), s))
            .collect();
    BundleContent {
        policy: PolicyRef {
            namespace: NAMESPACE.into(),
            name: NAME.into(),
            uid: uid.into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: format!("sha256:{}", "0".repeat(64)),
        },
        knobs,
        audiences: vec![AudienceGrant {
            name: "internal-git".into(),
            access: Access::Read,
            scopes: vec!["repo:read".into()],
            ttl_seconds: Some(300),
            endpoints: vec!["git.foo.io:443".into()],
            rules: vec![EndpointRule {
                method: "GET".into(),
                path: "/repos/**".into(),
            }],
        }
        .into()],
        egress: vec![],
        tools: vec![],
        lease: Lease {
            max_duration_seconds: 14_400,
            max_concurrent: 1,
        },
        budgets: Budgets {
            max_tool_calls: 500,
            max_wall_clock_seconds: 14_400,
            max_egress_bytes: 10_485_760,
        },
        subjects: Subjects {
            groups: vec![GROUP.into()],
        },
        includes: vec![],
        resources: None,
        sources: None,
    }
}

/// The same policy as a composite (ADR-0023): one include, and a tool the include supplied.
fn content_composite(uid: &str) -> BundleContent {
    let mut c = content(uid);
    c.includes = vec![IncludeRef {
        name: "agent-tools".into(),
        uid: "00000000-0000-4000-8000-000000000003".into(),
        content_digest: format!("sha256:{}", "1".repeat(64)),
    }];
    c.tools = vec![BundleTool {
        tool: ToolRef {
            name: "linter".into(),
            manifest_digest: format!("sha256:{}", "2".repeat(64)),
        },
        from: Some("agent-tools".into()),
    }];
    c
}

/// Version 3 of the composite at 11:00, valid until 13:00.
fn payload_composite() -> Result<BundlePayload, String> {
    BundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at: at(11, 0),
            not_after: at(13, 0),
        },
        content_composite(UID),
    )
    .map_err(|e| e.to_string())
}

/// Version 3 of the policy's first incarnation, issued 11:00, valid until 13:00.
fn payload(uid: &str, version: u64, issued_at: Timestamp) -> Result<BundlePayload, String> {
    BundlePayload::new(
        BundleMeta {
            version,
            issued_at,
            not_after: issued_at + SignedDuration::from_hours(2),
        },
        content(uid),
    )
    .map_err(|e| e.to_string())
}

/// One hour past the longest lifetime a consumer accepts: a bundle signed to outlive it.
const OVERLONG: SignedDuration =
    SignedDuration::from_secs(MAX_BUNDLE_LIFETIME_SECONDS + SECONDS_PER_HOUR);
const SECONDS_PER_HOUR: i64 = 3600;

/// The first incarnation's version 3 at 11:00, signed for another policy in the same namespace.
fn other_policy() -> Result<BundlePayload, String> {
    let mut c = content(UID);
    c.policy.name = "other-agent".into();
    BundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at: at(11, 0),
            not_after: at(13, 0),
        },
        c,
    )
    .map_err(|e| e.to_string())
}

/// Version 3 at 11:00, valid for longer than any consumer accepts.
fn overlong() -> Result<BundlePayload, String> {
    BundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at: at(11, 0),
            not_after: at(11, 0) + OVERLONG,
        },
        content(UID),
    )
    .map_err(|e| e.to_string())
}

/// Seconds by which a vector's `issuedAt` runs ahead of the consumer's clock, inside the skew.
const INVERTED_ISSUED_AHEAD_SECONDS: i64 = 50;
/// Seconds by which its `notAfter` runs ahead of the clock: before `issuedAt`, yet not passed.
const INVERTED_NOT_AFTER_AHEAD_SECONDS: i64 = 10;

/// The first version a JSON consumer cannot read exactly (ADR-0038, decision 7).
const VERSION_ABOVE_MAX_SAFE: u64 = sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER + 1;

/// `meta` at `version`, issued an hour before the vectors' clock: the window of every vector.
fn meta_at(version: u64) -> BundleMeta {
    BundleMeta {
        version,
        issued_at: at(11, 0),
        not_after: at(11, 0) + SignedDuration::from_hours(2),
    }
}

/// `meta` whose `notAfter` is before its `issuedAt`, with `issuedAt` inside the skew and
/// `notAfter` not yet passed at the vectors' clock: only the inverted window is wrong.
fn inverted_meta() -> BundleMeta {
    let now = at(12, 0);
    BundleMeta {
        version: 3,
        issued_at: now + SignedDuration::from_secs(INVERTED_ISSUED_AHEAD_SECONDS),
        not_after: now + SignedDuration::from_secs(INVERTED_NOT_AFTER_AHEAD_SECONDS),
    }
}

/// The ML-DSA-65 seed signed beside Ed25519 `seed`: the trusted one beside the trusted one, an
/// untrusted one beside any other, so an untrusted envelope has no trusted half.
fn ml_seed_for(seed: [u8; 32]) -> [u8; 32] {
    if seed == TRUSTED_SEED {
        ML_TRUSTED_SEED
    } else {
        ML_UNTRUSTED_SEED
    }
}

/// `p` signed hybrid, as notaio signs every bundle (ADR-0030): Ed25519 with `seed`, then ML-DSA-65.
fn sign(p: &BundlePayload, seed: [u8; 32]) -> Result<Envelope, String> {
    let ed = Ed25519Signer::from_seed(KEY_ID, seed);
    let ml = MlDsa65Signer::from_seed(ML_KEY_ID, ml_seed_for(seed));
    sign_bundle_with(p, &[&ed, &ml]).map_err(|e| e.to_string())
}

/// An envelope of `payload_type` around exactly `bytes`, signed by the trusted key: what a
/// misbehaving signer could produce, which `sign_bundle_with` will not. DSSE's pre-authentication
/// encoding, written out.
fn forge(payload_type: &str, bytes: &[u8]) -> Result<Envelope, String> {
    let mut message = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        bytes.len()
    )
    .into_bytes();
    message.extend_from_slice(bytes);
    let sig = ed_signer().sign(&message).map_err(|e| e.to_string())?;
    let ml_sig = ml_signer().sign(&message).map_err(|e| e.to_string())?;
    Ok(Envelope {
        payload_type: payload_type.into(),
        payload: STANDARD.encode(bytes),
        signatures: vec![
            Signature {
                keyid: KEY_ID.into(),
                sig: STANDARD.encode(sig),
            },
            Signature {
                keyid: ML_KEY_ID.into(),
                sig: STANDARD.encode(ml_sig),
            },
        ],
    })
}

fn forge_payload(payload_type: &str, p: &BundlePayload) -> Result<Envelope, String> {
    forge(
        payload_type,
        &serde_json::to_vec(p).map_err(|e| e.to_string())?,
    )
}

fn forge_json(payload_type: &str, v: &Value) -> Result<Envelope, String> {
    forge(
        payload_type,
        &serde_json::to_vec(v).map_err(|e| e.to_string())?,
    )
}

fn to_json(p: &BundlePayload) -> Result<Value, String> {
    serde_json::to_value(p).map_err(|e| e.to_string())
}

/// `sha256:` of the RFC 8785 form of `v`, as a signer that digests what it signs would compute it.
fn digest_of(v: &Value) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let bytes = sandboxpolicy_bundle::jcs::canonicalize(v).map_err(|e| e.to_string())?;
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("sha256:{hex}"))
}

/// `good` as schema v3 wrote it (ADR-0013): no `subjects`, the v3 schema string, the digest of
/// that content. What a producer still on v3 would sign.
fn as_v3(good: &BundlePayload) -> Result<Value, String> {
    let mut v3 = to_json(good)?;
    if let Some(c) = v3["content"].as_object_mut() {
        c.remove("subjects");
    }
    v3["schema"] = json!(SCHEMA_V3);
    v3["contentDigest"] = json!(digest_of(&v3["content"])?);
    Ok(v3)
}

/// The vectors of ADR-0026: a composite accepted, the members v4 requires and refuses, and v3
/// refused since release N+2 (decision 9).
fn v4_vectors(good: &BundlePayload) -> Result<Vec<Vector>, String> {
    let composite = payload_composite()?;
    let env = sign(&composite, TRUSTED_SEED)?;
    let v4 = to_json(&composite)?;
    let v3 = as_v3(good)?;
    let mut no_subjects = v4.clone();
    if let Some(c) = no_subjects["content"].as_object_mut() {
        c.remove("subjects");
    }
    no_subjects["contentDigest"] = json!(digest_of(&no_subjects["content"])?);
    let mut null_member = v4.clone();
    null_member["content"]["resources"] = Value::Null;
    let mut unmodelled = v4.clone();
    unmodelled["content"]["extra"] = json!(1);
    unmodelled["contentDigest"] = json!(digest_of(&unmodelled["content"])?);
    #[rustfmt::skip]
    let vectors = vec![
        accepted("v4-accepted", "A bundle of a composite (subjects, an include, a tool it supplied): accepted (ADR-0026).",
            None, &env, entry(UID, 3, at(11, 0))),
        refused("v3-refused", "A validly signed v3 bundle, under the v3 payload type: refused by its payload type, since v4 is the only schema (ADR-0026 decision 9).",
            at(12, 0), None, forge_json(PAYLOAD_TYPE_V3, &v3)?, "PayloadType"),
        refused("v4-refused-v3-under-v4-type", "A v3 payload under the v4 payload type: the pair does not match, refused.",
            at(12, 0), None, forge_json(PAYLOAD_TYPE, &v3)?, "Schema"),
        refused("v4-refused-without-subjects", "A v4 payload without subjects, which v4 always carries, digested without them: refused.",
            at(12, 0), None, forge_json(PAYLOAD_TYPE, &no_subjects)?, "Malformed"),
        refused("v4-refused-null-member", "A v4 payload with resources written null: only absent is canonical, so the digest of the content as signed does not match.",
            at(12, 0), None, forge_json(PAYLOAD_TYPE, &null_member)?, "DigestMismatch"),
        refused("v4-refused-unmodelled-member", "A v4 payload with a member v4 does not have, digested with it: refused rather than read without it.",
            at(12, 0), None, forge_json(PAYLOAD_TYPE, &unmodelled)?, "Malformed"),
    ];
    Ok(vectors)
}

/// The same policy with two direct egress entries, the first `hybrid-only` when `hybrid_only`:
/// the content of the ADR-0034 vectors.
fn content_egress(hybrid_only: bool) -> BundleContent {
    let mut c = content(UID);
    let key_exchange = if hybrid_only {
        KeyExchange::HybridOnly
    } else {
        KeyExchange::HybridFirst
    };
    c.egress = vec![
        BundleEgress::from(EgressRule {
            endpoint: "api.foo.io:443".into(),
            rules: vec![],
            key_exchange,
        }),
        BundleEgress::from(EgressRule {
            endpoint: "pypi.foo.io:443".into(),
            rules: vec![],
            key_exchange: KeyExchange::HybridFirst,
        }),
    ];
    c
}

/// Version 3 at 11:00 of [`content_egress`]: v5 when `hybrid_only`, v4 otherwise.
fn payload_egress(hybrid_only: bool) -> Result<BundlePayload, String> {
    BundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at: at(11, 0),
            not_after: at(13, 0),
        },
        content_egress(hybrid_only),
    )
    .map_err(|e| e.to_string())
}

/// `v` with its `contentDigest` recomputed over its content as it now stands: what a signer that
/// digests what it signs would write.
fn redigest(mut v: Value) -> Result<Value, String> {
    v["contentDigest"] = json!(digest_of(&v["content"])?);
    Ok(v)
}

/// The vectors of ADR-0034 for policy bundles: `keyExchange` on an egress entry under v5,
/// absent under v4, and the cases a consumer must refuse.
fn key_exchange_vectors() -> Result<Vec<Vector>, String> {
    let v5 = payload_egress(true)?;
    let v4 = payload_egress(false)?;
    let v5_json = to_json(&v5)?;
    let mut unknown = v5_json.clone();
    unknown["content"]["egress"][0]["keyExchange"] = json!("classical-only");
    let unknown = redigest(unknown)?;
    let mut first_written = v5_json.clone();
    first_written["content"]["egress"][1]["keyExchange"] = json!("hybrid-first");
    let first_written = redigest(first_written)?;
    let mut under_v4 = v5_json.clone();
    under_v4["schema"] = json!(SCHEMA);
    let mut v5_without = to_json(&v4)?;
    v5_without["schema"] = json!(SCHEMA_V5);
    let floor_after = entry(UID, 3, at(11, 0));
    #[rustfmt::skip]
    let vectors = vec![
        accepted("v5-accepted-key-exchange-hybrid-only", "An egress entry with keyExchange: hybrid-only, under schema v5 and its payload type: accepted; the consumer offers that endpoint X25519MLKEM768 alone (ADR-0034).",
            None, &sign(&v5, TRUSTED_SEED)?, floor_after.clone()),
        accepted("v4-accepted-key-exchange-absent", "Egress entries without keyExchange, under schema v4: accepted, every entry hybrid-first, the default (ADR-0034, decision 3).",
            None, &sign(&v4, TRUSTED_SEED)?, floor_after),
        refused("v5-refused-key-exchange-unknown", "A v5 payload with keyExchange: classical-only, digested with it: refused, an unknown value is never read as the default (ADR-0034, decision 4).",
            at(12, 0), None, forge_json(PAYLOAD_TYPE_V5, &unknown)?, "Malformed"),
        refused("v5-refused-key-exchange-hybrid-first-written", "A v5 payload with keyExchange: hybrid-first written out on an entry, digested with it: refused, only absent is canonical for the default (ADR-0034, decision 3).",
            at(12, 0), None, forge_json(PAYLOAD_TYPE_V5, &first_written)?, "Malformed"),
        refused("v4-refused-key-exchange-under-v4", "A hybrid-only egress entry under schema v4 and its payload type: refused, the schema does not match the content (ADR-0034, decision 6).",
            at(12, 0), None, forge_json(PAYLOAD_TYPE, &under_v4)?, "Schema"),
        refused("v5-refused-without-key-exchange", "Schema v5 under its payload type, but no egress entry carries keyExchange: refused, the schema does not match the content (ADR-0034, decision 6).",
            at(12, 0), None, forge_json(PAYLOAD_TYPE_V5, &v5_without)?, "Schema"),
        refused("v5-refused-v5-under-v4-type", "A v5 payload under the v4 payload type: the pair does not match, refused.",
            at(12, 0), None, forge_json(PAYLOAD_TYPE, &v5_json)?, "Schema"),
    ];
    Ok(vectors)
}

/// `schema` without `keyExchange` on the definition `def`, and without the `KeyExchange`
/// definition itself: the shape of a schema that predates ADR-0034, whose payloads never carry it.
fn without_key_exchange(root: &mut serde_json::Map<String, Value>, def: &str) {
    let Some(defs) = root.get_mut("$defs").and_then(Value::as_object_mut) else {
        return;
    };
    defs.remove("KeyExchange");
    if let Some(props) = defs
        .get_mut(def)
        .and_then(|d| d.get_mut("properties"))
        .and_then(Value::as_object_mut)
    {
        props.remove("keyExchange");
    }
}

/// The payload type's JSON Schema with the schema string pinned to `pinned`.
fn bundle_schema(pinned: &str) -> Result<Value, String> {
    let mut schema =
        serde_json::to_value(schemars::schema_for!(BundlePayload)).map_err(|e| e.to_string())?;
    schema["properties"]["schema"]["const"] = json!(pinned);
    Ok(schema)
}

/// The v4 payload's JSON Schema: the schema string pinned to v4, `subjects` required by the type
/// itself (ADR-0026 decision 9), and no `keyExchange`, which only v5 carries (ADR-0034).
fn v4_schema() -> Result<Value, String> {
    let mut schema = bundle_schema(SCHEMA)?;
    if let Some(root) = schema.as_object_mut() {
        without_key_exchange(root, "BundleEgress");
    }
    Ok(schema)
}

/// The v5 payload's JSON Schema: v4's, with `keyExchange` on an egress entry (ADR-0034).
fn v5_schema() -> Result<Value, String> {
    bundle_schema(SCHEMA_V5)
}

/// A floor entry with no content digest: the shape an entry has as a consumer recorded it before
/// the floor kept digests (ADR-0054). [`accepted`] fills the digest into the floor after.
fn entry(uid: &str, version: u64, issued_at: Timestamp) -> FloorEntry {
    FloorEntry {
        uid: uid.into(),
        version,
        issued_at,
        content_digest: None,
    }
}

/// `held` with `digest` recorded at its version, as the floor holds it since ADR-0054.
fn recorded(held: FloorEntry, digest: &str) -> FloorEntry {
    FloorEntry {
        content_digest: Some(digest.into()),
        ..held
    }
}

/// The `contentDigest` a signed envelope's payload carries, as the floor records it on
/// acceptance. `None` for a payload that is not base64 JSON with one.
fn envelope_digest(env: &Envelope) -> Option<String> {
    let bytes = STANDARD.decode(&env.payload).ok()?;
    let payload: Value = serde_json::from_slice(&bytes).ok()?;
    payload.get("contentDigest")?.as_str().map(str::to_string)
}

fn accepted(
    name: &str,
    description: &str,
    floor: Option<FloorEntry>,
    env: &Envelope,
    after: FloorEntry,
) -> Vector {
    // An accepted bundle's digest is recorded with its version (ADR-0054).
    let after = FloorEntry {
        content_digest: envelope_digest(env),
        ..after
    };
    Vector {
        name: name.into(),
        description: description.into(),
        now: at(12, 0),
        floor,
        min_version: None,
        envelope: env.clone(),
        expect: Expect::Accepted {
            version: after.version,
            floor_after: after,
        },
    }
}

fn refused(
    name: &str,
    description: &str,
    now: Timestamp,
    floor: Option<FloorEntry>,
    env: Envelope,
    error: &str,
) -> Vector {
    Vector {
        name: name.into(),
        description: description.into(),
        now,
        floor,
        min_version: None,
        envelope: env,
        expect: Expect::Refused {
            error: error.into(),
        },
    }
}

/// A content digest no vector's content has: what a floor holds after accepting another content
/// at the same version (ADR-0054).
const OTHER_CONTENT_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000001";

fn suite() -> Result<Suite, String> {
    let other_uid = "00000000-0000-4000-8000-000000000002";
    let good = payload(UID, 3, at(11, 0))?;
    let env = sign(&good, TRUSTED_SEED)?;

    let mut forged = env.clone();
    if let Some(s) = forged.signatures.first_mut() {
        let mut raw = STANDARD.decode(&s.sig).map_err(|e| e.to_string())?;
        if let Some(b) = raw.first_mut() {
            *b ^= 0x01;
        }
        s.sig = STANDARD.encode(raw);
    }
    let mut digest = good.clone();
    digest.content_digest = format!("sha256:{}", "f".repeat(64));
    let mut old_schema = good.clone();
    old_schema.schema = "sandbox.firestoned.io/bundle/v2".into();
    let mut payload_type = env.clone();
    payload_type.payload_type = "application/vnd.firestoned.sandboxpolicy.bundle.v2+json".into();
    let mut malformed = env.clone();
    malformed.payload = "not base64 at all!".into();

    let mut vectors = vec![
        accepted("accepted-first-sight", "No floor yet: a valid bundle is accepted and becomes the floor.",
            None, &env, entry(UID, 3, at(11, 0))),
        accepted("accepted-same-version", "The floor's own version again, with the content it recorded there: accepted, the floor unchanged.",
            Some(recorded(entry(UID, 3, at(11, 0)), &good.content_digest)), &env, entry(UID, 3, at(11, 0))),
        accepted("accepted-same-version-floor-without-digest", "The floor's own version again, the floor recorded before floors kept a digest: accepted, and the floor records this bundle's digest (ADR-0054).",
            Some(entry(UID, 3, at(11, 0))), &env, entry(UID, 3, at(11, 0))),
        refused("refused-same-version-other-content", "The floor's own version, with another content digest than the one the floor recorded there: refused, one version names one content (ADR-0054).",
            at(12, 0), Some(recorded(entry(UID, 3, at(11, 0)), OTHER_CONTENT_DIGEST)), env.clone(), "ConflictingContent"),
        accepted("accepted-newer-version", "A higher version of the same incarnation: accepted, the floor moves up.",
            Some(entry(UID, 2, at(10, 0))), &env, entry(UID, 3, at(11, 0))),
        accepted("accepted-new-incarnation", "A recreated policy (new uid) issued after the floor's bundle: accepted, the floor moves to it.",
            Some(entry(other_uid, 9, at(10, 0))), &env, entry(UID, 3, at(11, 0))),
        refused("refused-downgrade", "A lower version of the incarnation the floor holds: refused.",
            at(12, 0), Some(entry(UID, 4, at(11, 30))), env.clone(), "Downgrade"),
        refused("refused-stale-incarnation", "Another incarnation, issued no later than the floor's bundle: a replay from before a recreation, refused.",
            at(12, 0), Some(entry(other_uid, 1, at(11, 30))), env.clone(), "StaleIncarnation"),
        refused("refused-forged-signature", "One bit of the Ed25519 signature flipped, the ML-DSA-65 one intact: refused, a hybrid needs both halves (ADR-0030).",
            at(12, 0), None, forged, "HybridIncomplete"),
        refused("refused-untrusted-key", "Signed by keys nobody trusts, under the trusted keys' ids: refused.",
            at(12, 0), None, sign(&good, UNTRUSTED_SEED)?, "NoValidSignature"),
        refused("refused-expired", "The consumer's clock at notAfter exactly: refused.",
            at(13, 0), None, env.clone(), "Expired"),
        refused("refused-not-yet-valid", "Issued five minutes after the consumer's clock, beyond the 60 seconds of skew: refused.",
            at(12, 0), None, sign(&payload(UID, 3, at(12, 5))?, TRUSTED_SEED)?, "NotYetValid"),
        refused("refused-digest-mismatch", "Validly signed, but contentDigest is not the digest of the content: refused.",
            at(12, 0), None, sign(&digest, TRUSTED_SEED)?, "DigestMismatch"),
        refused("refused-old-schema", "Validly signed, but schema v2 under the v4 payload type: refused, never read as v4.",
            at(12, 0), None, forge_payload(PAYLOAD_TYPE, &old_schema)?, "Schema"),
        refused("refused-payload-type", "The envelope's payload type is v2: refused before anything else is read.",
            at(12, 0), None, payload_type, "PayloadType"),
        refused("refused-malformed", "The payload is not base64: refused.",
            at(12, 0), None, malformed, "Malformed"),
        refused("refused-audience-envelope", "A valid audience bundle (ADR-0020), signed by the trusted key: refused by its payload type, never read as a policy.",
            at(12, 0), None, sign_audience(&audience_payload(AUDIENCE_UID, 3, at(11, 0))?, TRUSTED_SEED)?, "PayloadType"),
        refused("refused-wrong-policy", "A valid bundle for another policy (conformance/other-agent), where the consumer asked for conformance/agent: refused, the floor of neither touched (ADR-0008, decision 7).",
            at(12, 0), None, sign(&other_policy()?, TRUSTED_SEED)?, "WrongSubject"),
        refused("refused-lifetime-too-long", "Validly signed and inside its window, but notAfter is 25 hours after issuedAt, past the one-day maximum: refused (ADR-0002, decision 5).",
            at(12, 0), None, sign(&overlong()?, TRUSTED_SEED)?, "LifetimeTooLong"),
        refused("refused-version-above-max-safe", "Validly signed and inside its window, but meta.version is 2^53, above the largest integer a JSON consumer reads exactly: refused (ADR-0038, decision 7).",
            at(12, 0), None, sign(&BundlePayload::new(meta_at(VERSION_ABOVE_MAX_SAFE), content(UID)).map_err(|e| e.to_string())?, TRUSTED_SEED)?, "VersionOutOfRange"),
        refused("refused-not-after-before-issued-at", "Validly signed, issuedAt inside the skew and notAfter not yet passed, but notAfter is before issuedAt: refused (ADR-0038, decision 7).",
            at(12, 0), None, sign(&BundlePayload::new(inverted_meta(), content(UID)).map_err(|e| e.to_string())?, TRUSTED_SEED)?, "InvertedWindow"),
    ];
    vectors.extend(v4_vectors(&good)?);
    vectors.extend(key_exchange_vectors()?);
    Ok(Suite {
        schema: "sandbox.firestoned.io/conformance/v1".into(),
        bundle_schema: SCHEMA.into(),
        trusted_keys: trusted_keys(),
        policy: PolicyCoordinates {
            namespace: NAMESPACE.into(),
            name: NAME.into(),
        },
        vectors,
    })
}

const AUDIENCE_NAMESPACE: &str = "conformance";
const AUDIENCE_NAME: &str = "artifactory";
const AUDIENCE_UID: &str = "00000000-0000-4000-8000-000000000011";
/// The CA digest the ADR-0027 vectors sign: 64 lowercase hexadecimal characters.
const CA_SHA256: &str = "3b7e72edbcf8ec2b7b3c2f1c4a0f4e3c1a1e6f2d9c8b7a6f5e4d3c2b1a0f9e8d";

fn audience_content(uid: &str) -> AudienceBundleContent {
    AudienceBundleContent {
        audience: AudienceRef {
            namespace: AUDIENCE_NAMESPACE.into(),
            name: AUDIENCE_NAME.into(),
            uid: uid.into(),
        },
        definition: AudienceDefinition {
            role: Default::default(),
            credential: AudienceCredential {
                backend: Backend::Secret,
                placement: Placement::Gateway,
                format: CredentialFormat::Basic,
                source: Some(CredentialSource::SecretRef(SecretRef {
                    name: "af-svc".into(),
                    token_key: "token".into(),
                    username_key: Some("username".into()),
                })),
                header: None,
                extra_headers: vec![],
                refresh: None,
            },
            endpoints: vec!["artifactory.foo.io:443".into()],
            rules: vec![EndpointRule {
                method: "GET".into(),
                path: "/v2/**".into(),
            }],
            max_ttl_seconds: 900,
            ca_ref: None,
            key_exchange: Default::default(),
        },
    }
}

fn audience_payload(
    uid: &str,
    version: u64,
    issued_at: Timestamp,
) -> Result<AudienceBundlePayload, String> {
    AudienceBundlePayload::new(
        BundleMeta {
            version,
            issued_at,
            not_after: issued_at + SignedDuration::from_hours(2),
        },
        audience_content(uid),
    )
    .map_err(|e| e.to_string())
}

/// `p` signed hybrid, as [`sign`].
fn sign_audience(p: &AudienceBundlePayload, seed: [u8; 32]) -> Result<Envelope, String> {
    let ed = Ed25519Signer::from_seed(KEY_ID, seed);
    let ml = MlDsa65Signer::from_seed(ML_KEY_ID, ml_seed_for(seed));
    sign_audience_bundle_with(p, &[&ed, &ml]).map_err(|e| e.to_string())
}

/// DSSE pre-authentication encoding, written out because the crate's is private.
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

/// `p` signed with one extra top-level field, `futureFact`, that no payload type defines: the
/// forward rule's vector (ADR-0027, decision 7).
fn sign_audience_with_extra(p: &AudienceBundlePayload, seed: [u8; 32]) -> Result<Envelope, String> {
    let mut json = serde_json::to_value(p).map_err(|e| e.to_string())?;
    json["futureFact"] = json!("ignored by every consumer that does not know it");
    let body = serde_json::to_vec(&json).map_err(|e| e.to_string())?;
    let message = pae(AUDIENCE_PAYLOAD_TYPE, &body);
    let sig = Ed25519Signer::from_seed(KEY_ID, seed)
        .sign(&message)
        .map_err(|e| e.to_string())?;
    let ml_sig = MlDsa65Signer::from_seed(ML_KEY_ID, ml_seed_for(seed))
        .sign(&message)
        .map_err(|e| e.to_string())?;
    Ok(audience_envelope(&body, KEY_ID, &sig).with_signature(ML_KEY_ID, &ml_sig))
}

/// `v`, an audience payload as JSON, signed hybrid by the trusted keys exactly as it stands: what
/// a misbehaving signer could produce.
fn sign_audience_json(v: &Value) -> Result<Envelope, String> {
    let body = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let message = pae(AUDIENCE_PAYLOAD_TYPE, &body);
    let sig = ed_signer().sign(&message).map_err(|e| e.to_string())?;
    let ml_sig = ml_signer().sign(&message).map_err(|e| e.to_string())?;
    Ok(audience_envelope(&body, KEY_ID, &sig).with_signature(ML_KEY_ID, &ml_sig))
}

fn audience_suite() -> Result<AudienceSuite, String> {
    let uid = AUDIENCE_UID;
    let other_uid = "00000000-0000-4000-8000-000000000012";
    let good = audience_payload(uid, 3, at(11, 0))?;
    let env = sign_audience(&good, TRUSTED_SEED)?;

    let mut forged = env.clone();
    if let Some(s) = forged.signatures.first_mut() {
        let mut raw = STANDARD.decode(&s.sig).map_err(|e| e.to_string())?;
        if let Some(b) = raw.first_mut() {
            *b ^= 0x01;
        }
        s.sig = STANDARD.encode(raw);
    }
    let mut digest = good.clone();
    digest.content_digest = format!("sha256:{}", "f".repeat(64));
    let mut policy_schema = good.clone();
    policy_schema.schema = SCHEMA.into();
    let mut malformed = env.clone();
    malformed.payload = "not base64 at all!".into();
    let mut below_min = refused(
        "refused-below-min-version",
        "Version 3 against a consumer demanding at least 4, with no floor: refused.",
        at(12, 0),
        None,
        env.clone(),
        "Downgrade",
    );
    below_min.min_version = Some(4);
    let mut other = audience_content(uid);
    other.audience.name = "nexus".into();
    let other_audience =
        AudienceBundlePayload::new(good.meta.clone(), other).map_err(|e| e.to_string())?;
    let overlong_audience = AudienceBundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at: at(11, 0),
            not_after: at(11, 0) + OVERLONG,
        },
        audience_content(uid),
    )
    .map_err(|e| e.to_string())?;

    // ADR-0022: a registry definition is `v2`, and the schema and the role must agree.
    let registry_good = {
        let mut c = audience_content(uid);
        c.definition.role = AudienceRole::Registry;
        AudienceBundlePayload::new(good.meta.clone(), c).map_err(|e| e.to_string())?
    };
    let mut v1_with_role = registry_good.clone();
    v1_with_role.schema = AUDIENCE_SCHEMA.into();
    let mut v2_without_role = good.clone();
    v2_without_role.schema = AUDIENCE_SCHEMA_V2.into();

    // ADR-0027: a CA digest signed beside the content. The schema and the content digest do not
    // change; a digest that cannot be compared, or that pins nothing, is refused.
    let ca_unpinned = {
        let mut c = audience_content(uid);
        c.definition.ca_ref = Some(ConfigMapKeyRef {
            name: "artifactory-ca".into(),
            key: "ca.pem".into(),
        });
        AudienceBundlePayload::new(good.meta.clone(), c).map_err(|e| e.to_string())?
    };
    let ca_pinned = ca_unpinned.clone().with_ca_sha256(Some(CA_SHA256.into()));
    let ca_malformed = ca_unpinned
        .clone()
        .with_ca_sha256(Some(CA_SHA256.to_uppercase()));
    let ca_without_ref = good.clone().with_ca_sha256(Some(CA_SHA256.into()));

    // ADR-0029: the tripwire mark signed beside the content. The schema and the content digest do
    // not change; a mark on a registry is refused, and a mark added after signing breaks the
    // signature.
    let traps_skip = good.clone().with_traps(AudienceTraps::SKIP_BODY);
    let traps_on_registry = registry_good.clone().with_traps(AudienceTraps::SKIP_BODY);
    let mut traps_tampered = sign_audience(&good, TRUSTED_SEED)?;
    traps_tampered.payload =
        STANDARD.encode(serde_json::to_vec(&traps_skip).map_err(|e| e.to_string())?);

    // ADR-0034: a hybrid-only definition is audience-bundle/v3, whatever its role; absent, the
    // schema is v1 or v2 as before. The schema must match the content, and an unknown value or the
    // default written out is refused.
    let hybrid_only = |role: AudienceRole| -> Result<AudienceBundlePayload, String> {
        let mut c = audience_content(uid);
        c.definition.role = role;
        c.definition.key_exchange = KeyExchange::HybridOnly;
        AudienceBundlePayload::new(good.meta.clone(), c).map_err(|e| e.to_string())
    };
    let ke_api = hybrid_only(AudienceRole::Api)?;
    let ke_registry = hybrid_only(AudienceRole::Registry)?;
    let ke_json = serde_json::to_value(&ke_api).map_err(|e| e.to_string())?;
    let mut ke_unknown = ke_json.clone();
    ke_unknown["content"]["definition"]["keyExchange"] = json!("classical-only");
    let ke_unknown = redigest(ke_unknown)?;
    let mut ke_first_written = serde_json::to_value(&good).map_err(|e| e.to_string())?;
    ke_first_written["content"]["definition"]["keyExchange"] = json!("hybrid-first");
    let ke_first_written = redigest(ke_first_written)?;
    let mut v1_with_ke = ke_api.clone();
    v1_with_ke.schema = AUDIENCE_SCHEMA.into();
    let mut v2_with_ke = ke_registry.clone();
    v2_with_ke.schema = AUDIENCE_SCHEMA_V2.into();
    let mut v3_without_ke = good.clone();
    v3_without_ke.schema = AUDIENCE_SCHEMA_V3.into();

    // ADR-0053: the digest is taken over the content as signed, and the content holds only what
    // its schema models, as for a policy bundle (ADR-0026, decision 8).
    let good_json = serde_json::to_value(&good).map_err(|e| e.to_string())?;
    let mut null_member = good_json.clone();
    null_member["content"]["definition"]["caRef"] = Value::Null;
    let mut unmodelled = good_json.clone();
    unmodelled["content"]["definition"]["upstreamOverride"] = json!("bar.foo.io:443");
    let unmodelled_digested = redigest(unmodelled.clone())?;

    let vectors = vec![
        accepted("accepted-registry-v2", "A registry audience (role: registry) under audience-bundle/v2: accepted and becomes the floor.",
            None, &sign_audience(&registry_good, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        refused("refused-v1-with-role", "Validly signed, a registry definition (role: registry) under the v1 schema: refused, the schema and the role disagree (ADR-0022, decision 3).",
            at(12, 0), None, sign_audience(&v1_with_role, TRUSTED_SEED)?, "Schema"),
        refused("refused-v2-without-role", "Validly signed, an API definition under the v2 schema: refused, the schema and the role disagree (ADR-0022, decision 3).",
            at(12, 0), None, sign_audience(&v2_without_role, TRUSTED_SEED)?, "Schema"),
        accepted("accepted-ca-pinned", "A CA reference with caSha256 beside the content, under audience-bundle/v1: accepted and becomes the floor (ADR-0027).",
            None, &sign_audience(&ca_pinned, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        accepted("accepted-ca-unpinned", "A CA reference without caSha256, as signed before ADR-0027: accepted; the consumer treats the CA as not attested and serves no route for it.",
            None, &sign_audience(&ca_unpinned, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        refused("refused-ca-sha256-malformed", "Validly signed, a caSha256 in uppercase hexadecimal: refused, it is 64 lowercase hexadecimal characters (ADR-0027, decision 4).",
            at(12, 0), None, sign_audience(&ca_malformed, TRUSTED_SEED)?, "Malformed"),
        refused("refused-ca-sha256-without-ca-ref", "Validly signed, a caSha256 on a definition without caRef: refused, it pins nothing (ADR-0027, decision 4).",
            at(12, 0), None, sign_audience(&ca_without_ref, TRUSTED_SEED)?, "Malformed"),
        accepted("accepted-traps-body-skip", "traps: {body: skip} beside the content, under audience-bundle/v1: accepted and becomes the floor; the consumer does not match request bodies on this audience's routes (ADR-0029).",
            None, &sign_audience(&traps_skip, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        refused("refused-traps-body-skip-on-registry", "Validly signed, traps: {body: skip} on a registry definition: refused, a registry carries no conversation (ADR-0029, decision 5).",
            at(12, 0), None, sign_audience(&traps_on_registry, TRUSTED_SEED)?, "Malformed"),
        refused("refused-traps-body-tampered", "A bundle signed without traps, its payload replaced by the same one with traps: {body: skip}: refused, the mark is inside the signature (ADR-0029, decision 2).",
            at(12, 0), None, traps_tampered, "NoValidSignature"),
        accepted("accepted-key-exchange-hybrid-only-v3", "An API definition with keyExchange: hybrid-only under audience-bundle/v3: accepted and becomes the floor; the consumer offers its endpoints X25519MLKEM768 alone (ADR-0034).",
            None, &sign_audience(&ke_api, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        accepted("accepted-registry-key-exchange-hybrid-only-v3", "A registry definition (role: registry) with keyExchange: hybrid-only under audience-bundle/v3: accepted; v3 carries either role (ADR-0034, decision 5).",
            None, &sign_audience(&ke_registry, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        accepted("accepted-key-exchange-absent", "A definition without keyExchange under audience-bundle/v1, as signed before ADR-0034: accepted, its endpoints hybrid-first, the default.",
            None, &env, entry(uid, 3, at(11, 0))),
        refused("refused-key-exchange-unknown", "A v3 definition with keyExchange: classical-only, digested with it: refused, an unknown value is never read as the default (ADR-0034, decision 4).",
            at(12, 0), None, sign_audience_json(&ke_unknown)?, "Malformed"),
        refused("refused-key-exchange-hybrid-first-written", "A v1 definition with keyExchange: hybrid-first written out, digested with it: refused, only absent is canonical, so the content is not what v1 models (ADR-0034 decision 3, ADR-0053).",
            at(12, 0), None, sign_audience_json(&ke_first_written)?, "Malformed"),
        refused("refused-null-member", "A definition with caRef written null, under the digest of the content without it: refused, the digest is taken over the content as signed and only absent is canonical (ADR-0053).",
            at(12, 0), None, sign_audience_json(&null_member)?, "DigestMismatch"),
        refused("refused-unmodelled-member", "A definition with a member v1 does not have, under the digest of the content without it: refused, the digest is taken over the content as signed (ADR-0053).",
            at(12, 0), None, sign_audience_json(&unmodelled)?, "DigestMismatch"),
        refused("refused-unmodelled-member-digested", "A definition with a member v1 does not have, digested with it: refused rather than read without it (ADR-0053).",
            at(12, 0), None, sign_audience_json(&unmodelled_digested)?, "Malformed"),
        refused("refused-v1-with-key-exchange", "Validly signed, a hybrid-only API definition under the v1 schema: refused, the schema and the content disagree (ADR-0034, decision 5).",
            at(12, 0), None, sign_audience(&v1_with_ke, TRUSTED_SEED)?, "Schema"),
        refused("refused-v2-with-key-exchange", "Validly signed, a hybrid-only registry definition under the v2 schema: refused, the schema and the content disagree (ADR-0034, decision 5).",
            at(12, 0), None, sign_audience(&v2_with_ke, TRUSTED_SEED)?, "Schema"),
        refused("refused-v3-without-key-exchange", "Validly signed, a definition without keyExchange under the v3 schema: refused, the schema and the content disagree (ADR-0034, decision 5).",
            at(12, 0), None, sign_audience(&v3_without_ke, TRUSTED_SEED)?, "Schema"),
        accepted("accepted-unknown-top-level-field", "A signed payload with a top-level field this suite does not define: accepted, unknown top-level fields are ignored (ADR-0027, decision 7).",
            None, &sign_audience_with_extra(&good, TRUSTED_SEED)?, entry(uid, 3, at(11, 0))),
        accepted("accepted-first-sight", "No floor yet: a valid audience bundle is accepted and becomes the floor.",
            None, &env, entry(uid, 3, at(11, 0))),
        accepted("accepted-same-version", "The floor's own version again (a re-delivery), with the content it recorded there: accepted, the floor unchanged.",
            Some(recorded(entry(uid, 3, at(11, 0)), &good.content_digest)), &env, entry(uid, 3, at(11, 0))),
        accepted("accepted-same-version-floor-without-digest", "The floor's own version again, the floor recorded before floors kept a digest: accepted, and the floor records this bundle's digest (ADR-0054).",
            Some(entry(uid, 3, at(11, 0))), &env, entry(uid, 3, at(11, 0))),
        refused("refused-same-version-other-content", "The floor's own version, with another content digest than the one the floor recorded there: refused, one version names one content (ADR-0054).",
            at(12, 0), Some(recorded(entry(uid, 3, at(11, 0)), OTHER_CONTENT_DIGEST)), env.clone(), "ConflictingContent"),
        accepted("accepted-newer-version", "A higher version of the same incarnation: accepted, the floor moves up.",
            Some(entry(uid, 2, at(10, 0))), &env, entry(uid, 3, at(11, 0))),
        accepted("accepted-new-incarnation", "A recreated audience (new uid) issued after the floor's bundle: accepted, the floor moves to it.",
            Some(entry(other_uid, 9, at(10, 0))), &env, entry(uid, 3, at(11, 0))),
        refused("refused-downgrade", "A lower version of the incarnation the floor holds: refused.",
            at(12, 0), Some(entry(uid, 4, at(11, 30))), env.clone(), "Downgrade"),
        refused("refused-stale-incarnation", "Another incarnation, issued no later than the floor's bundle: a replay from before a recreation, refused.",
            at(12, 0), Some(entry(other_uid, 1, at(11, 30))), env.clone(), "StaleIncarnation"),
        refused("refused-policy-envelope", "A valid policy bundle, signed by the trusted key: refused by its payload type, never read as an audience.",
            at(12, 0), None, sign(&payload(UID, 3, at(11, 0))?, TRUSTED_SEED)?, "PayloadType"),
        refused("refused-forged-signature", "One bit of the Ed25519 signature flipped, the ML-DSA-65 one intact: refused, a hybrid needs both halves (ADR-0030).",
            at(12, 0), None, forged, "HybridIncomplete"),
        refused("refused-untrusted-key", "Signed by keys nobody trusts, under the trusted keys' ids: refused.",
            at(12, 0), None, sign_audience(&good, UNTRUSTED_SEED)?, "NoValidSignature"),
        refused("refused-digest-mismatch", "Validly signed, but contentDigest is not the digest of the content: refused.",
            at(12, 0), None, sign_audience(&digest, TRUSTED_SEED)?, "DigestMismatch"),
        refused("refused-policy-schema", "Validly signed under the audience payload type, but the policy bundle's schema: refused.",
            at(12, 0), None, sign_audience(&policy_schema, TRUSTED_SEED)?, "Schema"),
        refused("refused-expired", "The consumer's clock at notAfter exactly: refused.",
            at(13, 0), None, env.clone(), "Expired"),
        refused("refused-not-yet-valid", "Issued five minutes after the consumer's clock, beyond the 60 seconds of skew: refused.",
            at(12, 0), None, sign_audience(&audience_payload(uid, 3, at(12, 5))?, TRUSTED_SEED)?, "NotYetValid"),
        below_min,
        refused("refused-malformed", "The payload is not base64: refused.",
            at(12, 0), None, malformed, "Malformed"),
        refused("refused-wrong-audience", "A valid bundle for another audience (conformance/nexus), where the consumer asked for conformance/artifactory: refused (ADR-0008, decision 7).",
            at(12, 0), None, sign_audience(&other_audience, TRUSTED_SEED)?, "WrongSubject"),
        refused("refused-lifetime-too-long", "Validly signed and inside its window, but notAfter is 25 hours after issuedAt, past the one-day maximum: refused (ADR-0002, decision 5).",
            at(12, 0), None, sign_audience(&overlong_audience, TRUSTED_SEED)?, "LifetimeTooLong"),
        refused("refused-version-above-max-safe", "Validly signed and inside its window, but meta.version is 2^53, above the largest integer a JSON consumer reads exactly: refused (ADR-0038, decision 7).",
            at(12, 0), None, sign_audience(&AudienceBundlePayload::new(meta_at(VERSION_ABOVE_MAX_SAFE), audience_content(uid)).map_err(|e| e.to_string())?, TRUSTED_SEED)?, "VersionOutOfRange"),
        refused("refused-not-after-before-issued-at", "Validly signed, issuedAt inside the skew and notAfter not yet passed, but notAfter is before issuedAt: refused (ADR-0038, decision 7).",
            at(12, 0), None, sign_audience(&AudienceBundlePayload::new(inverted_meta(), audience_content(uid)).map_err(|e| e.to_string())?, TRUSTED_SEED)?, "InvertedWindow"),
    ];
    Ok(AudienceSuite {
        schema: "sandbox.firestoned.io/conformance/v1".into(),
        bundle_schema: AUDIENCE_SCHEMA.into(),
        trusted_keys: trusted_keys(),
        audience: PolicyCoordinates {
            namespace: AUDIENCE_NAMESPACE.into(),
            name: AUDIENCE_NAME.into(),
        },
        vectors,
    })
}

// ADR-0030: hybrid signatures. Fixed, published, test-only seeds, like the Ed25519 one.

/// The ML-DSA-65 key id of the hybrid vectors.
const ML_KEY_ID: &str = "conformance-mldsa:v1";
/// The trusted ML-DSA-65 seed. Test only.
const ML_TRUSTED_SEED: [u8; 32] = [0x33; 32];
/// An ML-DSA-65 key nobody trusts, under the trusted key's id.
const ML_UNTRUSTED_SEED: [u8; 32] = [0x44; 32];

/// The keys both the policy and the audience suites trust: one of each algorithm.
fn trusted_keys() -> Vec<TrustedKey> {
    vec![
        TrustedKey {
            key_id: KEY_ID.into(),
            algorithm: SignatureAlgorithm::Ed25519,
            public_key: STANDARD.encode(ed_signer().verifying_key_bytes()),
        },
        TrustedKey {
            key_id: ML_KEY_ID.into(),
            algorithm: SignatureAlgorithm::MlDsa65,
            public_key: STANDARD.encode(ml_signer().verifying_key_bytes()),
        },
    ]
}

fn ed_signer() -> Ed25519Signer {
    Ed25519Signer::from_seed(KEY_ID, TRUSTED_SEED)
}

fn ml_signer() -> MlDsa65Signer {
    MlDsa65Signer::from_seed(ML_KEY_ID, ML_TRUSTED_SEED)
}

/// The envelope with the first bit of signature `i` flipped.
fn flip(mut env: Envelope, i: usize) -> Result<Envelope, String> {
    let s = env.signatures.get_mut(i).ok_or("no such signature")?;
    let mut raw = STANDARD.decode(&s.sig).map_err(|e| e.to_string())?;
    raw[0] ^= 1;
    s.sig = STANDARD.encode(raw);
    Ok(env)
}

/// The envelope with its ML-DSA-65 signature removed: the downgrade a hybrid verifier refuses.
fn strip_ml_dsa(mut env: Envelope) -> Envelope {
    env.signatures.retain(|s| s.keyid != ML_KEY_ID);
    env
}

const TRAPS_NAMESPACE: &str = "conformance";
const TRAPS_NAME: &str = "deployment";
const TRAPS_UID: &str = "00000000-0000-4000-8000-000000000021";
/// The one seed port of the catalogue the hybrid vectors sign.
const TRAP_PORT: u16 = 47311;

/// A trap catalogue (ADR-0033) at version 3, issued at 11:00 with two hours' lifetime: inside the
/// hybrid vectors' clock of 12:00.
fn trap_catalogue_payload() -> Result<TrapCatalogueBundlePayload, String> {
    let issued_at = at(11, 0);
    TrapCatalogueBundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at,
            not_after: issued_at + SignedDuration::from_hours(2),
        },
        TrapCatalogueContent {
            catalogue: TrapCatalogueRef {
                namespace: TRAPS_NAMESPACE.into(),
                name: TRAPS_NAME.into(),
                uid: TRAPS_UID.into(),
            },
            traps: TrapCatalogue {
                ports: vec![TRAP_PORT],
                host_stems: vec!["artifacts".into()],
                host_suffixes: vec![".internal.foo.io".into()],
                ..TrapCatalogue::default()
            },
        },
    )
    .map_err(|e| e.to_string())
}

// ADR-0044: the envelope bounds, in the hybrid suite so every consumer that runs it checks them.

/// The key ids of a pair no consumer trusts yet, as during a key rotation.
const NEXT_KEY_ID: &str = "conformance:v2";
const NEXT_ML_KEY_ID: &str = "conformance-mldsa:v2";

/// `env` also signed by the next key pair, which nobody trusts yet: four entries, the most an
/// envelope may carry.
fn with_next_pair(env: Envelope) -> Result<Envelope, String> {
    let body = STANDARD.decode(&env.payload).map_err(|e| e.to_string())?;
    let message = pae(&env.payload_type, &body);
    let ed = Ed25519Signer::from_seed(NEXT_KEY_ID, UNTRUSTED_SEED);
    let ml = MlDsa65Signer::from_seed(NEXT_ML_KEY_ID, ML_UNTRUSTED_SEED);
    let ed_sig = ed.sign(&message).map_err(|e| e.to_string())?;
    let ml_sig = ml.sign(&message).map_err(|e| e.to_string())?;
    Ok(env
        .with_signature(NEXT_KEY_ID, &ed_sig)
        .with_signature(NEXT_ML_KEY_ID, &ml_sig))
}

/// `env` with its first signature repeated once more: one entry over the bound when `env` is at it.
fn one_over(mut env: Envelope) -> Result<Envelope, String> {
    let first = env.signatures.first().ok_or("no signature")?.clone();
    env.signatures.push(first);
    Ok(env)
}

/// `env` with one more entry, under a key id nobody trusts, whose `sig` takes the envelope past
/// `MAX_ENVELOPE_BYTES`.
fn oversized(env: Envelope) -> Envelope {
    let mut env = env;
    env.signatures.push(Signature {
        keyid: "padding".into(),
        sig: "A".repeat(MAX_ENVELOPE_BYTES),
    });
    env
}

#[allow(clippy::too_many_arguments)]
fn hybrid_vector(
    name: &str,
    description: &str,
    kind: BundleKind,
    signatures: SignatureRequirement,
    trusted: &[&str],
    envelope: Envelope,
    expect: Verdict,
) -> HybridVector {
    HybridVector {
        name: name.into(),
        description: description.into(),
        now: at(12, 0),
        kind,
        signatures,
        trusted: trusted.iter().map(|t| t.to_string()).collect(),
        envelope,
        expect,
    }
}

fn hybrid_suite() -> Result<HybridSuite, String> {
    use BundleKind::{Audience, Policy, TrapCatalogue};
    use SignatureRequirement::{Any, Hybrid};
    let both = [KEY_ID, ML_KEY_ID];
    let ok = Verdict::Accepted { version: 3 };
    let refused = |e: &str| Verdict::Refused { error: e.into() };
    let good = payload(UID, 3, at(11, 0))?;
    let hybrid =
        sign_bundle_with(&good, &[&ed_signer(), &ml_signer()]).map_err(|e| e.to_string())?;
    let ed_alone = sign_bundle_with(&good, &[&ed_signer()]).map_err(|e| e.to_string())?;
    let ml_alone = sign_bundle_with(&good, &[&ml_signer()]).map_err(|e| e.to_string())?;
    let stripped = strip_ml_dsa(hybrid.clone());
    let mut wrong_key_id = ml_alone.clone();
    if let Some(s) = wrong_key_id.signatures.first_mut() {
        s.keyid = KEY_ID.into();
    }
    let audience = audience_payload(AUDIENCE_UID, 3, at(11, 0))?;
    let audience_hybrid = sign_audience_bundle_with(&audience, &[&ed_signer(), &ml_signer()])
        .map_err(|e| e.to_string())?;
    let audience_ed =
        sign_audience_bundle_with(&audience, &[&ed_signer()]).map_err(|e| e.to_string())?;
    let catalogue = trap_catalogue_payload()?;
    let catalogue_hybrid =
        sign_trap_catalogue_bundle_with(&catalogue, &[&ed_signer(), &ml_signer()])
            .map_err(|e| e.to_string())?;
    let catalogue_ed =
        sign_trap_catalogue_bundle_with(&catalogue, &[&ed_signer()]).map_err(|e| e.to_string())?;
    let hybrid_for_bounds = hybrid.clone();
    let policy_at_limit = with_next_pair(hybrid.clone())?;
    let audience_at_limit = with_next_pair(audience_hybrid.clone())?;
    let catalogue_at_limit = with_next_pair(catalogue_hybrid.clone())?;
    let vectors = vec![
        hybrid_vector("accepted-hybrid-any", "An Ed25519 and an ML-DSA-65 signature, both keys trusted, requirement any: accepted.",
            Policy, Any, &both, hybrid.clone(), ok.clone()),
        hybrid_vector("accepted-hybrid-old-consumer", "The hybrid envelope at a consumer that trusts only the Ed25519 key, requirement any (every consumer before ADR-0030): accepted on the Ed25519 signature; the unknown key id is skipped.",
            Policy, Any, &[KEY_ID], hybrid.clone(), ok.clone()),
        hybrid_vector("accepted-hybrid-required", "The hybrid envelope, both keys trusted, requirement hybrid: accepted.",
            Policy, Hybrid, &both, hybrid.clone(), ok.clone()),
        hybrid_vector("accepted-ml-dsa-alone-any", "An ML-DSA-65 signature alone, its key trusted, requirement any: accepted.",
            Policy, Any, &[ML_KEY_ID], ml_alone, ok.clone()),
        hybrid_vector("refused-ed25519-alone-hybrid", "An Ed25519 signature alone, requirement hybrid: refused, no ML-DSA-65 half.",
            Policy, Hybrid, &both, ed_alone, refused("HybridIncomplete")),
        hybrid_vector("refused-ml-dsa-stripped-hybrid", "The hybrid envelope with its ML-DSA-65 signature removed, requirement hybrid: refused (a downgrade).",
            Policy, Hybrid, &both, stripped, refused("HybridIncomplete")),
        hybrid_vector("refused-ml-dsa-forged-hybrid", "The hybrid envelope with one bit of the ML-DSA-65 signature flipped, requirement hybrid: refused.",
            Policy, Hybrid, &both, flip(hybrid.clone(), 1)?, refused("HybridIncomplete")),
        hybrid_vector("refused-ed25519-forged-hybrid", "The hybrid envelope with one bit of the Ed25519 signature flipped, requirement hybrid: refused.",
            Policy, Hybrid, &both, flip(hybrid.clone(), 0)?, refused("HybridIncomplete")),
        hybrid_vector("refused-ml-dsa-untrusted-hybrid", "The hybrid envelope at a consumer that trusts only the Ed25519 key, requirement hybrid: refused.",
            Policy, Hybrid, &[KEY_ID], hybrid, refused("HybridIncomplete")),
        hybrid_vector("refused-ml-dsa-under-ed25519-key-id", "An ML-DSA-65 signature presented under the Ed25519 key id: checked as Ed25519, the key's algorithm, and refused (ADR-0030, decision 4).",
            Policy, Any, &both, wrong_key_id, refused("NoValidSignature")),
        hybrid_vector("accepted-audience-hybrid-required", "A hybrid audience envelope, both keys trusted, requirement hybrid: accepted.",
            Audience, Hybrid, &both, audience_hybrid.clone(), ok.clone()),
        hybrid_vector("refused-audience-ed25519-alone-hybrid", "An audience envelope with an Ed25519 signature alone, requirement hybrid: refused.",
            Audience, Hybrid, &both, audience_ed, refused("HybridIncomplete")),
        hybrid_vector("refused-audience-ml-dsa-stripped-hybrid", "The hybrid audience envelope with its ML-DSA-65 signature removed, requirement hybrid: refused (a downgrade).",
            Audience, Hybrid, &both, strip_ml_dsa(audience_hybrid.clone()), refused("HybridIncomplete")),
        hybrid_vector("refused-audience-ml-dsa-forged-hybrid", "The hybrid audience envelope with one bit of the ML-DSA-65 signature flipped, requirement hybrid: refused.",
            Audience, Hybrid, &both, flip(audience_hybrid.clone(), 1)?, refused("HybridIncomplete")),
        hybrid_vector("refused-audience-ed25519-forged-hybrid", "The hybrid audience envelope with one bit of the Ed25519 signature flipped, requirement hybrid: refused.",
            Audience, Hybrid, &both, flip(audience_hybrid, 0)?, refused("HybridIncomplete")),
        hybrid_vector("accepted-trap-catalogue-hybrid-required", "A hybrid trap catalogue envelope, both keys trusted, requirement hybrid: accepted.",
            TrapCatalogue, Hybrid, &both, catalogue_hybrid.clone(), ok.clone()),
        hybrid_vector("refused-trap-catalogue-ed25519-alone-hybrid", "A trap catalogue envelope with an Ed25519 signature alone, requirement hybrid: refused.",
            TrapCatalogue, Hybrid, &both, catalogue_ed, refused("HybridIncomplete")),
        hybrid_vector("refused-trap-catalogue-ml-dsa-stripped-hybrid", "The hybrid trap catalogue envelope with its ML-DSA-65 signature removed, requirement hybrid: refused (a downgrade).",
            TrapCatalogue, Hybrid, &both, strip_ml_dsa(catalogue_hybrid.clone()), refused("HybridIncomplete")),
        hybrid_vector("refused-trap-catalogue-ml-dsa-forged-hybrid", "The hybrid trap catalogue envelope with one bit of the ML-DSA-65 signature flipped, requirement hybrid: refused.",
            TrapCatalogue, Hybrid, &both, flip(catalogue_hybrid.clone(), 1)?, refused("HybridIncomplete")),
        hybrid_vector("refused-trap-catalogue-ed25519-forged-hybrid", "The hybrid trap catalogue envelope with one bit of the Ed25519 signature flipped, requirement hybrid: refused.",
            TrapCatalogue, Hybrid, &both, flip(catalogue_hybrid.clone(), 0)?, refused("HybridIncomplete")),
        hybrid_vector("accepted-four-signatures", "The hybrid envelope also signed by a key pair nobody trusts yet, as during a rotation: four entries, the most an envelope may carry (ADR-0044). Accepted.",
            Policy, Hybrid, &both, policy_at_limit.clone(), ok.clone()),
        hybrid_vector("refused-five-signatures", "The four-entry envelope with its Ed25519 signature repeated: five entries, one over the bound. Refused before any signature is checked, though both halves are valid.",
            Policy, Hybrid, &both, one_over(policy_at_limit.clone())?, refused("TooManySignatures")),
        hybrid_vector("refused-oversized-envelope", "The hybrid envelope with one more entry, under a key id nobody trusts, whose signature takes the envelope past 1 MiB (1048576 bytes of payload type, payload, key ids and signatures). Refused before any signature is checked.",
            Policy, Hybrid, &both, oversized(hybrid_for_bounds), refused("EnvelopeTooLarge")),
        hybrid_vector("accepted-audience-four-signatures", "A hybrid audience envelope also signed by a key pair nobody trusts yet: four entries. Accepted.",
            Audience, Hybrid, &both, audience_at_limit.clone(), ok.clone()),
        hybrid_vector("refused-audience-five-signatures", "The four-entry audience envelope with its Ed25519 signature repeated: five entries. Refused.",
            Audience, Hybrid, &both, one_over(audience_at_limit)?, refused("TooManySignatures")),
        hybrid_vector("accepted-trap-catalogue-four-signatures", "A hybrid trap catalogue envelope also signed by a key pair nobody trusts yet: four entries. Accepted.",
            TrapCatalogue, Hybrid, &both, catalogue_at_limit.clone(), ok),
        hybrid_vector("refused-trap-catalogue-five-signatures", "The four-entry trap catalogue envelope with its Ed25519 signature repeated: five entries. Refused.",
            TrapCatalogue, Hybrid, &both, one_over(catalogue_at_limit)?, refused("TooManySignatures")),
    ];
    Ok(HybridSuite {
        schema: "sandbox.firestoned.io/conformance/v1".into(),
        keys: vec![
            HybridKey {
                key_id: KEY_ID.into(),
                algorithm: SignatureAlgorithm::Ed25519,
                public_key: STANDARD.encode(ed_signer().verifying_key_bytes()),
            },
            HybridKey {
                key_id: ML_KEY_ID.into(),
                algorithm: SignatureAlgorithm::MlDsa65,
                public_key: STANDARD.encode(ml_signer().verifying_key_bytes()),
            },
        ],
        vectors,
    })
}

fn main() -> ExitCode {
    let Some(dir) = std::env::args().nth(1).map(PathBuf::from) else {
        eprintln!("usage: conformance <dir>");
        return ExitCode::from(2);
    };
    let write = || -> Result<(), String> {
        let suite = suite()?;
        let vectors = serde_json::to_string_pretty(&suite).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("vectors.json"), vectors + "\n").map_err(|e| e.to_string())?;
        let schema = serde_json::to_string_pretty(&v4_schema()?).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("bundle-v4.schema.json"), schema + "\n")
            .map_err(|e| e.to_string())?;
        let schema = serde_json::to_string_pretty(&v5_schema()?).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("bundle-v5.schema.json"), schema + "\n")
            .map_err(|e| e.to_string())?;
        let hybrid = serde_json::to_string_pretty(&hybrid_suite()?).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("hybrid-vectors.json"), hybrid + "\n")
            .map_err(|e| e.to_string())?;
        let audience =
            serde_json::to_string_pretty(&audience_suite()?).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("audience-vectors.json"), audience + "\n")
            .map_err(|e| e.to_string())?;
        // Edited as a `schemars::Schema`, not a `serde_json::Value`, so the files keep the key
        // order schemars writes.
        let full = schemars::schema_for!(AudienceBundlePayload);
        // One struct describes every schema string; v2 differs from v1 by the `schema` value and
        // by `role: registry`, so the two files carry the same shape (ADR-0022, decision 3). Both
        // carry the optional `caSha256` (ADR-0027, decision 2) and `traps` (ADR-0029, decision 2).
        // Only v3 carries `keyExchange` (ADR-0034, decision 5).
        let mut older = full.clone();
        if let Some(root) = older.as_object_mut() {
            without_key_exchange(root, "AudienceDefinition");
        }
        let older = serde_json::to_string_pretty(&older).map_err(|e| e.to_string())?;
        std::fs::write(
            dir.join("audience-bundle-v1.schema.json"),
            format!("{older}\n"),
        )
        .map_err(|e| e.to_string())?;
        std::fs::write(dir.join("audience-bundle-v2.schema.json"), older + "\n")
            .map_err(|e| e.to_string())?;
        let v3 = serde_json::to_string_pretty(&full).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("audience-bundle-v3.schema.json"), v3 + "\n")
            .map_err(|e| e.to_string())
    };
    match write() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("conformance: {e}");
            ExitCode::FAILURE
        }
    }
}
