#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::*;
use sandboxpolicy_types::{Access, AudienceGrant, Budgets, KnobId, Lease, Step};

fn content() -> BundleContent {
    let mut knobs = BTreeMap::new();
    knobs.insert(KnobId::new("K4.1"), Step::R0);
    knobs.insert(KnobId::new("K5.1"), Step::R1);
    BundleContent {
        policy: PolicyRef {
            namespace: "sandboxes".into(),
            name: "agent-default".into(),
            uid: "uid-1".into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: "sha256:abc".into(),
        },
        knobs,
        audiences: vec![AudienceGrant {
            name: "internal-git".into(),
            access: Access::Read,
            scopes: vec!["repo:read".into()],
            ttl_seconds: Some(300),
            endpoints: vec!["git.internal.example:443".into()],
            rules: vec![],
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
            max_egress_bytes: 10 * 1024 * 1024,
        },
        subjects: Subjects {
            groups: vec!["algo-devs".into()],
        },
        includes: vec![],
        resources: None,
        sources: None,
    }
}

fn now() -> Timestamp {
    "2026-09-30T12:00:00Z".parse().unwrap()
}

fn payload(version: u64) -> BundlePayload {
    BundlePayload::new(
        BundleMeta {
            version,
            issued_at: now(),
            not_after: now() + SignedDuration::from_hours(1),
        },
        content(),
    )
    .unwrap()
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

#[test]
fn round_trip_verifies() {
    let s = signer();
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let out = verify_bundle(&env, &trusted(&s), &any_at(now())).unwrap();
    assert_eq!(out.meta.version, 3);
    assert_eq!(out.content.policy.name, "agent-default");
}

#[test]
fn digest_is_stable_and_ignores_validity_window() {
    let a = payload(1);
    let mut b = payload(9);
    b.meta.not_after += SignedDuration::from_hours(5);
    assert_eq!(a.content_digest, b.content_digest);
    assert!(a.content_digest.starts_with("sha256:"));
}

#[test]
fn content_change_changes_digest() {
    let a = content();
    let mut b = content();
    b.knobs.insert(KnobId::new("K4.1"), Step::R1);
    assert_ne!(a.digest().unwrap(), b.digest().unwrap());
}

#[test]
fn tampered_payload_is_rejected() {
    let s = signer();
    let mut env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let mut raw = STANDARD.decode(&env.payload).unwrap();
    let pos = raw.len() / 2;
    raw[pos] ^= 0x01;
    env.payload = STANDARD.encode(raw);
    let err = verify_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err();
    assert_eq!(err, BundleError::NoValidSignature);
}

#[test]
fn unknown_key_is_rejected() {
    let s = signer();
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let other = Ed25519Signer::from_seed("other", [9u8; 32]);
    let mut keys = TrustedKeys::new();
    keys.insert("other", other.verifying_key_bytes()).unwrap();
    assert_eq!(
        verify_bundle(&env, &keys, &any_at(now())).unwrap_err(),
        BundleError::NoValidSignature
    );
}

#[test]
fn a_key_id_is_trusted_once() {
    let s = signer();
    let other = Ed25519Signer::from_seed("other", [9u8; 32]);
    let mut keys = TrustedKeys::new();
    keys.insert("notaio:v1", s.verifying_key_bytes()).unwrap();
    // A second key under the same id would replace the first, silently.
    let err = keys
        .insert("notaio:v1", other.verifying_key_bytes())
        .unwrap_err();
    assert!(matches!(err, BundleError::Key(_)), "{err:?}");
    keys.insert("notaio:v2", other.verifying_key_bytes())
        .unwrap();
    assert_eq!(keys.ids().collect::<Vec<_>>(), ["notaio:v1", "notaio:v2"]);
    assert_eq!(format!("{keys:?}"), r#"{"notaio:v1", "notaio:v2"}"#);
    // The first key is still the one trusted under its id.
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let mut only_v1 = TrustedKeys::new();
    only_v1.insert("test-key", s.verifying_key_bytes()).unwrap();
    assert!(verify_bundle(&env, &only_v1, &any_at(now())).is_ok());
}

#[test]
fn right_keyid_wrong_key_is_rejected() {
    let s = signer();
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let other = Ed25519Signer::from_seed("test-key", [9u8; 32]);
    assert_eq!(
        verify_bundle(&env, &trusted(&other), &any_at(now())).unwrap_err(),
        BundleError::NoValidSignature
    );
}

#[test]
fn expired_bundle_is_rejected() {
    let s = signer();
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let later = now() + SignedDuration::from_hours(2);
    assert!(matches!(
        verify_bundle(&env, &trusted(&s), &any_at(later)).unwrap_err(),
        BundleError::Expired(_)
    ));
}

/// A signed bundle issued at `now()` that lasts `lifetime`.
fn lasting(lifetime: SignedDuration) -> Envelope {
    let p = BundlePayload::new(
        BundleMeta {
            version: 3,
            issued_at: now(),
            not_after: now() + lifetime,
        },
        content(),
    )
    .unwrap();
    sign_bundle_with(&p, &[&signer()]).unwrap()
}

#[test]
fn a_bundle_signed_to_outlive_the_maximum_lifetime_is_rejected() {
    // ADR-0002, decision 5: expiry is what ends a relaxation, so a far notAfter is refused even
    // with a valid signature, and while the consumer's clock is well inside the window.
    let max = SignedDuration::from_secs(MAX_BUNDLE_LIFETIME_SECONDS);
    let env = lasting(max + SignedDuration::from_secs(1));
    assert_eq!(
        verify_bundle(&env, &trusted(&signer()), &any_at(now())).unwrap_err(),
        BundleError::LifetimeTooLong {
            lifetime_seconds: MAX_BUNDLE_LIFETIME_SECONDS + 1,
            max_seconds: MAX_BUNDLE_LIFETIME_SECONDS,
        }
    );
}

#[test]
fn the_longest_lifetime_notaio_signs_is_accepted() {
    // The default maximum is the controller's own upper bound (ADR-0018), never below it.
    assert_eq!(MAX_BUNDLE_LIFETIME_SECONDS, 86_400);
    let env = lasting(SignedDuration::from_secs(MAX_BUNDLE_LIFETIME_SECONDS));
    verify_bundle(&env, &trusted(&signer()), &any_at(now())).unwrap();
}

#[test]
fn a_consumer_may_lower_the_maximum_lifetime() {
    let env = lasting(SignedDuration::from_hours(1));
    let opts = VerifyOptions {
        max_lifetime: SignedDuration::from_mins(30),
        ..any_at(now())
    };
    assert!(matches!(
        verify_bundle(&env, &trusted(&signer()), &opts).unwrap_err(),
        BundleError::LifetimeTooLong { .. }
    ));
}

#[test]
fn max_lifetime_is_honoured_below_the_default() {
    // A consumer aligned with the controller's default lifetime, 900 seconds
    // (NOTAIO_BUNDLE_LIFETIME_SECONDS): a bundle signed for longer is refused, however far below the
    // one-day default maximum, and one signed for exactly that long is accepted (ADR-0002, decision
    // 5, as amended by ADR-0053).
    let aligned = SignedDuration::from_secs(900);
    let opts = any_at(now()).with_max_lifetime(aligned);
    assert_eq!(opts.max_lifetime, aligned);
    assert_eq!(
        verify_bundle(
            &lasting(aligned + SignedDuration::from_secs(1)),
            &trusted(&signer()),
            &opts
        )
        .unwrap_err(),
        BundleError::LifetimeTooLong {
            lifetime_seconds: 901,
            max_seconds: 900,
        }
    );
    verify_bundle(&lasting(aligned), &trusted(&signer()), &opts).unwrap();
}

#[test]
fn future_bundle_is_rejected() {
    let s = signer();
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let earlier = now() - SignedDuration::from_hours(1);
    assert!(matches!(
        verify_bundle(&env, &trusted(&s), &any_at(earlier)).unwrap_err(),
        BundleError::NotYetValid(_)
    ));
}

#[test]
fn downgrade_is_rejected() {
    let s = signer();
    let env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    let mut opts = any_at(now());
    opts.min_version = Some(4);
    assert_eq!(
        verify_bundle(&env, &trusted(&s), &opts).unwrap_err(),
        BundleError::Downgrade { got: 3, min: 4 }
    );
    opts.min_version = Some(3);
    assert!(verify_bundle(&env, &trusted(&s), &opts).is_ok());
}

#[test]
fn consistent_signature_over_inconsistent_digest_is_rejected() {
    // A buggy or malicious signer that signs a payload whose digest does not match its content.
    let s = signer();
    let mut p = payload(3);
    p.content_digest = "sha256:deadbeef".into();
    let env = sign_bundle_with(&p, &[&s]).unwrap();
    assert_eq!(
        verify_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err(),
        BundleError::DigestMismatch
    );
}

#[test]
fn wrong_payload_type_is_rejected() {
    let s = signer();
    let mut env = sign_bundle_with(&payload(3), &[&s]).unwrap();
    env.payload_type = "text/plain".into();
    assert!(matches!(
        verify_bundle(&env, &trusted(&s), &any_at(now())).unwrap_err(),
        BundleError::PayloadType(_)
    ));
}

#[test]
fn bad_seed_is_rejected() {
    assert!(Ed25519Signer::from_seed_b64("k", "not base64 !!").is_err());
    assert!(Ed25519Signer::from_seed_b64("k", &STANDARD.encode([1u8; 16])).is_err());
    assert!(Ed25519Signer::from_seed_b64("k", &STANDARD.encode([1u8; 32])).is_ok());
}

/// The content's canonical bytes and digest for `content()`, produced by an independent
/// implementation rather than this crate: Python's `json.dumps(sort_keys=True,
/// separators=(",", ":"), ensure_ascii=False)`, which equals RFC 8785 for integer-only content
/// with BMP keys (ADR-0005).
const FIXTURE_CANONICAL: &str = r#"{"audiences":[{"access":"Read","endpoints":["git.internal.example:443"],"name":"internal-git","rules":[],"scopes":["repo:read"],"ttlSeconds":300}],"budgets":{"maxEgressBytes":10485760,"maxToolCalls":500,"maxWallClockSeconds":14400},"egress":[],"knobs":{"K4.1":"R0","K5.1":"R1"},"lease":{"maxConcurrent":1,"maxDurationSeconds":14400},"policy":{"name":"agent-default","namespace":"sandboxes","uid":"uid-1"},"profile":{"digest":"sha256:abc","name":"hardened"},"subjects":{"groups":["algo-devs"]},"tools":[]}"#;
const FIXTURE_DIGEST: &str =
    "sha256:f05075e5ac46763ce120af5511ec52f866744423970e444704d49b0d0683fb16";

#[test]
fn canonical_bytes_are_rfc_8785() {
    let bytes = content().canonical_bytes().unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), FIXTURE_CANONICAL);
    assert_eq!(content().digest().unwrap(), FIXTURE_DIGEST);
}

#[test]
fn schema_is_v4() {
    // ADR-0026 added subjects, includes and `from`, which is a schema change (CLAUDE.md); v4 is
    // the only schema since release N+2 (decision 9).
    assert_eq!(SCHEMA, "sandbox.firestoned.io/bundle/v4");
    assert_eq!(
        PAYLOAD_TYPE,
        "application/vnd.firestoned.sandboxpolicy.bundle.v4+json"
    );
}

#[test]
fn content_beyond_the_safe_integer_range_is_refused() {
    // ADR-0005, decision 2. Removing the bound makes this test fail.
    let mut c = content();
    c.budgets.max_egress_bytes = 1 << 53;
    assert!(matches!(c.digest(), Err(BundleError::NonCanonical(_))));
    let meta = BundleMeta {
        version: 1,
        issued_at: now(),
        not_after: now() + SignedDuration::from_hours(1),
    };
    assert!(matches!(
        BundlePayload::new(meta, c),
        Err(BundleError::NonCanonical(_))
    ));
}

#[test]
fn verification_refuses_content_without_a_canonical_form() {
    // A buggy or malicious signer signs content outside the safe range. The consumer must refuse
    // it rather than compute a digest another implementation would compute differently.
    let s = signer();
    let mut p = payload(3);
    p.content.budgets.max_egress_bytes = 1 << 53;
    let env = sign_bundle_with(&p, &[&s]).unwrap();
    assert!(matches!(
        verify_bundle(&env, &trusted(&s), &any_at(now())),
        Err(BundleError::NonCanonical(_))
    ));
}

#[test]
fn split_signing_produces_the_same_envelope() {
    // An async signer (OpenBao transit, ADR-0004) signs the message out of band and assembles the
    // envelope afterwards. That must be byte for byte what sign_bundle_with produces.
    let s = signer();
    let p = payload(3);
    let input = signing_input(&p).unwrap();
    let sig = s.sign(&input.message).unwrap();
    let env = envelope(&input, s.key_id(), &sig);
    assert_eq!(env, sign_bundle_with(&p, &[&s]).unwrap());
    verify_bundle(&env, &trusted(&s), &any_at(now())).unwrap();
}

/// A bundle signed by notaio v0.5.2, its timestamps carrying the fractional seconds that release
/// wrote. It is schema v3, so since release N+2 it is refused by its payload type, validly signed
/// as it is (ADR-0026 decision 9). Generated once with that release's signer under the test key.
#[test]
fn a_v3_bundle_signed_by_an_earlier_release_is_refused_by_its_payload_type() {
    let env: Envelope = serde_json::from_str(include_str!("fixtures/bundle-v0.5.2.json")).unwrap();
    let s = signer();
    let at = now() + SignedDuration::from_mins(1);
    assert_eq!(
        verify_bundle(&env, &trusted(&s), &any_at(at)),
        Err(BundleError::PayloadType(
            "application/vnd.firestoned.sandboxpolicy.bundle.v3+json".into()
        ))
    );
}

/// The timestamps an earlier release wrote (`issuedAt` to the nanosecond, `notAfter` to the
/// millisecond, as v0.5.2 did) still parse in a v4 payload: the signature covers the payload bytes
/// as they are, and the parser accepts what an earlier serializer produced.
#[test]
fn fractional_second_timestamps_as_an_earlier_release_wrote_them_verify() {
    let s = signer();
    let mut v = serde_json::to_value(payload(3)).unwrap();
    v["meta"]["issuedAt"] = "2026-09-30T12:00:00.123456789Z".into();
    v["meta"]["notAfter"] = "2026-09-30T13:00:00.500Z".into();
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut message = format!(
        "DSSEv1 {} {PAYLOAD_TYPE} {} ",
        PAYLOAD_TYPE.len(),
        bytes.len()
    )
    .into_bytes();
    message.extend_from_slice(&bytes);
    let env = Envelope {
        payload_type: PAYLOAD_TYPE.into(),
        payload: STANDARD.encode(&bytes),
        signatures: vec![Signature {
            keyid: s.key_id().into(),
            sig: STANDARD.encode(s.sign(&message).unwrap()),
        }],
    };
    let at = now() + SignedDuration::from_mins(1);
    let out = verify_bundle(&env, &trusted(&s), &any_at(at)).unwrap();
    assert_eq!(out.meta.version, 3);
    assert_eq!(
        out.meta.issued_at,
        now() + SignedDuration::from_nanos(123_456_789)
    );
    assert_eq!(
        out.meta.not_after,
        now() + SignedDuration::from_hours(1) + SignedDuration::from_millis(500)
    );
    assert_eq!(out.content.digest().unwrap(), out.content_digest);
}

/// A signed bundle with `meta` as given, for the bounds `check_window` applies to `meta` itself.
fn signed_with(meta: BundleMeta) -> Envelope {
    let p = BundlePayload::new(meta, content()).unwrap();
    sign_bundle_with(&p, &[&signer()]).unwrap()
}

#[test]
fn a_version_above_max_safe_is_refused() {
    // A JSON consumer reads a number above 2^53 - 1 inexactly, and a floor pinned there can never
    // be passed: refused however validly signed (ADR-0038, decision 7).
    let max = sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
    for version in [max + 1, u64::MAX] {
        let env = signed_with(BundleMeta {
            version,
            issued_at: now(),
            not_after: now() + SignedDuration::from_hours(1),
        });
        assert_eq!(
            verify_bundle(&env, &trusted(&signer()), &any_at(now())).unwrap_err(),
            BundleError::VersionOutOfRange { version, max },
        );
    }
}

#[test]
fn the_largest_safe_version_is_accepted() {
    let max = sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
    let env = signed_with(BundleMeta {
        version: max,
        issued_at: now(),
        not_after: now() + SignedDuration::from_hours(1),
    });
    let out = verify_bundle(&env, &trusted(&signer()), &any_at(now())).unwrap();
    assert_eq!(out.meta.version, max);
}

#[test]
fn not_after_before_issued_at_is_refused() {
    // issuedAt inside the skew and notAfter still ahead of the clock: only the inverted window is
    // wrong, and a negative lifetime is never above the maximum, so it needs its own check.
    let issued_at = now() + SignedDuration::from_secs(50);
    let not_after = now() + SignedDuration::from_secs(10);
    let env = signed_with(BundleMeta {
        version: 3,
        issued_at,
        not_after,
    });
    assert_eq!(
        verify_bundle(&env, &trusted(&signer()), &any_at(now())).unwrap_err(),
        BundleError::InvertedWindow {
            issued_at: issued_at.to_string(),
            not_after: not_after.to_string(),
        },
    );
}

#[test]
fn not_after_equal_to_issued_at_is_refused() {
    let env = signed_with(BundleMeta {
        version: 3,
        issued_at: now(),
        not_after: now(),
    });
    assert!(matches!(
        verify_bundle(
            &env,
            &trusted(&signer()),
            &any_at(now() - SignedDuration::from_secs(1))
        )
        .unwrap_err(),
        BundleError::InvertedWindow { .. }
    ));
}

// ADR-0044: the bounds every verifier checks before it decodes anything.

fn ml_signer() -> MlDsa65Signer {
    MlDsa65Signer::from_seed("test-key-mldsa", [8u8; 32])
}

fn hybrid_keys() -> TrustedKeys {
    let mut k = trusted(&signer());
    k.insert_ml_dsa_65("test-key-mldsa", &ml_signer().verifying_key_bytes())
        .unwrap();
    k
}

fn hybrid_envelope() -> Envelope {
    sign_bundle_with(&payload(1), &[&signer(), &ml_signer()]).unwrap()
}

/// `env` with copies of its signatures appended, in turn, until it carries `n`.
fn padded_to(mut env: Envelope, n: usize) -> Envelope {
    let originals = env.signatures.clone();
    for s in originals.iter().cycle().take(n - originals.len()) {
        env.signatures.push(s.clone());
    }
    env
}

#[test]
fn an_envelope_with_too_many_signatures_is_refused() {
    let env = padded_to(hybrid_envelope(), MAX_SIGNATURES + 1);
    assert_eq!(
        verify_bundle(&env, &hybrid_keys(), &VerifyOptions::at(now())),
        Err(BundleError::TooManySignatures {
            count: MAX_SIGNATURES + 1,
            max: MAX_SIGNATURES
        })
    );
    // Refused before anything else: a wrong payload type is not what it is refused for.
    let mut wrong_type = env;
    wrong_type.payload_type = "text/plain".into();
    assert!(matches!(
        verify_bundle(&wrong_type, &hybrid_keys(), &VerifyOptions::at(now())),
        Err(BundleError::TooManySignatures { .. })
    ));
}

#[test]
fn a_valid_hybrid_envelope_at_the_limit_still_verifies() {
    let env = padded_to(hybrid_envelope(), MAX_SIGNATURES);
    assert_eq!(env.signatures.len(), MAX_SIGNATURES);
    let p = verify_bundle(&env, &hybrid_keys(), &VerifyOptions::at(now())).unwrap();
    assert_eq!(p.meta.version, 1);
    // A rotation that also signs under a key the consumer does not trust yet is the same count.
    let mut rotating = hybrid_envelope();
    let next = Ed25519Signer::from_seed("test-key-next", [9u8; 32]);
    let next_ml = MlDsa65Signer::from_seed("test-key-mldsa-next", [10u8; 32]);
    let input = signing_input(&payload(1)).unwrap();
    for s in [&next as &dyn Signer, &next_ml] {
        rotating = rotating.with_signature(s.key_id(), &s.sign(&input.message).unwrap());
    }
    verify_bundle(&rotating, &hybrid_keys(), &VerifyOptions::at(now())).unwrap();
}

/// The early stop never accepts on less than both halves: at the limit, with either half dropped
/// or forged and the other repeated, the envelope is still refused.
#[test]
fn at_the_limit_either_half_dropped_or_forged_is_still_refused() {
    let env = hybrid_envelope();
    let (ed_sig, ml_sig) = (env.signatures[0].clone(), env.signatures[1].clone());
    let forge = |s: &Signature| {
        let mut raw = STANDARD.decode(&s.sig).unwrap();
        raw[0] ^= 1;
        Signature {
            keyid: s.keyid.clone(),
            sig: STANDARD.encode(raw),
        }
    };
    let cases = [
        (vec![ed_sig.clone(); MAX_SIGNATURES], "ml-dsa-65"),
        (vec![ml_sig.clone(); MAX_SIGNATURES], "ed25519"),
        (
            vec![
                ed_sig.clone(),
                forge(&ml_sig),
                ed_sig.clone(),
                forge(&ml_sig),
            ],
            "ml-dsa-65",
        ),
        (
            vec![
                forge(&ed_sig),
                ml_sig.clone(),
                forge(&ed_sig),
                ml_sig.clone(),
            ],
            "ed25519",
        ),
    ];
    for (signatures, missing) in cases {
        let mut e = env.clone();
        e.signatures = signatures;
        assert_eq!(
            verify_bundle(&e, &hybrid_keys(), &VerifyOptions::at(now())),
            Err(BundleError::HybridIncomplete {
                missing: missing.into()
            })
        );
    }
}

#[test]
fn an_oversized_envelope_is_refused_before_parsing() {
    // Not JSON at all: anything that parsed it first would call it Malformed.
    let junk = vec![b'{'; MAX_ENVELOPE_BYTES + 1];
    assert_eq!(
        Envelope::from_json(&junk),
        Err(BundleError::EnvelopeTooLarge {
            bytes: MAX_ENVELOPE_BYTES + 1,
            max: MAX_ENVELOPE_BYTES
        })
    );
    // A parsed envelope over the bound is refused by the verifier before anything is decoded.
    let mut env = hybrid_envelope();
    env.signatures.push(Signature {
        keyid: "padding".into(),
        sig: "A".repeat(MAX_ENVELOPE_BYTES),
    });
    assert!(matches!(
        verify_bundle(&env, &hybrid_keys(), &VerifyOptions::at(now())),
        Err(BundleError::EnvelopeTooLarge { .. })
    ));
}

#[test]
fn from_json_reads_a_published_envelope_and_applies_the_count_bound() {
    let env = hybrid_envelope();
    let json = serde_json::to_vec(&env).unwrap();
    assert_eq!(Envelope::from_json(&json).unwrap(), env);
    let over = serde_json::to_vec(&padded_to(env, MAX_SIGNATURES + 1)).unwrap();
    assert!(matches!(
        Envelope::from_json(&over),
        Err(BundleError::TooManySignatures { .. })
    ));
    assert!(matches!(
        Envelope::from_json(b"not json"),
        Err(BundleError::Malformed(_))
    ));
}
