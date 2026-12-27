// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The checked-in conformance vectors agree with this crate's verifier and floor: every verdict in
//! `conformance/vectors.json` is what `accept` actually returns, and every verdict in
//! `conformance/audience-vectors.json` what the audience verifier and floor return.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use sandboxpolicy_bundle::conformance::{
    audience_suite, run, run_audience, suite, Expect, AUDIENCE_PAYLOAD_SCHEMA_JSON,
    AUDIENCE_PAYLOAD_SCHEMA_V2_JSON, AUDIENCE_PAYLOAD_SCHEMA_V3_JSON, PAYLOAD_SCHEMA_JSON,
    PAYLOAD_SCHEMA_V4_JSON, PAYLOAD_SCHEMA_V5_JSON,
};
use sandboxpolicy_bundle::conformance::{
    hybrid_suite, run_hybrid, BundleKind, TrustedKey, Vector, Verdict,
};
use sandboxpolicy_bundle::{
    SignatureAlgorithm, SignatureRequirement, AUDIENCE_PAYLOAD_TYPE, AUDIENCE_SCHEMA, PAYLOAD_TYPE,
    PAYLOAD_TYPE_V5, SCHEMA, SCHEMA_V4, SCHEMA_V5,
};

#[test]
fn every_vector_gets_its_verdict() {
    let s = suite().expect("vectors.json parses");
    let keys = s.keys().expect("the suite's keys load");
    let failures: Vec<String> = s
        .vectors
        .iter()
        .filter_map(|v| run(&s, v, &keys).err().map(|e| format!("{}: {e}", v.name)))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_suite_covers_every_refusal_a_consumer_can_see() {
    let s = suite().unwrap();
    let names: BTreeSet<&str> = s.vectors.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names.len(), s.vectors.len(), "vector names are unique");
    let refusals: BTreeSet<&str> = s
        .vectors
        .iter()
        .filter_map(|v| match &v.expect {
            Expect::Refused { error } => Some(error.as_str()),
            Expect::Accepted { .. } => None,
        })
        .collect();
    for e in [
        "PayloadType",
        "Malformed",
        "NoValidSignature",
        "Schema",
        "DigestMismatch",
        "NotYetValid",
        "Expired",
        "Downgrade",
        "StaleIncarnation",
        "ConflictingContent",
    ] {
        assert!(refusals.contains(e), "no vector is refused with {e}");
    }
    assert!(s
        .vectors
        .iter()
        .any(|v| matches!(v.expect, Expect::Accepted { .. })));
}

#[test]
fn the_suite_and_its_schema_are_for_this_bundle_schema() {
    let s = suite().unwrap();
    assert_eq!(s.bundle_schema, SCHEMA);
    let schema: serde_json::Value = serde_json::from_str(PAYLOAD_SCHEMA_JSON).unwrap();
    assert_eq!(schema["title"], "BundlePayload");
    // The shape v3 had is still in the schema: an audience's endpoints and rules.
    let text = PAYLOAD_SCHEMA_JSON;
    assert!(text.contains("\"endpoints\"") && text.contains("\"rules\""));
    // Every vector but `v3-refused`, the v5 ones and the ones about payload types is under the
    // v4 type; a v5 vector is under the v5 type, but for the one that shows it under v4's.
    for v in &s.vectors {
        if v.name == "v3-refused"
            || v.name.ends_with("-envelope")
            || v.name == "refused-payload-type"
        {
            continue;
        }
        let expected = if v.name.starts_with("v5-") && !v.name.ends_with("-under-v4-type") {
            PAYLOAD_TYPE_V5
        } else {
            PAYLOAD_TYPE
        };
        assert_eq!(v.envelope.payload_type, expected, "{}", v.name);
    }
}

#[test]
fn the_v4_vectors_cover_adr_0026_decisions_8_and_9() {
    let s = suite().unwrap();
    let verdict = |name: &str| {
        s.vectors
            .iter()
            .find(|v| v.name == name)
            .map(|v| v.expect.clone())
            .unwrap_or_else(|| panic!("no vector {name}"))
    };
    assert!(matches!(verdict("v4-accepted"), Expect::Accepted { .. }));
    for (name, error) in [
        ("v3-refused", "PayloadType"),
        ("v4-refused-v3-under-v4-type", "Schema"),
        ("v4-refused-without-subjects", "Malformed"),
        ("v4-refused-null-member", "DigestMismatch"),
        ("v4-refused-unmodelled-member", "Malformed"),
    ] {
        assert_eq!(
            verdict(name),
            Expect::Refused {
                error: error.into()
            },
            "{name}"
        );
    }
    // The vectors that only made sense while v3 and v4 were both read are gone.
    for gone in ["v4-refused-under-v3-type", "v4-refused-v3-with-v4-member"] {
        assert!(s.vectors.iter().all(|v| v.name != gone), "{gone}");
    }
}

#[test]
fn the_v4_schema_requires_subjects_and_pins_the_schema() {
    assert_eq!(PAYLOAD_SCHEMA_V4_JSON, PAYLOAD_SCHEMA_JSON);
    let schema: serde_json::Value = serde_json::from_str(PAYLOAD_SCHEMA_JSON).unwrap();
    assert_eq!(schema["title"], "BundlePayload");
    assert_eq!(schema["properties"]["schema"]["const"], SCHEMA_V4);
    let required = schema["$defs"]["BundleContent"]["required"]
        .as_array()
        .unwrap();
    assert!(required.iter().any(|r| r == "subjects"));
}

// The audience bundle vectors (ADR-0020).

#[test]
fn every_audience_vector_gets_its_verdict() {
    let s = audience_suite().expect("audience-vectors.json parses");
    let keys = s.keys().expect("the suite's keys load");
    let failures: Vec<String> = s
        .vectors
        .iter()
        .filter_map(|v| {
            run_audience(&s, v, &keys)
                .err()
                .map(|e| format!("{}: {e}", v.name))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_audience_suite_covers_every_case_a_consumer_can_see() {
    let s = audience_suite().unwrap();
    let names: BTreeSet<&str> = s.vectors.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names.len(), s.vectors.len(), "vector names are unique");
    for name in [
        "accepted-first-sight",
        "accepted-same-version",
        "accepted-same-version-floor-without-digest",
        "refused-same-version-other-content",
        "accepted-newer-version",
        "accepted-new-incarnation",
        "refused-downgrade",
        "refused-stale-incarnation",
        "refused-policy-envelope",
        "refused-untrusted-key",
        "refused-forged-signature",
        "refused-digest-mismatch",
        "refused-policy-schema",
        "refused-expired",
        "refused-not-yet-valid",
        "refused-below-min-version",
        "refused-malformed",
        "accepted-registry-v2",
        "refused-v1-with-role",
        "refused-v2-without-role",
        "accepted-ca-pinned",
        "accepted-ca-unpinned",
        "refused-ca-sha256-malformed",
        "refused-ca-sha256-without-ca-ref",
        "accepted-traps-body-skip",
        "refused-traps-body-skip-on-registry",
        "refused-traps-body-tampered",
        "accepted-unknown-top-level-field",
    ] {
        assert!(names.contains(name), "no audience vector {name}");
    }
    assert_eq!(s.bundle_schema, AUDIENCE_SCHEMA);
    let schema: serde_json::Value = serde_json::from_str(AUDIENCE_PAYLOAD_SCHEMA_JSON).unwrap();
    assert_eq!(schema["title"], "AudienceBundlePayload");
}

/// ADR-0053: the audience verifier digests the content as signed and refuses content its schema
/// does not model, with the verdicts the policy suite gives for the same shapes.
#[test]
fn the_audience_suite_refuses_content_its_schema_does_not_model() {
    let s = audience_suite().unwrap();
    for (name, error) in [
        ("refused-null-member", "DigestMismatch"),
        ("refused-unmodelled-member", "DigestMismatch"),
        ("refused-unmodelled-member-digested", "Malformed"),
    ] {
        let v = s.vectors.iter().find(|v| v.name == name);
        assert_eq!(
            v.map(|v| v.expect.clone()),
            Some(Expect::Refused {
                error: error.into()
            }),
            "{name}"
        );
    }
}

/// ADR-0027, decision 2: the schemas carry `caSha256` as an optional top-level field, with its
/// form, and no new audience schema is published for it.
#[test]
fn the_audience_schemas_carry_an_optional_ca_digest() {
    for raw in [
        AUDIENCE_PAYLOAD_SCHEMA_JSON,
        AUDIENCE_PAYLOAD_SCHEMA_V2_JSON,
    ] {
        let schema: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(
            schema["properties"]["caSha256"]["pattern"],
            "^[0-9a-f]{64}$"
        );
        let required = schema["required"].as_array().unwrap();
        assert!(!required.iter().any(|r| r == "caSha256"));
    }
}

/// ADR-0029, decision 2: the schemas carry `traps` as an optional top-level field whose `body` is
/// `match` or `skip`, and no new audience schema is published for it.
#[test]
fn the_audience_schemas_carry_an_optional_tripwire_mark() {
    for raw in [
        AUDIENCE_PAYLOAD_SCHEMA_JSON,
        AUDIENCE_PAYLOAD_SCHEMA_V2_JSON,
    ] {
        let schema: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert!(schema["properties"].get("traps").is_some(), "{raw}");
        let required = schema["required"].as_array().unwrap();
        assert!(!required.iter().any(|r| r == "traps"));
        let body = &schema["$defs"]["TrapsBody"];
        let values: Vec<&str> = body["oneOf"]
            .as_array()
            .map(|v| v.iter().filter_map(|x| x["const"].as_str()).collect())
            .or_else(|| {
                body["enum"]
                    .as_array()
                    .map(|v| v.iter().filter_map(|x| x.as_str()).collect())
            })
            .unwrap();
        assert_eq!(values, ["match", "skip"]);
    }
}

/// The audience envelope down the policy path is refused by its payload type: the other half of
/// "neither kind verifies as the other".
#[test]
fn the_policy_suite_refuses_an_audience_envelope() {
    let s = suite().unwrap();
    let v = s
        .vectors
        .iter()
        .find(|v| v.name == "refused-audience-envelope")
        .expect("a vector with an audience envelope");
    assert_eq!(v.envelope.payload_type, AUDIENCE_PAYLOAD_TYPE);
    assert_eq!(
        v.expect,
        Expect::Refused {
            error: "PayloadType".into()
        }
    );
}

// ADR-0030: the hybrid signature vectors, a suite of their own.

#[test]
fn every_hybrid_vector_gets_its_verdict() {
    let s = sandboxpolicy_bundle::conformance::hybrid_suite().unwrap();
    let failures: Vec<String> = s
        .vectors
        .iter()
        .filter_map(|v| sandboxpolicy_bundle::conformance::run_hybrid(&s, v).err())
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_hybrid_suite_covers_every_case_a_consumer_can_see() {
    let s = sandboxpolicy_bundle::conformance::hybrid_suite().unwrap();
    let names: BTreeSet<&str> = s.vectors.iter().map(|v| v.name.as_str()).collect();
    for name in [
        "accepted-hybrid-any",
        "accepted-hybrid-old-consumer",
        "accepted-hybrid-required",
        "accepted-ml-dsa-alone-any",
        "refused-ed25519-alone-hybrid",
        "refused-ml-dsa-stripped-hybrid",
        "refused-ml-dsa-forged-hybrid",
        "refused-ed25519-forged-hybrid",
        "refused-ml-dsa-untrusted-hybrid",
        "refused-ml-dsa-under-ed25519-key-id",
        "accepted-audience-hybrid-required",
        "refused-audience-ed25519-alone-hybrid",
        "refused-audience-ml-dsa-stripped-hybrid",
        "refused-audience-ml-dsa-forged-hybrid",
        "refused-audience-ed25519-forged-hybrid",
        "accepted-trap-catalogue-hybrid-required",
        "refused-trap-catalogue-ed25519-alone-hybrid",
        "refused-trap-catalogue-ml-dsa-stripped-hybrid",
        "refused-trap-catalogue-ml-dsa-forged-hybrid",
        "refused-trap-catalogue-ed25519-forged-hybrid",
        // ADR-0044: the envelope bounds.
        "accepted-four-signatures",
        "refused-five-signatures",
        "refused-oversized-envelope",
        "accepted-audience-four-signatures",
        "refused-audience-five-signatures",
        "accepted-trap-catalogue-four-signatures",
        "refused-trap-catalogue-five-signatures",
    ] {
        assert!(names.contains(name), "no hybrid vector {name}");
    }
    let algorithms: BTreeSet<&str> = s.keys.iter().map(|k| k.algorithm.as_str()).collect();
    assert_eq!(algorithms, BTreeSet::from(["ed25519", "ml-dsa-65"]));
}

/// Both suites trust exactly one key of each algorithm, as a consumer of notaio's hybrid bundles
/// does (ADR-0030, decision 8 as amended 2026-12-05).
fn assert_one_key_of_each(keys: &[TrustedKey]) {
    let algorithms: Vec<SignatureAlgorithm> = keys.iter().map(|k| k.algorithm).collect();
    assert_eq!(algorithms, SignatureAlgorithm::HYBRID.to_vec(), "{keys:#?}");
}

#[test]
fn the_policy_and_audience_suites_trust_a_key_of_each_algorithm() {
    assert_one_key_of_each(&suite().unwrap().trusted_keys);
    assert_one_key_of_each(&audience_suite().unwrap().trusted_keys);
}

/// `v` with every signature but the Ed25519 one's key id removed, expected refused for the missing
/// ML-DSA-65 half.
fn stripped(v: &Vector, keys: &[TrustedKey]) -> Vector {
    let ed = keys
        .iter()
        .find(|k| k.algorithm == SignatureAlgorithm::Ed25519)
        .unwrap();
    let mut v = v.clone();
    v.envelope.signatures.retain(|s| s.keyid == ed.key_id);
    v.expect = Expect::Refused {
        error: "HybridIncomplete".into(),
    };
    v
}

/// The policy and audience suites run under a consumer's defaults, which require both halves: each
/// accepted vector, its ML-DSA-65 signature stripped, is refused. This fails if the suites go back
/// to `SignatureRequirement::Any`, or to Ed25519-only envelopes.
#[test]
fn every_accepted_vector_is_refused_with_its_ml_dsa_half_stripped() {
    let s = suite().unwrap();
    let keys = s.keys().unwrap();
    let mut checked = 0;
    for v in s
        .vectors
        .iter()
        .filter(|v| matches!(v.expect, Expect::Accepted { .. }))
    {
        run(&s, &stripped(v, &s.trusted_keys), &keys).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        checked += 1;
    }
    let a = audience_suite().unwrap();
    let akeys = a.keys().unwrap();
    for v in a
        .vectors
        .iter()
        .filter(|v| matches!(v.expect, Expect::Accepted { .. }))
    {
        run_audience(&a, &stripped(v, &a.trusted_keys), &akeys)
            .unwrap_or_else(|e| panic!("{}: {e}", v.name));
        checked += 1;
    }
    assert!(checked > 0, "no accepted vector to strip");
}

/// Every bundle kind a consumer verifies has hybrid vectors: a trap catalogue consumer tests
/// against the same kit as a policy or audience consumer (ADR-0030, ADR-0033).
#[test]
fn the_hybrid_suite_covers_every_bundle_kind() {
    let s = hybrid_suite().unwrap();
    for kind in [
        BundleKind::Policy,
        BundleKind::Audience,
        BundleKind::TrapCatalogue,
    ] {
        assert!(
            s.vectors.iter().any(|v| v.kind == kind
                && v.signatures == SignatureRequirement::Hybrid
                && matches!(v.expect, Verdict::Accepted { .. })),
            "no hybrid vector accepted under hybrid for {kind:?}"
        );
        assert!(
            s.vectors.iter().any(|v| v.kind == kind
                && matches!(&v.expect, Verdict::Refused { error } if error == "HybridIncomplete")),
            "no hybrid vector refused as incomplete for {kind:?}"
        );
    }
}

/// Each hybrid vector accepted under `Hybrid`, whatever its kind, is refused with its ML-DSA-65
/// signature stripped: a downgrade is refused for every bundle kind, not only the policy bundle.
#[test]
fn every_hybrid_vector_accepted_under_hybrid_is_refused_stripped() {
    let s = hybrid_suite().unwrap();
    let ed = s
        .keys
        .iter()
        .find(|k| k.algorithm == SignatureAlgorithm::Ed25519)
        .unwrap();
    let mut kinds = BTreeSet::new();
    for v in s.vectors.iter().filter(|v| {
        v.signatures == SignatureRequirement::Hybrid && matches!(v.expect, Verdict::Accepted { .. })
    }) {
        let mut stripped = v.clone();
        stripped
            .envelope
            .signatures
            .retain(|sig| sig.keyid == ed.key_id);
        stripped.expect = Verdict::Refused {
            error: "HybridIncomplete".into(),
        };
        run_hybrid(&s, &stripped).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        kinds.insert(format!("{:?}", v.kind));
    }
    assert_eq!(kinds.len(), 3, "{kinds:?}");
}

/// A key's algorithm is stated, never inferred from its absence (the post-quantum rule, item 3):
/// a trusted key without `algorithm` does not parse.
#[test]
fn a_trusted_key_without_an_algorithm_does_not_parse() {
    let missing = r#"{"keyId":"k","publicKey":"AAAA"}"#;
    assert!(serde_json::from_str::<TrustedKey>(missing).is_err());
    let stated = r#"{"keyId":"k","algorithm":"ed25519","publicKey":"AAAA"}"#;
    let k: TrustedKey = serde_json::from_str(stated).unwrap();
    assert_eq!(k.algorithm, SignatureAlgorithm::Ed25519);
}

/// The vectors of ADR-0034 decision 9: `keyExchange` on a policy's egress entry and on an
/// audience definition, accepted under the schema it calls for, absent, refused when unknown,
/// written out as the default, or under a schema that disagrees with the content.
#[test]
fn the_key_exchange_vectors_cover_adr_0034() {
    let s = suite().unwrap();
    let a = audience_suite().unwrap();
    let verdict = |vectors: &[Vector], name: &str| {
        vectors
            .iter()
            .find(|v| v.name == name)
            .map(|v| v.expect.clone())
            .unwrap_or_else(|| panic!("no vector {name}"))
    };
    for name in [
        "v5-accepted-key-exchange-hybrid-only",
        "v4-accepted-key-exchange-absent",
    ] {
        assert!(
            matches!(verdict(&s.vectors, name), Expect::Accepted { .. }),
            "{name}"
        );
    }
    for (name, error) in [
        ("v5-refused-key-exchange-unknown", "Malformed"),
        ("v5-refused-key-exchange-hybrid-first-written", "Malformed"),
        ("v4-refused-key-exchange-under-v4", "Schema"),
        ("v5-refused-without-key-exchange", "Schema"),
        ("v5-refused-v5-under-v4-type", "Schema"),
    ] {
        assert_eq!(
            verdict(&s.vectors, name),
            Expect::Refused {
                error: error.into()
            },
            "{name}"
        );
    }
    for name in [
        "accepted-key-exchange-hybrid-only-v3",
        "accepted-registry-key-exchange-hybrid-only-v3",
        "accepted-key-exchange-absent",
    ] {
        assert!(
            matches!(verdict(&a.vectors, name), Expect::Accepted { .. }),
            "{name}"
        );
    }
    for (name, error) in [
        ("refused-key-exchange-unknown", "Malformed"),
        // Digested with the member written out: the content is not what v1 models (ADR-0053).
        ("refused-key-exchange-hybrid-first-written", "Malformed"),
        ("refused-v1-with-key-exchange", "Schema"),
        ("refused-v2-with-key-exchange", "Schema"),
        ("refused-v3-without-key-exchange", "Schema"),
    ] {
        assert_eq!(
            verdict(&a.vectors, name),
            Expect::Refused {
                error: error.into()
            },
            "{name}"
        );
    }
}

/// The v5 and audience `v3` schema files carry `keyExchange` with its two values; the v4, `v1`
/// and `v2` files do not, so each file describes exactly its schema (ADR-0034, decision 9).
#[test]
fn only_the_v5_and_v3_schema_files_carry_key_exchange() {
    let v5: serde_json::Value = serde_json::from_str(PAYLOAD_SCHEMA_V5_JSON).unwrap();
    assert_eq!(v5["properties"]["schema"]["const"], SCHEMA_V5);
    assert!(v5["$defs"]["BundleEgress"]["properties"]
        .get("keyExchange")
        .is_some());
    let v3: serde_json::Value = serde_json::from_str(AUDIENCE_PAYLOAD_SCHEMA_V3_JSON).unwrap();
    assert!(v3["$defs"]["AudienceDefinition"]["properties"]
        .get("keyExchange")
        .is_some());
    for with in [PAYLOAD_SCHEMA_V5_JSON, AUDIENCE_PAYLOAD_SCHEMA_V3_JSON] {
        assert!(with.contains("\"hybrid-first\"") && with.contains("\"hybrid-only\""));
    }

    let v4: serde_json::Value = serde_json::from_str(PAYLOAD_SCHEMA_V4_JSON).unwrap();
    assert_eq!(v4["properties"]["schema"]["const"], SCHEMA_V4);
    for without in [
        PAYLOAD_SCHEMA_V4_JSON,
        AUDIENCE_PAYLOAD_SCHEMA_JSON,
        AUDIENCE_PAYLOAD_SCHEMA_V2_JSON,
    ] {
        assert!(!without.contains("keyExchange"));
        assert!(!without.contains("KeyExchange"));
    }
}

/// The bound vectors sit exactly on and just past the bounds, so a consumer whose limits are
/// looser, or tighter, than notaio's fails them (ADR-0044).
#[test]
fn the_bound_vectors_sit_on_the_bounds() {
    let s = sandboxpolicy_bundle::conformance::hybrid_suite().unwrap();
    let get = |name: &str| s.vectors.iter().find(|v| v.name == name).unwrap();
    for kind in ["", "audience-", "trap-catalogue-"] {
        let at = get(&format!("accepted-{kind}four-signatures"));
        assert_eq!(
            at.envelope.signatures.len(),
            sandboxpolicy_bundle::MAX_SIGNATURES
        );
        let over = get(&format!("refused-{kind}five-signatures"));
        assert_eq!(
            over.envelope.signatures.len(),
            sandboxpolicy_bundle::MAX_SIGNATURES + 1
        );
    }
    let big = &get("refused-oversized-envelope").envelope;
    assert!(big.signatures.len() <= sandboxpolicy_bundle::MAX_SIGNATURES);
    let size: usize = big.payload_type.len()
        + big.payload.len()
        + big
            .signatures
            .iter()
            .map(|s| s.keyid.len() + s.sig.len())
            .sum::<usize>();
    assert!(size > sandboxpolicy_bundle::MAX_ENVELOPE_BYTES);
}
