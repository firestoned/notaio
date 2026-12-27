// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The conformance kit's JSON Schemas carry the verifier's strictness (ADR-0058): a payload's
//! content is closed, takes no `null` for a member left out when absent, requires every member
//! the serialiser always writes and refuses a default written out; every integer has its maximum;
//! the envelope schema carries the envelope bounds. Each test fails when its rule is dropped from
//! the generator.
//!
//! A small validator for the subset of JSON Schema the kit uses checks every accepted vector's
//! payload against its schema, and checks that the schema refuses the vectors the verifier refuses
//! for their canonical form, so the schema and the verifier are shown to agree on real payloads.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sandboxpolicy_bundle::conformance::{
    audience_suite, suite, Expect, Vector, AUDIENCE_PAYLOAD_SCHEMA_JSON,
    AUDIENCE_PAYLOAD_SCHEMA_V2_JSON, AUDIENCE_PAYLOAD_SCHEMA_V3_JSON, ENVELOPE_SCHEMA_JSON,
    PAYLOAD_SCHEMA_V4_JSON, PAYLOAD_SCHEMA_V5_JSON,
};
use sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
use sandboxpolicy_bundle::{
    AUDIENCE_PAYLOAD_TYPE, AUDIENCE_SCHEMA, AUDIENCE_SCHEMA_V2, AUDIENCE_SCHEMA_V3,
    MAX_ENVELOPE_BYTES, MAX_SIGNATURES, PAYLOAD_TYPE_V4, PAYLOAD_TYPE_V5, SCHEMA_V4, SCHEMA_V5,
    TRAP_CATALOGUE_PAYLOAD_TYPE,
};
use serde_json::{json, Value};

/// Every payload schema file, with the definition its `content` refers to.
fn payload_schemas() -> Vec<(&'static str, Value, &'static str)> {
    let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap();
    vec![
        ("bundle-v4", parse(PAYLOAD_SCHEMA_V4_JSON), "BundleContent"),
        ("bundle-v5", parse(PAYLOAD_SCHEMA_V5_JSON), "BundleContent"),
        (
            "audience-bundle-v1",
            parse(AUDIENCE_PAYLOAD_SCHEMA_JSON),
            "AudienceBundleContent",
        ),
        (
            "audience-bundle-v2",
            parse(AUDIENCE_PAYLOAD_SCHEMA_V2_JSON),
            "AudienceBundleContent",
        ),
        (
            "audience-bundle-v3",
            parse(AUDIENCE_PAYLOAD_SCHEMA_V3_JSON),
            "AudienceBundleContent",
        ),
    ]
}

fn refs(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::Object(m) => {
            for (k, v) in m {
                match (k.as_str(), v.as_str()) {
                    ("$ref", Some(r)) => out.push(r.trim_start_matches("#/$defs/").to_string()),
                    _ => refs(v, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| refs(v, out)),
        _ => {}
    }
}

/// The definitions reachable from `start`, `start` included.
fn reachable(schema: &Value, start: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut todo = vec![start.to_string()];
    while let Some(name) = todo.pop() {
        if seen.contains(&name) {
            continue;
        }
        refs(&schema["$defs"][&name], &mut todo);
        seen.push(name);
    }
    seen
}

/// Every subschema inside `node`, `node` included.
fn every_node<'a>(node: &'a Value, out: &mut Vec<&'a Value>) {
    out.push(node);
    match node {
        Value::Object(m) => m.values().for_each(|v| every_node(v, out)),
        Value::Array(items) => items.iter().for_each(|v| every_node(v, out)),
        _ => {}
    }
}

#[test]
fn every_content_object_is_closed_and_the_top_level_is_open() {
    for (file, schema, content) in payload_schemas() {
        for name in reachable(&schema, content) {
            let mut nodes = Vec::new();
            every_node(&schema["$defs"][&name], &mut nodes);
            for n in nodes.iter().filter(|n| n.get("properties").is_some()) {
                assert_eq!(n["additionalProperties"], json!(false), "{file}: {name}");
            }
        }
        // A consumer ignores a top-level field it does not know (ADR-0027 decision 7), and meta is
        // read through serde.
        assert!(schema.get("additionalProperties").is_none(), "{file}");
        assert!(
            schema["$defs"]["BundleMeta"]
                .get("additionalProperties")
                .is_none(),
            "{file}"
        );
    }
}

#[test]
fn no_content_member_admits_null() {
    for (file, schema, content) in payload_schemas() {
        for name in reachable(&schema, content) {
            let mut nodes = Vec::new();
            every_node(&schema["$defs"][&name], &mut nodes);
            for n in nodes {
                assert_ne!(n.get("type"), Some(&json!("null")), "{file}: {name}");
                if let Some(Value::Array(types)) = n.get("type") {
                    assert!(!types.contains(&json!("null")), "{file}: {name}");
                }
            }
        }
    }
}

/// A member serde fills from a default but the serialiser always writes is refused when absent,
/// so the schema requires it and offers no default.
#[test]
fn members_always_written_are_required_without_a_default() {
    let cases = [
        ("bundle-v4", "BundleAudience", "access"),
        ("bundle-v4", "BundleAudience", "scopes"),
        ("bundle-v4", "BundleAudience", "endpoints"),
        ("bundle-v4", "BundleAudience", "rules"),
        ("bundle-v5", "BundleEgress", "rules"),
        ("audience-bundle-v1", "AudienceCredential", "format"),
        ("audience-bundle-v1", "AudienceCredential", "extraHeaders"),
        ("audience-bundle-v3", "AudienceDefinition", "rules"),
    ];
    let schemas = payload_schemas();
    for (file, def, member) in cases {
        let (_, schema, _) = schemas.iter().find(|(f, _, _)| *f == file).unwrap();
        let d = &schema["$defs"][def];
        let required = d["required"].as_array().unwrap();
        assert!(required.contains(&json!(member)), "{file}: {def}.{member}");
        assert!(
            d["properties"][member].get("default").is_none(),
            "{file}: {def}.{member}"
        );
    }
}

/// A member the serialiser leaves out at its default is refused when written out.
#[test]
fn members_left_out_at_their_default_refuse_it() {
    let schemas = payload_schemas();
    let get = |file: &str| &schemas.iter().find(|(f, _, _)| *f == file).unwrap().1;
    for file in ["bundle-v4", "bundle-v5"] {
        let defs = &get(file)["$defs"];
        assert_eq!(
            defs["BundleContent"]["properties"]["includes"]["minItems"],
            1
        );
        assert_eq!(defs["Sources"]["properties"]["grants"]["minProperties"], 1);
    }
    assert_eq!(
        get("bundle-v5")["$defs"]["BundleEgress"]["properties"]["keyExchange"]["not"],
        json!({"const": "hybrid-first"})
    );
    for file in [
        "audience-bundle-v1",
        "audience-bundle-v2",
        "audience-bundle-v3",
    ] {
        assert_eq!(
            get(file)["$defs"]["AudienceDefinition"]["properties"]["role"]["not"],
            json!({"const": "api"}),
            "{file}"
        );
    }
    assert_eq!(
        get("audience-bundle-v3")["$defs"]["AudienceDefinition"]["properties"]["keyExchange"]
            ["not"],
        json!({"const": "hybrid-first"})
    );
}

#[test]
fn every_integer_carries_its_maximum() {
    for (file, schema, _) in payload_schemas() {
        let mut nodes = Vec::new();
        every_node(&schema, &mut nodes);
        for n in nodes {
            let Some(format) = n.get("format").and_then(Value::as_str) else {
                continue;
            };
            let max = match format {
                "uint8" => u64::from(u8::MAX),
                "uint16" => u64::from(u16::MAX),
                "uint32" => u64::from(u32::MAX),
                "uint64" => MAX_SAFE_INTEGER,
                _ => continue,
            };
            assert_eq!(n["maximum"], json!(max), "{file}: {n}");
        }
        assert_eq!(
            schema["$defs"]["BundleMeta"]["properties"]["version"]["maximum"],
            json!(MAX_SAFE_INTEGER),
            "{file}"
        );
        assert_eq!(
            schema["properties"]["contentDigest"]["pattern"], "^sha256:[0-9a-f]{64}$",
            "{file}"
        );
    }
}

#[test]
fn the_envelope_schema_carries_the_envelope_bounds() {
    let s: Value = serde_json::from_str(ENVELOPE_SCHEMA_JSON).unwrap();
    assert_eq!(s["title"], "Envelope");
    let p = &s["properties"];
    assert_eq!(p["signatures"]["minItems"], 1);
    assert_eq!(p["signatures"]["maxItems"], json!(MAX_SIGNATURES));
    let mut types: Vec<&str> = p["payloadType"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    types.sort_unstable();
    let mut want = vec![
        PAYLOAD_TYPE_V4,
        PAYLOAD_TYPE_V5,
        AUDIENCE_PAYLOAD_TYPE,
        TRAP_CATALOGUE_PAYLOAD_TYPE,
    ];
    want.sort_unstable();
    assert_eq!(types, want);
    assert_eq!(p["payload"]["maxLength"], json!(MAX_ENVELOPE_BYTES));
    assert_eq!(
        p["payload"]["pattern"],
        "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$"
    );
    let sig = &s["$defs"]["Signature"]["properties"];
    assert_eq!(sig["keyid"]["maxLength"], json!(MAX_ENVELOPE_BYTES));
    assert_eq!(sig["sig"]["maxLength"], json!(MAX_ENVELOPE_BYTES));
    assert!(
        sig["sig"].get("pattern").is_none(),
        "an undecodable sig is skipped, not refused"
    );
    assert!(s["description"]
        .as_str()
        .unwrap()
        .contains(&MAX_ENVELOPE_BYTES.to_string()));
}

// ---- A validator for the subset of JSON Schema the kit uses ---------------------------------

/// Whether `v` meets `node` of `root`: `$ref`, `type`, `const`, `enum`, `not`, `oneOf`, `anyOf`,
/// `properties`, `required`, `additionalProperties`, `items`, `minItems`, `maxItems`,
/// `minProperties`, `maximum`. `pattern` and `format` are not checked.
fn meets(root: &Value, node: &Value, v: &Value) -> Result<(), String> {
    if let Some(r) = node.get("$ref").and_then(Value::as_str) {
        let name = r.trim_start_matches("#/$defs/");
        meets(root, &root["$defs"][name], v).map_err(|e| format!("{name}: {e}"))?;
    }
    if let Some(t) = node.get("type") {
        let types: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let is = |ty: &str| match ty {
            "null" => v.is_null(),
            "boolean" => v.is_boolean(),
            "integer" => v.is_u64() || v.is_i64(),
            "number" => v.is_number(),
            "string" => v.is_string(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            _ => false,
        };
        if !types.iter().any(|ty| is(ty)) {
            return Err(format!("{v} is not {t}"));
        }
    }
    if let Some(c) = node.get("const") {
        if c != v {
            return Err(format!("{v} is not {c}"));
        }
    }
    if let Some(Value::Array(e)) = node.get("enum") {
        if !e.contains(v) {
            return Err(format!("{v} is not one of {e:?}"));
        }
    }
    if let Some(n) = node.get("not") {
        if meets(root, n, v).is_ok() {
            return Err(format!("{v} meets not {n}"));
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(Value::Array(alts)) = node.get(key) {
            let ok = alts.iter().filter(|a| meets(root, a, v).is_ok()).count();
            if ok == 0 || (key == "oneOf" && ok > 1) {
                return Err(format!("{v} meets {ok} of {key}"));
            }
        }
    }
    if let Some(max) = node.get("maximum").and_then(Value::as_u64) {
        if v.as_u64().is_some_and(|n| n > max) {
            return Err(format!("{v} is above {max}"));
        }
    }
    if let Value::Array(items) = v {
        if let Some(min) = node.get("minItems").and_then(Value::as_u64) {
            if (items.len() as u64) < min {
                return Err(format!("fewer than {min} items"));
            }
        }
        if let Some(max) = node.get("maxItems").and_then(Value::as_u64) {
            if items.len() as u64 > max {
                return Err(format!("more than {max} items"));
            }
        }
        if let Some(item) = node.get("items") {
            for i in items {
                meets(root, item, i)?;
            }
        }
    }
    if let Value::Object(members) = v {
        if let Some(min) = node.get("minProperties").and_then(Value::as_u64) {
            if (members.len() as u64) < min {
                return Err(format!("fewer than {min} members"));
            }
        }
        for r in node
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let r = r.as_str().unwrap_or_default();
            if !members.contains_key(r) {
                return Err(format!("no {r}"));
            }
        }
        let props = node.get("properties").and_then(Value::as_object);
        for (k, m) in members {
            match (
                props.and_then(|p| p.get(k)),
                node.get("additionalProperties"),
            ) {
                (Some(p), _) => meets(root, p, m).map_err(|e| format!("{k}: {e}"))?,
                (None, Some(Value::Bool(false))) => return Err(format!("{k} is not modelled")),
                (None, Some(extra @ Value::Object(_))) => meets(root, extra, m)?,
                (None, _) => {}
            }
        }
    }
    Ok(())
}

/// The payload a vector's envelope carries, as JSON.
fn payload_of(v: &Vector) -> Value {
    serde_json::from_slice(&STANDARD.decode(&v.envelope.payload).unwrap()).unwrap()
}

/// The schema file for a payload, chosen by its schema string.
fn schema_for(payload: &Value) -> Value {
    let text = match payload["schema"].as_str().unwrap() {
        s if s == SCHEMA_V4 => PAYLOAD_SCHEMA_V4_JSON,
        s if s == SCHEMA_V5 => PAYLOAD_SCHEMA_V5_JSON,
        s if s == AUDIENCE_SCHEMA => AUDIENCE_PAYLOAD_SCHEMA_JSON,
        s if s == AUDIENCE_SCHEMA_V2 => AUDIENCE_PAYLOAD_SCHEMA_V2_JSON,
        s if s == AUDIENCE_SCHEMA_V3 => AUDIENCE_PAYLOAD_SCHEMA_V3_JSON,
        other => panic!("no schema file for {other}"),
    };
    serde_json::from_str(text).unwrap()
}

fn every_vector() -> Vec<Vector> {
    let mut all = suite().unwrap().vectors;
    all.extend(audience_suite().unwrap().vectors);
    all
}

#[test]
fn every_accepted_payload_meets_its_schema_and_every_envelope_the_envelope_schema() {
    let envelope_schema: Value = serde_json::from_str(ENVELOPE_SCHEMA_JSON).unwrap();
    for v in every_vector() {
        if !matches!(v.expect, Expect::Accepted { .. }) {
            continue;
        }
        let payload = payload_of(&v);
        let schema = schema_for(&payload);
        meets(&schema, &schema, &payload).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        let env = serde_json::to_value(&v.envelope).unwrap();
        meets(&envelope_schema, &envelope_schema, &env)
            .unwrap_or_else(|e| panic!("{}: {e}", v.name));
    }
}

/// The vectors the verifier refuses for the form of their content, or a number past its bound,
/// fail the schema too: a consumer that validates refuses them without the signature.
#[test]
fn the_schemas_refuse_what_the_verifier_refuses_for_its_form() {
    let refused_by_schema = [
        "v4-refused-without-subjects",
        "v4-refused-null-member-digested",
        "v4-refused-unmodelled-member",
        "v4-refused-default-member-absent",
        "v4-refused-default-member-written",
        "v4-refused-integer-above-max-safe",
        "v5-refused-key-exchange-unknown",
        "v5-refused-key-exchange-hybrid-first-written",
        "refused-version-above-max-safe",
        "refused-null-member-digested",
        "refused-unmodelled-member-digested",
        "refused-default-member-absent",
        "refused-key-exchange-unknown",
        "refused-key-exchange-hybrid-first-written",
        "refused-ca-sha256-malformed",
    ];
    let all = every_vector();
    for name in refused_by_schema {
        let matching: Vec<&Vector> = all.iter().filter(|v| v.name == name).collect();
        assert!(!matching.is_empty(), "no vector {name}");
        for v in matching {
            let payload = payload_of(v);
            let schema = schema_for(&payload);
            let mut failed = meets(&schema, &schema, &payload).is_err();
            // `pattern` is not checked by this validator; `refused-ca-sha256-malformed` breaks its
            // pattern only, so it is checked by hand.
            if name == "refused-ca-sha256-malformed" {
                let ca = payload["caSha256"].as_str().unwrap();
                failed = !ca
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
            }
            assert!(failed, "{name}: its payload meets the schema");
        }
    }
}

/// The base64 vectors are payloads a lenient decoder reads as the signed bytes, refused because
/// only canonical padded standard base64 is read; the envelope schema's pattern says the same.
#[test]
fn the_base64_vectors_differ_from_the_canonical_encoding_only() {
    let s = suite().unwrap();
    let get = |name: &str| s.vectors.iter().find(|v| v.name == name).unwrap();
    let unpadded = &get("refused-payload-base64-unpadded").envelope.payload;
    assert!(!unpadded.ends_with('='));
    assert_ne!(unpadded.len() % 4, 0);
    let trailing = &get("refused-payload-base64-trailing-bits").envelope.payload;
    assert!(trailing.ends_with("=="));
    assert!(STANDARD.decode(trailing).is_err());
    assert!(STANDARD.decode(unpadded).is_err());
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    assert_eq!(
        lenient.decode(trailing).unwrap(),
        lenient.decode(unpadded).unwrap(),
        "both carry the same signed bytes"
    );
}
