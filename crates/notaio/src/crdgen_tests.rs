// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Tests for `crdgen` (src/bin/crdgen.rs). The file sits outside `src/bin/` so that Cargo does not
//! take it for a binary of its own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use serde_json::{json, Value};

/// Every schema node in `v`, with its path, depth first.
fn nodes<'a>(v: &'a Value, path: String, out: &mut Vec<(String, &'a Value)>) {
    match v {
        Value::Object(map) => {
            out.push((path.clone(), v));
            for (k, child) in map {
                nodes(child, format!("{path}/{k}"), out);
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                nodes(child, format!("{path}/{i}"), out);
            }
        }
        _ => {}
    }
}

fn all_nodes(crds: &[Value]) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    for crd in crds {
        let kind = crd["spec"]["names"]["kind"].as_str().unwrap().to_string();
        nodes(crd, kind, &mut out);
    }
    out
}

fn pattern() -> regex::Regex {
    regex::Regex::new(TIMESTAMP_PATTERN).unwrap()
}

fn jiff_accepts(s: &str) -> bool {
    serde_json::from_value::<jiff::Timestamp>(Value::String(s.to_string())).is_ok()
}

#[test]
fn every_u32_field_has_a_maximum() {
    // Every non-negative integer: what schemars emitted as uint8 to uint64. Without a maximum the
    // API server admits a value serde refuses, and one such object used to stop a whole watch.
    let crds = crds().unwrap();
    let mut unsigned = 0;
    for (path, node) in all_nodes(&crds) {
        let is_integer = node.get("type").and_then(Value::as_str) == Some("integer");
        let non_negative = node.get("minimum").and_then(Value::as_f64) == Some(0.0);
        if !(is_integer && non_negative) {
            continue;
        }
        unsigned += 1;
        let max = node
            .get("maximum")
            .and_then(Value::as_f64)
            .unwrap_or_else(|| panic!("{path}: a non-negative integer with no maximum"));
        // Never above what the API server stores.
        assert!(max <= i64::MAX as f64, "{path}: maximum {max} above int64");
    }
    assert!(unsigned > 0, "found no unsigned field: the walk is broken");
}

#[test]
fn a_u32_field_is_bounded_by_u32_max() {
    let crds = crds().unwrap();
    let max = &crds[1]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
        ["properties"]["lease"]["properties"]["maxDurationSeconds"];
    assert_eq!(max["format"], "int64");
    assert_eq!(max["maximum"].as_u64(), Some(u64::from(u32::MAX)));
}

#[test]
fn the_u64_maximum_is_exact_as_a_float_and_fits_int64() {
    // A CRD's maximum is a float64: the bound must survive the conversion unchanged, and stay
    // below 2^63, where an int64 ends.
    let max = UINT64_MAXIMUM as f64;
    assert_eq!(max as u64, UINT64_MAXIMUM);
    assert!(UINT64_MAXIMUM <= i64::MAX as u64);
    // And it is the largest such value: the next float up is 2^63, one past i64::MAX.
    assert_eq!(f64::from_bits(max.to_bits() + 1), 2f64.powi(63));
}

#[test]
fn no_unsigned_format_is_left() {
    let crds = crds().unwrap();
    for (path, node) in all_nodes(&crds) {
        if let Some(f) = node.get("format").and_then(Value::as_str) {
            assert!(!f.starts_with("uint"), "{path}: format {f}");
        }
    }
}

#[test]
fn every_timestamp_has_the_pattern() {
    let crds = crds().unwrap();
    let mut timestamps = Vec::new();
    for (path, node) in all_nodes(&crds) {
        if node.get("format").and_then(Value::as_str) != Some(DATE_TIME) {
            continue;
        }
        assert_eq!(
            node.get("pattern").and_then(Value::as_str),
            Some(TIMESTAMP_PATTERN),
            "{path}"
        );
        timestamps.push(path);
    }
    assert!(
        timestamps
            .iter()
            .any(|p| p.starts_with("KnobGrant/") && p.ends_with("/expiresAt")),
        "KnobGrant spec.expiresAt is a timestamp: {timestamps:?}"
    );
}

#[test]
fn what_the_pattern_accepts_jiff_parses() {
    for s in [
        "2026-12-21T00:00:00Z",
        "2026-12-21T23:59:59.1Z",
        "2026-12-21T23:59:59.123456789Z",
        "2026-02-28T12:00:00+23:59",
        "2026-02-28T12:00:00-23:59",
        "2026-02-28T12:00:00+00:00",
        "2026-02-28T12:00:00-00:00",
        "0000-01-01T00:00:00+23:59",
        "9998-12-31T23:59:59.999999999-23:59",
        "1970-01-01T00:00:00Z",
    ] {
        assert!(pattern().is_match(s), "{s} should match");
        assert!(jiff_accepts(s), "{s} matches, so jiff must parse it");
    }
}

#[test]
fn what_jiff_refuses_the_pattern_refuses() {
    for s in [
        // Ten fractional digits.
        "2027-01-01T00:00:00.1234567890Z",
        // An offset past 23:59.
        "2027-01-01T00:00:00+99:00",
        // Past jiff's range.
        "9999-12-31T23:00:00Z",
        "9999-12-31T23:00:00-23:59",
    ] {
        assert!(!jiff_accepts(s), "{s}: jiff was expected to refuse it");
        assert!(!pattern().is_match(s), "{s} must not match");
    }
    // Forms jiff may accept but the API server and the pattern keep out, so the two never disagree
    // the dangerous way round.
    for s in [
        "2027-01-01T00:00:00+24:00",
        "2027-01-01t00:00:00z",
        "2027-01-01 00:00:00Z",
        "2027-01-01T00:00Z",
        "not-a-date",
    ] {
        assert!(!pattern().is_match(s), "{s} must not match");
    }
}

#[test]
fn what_the_controller_writes_matches_the_pattern() {
    // Status timestamps are written by the controller: its own serialisation must be admitted.
    for t in [
        jiff::Timestamp::from_second(0).unwrap(),
        jiff::Timestamp::from_second(1_800_000_000).unwrap(),
        jiff::Timestamp::new(1_800_000_000, 1).unwrap(),
        jiff::Timestamp::new(1_800_000_000, 999_999_999).unwrap(),
        jiff::Timestamp::new(1_800_000_000, 500_000_000).unwrap(),
    ] {
        let s = serde_json::to_value(t).unwrap();
        let s = s.as_str().unwrap();
        assert!(pattern().is_match(s), "{s}");
    }
}

#[test]
fn a_bound_already_present_is_kept() {
    let mut v = json!({
        "type": "integer", "format": "uint32", "minimum": 0.0, "maximum": 300.0,
        "properties": { "at": { "type": "string", "format": "date-time", "pattern": "^x$" } }
    });
    harden_schema(&mut v);
    assert_eq!(v["format"], "int64");
    assert_eq!(v["maximum"], 300.0);
    assert_eq!(v["properties"]["at"]["pattern"], "^x$");
}
