// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Generates the raw manifests that are checked in under `deploy/`.
//!
//! `crdgen crds`      prints the five CustomResourceDefinitions.
//! `crdgen profiles`  prints the four built-in SandboxProfile objects.
//!
//! The checked-in YAML is always the output of this tool, never hand edited. CI runs
//! `make manifests-check` to fail on drift.

use kube::CustomResourceExt;
use sandboxpolicy_api::{
    ExposureCeiling, KnobGrant, SandboxAudience, SandboxPolicy, SandboxProfile,
    SandboxTrapCatalogue,
};
use sandboxpolicy_core::builtin;

/// `u32::MAX`. A `uint32` field becomes `int64` (below), and without this bound the API server
/// would admit any int64 there, which the controller then cannot decode (ADR-0037).
const UINT32_MAXIMUM: u64 = 4_294_967_295;

/// The largest `f64` at or below `i64::MAX` (2^63 - 1024). A CRD's `maximum` is a float64, and
/// `i64::MAX` itself rounds up to 2^63, past what the API server stores as int64 (ADR-0037).
const UINT64_MAXIMUM: u64 = 9_223_372_036_854_774_784;

/// Kubernetes formats for the unsigned integer formats schemars emits, and the maximum each one
/// needs. The API server does not recognise `uint8` to `uint64` and, since Kubernetes 1.36, warns on
/// every apply. The width is kept: `u8` and `u16` fit `int32`, `u32` and `u64` map to `int64`, which
/// is also every integer's storage width in the API server. schemars adds `minimum: 0`, and the
/// `maximum` for `u8` and `u16`, but no maximum for `u32` or `u64`: `crdgen` adds it, so admission
/// refuses what serde would refuse (ADR-0037).
const FORMAT_REWRITES: [(&str, &str, Option<u64>); 4] = [
    ("uint8", "int32", None),
    ("uint16", "int32", None),
    ("uint32", "int64", Some(UINT32_MAXIMUM)),
    ("uint64", "int64", Some(UINT64_MAXIMUM)),
];

/// The RFC 3339 timestamps `jiff::Timestamp` accepts, as a pattern for every `format: date-time`
/// schema. The API server's `date-time` alone admits more than nine fractional digits, offsets past
/// 23:59 and instants past jiff's range, none of which the controller can decode (ADR-0037). The
/// year stops at 9998 so that no offset carries an instant past `9999-12-30T22:00Z`, jiff's end.
const TIMESTAMP_PATTERN: &str = concat!(
    r"^([0-8][0-9]{3}|9[0-8][0-9]{2}|99[0-8][0-9]|999[0-8])",
    r"-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])",
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?",
    r"(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$",
);

/// The format schemars emits for `jiff::Timestamp`.
const DATE_TIME: &str = "date-time";

/// Makes a schema tree agree with what the controller can decode: every format Kubernetes would not
/// recognise is rewritten (`FORMAT_REWRITES`) with the maximum it needs, and every timestamp gets
/// `TIMESTAMP_PATTERN`. A bound already present is kept.
fn harden_schema(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            let format = map
                .get("format")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            if let Some(format) = format {
                if let Some((_, k8s, maximum)) =
                    FORMAT_REWRITES.iter().find(|(from, _, _)| *from == format)
                {
                    map.insert("format".to_string(), (*k8s).into());
                    if let Some(max) = maximum {
                        map.entry("maximum").or_insert_with(|| (*max).into());
                    }
                }
                if format == DATE_TIME {
                    map.entry("pattern")
                        .or_insert_with(|| TIMESTAMP_PATTERN.into());
                }
            }
            map.values_mut().for_each(harden_schema);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(harden_schema),
        _ => {}
    }
}

/// Every CRD, in the order `deploy/crds/` holds them, with its schema hardened (`harden_schema`).
fn crds() -> Result<Vec<serde_json::Value>, serde_json::Error> {
    let mut out = vec![
        serde_json::to_value(SandboxProfile::crd())?,
        serde_json::to_value(SandboxPolicy::crd())?,
        serde_json::to_value(KnobGrant::crd())?,
        serde_json::to_value(ExposureCeiling::crd())?,
        serde_json::to_value(SandboxAudience::crd())?,
        serde_json::to_value(SandboxTrapCatalogue::crd())?,
    ];
    out.iter_mut().for_each(harden_schema);
    Ok(out)
}

fn emit<T: serde::Serialize>(doc: &T) {
    // serde_saphyr emits a document without a leading separator.
    match serde_saphyr::to_string(doc) {
        Ok(s) => print!("---\n{s}"),
        Err(e) => {
            eprintln!("serialisation failed: {e}");
            std::process::exit(1);
        }
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("crds") => match crds() {
            Ok(crds) => crds.iter().for_each(emit),
            Err(e) => {
                eprintln!("serialisation failed: {e}");
                std::process::exit(1);
            }
        },
        Some("profiles") => {
            for (name, spec) in builtin::all() {
                let mut p = SandboxProfile::new(name, spec);
                p.metadata.labels = Some(
                    [(
                        "app.kubernetes.io/managed-by".to_string(),
                        "notaio".to_string(),
                    )]
                    .into(),
                );
                emit(&p);
            }
        }
        _ => {
            eprintln!("usage: crdgen <crds|profiles>");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
#[path = "../crdgen_tests.rs"]
mod tests;
