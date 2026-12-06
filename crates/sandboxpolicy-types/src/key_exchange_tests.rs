#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{AudienceDefinition, EgressRule};

#[test]
fn the_default_is_hybrid_first() {
    assert_eq!(KeyExchange::default(), KeyExchange::HybridFirst);
    assert!(KeyExchange::default().is_hybrid_first());
    assert!(!KeyExchange::HybridOnly.is_hybrid_first());
}

#[test]
fn the_values_are_written_in_kebab_case() {
    assert_eq!(
        serde_json::to_value(KeyExchange::HybridFirst).unwrap(),
        "hybrid-first"
    );
    assert_eq!(
        serde_json::to_value(KeyExchange::HybridOnly).unwrap(),
        "hybrid-only"
    );
    for k in [KeyExchange::HybridFirst, KeyExchange::HybridOnly] {
        assert_eq!(KeyExchange::parse(k.as_str()), Some(k));
        assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
    }
}

/// An unknown value is refused, never read as the default (ADR-0034, decision 4).
#[test]
fn an_unknown_value_does_not_parse() {
    for bad in ["classical", "Hybrid-Only", "hybrid_only", "hybridOnly", ""] {
        assert!(
            serde_json::from_value::<KeyExchange>(serde_json::json!(bad)).is_err(),
            "{bad:?}"
        );
        assert_eq!(KeyExchange::parse(bad), None, "{bad:?}");
    }
}

/// Absent means `hybrid-first`, and only `hybrid-only` is written, so an egress entry without the
/// setting serialises as it did before (ADR-0034, decision 3).
#[test]
fn an_egress_entry_writes_the_setting_only_when_hybrid_only() {
    let plain: EgressRule = serde_json::from_value(serde_json::json!({
        "endpoint": "api.foo.io:443",
    }))
    .unwrap();
    assert_eq!(plain.key_exchange, KeyExchange::HybridFirst);
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        serde_json::json!({"endpoint": "api.foo.io:443", "rules": []})
    );

    let first: EgressRule = serde_json::from_value(serde_json::json!({
        "endpoint": "api.foo.io:443",
        "keyExchange": "hybrid-first",
    }))
    .unwrap();
    assert_eq!(first, plain, "hybrid-first written out reads as absent");

    let only = EgressRule {
        key_exchange: KeyExchange::HybridOnly,
        ..plain
    };
    assert_eq!(
        serde_json::to_value(&only).unwrap()["keyExchange"],
        "hybrid-only"
    );
}

#[test]
fn an_egress_entry_with_an_unknown_value_is_refused() {
    let r = serde_json::from_value::<EgressRule>(serde_json::json!({
        "endpoint": "api.foo.io:443",
        "keyExchange": "classical-only",
    }));
    assert!(r.is_err());
}

fn definition_json() -> serde_json::Value {
    serde_json::json!({
        "credential": {"backend": "none", "placement": "proxy"},
        "endpoints": ["api.foo.io:443"],
        "maxTtlSeconds": 900,
    })
}

#[test]
fn an_audience_definition_writes_the_setting_only_when_hybrid_only() {
    let mut def: AudienceDefinition = serde_json::from_value(definition_json()).unwrap();
    assert_eq!(def.key_exchange, KeyExchange::HybridFirst);
    assert!(serde_json::to_value(&def)
        .unwrap()
        .get("keyExchange")
        .is_none());
    def.key_exchange = KeyExchange::HybridOnly;
    assert_eq!(
        serde_json::to_value(&def).unwrap()["keyExchange"],
        "hybrid-only"
    );
}

#[test]
fn an_audience_definition_with_an_unknown_value_is_refused() {
    let mut json = definition_json();
    json["keyExchange"] = serde_json::json!("pqc");
    assert!(serde_json::from_value::<AudienceDefinition>(json).is_err());
}
