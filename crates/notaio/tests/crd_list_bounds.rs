#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

//! Every list an author writes in the checked-in CRDs has a `maxItems` (ADR-0039), so a list that
//! lands without one fails here, and every rule path has a `maxLength`. Read from `deploy/crds/`,
//! the generated YAML the API server is given.

use serde_json::Value;

/// Status lists are written by the controller alone, from objects it reads, and have no bound: a
/// bound there would turn a long list into a failed status write. Each is named, so a new list
/// cannot land unbounded without being added here on purpose.
const UNBOUNDED_STATUS_LISTS: &[&str] = &[
    "KnobGrant status.conditions",
    "SandboxAudience status.conditions",
    "SandboxPolicy status.activeGrants",
    "SandboxPolicy status.conditions",
    "SandboxPolicy status.includedBy",
    "SandboxPolicy status.includes",
    "SandboxPolicy status.maxExposure.audiences",
    "SandboxPolicy status.maxExposure.audiences[].endpoints",
    "SandboxPolicy status.maxExposure.audiences[].methods",
    "SandboxPolicy status.maxExposure.egressHosts",
    "SandboxPolicy status.maxExposure.tools",
    "SandboxProfile status.conditions",
    "SandboxTrapCatalogue status.conditions",
];

/// A schema path and the bound found there, if any.
type Bounds = Vec<(String, Option<u64>)>;

fn crds() -> Vec<Value> {
    let p = format!(
        "{}/../../deploy/crds/sandbox.firestoned.io.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    serde_saphyr::from_multiple(&text).unwrap()
}

/// Every array in `schema` as `(path, maxItems)`, and every rule path string as
/// `(path, maxLength)`, below `at`.
fn walk(schema: &Value, at: &str, arrays: &mut Bounds, rule_paths: &mut Bounds) {
    let Some(obj) = schema.as_object() else {
        return;
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("array") => arrays.push((at.to_string(), obj.get("maxItems").and_then(Value::as_u64))),
        Some("string") if at.ends_with("rules[].path") => {
            rule_paths.push((at.to_string(), obj.get("maxLength").and_then(Value::as_u64)));
        }
        _ => {}
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            let next = if at.is_empty() {
                k.clone()
            } else {
                format!("{at}.{k}")
            };
            walk(v, &next, arrays, rule_paths);
        }
    }
    if let Some(items) = obj.get("items") {
        walk(items, &format!("{at}[]"), arrays, rule_paths);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        for v in obj.get(key).and_then(Value::as_array).into_iter().flatten() {
            walk(v, at, arrays, rule_paths);
        }
    }
    if let Some(v) = obj.get("additionalProperties").filter(|v| v.is_object()) {
        walk(v, &format!("{at}{{}}"), arrays, rule_paths);
    }
}

fn collect() -> (Bounds, Bounds) {
    let mut arrays = Vec::new();
    let mut rule_paths = Vec::new();
    for crd in crds() {
        let kind = crd["spec"]["names"]["kind"].as_str().unwrap().to_string();
        for version in crd["spec"]["versions"].as_array().unwrap() {
            let schema = &version["schema"]["openAPIV3Schema"];
            let mut a = Vec::new();
            let mut r = Vec::new();
            walk(schema, "", &mut a, &mut r);
            arrays.extend(a.into_iter().map(|(p, m)| (format!("{kind} {p}"), m)));
            rule_paths.extend(r.into_iter().map(|(p, m)| (format!("{kind} {p}"), m)));
        }
    }
    (arrays, rule_paths)
}

#[test]
fn every_list_in_the_crds_has_max_items() {
    let (arrays, _) = collect();
    // Not vacuous: the walk finds the lists this test exists for.
    for expected in [
        "SandboxAudience spec.rules",
        "SandboxPolicy spec.audiences[].rules",
        "SandboxPolicy spec.audiences[].endpoints",
        "ExposureCeiling spec.audiences",
    ] {
        assert!(
            arrays.iter().any(|(p, _)| p == expected),
            "{expected} not found in {arrays:?}"
        );
    }
    let unbounded: Vec<&str> = arrays
        .iter()
        .filter(|(p, m)| m.is_none() && !UNBOUNDED_STATUS_LISTS.contains(&p.as_str()))
        .map(|(p, _)| p.as_str())
        .collect();
    assert!(
        unbounded.is_empty(),
        "lists without maxItems (ADR-0039): {unbounded:?}"
    );
    // A spec list is never exempt.
    for p in UNBOUNDED_STATUS_LISTS {
        assert!(!p.contains(" spec."), "{p}");
    }
}

#[test]
fn every_rule_path_in_the_crds_has_max_length() {
    let (_, rule_paths) = collect();
    assert!(
        rule_paths
            .iter()
            .any(|(p, _)| p == "SandboxPolicy spec.audiences[].rules[].path"),
        "{rule_paths:?}"
    );
    for (p, m) in &rule_paths {
        assert_eq!(*m, Some(1024), "{p}");
    }
}

#[test]
fn the_crd_bounds_are_the_lint_bounds() {
    let (arrays, _) = collect();
    let bound = |p: &str| {
        arrays
            .iter()
            .find(|(q, _)| q == p)
            .and_then(|(_, m)| *m)
            .unwrap_or_else(|| panic!("{p}"))
    };
    use sandboxpolicy_types as t;
    let max = |n: usize| u64::try_from(n).unwrap();
    for (p, want) in [
        ("SandboxAudience spec.rules", max(t::MAX_RULES)),
        ("SandboxAudience spec.endpoints", max(t::MAX_ENDPOINTS)),
        (
            "SandboxAudience spec.credential.extraHeaders",
            max(t::MAX_EXTRA_HEADERS),
        ),
        ("SandboxPolicy spec.audiences", max(t::MAX_AUDIENCES)),
        ("SandboxPolicy spec.audiences[].rules", max(t::MAX_RULES)),
        (
            "SandboxPolicy spec.audiences[].endpoints",
            max(t::MAX_ENDPOINTS),
        ),
        ("SandboxPolicy spec.audiences[].scopes", max(t::MAX_SCOPES)),
        ("SandboxPolicy spec.egress", max(t::MAX_EGRESS)),
        ("SandboxPolicy spec.egress[].rules", max(t::MAX_RULES)),
        ("SandboxPolicy spec.tools", max(t::MAX_TOOLS)),
        ("SandboxPolicy spec.subjects.groups", max(t::MAX_GROUPS)),
        ("KnobGrant spec.approvals", max(t::MAX_APPROVALS)),
        ("ExposureCeiling spec.approvals", max(t::MAX_APPROVALS)),
        (
            "ExposureCeiling spec.audiences",
            max(sandboxpolicy_api::MAX_CEILING_AUDIENCES),
        ),
        (
            "ExposureCeiling spec.audiences[].endpoints",
            max(t::MAX_ENDPOINTS),
        ),
        (
            "ExposureCeiling spec.egressHosts",
            max(sandboxpolicy_api::MAX_CEILING_EGRESS_HOSTS),
        ),
        (
            "ExposureCeiling spec.tools",
            max(sandboxpolicy_api::MAX_CEILING_TOOLS),
        ),
        (
            "SandboxTrapCatalogue spec.ports",
            max(t::MAX_CATALOGUE_ENTRIES),
        ),
        (
            "SandboxTrapCatalogue spec.host_stems",
            max(t::MAX_CATALOGUE_ENTRIES),
        ),
        (
            "SandboxTrapCatalogue spec.host_suffixes",
            max(t::MAX_CATALOGUE_SUFFIXES),
        ),
        (
            "SandboxTrapCatalogue spec.variables",
            max(t::MAX_CATALOGUE_ENTRIES),
        ),
    ] {
        assert_eq!(bound(p), want, "{p}");
    }
}
