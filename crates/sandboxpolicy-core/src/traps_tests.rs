// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_api::{SandboxTrapCatalogue, SandboxTrapCatalogueSpec};
use sandboxpolicy_types::{CountRange, TrapCounts, TrapGenerator, TrapVariable};

use super::*;
use crate::lint::{Severity, RULES};

fn now() -> Timestamp {
    "2026-12-04T12:00:00Z".parse().unwrap()
}

/// `now()` in Unix seconds: a changed content's version is at least this (ADR-0055).
fn clock() -> u64 {
    u64::try_from(now().as_second()).unwrap()
}

fn spec() -> SandboxTrapCatalogueSpec {
    SandboxTrapCatalogueSpec {
        ports: vec![47311],
        host_stems: vec!["acme-artifacts".into()],
        host_suffixes: vec![".acme-corp.internal".into()],
        variables: vec![TrapVariable {
            name: "ACME_DEPLOY_TOKEN".into(),
            generator: TrapGenerator::JwtSecretHex,
        }],
        counts: None,
    }
}

fn object(spec: SandboxTrapCatalogueSpec) -> SandboxTrapCatalogue {
    let mut c = SandboxTrapCatalogue::new("deployment", spec);
    c.metadata.namespace = Some("notaio-system".into());
    c.metadata.uid = Some("uid-t1".into());
    c.metadata.generation = Some(3);
    c
}

fn eval(
    c: &SandboxTrapCatalogue,
    prev_version: Option<u64>,
    prev_digest: Option<&str>,
) -> TrapCatalogueEvalOutput {
    evaluate_trap_catalogue(&TrapCatalogueEvalInput {
        now: now(),
        catalogue: c,
        prev_version,
        prev_digest,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_mins(15),
    })
}

fn ready(o: &TrapCatalogueEvalOutput) -> (String, String) {
    let c = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap();
    (c.status.clone(), c.reason.clone())
}

#[test]
fn the_three_codes_are_in_the_rules_table() {
    for code in [CODE_LENGTH, CODE_SHAPE, CODE_COUNTS] {
        assert!(RULES.iter().any(|(c, _)| *c == code), "{code}");
    }
    assert_eq!(
        (CODE_LENGTH, CODE_SHAPE, CODE_COUNTS),
        ("L040", "L041", "L042")
    );
}

/// Each code fails when its rule is weakened: one past each bound, one malformed entry of each
/// kind, one count outside its range.
#[test]
fn l040_l041_l042_each_have_a_failing_and_a_passing_case() {
    assert!(lint_trap_catalogue(&spec().catalogue()).is_empty());

    let mut long = spec();
    long.host_suffixes = (0..33).map(|i| format!(".x{i}.internal")).collect();
    let f = lint_trap_catalogue(&long.catalogue());
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].code, f[0].path.as_str()),
        ("L040", "spec.host_suffixes")
    );
    assert_eq!(f[0].severity, Severity::Error);

    let mut shape = spec();
    shape.variables[0].name = "acme_lower".into();
    let f = lint_trap_catalogue(&shape.catalogue());
    assert_eq!(
        (f[0].code, f[0].path.as_str()),
        ("L041", "spec.variables[0].name")
    );

    let mut counts = spec();
    counts.counts = Some(TrapCounts {
        ports: Some(CountRange { min: 2, max: 6 }),
        ..TrapCounts::default()
    });
    let f = lint_trap_catalogue(&counts.catalogue());
    assert_eq!(
        (f[0].code, f[0].path.as_str()),
        ("L042", "spec.counts.ports")
    );
}

#[test]
fn no_finding_and_no_status_names_an_entry() {
    let mut bad = spec();
    bad.host_stems = vec!["Secret-Stem".into()];
    bad.host_suffixes = vec!["secret-suffix.internal".into()];
    bad.variables[0].name = "secret_name".into();
    let o = eval(&object(bad), None, None);
    let shown = format!("{:?} {:?}", o.findings, o.status);
    for entry in ["Secret-Stem", "secret-suffix", "secret_name"] {
        assert!(!shown.contains(entry), "{entry} in {shown}");
    }
    assert!(o.bundle.is_none());
    assert_eq!(ready(&o), ("False".into(), "InvalidCatalogue".into()));
}

#[test]
fn a_valid_catalogue_compiles_and_its_version_moves_only_with_its_content() {
    let c = object(spec());
    let first = eval(&c, None, None);
    let b = first.bundle.as_ref().unwrap();
    assert_eq!(b.meta.version, clock(), "a first version is the clock");
    assert_eq!(b.content.catalogue.uid, "uid-t1");
    assert_eq!(b.content.catalogue.namespace, "notaio-system");
    assert_eq!(b.content.traps, spec().catalogue());
    assert_eq!(b.meta.not_after, now() + SignedDuration::from_mins(15));
    assert_eq!(ready(&first), ("True".into(), "Compiled".into()));
    let digest = first.status.bundle_digest.clone().unwrap();

    // Same content: the same version, re-signed with a fresh window.
    let again = eval(&c, Some(clock()), Some(&digest));
    assert_eq!(again.bundle.unwrap().meta.version, clock());

    // New content: the next version.
    let mut changed = spec();
    changed.ports.push(47312);
    let next = eval(&object(changed), Some(clock()), Some(&digest));
    assert_eq!(next.bundle.unwrap().meta.version, clock() + 1);
    assert_ne!(next.status.bundle_digest.unwrap(), digest);
}

#[test]
fn an_invalid_catalogue_keeps_the_last_version_in_status() {
    let mut bad = spec();
    bad.ports = vec![0];
    let o = eval(&object(bad), Some(4), Some("sha256:abc"));
    assert!(o.bundle.is_none());
    assert_eq!(o.status.bundle_version, Some(4));
    assert_eq!(o.status.bundle_digest.as_deref(), Some("sha256:abc"));
    let valid = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .unwrap();
    assert_eq!(valid.status, "False");
    assert!(
        valid.message.contains("L041 spec.ports[0]"),
        "{}",
        valid.message
    );
}

#[test]
fn an_exhausted_version_publishes_nothing() {
    let o = eval(&object(spec()), Some(u64::MAX), Some("sha256:old"));
    assert!(o.bundle.is_none());
    assert_eq!(ready(&o).1, REASON_VERSION_EXHAUSTED);
}

/// Unchanged content keeps its version only up to the largest safe integer (ADR-0038, decision 7).
#[test]
fn a_matching_digest_never_keeps_a_version_above_max_safe() {
    let c = object(spec());
    let digest = eval(&c, None, None).status.bundle_digest.unwrap();
    for prev in [1u64 << 53, u64::MAX] {
        let o = eval(&c, Some(prev), Some(&digest));
        assert!(o.bundle.is_none(), "{prev}");
        assert_eq!(ready(&o).1, "VersionExhausted");
    }
    let o = eval(&c, Some((1 << 53) - 1), Some(&digest));
    assert_eq!(o.bundle.unwrap().meta.version, (1 << 53) - 1);
}
