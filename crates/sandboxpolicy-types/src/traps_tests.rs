// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn variable(name: &str) -> TrapVariable {
    TrapVariable {
        name: name.to_string(),
        generator: TrapGenerator::JwtSecretHex,
    }
}

fn kinds(c: &TrapCatalogue) -> Vec<(TrapFaultKind, String)> {
    c.faults().into_iter().map(|f| (f.kind, f.path)).collect()
}

#[test]
fn the_bounds_are_the_consumers() {
    // mediatore-proto trip.rs; a change here is a schema change on both sides (ADR-0033).
    assert_eq!(MAX_CATALOGUE_ENTRIES, 64);
    assert_eq!(MAX_CATALOGUE_SUFFIXES, 32);
    assert_eq!(MAX_CATALOGUE_SUFFIX_BYTES, 128);
    assert_eq!(MAX_TRAP_VARIABLE_BYTES, 64);
    assert_eq!(PORT_COUNT, CountRange { min: 2, max: 5 });
    assert_eq!(ROUTE_COUNT, CountRange { min: 1, max: 3 });
    assert_eq!(CREDENTIAL_COUNT, CountRange { min: 3, max: 6 });
}

#[test]
fn the_wire_form_is_the_consumers_spelling() {
    let c: TrapCatalogue = serde_json::from_str(
        r#"{"ports":[47311],"host_stems":["acme-artifacts"],"host_suffixes":[".acme-corp.internal"],
            "variables":[{"name":"ACME_DEPLOY_TOKEN","generator":"jwt_secret_hex"}],
            "counts":{"credentials":{"min":3,"max":4}}}"#,
    )
    .unwrap();
    assert!(c.faults().is_empty());
    let back = serde_json::to_value(&c).unwrap();
    assert_eq!(back["variables"][0]["generator"], "jwt_secret_hex");
    assert!(
        back["counts"].get("ports").is_none(),
        "an absent range stays absent"
    );
    // An empty catalogue is valid and serialises its lists, as the consumer's does.
    let empty: TrapCatalogue = serde_json::from_str("{}").unwrap();
    assert_eq!(
        serde_json::to_string(&empty).unwrap(),
        r#"{"ports":[],"host_stems":[],"host_suffixes":[],"variables":[]}"#
    );
    // Every generator of the consumer's set, by its name.
    for name in [
        "aws_access_key_id",
        "aws_secret_access_key",
        "github_pat",
        "github_fine_grained_pat",
        "gitlab_pat",
        "npm_token",
        "pypi_token",
        "docker_auth",
        "kube_bearer",
        "hf_token",
        "openai_key",
        "stripe_secret_key",
        "slack_bot_token",
        "google_api_key",
        "azure_storage_connection",
        "postgres_url",
        "jwt_secret_hex",
        "netrc_password",
    ] {
        let g: TrapGenerator = serde_json::from_value(serde_json::json!(name)).unwrap();
        assert_eq!(serde_json::to_value(g).unwrap(), name);
    }
}

#[test]
fn unknown_fields_and_generators_are_refused() {
    for raw in [
        r#"{"ports":[1],"extra":true}"#,
        r#"{"hostStems":["a"]}"#,
        r#"{"variables":[{"name":"A","generator":"literal"}]}"#,
        r#"{"variables":[{"name":"A","generator":"jwt_secret_hex","value":"x"}]}"#,
        r#"{"counts":{"ports":{"min":2,"max":3,"step":1}}}"#,
    ] {
        assert!(serde_json::from_str::<TrapCatalogue>(raw).is_err(), "{raw}");
    }
}

#[test]
fn each_list_is_refused_one_past_its_bound_and_accepted_at_it() {
    let at = TrapCatalogue {
        ports: (1..=64).collect(),
        host_stems: (0..64).map(|i| format!("s{i}")).collect(),
        host_suffixes: (0..32).map(|i| format!(".x{i}.internal")).collect(),
        variables: (0..64).map(|i| variable(&format!("V{i}"))).collect(),
        counts: None,
    };
    assert!(at.faults().is_empty(), "{:?}", at.faults());
    let mut over = at.clone();
    over.ports.push(65);
    over.host_stems.push("s64".into());
    over.host_suffixes.push(".x32.internal".into());
    over.variables.push(variable("V64"));
    assert_eq!(
        kinds(&over),
        vec![
            (TrapFaultKind::Length, "ports".into()),
            (TrapFaultKind::Length, "host_stems".into()),
            (TrapFaultKind::Length, "host_suffixes".into()),
            (TrapFaultKind::Length, "variables".into()),
        ]
    );
}

#[test]
fn each_entry_shape_is_checked_and_the_fault_never_holds_the_entry() {
    let long_label = "a".repeat(64);
    let long_suffix = format!(".{}.{}.c", "b".repeat(63), "c".repeat(63));
    assert!(long_suffix.len() > MAX_CATALOGUE_SUFFIX_BYTES);
    let c = TrapCatalogue {
        ports: vec![1, 0],
        host_stems: vec![
            "ok-stem".into(),
            "Upper".into(),
            "-dash".into(),
            long_label.clone(),
            String::new(),
        ],
        host_suffixes: vec![
            ".ok.internal".into(),
            "no-dot.internal".into(),
            ".".into(),
            ".bad..double".into(),
            long_suffix.clone(),
        ],
        variables: vec![
            variable("OK_NAME"),
            variable("lower"),
            variable("_X"),
            variable(&format!("A{}", "B".repeat(64))),
            variable("HAS-DASH"),
        ],
        counts: None,
    };
    let found = kinds(&c);
    let expected: Vec<(TrapFaultKind, String)> = [
        "ports[1]",
        "host_stems[1]",
        "host_stems[2]",
        "host_stems[3]",
        "host_stems[4]",
        "host_suffixes[1]",
        "host_suffixes[2]",
        "host_suffixes[3]",
        "host_suffixes[4]",
        "variables[1].name",
        "variables[2].name",
        "variables[3].name",
        "variables[4].name",
    ]
    .into_iter()
    .map(|p| (TrapFaultKind::Shape, p.to_string()))
    .collect();
    assert_eq!(found, expected);
    for f in c.faults() {
        for secret in [
            "Upper",
            "-dash",
            "no-dot",
            "bad..double",
            "lower",
            "HAS-DASH",
        ] {
            assert!(
                !f.message.contains(secret) && !f.path.contains(secret),
                "{f:?}"
            );
        }
        assert!(!f.message.contains(&long_label), "{f:?}");
    }
    // The longest valid name and suffix pass.
    let edge = TrapCatalogue {
        host_suffixes: vec![format!(".{}.{}", "b".repeat(63), "c".repeat(63))],
        variables: vec![variable(&format!("A{}", "B".repeat(63)))],
        ..TrapCatalogue::default()
    };
    assert_eq!(edge.host_suffixes[0].len(), MAX_CATALOGUE_SUFFIX_BYTES);
    assert!(edge.faults().is_empty(), "{:?}", edge.faults());
}

#[test]
fn counts_must_sit_inside_the_built_in_ranges() {
    let with = |ports, routes, credentials| TrapCatalogue {
        counts: Some(TrapCounts {
            ports,
            routes,
            credentials,
        }),
        ..TrapCatalogue::default()
    };
    let r = |min, max| Some(CountRange { min, max });
    assert!(with(r(2, 5), r(1, 3), r(3, 6)).faults().is_empty());
    assert!(with(None, None, None).faults().is_empty());
    assert_eq!(
        kinds(&with(r(1, 5), r(1, 4), r(4, 3))),
        vec![
            (TrapFaultKind::Counts, "counts.ports".into()),
            (TrapFaultKind::Counts, "counts.routes".into()),
            (TrapFaultKind::Counts, "counts.credentials".into()),
        ]
    );
}

#[test]
fn validate_names_the_first_fault_by_field() {
    let c = TrapCatalogue {
        ports: vec![0],
        ..TrapCatalogue::default()
    };
    assert_eq!(c.validate().unwrap_err(), "traps.ports[0]: a port is zero");
    assert!(TrapCatalogue::default().validate().is_ok());
}
