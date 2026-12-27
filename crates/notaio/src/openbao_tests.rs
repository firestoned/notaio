#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;

use super::*;

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |name| map.get(name).cloned()
}

#[test]
fn no_signer_configured() {
    assert!(matches!(choose_signer(env(&[])), Ok(SignerChoice::None)));
}

#[test]
fn development_signer_with_its_default_key_id() {
    let c = choose_signer(env(&[
        ("NOTAIO_SIGNING_KEY_FILE", "/k/seed"),
        ("NOTAIO_SIGNING_ML_DSA_KEY_FILE", "/k/mldsa"),
    ]))
    .unwrap();
    let SignerChoice::Development {
        key_file,
        key_id,
        ml_dsa,
    } = c
    else {
        panic!("not the development signer: {c:?}");
    };
    assert_eq!(key_file, PathBuf::from("/k/seed"));
    assert_eq!(key_id, "dev");
    assert_eq!(ml_dsa, (PathBuf::from("/k/mldsa"), "dev-mldsa".to_string()));
}

#[test]
fn openbao_signer_with_defaults() {
    let c = choose_signer(env(&[
        ("NOTAIO_OPENBAO_ADDR", "https://openbao.openbao.svc:8200"),
        ("NOTAIO_OPENBAO_CA_FILE", "/ca/ca.crt"),
        ML_DSA,
    ]))
    .unwrap();
    let SignerChoice::OpenBao(t) = c else {
        panic!("not the OpenBao signer: {c:?}");
    };
    assert_eq!(t.addr, "https://openbao.openbao.svc:8200");
    assert_eq!(t.ca_file, PathBuf::from("/ca/ca.crt"));
    assert_eq!(t.role, "notaio");
    assert_eq!(t.key, "notaio");
    assert_eq!(t.auth_path, "kubernetes");
    assert_eq!(
        t.token_file,
        PathBuf::from("/var/run/secrets/openbao/token")
    );
    assert_eq!(t.key_version, None, "unpinned signs with the latest");
    assert_eq!(
        t.ml_dsa,
        TransitKey {
            name: "notaio-mldsa".into(),
            version: None
        }
    );
}

fn openbao_with_version(v: &str) -> Result<SignerChoice, SignError> {
    choose_signer(env(&[
        ("NOTAIO_OPENBAO_ADDR", "https://openbao.openbao.svc:8200"),
        ("NOTAIO_OPENBAO_CA_FILE", "/ca/ca.crt"),
        ML_DSA,
        ("NOTAIO_OPENBAO_KEY_VERSION", v),
    ]))
}

#[test]
fn a_key_version_can_be_pinned() {
    let Ok(SignerChoice::OpenBao(t)) = openbao_with_version("3") else {
        panic!("not the OpenBao signer");
    };
    assert_eq!(t.key_version, Some(3));
}

#[test]
fn a_bad_key_version_is_refused_at_startup() {
    for bad in ["0", "-1", "v3", "latest", "", "1.5"] {
        assert!(openbao_with_version(bad).is_err(), "{bad:?} was accepted");
    }
}

#[test]
fn the_sign_request_names_the_pinned_version_only() {
    let unpinned = sign_request(b"m", None);
    assert_eq!(unpinned["input"], STANDARD.encode(b"m"));
    assert!(unpinned.get("key_version").is_none());
    assert_eq!(sign_request(b"m", Some(4))["key_version"], 4);
}

#[test]
fn a_signature_from_another_version_is_refused_when_pinned() {
    // ADR-0004, amended: a bundle signed by a version consumers may not trust is never published.
    assert!(ensure_version("notaio", "notaio:v3", Some(3)).is_ok());
    assert!(ensure_version("notaio", "notaio:v4", None).is_ok());
    let e = ensure_version("notaio", "notaio:v4", Some(3)).unwrap_err();
    assert!(e.to_string().contains("pins v3"), "{e}");
    // A prefix is not a match: v13 is not v1.
    assert!(ensure_version("notaio", "notaio:v13", Some(1)).is_err());
}

#[test]
fn both_signers_configured_is_refused() {
    // Ambiguity about which key signs is never resolved silently (ADR-0004, decision 5).
    let r = choose_signer(env(&[
        ("NOTAIO_SIGNING_KEY_FILE", "/k/seed"),
        ("NOTAIO_OPENBAO_ADDR", "https://openbao.openbao.svc:8200"),
        ("NOTAIO_OPENBAO_CA_FILE", "/ca/ca.crt"),
    ]));
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn openbao_without_a_ca_is_refused() {
    // TLS to OpenBao is verified against its own CA, never the system roots or nothing.
    let r = choose_signer(env(&[(
        "NOTAIO_OPENBAO_ADDR",
        "https://openbao.openbao.svc:8200",
    )]));
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn openbao_over_plain_http_is_refused() {
    let r = choose_signer(env(&[
        ("NOTAIO_OPENBAO_ADDR", "http://openbao.openbao.svc:8200"),
        ("NOTAIO_OPENBAO_CA_FILE", "/ca/ca.crt"),
    ]));
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn a_transit_signature_becomes_a_key_id_and_raw_bytes() {
    let raw = [9u8; 64];
    let (key_id, sig) =
        parse_signature("notaio", &format!("vault:v3:{}", STANDARD.encode(raw))).unwrap();
    // ADR-0004, decision 3: the key id names the key version.
    assert_eq!(key_id, "notaio:v3");
    assert_eq!(sig, raw.to_vec());
}

#[test]
fn malformed_transit_signatures_are_refused() {
    let good = STANDARD.encode([9u8; 64]);
    for bad in [
        format!("v1:{good}"),
        format!("vault:1:{good}"),
        format!("vault:vx:{good}"),
        "vault:v1:not base64!!".to_string(),
        format!("vault:v1:{}", STANDARD.encode([9u8; 32])),
        String::new(),
    ] {
        assert!(
            parse_signature("notaio", &bad).is_err(),
            "{bad:?} was accepted"
        );
    }
}

#[test]
fn a_login_response_gives_the_token_and_its_lifetime() {
    let body = br#"{"auth":{"client_token":"s.abc","lease_duration":900,"renewable":true}}"#;
    let (token, lease) = parse_login(body).unwrap();
    assert_eq!(token, "s.abc");
    assert_eq!(lease, 900);
}

#[test]
fn a_login_response_without_a_token_is_refused() {
    for body in [
        br#"{"auth":null}"#.as_slice(),
        br#"{"auth":{"client_token":"","lease_duration":900}}"#.as_slice(),
        b"not json".as_slice(),
    ] {
        assert!(parse_login(body).is_err());
    }
}

// ADR-0030: the second, ML-DSA-65, half of the hybrid, required since release N+1.

const ADDR: (&str, &str) = ("NOTAIO_OPENBAO_ADDR", "https://openbao.openbao.svc:8200");
const CA: (&str, &str) = ("NOTAIO_OPENBAO_CA_FILE", "/ca/ca.crt");
const ML_DSA: (&str, &str) = ("NOTAIO_OPENBAO_ML_DSA_KEY", "notaio-mldsa");

/// Release N+1 (ADR-0030, decision 7, step 4): notaio refuses to start with an Ed25519 key
/// alone, and the refusal names the variable that is missing.
#[test]
fn openbao_with_an_ed25519_key_alone_is_refused() {
    let e = openbao(&[]).unwrap_err();
    assert!(matches!(e, SignError::Config(_)), "{e:?}");
    let message = e.to_string();
    assert!(message.contains("NOTAIO_OPENBAO_ML_DSA_KEY"), "{message}");
    assert!(message.contains("ADR-0030"), "{message}");
}

#[test]
fn a_development_seed_with_an_ed25519_key_alone_is_refused() {
    let e = choose_signer(env(&[("NOTAIO_SIGNING_KEY_FILE", "/k/seed")])).unwrap_err();
    assert!(matches!(e, SignError::Config(_)), "{e:?}");
    let message = e.to_string();
    assert!(
        message.contains("NOTAIO_SIGNING_ML_DSA_KEY_FILE"),
        "{message}"
    );
}

fn openbao(extra: &[(&str, &str)]) -> Result<SignerChoice, SignError> {
    let mut pairs = vec![ADDR, CA];
    pairs.extend_from_slice(extra);
    choose_signer(env(&pairs))
}

#[test]
fn an_ml_dsa_transit_key_makes_openbao_sign_hybrid() {
    let SignerChoice::OpenBao(t) =
        openbao(&[("NOTAIO_OPENBAO_ML_DSA_KEY", "notaio-mldsa")]).unwrap()
    else {
        panic!("not the OpenBao signer");
    };
    assert_eq!(
        t.ml_dsa,
        TransitKey {
            name: "notaio-mldsa".into(),
            version: None
        }
    );
}

#[test]
fn the_ml_dsa_key_version_can_be_pinned_on_its_own() {
    let SignerChoice::OpenBao(t) = openbao(&[
        ("NOTAIO_OPENBAO_ML_DSA_KEY", "notaio-mldsa"),
        ("NOTAIO_OPENBAO_ML_DSA_KEY_VERSION", "2"),
    ])
    .unwrap() else {
        panic!("not the OpenBao signer");
    };
    assert_eq!(t.ml_dsa.version, Some(2));
    assert_eq!(t.key_version, None, "the Ed25519 pin is separate");
}

#[test]
fn an_ml_dsa_version_without_its_key_is_refused() {
    let r = openbao(&[("NOTAIO_OPENBAO_ML_DSA_KEY_VERSION", "2")]);
    assert!(r.is_err(), "{r:?}");
    let r = openbao(&[
        ("NOTAIO_OPENBAO_ML_DSA_KEY", "notaio-mldsa"),
        ("NOTAIO_OPENBAO_ML_DSA_KEY_VERSION", "0"),
    ]);
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn the_ml_dsa_key_cannot_be_the_ed25519_key() {
    let r = openbao(&[("NOTAIO_OPENBAO_ML_DSA_KEY", "notaio")]);
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn a_development_ml_dsa_seed_makes_the_development_signer_hybrid() {
    let c = choose_signer(env(&[
        ("NOTAIO_SIGNING_KEY_FILE", "/k/seed"),
        ("NOTAIO_SIGNING_ML_DSA_KEY_FILE", "/k/mldsa"),
    ]))
    .unwrap();
    let SignerChoice::Development { ml_dsa, .. } = c else {
        panic!("not the development signer: {c:?}");
    };
    assert_eq!(ml_dsa, (PathBuf::from("/k/mldsa"), "dev-mldsa".to_string()));
}

#[test]
fn an_ml_dsa_seed_without_a_development_signer_is_refused() {
    // Alone it would be an ML-DSA signer without its Ed25519 half; with OpenBao, two custodies.
    let r = choose_signer(env(&[("NOTAIO_SIGNING_ML_DSA_KEY_FILE", "/k/mldsa")]));
    assert!(r.is_err(), "{r:?}");
    let r = openbao(&[ML_DSA, ("NOTAIO_SIGNING_ML_DSA_KEY_FILE", "/k/mldsa")]);
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn an_ml_dsa_transit_signature_is_its_full_length() {
    let raw = vec![5u8; sandboxpolicy_bundle::ML_DSA_65_SIGNATURE_LEN];
    let (key_id, sig) = parse_signature_of(
        "notaio-mldsa",
        &format!("vault:v1:{}", STANDARD.encode(&raw)),
        sandboxpolicy_bundle::ML_DSA_65_SIGNATURE_LEN,
    )
    .unwrap();
    assert_eq!(key_id, "notaio-mldsa:v1");
    assert_eq!(sig, raw);
    // An Ed25519-length signature from the ML-DSA key is refused, and the reverse.
    let short = format!("vault:v1:{}", STANDARD.encode([5u8; 64]));
    assert!(parse_signature_of(
        "notaio-mldsa",
        &short,
        sandboxpolicy_bundle::ML_DSA_65_SIGNATURE_LEN
    )
    .is_err());
    assert!(parse_signature("notaio", &format!("vault:v1:{}", STANDARD.encode(&raw))).is_err());
}

#[test]
fn a_pinned_ml_dsa_version_is_enforced_and_named() {
    let e = ensure_version_of(
        "notaio-mldsa",
        "notaio-mldsa:v3",
        Some(2),
        ENV_ML_DSA_KEY_VERSION,
    )
    .unwrap_err();
    assert!(
        e.to_string().contains("NOTAIO_OPENBAO_ML_DSA_KEY_VERSION"),
        "{e}"
    );
}

/// A `transit/keys/<key>` read as OpenBao answers it: metadata and each version's public key.
fn key_read(key_type: &str, keys: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "data": {
            "name": "notaio",
            "type": key_type,
            "exportable": false,
            "latest_version": 2,
            "keys": keys,
        }
    }))
    .unwrap()
}

#[test]
fn public_keys_are_read_per_version_as_key_ids() {
    let k1 = STANDARD.encode([1u8; 32]);
    let k2 = STANDARD.encode([2u8; 32]);
    let body = key_read(
        ED25519_KEY_TYPE,
        serde_json::json!({
            "1": { "name": "ed25519", "public_key": k1, "creation_time": "2026-01-01T00:00:00Z" },
            "2": { "name": "ed25519", "public_key": k2, "creation_time": "2026-06-01T00:00:00Z" },
        }),
    );
    let keys = parse_public_keys("notaio", ED25519_KEY_TYPE, &body).unwrap();
    assert_eq!(
        keys,
        vec![
            ("notaio:v1".to_string(), vec![1u8; 32]),
            ("notaio:v2".to_string(), vec![2u8; 32]),
        ]
    );
}

#[test]
fn a_key_of_another_type_is_refused() {
    // The ML-DSA key read where the Ed25519 one was expected, or the reverse, never becomes trust.
    let body = key_read(
        ML_DSA_65_KEY_TYPE,
        serde_json::json!({ "1": { "public_key": STANDARD.encode([1u8; 32]) } }),
    );
    let err = parse_public_keys("notaio", ED25519_KEY_TYPE, &body).unwrap_err();
    assert!(matches!(err, SignError::Response(_)), "{err}");
}

#[test]
fn a_version_without_a_public_key_or_with_a_bad_one_is_refused() {
    for keys in [
        serde_json::json!({ "1": {} }),
        serde_json::json!({ "1": { "public_key": "not base64!" } }),
        serde_json::json!({ "one": { "public_key": STANDARD.encode([1u8; 32]) } }),
    ] {
        let body = key_read(ED25519_KEY_TYPE, keys.clone());
        assert!(
            parse_public_keys("notaio", ED25519_KEY_TYPE, &body).is_err(),
            "{keys}"
        );
    }
    assert!(parse_public_keys("notaio", ED25519_KEY_TYPE, b"{}").is_err());
}

// ADR-0004 decision 4, as amended by ADR-0052: what OpenBao answers reaches a policy's status
// bounded, printable and short; the whole body goes to the controller's log only.

#[test]
fn an_error_body_is_bounded_and_sanitised_in_the_message() {
    let mut body = String::from("permission denied\n\u{1b}[31mred\u{0}\t");
    body.push_str(&"\u{e9}x".repeat(40_000));
    let err = status_error(StatusCode::INTERNAL_SERVER_ERROR, body.as_bytes());
    let message = err.to_string();
    let detail = message
        .strip_prefix("OpenBao answered 500: ")
        .expect("the status stays in the message");
    assert!(detail.len() <= MAX_DETAIL_BYTES, "{} bytes", detail.len());
    assert!(
        detail.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
        "{detail:?}"
    );
    assert!(detail.starts_with("permission denied "), "{detail:?}");
    assert!(detail.ends_with("..."), "a cut detail says so: {detail:?}");
}

#[test]
fn a_short_error_body_is_kept_whole() {
    let err = status_error(StatusCode::BAD_REQUEST, b"  {\"errors\":[\"bad input\"]}\n");
    assert_eq!(
        err.to_string(),
        "OpenBao answered 400: {\"errors\":[\"bad input\"]}"
    );
}

#[test]
fn a_response_error_carrying_what_openbao_sent_is_bounded() {
    let body = serde_json::to_vec(&serde_json::json!({
        "data": { "type": "x\n".repeat(10_000), "keys": {} }
    }))
    .unwrap();
    let message = parse_public_keys("notaio", ED25519_KEY_TYPE, &body)
        .unwrap_err()
        .to_string();
    let detail = message
        .strip_prefix("unexpected response from OpenBao: ")
        .unwrap();
    assert!(detail.len() <= MAX_DETAIL_BYTES, "{} bytes", detail.len());
    assert!(detail.bytes().all(|b| b == b' ' || b.is_ascii_graphic()));
}

#[test]
fn a_transport_error_is_bounded() {
    let message = SignError::Transport("\u{7}".repeat(1_000)).to_string();
    let detail = message.strip_prefix("cannot reach OpenBao: ").unwrap();
    assert!(detail.len() <= MAX_DETAIL_BYTES);
    assert!(detail.bytes().all(|b| b == b' ' || b.is_ascii_graphic()));
}

// ADR-0004 decision 4, as amended by ADR-0052: signing with whatever version is latest is reported
// at startup, since a rotation in OpenBao then changes the key before consumers trust it.

fn transit(extra: &[(&str, &str)]) -> TransitConfig {
    let mut pairs = vec![ML_DSA];
    pairs.extend_from_slice(extra);
    match openbao(&pairs).unwrap() {
        SignerChoice::OpenBao(cfg) => cfg,
        other => panic!("not OpenBao: {other:?}"),
    }
}

#[test]
fn an_unpinned_key_version_is_reported() {
    assert_eq!(
        unpinned_key_versions(&transit(&[])),
        vec![ENV_KEY_VERSION, ENV_ML_DSA_KEY_VERSION]
    );
    assert_eq!(
        unpinned_key_versions(&transit(&[(ENV_KEY_VERSION, "2")])),
        vec![ENV_ML_DSA_KEY_VERSION]
    );
    assert_eq!(
        unpinned_key_versions(&transit(&[(ENV_ML_DSA_KEY_VERSION, "1")])),
        vec![ENV_KEY_VERSION]
    );
}

#[test]
fn pinned_key_versions_report_nothing() {
    let cfg = transit(&[(ENV_KEY_VERSION, "3"), (ENV_ML_DSA_KEY_VERSION, "1")]);
    assert!(unpinned_key_versions(&cfg).is_empty());
}
