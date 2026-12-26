// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::{
    verify_audience_bundle, verify_bundle, AudienceBundleContent, AudienceRef, BundleContent,
    BundleError, BundleMeta, PolicyRef, ProfileRef, Subjects, TrustedKeys, VerifyOptions,
};
use sandboxpolicy_types::{
    AudienceCredential, AudienceDefinition, Backend, Budgets, CredentialFormat, Lease, Placement,
};

use super::*;

fn now() -> Timestamp {
    "2026-12-03T12:00:00Z".parse().unwrap()
}

fn meta() -> BundleMeta {
    BundleMeta {
        version: 1,
        issued_at: now(),
        not_after: now() + SignedDuration::from_mins(15),
    }
}

fn policy_payload() -> BundlePayload {
    let content = BundleContent {
        policy: PolicyRef {
            namespace: "team-a".into(),
            name: "p".into(),
            uid: "uid-1".into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: "sha256:abc".into(),
        },
        knobs: Default::default(),
        audiences: vec![],
        egress: vec![],
        tools: vec![],
        lease: Lease {
            max_duration_seconds: 3600,
            max_concurrent: 1,
        },
        budgets: Budgets {
            max_tool_calls: 10,
            max_wall_clock_seconds: 3600,
            max_egress_bytes: 1024,
        },
        subjects: Subjects { groups: vec![] },
        includes: vec![],
        resources: None,
        sources: None,
    };
    BundlePayload::new(meta(), content).unwrap()
}

fn audience_payload() -> AudienceBundlePayload {
    let content = AudienceBundleContent {
        audience: AudienceRef {
            namespace: "team-a".into(),
            name: "af".into(),
            uid: "uid-a".into(),
        },
        definition: AudienceDefinition {
            role: Default::default(),
            credential: AudienceCredential {
                backend: Backend::None,
                placement: Placement::Gateway,
                format: CredentialFormat::Bearer,
                source: None,
                header: None,
                extra_headers: vec![],
                refresh: None,
            },
            endpoints: vec!["af.example.com:443".into()],
            rules: vec![],
            max_ttl_seconds: 900,
            ca_ref: None,
            key_exchange: Default::default(),
        },
    };
    AudienceBundlePayload::new(meta(), content).unwrap()
}

fn ed() -> Ed25519Signer {
    Ed25519Signer::from_seed("dev", [1u8; 32])
}

fn ml() -> MlDsa65Signer {
    MlDsa65Signer::from_seed("dev-mldsa", [2u8; 32])
}

fn both_keys() -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert("dev", ed().verifying_key_bytes()).unwrap();
    k.insert_ml_dsa_65("dev-mldsa", &ml().verifying_key_bytes())
        .unwrap();
    k
}

/// What a consumer does when it sets nothing: both halves required (ADR-0030, release N+1).
fn default_opts() -> VerifyOptions {
    VerifyOptions::at(now())
}

#[tokio::test]
async fn the_development_signer_signs_both_halves() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let env = s.sign(&policy_payload()).await.unwrap();
    assert_eq!(env.signatures.len(), 2);
    verify_bundle(&env, &both_keys(), &default_opts()).unwrap();
    let env = s.sign_audience(&audience_payload()).await.unwrap();
    assert_eq!(env.signatures.len(), 2);
    verify_audience_bundle(&env, &both_keys(), &default_opts()).unwrap();
}

/// Each half is needed: a consumer that trusts only one of the development keys refuses the
/// bundle, so neither signature is decoration.
#[tokio::test]
async fn a_consumer_missing_either_development_key_refuses_the_bundle() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let env = s.sign(&policy_payload()).await.unwrap();
    let mut ed_only = TrustedKeys::new();
    ed_only.insert("dev", ed().verifying_key_bytes()).unwrap();
    let mut ml_only = TrustedKeys::new();
    ml_only
        .insert_ml_dsa_65("dev-mldsa", &ml().verifying_key_bytes())
        .unwrap();
    for keys in [ed_only, ml_only] {
        assert!(matches!(
            verify_bundle(&env, &keys, &default_opts()),
            Err(BundleError::HybridIncomplete { .. })
        ));
    }
}

#[test]
fn the_description_names_both_keys() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let d = s.describe();
    assert!(d.contains("\"dev\""), "{d}");
    assert!(d.contains("hybrid with"), "{d}");
    assert!(d.contains("\"dev-mldsa\""), "{d}");
}

/// The keys the controller checks a published envelope against are exactly its own two: what it
/// signs verifies under them with both halves required, and nothing else is in them (ADR-0038).
#[tokio::test]
async fn the_development_signer_trusts_exactly_its_own_two_keys() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let keys = s.trusted_keys().await.unwrap();
    assert_eq!(keys.ids().collect::<Vec<_>>(), vec!["dev", "dev-mldsa"]);
    let env = s.sign(&policy_payload()).await.unwrap();
    verify_bundle(&env, &keys, &default_opts()).unwrap();
    // Another seed's bundle does not verify under them.
    let other = BundleSigner::Development {
        ed25519: Ed25519Signer::from_seed("dev", [5u8; 32]),
        ml_dsa: Box::new(MlDsa65Signer::from_seed("dev-mldsa", [6u8; 32])),
    };
    let foreign = other.sign(&policy_payload()).await.unwrap();
    assert!(verify_bundle(&foreign, &keys, &default_opts()).is_err());
}
