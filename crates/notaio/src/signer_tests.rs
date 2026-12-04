// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::{
    verify_audience_bundle, verify_bundle, AudienceBundleContent, AudienceRef, BundleContent,
    BundleMeta, PolicyRef, ProfileRef, SignatureRequirement, Subjects, TrustedKeys, VerifyOptions,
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

fn hybrid_opts() -> VerifyOptions {
    let mut o = VerifyOptions::at(now());
    o.signatures = SignatureRequirement::Hybrid;
    o
}

#[tokio::test]
async fn a_hybrid_development_signer_signs_both_halves() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Some(Box::new(ml())),
    };
    assert!(s.is_hybrid());
    let env = s.sign(&policy_payload()).await.unwrap();
    assert_eq!(env.signatures.len(), 2);
    verify_bundle(&env, &both_keys(), &hybrid_opts()).unwrap();
    let env = s.sign_audience(&audience_payload()).await.unwrap();
    verify_audience_bundle(&env, &both_keys(), &hybrid_opts()).unwrap();
}

#[tokio::test]
async fn an_ed25519_only_development_signer_is_not_hybrid() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: None,
    };
    assert!(!s.is_hybrid());
    let env = s.sign(&policy_payload()).await.unwrap();
    assert_eq!(env.signatures.len(), 1);
    verify_bundle(&env, &both_keys(), &VerifyOptions::at(now())).unwrap();
    assert!(verify_bundle(&env, &both_keys(), &hybrid_opts()).is_err());
}

#[test]
fn the_description_says_whether_it_is_hybrid() {
    let hybrid = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Some(Box::new(ml())),
    };
    assert!(
        hybrid.describe().contains("hybrid"),
        "{}",
        hybrid.describe()
    );
    let alone = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: None,
    };
    assert!(
        alone.describe().contains("not hybrid"),
        "{}",
        alone.describe()
    );
}
