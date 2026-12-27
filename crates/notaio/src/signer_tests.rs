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

fn subject() -> Subject<'static> {
    Subject {
        kind: "SandboxPolicy",
        namespace: "team-a",
        name: "p",
        uid: "uid-1",
    }
}

/// Held by every test that signs. A tracing callsite caches whether anyone listens: with one
/// scoped subscriber and no global one, a callsite first hit on another thread is cached as
/// uninteresting, and the record test would see nothing. Signing one test at a time, the record
/// test can reset that cache before it signs.
static SIGNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A writer that keeps what the subscriber writes, for the test to read back.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a consumer does when it sets nothing: both halves required (ADR-0030, release N+1).
fn default_opts() -> VerifyOptions {
    VerifyOptions::at(now())
}

#[tokio::test]
async fn the_development_signer_signs_both_halves() {
    let _signing = SIGNING.lock().await;
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let env = s.sign(&subject(), &policy_payload()).await.unwrap();
    assert_eq!(env.signatures.len(), 2);
    verify_bundle(&env, &both_keys(), &default_opts()).unwrap();
    let env = s
        .sign_audience(&subject(), &audience_payload())
        .await
        .unwrap();
    assert_eq!(env.signatures.len(), 2);
    verify_audience_bundle(&env, &both_keys(), &default_opts()).unwrap();
}

/// Each half is needed: a consumer that trusts only one of the development keys refuses the
/// bundle, so neither signature is decoration.
#[tokio::test]
async fn a_consumer_missing_either_development_key_refuses_the_bundle() {
    let _signing = SIGNING.lock().await;
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let env = s.sign(&subject(), &policy_payload()).await.unwrap();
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

#[test]
fn the_development_signer_says_what_it_is() {
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    assert_eq!(s.kind(), notaio::metrics::SIGNER_DEVELOPMENT);
}

/// The keys the controller checks a published envelope against are exactly its own two: what it
/// signs verifies under them with both halves required, and nothing else is in them (ADR-0038).
#[tokio::test]
async fn the_development_signer_trusts_exactly_its_own_two_keys() {
    let _signing = SIGNING.lock().await;
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let keys = s.trusted_keys().await.unwrap();
    assert_eq!(keys.ids().collect::<Vec<_>>(), vec!["dev", "dev-mldsa"]);
    let env = s.sign(&subject(), &policy_payload()).await.unwrap();
    verify_bundle(&env, &keys, &default_opts()).unwrap();
    // Another seed's bundle does not verify under them.
    let other = BundleSigner::Development {
        ed25519: Ed25519Signer::from_seed("dev", [5u8; 32]),
        ml_dsa: Box::new(MlDsa65Signer::from_seed("dev-mldsa", [6u8; 32])),
    };
    let foreign = other.sign(&subject(), &policy_payload()).await.unwrap();
    assert!(verify_bundle(&foreign, &keys, &default_opts()).is_err());
}

/// The publish step's record (ADR-0040): signing a bundle logs one line naming the object, the
/// version, the content digest and the SHA-256 of exactly the bytes the signer signed.
#[tokio::test]
async fn signing_logs_one_record_with_the_digest_of_the_signed_bytes() {
    let _signing = SIGNING.lock().await;
    let out = Captured::default();
    let writer = out.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Another test may have hit the record's callsite first, with no subscriber, and cached it as
    // uninteresting: ask again now that this one is set (see `SIGNING`).
    tracing::callsite::rebuild_interest_cache();
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let payload = policy_payload();
    let env = s.sign(&subject(), &payload).await.unwrap();

    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let records: Vec<_> = lines
        .iter()
        .filter(|l| l["fields"]["message"] == signing_log::SIGNED)
        .collect();
    assert_eq!(records.len(), 1, "{text}");
    let f = &records[0]["fields"];
    assert_eq!(f["kind"], "SandboxPolicy");
    assert_eq!(f["namespace"], "team-a");
    assert_eq!(f["name"], "p");
    assert_eq!(f["uid"], "uid-1");
    assert_eq!(f["version"], payload.meta.version);
    assert_eq!(f["content_digest"], payload.content_digest.as_str());
    assert_eq!(f["not_after"], payload.meta.not_after.to_string());
    assert_eq!(f["key_ids"], "dev,dev-mldsa");
    let pae = signing_input(&payload).unwrap().message;
    assert_eq!(f["signed_sha256"], signing_log::sha256(&pae));
    // The bytes recorded are the bytes the signatures cover: the envelope verifies.
    verify_bundle(&env, &both_keys(), &default_opts()).unwrap();
}

// ADR-0045: an envelope is verified under the signer's own keys before it is returned.

/// The envelope a transit signer assembles for `policy_payload()`: the Ed25519 signature, then
/// the ML-DSA-65 one appended, each under the key id it was returned with.
fn assembled(ed_sig: (&str, Vec<u8>), ml_sig: (&str, Vec<u8>)) -> Envelope {
    let input = signing_input(&policy_payload()).unwrap();
    envelope(&input, ed_sig.0, &ed_sig.1).with_signature(ml_sig.0, &ml_sig.1)
}

fn message() -> Vec<u8> {
    signing_input(&policy_payload()).unwrap().message
}

fn refused_for(env: &Envelope) -> BundleError {
    match checked(env, &both_keys(), &meta(), verify_bundle) {
        Err(Error::Unverified(e)) => e,
        other => panic!("expected Unverified, got {other:?}"),
    }
}

#[test]
fn the_signers_own_envelope_passes_the_check() {
    let m = message();
    let env = assembled(
        ("dev", ed().sign(&m).unwrap()),
        ("dev-mldsa", ml().sign(&m).unwrap()),
    );
    checked(&env, &both_keys(), &meta(), verify_bundle).unwrap();
}

/// Both halves signed by another key pair under the signer's own key ids, as a misconfigured or
/// substituted transit key would return them: refused, never published.
#[test]
fn a_signature_from_another_key_is_never_published() {
    let m = message();
    let other_ed = Ed25519Signer::from_seed("dev", [5u8; 32]);
    let other_ml = MlDsa65Signer::from_seed("dev-mldsa", [6u8; 32]);
    let env = assembled(
        ("dev", other_ed.sign(&m).unwrap()),
        ("dev-mldsa", other_ml.sign(&m).unwrap()),
    );
    assert_eq!(refused_for(&env), BundleError::NoValidSignature);
}

#[test]
fn a_classical_half_from_another_key_is_never_published() {
    let m = message();
    let other_ed = Ed25519Signer::from_seed("dev", [5u8; 32]);
    let env = assembled(
        ("dev", other_ed.sign(&m).unwrap()),
        ("dev-mldsa", ml().sign(&m).unwrap()),
    );
    assert_eq!(
        refused_for(&env),
        BundleError::HybridIncomplete {
            missing: "ed25519".into()
        }
    );
}

#[test]
fn an_ml_dsa_half_from_another_key_is_never_published() {
    let m = message();
    let other_ml = MlDsa65Signer::from_seed("dev-mldsa", [6u8; 32]);
    let env = assembled(
        ("dev", ed().sign(&m).unwrap()),
        ("dev-mldsa", other_ml.sign(&m).unwrap()),
    );
    assert_eq!(
        refused_for(&env),
        BundleError::HybridIncomplete {
            missing: "ml-dsa-65".into()
        }
    );
}

/// The right ML-DSA-65 key in another mode: a signature over a digest of the message, as a key
/// set to prehash would make, is the right length and still never published.
#[test]
fn an_ml_dsa_half_in_another_mode_is_never_published() {
    use sha2::Digest as _;
    let m = message();
    let prehashed = sha2::Sha512::digest(&m);
    let env = assembled(
        ("dev", ed().sign(&m).unwrap()),
        ("dev-mldsa", ml().sign(&prehashed).unwrap()),
    );
    assert_eq!(
        env.signatures[1].sig.len(),
        assembled(
            ("dev", ed().sign(&m).unwrap()),
            ("dev-mldsa", ml().sign(&m).unwrap())
        )
        .signatures[1]
            .sig
            .len()
    );
    assert_eq!(
        refused_for(&env),
        BundleError::HybridIncomplete {
            missing: "ml-dsa-65".into()
        }
    );
}

/// A half returned under a key id the signer's keys do not hold (a version not read yet, say)
/// is refused as missing.
#[test]
fn a_half_under_a_key_id_the_signer_does_not_hold_is_never_published() {
    let m = message();
    let env = assembled(
        ("dev:v2", ed().sign(&m).unwrap()),
        ("dev-mldsa", ml().sign(&m).unwrap()),
    );
    assert!(matches!(
        refused_for(&env),
        BundleError::HybridIncomplete { .. }
    ));
}

/// The development signer goes through the same check for every kind, and passes it.
#[tokio::test]
async fn the_development_signer_checks_what_it_signs() {
    let _signing = SIGNING.lock().await;
    let s = BundleSigner::Development {
        ed25519: ed(),
        ml_dsa: Box::new(ml()),
    };
    let env = s.sign(&subject(), &policy_payload()).await.unwrap();
    let verified = s
        .verified(env.clone(), &meta(), verify_bundle)
        .await
        .unwrap();
    assert_eq!(verified, env);
    // An envelope another seed signed is refused by the same signer's check.
    let other = BundleSigner::Development {
        ed25519: Ed25519Signer::from_seed("dev", [5u8; 32]),
        ml_dsa: Box::new(MlDsa65Signer::from_seed("dev-mldsa", [6u8; 32])),
    };
    let foreign = other.sign(&subject(), &policy_payload()).await.unwrap();
    assert!(matches!(
        s.verified(foreign, &meta(), verify_bundle).await,
        Err(Error::Unverified(BundleError::NoValidSignature))
    ));
    // The audience verifier refuses a policy envelope: each kind is checked as its own kind.
    assert!(matches!(
        s.verified(env, &meta(), verify_audience_bundle).await,
        Err(Error::Unverified(BundleError::PayloadType(_)))
    ));
}
