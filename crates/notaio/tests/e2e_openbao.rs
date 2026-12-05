// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: the production signer, an OpenBao transit key (ADR-0004), against the deployed controller.
//!
//! Run with `make kind-e2e-openbao` (kind, with cert-manager and dev/openbao) or `make openbao-e2e`
//! (a test cluster that already has dev/openbao). OpenBao is the default signer, so this suite
//! runs the deployment as written; the Makefile passes OpenBao's public key as
//! `NOTAIO_E2E_OPENBAO_PUBLIC_KEY` (`notaio:v<N> <base64>`, from setup.sh).
//!
//! The signing test runs in order, because its second half takes OpenBao away: the Makefile
//! unseals it again afterwards. The TLS test reads the controller's startup log, and runs first.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use jiff::Timestamp;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ConfigMap, Pod};
use kube::api::{DeleteParams, ListParams, LogParams, Patch, PatchParams, PostParams};
use kube::{Api, Client};
use sandboxpolicy_api::{ExposureCeiling, SandboxPolicy};
use sandboxpolicy_bundle::{
    verify_bundle, BundleError, Envelope, SignatureAlgorithm, SignatureRequirement, TrustedKeys,
    VerifyOptions, ML_DSA_65_SIGNATURE_LEN,
};
use serde_json::json;

use common::*;

const OPENBAO_NAMESPACE: &str = "openbao";

async fn create_capped_policy(client: &Client, ns: &str, name: &str) {
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), ns);
    let ceiling: ExposureCeiling =
        serde_json::from_value(hardened_ceiling(name, ns)).expect("fixture");
    ceilings
        .create(&PostParams::default(), &ceiling)
        .await
        .expect("create ExposureCeiling");
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), ns);
    let policy: SandboxPolicy = serde_json::from_value(hardened_policy(name, ns)).expect("fixture");
    policies
        .create(&PostParams::default(), &policy)
        .await
        .expect("create SandboxPolicy");
}

async fn delete_capped_policy(client: &Client, ns: &str, name: &str) {
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), ns);
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), ns);
    let _ = policies.delete(name, &DeleteParams::default()).await;
    let _ = ceilings.delete(name, &DeleteParams::default()).await;
}

/// Sets, or with None removes, NOTAIO_OPENBAO_KEY_VERSION on the controller, and waits for the
/// rollout to finish.
async fn pin_key_version(client: &Client, version: Option<&str>) {
    set_controller_env(client, "NOTAIO_OPENBAO_KEY_VERSION", version).await;
}

/// Sets, or with None removes, `name` on the controller, and waits for the rollout to finish.
async fn set_controller_env(client: &Client, name: &str, value: Option<&str>) {
    let deployments: Api<Deployment> = Api::namespaced(client.clone(), &controller_namespace());
    let env = match value {
        Some(v) => json!([{ "name": name, "value": v }]),
        None => json!([{ "name": name, "$patch": "delete" }]),
    };
    deployments
        .patch(
            "notaio",
            &PatchParams::default(),
            &Patch::Strategic(json!({ "spec": { "template": { "spec": {
                "containers": [{ "name": "notaio", "env": env }] } } } })),
        )
        .await
        .expect("set an environment variable on the controller");
    wait_for("the controller's rollout", || {
        let deployments = deployments.clone();
        async move {
            let d = deployments.get("notaio").await.ok()?;
            let want = d.spec.replicas.unwrap_or(1);
            let s = d.status?;
            let done = s.observed_generation >= d.metadata.generation
                && s.updated_replicas == Some(want)
                && s.available_replicas == Some(want)
                && s.replicas == Some(want);
            done.then_some(())
        }
    })
    .await;
}

/// The policy's Ready condition, once its reason is `reason`.
async fn wait_ready_reason(policies: &Api<SandboxPolicy>, name: &str, reason: &str) -> String {
    wait_for(
        &format!("SandboxPolicy {name} Ready reason {reason}"),
        || {
            let policies = policies.clone();
            let name = name.to_string();
            let reason = reason.to_string();
            async move {
                let status = policies.get(&name).await.ok()?.status?;
                status
                    .conditions
                    .into_iter()
                    .find(|c| c.type_ == "Ready" && c.reason == reason)
                    .map(|c| c.message)
            }
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs a cluster with dev/openbao: make kind-e2e-openbao"]
async fn signs_through_openbao_and_fails_closed_without_it() {
    let client = client().await;
    let ns = policy_namespace();
    let (key_id, _) = openbao_key();

    // 0. The deployed controller is configured for OpenBao and holds no development seed.
    let deployments: Api<Deployment> = Api::namespaced(client.clone(), &controller_namespace());
    let d = deployments.get("notaio").await.expect("deployment/notaio");
    let env: Vec<String> = d.spec.template.spec.unwrap().containers[0]
        .env
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(env.contains(&"NOTAIO_OPENBAO_ADDR".to_string()), "{env:?}");
    assert!(
        !env.contains(&"NOTAIO_SIGNING_KEY_FILE".to_string()),
        "the development signer is still configured: {env:?}"
    );

    // 1. A policy publishes a bundle signed by the transit key, which verifies against OpenBao's
    //    public key and against nothing else.
    let signed = unique_name("openbao");
    create_capped_policy(&client, &ns, &signed).await;
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    wait_ready_reason(&policies, &signed, "Published").await;
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let cm = cms
        .get(&bundle_object_name(&signed))
        .await
        .expect("bundle ConfigMap");
    let env: Envelope =
        serde_json::from_str(&cm.data.unwrap()[BUNDLE_KEY]).expect("a DSSE envelope");
    let (ml_key_id, _) = openbao_ml_dsa_key();
    let ids: Vec<&str> = env.signatures.iter().map(|s| s.keyid.as_str()).collect();
    assert_eq!(
        ids,
        [key_id.as_str(), ml_key_id.as_str()],
        "signed by OpenBao's two keys, Ed25519 first"
    );
    assert!(
        key_id.starts_with("notaio:v"),
        "key id names the key version"
    );
    let payload = verify_bundle(&env, &trusted_keys(), &VerifyOptions::at(Timestamp::now()))
        .expect("the bundle verifies against OpenBao's public keys");
    assert_eq!(payload.content.policy.name, signed);

    // 2. A pinned key version is the one used (ADR-0004, amended). A version OpenBao does not have
    //    is refused, so the pin reaches OpenBao; the version it has signs, and nothing else does.
    pin_key_version(&client, Some("99")).await;
    let missing = unique_name("pin99");
    create_capped_policy(&client, &ns, &missing).await;
    let why = wait_ready_reason(&policies, &missing, "SigningFailed").await;
    assert!(
        why.contains("OpenBao"),
        "the reason names the signer: {why}"
    );
    delete_capped_policy(&client, &ns, &missing).await;

    let (pinned_id, _) = openbao_key();
    let version = pinned_id
        .rsplit(":v")
        .next()
        .expect("notaio:v<N>")
        .to_string();
    pin_key_version(&client, Some(&version)).await;
    let pinned = unique_name("pinned");
    create_capped_policy(&client, &ns, &pinned).await;
    wait_ready_reason(&policies, &pinned, "Published").await;
    let cm = cms
        .get(&bundle_object_name(&pinned))
        .await
        .expect("bundle ConfigMap");
    let env: Envelope =
        serde_json::from_str(&cm.data.unwrap()[BUNDLE_KEY]).expect("a DSSE envelope");
    assert_eq!(
        env.signatures[0].keyid, pinned_id,
        "signed by the pinned version"
    );
    delete_capped_policy(&client, &ns, &pinned).await;
    pin_key_version(&client, None).await;

    // 3. Without OpenBao the controller fails closed: nothing is published, and the policy says
    //    why. Wait on the controller's verdict, not on the absence of a ConfigMap.
    let openbao: Api<Deployment> = Api::namespaced(client.clone(), OPENBAO_NAMESPACE);
    openbao
        .patch(
            "openbao",
            &PatchParams::default(),
            &Patch::Merge(json!({ "spec": { "replicas": 0 } })),
        )
        .await
        .expect("scale OpenBao to zero");
    let pods: Api<Pod> = Api::namespaced(client.clone(), OPENBAO_NAMESPACE);
    wait_for("OpenBao's pod to be gone", || {
        let pods = pods.clone();
        async move {
            let list = pods
                .list(&ListParams::default().labels("app.kubernetes.io/name=openbao"))
                .await
                .ok()?;
            list.items.is_empty().then_some(())
        }
    })
    .await;

    let refused = unique_name("unsigned");
    create_capped_policy(&client, &ns, &refused).await;
    let why = wait_ready_reason(&policies, &refused, "SigningFailed").await;
    assert!(
        why.contains("OpenBao"),
        "the reason names the signer: {why}"
    );
    let ev = wait_event(&client, &ns, &refused, "SigningFailed").await;
    assert_eq!(ev.type_.as_deref(), Some("Warning"));
    assert!(
        cms.get_opt(&bundle_object_name(&refused))
            .await
            .expect("get")
            .is_none(),
        "a bundle was published without a signature from OpenBao"
    );

    // 4. OpenBao back. It unseals itself (the static seal, roadmap 02): nobody runs anything,
    //    and the policy it could not sign is published on the controller's own retry.
    openbao
        .patch(
            "openbao",
            &PatchParams::default(),
            &Patch::Merge(json!({ "spec": { "replicas": 1 } })),
        )
        .await
        .expect("scale OpenBao back to one");
    wait_ready_reason(&policies, &refused, "Published").await;
    assert!(
        cms.get_opt(&bundle_object_name(&refused))
            .await
            .expect("get")
            .is_some(),
        "published once OpenBao unsealed itself"
    );
    delete_capped_policy(&client, &ns, &refused).await;
    delete_capped_policy(&client, &ns, &signed).await;
}

/// ADR-0031, decision 2: the controller probes each server it reaches and logs the key exchange
/// group. dev/openbao (OpenBao 2.7) offers `X25519MLKEM768`, so the controller's provider, which
/// offers it first, negotiates it. The API server's group depends on the kind node's Kubernetes
/// version, so only that a line for it was logged is checked.
#[tokio::test]
#[ignore = "needs a cluster with dev/openbao: make kind-e2e-openbao"]
async fn a_controller_negotiates_x25519mlkem768_with_openbao() {
    let client = client().await;
    let pods: Api<Pod> = Api::namespaced(client.clone(), &controller_namespace());
    let pod = running_controller_pods(&client)
        .await
        .into_iter()
        .next()
        .expect("a running controller pod");
    let logs = wait_for(&format!("TLS probe lines in {pod}'s log"), || async {
        let logs = pods.logs(&pod, &LogParams::default()).await.ok()?;
        let has = |server: &str| {
            logs.lines()
                .any(|l| l.contains(server) && l.contains("TLS key exchange"))
        };
        (has("\"openbao\"") && has("\"kubernetes-api\"")).then_some(logs)
    })
    .await;
    let openbao = logs
        .lines()
        .find(|l| l.contains("\"openbao\"") && l.contains("TLS key exchange"))
        .unwrap();
    assert!(openbao.contains("X25519MLKEM768"), "{openbao}");
    assert!(openbao.contains("post-quantum (ADR-0031)"), "{openbao}");
}

/// ADR-0030, release N+1: the deployment as it ships names the ML-DSA-65 transit key, so every
/// bundle carries an Ed25519 and an ML-DSA-65 signature from OpenBao transit and verifies with
/// the verifier's defaults. A consumer that trusts only the Ed25519 key refuses it by default,
/// and accepts it only by asking for `Any` by name.
#[tokio::test]
#[ignore = "needs a cluster with dev/openbao: make kind-e2e-openbao"]
async fn a_hybrid_controller_signs_with_both_transit_keys() {
    let client = client().await;
    let ns = policy_namespace();
    let (ed_id, ed_public) = openbao_key();
    let (ml_id, ml_public) = openbao_ml_dsa_key();
    let ml_name = ml_id.rsplit_once(":v").expect("<key>:v<N>").0.to_string();

    let deployments: Api<Deployment> = Api::namespaced(client.clone(), &controller_namespace());
    let d = deployments.get("notaio").await.expect("deployment/notaio");
    let configured = d.spec.template.spec.unwrap().containers[0]
        .env
        .clone()
        .unwrap_or_default()
        .into_iter()
        .find(|e| e.name == "NOTAIO_OPENBAO_ML_DSA_KEY")
        .and_then(|e| e.value);
    assert_eq!(
        configured.as_deref(),
        Some(ml_name.as_str()),
        "the deployment as shipped names the ML-DSA-65 transit key"
    );

    let name = unique_name("hybrid");
    create_capped_policy(&client, &ns, &name).await;
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    wait_ready_reason(&policies, &name, "Published").await;
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let cm = cms
        .get(&bundle_object_name(&name))
        .await
        .expect("bundle ConfigMap");
    let env: Envelope =
        serde_json::from_str(&cm.data.unwrap()[BUNDLE_KEY]).expect("a DSSE envelope");

    let ids: Vec<&str> = env.signatures.iter().map(|s| s.keyid.as_str()).collect();
    assert_eq!(
        ids,
        [ed_id.as_str(), ml_id.as_str()],
        "Ed25519 first, then ML-DSA-65"
    );
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    assert_eq!(
        STANDARD.decode(&env.signatures[1].sig).unwrap().len(),
        ML_DSA_65_SIGNATURE_LEN
    );

    let mut both = TrustedKeys::new();
    both.insert(&ed_id, ed_public).unwrap();
    both.insert_key(&ml_id, SignatureAlgorithm::MlDsa65, &ml_public)
        .expect("OpenBao's ML-DSA-65 public key is a FIPS 204 encoding");
    let defaults = VerifyOptions::at(Timestamp::now());
    assert_eq!(defaults.signatures, SignatureRequirement::Hybrid);
    let payload = verify_bundle(&env, &both, &defaults)
        .expect("both halves verify: OpenBao's ML-DSA is pure, empty context");
    assert_eq!(payload.content.policy.name, name);

    let err = verify_bundle(&env, &ed25519_only_keys(), &defaults)
        .expect_err("a consumer trusting only the Ed25519 key refuses by default");
    assert!(
        matches!(err, BundleError::HybridIncomplete { .. }),
        "{err:?}"
    );
    let any = VerifyOptions::at(Timestamp::now()).with_signatures(SignatureRequirement::Any);
    verify_bundle(&env, &ed25519_only_keys(), &any)
        .expect("the same consumer accepts it only by asking for Any");

    delete_capped_policy(&client, &ns, &name).await;
}
