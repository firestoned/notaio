// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: a SandboxAudience goes in, a signed audience bundle comes out (ADR-0020).
//!
//! Run with `make kind-e2e-audience`, which turns audiences on in the deployed controller
//! (`NOTAIO_AUDIENCE_PLATFORM_NAMESPACE`) for the run and off again after it. Proves what an offline
//! test cannot: the API server accepts the CRD and the objects, the controller publishes
//! `<audience>-audience` signed by OpenBao, a consumer verifies it with the audience verifier only,
//! a finding keeps the last valid bundle, deleting the audience deletes its bundle, a policy that
//! grants an undefined audience publishes nothing (L027), a CA digest is signed beside the
//! content, re-signing at a new version when it is added or rotated (ADR-0027), and so is the
//! tripwire mark, whose removal the status write clears so the version settles (ADR-0029).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{ApiResource, DeleteParams, DynamicObject, Patch, PatchParams, PostParams};
use kube::{Api, ResourceExt};
use sandboxpolicy_api::{SandboxAudience, SandboxPolicy};
use sandboxpolicy_bundle::{
    verify_audience_bundle, verify_bundle, AudienceBundlePayload, BundleError, Envelope,
    VerifyOptions, AUDIENCE_PAYLOAD_TYPE, AUDIENCE_SCHEMA,
};
use sandboxpolicy_types::AudienceTraps;
use serde_json::{json, Value};

use common::*;

/// The published audience contract, restated on purpose: these live in
/// `crates/notaio/src/audience.rs` and a consumer depends on them.
const AUDIENCE_BUNDLE_KEY: &str = "audience.dsse.json";
const ANN_CA_SHA256: &str = "sandbox.firestoned.io/ca-sha256";
const ANN_TRAPS_BODY: &str = "sandbox.firestoned.io/traps-body";

/// How long a version must hold still after the mark is removed. A stale `bundleTraps` left by the
/// status write would move it on every reconcile, and each status write triggers the next one.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(10);
/// How soon a deleted bundle must be back, as in e2e_bundle (ADR-0060).
const REPUBLISH_WITHIN: std::time::Duration = std::time::Duration::from_secs(25);

/// A CA digest, 64 lowercase hexadecimal characters. The controller never reads the ConfigMap
/// (ADR-0027, decision 1), so none needs to exist for the audience to publish.
const CA_SHA256: &str = "3b7e72edbcf8ec2b7b3c2f1c4a0f4e3c1a1e6f2d9c8b7a6f5e4d3c2b1a0f9e8d";

fn audience_object_name(audience: &str) -> String {
    format!("{audience}-audience")
}

fn team_audience(name: &str, namespace: &str, backend: &str) -> Value {
    json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2",
        "kind": "SandboxAudience",
        "metadata": { "name": name, "namespace": namespace },
        "spec": {
            "credential": {
                "backend": backend,
                "placement": "gateway",
                "format": "basic",
                "source": { "secretRef": { "name": "af-svc", "tokenKey": "token", "usernameKey": "username" } }
            },
            "endpoints": [format!("{name}.example.com:443")],
            "rules": [{ "method": "GET", "path": "/v2/**" }],
            "maxTtlSeconds": 900
        }
    })
}

/// The audience's published envelope, once its version annotation reaches `version`.
async fn published_envelope(cms: &Api<ConfigMap>, audience: &str, version: u64) -> Envelope {
    let name = audience_object_name(audience);
    let cm = wait_for(
        &format!("ConfigMap {name} at version {version}"),
        || async {
            let cm = cms.get_opt(&name).await.ok().flatten()?;
            let v: u64 = cm.annotations().get(ANN_VERSION)?.parse().ok()?;
            (v >= version).then_some(cm)
        },
    )
    .await;
    assert_eq!(
        cm.labels()
            .get("app.kubernetes.io/managed-by")
            .map(String::as_str),
        Some(MANAGED_BY)
    );
    let raw = cm
        .data
        .as_ref()
        .and_then(|d| d.get(AUDIENCE_BUNDLE_KEY))
        .expect("the ConfigMap holds audience.dsse.json");
    serde_json::from_str(raw).expect("an envelope")
}

async fn wait_ready(api: &Api<SandboxAudience>, name: &str, above: u64) -> SandboxAudience {
    wait_for(
        &format!("SandboxAudience {name} Ready above version {above}"),
        || async {
            let a = api.get(name).await.ok()?;
            let s = a.status.as_ref()?;
            let ready = s
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True");
            (ready && s.bundle_version? > above).then_some(a)
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-audience"]
async fn a_team_audience_is_published_verified_kept_on_a_finding_and_deleted_with_its_object() {
    let client = client().await;
    let ns = policy_namespace();
    let keys = trusted_keys();
    let audiences: Api<SandboxAudience> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("af");

    let obj: SandboxAudience =
        serde_json::from_value(team_audience(&name, &ns, "secret")).expect("a SandboxAudience");
    audiences
        .create(&PostParams::default(), &obj)
        .await
        .expect("create SandboxAudience");

    // 1. Published and verifiable with the audience verifier and OpenBao's key alone.
    let a1 = wait_ready(&audiences, &name, 0).await;
    let v1 = a1.status.as_ref().unwrap().bundle_version.unwrap();
    let env = published_envelope(&cms, &name, v1).await;
    assert_eq!(env.payload_type, AUDIENCE_PAYLOAD_TYPE);
    let payload: AudienceBundlePayload =
        verify_audience_bundle(&env, &keys, &VerifyOptions::at(Timestamp::now()))
            .expect("the audience bundle verifies");
    assert_eq!(payload.content.audience.namespace, ns);
    assert_eq!(payload.content.audience.name, name);
    assert_eq!(
        Some(payload.content.audience.uid.as_str()),
        a1.uid().as_deref()
    );
    assert_eq!(payload.content.definition, a1.spec.definition);
    assert_eq!(
        Some(&payload.content_digest),
        a1.status.as_ref().unwrap().bundle_digest.as_ref()
    );
    // Never accepted as a policy bundle.
    let err = verify_bundle(&env, &keys, &VerifyOptions::at(Timestamp::now())).unwrap_err();
    assert!(matches!(err, BundleError::PayloadType(_)), "{err}");
    // Owned by the audience, so deleting it deletes the bundle.
    let cm = cms.get(&audience_object_name(&name)).await.unwrap();
    let owner = cm.owner_references().first().expect("an owner reference");
    assert_eq!(owner.kind, "SandboxAudience");
    assert_eq!(Some(owner.uid.as_str()), a1.uid().as_deref());

    // Deleted under the controller, twice in a row, it is back in seconds: the watch, not the
    // minute check (ADR-0060; see e2e_bundle for why twice).
    for round in 1..=2 {
        let cm_name = audience_object_name(&name);
        let gone = cms.get(&cm_name).await.unwrap().uid();
        cms.delete(&cm_name, &DeleteParams::default())
            .await
            .expect("delete the bundle ConfigMap");
        let deleted = tokio::time::Instant::now();
        wait_for(&format!("{cm_name} written again"), || async {
            let cm = cms.get_opt(&cm_name).await.ok()??;
            (cm.uid() != gone).then_some(())
        })
        .await;
        assert!(
            deleted.elapsed() <= REPUBLISH_WITHIN,
            "round {round}: written again only after {:?}",
            deleted.elapsed()
        );
    }

    // 2. A finding (L022) publishes nothing new: Ready turns false, the last bundle stays.
    let patch = json!({ "spec": { "credential": { "backend": "sts", "source": null } } });
    audiences
        .patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .expect("patch to a minting backend");
    let refused = wait_for(&format!("{name} refused with L022"), || async {
        let a = audiences.get(&name).await.ok()?;
        let valid = a
            .status
            .as_ref()?
            .conditions
            .iter()
            .find(|c| c.type_ == "Valid")?
            .clone();
        (valid.status == "False" && valid.message.contains("L022")).then_some(a)
    })
    .await;
    assert_eq!(refused.status.as_ref().unwrap().bundle_version, Some(v1));
    let cm = cms.get(&audience_object_name(&name)).await.unwrap();
    assert_eq!(
        cm.annotations().get(ANN_VERSION).map(String::as_str),
        Some(v1.to_string().as_str())
    );

    // 3. Deleting the audience deletes its bundle (garbage collection through the owner).
    audiences
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxAudience");
    wait_for(
        &format!("ConfigMap {} deleted", audience_object_name(&name)),
        || async {
            cms.get_opt(&audience_object_name(&name))
                .await
                .ok()
                .and_then(|cm| cm.is_none().then_some(()))
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-audience"]
async fn a_policy_granting_an_undefined_audience_publishes_nothing() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let ceilings: Api<sandboxpolicy_api::ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("undefined");

    ceilings
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_ceiling(&name, &ns)).unwrap(),
        )
        .await
        .expect("create ExposureCeiling");
    // Grants internal-git, which no SandboxAudience defines.
    policies
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_policy(&name, &ns)).unwrap(),
        )
        .await
        .expect("create SandboxPolicy");

    let p = wait_for(&format!("{name} invalid with L027"), || async {
        let p = policies.get(&name).await.ok()?;
        let valid = p
            .status
            .as_ref()?
            .conditions
            .iter()
            .find(|c| c.type_ == "Valid")?
            .clone();
        (valid.status == "False" && valid.message.contains("L027")).then_some(p)
    })
    .await;
    assert_eq!(p.status.unwrap().bundle_version, None);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    assert!(cms
        .get_opt(&bundle_object_name(&name))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-audience"]
async fn a_ca_digest_is_signed_beside_the_content_and_moves_the_version() {
    let client = client().await;
    let ns = policy_namespace();
    let keys = trusted_keys();
    let audiences: Api<SandboxAudience> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("ca");
    let with_ca = |sha256: Option<&str>| -> SandboxAudience {
        let mut v = team_audience(&name, &ns, "secret");
        v["spec"]["caRef"] = json!({ "name": "internal-ca", "key": "ca.pem" });
        if let Some(d) = sha256 {
            v["spec"]["caSha256"] = json!(d);
        }
        serde_json::from_value(v).expect("a SandboxAudience")
    };
    let verify = |env: &Envelope| {
        verify_audience_bundle(env, &keys, &VerifyOptions::at(Timestamp::now()))
            .expect("the audience bundle verifies")
    };
    let ca_annotation =
        |cm: Option<ConfigMap>| cm.and_then(|c| c.annotations().get(ANN_CA_SHA256).cloned());

    // 1. The API server refuses a malformed digest: the CRD carries the pattern.
    let err = audiences
        .create(
            &PostParams::default(),
            &with_ca(Some(&CA_SHA256.to_uppercase())),
        )
        .await
        .expect_err("an uppercase digest is refused at admission");
    assert!(err.to_string().contains("caSha256"), "{err}");

    // 2. Without a digest it publishes as before: v1, no caSha256, an L038 warning only.
    audiences
        .create(&PostParams::default(), &with_ca(None))
        .await
        .expect("create SandboxAudience without a digest");
    let a = wait_ready(&audiences, &name, 0).await;
    let v1 = a.status.as_ref().unwrap().bundle_version.unwrap();
    let unpinned = verify(&published_envelope(&cms, &name, v1).await);
    assert_eq!(unpinned.schema, AUDIENCE_SCHEMA);
    assert_eq!(unpinned.ca_sha256, None);
    assert!(unpinned.content.definition.ca_ref.is_some());
    assert_eq!(
        ca_annotation(cms.get_opt(&audience_object_name(&name)).await.unwrap()),
        None
    );

    // 3. Adding the digest re-signs at a new version, the content and its digest unchanged.
    let patch = json!({ "spec": { "caSha256": CA_SHA256 } });
    audiences
        .patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .expect("patch in the digest");
    let a = wait_ready(&audiences, &name, v1).await;
    let status = a.status.as_ref().unwrap();
    let v2 = status.bundle_version.unwrap();
    assert_eq!(status.bundle_ca_sha256.as_deref(), Some(CA_SHA256));
    let pinned = verify(&published_envelope(&cms, &name, v2).await);
    assert_eq!(pinned.ca_sha256.as_deref(), Some(CA_SHA256));
    assert_eq!(pinned.content_digest, unpinned.content_digest);
    assert_eq!(pinned.schema, AUDIENCE_SCHEMA);
    assert_eq!(
        ca_annotation(cms.get_opt(&audience_object_name(&name)).await.unwrap()).as_deref(),
        Some(CA_SHA256)
    );

    // 4. Rotating the CA re-signs again.
    let rotated = "0".repeat(64);
    let patch = json!({ "spec": { "caSha256": rotated } });
    audiences
        .patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .expect("rotate the digest");
    let a = wait_ready(&audiences, &name, v2).await;
    let v3 = a.status.as_ref().unwrap().bundle_version.unwrap();
    let rotated_payload = verify(&published_envelope(&cms, &name, v3).await);
    assert_eq!(rotated_payload.ca_sha256.as_deref(), Some(rotated.as_str()));

    audiences
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxAudience");
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-audience"]
async fn a_skip_mark_is_signed_beside_the_content_and_removing_it_settles() {
    let client = client().await;
    let ns = policy_namespace();
    let keys = trusted_keys();
    let audiences: Api<SandboxAudience> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("model");
    let with_traps = |body: &str| -> SandboxAudience {
        let mut v = team_audience(&name, &ns, "secret");
        v["spec"]["traps"] = json!({ "body": body });
        serde_json::from_value(v).expect("a SandboxAudience")
    };
    let verify = |env: &Envelope| {
        verify_audience_bundle(env, &keys, &VerifyOptions::at(Timestamp::now()))
            .expect("the audience bundle verifies")
    };
    let traps_annotation =
        |cm: Option<ConfigMap>| cm.and_then(|c| c.annotations().get(ANN_TRAPS_BODY).cloned());

    // 1. The API server refuses a mark that is neither match nor skip: the CRD carries the enum.
    let mut bad = team_audience(&name, &ns, "secret");
    bad["spec"]["traps"] = json!({ "body": "sometimes" });
    // Sent untyped: the typed object cannot hold the value, which is the server's to refuse.
    let raw: Api<DynamicObject> = Api::namespaced_with(
        client.clone(),
        &ns,
        &ApiResource::erase::<SandboxAudience>(&()),
    );
    let bad: DynamicObject = serde_json::from_value(bad).unwrap();
    let err = raw
        .create(&PostParams::default(), &bad)
        .await
        .expect_err("an unknown mark is refused at admission");
    assert!(err.to_string().contains("traps"), "{err}");

    // 2. A skip mark is signed beside the content, under the same schema, and annotated.
    audiences
        .create(&PostParams::default(), &with_traps("skip"))
        .await
        .expect("create SandboxAudience marked skip");
    let a = wait_ready(&audiences, &name, 0).await;
    let status = a.status.as_ref().unwrap();
    let v1 = status.bundle_version.unwrap();
    assert_eq!(status.bundle_traps, AudienceTraps::SKIP_BODY);
    let marked = verify(&published_envelope(&cms, &name, v1).await);
    assert_eq!(marked.traps, AudienceTraps::SKIP_BODY);
    assert_eq!(marked.schema, AUDIENCE_SCHEMA);
    assert_eq!(
        traps_annotation(cms.get_opt(&audience_object_name(&name)).await.unwrap()).as_deref(),
        Some("skip")
    );

    // 3. Removing it re-signs at a new version, the content digest unchanged, and clears the
    //    status field and the annotation.
    let patch = json!({ "spec": { "traps": null } });
    audiences
        .patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .expect("patch out the mark");
    let a = wait_ready(&audiences, &name, v1).await;
    let status = a.status.as_ref().unwrap();
    let v2 = status.bundle_version.unwrap();
    assert!(status.bundle_traps.is_default(), "{status:?}");
    let unmarked = verify(&published_envelope(&cms, &name, v2).await);
    assert!(unmarked.traps.is_default());
    assert_eq!(unmarked.content_digest, marked.content_digest);
    assert_eq!(
        traps_annotation(cms.get_opt(&audience_object_name(&name)).await.unwrap()),
        None
    );

    // 4. And the version holds still: nothing stale is left to compare against.
    tokio::time::sleep(SETTLE).await;
    let a = audiences.get(&name).await.expect("get SandboxAudience");
    assert_eq!(a.status.as_ref().unwrap().bundle_version, Some(v2));

    audiences
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxAudience");
}
