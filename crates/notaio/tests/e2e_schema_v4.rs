// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: bundle schema v4 from the deployed controller (ADR-0026, roadmap 05 phases 4, 6 and 7).
//!
//! Run with `make kind-e2e-schema-v4`, against the controller as deployed. v4 is the only schema
//! since release N+2 (decision 9): every bundle is published under the v4 payload type. A composite
//! is published with its includes and the include behind each entry, and a plain policy signs its
//! groups, sorted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{DeleteParams, PostParams};
use kube::{Api, ResourceExt};
use sandboxpolicy_api::{ExposureCeiling, SandboxPolicy};
use sandboxpolicy_bundle::{
    verify_bundle, BundlePayload, Envelope, SchemaVersion, VerifyOptions, PAYLOAD_TYPE_V4,
    SCHEMA_V4,
};
use serde_json::{json, Value};

use common::*;

const GROUP_B: &str = "00000000-0000-0000-0000-00000000000b";
const GROUP_A: &str = "00000000-0000-0000-0000-00000000000a";
const TOOL_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

async fn create<K>(api: &Api<K>, v: Value)
where
    K: kube::Resource + Clone + serde::de::DeserializeOwned + serde::Serialize + std::fmt::Debug,
{
    let obj: K = serde_json::from_value(v).expect("fixture");
    api.create(&PostParams::default(), &obj)
        .await
        .expect("create");
}

/// The envelope and its verified payload once the policy's ConfigMap holds a bundle of a version
/// above `after`.
async fn published_after(
    cms: &Api<ConfigMap>,
    policy: &str,
    after: u64,
) -> (Envelope, BundlePayload) {
    let name = bundle_object_name(policy);
    let env: Envelope = wait_for(&format!("ConfigMap {name} above version {after}"), || {
        let cms = cms.clone();
        let name = name.clone();
        async move {
            let cm = cms.get_opt(&name).await.ok()??;
            let v = cm.annotations().get(ANN_VERSION)?.parse::<u64>().ok()?;
            if v <= after {
                return None;
            }
            serde_json::from_str(cm.data?.get(BUNDLE_KEY)?).ok()
        }
    })
    .await;
    let payload = verify_bundle(&env, &trusted_keys(), &VerifyOptions::at(Timestamp::now()))
        .expect("the published bundle verifies");
    (env, payload)
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-schema-v4"]
async fn the_controller_emits_v4_only() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);

    // 1. A composite: its includes as its status records them, and `from` on the entry an
    //    include supplied only.
    let dev = unique_name("v4-composite");
    let tools = format!("{dev}-tools");
    create(
        &policies,
        json!({
            "apiVersion": "sandbox.firestoned.io/v1alpha2",
            "kind": "SandboxPolicy",
            "metadata": { "name": tools, "namespace": ns },
            "spec": {
                "profileRef": "hardened",
                "publish": false,
                "subjects": { "groups": [GROUP_A] },
                "tools": [{ "name": "linter", "manifestDigest": TOOL_DIGEST }]
            }
        }),
    )
    .await;
    let mut ceiling = hardened_ceiling(&dev, &ns);
    ceiling["spec"]["tools"] = json!(["linter"]);
    create(&ceilings, ceiling).await;
    let mut composite = hardened_policy(&dev, &ns);
    composite["spec"]["subjects"]["groups"] = json!([GROUP_A]);
    composite["spec"]["includes"] = json!([{ "name": tools }]);
    create(&policies, composite).await;

    let (env, p) = published_after(&cms, &dev, 0).await;
    assert_eq!(env.payload_type, PAYLOAD_TYPE_V4);
    assert_eq!(p.schema, SCHEMA_V4);
    assert_eq!(p.schema_version(), Some(SchemaVersion::V4));
    let status = policies.get(&dev).await.unwrap().status.unwrap();
    let signed: Vec<_> = p
        .content
        .includes
        .iter()
        .map(|i| (i.name.clone(), i.uid.clone(), i.content_digest.clone()))
        .collect();
    let recorded: Vec<_> = status
        .includes
        .iter()
        .map(|i| (i.name.clone(), i.uid.clone(), i.content_digest.clone()))
        .collect();
    assert_eq!(signed, recorded);
    assert_eq!(p.content.tools[0].from.as_deref(), Some(tools.as_str()));
    assert!(p.content.audiences.iter().all(|a| a.from.is_none()));

    // 2. A plain policy signs its groups, sorted.
    let plain = unique_name("v4-plain");
    create(&ceilings, hardened_ceiling(&plain, &ns)).await;
    let mut policy = hardened_policy(&plain, &ns);
    policy["spec"]["subjects"]["groups"] = json!([GROUP_B, GROUP_A]);
    create(&policies, policy).await;
    let (env, v4) = published_after(&cms, &plain, 0).await;
    assert_eq!(env.payload_type, PAYLOAD_TYPE_V4);
    assert_eq!(v4.content.subjects.groups, [GROUP_A, GROUP_B]);
    assert!(v4.content.includes.is_empty());

    for name in [&dev, &tools, &plain] {
        policies
            .delete(name, &DeleteParams::default())
            .await
            .expect("delete policy");
    }
    for name in [&dev, &plain] {
        ceilings
            .delete(name, &DeleteParams::default())
            .await
            .expect("delete ceiling");
    }
}
