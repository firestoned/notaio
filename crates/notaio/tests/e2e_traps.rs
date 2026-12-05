// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: a SandboxTrapCatalogue goes in, a signed catalogue bundle comes out as a Secret in the
//! controller's own namespace (ADR-0033).
//!
//! Run with `make kind-e2e-traps`, which applies `deploy/trap-catalogue/notaio-traps.yaml` and
//! sets `NOTAIO_TRAP_CATALOGUE=deployment` on the deployed controller for the run, and removes
//! both after it. Proves what an offline test cannot: the API server accepts the CRD and the
//! object; the controller publishes the Secret `deployment-traps` with the opt-in Role and nothing
//! wider (asked of the API server through SubjectAccessReview); a consumer verifies it with the
//! catalogue verifier and OpenBao's key alone, and no other verifier takes it; a finding keeps the
//! last bundle; deleting the catalogue deletes the Secret; a catalogue in another namespace or
//! under another name is never published.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use jiff::Timestamp;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::Secret;
use kube::api::{DeleteParams, Patch, PatchParams, PostParams};
use kube::{Api, Client, ResourceExt};
use sandboxpolicy_api::SandboxTrapCatalogue;
use sandboxpolicy_bundle::{
    verify_audience_bundle, verify_bundle, verify_trap_catalogue_bundle, Envelope, VerifyOptions,
    TRAP_CATALOGUE_PAYLOAD_TYPE, TRAP_CATALOGUE_SCHEMA,
};
use serde_json::{json, Value};

use common::*;

/// The published catalogue contract, restated on purpose: these live in
/// `crates/notaio/src/traps.rs` and the consumer (mediatore) depends on them.
const TRAPS_KEY: &str = "traps.dsse.json";
/// The name `make kind-e2e-traps` sets as `NOTAIO_TRAP_CATALOGUE`, and the one the shipped Role
/// names.
const CATALOGUE: &str = "deployment";
const SECRET: &str = "deployment-traps";
const GROUP: &str = "sandbox.firestoned.io";

/// How long a catalogue the controller must ignore is watched for a Secret that must not appear.
const IGNORED_FOR: std::time::Duration = std::time::Duration::from_secs(20);

fn catalogue(name: &str, namespace: &str, ports: &[u16]) -> Value {
    json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2",
        "kind": "SandboxTrapCatalogue",
        "metadata": { "name": name, "namespace": namespace },
        "spec": {
            "ports": ports,
            "host_stems": ["acme-artifacts"],
            "host_suffixes": [".acme-corp.internal"],
            "variables": [{ "name": "ACME_DEPLOY_TOKEN", "generator": "jwt_secret_hex" }]
        }
    })
}

/// Asks the API server whether the controller may `verb` on `resource`, by `name` when given, in
/// `namespace` (None for cluster scope).
async fn may(
    client: &Client,
    verb: &str,
    group: &str,
    resource: &str,
    name: Option<&str>,
    namespace: Option<&str>,
) -> bool {
    let ns = controller_namespace();
    let review = SubjectAccessReview {
        spec: SubjectAccessReviewSpec {
            user: Some(controller_user()),
            groups: Some(vec![
                "system:serviceaccounts".to_string(),
                format!("system:serviceaccounts:{ns}"),
                "system:authenticated".to_string(),
            ]),
            resource_attributes: Some(ResourceAttributes {
                verb: Some(verb.to_string()),
                group: Some(group.to_string()),
                resource: Some(resource.to_string()),
                name: name.map(str::to_string),
                namespace: namespace.map(str::to_string),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let reviews: Api<SubjectAccessReview> = Api::all(client.clone());
    reviews
        .create(&PostParams::default(), &review)
        .await
        .expect("SubjectAccessReview")
        .status
        .expect("SubjectAccessReview status")
        .allowed
}

/// The catalogue's published envelope, once its version annotation reaches `version`.
async fn published_envelope(secrets: &Api<Secret>, version: u64) -> (Secret, Envelope) {
    let secret = wait_for(&format!("Secret {SECRET} at version {version}"), || async {
        let s = secrets.get_opt(SECRET).await.ok().flatten()?;
        let v: u64 = s.annotations().get(ANN_VERSION)?.parse().ok()?;
        (v >= version).then_some(s)
    })
    .await;
    let raw = secret
        .data
        .as_ref()
        .and_then(|d| d.get(TRAPS_KEY))
        .expect("the Secret holds traps.dsse.json");
    let env = serde_json::from_slice(&raw.0).expect("an envelope");
    (secret, env)
}

async fn wait_ready(api: &Api<SandboxTrapCatalogue>, above: u64) -> SandboxTrapCatalogue {
    wait_for(
        &format!("SandboxTrapCatalogue {CATALOGUE} Ready above version {above}"),
        || async {
            let c = api.get(CATALOGUE).await.ok()?;
            let s = c.status.as_ref()?;
            let ready = s
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True");
            (ready && s.bundle_version? > above).then_some(c)
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-traps"]
async fn the_opt_in_role_reaches_the_one_secret_and_nothing_else() {
    let client = client().await;
    let ns = controller_namespace();
    let policy_ns = policy_namespace();

    // The one Secret: read and rewrite. Creating a Secret cannot be restricted by name.
    for verb in ["get", "patch"] {
        assert!(
            may(&client, verb, "", "secrets", Some(SECRET), Some(&ns)).await,
            "controller cannot {verb} {SECRET}"
        );
    }
    assert!(may(&client, "create", "", "secrets", None, Some(&ns)).await);
    // Not another Secret in its namespace, not a list, a watch, an update or a delete.
    for verb in ["get", "patch", "update", "delete"] {
        assert!(
            !may(
                &client,
                verb,
                "",
                "secrets",
                Some("notaio-signing-key"),
                Some(&ns)
            )
            .await,
            "controller may {verb} a Secret that is not the catalogue's"
        );
    }
    for verb in ["update", "delete"] {
        assert!(
            !may(&client, verb, "", "secrets", Some(SECRET), Some(&ns)).await,
            "controller may {verb} {SECRET}"
        );
    }
    for verb in ["list", "watch"] {
        assert!(
            !may(&client, verb, "", "secrets", None, Some(&ns)).await,
            "controller may {verb} Secrets in its namespace"
        );
    }
    // Nowhere else.
    for scope in [Some(policy_ns.as_str()), Some("default"), None] {
        for verb in ["get", "create", "list"] {
            assert!(
                !may(&client, verb, "", "secrets", Some(SECRET), scope).await
                    && !may(&client, verb, "", "secrets", None, scope).await,
                "controller may {verb} Secrets in {scope:?}"
            );
        }
    }
    // The catalogue kind: read in its own namespace; status and finalizers of the one name only;
    // never a write of the object.
    for verb in ["get", "list", "watch"] {
        assert!(
            may(
                &client,
                verb,
                GROUP,
                "sandboxtrapcatalogues",
                None,
                Some(&ns)
            )
            .await
        );
    }
    assert!(
        !may(
            &client,
            "list",
            GROUP,
            "sandboxtrapcatalogues",
            None,
            Some(&policy_ns)
        )
        .await
    );
    assert!(!may(&client, "list", GROUP, "sandboxtrapcatalogues", None, None).await);
    for verb in ["create", "update", "patch", "delete"] {
        assert!(
            !may(
                &client,
                verb,
                GROUP,
                "sandboxtrapcatalogues",
                Some(CATALOGUE),
                Some(&ns)
            )
            .await,
            "controller may {verb} a SandboxTrapCatalogue"
        );
    }
    let status = |name: &'static str| {
        let client = client.clone();
        let ns = ns.clone();
        async move {
            let review = SubjectAccessReview {
                spec: SubjectAccessReviewSpec {
                    user: Some(controller_user()),
                    groups: Some(vec!["system:serviceaccounts".to_string()]),
                    resource_attributes: Some(ResourceAttributes {
                        verb: Some("patch".to_string()),
                        group: Some(GROUP.to_string()),
                        resource: Some("sandboxtrapcatalogues".to_string()),
                        subresource: Some("status".to_string()),
                        name: Some(name.to_string()),
                        namespace: Some(ns),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            };
            let reviews: Api<SubjectAccessReview> = Api::all(client);
            reviews
                .create(&PostParams::default(), &review)
                .await
                .unwrap()
                .status
                .unwrap()
                .allowed
        }
    };
    assert!(
        status(CATALOGUE).await,
        "controller cannot patch its catalogue's status"
    );
    assert!(
        !status("other").await,
        "controller may patch another catalogue's status"
    );
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-traps"]
async fn a_catalogue_is_published_as_a_secret_verified_kept_on_a_finding_and_deleted_with_it() {
    let client = client().await;
    let ns = controller_namespace();
    let keys = trusted_keys();
    let api: Api<SandboxTrapCatalogue> = Api::namespaced(client.clone(), &ns);
    let secrets: Api<Secret> = Api::namespaced(client.clone(), &ns);

    let obj: SandboxTrapCatalogue =
        serde_json::from_value(catalogue(CATALOGUE, &ns, &[47311])).expect("a catalogue");
    api.create(&PostParams::default(), &obj)
        .await
        .expect("create SandboxTrapCatalogue");

    // 1. Published as a Secret, verifiable with the catalogue verifier and OpenBao's key alone.
    let c1 = wait_ready(&api, 0).await;
    let v1 = c1.status.as_ref().unwrap().bundle_version.unwrap();
    let (secret, env) = published_envelope(&secrets, v1).await;
    assert_eq!(secret.type_.as_deref(), Some("Opaque"));
    assert_eq!(
        secret
            .labels()
            .get("app.kubernetes.io/managed-by")
            .map(String::as_str),
        Some(MANAGED_BY)
    );
    assert_eq!(
        secret.owner_references().first().map(|o| o.uid.as_str()),
        c1.uid().as_deref(),
        "the Secret is owned by its catalogue"
    );
    assert_eq!(env.payload_type, TRAP_CATALOGUE_PAYLOAD_TYPE);
    let now = VerifyOptions::at(Timestamp::now());
    let payload = verify_trap_catalogue_bundle(&env, &keys, &now).expect("the catalogue verifies");
    assert_eq!(payload.schema, TRAP_CATALOGUE_SCHEMA);
    assert_eq!(payload.content.catalogue.namespace, ns);
    assert_eq!(payload.content.catalogue.name, CATALOGUE);
    assert_eq!(
        Some(payload.content.catalogue.uid.as_str()),
        c1.uid().as_deref()
    );
    assert_eq!(payload.content.traps.ports, vec![47311]);
    assert_eq!(
        secret.annotations().get(ANN_DIGEST),
        Some(&payload.content_digest)
    );
    // No other verifier takes it.
    assert!(verify_bundle(&env, &keys, &now).is_err());
    assert!(verify_audience_bundle(&env, &keys, &now).is_err());
    // Nothing of the catalogue in a ConfigMap: Secrets only (the `view` role reads ConfigMaps).
    let cms: Api<k8s_openapi::api::core::v1::ConfigMap> = Api::namespaced(client.clone(), &ns);
    assert!(cms.get_opt(SECRET).await.unwrap().is_none());

    // 2. A new content is a new version.
    let patch = json!({ "spec": { "ports": [47311, 47312] } });
    api.patch(CATALOGUE, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .expect("add a port");
    let c2 = wait_ready(&api, v1).await;
    let v2 = c2.status.as_ref().unwrap().bundle_version.unwrap();
    let (_, env2) = published_envelope(&secrets, v2).await;
    let p2 = verify_trap_catalogue_bundle(&env2, &keys, &VerifyOptions::at(Timestamp::now()))
        .expect("v2 verifies");
    assert_eq!(p2.content.traps.ports, vec![47311, 47312]);

    // 3. A finding (L041, a port of zero) publishes nothing new, and names no entry.
    let patch = json!({ "spec": { "ports": [0], "host_stems": ["Secret-Stem"] } });
    api.patch(CATALOGUE, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .expect("an invalid catalogue is accepted by the API server, refused by the controller");
    let refused = wait_for("Valid=False with L041", || async {
        let c = api.get(CATALOGUE).await.ok()?;
        let s = c.status?;
        let valid = s.conditions.iter().find(|c| c.type_ == "Valid")?;
        (valid.status == "False" && valid.message.contains("L041")).then_some(s)
    })
    .await;
    assert_eq!(refused.bundle_version, Some(v2), "the last version stays");
    let shown = serde_json::to_string(&refused).unwrap();
    assert!(
        !shown.contains("Secret-Stem"),
        "a finding names no entry: {shown}"
    );
    let held = secrets.get(SECRET).await.unwrap();
    assert_eq!(
        held.annotations().get(ANN_VERSION).map(String::as_str),
        Some(v2.to_string().as_str())
    );

    // 4. Deleting the catalogue deletes its Secret (garbage collection through the owner).
    api.delete(CATALOGUE, &DeleteParams::default())
        .await
        .expect("delete SandboxTrapCatalogue");
    wait_for(&format!("Secret {SECRET} deleted"), || async {
        secrets
            .get_opt(SECRET)
            .await
            .ok()
            .and_then(|s| s.is_none().then_some(()))
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-traps"]
async fn a_catalogue_in_another_namespace_or_under_another_name_is_never_read() {
    let client = client().await;
    let ns = controller_namespace();
    let policy_ns = policy_namespace();
    let elsewhere: Api<SandboxTrapCatalogue> = Api::namespaced(client.clone(), &policy_ns);
    let own: Api<SandboxTrapCatalogue> = Api::namespaced(client.clone(), &ns);

    // The configured name in a tenant namespace, and another name in the controller's.
    let tenant: SandboxTrapCatalogue =
        serde_json::from_value(catalogue(CATALOGUE, &policy_ns, &[47311])).unwrap();
    elsewhere
        .create(&PostParams::default(), &tenant)
        .await
        .expect("create a catalogue in a tenant namespace");
    let other: SandboxTrapCatalogue =
        serde_json::from_value(catalogue("other", &ns, &[47311])).unwrap();
    own.create(&PostParams::default(), &other)
        .await
        .expect("create another catalogue");

    tokio::time::sleep(IGNORED_FOR).await;
    for (secrets, name) in [
        (
            Api::<Secret>::namespaced(client.clone(), &policy_ns),
            SECRET,
        ),
        (
            Api::<Secret>::namespaced(client.clone(), &ns),
            "other-traps",
        ),
        (Api::<Secret>::namespaced(client.clone(), &ns), SECRET),
    ] {
        assert!(
            secrets.get_opt(name).await.unwrap().is_none(),
            "Secret {name} published for a catalogue the controller must not read"
        );
    }
    assert!(elsewhere.get(CATALOGUE).await.unwrap().status.is_none());
    assert!(own.get("other").await.unwrap().status.is_none());

    elsewhere
        .delete(CATALOGUE, &DeleteParams::default())
        .await
        .unwrap();
    own.delete("other", &DeleteParams::default()).await.unwrap();
}
