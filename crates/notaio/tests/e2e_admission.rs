// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: `deploy/admission/gitops-only.yaml` refuses direct edits to policy objects, lets the GitOps
//! reconciler through, and admits status writes from the controller and from no one else
//! (ADR-0021).
//!
//! Run with `make kind-e2e-admission`. `make kind-deploy` installs the admission policies for every
//! suite (ADR-0040), rendered by `make admission-manifest` to admit the GitOps identity and the
//! identity the suites run as, so the other suites can still set up their fixtures. A direct edit
//! here comes from a third identity, a cluster administrator by group that is on neither list.
//! Threat model T8.2 and scenario S6: a policy changes only through a reviewed change.
//!
//! ADR-0041: ExposureCeiling is admitted from the ceilings' identities only and the other kinds
//! from the policies' identities only (`kind-deploy` adds one of each, `E2E_CEILINGS_USER` and
//! `E2E_POLICIES_USER`), and a Pod or ReplicaSet as ServiceAccount notaio in the controller's
//! namespace only from its Deployment. `kind-deploy` rolls the Deployment out under those
//! policies, so every suite starts from a rollout they admitted.
//!
//! ADR-0059: a token for ServiceAccount notaio is issued only to a kubelet, bound to a Pod of its
//! Deployment, and no token Secret is made for it; an applier the reconciler impersonates
//! (`kind-deploy` renders `E2E_POLICIES_APPLIER` and `E2E_CEILINGS_APPLIER`) runs no Pod, is
//! issued no token and gets no token Secret.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use k8s_openapi::api::apps::v1::ReplicaSet;
use k8s_openapi::api::authentication::v1::TokenRequest;
use k8s_openapi::api::core::v1::{Namespace, Pod, Secret, ServiceAccount};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding};
use kube::api::{DeleteParams, Patch, PatchParams, PostParams};
use kube::{Api, Client, Config};
use sandboxpolicy_api::{
    ExposureCeiling, SandboxAudience, SandboxPolicy, SandboxProfile, SandboxTrapCatalogue,
};
use serde_json::json;

use common::*;

/// The only identity `gitops-only.yaml` admits.
const GITOPS_USER: &str = "system:serviceaccount:flux-system:kustomize-controller";

/// A cluster administrator the admission policies do not name: every RBAC permission through the
/// `system:masters` group, so a refusal can only be admission's.
const DIRECT_USER: &str = "notaio-e2e-cluster-admin";
const CLUSTER_ADMINS: &str = "system:masters";

/// RBAC so the impersonated GitOps identity may write policy objects at all. Admission runs after
/// authorization, so without this every request would be a 403 from RBAC, proving nothing.
const GITOPS_RBAC: &str = "notaio-e2e-gitops";

/// Text of the policy's denial message (`deploy/admission/gitops-only.yaml`).
const DENIAL: &str = "may only be changed by the GitOps reconciler";

/// Text of the status rule's denial message (`deploy/admission/gitops-only.yaml`, ADR-0021).
const STATUS_DENIAL: &str = "status is written only by notaio";

/// A built-in profile `make kind-deploy` installs: an object whose status a probe can target.
const PROBE_PROFILE: &str = "hardened";

/// Admitted for every kind but ExposureCeiling (`E2E_POLICIES_USER` in the Makefile).
const POLICIES_USER: &str = "notaio-e2e-policies";

/// Admitted for ExposureCeiling only (`E2E_CEILINGS_USER` in the Makefile).
const CEILINGS_USER: &str = "notaio-e2e-ceilings";

/// Text of the ceilings rule's denial message (`deploy/admission/gitops-only.yaml`, ADR-0041).
const CEILING_DENIAL: &str = "the GitOps reconciler that applies the ceilings";

/// Text of the service account policies' denial messages
/// (`deploy/admission/notaio-service-account.yaml`, ADR-0041).
const POD_DENIAL: &str = "a Pod runs as ServiceAccount notaio only from notaio's Deployment";
const POD_SPEC_DENIAL: &str = "keeps the spec its ReplicaSet gave it";
const REPLICASET_DENIAL: &str =
    "a ReplicaSet runs as ServiceAccount notaio only from notaio's Deployment";

/// The ServiceAccount the service account policies guard.
const NOTAIO_SA: &str = "notaio";

/// Text of the token policy's denial messages (`deploy/admission/notaio-service-account.yaml`,
/// ADR-0059).
const TOKEN_DENIAL: &str = "a token for ServiceAccount notaio is issued only to the kubelet";
const TOKEN_SECRET_DENIAL: &str = "a Secret holding a token for ServiceAccount notaio is refused";

/// Text of the appliers policy's denial message (`deploy/admission/gitops-appliers.yaml`).
const APPLIER_DENIAL: &str = "a GitOps applier's ServiceAccount is acted as only by its reconciler";

/// Where `kind-deploy` names two applier ServiceAccounts (`E2E_APPLIERS_NAMESPACE`,
/// `E2E_POLICIES_APPLIER` and `E2E_CEILINGS_APPLIER` in the Makefile).
const APPLIERS_NAMESPACE: &str = "notaio-e2e-appliers";
const APPLIERS: [&str; 2] = ["policies", "ceilings"];

/// The audience of notaio's OpenBao token (`deploy/controller/`, ADR-0004). The node's request
/// asks for it, as the kubelet does for the Pod's projected volume.
const OPENBAO_AUDIENCE: &str = "openbao";

/// The shortest lifetime the API server issues.
const TOKEN_SECONDS: i64 = 600;

/// The annotation that makes a Secret of type `kubernetes.io/service-account-token` one for a
/// ServiceAccount, and that type.
const TOKEN_SECRET_TYPE: &str = "kubernetes.io/service-account-token";
const TOKEN_SECRET_ANNOTATION: &str = "kubernetes.io/service-account.name";

async fn as_gitops() -> Client {
    let mut config = Config::infer().await.expect("kubeconfig");
    config.auth_info.impersonate = Some(GITOPS_USER.to_string());
    Client::try_from(config).expect("impersonating client")
}

/// A cluster administrator by group, named `user`: RBAC admits everything, so a refusal or an
/// admission can only be the admission policies' judgement of that username.
async fn as_admin_named(user: &str) -> Client {
    let mut config = Config::infer().await.expect("kubeconfig");
    config.auth_info.impersonate = Some(user.to_string());
    config.auth_info.impersonate_groups = Some(vec![CLUSTER_ADMINS.to_string()]);
    Client::try_from(config).expect("impersonating client")
}

/// A cluster administrator that is neither the GitOps identity nor the one the suites run as.
async fn as_direct_admin() -> Client {
    let mut config = Config::infer().await.expect("kubeconfig");
    config.auth_info.impersonate = Some(DIRECT_USER.to_string());
    config.auth_info.impersonate_groups = Some(vec![CLUSTER_ADMINS.to_string()]);
    Client::try_from(config).expect("impersonating client")
}

/// A node, as the kubelet authenticates: `system:node:<name>` in group `system:nodes`.
async fn as_node(node: &str) -> Client {
    let mut config = Config::infer().await.expect("kubeconfig");
    config.auth_info.impersonate = Some(format!("system:node:{node}"));
    config.auth_info.impersonate_groups = Some(vec![
        "system:nodes".to_string(),
        "system:authenticated".to_string(),
    ]);
    Client::try_from(config).expect("impersonating client")
}

/// A TokenRequest, bound to `pod` (name, uid) when given, as the kubelet sends for a projected
/// volume.
fn token_request(audience: &str, pod: Option<(&str, &str)>) -> TokenRequest {
    let mut spec = json!({ "audiences": [audience], "expirationSeconds": TOKEN_SECONDS });
    if let Some((name, uid)) = pod {
        spec["boundObjectRef"] =
            json!({ "apiVersion": "v1", "kind": "Pod", "name": name, "uid": uid });
    }
    serde_json::from_value(json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": spec
    }))
    .expect("fixture is a TokenRequest")
}

/// A Secret the controller manager would fill with a token for `service_account` that never
/// expires.
fn token_secret(name: &str, ns: &str, service_account: &str) -> Secret {
    serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": name,
            "namespace": ns,
            "annotations": { TOKEN_SECRET_ANNOTATION: service_account }
        },
        "type": TOKEN_SECRET_TYPE
    }))
    .expect("fixture is a Secret")
}

/// A trap catalogue in `ns`. In the policy namespace, never the controller's, so notaio does not
/// read it whatever happens to it.
fn trap_catalogue(name: &str, ns: &str) -> SandboxTrapCatalogue {
    serde_json::from_value(json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2",
        "kind": "SandboxTrapCatalogue",
        "metadata": { "name": name, "namespace": ns },
        "spec": { "ports": [47311] }
    }))
    .expect("fixture is a SandboxTrapCatalogue")
}

fn policy(name: &str, ns: &str) -> SandboxPolicy {
    serde_json::from_value(hardened_policy(name, ns)).expect("fixture is a SandboxPolicy")
}

/// Waits until the admission policy is enforcing. A ValidatingAdmissionPolicy takes a moment to
/// reach the API server's cache after it is created, so probe with a server-side dry run: it goes
/// through admission, but persists nothing, so a probe that lands early leaves no object behind.
async fn wait_enforcing(admin: &Client, ns: &str) {
    let policies: Api<SandboxPolicy> = Api::namespaced(admin.clone(), ns);
    let probe = policy(&unique_name("probe"), ns);
    let dry_run = PostParams {
        dry_run: true,
        ..Default::default()
    };
    wait_for(
        "the gitops-only admission policy to deny a direct create",
        || {
            let policies = policies.clone();
            let probe = probe.clone();
            let dry_run = dry_run.clone();
            async move {
                match policies.create(&dry_run, &probe).await {
                    Err(e) if e.to_string().contains(DENIAL) => Some(()),
                    _ => None,
                }
            }
        },
    )
    .await;
}

/// Waits until the status rule (ADR-0021) is enforcing, with a server-side dry run of a status
/// patch on a built-in profile: it goes through admission and persists nothing.
async fn wait_status_enforcing(admin: &Client) {
    let profiles: Api<SandboxProfile> = Api::all(admin.clone());
    let dry_run = PatchParams {
        dry_run: true,
        ..Default::default()
    };
    wait_for(
        "the status admission policy to deny a status patch from cluster-admin",
        || {
            let profiles = profiles.clone();
            let dry_run = dry_run.clone();
            async move {
                let patch = Patch::Merge(json!({ "status": { "digest": "sha256:forged" } }));
                match profiles.patch_status(PROBE_PROFILE, &dry_run, &patch).await {
                    Err(e) if e.to_string().contains(STATUS_DENIAL) => Some(()),
                    _ => None,
                }
            }
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn status_writes_are_denied_even_for_cluster_admin() {
    let admin = as_direct_admin().await;
    wait_status_enforcing(&admin).await;

    // A real write, not a dry run: refused, and nothing changed. cluster-admin has every RBAC
    // permission, so the refusal can only be admission's (ADR-0021, decision 1).
    let profiles: Api<SandboxProfile> = Api::all(admin.clone());
    let before = profiles.get(PROBE_PROFILE).await.expect("built-in profile");
    let err = profiles
        .patch_status(
            PROBE_PROFILE,
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": { "digest": "sha256:forged" } })),
        )
        .await
        .expect_err("cluster-admin patched a SandboxProfile's status");
    assert!(
        err.to_string().contains(STATUS_DENIAL),
        "denied, but not by the status policy: {err}"
    );
    let after = profiles.get(PROBE_PROFILE).await.expect("built-in profile");
    assert_eq!(
        before.status.and_then(|s| s.digest),
        after.status.and_then(|s| s.digest),
        "a refused status patch changed the profile's status"
    );
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn direct_edits_are_denied_even_for_cluster_admin() {
    let admin = as_direct_admin().await;
    let ns = policy_namespace();
    wait_enforcing(&admin, &ns).await;

    let policies: Api<SandboxPolicy> = Api::namespaced(admin.clone(), &ns);
    let err = policies
        .create(&PostParams::default(), &policy(&unique_name("direct"), &ns))
        .await
        .expect_err("cluster-admin created a SandboxPolicy directly");
    assert!(
        err.to_string().contains(DENIAL),
        "denied, but not by the gitops-only policy: {err}"
    );

    // Ceilings too (ADR-0007): an approval nobody reviewed is no approval.
    let ceilings: Api<ExposureCeiling> = Api::namespaced(admin.clone(), &ns);
    let ceiling: ExposureCeiling =
        serde_json::from_value(hardened_ceiling(&unique_name("direct"), &ns)).expect("fixture");
    let err = ceilings
        .create(&PostParams::default(), &ceiling)
        .await
        .expect_err("cluster-admin created an ExposureCeiling directly");
    assert!(err.to_string().contains(DENIAL), "unexpected denial: {err}");

    // Audience definitions too (ADR-0020, decision 12): a definition nobody reviewed could point a
    // credential at an endpoint of its author's choosing.
    let audiences: Api<SandboxAudience> = Api::namespaced(admin.clone(), &ns);
    let audience: SandboxAudience = serde_json::from_value(json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2",
        "kind": "SandboxAudience",
        "metadata": { "name": unique_name("direct"), "namespace": ns },
        "spec": {
            "credential": { "backend": "none", "placement": "gateway" },
            "endpoints": ["git.foo.io:443"],
            "maxTtlSeconds": 300
        }
    }))
    .expect("fixture");
    let err = audiences
        .create(&PostParams::default(), &audience)
        .await
        .expect_err("cluster-admin created a SandboxAudience directly");
    assert!(err.to_string().contains(DENIAL), "unexpected denial: {err}");

    // Trap catalogues too (ADR-0033): a catalogue nobody reviewed decides what a sandbox treats as
    // a tripwire.
    let catalogues: Api<SandboxTrapCatalogue> = Api::namespaced(admin.clone(), &ns);
    let err = catalogues
        .create(
            &PostParams::default(),
            &trap_catalogue(&unique_name("direct"), &ns),
        )
        .await
        .expect_err("cluster-admin created a SandboxTrapCatalogue directly");
    assert!(err.to_string().contains(DENIAL), "unexpected denial: {err}");
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn gitops_reconciler_is_admitted_and_controller_still_writes_status() {
    let admin = client().await;
    let ns = policy_namespace();

    let roles: Api<ClusterRole> = Api::all(admin.clone());
    let bindings: Api<ClusterRoleBinding> = Api::all(admin.clone());
    let role: ClusterRole = serde_json::from_value(json!({
        "metadata": { "name": GITOPS_RBAC },
        "rules": [{
            "apiGroups": ["sandbox.firestoned.io"],
            "resources": ["sandboxprofiles", "sandboxpolicies", "knobgrants", "exposureceilings", "sandboxaudiences", "sandboxtrapcatalogues"],
            "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
        }]
    }))
    .expect("ClusterRole");
    let binding: ClusterRoleBinding = serde_json::from_value(json!({
        "metadata": { "name": GITOPS_RBAC },
        "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": GITOPS_RBAC },
        "subjects": [{ "kind": "ServiceAccount", "name": "kustomize-controller", "namespace": "flux-system" }]
    }))
    .expect("ClusterRoleBinding");
    // Tolerate leftovers from an interrupted earlier run.
    let _ = roles.delete(GITOPS_RBAC, &DeleteParams::default()).await;
    let _ = bindings.delete(GITOPS_RBAC, &DeleteParams::default()).await;
    roles
        .create(&PostParams::default(), &role)
        .await
        .expect("create ClusterRole");
    bindings
        .create(&PostParams::default(), &binding)
        .await
        .expect("create ClusterRoleBinding");

    // Only meaningful while both rules are enforcing, or "admitted" would prove nothing.
    let direct = as_direct_admin().await;
    wait_enforcing(&direct, &ns).await;
    wait_status_enforcing(&direct).await;

    let name = unique_name("gitops");
    let gitops_client = as_gitops().await;
    let gitops_ceilings: Api<ExposureCeiling> = Api::namespaced(gitops_client.clone(), &ns);
    let ceiling: ExposureCeiling =
        serde_json::from_value(hardened_ceiling(&name, &ns)).expect("fixture");
    wait_for("the GitOps identity to create an ExposureCeiling", || {
        let gitops_ceilings = gitops_ceilings.clone();
        let c = ceiling.clone();
        async move {
            gitops_ceilings
                .create(&PostParams::default(), &c)
                .await
                .ok()
                .map(|_| ())
        }
    })
    .await;
    let gitops: Api<SandboxPolicy> = Api::namespaced(gitops_client, &ns);
    wait_for("the GitOps identity to create a SandboxPolicy", || {
        let gitops = gitops.clone();
        let p = policy(&name, &ns);
        async move {
            gitops
                .create(&PostParams::default(), &p)
                .await
                .ok()
                .map(|_| ())
        }
    })
    .await;

    // The spec rule matches the main resource only, and the status rule admits the controller's
    // own identity (ADR-0021), so its /status writes pass.
    let policies: Api<SandboxPolicy> = Api::namespaced(admin.clone(), &ns);
    wait_for(
        &format!("the controller to publish {name} under admission"),
        || {
            let policies = policies.clone();
            let name = name.clone();
            async move {
                let status = policies.get(&name).await.ok()?.status?;
                condition_true(&status.conditions, "Ready", Some("Published")).then_some(())
            }
        },
    )
    .await;

    // Another identity is refused the same status write, even with every RBAC permission: a
    // forged version would make notaio publish below what consumers hold (ADR-0021).
    let direct_policies: Api<SandboxPolicy> = Api::namespaced(direct.clone(), &ns);
    let err = direct_policies
        .patch_status(
            &name,
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": { "bundleVersion": 1 } })),
        )
        .await
        .expect_err("cluster-admin patched a SandboxPolicy's status");
    assert!(
        err.to_string().contains(STATUS_DENIAL),
        "unexpected denial: {err}"
    );

    // Deleting is an edit too: refused for the admin, allowed for GitOps.
    let err = direct_policies
        .delete(&name, &DeleteParams::default())
        .await
        .expect_err("cluster-admin deleted a SandboxPolicy directly");
    assert!(err.to_string().contains(DENIAL), "unexpected denial: {err}");
    gitops
        .delete(&name, &DeleteParams::default())
        .await
        .expect("GitOps identity deletes its SandboxPolicy");
    gitops_ceilings
        .delete(&name, &DeleteParams::default())
        .await
        .expect("GitOps identity deletes its ExposureCeiling");

    // The GitOps identity may deliver a trap catalogue, as it delivers the other kinds.
    let gitops_catalogues: Api<SandboxTrapCatalogue> = Api::namespaced(as_gitops().await, &ns);
    wait_for(
        "the GitOps identity to create a SandboxTrapCatalogue",
        || {
            let gitops_catalogues = gitops_catalogues.clone();
            let c = trap_catalogue(&name, &ns);
            async move {
                gitops_catalogues
                    .create(&PostParams::default(), &c)
                    .await
                    .ok()
                    .map(|_| ())
            }
        },
    )
    .await;
    gitops_catalogues
        .delete(&name, &DeleteParams::default())
        .await
        .expect("GitOps identity deletes its SandboxTrapCatalogue");

    bindings
        .delete(GITOPS_RBAC, &DeleteParams::default())
        .await
        .expect("delete ClusterRoleBinding");
    roles
        .delete(GITOPS_RBAC, &DeleteParams::default())
        .await
        .expect("delete ClusterRole");
}

fn dry_run() -> PostParams {
    PostParams {
        dry_run: true,
        ..Default::default()
    }
}

fn ceiling(name: &str, ns: &str) -> ExposureCeiling {
    serde_json::from_value(hardened_ceiling(name, ns)).expect("fixture is an ExposureCeiling")
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn an_exposure_ceiling_from_the_policies_identity_is_denied() {
    let ns = policy_namespace();
    wait_enforcing(&as_direct_admin().await, &ns).await;
    let policies_identity = as_admin_named(POLICIES_USER).await;

    // Whatever the policies' applier carries cannot write a ceiling (ADR-0041), even with every
    // RBAC permission: a dry run goes through admission and persists nothing.
    let ceilings: Api<ExposureCeiling> = Api::namespaced(policies_identity.clone(), &ns);
    let err = ceilings
        .create(&dry_run(), &ceiling(&unique_name("from-policies"), &ns))
        .await
        .expect_err("the policies identity created an ExposureCeiling");
    assert!(
        err.to_string().contains(CEILING_DENIAL),
        "denied, but not by the ceilings rule: {err}"
    );

    // The same identity is admitted for the kinds it applies, so the refusal above is about the
    // kind, not the user.
    let policies: Api<SandboxPolicy> = Api::namespaced(policies_identity, &ns);
    policies
        .create(&dry_run(), &policy(&unique_name("from-policies"), &ns))
        .await
        .expect("the policies identity is admitted for a SandboxPolicy");
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn an_exposure_ceiling_from_the_ceilings_identity_is_admitted() {
    let ns = policy_namespace();
    wait_enforcing(&as_direct_admin().await, &ns).await;
    let ceilings_identity = as_admin_named(CEILINGS_USER).await;

    let ceilings: Api<ExposureCeiling> = Api::namespaced(ceilings_identity.clone(), &ns);
    ceilings
        .create(&dry_run(), &ceiling(&unique_name("from-ceilings"), &ns))
        .await
        .expect("the ceilings identity is admitted for an ExposureCeiling");

    // And for nothing else: the ceilings' applier delivers ceilings only.
    let policies: Api<SandboxPolicy> = Api::namespaced(ceilings_identity, &ns);
    let err = policies
        .create(&dry_run(), &policy(&unique_name("from-ceilings"), &ns))
        .await
        .expect_err("the ceilings identity created a SandboxPolicy");
    assert!(err.to_string().contains(DENIAL), "unexpected denial: {err}");
}

/// A Pod in the controller's namespace that passes the restricted Pod Security Standard, so a
/// refusal is the service account policy's and not Pod Security's.
fn restricted_pod(
    name: &str,
    ns: &str,
    service_account: &str,
    owner: Option<serde_json::Value>,
) -> Pod {
    let mut metadata = json!({ "name": name, "namespace": ns });
    if let Some(owner) = owner {
        metadata["ownerReferences"] = json!([owner]);
    }
    serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": metadata,
        "spec": {
            "serviceAccountName": service_account,
            "securityContext": { "runAsNonRoot": true, "runAsUser": 65532, "seccompProfile": { "type": "RuntimeDefault" } },
            "containers": [{
                "name": "probe",
                "image": "registry.k8s.io/pause:3.10",
                "securityContext": { "allowPrivilegeEscalation": false, "capabilities": { "drop": ["ALL"] } }
            }]
        }
    }))
    .expect("fixture is a Pod")
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn a_pod_as_notaio_outside_its_deployment_is_denied() {
    let admin = as_direct_admin().await;
    let ns = controller_namespace();
    let pods: Api<Pod> = Api::namespaced(admin.clone(), &ns);

    // A bare Pod as notaio: its projected token would log in to OpenBao as the controller.
    let bare = restricted_pod(&unique_name("as-notaio"), &ns, NOTAIO_SA, None);
    wait_for("the service account policy to deny a Pod as notaio", || {
        let pods = pods.clone();
        let bare = bare.clone();
        async move {
            match pods.create(&dry_run(), &bare).await {
                Err(e) if e.to_string().contains(POD_DENIAL) => Some(()),
                _ => None,
            }
        }
    })
    .await;

    // Claiming a ReplicaSet owner is not enough: the creator must be the ReplicaSet controller.
    let owner = json!({
        "apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "notaio-forged",
        "uid": "00000000-0000-0000-0000-000000000000", "controller": true
    });
    let owned = restricted_pod(&unique_name("as-notaio"), &ns, NOTAIO_SA, Some(owner));
    let err = pods
        .create(&dry_run(), &owned)
        .await
        .expect_err("cluster-admin created a Pod as notaio with a forged ReplicaSet owner");
    assert!(
        err.to_string().contains(POD_DENIAL),
        "unexpected denial: {err}"
    );

    // The policy is about notaio's identity only: another ServiceAccount in the same namespace
    // passes it.
    pods.create(
        &dry_run(),
        &restricted_pod(&unique_name("as-default"), &ns, "default", None),
    )
    .await
    .expect("a Pod as another ServiceAccount is admitted");

    // A ReplicaSet as notaio that Deployment notaio did not create is refused too, so a second
    // Deployment or a bare ReplicaSet cannot make the ReplicaSet controller run one.
    let replicasets: Api<ReplicaSet> = Api::namespaced(admin.clone(), &ns);
    let rs: ReplicaSet = serde_json::from_value(json!({
        "apiVersion": "apps/v1",
        "kind": "ReplicaSet",
        "metadata": {
            "name": unique_name("notaio"),
            "namespace": ns,
            "ownerReferences": [{
                "apiVersion": "apps/v1", "kind": "Deployment", "name": "notaio",
                "uid": "00000000-0000-0000-0000-000000000000", "controller": true
            }]
        },
        "spec": {
            "replicas": 0,
            "selector": { "matchLabels": { "e2e": "forged" } },
            "template": {
                "metadata": { "labels": { "e2e": "forged" } },
                "spec": restricted_pod("template", &ns, NOTAIO_SA, None).spec
            }
        }
    }))
    .expect("fixture is a ReplicaSet");
    let err = replicasets
        .create(&dry_run(), &rs)
        .await
        .expect_err("cluster-admin created a ReplicaSet as notaio");
    assert!(
        err.to_string().contains(REPLICASET_DENIAL),
        "unexpected denial: {err}"
    );
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn a_running_notaio_pod_keeps_its_spec_and_is_replaced_by_its_deployment() {
    let admin = as_direct_admin().await;
    let ns = controller_namespace();
    let pods: Api<Pod> = Api::namespaced(admin.clone(), &ns);
    let running = running_controller_pods(&client().await).await;
    let Some(target) = running.first().cloned() else {
        panic!("no running controller pod in {ns}: kind-deploy did not roll notaio out");
    };

    // An image swapped in place would run other code under the Pod's token.
    let dry_patch = PatchParams {
        dry_run: true,
        ..Default::default()
    };
    let image = Patch::Strategic(json!({
        "spec": { "containers": [{ "name": "notaio", "image": "registry.k8s.io/pause:3.10" }] }
    }));
    let err = pods
        .patch(&target, &dry_patch, &image)
        .await
        .expect_err("cluster-admin changed a notaio pod's image");
    assert!(
        err.to_string().contains(POD_SPEC_DENIAL),
        "unexpected denial: {err}"
    );

    // Metadata stays editable: labels and annotations are not the Pod's code or identity.
    pods.patch(
        &target,
        &dry_patch,
        &Patch::Merge(json!({ "metadata": { "labels": { "e2e-probe": "label" } } })),
    )
    .await
    .expect("a label on a notaio pod is admitted");

    // A deleted Pod is replaced by its ReplicaSet under the policy: the ReplicaSet controller is
    // the creator the policy admits.
    pods.delete(&target, &DeleteParams::default())
        .await
        .expect("delete a controller pod");
    let want = running.len();
    let now = wait_for("the Deployment to replace the deleted notaio pod", || {
        let target = target.clone();
        async move {
            let now = running_controller_pods(&client().await).await;
            (now.len() == want && !now.contains(&target)).then_some(now)
        }
    })
    .await;

    // The replacement started, so its kubelet was issued its projected tokens under the token
    // policy (ADR-0059), and it is ready: it reached the API server and OpenBao with them.
    let client = client().await;
    for pod in now {
        wait_for(
            &format!("{pod} to be ready with its projected tokens"),
            || {
                let client = client.clone();
                let pod = pod.clone();
                async move {
                    (controller_get_from(&client, &pod, "/readyz").await.0 == 200).then_some(())
                }
            },
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn a_token_for_notaio_is_issued_only_to_the_kubelet_for_its_pods() {
    let admin = as_direct_admin().await;
    let ns = controller_namespace();
    let accounts: Api<ServiceAccount> = Api::namespaced(admin.clone(), &ns);

    // cluster-admin's own TokenRequest for notaio, of OpenBao's audience: it would log in as the
    // controller and have any bundle signed.
    wait_for("the token policy to deny a TokenRequest for notaio", || {
        let accounts = accounts.clone();
        async move {
            match accounts
                .create_token_request(
                    NOTAIO_SA,
                    &PostParams::default(),
                    &token_request(OPENBAO_AUDIENCE, None),
                )
                .await
            {
                Err(e) if e.to_string().contains(TOKEN_DENIAL) => Some(()),
                _ => None,
            }
        }
    })
    .await;

    // Naming a notaio Pod as the bound object is not enough: the requester must be its kubelet.
    let running = running_controller_pods(&client().await).await;
    let Some(target) = running.first().cloned() else {
        panic!("no running controller pod in {ns}: kind-deploy did not roll notaio out");
    };
    let pod = Api::<Pod>::namespaced(admin.clone(), &ns)
        .get(&target)
        .await
        .expect("the running notaio pod");
    let uid = pod.metadata.uid.clone().expect("a pod has a uid");
    let node = pod
        .spec
        .as_ref()
        .and_then(|s| s.node_name.clone())
        .expect("a running pod has a node");
    let err = accounts
        .create_token_request(
            NOTAIO_SA,
            &PostParams::default(),
            &token_request(OPENBAO_AUDIENCE, Some((&target, &uid))),
        )
        .await
        .expect_err("cluster-admin got a token for notaio bound to its pod");
    assert!(
        err.to_string().contains(TOKEN_DENIAL),
        "unexpected denial: {err}"
    );

    // The kubelet's own request, bound to the Pod on its node, is the one the policy admits: it is
    // how every notaio Pod gets its projected tokens.
    let as_kubelet: Api<ServiceAccount> = Api::namespaced(as_node(&node).await, &ns);
    let issued = as_kubelet
        .create_token_request(
            NOTAIO_SA,
            &PostParams::default(),
            &token_request(OPENBAO_AUDIENCE, Some((&target, &uid))),
        )
        .await
        .expect("the node of a running notaio pod is issued its token");
    assert!(
        issued
            .status
            .and_then(|s| s.token)
            .is_some_and(|t| !t.is_empty()),
        "the node's TokenRequest returned no token"
    );

    // The policy is about notaio only: a token for another ServiceAccount in the namespace is
    // issued to cluster-admin.
    accounts
        .create_token_request(
            "default",
            &PostParams::default(),
            &token_request(OPENBAO_AUDIENCE, None),
        )
        .await
        .expect("a token for another ServiceAccount is issued");

    // A legacy token Secret for notaio would be filled with a token that never expires.
    let secrets: Api<Secret> = Api::namespaced(admin, &ns);
    let err = secrets
        .create(
            &dry_run(),
            &token_secret(&unique_name("notaio-token"), &ns, NOTAIO_SA),
        )
        .await
        .expect_err("cluster-admin created a token Secret for notaio");
    assert!(
        err.to_string().contains(TOKEN_SECRET_DENIAL),
        "unexpected denial: {err}"
    );
    secrets
        .create(
            &dry_run(),
            &token_secret(&unique_name("default-token"), &ns, "default"),
        )
        .await
        .expect("a token Secret for another ServiceAccount is admitted");
}

/// The namespace and the two applier ServiceAccounts `kind-deploy` named, created when absent.
async fn applier_accounts(admin: &Client) {
    let namespaces: Api<Namespace> = Api::all(admin.clone());
    if namespaces
        .get_opt(APPLIERS_NAMESPACE)
        .await
        .expect("get namespace")
        .is_none()
    {
        let ns: Namespace =
            serde_json::from_value(json!({ "metadata": { "name": APPLIERS_NAMESPACE } })).unwrap();
        namespaces
            .create(&PostParams::default(), &ns)
            .await
            .expect("create the appliers' namespace");
    }
    let accounts: Api<ServiceAccount> = Api::namespaced(admin.clone(), APPLIERS_NAMESPACE);
    for name in APPLIERS {
        if accounts
            .get_opt(name)
            .await
            .expect("get ServiceAccount")
            .is_some()
        {
            continue;
        }
        let sa: ServiceAccount =
            serde_json::from_value(json!({ "metadata": { "name": name } })).unwrap();
        accounts
            .create(&PostParams::default(), &sa)
            .await
            .expect("create an applier ServiceAccount");
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-admission"]
async fn a_pod_or_a_token_as_an_impersonated_applier_is_denied() {
    let admin = as_direct_admin().await;
    applier_accounts(&admin).await;
    let ns = APPLIERS_NAMESPACE;
    let pods: Api<Pod> = Api::namespaced(admin.clone(), ns);
    let accounts: Api<ServiceAccount> = Api::namespaced(admin.clone(), ns);
    let secrets: Api<Secret> = Api::namespaced(admin, ns);

    for applier in APPLIERS {
        // A Pod as the applier: its token would be the applier, which for the ceilings' one writes
        // ExposureCeilings.
        let pod = restricted_pod(&unique_name(applier), ns, applier, None);
        wait_for(
            &format!("the appliers policy to deny a Pod as {applier}"),
            || {
                let pods = pods.clone();
                let pod = pod.clone();
                async move {
                    match pods.create(&dry_run(), &pod).await {
                        Err(e) if e.to_string().contains(APPLIER_DENIAL) => Some(()),
                        _ => None,
                    }
                }
            },
        )
        .await;

        // A token for it, whatever the audience: the API server's own here.
        let err = accounts
            .create_token_request(
                applier,
                &PostParams::default(),
                &token_request("https://kubernetes.default.svc", None),
            )
            .await
            .expect_err("cluster-admin got a token for an applier");
        assert!(
            err.to_string().contains(APPLIER_DENIAL),
            "unexpected denial: {err}"
        );

        let err = secrets
            .create(
                &dry_run(),
                &token_secret(&unique_name(applier), ns, applier),
            )
            .await
            .expect_err("cluster-admin created a token Secret for an applier");
        assert!(
            err.to_string().contains(APPLIER_DENIAL),
            "unexpected denial: {err}"
        );
    }

    // Another ServiceAccount in the same namespace is not an applier: its Pod and token pass.
    pods.create(
        &dry_run(),
        &restricted_pod(&unique_name("as-default"), ns, "default", None),
    )
    .await
    .expect("a Pod as another ServiceAccount is admitted");
    accounts
        .create_token_request(
            "default",
            &PostParams::default(),
            &token_request(OPENBAO_AUDIENCE, None),
        )
        .await
        .expect("a token for another ServiceAccount is issued");
}
