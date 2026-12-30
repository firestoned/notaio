// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: the controller's deployed RBAC is read plus status writes, Events (ADR-0010), its own
//! Lease (ADR-0011) and a `get` of the two admission policies by name (ADR-0040), and nothing more:
//! no Secret, the trap catalogue's included, unless its opt-in Role is applied (ADR-0033,
//! `make kind-e2e-traps`).
//!
//! Run with `make kind-e2e-rbac`. CLAUDE.md: "Do not make the controller able to create, edit or
//! delete policy objects. Its RBAC is read plus status writes by design." This suite asks the API
//! server itself, through SubjectAccessReview, what the ServiceAccount from
//! `deploy/controller/10-rbac.yaml` may do. A widened ClusterRole fails here even when every unit
//! test passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
};
use kube::api::PostParams;
use kube::{Api, Client};

use common::{client, controller_namespace, controller_user, policy_namespace};

const GROUP: &str = "sandbox.firestoned.io";
const RBAC: &str = "rbac.authorization.k8s.io";
/// Read, and status writes; never create, edit or delete. `sandboxaudiences` since ADR-0020.
const POLICY_KINDS: [&str; 4] = [
    "sandboxprofiles",
    "sandboxpolicies",
    "knobgrants",
    "sandboxaudiences",
];
/// Read only, and no status subresource to write (ADR-0007).
const CEILINGS: &str = "exposureceilings";

/// Asks the API server whether the controller may `verb` on `resource` (optionally a
/// `subresource`) in `namespace` (None for cluster scope).
async fn may(
    client: &Client,
    verb: &str,
    group: &str,
    resource: &str,
    subresource: Option<&str>,
    namespace: Option<&str>,
) -> bool {
    let ns = controller_namespace();
    let review = SubjectAccessReview {
        spec: SubjectAccessReviewSpec {
            user: Some(controller_user()),
            // The groups a ServiceAccount token really carries, so a grant to any of them counts.
            groups: Some(vec![
                "system:serviceaccounts".to_string(),
                format!("system:serviceaccounts:{ns}"),
                "system:authenticated".to_string(),
            ]),
            resource_attributes: Some(ResourceAttributes {
                verb: Some(verb.to_string()),
                group: Some(group.to_string()),
                resource: Some(resource.to_string()),
                subresource: subresource.map(str::to_string),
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

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-rbac"]
async fn controller_can_read_policy_objects_and_write_their_status() {
    let client = client().await;
    let policy_ns = policy_namespace();
    for kind in POLICY_KINDS {
        for verb in ["get", "list", "watch"] {
            assert!(
                may(&client, verb, GROUP, kind, None, None).await,
                "controller cannot {verb} {kind}"
            );
        }
        assert!(
            may(
                &client,
                "patch",
                GROUP,
                kind,
                Some("status"),
                Some(&policy_ns)
            )
            .await,
            "controller cannot patch {kind}/status"
        );
    }
    for verb in ["get", "list", "watch"] {
        assert!(
            may(&client, verb, GROUP, CEILINGS, None, None).await,
            "controller cannot {verb} {CEILINGS}"
        );
    }
    // `list` and `watch` for the watch on the published bundles (ADR-0060).
    for verb in ["get", "list", "watch", "create", "patch"] {
        assert!(
            may(&client, verb, "", "configmaps", None, Some(&policy_ns)).await,
            "controller cannot {verb} configmaps in {policy_ns}, so it cannot publish bundles"
        );
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-rbac"]
async fn controller_cannot_create_edit_or_delete_policy_objects() {
    let client = client().await;
    let policy_ns = policy_namespace();
    for kind in POLICY_KINDS.into_iter().chain([CEILINGS]) {
        for verb in ["create", "update", "patch", "delete", "deletecollection"] {
            for ns in [None, Some(policy_ns.as_str())] {
                assert!(
                    !may(&client, verb, GROUP, kind, None, ns).await,
                    "controller may {verb} {kind} (namespace {ns:?}): policy objects arrive only \
                     through review and GitOps (threat model T8.2)"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-rbac"]
async fn controller_has_no_reach_beyond_its_bundles() {
    let client = client().await;
    let ns = controller_namespace();
    let policy_ns = policy_namespace();

    // The signing key is mounted, never read through the API. No Secret access anywhere.
    for verb in ["get", "list", "watch"] {
        for scope in [None, Some(ns.as_str()), Some(policy_ns.as_str())] {
            assert!(
                !may(&client, verb, "", "secrets", None, scope).await,
                "controller may {verb} secrets (namespace {scope:?})"
            );
        }
    }

    // Without the opt-in trap catalogue Role (ADR-0033) not even the catalogue's Secret, and no
    // Secret is created anywhere. `make kind-e2e-traps` removes that Role after its run.
    for scope in [Some(ns.as_str()), Some(policy_ns.as_str())] {
        assert!(!may(&client, "create", "", "secrets", None, scope).await);
    }
    assert!(!may_named(&client, "get", "", "secrets", "deployment-traps", &ns).await);
    assert!(!may_named(&client, "patch", "", "secrets", "deployment-traps", &ns).await);
    assert!(
        !may(
            &client,
            "list",
            GROUP,
            "sandboxtrapcatalogues",
            None,
            Some(&ns)
        )
        .await
    );

    // Bundle writes are per namespace, never cluster wide, and never a delete.
    // Reads of ConfigMaps, `list` and `watch` included, are just as bounded (ADR-0060).
    for verb in ["get", "list", "watch", "create", "patch"] {
        for scope in [
            Some("default"),
            Some("kube-system"),
            Some(ns.as_str()),
            None,
        ] {
            assert!(
                !may(&client, verb, "", "configmaps", None, scope).await,
                "controller may {verb} configmaps (namespace {scope:?})"
            );
        }
    }
    for verb in ["update", "delete", "deletecollection"] {
        assert!(!may(&client, verb, "", "configmaps", None, Some(&policy_ns)).await);
    }

    // No workloads, no RBAC of its own making.
    assert!(!may(&client, "create", "", "pods", None, Some(&policy_ns)).await);
    assert!(!may(&client, "create", RBAC, "clusterroles", None, None).await);
    assert!(!may(&client, "bind", RBAC, "clusterroles", None, None).await);
    assert!(!may(&client, "escalate", RBAC, "clusterroles", None, None).await);
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-rbac"]
async fn controller_may_record_events_and_nothing_more() {
    // ADR-0010, decision 6: what the event recorder needs, create and patch, and no other verb.
    let client = client().await;
    let policy_ns = policy_namespace();
    const EVENTS: &str = "events.k8s.io";
    for verb in ["create", "patch"] {
        assert!(
            may(&client, verb, EVENTS, "events", None, Some(&policy_ns)).await,
            "controller cannot {verb} events, so it cannot record transitions"
        );
    }
    for verb in [
        "get",
        "list",
        "watch",
        "update",
        "delete",
        "deletecollection",
    ] {
        assert!(
            !may(&client, verb, EVENTS, "events", None, Some(&policy_ns)).await,
            "controller may {verb} events"
        );
    }
    // Not the core group's events either: one way in, the one the recorder uses.
    assert!(!may(&client, "create", "", "events", None, Some(&policy_ns)).await);
}

/// As [`may`], for one named object.
async fn may_named(
    client: &Client,
    verb: &str,
    group: &str,
    resource: &str,
    name: &str,
    namespace: &str,
) -> bool {
    may_named_in(client, verb, group, resource, name, Some(namespace)).await
}

/// As [`may_named`], in `namespace` or, for None, at cluster scope.
async fn may_named_in(
    client: &Client,
    verb: &str,
    group: &str,
    resource: &str,
    name: &str,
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
                name: Some(name.to_string()),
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

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-rbac"]
async fn controller_may_hold_its_own_lease_and_no_other() {
    // ADR-0011, decision 6: get and update on the Lease named notaio, create in its own namespace,
    // and nothing else.
    let client = client().await;
    let ns = controller_namespace();
    let policy_ns = policy_namespace();
    const COORD: &str = "coordination.k8s.io";
    for verb in ["get", "update"] {
        assert!(
            may_named(&client, verb, COORD, "leases", "notaio", &ns).await,
            "controller cannot {verb} its Lease"
        );
        assert!(
            !may_named(&client, verb, COORD, "leases", "kube-scheduler", &ns).await,
            "controller may {verb} a Lease that is not its own"
        );
    }
    assert!(may(&client, "create", COORD, "leases", None, Some(&ns)).await);
    for verb in ["delete", "patch", "list", "watch"] {
        assert!(
            !may_named(&client, verb, COORD, "leases", "notaio", &ns).await,
            "controller may {verb} its Lease"
        );
    }
    // Nowhere else.
    for scope in [Some(policy_ns.as_str()), Some("kube-system"), None] {
        assert!(
            !may(&client, "create", COORD, "leases", None, scope).await,
            "controller may create Leases in {scope:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-rbac"]
async fn controller_may_get_the_two_admission_policies_and_nothing_more() {
    // ADR-0040: `get` by name of the two shipped policies and their bindings, for the startup
    // check. No list or watch, no write, and no other admission object.
    let client = client().await;
    const ADMISSION: &str = "admissionregistration.k8s.io";
    const SHIPPED: [&str; 2] = ["sandbox-policy-gitops-only", "sandbox-status-notaio-only"];
    const KINDS: [&str; 2] = [
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
    ];
    for resource in KINDS {
        for name in SHIPPED {
            assert!(
                may_named_in(&client, "get", ADMISSION, resource, name, None).await,
                "controller cannot get {resource} {name}, so it cannot report it installed"
            );
            for verb in ["create", "update", "patch", "delete"] {
                assert!(
                    !may_named_in(&client, verb, ADMISSION, resource, name, None).await,
                    "controller may {verb} {resource} {name}"
                );
            }
        }
        assert!(
            !may_named_in(
                &client,
                "get",
                ADMISSION,
                resource,
                "some-other-policy",
                None
            )
            .await,
            "controller may get a {resource} that is not one of notaio's"
        );
        for verb in ["list", "watch", "create", "deletecollection"] {
            assert!(
                !may(&client, verb, ADMISSION, resource, None, None).await,
                "controller may {verb} {resource}"
            );
        }
    }
    // Not the webhooks, or anything else in the group.
    for resource in [
        "validatingwebhookconfigurations",
        "mutatingwebhookconfigurations",
        "mutatingadmissionpolicies",
    ] {
        assert!(!may(&client, "get", ADMISSION, resource, None, None).await);
    }
}
