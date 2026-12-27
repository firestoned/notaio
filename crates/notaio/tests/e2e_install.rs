// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: install from `deploy/` and check the controller comes up and judges the built-in profiles.
//!
//! Run with `make kind-e2e-install`. The Makefile has already applied the CRDs, the controller
//! manifests (real image, RBAC, NetworkPolicy, restricted PSA) and `deploy/profiles/`, and has
//! validated `examples/` with a server-side dry run.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use k8s_openapi::api::apps::v1::Deployment;
use kube::api::{ApiResource, DynamicObject, PostParams};
use kube::{Api, Client};
use sandboxpolicy_api::{KnobGrant, SandboxPolicy, SandboxProfile};
use serde_json::{json, Value};

use common::{
    client, condition_true, controller_get, controller_namespace, hardened_policy,
    package_install_grant, policy_namespace, unique_name, wait_for,
};

/// Names of the built-in profiles, read from the generated manifest the Makefile applied.
fn builtin_profile_names() -> Vec<String> {
    let raw = include_str!("../../../deploy/profiles/builtin.yaml");
    let docs: Vec<Value> = serde_saphyr::from_multiple(raw).expect("builtin.yaml parses");
    docs.iter()
        .map(|v| {
            v["metadata"]["name"]
                .as_str()
                .expect("every built-in profile has a name")
                .to_string()
        })
        .collect()
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn controller_deployment_is_available() {
    let deployments: Api<Deployment> = Api::namespaced(client().await, &controller_namespace());
    wait_for("deployment/notaio to report an available replica", || {
        let deployments = deployments.clone();
        async move {
            let d = deployments.get("notaio").await.ok()?;
            let available = d.status?.available_replicas.unwrap_or(0);
            (available >= 1).then_some(())
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn every_builtin_profile_is_judged_valid() {
    let names = builtin_profile_names();
    assert!(
        !names.is_empty(),
        "deploy/profiles/builtin.yaml holds no profiles"
    );

    let profiles: Api<SandboxProfile> = Api::all(client().await);
    for name in names {
        let status = wait_for(&format!("SandboxProfile {name} to be Valid"), || {
            let profiles = profiles.clone();
            let name = name.clone();
            async move {
                let status = profiles.get(&name).await.ok()?.status?;
                condition_true(&status.conditions, "Valid", None).then_some(status)
            }
        })
        .await;
        // A digest is only set for a valid profile, and a policy's bundle pins it.
        let digest = status.digest.expect("a Valid profile carries a digest");
        assert!(
            digest.starts_with("sha256:"),
            "profile {name} digest {digest:?} is not sha256:<hex>"
        );
    }
}

/// The value of the sample `name` (labels included) in a Prometheus text exposition.
fn sample(exposition: &str, name: &str) -> Option<f64> {
    exposition
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn controller_serves_health_and_metrics_and_nothing_failed_open() {
    // ADR-0010. The probes in the Deployment already gate readiness; this reads the answers.
    let client = client().await;
    let (code, _) = controller_get(&client, "/healthz").await;
    assert_eq!(code, 200);
    let (code, _) = controller_get(&client, "/readyz").await;
    assert_eq!(
        code, 200,
        "deployed and available, so its watches have listed"
    );
    let (code, _) = controller_get(&client, "/debug").await;
    assert_eq!(code, 404, "only the three paths exist");

    let (code, metrics) = controller_get(&client, "/metrics").await;
    assert_eq!(code, 200);
    assert_eq!(
        sample(&metrics, "notaio_relaxations_past_expiry"),
        Some(0.0),
        "{metrics}"
    );
    for check in [
        "no-ceiling",
        "error-findings",
        "expired-relaxation",
        "already-expired",
    ] {
        assert_eq!(
            sample(
                &metrics,
                &format!("notaio_fail_open_total{{check=\"{check}\"}}")
            ),
            Some(0.0),
            "fail-open check {check}: {metrics}"
        );
    }
    // The built-in profiles are in the cache the gauges read.
    assert_eq!(
        sample(&metrics, "notaio_lint_failures{kind=\"SandboxProfile\"}"),
        Some(0.0),
        "{metrics}"
    );
}

/// The deployed controller says which signer it uses, and counts signing failures and republished
/// objects by kind from 0 (ADR-0051). `make kind-deploy` signs with OpenBao.
#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn the_signer_kind_and_the_per_kind_series_are_served() {
    let client = client().await;
    let (code, metrics) = controller_get(&client, "/metrics").await;
    assert_eq!(code, 200);
    assert_eq!(
        sample(&metrics, "notaio_signer_configured{kind=\"openbao\"}"),
        Some(1.0),
        "{metrics}"
    );
    assert_eq!(
        sample(&metrics, "notaio_signer_configured{kind=\"development\"}"),
        Some(0.0),
        "{metrics}"
    );
    for kind in ["SandboxPolicy", "SandboxAudience", "SandboxTrapCatalogue"] {
        for family in [
            "notaio_signing_failures_total",
            "notaio_bundles_republished_total",
        ] {
            assert!(
                sample(&metrics, &format!("{family}{{kind=\"{kind}\"}}")).is_some(),
                "{family} for {kind}: {metrics}"
            );
        }
    }
}

/// A policy whose one audience grant holds `rules` rules, the last with path `last_path`.
fn policy_with_rules(rules: usize, last_path: &str) -> SandboxPolicy {
    let mut list: Vec<Value> = (1..rules)
        .map(|i| serde_json::json!({ "method": "GET", "path": format!("/repos/{i}") }))
        .collect();
    list.push(serde_json::json!({ "method": "GET", "path": last_path }));
    let mut v =
        common::hardened_policy(&common::unique_name("bounds"), &common::policy_namespace());
    v["spec"]["audiences"][0]["rules"] = Value::Array(list);
    serde_json::from_value(v).expect("the probe parses as a SandboxPolicy")
}

/// The CRD's bounds (ADR-0039) are the API server's: a list at its `maxItems` and a rule path at its
/// `maxLength` are admitted, one past either is refused with 422. Server-side dry run, so nothing
/// is stored.
#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn the_api_server_refuses_a_rule_list_or_path_past_its_bound() {
    let policies: Api<SandboxPolicy> = Api::namespaced(client().await, &common::policy_namespace());
    let dry_run = PostParams {
        dry_run: true,
        ..PostParams::default()
    };
    let at_path = format!("/{}", "a".repeat(1023));
    let past_path = format!("/{}", "a".repeat(1024));
    for (probe, admitted) in [
        (policy_with_rules(32, &at_path), true),
        (policy_with_rules(33, "/repos/x"), false),
        (policy_with_rules(1, &past_path), false),
    ] {
        let rules = probe.spec.audiences[0].rules.len();
        match policies.create(&dry_run, &probe).await {
            Ok(_) => assert!(admitted, "{rules} rules admitted past the bound"),
            Err(kube::Error::Api(ae)) => {
                assert!(!admitted, "{rules} rules refused within the bound: {ae:?}");
                assert_eq!(ae.code, 422, "{ae:?}");
            }
            Err(e) => panic!("the API server could not be asked: {e}"),
        }
    }
}

/// A server-side dry run of `obj` as kind `K` in the policy namespace: the HTTP status, 201 when
/// admitted. Nothing is stored.
async fn dry_run<K: kube::Resource<DynamicType = ()>>(client: &Client, obj: Value) -> u16 {
    let api: Api<DynamicObject> = Api::namespaced_with(
        client.clone(),
        &policy_namespace(),
        &ApiResource::erase::<K>(&()),
    );
    let obj: DynamicObject = serde_json::from_value(obj).unwrap();
    let params = PostParams {
        dry_run: true,
        ..Default::default()
    };
    match api.create(&params, &obj).await {
        Ok(_) => 201,
        Err(kube::Error::Api(s)) => s.code,
        Err(e) => panic!("dry run failed before the API server answered: {e}"),
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn an_out_of_range_integer_is_refused_at_admission() {
    // ADR-0037: the API server refuses what the controller cannot decode, so one object can never
    // reach a watch it would stop. The in-range value is the control: the refusal is the bound.
    let client = client().await;
    let ns = policy_namespace();
    let with_lease = |max: Value| {
        let mut p = hardened_policy(&unique_name("lease"), &ns);
        p["spec"]["lease"] = json!({ "maxDurationSeconds": max, "maxConcurrent": 1 });
        p
    };
    assert_eq!(
        dry_run::<SandboxPolicy>(&client, with_lease(json!(4_294_967_295_u64))).await,
        201,
        "u32::MAX is in range"
    );
    assert_eq!(
        dry_run::<SandboxPolicy>(&client, with_lease(json!(4_294_967_296_u64))).await,
        422,
        "one past u32::MAX must be refused"
    );
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn a_timestamp_the_controller_cannot_parse_is_refused_at_admission() {
    let client = client().await;
    let ns = policy_namespace();
    let grant = |expires: Option<&str>| {
        let mut g = package_install_grant(&unique_name("expiry"), &ns, "p");
        if let Some(e) = expires {
            g["spec"]["expiresAt"] = json!(e);
        }
        g
    };
    assert_eq!(dry_run::<KnobGrant>(&client, grant(None)).await, 201);
    for bad in [
        "2027-01-01T00:00:00.1234567890Z",
        "2027-01-01T00:00:00+99:00",
        "9999-12-31T23:00:00Z",
    ] {
        assert_eq!(
            dry_run::<KnobGrant>(&client, grant(Some(bad))).await,
            422,
            "{bad} must be refused"
        );
    }
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-install"]
async fn admission_policies_are_reported_installed() {
    // ADR-0040: `make kind-deploy` installs deploy/admission/gitops-only.yaml before the
    // controller starts, and the controller reads both policies and their bindings and reports
    // each installed. A missing or unreadable one (the RBAC of `10-rbac.yaml` not letting it read
    // them, for example) leaves the gauge at 0.
    let client = client().await;
    for policy in ["sandbox-policy-gitops-only", "sandbox-status-notaio-only"] {
        let series = format!("notaio_admission_installed{{policy=\"{policy}\"}}");
        wait_for(&format!("{series} to be 1"), || {
            let client = client.clone();
            let series = series.clone();
            async move {
                let (code, metrics) = controller_get(&client, "/metrics").await;
                (code == 200 && sample(&metrics, &series) == Some(1.0)).then_some(())
            }
        })
        .await;
    }
}
