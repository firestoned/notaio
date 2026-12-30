// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! e2e: a policy goes in, a signed bundle comes out, and a consumer can verify it.
//!
//! Run with `make kind-e2e-bundle`. This is the M1 loop from ROADMAPS.md ("a policy, a grant, a
//! bundle published and verified by a small consumer"), driven through the deployed controller.
//! The verification half is exactly what mediatore does: DSSE signature against a trusted key,
//! expiry, and a version floor that refuses a downgrade (ADR-0002).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{DeleteParams, Patch, PatchParams, PostParams};
use kube::{Api, ResourceExt};
use sandboxpolicy_api::{
    ExposureCeiling, GrantPhase, KnobGrant, SandboxPolicy, ANN_CEILING_SERIAL,
};
use sandboxpolicy_bundle::floor::{accept, FileFloor};
use sandboxpolicy_bundle::{
    verify_bundle, BundleError, BundlePayload, Ed25519Signer, Envelope, Signer, TrustedKeys,
    VerifyOptions,
};

use common::*;

/// How far the controller's clock may trail the test's when a version is compared with the time:
/// both run on one host, so a few seconds is generous.
const CLOCK_SKEW_SECONDS: u64 = 5;

/// `t` in Unix seconds, as the controller floors a moved version with it.
fn unix_seconds(t: Timestamp) -> u64 {
    u64::try_from(t.as_second()).expect("a clock after 1970")
}

/// The envelope currently published for `policy`, once its version annotation reaches `version`.
async fn published_envelope(cms: &Api<ConfigMap>, policy: &str, version: u64) -> Envelope {
    let name = bundle_object_name(policy);
    let cm = wait_for(
        &format!("ConfigMap {name} at bundle version {version}"),
        || {
            let cms = cms.clone();
            let name = name.clone();
            async move {
                let cm = cms.get_opt(&name).await.ok()??;
                let published = cm.annotations().get(ANN_VERSION)?.parse::<u64>().ok()?;
                (published == version).then_some(cm)
            }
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
        .and_then(|d| d.get(BUNDLE_KEY).cloned())
        .unwrap_or_else(|| panic!("ConfigMap {name} has no {BUNDLE_KEY}"));
    serde_json::from_str(&raw).expect("the published bundle is a DSSE envelope")
}

/// Waits for the policy to be Ready with a bundle version strictly above `after`.
async fn wait_published(policies: &Api<SandboxPolicy>, name: &str, after: u64) -> SandboxPolicy {
    wait_for(
        &format!("SandboxPolicy {name} Ready/Published past version {after}"),
        || {
            let policies = policies.clone();
            let name = name.to_string();
            async move {
                let p = policies.get(&name).await.ok()?;
                let status = p.status.as_ref()?;
                let ready = condition_true(&status.conditions, "Ready", Some("Published"));
                let version = status.bundle_version?;
                (ready && version > after).then_some(p)
            }
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-bundle"]
async fn policy_compiles_to_a_signed_verifiable_bundle_that_never_goes_back() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let grants: Api<KnobGrant> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let keys = trusted_keys();

    let name = unique_name("bundle");
    // The approved ceiling first: without one nothing publishes (ADR-0007).
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let ceiling: ExposureCeiling = serde_json::from_value(hardened_ceiling(&name, &ns))
        .expect("fixture is an ExposureCeiling");
    ceilings
        .create(&PostParams::default(), &ceiling)
        .await
        .expect("create ExposureCeiling");
    let policy: SandboxPolicy =
        serde_json::from_value(hardened_policy(&name, &ns)).expect("fixture is a SandboxPolicy");
    let created_at = unix_seconds(Timestamp::now());
    policies
        .create(&PostParams::default(), &policy)
        .await
        .expect("create SandboxPolicy");

    // 1. First bundle: published, and verifiable by a consumer holding only the public key.
    let p1 = wait_published(&policies, &name, 0).await;
    let s1 = p1.status.clone().expect("status");
    let v1 = s1.bundle_version.expect("bundle version");
    // A version that moves is never below the controller's clock (ADR-0055), so a series that
    // restarts from older state still passes every floor at its first change.
    assert!(
        v1 + CLOCK_SKEW_SECONDS >= created_at,
        "first version {v1} is below the clock at creation, {created_at}"
    );
    // The transition is recorded as an Event on the policy (ADR-0010).
    let ev = wait_event(&client, &ns, &name, "Published").await;
    assert_eq!(ev.type_.as_deref(), Some("Normal"));
    let env1 = published_envelope(&cms, &name, v1).await;
    let payload1: BundlePayload =
        verify_bundle(&env1, &keys, &VerifyOptions::at(Timestamp::now())).expect("bundle verifies");
    assert_eq!(payload1.meta.version, v1);
    assert_eq!(Some(&payload1.content_digest), s1.bundle_digest.as_ref());
    assert_eq!(payload1.content.policy.name, name);
    assert_eq!(payload1.content.policy.namespace, ns);
    assert_eq!(
        Some(payload1.content.policy.uid.as_str()),
        p1.uid().as_deref()
    );
    assert_eq!(payload1.content.profile.name, "hardened");
    assert_eq!(
        Some(&payload1.content.profile.digest),
        s1.profile_digest.as_ref()
    );

    // A bundle signed by any other key is refused: the consumer's trust is the key, not the
    // ConfigMap it happened to read.
    let (key_id, _) = openbao_key();
    let stranger = Ed25519Signer::from_seed(&key_id, [7u8; 32]);
    let mut wrong = TrustedKeys::new();
    wrong
        .insert(stranger.key_id(), stranger.verifying_key_bytes())
        .expect("key");
    assert!(
        verify_bundle(&env1, &wrong, &VerifyOptions::at(Timestamp::now())).is_err(),
        "a bundle verified against a key that did not sign it"
    );

    // 2. A one-step grant changes the content, so the version must move forward.
    let granted_at = unix_seconds(Timestamp::now());
    let grant_name = unique_name("grant");
    let grant: KnobGrant = serde_json::from_value(package_install_grant(&grant_name, &ns, &name))
        .expect("fixture is a KnobGrant");
    grants
        .create(&PostParams::default(), &grant)
        .await
        .expect("create KnobGrant");

    wait_for(&format!("KnobGrant {grant_name} to be Active"), || {
        let grants = grants.clone();
        let grant_name = grant_name.clone();
        async move {
            let g = grants.get(&grant_name).await.ok()?;
            (g.status?.phase == GrantPhase::Active).then_some(())
        }
    })
    .await;

    let p2 = wait_published(&policies, &name, v1).await;
    let s2 = p2.status.clone().expect("status");
    let v2 = s2.bundle_version.expect("bundle version");
    assert!(
        v2 > v1 && v2 + CLOCK_SKEW_SECONDS >= granted_at,
        "version {v2} after the change is not above {v1} and the clock at the change, {granted_at}"
    );
    assert!(
        s2.active_grants.contains(&grant_name),
        "policy status does not list the active grant: {:?}",
        s2.active_grants
    );
    let env2 = published_envelope(&cms, &name, v2).await;
    let payload2 =
        verify_bundle(&env2, &keys, &VerifyOptions::at(Timestamp::now())).expect("bundle verifies");
    assert_ne!(payload2.content_digest, payload1.content_digest);
    // The grant expires in a week, so the bundle must not outlive it.
    let grant_expiry = s2.next_grant_expiry.expect("next grant expiry is reported");
    assert!(payload2.meta.not_after <= grant_expiry);

    // 3. The consumer loop, as mediatore and mediatore-guest run it (ADR-0008): a persisted floor
    //    that survives a restart, so the v1 bundle seen earlier is refused even by a consumer that
    //    has just started again. This is the downgrade the threat model calls T5.4.
    let floor_path =
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-floor.json"));
    let _ = std::fs::remove_file(&floor_path);
    {
        let mut floor = FileFloor::open(&floor_path).expect("open floor");
        accept(&env1, &keys, Timestamp::now(), &ns, &name, &mut floor).expect("v1 accepted first");
        accept(&env2, &keys, Timestamp::now(), &ns, &name, &mut floor)
            .expect("v2 accepted after v1");
    }
    let mut restarted = FileFloor::open(&floor_path).expect("reopen floor");
    assert_eq!(
        accept(&env1, &keys, Timestamp::now(), &ns, &name, &mut restarted).unwrap_err(),
        BundleError::Downgrade { got: v1, min: v2 },
        "a restarted consumer at version {v2} accepted version {v1}"
    );
    accept(&env2, &keys, Timestamp::now(), &ns, &name, &mut restarted)
        .expect("the current bundle passes the floor");
    let _ = std::fs::remove_file(&floor_path);

    // Cleanup. The bundle ConfigMap is owned by the policy and goes with it.
    grants
        .delete(&grant_name, &DeleteParams::default())
        .await
        .expect("delete KnobGrant");
    policies
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxPolicy");
    ceilings
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete ExposureCeiling");
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-bundle"]
async fn a_policy_without_an_approved_ceiling_publishes_nothing() {
    // ADR-0007, decision 4: enforced in the cluster, not only at pull request time.
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("uncapped");
    let policy: SandboxPolicy =
        serde_json::from_value(hardened_policy(&name, &ns)).expect("fixture is a SandboxPolicy");
    policies
        .create(&PostParams::default(), &policy)
        .await
        .expect("create SandboxPolicy");

    // Wait on the controller's verdict, not on the absence of a ConfigMap, which is true before
    // the controller has looked at all.
    let status = wait_for(
        &format!("SandboxPolicy {name} refused for want of a ceiling"),
        || {
            let policies = policies.clone();
            let name = name.clone();
            async move {
                let status = policies.get(&name).await.ok()?.status?;
                status
                    .conditions
                    .iter()
                    .any(|c| {
                        c.type_ == "Ready" && c.status == "False" && c.reason == "NoApprovedCeiling"
                    })
                    .then_some(status)
            }
        },
    )
    .await;
    assert!(
        status.max_exposure.is_some(),
        "the exposure to approve is reported"
    );
    let ev = wait_event(&client, &ns, &name, "NoApprovedCeiling").await;
    assert_eq!(ev.type_.as_deref(), Some("Warning"));
    assert!(
        cms.get_opt(&bundle_object_name(&name))
            .await
            .expect("get")
            .is_none(),
        "a bundle was published without an approved ceiling"
    );
    policies
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxPolicy");
}

/// A ConfigMap that already holds the bundle's name and is not notaio's is never written
/// (ADR-0003, decision 1, amended): nothing is published, the object keeps its content and gains
/// no owner, and the policy says why. Only a cluster shows it: the forced server-side apply and
/// the owner reference are the API server's doing.
#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-bundle"]
async fn a_bundle_name_held_by_another_configmap_is_left_alone() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("taken");
    let cm_name = bundle_object_name(&name);

    let theirs: ConfigMap = serde_json::from_value(serde_json::json!({
        "metadata": { "name": cm_name, "namespace": ns },
        "data": { "ca.crt": "somebody else's" }
    }))
    .expect("a ConfigMap");
    cms.create(&PostParams::default(), &theirs)
        .await
        .expect("create the ConfigMap that holds the name");

    ceilings
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_ceiling(&name, &ns)).expect("fixture"),
        )
        .await
        .expect("create ExposureCeiling");
    policies
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_policy(&name, &ns)).expect("fixture"),
        )
        .await
        .expect("create SandboxPolicy");

    let p = wait_for(&format!("{name} Ready=False, BundleNameTaken"), || async {
        let p = policies.get(&name).await.ok()?;
        let ready = p
            .status
            .as_ref()?
            .conditions
            .iter()
            .find(|c| c.type_ == "Ready")?
            .clone();
        (ready.status == "False" && ready.reason == "BundleNameTaken").then_some(p)
    })
    .await;
    // The policy itself is fine; only publication is refused.
    let status = p.status.expect("status");
    assert!(status
        .conditions
        .iter()
        .any(|c| c.type_ == "Valid" && c.status == "True"));

    let after = cms
        .get(&cm_name)
        .await
        .expect("the ConfigMap is still there");
    let data = after.data.clone().unwrap_or_default();
    assert_eq!(
        data.get("ca.crt").map(String::as_str),
        Some("somebody else's")
    );
    assert!(!data.contains_key(BUNDLE_KEY), "notaio wrote into it");
    assert!(after.owner_references().is_empty(), "notaio took ownership");
    assert!(after.annotations().get(ANN_VERSION).is_none());

    // Deleting the policy must not take the ConfigMap with it.
    policies
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxPolicy");
    wait_for(&format!("{name} gone"), || async {
        policies
            .get_opt(&name)
            .await
            .ok()
            .and_then(|p| p.is_none().then_some(()))
    })
    .await;
    assert!(cms.get_opt(&cm_name).await.expect("get").is_some());
    let _ = cms.delete(&cm_name, &DeleteParams::default()).await;
    let _ = ceilings.delete(&name, &DeleteParams::default()).await;
}

/// How soon a deleted bundle ConfigMap must be back: the watch's settle time and its pace
/// (ADR-0060), plus a reconcile and a poll of slack. Well under the minute check (ADR-0051).
const REPUBLISH_WITHIN: std::time::Duration = std::time::Duration::from_secs(25);

/// A bundle ConfigMap deleted under the controller is written again within seconds, at the same
/// version and digest status records (ADR-0060). Deleted twice in a row: the minute check could
/// happen to fall just after the first deletion, but not after the second, since the reconcile
/// that wrote the object back has just reset it. Only the watch can bring it back that soon.
#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-bundle"]
async fn a_deleted_bundle_configmap_is_republished_within_seconds() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("deleted");
    let cm_name = bundle_object_name(&name);

    ceilings
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_ceiling(&name, &ns)).expect("fixture"),
        )
        .await
        .expect("create ExposureCeiling");
    policies
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_policy(&name, &ns)).expect("fixture"),
        )
        .await
        .expect("create SandboxPolicy");
    let published = wait_published(&policies, &name, 0).await;
    let status = published.status.expect("status");
    let version = status.bundle_version.expect("a published version");
    let first = published_envelope(&cms, &name, version).await;
    for round in 1..=2 {
        let uid = cms
            .get(&cm_name)
            .await
            .expect("the bundle ConfigMap")
            .metadata
            .uid
            .expect("a uid");
        cms.delete(&cm_name, &DeleteParams::default())
            .await
            .expect("delete the bundle ConfigMap");
        let deleted = tokio::time::Instant::now();
        // A new object: another uid, so the old one, not yet gone, cannot satisfy the wait.
        let back = wait_for(&format!("{cm_name} written again"), || {
            let cms = cms.clone();
            let cm_name = cm_name.clone();
            let uid = uid.clone();
            async move {
                let cm = cms.get_opt(&cm_name).await.ok()??;
                (cm.metadata.uid.as_deref() != Some(uid.as_str())).then_some(cm)
            }
        })
        .await;
        assert!(
            deleted.elapsed() <= REPUBLISH_WITHIN,
            "round {round}: written again only after {:?}",
            deleted.elapsed()
        );
        assert_eq!(
            back.annotations().get(ANN_VERSION).map(String::as_str),
            Some(version.to_string().as_str()),
            "republished at the version status records"
        );
    }
    let again = published_envelope(&cms, &name, version).await;
    let keys = trusted_keys();
    let a = verify_bundle(&first, &keys, &VerifyOptions::at(Timestamp::now())).expect("first");
    let b = verify_bundle(&again, &keys, &VerifyOptions::at(Timestamp::now())).expect("again");
    assert_eq!(a.content_digest, b.content_digest, "the same content");

    let _ = policies.delete(&name, &DeleteParams::default()).await;
    let _ = ceilings.delete(&name, &DeleteParams::default()).await;
}

/// A raised version annotation on the published ConfigMap, with the digest copied from status, is
/// ignored and reported (ADR-0038): a Warning Event names it, the counter moves, status keeps its
/// version, and the next content change is published at the version after it. The Event's note
/// says the signed envelope disagrees, which shows the deployed controller read its own public
/// keys from OpenBao and verified the envelope, rather than finding no keys.
#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-bundle"]
async fn a_forged_version_annotation_is_ignored_and_reported() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("forged");
    let cm_name = bundle_object_name(&name);

    ceilings
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_ceiling(&name, &ns)).expect("fixture"),
        )
        .await
        .expect("create ExposureCeiling");
    policies
        .create(
            &PostParams::default(),
            &serde_json::from_value(hardened_policy(&name, &ns)).expect("fixture"),
        )
        .await
        .expect("create SandboxPolicy");
    let p1 = wait_published(&policies, &name, 0).await;
    let s1 = p1.status.clone().expect("status");
    let v1 = s1.bundle_version.expect("bundle version");
    let _ = published_envelope(&cms, &name, v1).await;

    // A ConfigMap writer raises the version to the largest exact JSON integer and copies the
    // digest from status, which any reader of the policy can see.
    let forged = sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
    cms.patch(
        &cm_name,
        &PatchParams::default(),
        &Patch::Merge(serde_json::json!({
            "metadata": { "annotations": {
                (ANN_VERSION): forged.to_string(),
                (ANN_DIGEST): s1.bundle_digest.clone().expect("digest"),
            } }
        })),
    )
    .await
    .expect("raise the version annotation");
    // The controller does not watch ConfigMaps; a metadata change on the policy wakes it.
    policies
        .patch(
            &name,
            &PatchParams::default(),
            &Patch::Merge(serde_json::json!({
                "metadata": { "annotations": { "e2e.notaio/nudge": unique_name("n") } }
            })),
        )
        .await
        .expect("nudge the policy");

    let ev = wait_event(&client, &ns, &name, "VersionAnnotationIgnored").await;
    assert_eq!(ev.type_.as_deref(), Some("Warning"));
    let note = ev.note.clone().unwrap_or_default();
    assert!(
        note.contains(&forged.to_string()) && note.contains("signed envelope version"),
        "the Event does not say the signed envelope disagrees: {note}"
    );
    let now = policies.get(&name).await.expect("get policy");
    assert_eq!(
        now.status.as_ref().and_then(|s| s.bundle_version),
        Some(v1),
        "status moved to the forged version"
    );

    // Counted on the replica that reconciled it, the leader.
    let counted = wait_for("notaio_version_annotation_ignored_total above 0", || {
        let client = client.clone();
        async move {
            for pod in running_controller_pods(&client).await {
                let (_, metrics) = controller_get_from(&client, &pod, "/metrics").await;
                let line = metrics.lines().find(|l| {
                    l.starts_with("notaio_version_annotation_ignored_total{kind=\"SandboxPolicy\"}")
                })?;
                let n: f64 = line.rsplit(' ').next()?.parse().ok()?;
                if n >= 1.0 {
                    return Some(n);
                }
            }
            None
        }
    })
    .await;
    assert!(counted >= 1.0);

    // The next content change is published above status's version, not refused as exhausted
    // and not at the forged one, and the annotation follows it.
    policies
        .patch(
            &name,
            &PatchParams::default(),
            &Patch::Merge(serde_json::json!({
                "spec": { "subjects": { "groups": ["00000000-0000-0000-0000-000000000001"] } }
            })),
        )
        .await
        .expect("tighten the policy");
    let p2 = wait_published(&policies, &name, v1).await;
    let v2 = p2.status.and_then(|s| s.bundle_version).expect("version");
    assert!(
        v2 > v1 && v2 < forged,
        "version {v2} is not between status's {v1} and the forged {forged}"
    );
    let env2 = published_envelope(&cms, &name, v2).await;
    let payload2 = verify_bundle(&env2, &trusted_keys(), &VerifyOptions::at(Timestamp::now()))
        .expect("bundle verifies");
    assert_eq!(payload2.meta.version, v2);

    policies
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxPolicy");
    ceilings
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete ExposureCeiling");
}

/// Sets the ceiling's serial annotation (ADR-0043) to `serial`.
async fn set_ceiling_serial(ceilings: &Api<ExposureCeiling>, name: &str, serial: &str) {
    ceilings
        .patch(
            name,
            &PatchParams::default(),
            &Patch::Merge(serde_json::json!({
                "metadata": { "annotations": { ANN_CEILING_SERIAL: serial } }
            })),
        )
        .await
        .expect("patch the ceiling serial");
}

/// ADR-0043: the highest ceiling serial is recorded in the policy's status, which only a cluster
/// can show persists (the field must be in the CRD's status schema), and a ceiling that goes below
/// it publishes nothing until a serial at least as high returns.
#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-bundle"]
async fn a_ceiling_serial_below_the_record_publishes_nothing() {
    let client = client().await;
    let ns = policy_namespace();
    let policies: Api<SandboxPolicy> = Api::namespaced(client.clone(), &ns);
    let ceilings: Api<ExposureCeiling> = Api::namespaced(client.clone(), &ns);
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let name = unique_name("serial");

    let mut c = hardened_ceiling(&name, &ns);
    c["metadata"]["annotations"] = serde_json::json!({ ANN_CEILING_SERIAL: "2" });
    let ceiling: ExposureCeiling =
        serde_json::from_value(c).expect("fixture is an ExposureCeiling");
    ceilings
        .create(&PostParams::default(), &ceiling)
        .await
        .expect("create ExposureCeiling");
    let policy: SandboxPolicy =
        serde_json::from_value(hardened_policy(&name, &ns)).expect("fixture is a SandboxPolicy");
    policies
        .create(&PostParams::default(), &policy)
        .await
        .expect("create SandboxPolicy");

    // 1. Published, and the serial recorded in status.
    let p1 = wait_published(&policies, &name, 0).await;
    let s1 = p1.status.expect("status");
    assert_eq!(s1.ceiling_serial, Some(2), "the serial was not recorded");
    let v1 = s1.bundle_version.expect("bundle version");

    // 2. An older ceiling comes back: refused, the record and the published version unchanged.
    set_ceiling_serial(&ceilings, &name, "1").await;
    let refused = wait_for(
        &format!("{name} refused as CeilingSerialBelowRecorded"),
        || {
            let policies = policies.clone();
            let name = name.clone();
            async move {
                let s = policies.get(&name).await.ok()?.status?;
                s.conditions
                    .iter()
                    .any(|c| {
                        c.type_ == "Ready"
                            && c.status == "False"
                            && c.reason == "CeilingSerialBelowRecorded"
                    })
                    .then_some(s)
            }
        },
    )
    .await;
    assert_eq!(refused.ceiling_serial, Some(2), "the record moved down");
    let cm = cms
        .get(&bundle_object_name(&name))
        .await
        .expect("the last bundle is kept");
    assert_eq!(
        cm.annotations().get(ANN_VERSION).map(String::as_str),
        Some(v1.to_string().as_str())
    );

    // 3. A newer serial publishes again and raises the record.
    set_ceiling_serial(&ceilings, &name, "3").await;
    wait_for(&format!("{name} Ready with ceiling serial 3"), || {
        let policies = policies.clone();
        let name = name.clone();
        async move {
            let s = policies.get(&name).await.ok()?.status?;
            (condition_true(&s.conditions, "Ready", Some("Published"))
                && s.ceiling_serial == Some(3))
            .then_some(())
        }
    })
    .await;

    policies
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete SandboxPolicy");
    ceilings
        .delete(&name, &DeleteParams::default())
        .await
        .expect("delete ExposureCeiling");
}
