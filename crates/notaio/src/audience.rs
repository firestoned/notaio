// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The `SandboxAudience` reconcile (ADR-0020): lint the definition against every other audience,
//! compile it, sign it with the policy bundles' key and publish it to `<audience>-audience` in the
//! audience's namespace. Runs only when the platform audience namespace is configured.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::Action;
use kube::runtime::reflector::Store;
use kube::{Resource, ResourceExt};
use notaio::adopt;
use notaio::bundle_watch::Owner;
use notaio::events;
use notaio::guard::{self, Evaluated};
use notaio::published::{backed_audience_version, needs_check, Annotated, Subject, KIND_AUDIENCE};
use notaio::refresh;
use notaio::signing_log;
use sandboxpolicy_api::{SandboxAudience, SandboxAudienceStatus};
use sandboxpolicy_core::evaluate::condition;
use sandboxpolicy_core::{evaluate_audience, AudienceCatalog, AudienceEvalInput};
use serde_json::json;

use crate::error::Error;
use crate::reconcile::{
    own_keys, record, report_ignored, std_dur, Ctx, ANN_DIGEST, ANN_VERSION, FIELD_MANAGER,
    NAME_TAKEN_REQUEUE,
};

/// The key of the envelope in the audience's ConfigMap (ADR-0020, decision 10).
pub const AUDIENCE_BUNDLE_KEY: &str = "audience.dsse.json";

/// The annotation recording the `caSha256` the published bundle signs, beside its version and
/// content digest; absent when it signs none (ADR-0027, decision 6).
pub const ANN_CA_SHA256: &str = "sandbox.firestoned.io/ca-sha256";

/// The annotation recording the tripwire mark the published bundle signs, beside its version and
/// content digest; absent for `match` (ADR-0029, decision 6).
pub const ANN_TRAPS_BODY: &str = "sandbox.firestoned.io/traps-body";

/// How long to wait before trying a refused publication again.
const REFUSED_REQUEUE: StdDuration = StdDuration::from_secs(300);

/// The ConfigMap an audience's bundle is published to. It cannot be a policy's `<policy>-bundle`:
/// the suffixes differ.
pub fn audience_object_name(audience: &str) -> String {
    format!("{audience}-audience")
}

/// What the audience reconcile needs beyond the shared [`Ctx`].
pub struct AudienceCtx {
    pub ctx: Arc<Ctx>,
    /// The platform audience namespace (ADR-0020, decision 2).
    pub platform_namespace: String,
    /// Every `SandboxAudience`, filled before the controllers start.
    pub audiences: Store<SandboxAudience>,
}

/// Every audience the store holds, with `current` in place of its cached copy: the reconcile's own
/// object may be newer than the cache.
pub fn snapshot(
    store: &Store<SandboxAudience>,
    current: Option<&SandboxAudience>,
) -> Vec<SandboxAudience> {
    let key = |a: &SandboxAudience| (a.namespace(), a.name_any());
    let mut out: Vec<SandboxAudience> = store
        .state()
        .iter()
        .map(|a| (**a).clone())
        .filter(|a| current.is_none_or(|c| key(c) != key(a)))
        .collect();
    out.extend(current.cloned());
    out
}

/// Same status, ignoring the refreshable expiry timestamp.
fn same_modulo_expiry(a: &SandboxAudienceStatus, b: &SandboxAudienceStatus) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.bundle_not_after = None;
    b.bundle_not_after = None;
    a == b
}

pub async fn reconcile_audience(
    audience: Arc<SandboxAudience>,
    actx: Arc<AudienceCtx>,
) -> Result<Action, Error> {
    let ctx = &actx.ctx;
    // A replica that has lost the Lease writes nothing; it is about to exit (ADR-0011).
    if !ctx.leading() {
        return Ok(Action::await_change());
    }
    let ns = audience.namespace().ok_or(Error::NoNamespace)?;
    let name = audience.name_any();
    let now = Timestamp::now();

    // The version never goes backwards, even if status was lost: the published object is a
    // second source, as for a policy, when its envelope verifies (ADR-0038).
    let cms: Api<ConfigMap> = Api::namespaced(ctx.client.clone(), &ns);
    let cm_name = audience_object_name(&name);
    let published = cms.get_opt(&cm_name).await?;
    // A ConfigMap of that name that is not notaio's is never written, and its annotations are
    // never read as a published version (ADR-0003, decision 1, amended).
    let name_taken = adopt::is_foreign(published.as_ref());
    let published = published.filter(|_| !name_taken);
    let ann = |key: &str| {
        published
            .as_ref()
            .and_then(|c| c.metadata.annotations.as_ref())
            .and_then(|a| a.get(key).cloned())
    };
    let cm_version: Option<u64> = ann(ANN_VERSION).and_then(|v| v.parse().ok());
    let prev = audience.status.clone().unwrap_or_default();
    // The CA digest and the tripwire mark last signed travel with the version and the content
    // digest (ADR-0027 and ADR-0029, decision 6): from status, which only notaio writes, unless
    // the published envelope verifies under notaio's own keys and backs a higher version, and
    // then from that signed payload, never from the annotations (ADR-0038, decisions 1 and 9).
    let mut prev_version = prev.bundle_version;
    let mut prev_digest = prev.bundle_digest.clone();
    let mut prev_ca_sha256 = prev.bundle_ca_sha256.clone();
    let mut prev_traps = prev.bundle_traps;
    if let Some(annotated) = cm_version.filter(|a| needs_check(prev.bundle_version, Some(*a))) {
        let envelope = published
            .as_ref()
            .and_then(|c| c.data.as_ref())
            .and_then(|d| d.get(AUDIENCE_BUNDLE_KEY).cloned());
        let uid = audience.uid().unwrap_or_default();
        let subject = Subject {
            namespace: &ns,
            name: &name,
            uid: &uid,
        };
        let digest = ann(ANN_DIGEST);
        let claim = Annotated {
            version: annotated,
            digest: digest.as_deref(),
        };
        let checked = match own_keys(ctx).await {
            Ok(keys) => backed_audience_version(envelope.as_deref(), &keys, subject, claim),
            Err(why) => Err(why),
        };
        match checked {
            Ok(p) => {
                prev_version = Some(p.meta.version);
                prev_digest = Some(p.content_digest);
                prev_ca_sha256 = p.ca_sha256;
                prev_traps = p.traps;
            }
            Err(why) => {
                report_ignored(
                    ctx,
                    &audience.object_ref(&()),
                    KIND_AUDIENCE,
                    annotated,
                    &why,
                )
                .await;
            }
        }
    }

    let all = snapshot(&actx.audiences, Some(&audience));
    let catalog = AudienceCatalog::new(&actx.platform_namespace, &all);
    let out = evaluate_audience(&AudienceEvalInput {
        now,
        audience: &audience,
        catalog: &catalog,
        prev_version,
        prev_digest: prev_digest.as_deref(),
        prev_ca_sha256: prev_ca_sha256.as_deref(),
        prev_traps,
        prev_conditions: &prev.conditions,
        bundle_lifetime: ctx.bundle_lifetime,
    });
    for f in &out.findings {
        tracing::debug!(audience = %name, namespace = %ns, code = f.code, path = %f.path, "{}", f.message);
    }

    let mut status = out.status.clone();
    if out.bundle.is_some() {
        let ready = match &ctx.signer {
            Some(_) => condition(
                &prev.conditions,
                "Ready",
                true,
                "Published",
                "signed audience bundle published",
                now,
                audience.metadata.generation,
            ),
            None => condition(
                &prev.conditions,
                "Ready",
                false,
                "NoSigner",
                "no signing key configured: bundle not published",
                now,
                audience.metadata.generation,
            ),
        };
        if let Some(c) = status.conditions.iter_mut().find(|c| c.type_ == "Ready") {
            *c = ready;
        }
    }

    let stale = refresh::is_stale(prev.bundle_not_after, ctx.bundle_lifetime, now);
    // A published object deleted or changed under the controller is written again now, not at the
    // next refresh (ADR-0051). Only when this reconcile would publish anyway.
    let publishes = out.bundle.is_some() && ctx.signer.is_some() && !name_taken;
    if publishes {
        ctx.bundle_watch
            .published(&ns, &cm_name, Owner::Audience, &name);
    }
    let found = published.as_ref().map(|c| refresh::Found {
        version: cm_version,
        digest: c
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANN_DIGEST))
            .map(String::as_str),
        has_bundle: c
            .data
            .as_ref()
            .is_some_and(|d| d.contains_key(AUDIENCE_BUNDLE_KEY)),
    });
    let republish = publishes
        && refresh::needs_republish(
            prev.bundle_version,
            prev.bundle_digest.as_deref(),
            found.as_ref(),
        );
    let unchanged = same_modulo_expiry(&prev, &status)
        && !(stale && status.bundle_not_after != prev.bundle_not_after)
        && !republish;
    if unchanged {
        let mut wait = refresh::next_check(
            out.requeue_after,
            prev.bundle_not_after,
            ctx.bundle_lifetime,
            now,
        );
        if publishes {
            wait = wait.min(refresh::PUBLISHED_CHECK_EVERY);
        }
        return Ok(Action::requeue(std_dur(wait)));
    }
    if republish {
        tracing::warn!(audience = %name, namespace = %ns, configmap = %cm_name, "the published bundle is missing or does not match status: publishing it again");
    }

    if let (Some(bundle), Some(signer)) = (&out.bundle, &ctx.signer) {
        if name_taken {
            tracing::warn!(audience = %name, namespace = %ns, configmap = %cm_name, "bundle name taken by a ConfigMap that is not notaio's");
            refuse(
                ctx,
                &audience,
                &prev,
                &status,
                adopt::REASON_NAME_TAKEN,
                &adopt::name_taken_message(&cm_name),
                now,
            )
            .await?;
            return Ok(Action::requeue(NAME_TAKEN_REQUEUE));
        }
        // The guard's independent checks (ADR-0010, decision 4). An audience has no ceiling of its
        // own: the ceiling bounds each granting policy, checked when that policy publishes, so
        // `has_ceiling` is not a question here.
        let failed_checks = guard::check(
            &Evaluated {
                not_after: bundle.meta.not_after,
                has_ceiling: true,
                coverage: None,
                findings: &out.findings,
                active_grant_expiries: &[],
                // An audience bundle signs no groups, and has none to sign.
                signed_groups: &[],
                policy_groups: &[],
            },
            now,
        );
        if !failed_checks.is_empty() {
            for c in &failed_checks {
                ctx.counters.fail_open(c);
            }
            let msg = format!(
                "refused to publish: the bundle failed the fail-open checks {}",
                failed_checks.join(", ")
            );
            tracing::error!(audience = %name, namespace = %ns, checks = ?failed_checks, "{msg}");
            refuse(ctx, &audience, &prev, &status, "FailOpenRefused", &msg, now).await?;
            return Ok(Action::requeue(REFUSED_REQUEUE));
        }
        if !ctx.leading() {
            return Ok(Action::await_change());
        }
        let subject = signing_log::Subject {
            kind: KIND_AUDIENCE,
            namespace: &ns,
            name: &name,
            uid: audience.metadata.uid.as_deref().unwrap_or_default(),
        };
        let envelope = match signer.sign_audience(&subject, bundle).await {
            Ok(e) => e,
            Err(e) => {
                // Fail closed: the previous bundle is still what consumers hold.
                ctx.counters.signing_failure(KIND_AUDIENCE);
                refuse(
                    ctx,
                    &audience,
                    &prev,
                    &status,
                    "SigningFailed",
                    &e.to_string(),
                    now,
                )
                .await?;
                return Err(e);
            }
        };
        let mut annotations = BTreeMap::from([
            (ANN_VERSION.to_string(), bundle.meta.version.to_string()),
            (ANN_DIGEST.to_string(), bundle.content_digest.clone()),
        ]);
        // Left out when nothing is pinned, so server-side apply removes a stale one.
        if let Some(ca) = &bundle.ca_sha256 {
            annotations.insert(ANN_CA_SHA256.to_string(), ca.clone());
        }
        // Left out for `match`, for the same reason.
        if !bundle.traps.is_default() {
            annotations.insert(
                ANN_TRAPS_BODY.to_string(),
                bundle.traps.body.as_str().to_string(),
            );
        }
        let labels = BTreeMap::from([(
            adopt::MANAGED_BY_LABEL.to_string(),
            adopt::MANAGED_BY.to_string(),
        )]);
        let cm = ConfigMap {
            metadata: ObjectMeta {
                name: Some(cm_name.clone()),
                namespace: Some(ns.clone()),
                labels: Some(labels),
                annotations: Some(annotations),
                // Owned by the audience: deleting it deletes the bundle (decision 10).
                owner_references: audience.controller_owner_ref(&()).map(|o| vec![o]),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                AUDIENCE_BUNDLE_KEY.to_string(),
                serde_json::to_string(&envelope)?,
            )])),
            ..Default::default()
        };
        cms.patch(
            &cm_name,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(&cm),
        )
        .await?;
        ctx.counters.bundles_published.inc();
        if republish {
            ctx.counters.republished(KIND_AUDIENCE);
        }
    }

    Api::<SandboxAudience>::namespaced(ctx.client.clone(), &ns)
        .patch_status(
            &name,
            &PatchParams::default(),
            // Absent fields are sent as null, so a removed CA digest or mark is cleared.
            &Patch::Merge(status.merge_patch()),
        )
        .await?;
    record(
        ctx,
        &audience.object_ref(&()),
        events::audience(&prev, &status),
    )
    .await;
    Ok(Action::requeue(std_dur(out.requeue_after)))
}

/// Publish nothing: Ready false with `reason`, keeping the previous version and digest.
async fn refuse(
    ctx: &Ctx,
    audience: &SandboxAudience,
    prev: &SandboxAudienceStatus,
    status: &SandboxAudienceStatus,
    reason: &str,
    message: &str,
    now: Timestamp,
) -> Result<(), Error> {
    let ns = audience.namespace().ok_or(Error::NoNamespace)?;
    let failed = condition(
        &prev.conditions,
        "Ready",
        false,
        reason,
        message,
        now,
        audience.metadata.generation,
    );
    let mut conditions = status.conditions.clone();
    if let Some(c) = conditions.iter_mut().find(|c| c.type_ == "Ready") {
        *c = failed;
    }
    Api::<SandboxAudience>::namespaced(ctx.client.clone(), &ns)
        .patch_status(
            &audience.name_any(),
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": { "conditions": conditions } })),
        )
        .await?;
    let before = SandboxAudienceStatus {
        conditions: prev.conditions.clone(),
        ..Default::default()
    };
    let after = SandboxAudienceStatus {
        conditions,
        ..Default::default()
    };
    record(
        ctx,
        &audience.object_ref(&()),
        events::audience(&before, &after),
    )
    .await;
    Ok(())
}

pub fn error_audience(_obj: Arc<SandboxAudience>, err: &Error, actx: Arc<AudienceCtx>) -> Action {
    crate::reconcile::error_policy(_obj, err, actx.ctx.clone())
}
