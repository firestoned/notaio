// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use jiff::{SignedDuration, Timestamp};
use k8s_openapi::api::core::v1::{ConfigMap, ObjectReference};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::Action;
use kube::runtime::events::{Event, EventType, Recorder};
use kube::runtime::reflector::Store;
use kube::{Client, Resource, ResourceExt};
use notaio::adopt;
use notaio::bundle_watch::{BundleWatch, Owner};
use notaio::events::{self, Note};
use notaio::guard::{self, Evaluated};
use notaio::include::included_by;
use notaio::metrics::Counters;
use notaio::published::{
    backed_policy_version, ignored_note, needs_check, Annotated, Ignored, Subject, KIND_POLICY,
};
use notaio::refresh;
use notaio::signing_log;
use sandboxpolicy_api::{
    ExposureCeiling, GrantPhase, KnobGrant, KnobGrantStatus, SandboxAudience, SandboxPolicy,
    SandboxPolicyStatus, SandboxProfile, SandboxProfileStatus,
};
use sandboxpolicy_bundle::TrustedKeys;
use sandboxpolicy_core::ceilings::Ceilings;
use sandboxpolicy_core::evaluate::{condition, profile_digest};
use sandboxpolicy_core::lint::{has_errors, lint_knobs, summarize, valid_message};
use sandboxpolicy_core::{evaluate, AudienceCatalog, EvalInput};
use serde_json::json;

use crate::error::Error;
use crate::signer::SharedSigner;

pub const FIELD_MANAGER: &str = "notaio";
pub const ANN_VERSION: &str = "sandbox.firestoned.io/bundle-version";
pub const ANN_DIGEST: &str = "sandbox.firestoned.io/bundle-digest";
pub const BUNDLE_KEY: &str = "bundle.dsse.json";
/// How long to wait before looking again at a bundle name another ConfigMap holds.
pub(crate) const NAME_TAKEN_REQUEUE: StdDuration = StdDuration::from_secs(300);

pub struct Ctx {
    pub client: Client,
    pub signer: Option<SharedSigner>,
    pub ceilings: Ceilings,
    /// How long a compiled bundle stays valid. The upper bound on staleness.
    pub bundle_lifetime: SignedDuration,
    pub counters: Counters,
    pub recorder: Recorder,
    /// True while this replica holds the leader Lease (ADR-0011).
    pub leading: Arc<std::sync::atomic::AtomicBool>,
    /// Every audience definition and the platform audience namespace, when it is configured
    /// (ADR-0020). `None` leaves policies as they were before it.
    pub audiences: Option<(String, Store<SandboxAudience>)>,
    /// Wakes a reconcile when the ConfigMap it published changes (ADR-0060).
    pub bundle_watch: BundleWatch,
}

impl Ctx {
    pub(crate) fn leading(&self) -> bool {
        self.leading.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Record `note` on `regarding`, if there is one. A failure is logged, never returned: an Event is
/// a report, and must not hold back a reconcile (ADR-0010, decision 5).
pub(crate) async fn record(ctx: &Ctx, regarding: &ObjectReference, note: Option<Note>) {
    let Some(n) = note else { return };
    let ev = Event {
        type_: if n.warning {
            EventType::Warning
        } else {
            EventType::Normal
        },
        reason: n.reason,
        note: Some(n.note),
        action: events::ACTION.to_string(),
        secondary: None,
    };
    if let Err(e) = ctx.recorder.publish(&ev, regarding).await {
        tracing::warn!(error = %e, namespace = ?regarding.namespace, object = ?regarding.name, "could not record an Event");
    }
}

/// The controller's own public keys, or why there are none (ADR-0038, decision 5). The cause is
/// logged; the Event says only that they could not be read, since an Event's note is readable in
/// the object's namespace and the cause may carry what OpenBao answered.
pub(crate) async fn own_keys(ctx: &Ctx) -> Result<Arc<TrustedKeys>, Ignored> {
    let Some(signer) = &ctx.signer else {
        return Err(Ignored::NoKeys("no signer is configured".to_string()));
    };
    signer.trusted_keys().await.map_err(|e| {
        tracing::warn!(error = %e, "could not read the signer's public keys");
        Ignored::NoKeys(
            "they could not be read from the signer; the controller's log says why".to_string(),
        )
    })
}

/// Report a version annotation of `annotated` on `kind`'s published object that no signed
/// envelope backed: logged, counted, and a Warning Event on the object (ADR-0038, decision 6).
pub(crate) async fn report_ignored(
    ctx: &Ctx,
    regarding: &ObjectReference,
    kind: &str,
    annotated: u64,
    why: &Ignored,
) {
    tracing::warn!(
        kind,
        namespace = ?regarding.namespace,
        object = ?regarding.name,
        annotated,
        reason = %why,
        "version annotation ignored: the next version follows status"
    );
    ctx.counters.version_annotation_ignored(kind);
    record(ctx, regarding, Some(ignored_note(kind, annotated, why))).await;
}

/// `status` with its Ready condition replaced by a false one with `reason` and `message`.
fn not_ready(
    prev: &SandboxPolicyStatus,
    status: &SandboxPolicyStatus,
    reason: &str,
    message: &str,
    now: Timestamp,
    generation: Option<i64>,
) -> SandboxPolicyStatus {
    let failed = condition(
        &prev.conditions,
        "Ready",
        false,
        reason,
        message,
        now,
        generation,
    );
    let mut out = status.clone();
    if let Some(c) = out.conditions.iter_mut().find(|c| c.type_ == "Ready") {
        *c = failed;
    }
    out
}

pub fn bundle_object_name(policy: &str) -> String {
    format!("{policy}-bundle")
}

pub(crate) fn std_dur(d: SignedDuration) -> StdDuration {
    StdDuration::try_from(d).unwrap_or(StdDuration::from_secs(30))
}

/// Same status, ignoring the refreshable expiry timestamp.
fn same_modulo_expiry(a: &SandboxPolicyStatus, b: &SandboxPolicyStatus) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.bundle_not_after = None;
    b.bundle_not_after = None;
    a == b
}

pub async fn reconcile_policy(policy: Arc<SandboxPolicy>, ctx: Arc<Ctx>) -> Result<Action, Error> {
    // A replica that has lost the Lease writes nothing; it is about to exit (ADR-0011).
    if !ctx.leading() {
        return Ok(Action::await_change());
    }
    let ns = policy.namespace().ok_or(Error::NoNamespace)?;
    let name = policy.name_any();
    let client = &ctx.client;
    let now = Timestamp::now();

    let profile = Api::<SandboxProfile>::all(client.clone())
        .get_opt(&policy.spec.profile_ref)
        .await?;
    let grants_api: Api<KnobGrant> = Api::namespaced(client.clone(), &ns);
    // One at a time: a grant that does not decode is skipped and counted, never applied, and does
    // not stop every reconcile in the namespace (ADR-0037).
    let grants: Vec<KnobGrant> = notaio::decode::list(
        &notaio::decode::api_namespaced::<KnobGrant>(client.clone(), &ns),
        &ctx.counters,
    )
    .await?;
    // The approved maximum exposure has the policy's own name (ADR-0007). None fails closed.
    let exposure_ceiling = Api::<ExposureCeiling>::namespaced(client.clone(), &ns)
        .get_opt(&name)
        .await?;

    // The version must never go backwards, even if status was lost, so the published object is a
    // second source, when its envelope verifies (ADR-0038).
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &ns);
    let cm_name = bundle_object_name(&name);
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
    let cm_digest = ann(ANN_DIGEST);
    let envelope = published
        .as_ref()
        .and_then(|c| c.data.as_ref())
        .and_then(|d| d.get(BUNDLE_KEY).cloned());

    // Every policy in this namespace, read once (ADR-0023): the evaluator picks this policy's
    // includes from it by name, and reports one that is missing as `IncludeNotFound`; and the
    // policies that include this one are its `includedBy`. Read from the API, not a cache, so a
    // composite is never compiled from an include older than what the reconcile was woken for.
    // One that does not decode is skipped and counted (ADR-0037): an include missing for that
    // reason is reported like any missing include.
    let namespace_policies: Vec<SandboxPolicy> = notaio::decode::list(
        &notaio::decode::api_namespaced::<SandboxPolicy>(client.clone(), &ns),
        &ctx.counters,
    )
    .await?;

    // Status, which only notaio writes, unless the published envelope verifies under notaio's own
    // keys and backs a higher version than status holds; its annotations alone never move the
    // version (ADR-0038).
    let prev = policy.status.clone().unwrap_or_default();
    let mut prev_version = prev.bundle_version;
    let mut prev_digest = prev.bundle_digest.clone();
    if let Some(annotated) = cm_version.filter(|a| needs_check(prev.bundle_version, Some(*a))) {
        let uid = policy.uid().unwrap_or_default();
        let subject = Subject {
            namespace: &ns,
            name: &name,
            uid: &uid,
        };
        let claim = Annotated {
            version: annotated,
            digest: cm_digest.as_deref(),
        };
        let checked = match own_keys(&ctx).await {
            Ok(keys) => backed_policy_version(envelope.as_deref(), &keys, subject, claim),
            Err(why) => Err(why),
        };
        match checked {
            Ok(p) => {
                prev_version = Some(p.meta.version);
                prev_digest = Some(p.content_digest);
            }
            Err(why) => {
                report_ignored(&ctx, &policy.object_ref(&()), KIND_POLICY, annotated, &why).await;
            }
        }
    }

    let defined = ctx
        .audiences
        .as_ref()
        .map(|(_, store)| crate::audience::snapshot(store, None))
        .unwrap_or_default();
    let catalog = ctx
        .audiences
        .as_ref()
        .map(|(platform, _)| AudienceCatalog::new(platform, &defined));
    let out = evaluate(&EvalInput {
        now,
        exposure_ceiling: exposure_ceiling.as_ref(),
        policy: &policy,
        profile: profile.as_ref(),
        grants: &grants,
        prev_version,
        prev_digest: prev_digest.as_deref(),
        prev_conditions: &prev.conditions,
        bundle_lifetime: ctx.bundle_lifetime,
        ceilings: &ctx.ceilings,
        audiences: catalog.as_ref(),
        includes: &namespace_policies,
        // The highest ceiling serial accepted for this policy, notaio's own record (ADR-0043).
        prev_ceiling_serial: prev.ceiling_serial,
    });
    for f in &out.findings {
        tracing::debug!(policy = %name, namespace = %ns, code = f.code, path = %f.path, "{}", f.message);
    }

    // Grant statuses: one writer, and only when something changed.
    for r in &out.grants {
        let Some(g) = grants.iter().find(|g| g.name_any() == r.name) else {
            continue;
        };
        let old = g.status.clone().unwrap_or_default();
        let ok = r.phase == GrantPhase::Active;
        let cond = condition(
            &old.conditions,
            "Applied",
            ok,
            &format!("{:?}", r.phase),
            &r.message,
            now,
            g.metadata.generation,
        );
        if old.phase != r.phase {
            record(
                &ctx,
                &g.object_ref(&()),
                events::grant(old.phase, r.phase, &r.message),
            )
            .await;
        }
        if old.phase != r.phase
            || old.observed_generation != g.metadata.generation
            || old.conditions.first().map(|c| c.message.as_str()) != Some(r.message.as_str())
        {
            let status = KnobGrantStatus {
                phase: r.phase,
                conditions: vec![cond],
                observed_generation: g.metadata.generation,
            };
            grants_api
                .patch_status(
                    &r.name,
                    &PatchParams::default(),
                    &Patch::Merge(json!({ "status": status })),
                )
                .await?;
        }
    }

    // Readiness means compiled, signed and published. Decide it before comparing with old status so
    // an unchanged policy produces an identical status and no write.
    let mut status = out.status.clone();
    status.included_by = included_by(&namespace_policies, &ns, &name);
    if out.bundle.is_some() {
        let ready = match &ctx.signer {
            Some(_) => condition(
                &prev.conditions,
                "Ready",
                true,
                "Published",
                "signed bundle published",
                now,
                policy.metadata.generation,
            ),
            None => condition(
                &prev.conditions,
                "Ready",
                false,
                "NoSigner",
                "no signing key configured: bundle not published",
                now,
                policy.metadata.generation,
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
            .published(&ns, &cm_name, Owner::Policy, &name);
    }
    let found = published.as_ref().map(|_| refresh::Found {
        version: cm_version,
        digest: cm_digest.as_deref(),
        has_bundle: envelope.is_some(),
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
        // Wake up when the bundle turns stale, not only after the evaluator's requeue, or the
        // refresh can slip to almost `notAfter` (ADR-0018, decision 1); and while a bundle is
        // published, soon enough to find its object gone (ADR-0051).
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
        tracing::warn!(policy = %name, namespace = %ns, configmap = %cm_name, "the published bundle is missing or does not match status: publishing it again");
    }

    if let (Some(bundle), Some(signer)) = (&out.bundle, &ctx.signer) {
        if name_taken {
            tracing::warn!(policy = %name, namespace = %ns, configmap = %cm_name, "bundle name taken by a ConfigMap that is not notaio's");
            refuse(
                &ctx,
                &policy,
                &prev,
                &status,
                adopt::REASON_NAME_TAKEN,
                &adopt::name_taken_message(&cm_name),
                now,
            )
            .await?;
            return Ok(Action::requeue(NAME_TAKEN_REQUEUE));
        }
        // Check the bundle again, independently of the evaluator, before it can be signed
        // (ADR-0010, decision 4). In a correct build this never refuses anything.
        let active_grant_expiries: Vec<(String, Timestamp)> = out
            .status
            .active_grants
            .iter()
            .filter_map(|n| {
                grants
                    .iter()
                    .find(|g| g.name_any() == *n)
                    .map(|g| (n.clone(), g.spec.expires_at))
            })
            .collect();
        // The ceiling's coverage is recomputed from the compiled content (ADR-0048).
        let coverage = exposure_ceiling
            .as_ref()
            .zip(profile.as_ref())
            .map(|(c, p)| guard::Coverage {
                content: &bundle.content,
                ceiling: &c.spec,
                profile_scope: p.spec.data_scope,
            });
        let failed_checks = guard::check(
            &Evaluated {
                not_after: bundle.meta.not_after,
                has_ceiling: exposure_ceiling.is_some(),
                coverage,
                findings: &out.findings,
                active_grant_expiries: &active_grant_expiries,
                signed_groups: &bundle.content.subjects.groups,
                policy_groups: &policy.spec.subjects.groups,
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
            tracing::error!(policy = %name, namespace = %ns, checks = ?failed_checks, "{msg}");
            return refuse(&ctx, &policy, &prev, &status, "FailOpenRefused", &msg, now)
                .await
                .map(|()| Action::requeue(StdDuration::from_secs(300)));
        }

        if !ctx.leading() {
            return Ok(Action::await_change());
        }
        let subject = signing_log::Subject {
            kind: KIND_POLICY,
            namespace: &ns,
            name: &name,
            uid: policy.metadata.uid.as_deref().unwrap_or_default(),
        };
        let envelope = match signer.sign(&subject, bundle).await {
            Ok(e) => e,
            Err(e) => {
                // Fail closed: nothing new is published. Say why on the policy, and keep the
                // previous bundle's version and digest, which are still what consumers hold.
                ctx.counters.signing_failure(KIND_POLICY);
                refuse(
                    &ctx,
                    &policy,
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
        let mut annotations = BTreeMap::new();
        annotations.insert(ANN_VERSION.to_string(), bundle.meta.version.to_string());
        annotations.insert(ANN_DIGEST.to_string(), bundle.content_digest.clone());
        let mut labels = BTreeMap::new();
        labels.insert(
            adopt::MANAGED_BY_LABEL.to_string(),
            adopt::MANAGED_BY.to_string(),
        );
        let cm = ConfigMap {
            metadata: ObjectMeta {
                name: Some(cm_name.clone()),
                namespace: Some(ns.clone()),
                labels: Some(labels),
                annotations: Some(annotations),
                owner_references: policy.controller_owner_ref(&()).map(|o| vec![o]),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                BUNDLE_KEY.to_string(),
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
            ctx.counters.republished(KIND_POLICY);
        }
    }

    Api::<SandboxPolicy>::namespaced(client.clone(), &ns)
        .patch_status(
            &name,
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": status })),
        )
        .await?;
    record(
        &ctx,
        &policy.object_ref(&()),
        events::policy(&prev, &status),
    )
    .await;
    Ok(Action::requeue(std_dur(out.requeue_after)))
}

/// Publish nothing: set Ready false with `reason` on the policy, keeping the previous bundle's
/// version and digest, which are still what consumers hold, and record the transition.
async fn refuse(
    ctx: &Ctx,
    policy: &SandboxPolicy,
    prev: &SandboxPolicyStatus,
    status: &SandboxPolicyStatus,
    reason: &str,
    message: &str,
    now: Timestamp,
) -> Result<(), Error> {
    let ns = policy.namespace().ok_or(Error::NoNamespace)?;
    let refused = not_ready(
        prev,
        status,
        reason,
        message,
        now,
        policy.metadata.generation,
    );
    Api::<SandboxPolicy>::namespaced(ctx.client.clone(), &ns)
        .patch_status(
            &policy.name_any(),
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": { "conditions": refused.conditions } })),
        )
        .await?;
    // Compared with the conditions only: the version and digest did not move.
    let before = SandboxPolicyStatus {
        conditions: prev.conditions.clone(),
        ..Default::default()
    };
    let after = SandboxPolicyStatus {
        conditions: refused.conditions,
        ..Default::default()
    };
    record(
        ctx,
        &policy.object_ref(&()),
        events::policy(&before, &after),
    )
    .await;
    Ok(())
}

pub async fn reconcile_profile(
    profile: Arc<SandboxProfile>,
    ctx: Arc<Ctx>,
) -> Result<Action, Error> {
    if !ctx.leading() {
        return Ok(Action::await_change());
    }
    let now = Timestamp::now();
    let name = profile.name_any();
    let prev = profile.status.clone().unwrap_or_default();
    let findings = lint_knobs(profile.spec.data_scope, &profile.spec.knobs);
    let ok = !has_errors(&findings);
    let cond = condition(
        &prev.conditions,
        "Valid",
        ok,
        if ok { "Valid" } else { "Invalid" },
        &if ok {
            valid_message("profile", &findings)
        } else {
            summarize(&findings)
        },
        now,
        profile.metadata.generation,
    );
    let status = SandboxProfileStatus {
        conditions: vec![cond],
        observed_generation: profile.metadata.generation,
        digest: ok.then(|| profile_digest(&profile.spec)),
    };
    if status != prev {
        record(
            &ctx,
            &profile.object_ref(&()),
            events::profile(&prev.conditions, &status.conditions),
        )
        .await;
        Api::<SandboxProfile>::all(ctx.client.clone())
            .patch_status(
                &name,
                &PatchParams::default(),
                &Patch::Merge(json!({ "status": status })),
            )
            .await?;
    }
    Ok(Action::await_change())
}

/// Count a failed reconcile and retry it, logging the object it failed on (ADR-0040).
pub fn error_policy<K>(obj: Arc<K>, err: &Error, ctx: Arc<Ctx>) -> Action
where
    K: Resource<DynamicType = ()>,
{
    ctx.counters.reconcile_errors.inc();
    signing_log::log_reconcile_failed(
        &K::kind(&()),
        obj.namespace().as_deref(),
        &obj.name_any(),
        err,
    );
    Action::requeue(StdDuration::from_secs(30))
}
