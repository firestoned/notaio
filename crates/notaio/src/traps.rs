// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The `SandboxTrapCatalogue` reconcile (ADR-0033): lint the one catalogue named by
//! `NOTAIO_TRAP_CATALOGUE` in the controller's own namespace, compile it, sign it with the policy
//! bundles' key and publish it to the Secret `<name>-traps` beside it. Runs only when the name is
//! configured. Logs versions and reasons, never an entry.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use k8s_openapi::ByteString;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::Action;
use kube::{Resource, ResourceExt};
use notaio::adopt;
use notaio::cli::TRAP_CATALOGUE_SECRET_SUFFIX;
use notaio::events;
use notaio::guard::{self, Evaluated};
use notaio::published::{
    backed_trap_catalogue_version, needs_check, Annotated, Subject, KIND_TRAP_CATALOGUE,
};
use notaio::refresh;
use notaio::signing_log;
use sandboxpolicy_api::{SandboxTrapCatalogue, SandboxTrapCatalogueStatus};
use sandboxpolicy_core::evaluate::condition;
use sandboxpolicy_core::{evaluate_trap_catalogue, TrapCatalogueEvalInput};
use serde_json::json;

use crate::error::Error;
use crate::reconcile::{
    own_keys, record, report_ignored, std_dur, Ctx, ANN_DIGEST, ANN_VERSION, FIELD_MANAGER,
    NAME_TAKEN_REQUEUE,
};

/// The key of the envelope in the catalogue's Secret (ADR-0033, decision 6).
pub const TRAP_CATALOGUE_BUNDLE_KEY: &str = "traps.dsse.json";

/// How long to wait before trying a refused publication again.
const REFUSED_REQUEUE: StdDuration = StdDuration::from_secs(300);

/// The Secret a catalogue's bundle is published to.
pub fn trap_catalogue_secret_name(catalogue: &str) -> String {
    format!("{catalogue}{TRAP_CATALOGUE_SECRET_SUFFIX}")
}

/// Same status, ignoring the refreshable expiry timestamp.
fn same_modulo_expiry(a: &SandboxTrapCatalogueStatus, b: &SandboxTrapCatalogueStatus) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.bundle_not_after = None;
    b.bundle_not_after = None;
    a == b
}

pub async fn reconcile_trap_catalogue(
    catalogue: Arc<SandboxTrapCatalogue>,
    ctx: Arc<Ctx>,
) -> Result<Action, Error> {
    // A replica that has lost the Lease writes nothing; it is about to exit (ADR-0011).
    if !ctx.leading() {
        return Ok(Action::await_change());
    }
    let ns = catalogue.namespace().ok_or(Error::NoNamespace)?;
    let name = catalogue.name_any();
    let now = Timestamp::now();

    // The version never goes backwards, even if status was lost: the published Secret is a second
    // source, as for a policy. Its metadata first; its data only when its envelope must be checked.
    let secrets: Api<Secret> = Api::namespaced(ctx.client.clone(), &ns);
    let secret_name = trap_catalogue_secret_name(&name);
    let published = secrets.get_metadata_opt(&secret_name).await?;
    let name_taken = adopt::is_foreign_object(published.as_ref().map(|p| &p.metadata));
    let published = published.filter(|_| !name_taken);
    let ann = |key: &str| {
        published
            .as_ref()
            .and_then(|s| s.metadata.annotations.as_ref())
            .and_then(|a| a.get(key).cloned())
    };
    let secret_version: Option<u64> = ann(ANN_VERSION).and_then(|v| v.parse().ok());
    let prev = catalogue.status.clone().unwrap_or_default();
    // Status, which only notaio writes, unless the published envelope verifies under notaio's own
    // keys and backs a higher version; the annotations alone never move it (ADR-0038). The Secret's
    // data is read only then, and only to verify it.
    let mut prev_version = prev.bundle_version;
    let mut prev_digest = prev.bundle_digest.clone();
    if let Some(annotated) = secret_version.filter(|a| needs_check(prev.bundle_version, Some(*a))) {
        let envelope = secrets
            .get_opt(&secret_name)
            .await?
            .and_then(|s| s.data)
            .and_then(|d| d.get(TRAP_CATALOGUE_BUNDLE_KEY).cloned())
            .and_then(|b| String::from_utf8(b.0).ok());
        let uid = catalogue.uid().unwrap_or_default();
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
        let checked = match own_keys(&ctx).await {
            Ok(keys) => backed_trap_catalogue_version(envelope.as_deref(), &keys, subject, claim),
            Err(why) => Err(why),
        };
        match checked {
            Ok(p) => {
                prev_version = Some(p.meta.version);
                prev_digest = Some(p.content_digest);
            }
            Err(why) => {
                report_ignored(
                    &ctx,
                    &catalogue.object_ref(&()),
                    KIND_TRAP_CATALOGUE,
                    annotated,
                    &why,
                )
                .await;
            }
        }
    }

    let out = evaluate_trap_catalogue(&TrapCatalogueEvalInput {
        now,
        catalogue: &catalogue,
        prev_version,
        prev_digest: prev_digest.as_deref(),
        prev_conditions: &prev.conditions,
        bundle_lifetime: ctx.bundle_lifetime,
    });
    for f in &out.findings {
        // The path and message name a field and an index, never an entry (ADR-0033, decision 2).
        tracing::debug!(catalogue = %name, namespace = %ns, code = f.code, path = %f.path, "{}", f.message);
    }

    let mut status = out.status.clone();
    if out.bundle.is_some() {
        let ready = match &ctx.signer {
            Some(_) => condition(
                &prev.conditions,
                "Ready",
                true,
                "Published",
                "signed trap catalogue bundle published",
                now,
                catalogue.metadata.generation,
            ),
            None => condition(
                &prev.conditions,
                "Ready",
                false,
                "NoSigner",
                "no signing key configured: bundle not published",
                now,
                catalogue.metadata.generation,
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
    // Only the Secret's metadata is read here: its data is not compared, only its annotations.
    let found = published.as_ref().map(|s| refresh::Found {
        version: secret_version,
        digest: s
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANN_DIGEST))
            .map(String::as_str),
        has_bundle: true,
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
        tracing::warn!(catalogue = %name, namespace = %ns, secret = %secret_name, "the published bundle is missing or does not match status: publishing it again");
    }

    if let (Some(bundle), Some(signer)) = (&out.bundle, &ctx.signer) {
        if name_taken {
            tracing::warn!(catalogue = %name, namespace = %ns, secret = %secret_name, "bundle name taken by a Secret that is not notaio's");
            refuse(
                &ctx,
                &catalogue,
                &prev,
                &status,
                adopt::REASON_NAME_TAKEN,
                &format!(
                    "refused to publish: Secret {secret_name} exists and is not notaio's (no {}={} label); rename this object or remove that Secret",
                    adopt::MANAGED_BY_LABEL,
                    adopt::MANAGED_BY
                ),
                now,
            )
            .await?;
            return Ok(Action::requeue(NAME_TAKEN_REQUEUE));
        }
        // The guard's independent checks (ADR-0010, decision 4). A catalogue has no ceiling, no
        // grants and no groups: only the lifetime and the findings are questions here.
        let failed_checks = guard::check(
            &Evaluated {
                not_after: bundle.meta.not_after,
                has_ceiling: true,
                coverage: None,
                findings: &out.findings,
                active_grant_expiries: &[],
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
            tracing::error!(catalogue = %name, namespace = %ns, checks = ?failed_checks, "{msg}");
            refuse(
                &ctx,
                &catalogue,
                &prev,
                &status,
                "FailOpenRefused",
                &msg,
                now,
            )
            .await?;
            return Ok(Action::requeue(REFUSED_REQUEUE));
        }
        if !ctx.leading() {
            return Ok(Action::await_change());
        }
        let subject = signing_log::Subject {
            kind: KIND_TRAP_CATALOGUE,
            namespace: &ns,
            name: &name,
            uid: catalogue.metadata.uid.as_deref().unwrap_or_default(),
        };
        let envelope = match signer.sign_trap_catalogue(&subject, bundle).await {
            Ok(e) => e,
            Err(e) => {
                // Fail closed: the previous bundle is still what the consumer holds.
                ctx.counters.signing_failure(KIND_TRAP_CATALOGUE);
                refuse(
                    &ctx,
                    &catalogue,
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
        let annotations = BTreeMap::from([
            (ANN_VERSION.to_string(), bundle.meta.version.to_string()),
            (ANN_DIGEST.to_string(), bundle.content_digest.clone()),
        ]);
        let labels = BTreeMap::from([(
            adopt::MANAGED_BY_LABEL.to_string(),
            adopt::MANAGED_BY.to_string(),
        )]);
        let secret = Secret {
            metadata: ObjectMeta {
                name: Some(secret_name.clone()),
                namespace: Some(ns.clone()),
                labels: Some(labels),
                annotations: Some(annotations),
                // Owned by the catalogue: deleting it deletes the bundle.
                owner_references: catalogue.controller_owner_ref(&()).map(|o| vec![o]),
                ..Default::default()
            },
            type_: Some("Opaque".to_string()),
            data: Some(BTreeMap::from([(
                TRAP_CATALOGUE_BUNDLE_KEY.to_string(),
                ByteString(serde_json::to_vec(&envelope)?),
            )])),
            ..Default::default()
        };
        secrets
            .patch(
                &secret_name,
                &PatchParams::apply(FIELD_MANAGER).force(),
                &Patch::Apply(&secret),
            )
            .await?;
        ctx.counters.bundles_published.inc();
        if republish {
            ctx.counters.republished(KIND_TRAP_CATALOGUE);
        }
    }

    Api::<SandboxTrapCatalogue>::namespaced(ctx.client.clone(), &ns)
        .patch_status(
            &name,
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": status })),
        )
        .await?;
    record(
        &ctx,
        &catalogue.object_ref(&()),
        events::trap_catalogue(&prev, &status),
    )
    .await;
    Ok(Action::requeue(std_dur(out.requeue_after)))
}

/// Publish nothing: Ready false with `reason`, keeping the previous version and digest.
async fn refuse(
    ctx: &Ctx,
    catalogue: &SandboxTrapCatalogue,
    prev: &SandboxTrapCatalogueStatus,
    status: &SandboxTrapCatalogueStatus,
    reason: &str,
    message: &str,
    now: Timestamp,
) -> Result<(), Error> {
    let ns = catalogue.namespace().ok_or(Error::NoNamespace)?;
    let failed = condition(
        &prev.conditions,
        "Ready",
        false,
        reason,
        message,
        now,
        catalogue.metadata.generation,
    );
    let mut conditions = status.conditions.clone();
    if let Some(c) = conditions.iter_mut().find(|c| c.type_ == "Ready") {
        *c = failed;
    }
    Api::<SandboxTrapCatalogue>::namespaced(ctx.client.clone(), &ns)
        .patch_status(
            &catalogue.name_any(),
            &PatchParams::default(),
            &Patch::Merge(json!({ "status": { "conditions": conditions } })),
        )
        .await?;
    let before = SandboxTrapCatalogueStatus {
        conditions: prev.conditions.clone(),
        ..Default::default()
    };
    let after = SandboxTrapCatalogueStatus {
        conditions,
        ..Default::default()
    };
    record(
        ctx,
        &catalogue.object_ref(&()),
        events::trap_catalogue(&before, &after),
    )
    .await;
    Ok(())
}

pub fn error_trap_catalogue(obj: Arc<SandboxTrapCatalogue>, err: &Error, ctx: Arc<Ctx>) -> Action {
    crate::reconcile::error_policy(obj, err, ctx)
}
