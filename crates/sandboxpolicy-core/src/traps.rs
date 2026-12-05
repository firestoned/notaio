// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The `SandboxTrapCatalogue` decision (ADR-0033): its findings against the consumer's bounds
//! (`L040` to `L042`), its status, and, when it has no error, the payload to sign. Pure: time
//! comes in as `now`.
//!
//! A finding names the field and the index, never the entry: a catalogue's entries are its
//! secret, and findings travel to status, Events and CI logs.

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_api::{Condition, SandboxTrapCatalogue, SandboxTrapCatalogueStatus};
use sandboxpolicy_bundle::{
    BundleMeta, TrapCatalogueBundlePayload, TrapCatalogueContent, TrapCatalogueRef,
};
use sandboxpolicy_types::{TrapCatalogue, TrapFaultKind};

use crate::evaluate::{condition, next_version, REASON_VERSION_EXHAUSTED, VERSION_EXHAUSTED};
use crate::lint::{has_errors, summarize, valid_message, Finding};

/// The shortest requeue, whatever the lifetime.
const MIN_REQUEUE_SECONDS: i64 = 10;

/// A list longer than its bound.
pub const CODE_LENGTH: &str = "L040";
/// An entry outside its shape.
pub const CODE_SHAPE: &str = "L041";
/// Counts outside the built-in ranges.
pub const CODE_COUNTS: &str = "L042";

/// Every fault of `catalogue` as a finding under its code (ADR-0033, decision 2), at `spec.<field>`.
pub fn lint_trap_catalogue(catalogue: &TrapCatalogue) -> Vec<Finding> {
    catalogue
        .faults()
        .into_iter()
        .map(|f| {
            let code = match f.kind {
                TrapFaultKind::Length => CODE_LENGTH,
                TrapFaultKind::Shape => CODE_SHAPE,
                TrapFaultKind::Counts => CODE_COUNTS,
            };
            Finding::err(code, format!("spec.{}", f.path), f.message)
        })
        .collect()
}

/// The signed content of `c`: its namespace, name and `uid`, and its catalogue as written. The
/// order of each list is kept: it is the consumer's order.
pub fn trap_catalogue_content(c: &SandboxTrapCatalogue) -> TrapCatalogueContent {
    TrapCatalogueContent {
        catalogue: TrapCatalogueRef {
            namespace: c.metadata.namespace.clone().unwrap_or_default(),
            name: c.metadata.name.clone().unwrap_or_default(),
            uid: c.metadata.uid.clone().unwrap_or_default(),
        },
        traps: c.spec.catalogue(),
    }
}

pub struct TrapCatalogueEvalInput<'a> {
    pub now: Timestamp,
    pub catalogue: &'a SandboxTrapCatalogue,
    /// Highest version ever published for this catalogue (status, or the published Secret).
    pub prev_version: Option<u64>,
    pub prev_digest: Option<&'a str>,
    pub prev_conditions: &'a [Condition],
    /// How long a bundle stays valid: the policy bundle's lifetime (ADR-0018).
    pub bundle_lifetime: SignedDuration,
}

#[derive(Debug, Clone)]
pub struct TrapCatalogueEvalOutput {
    pub status: SandboxTrapCatalogueStatus,
    /// Present only when the catalogue is valid. Never signed here.
    pub bundle: Option<TrapCatalogueBundlePayload>,
    pub findings: Vec<Finding>,
    pub requeue_after: SignedDuration,
}

/// The whole decision for one `SandboxTrapCatalogue` (ADR-0033, decisions 2, 4 and 8). The
/// version moves only with the content digest. A finding publishes nothing new and keeps the last
/// version and digest in status: the last valid bundle is what the consumer holds until it
/// expires.
pub fn evaluate_trap_catalogue(input: &TrapCatalogueEvalInput<'_>) -> TrapCatalogueEvalOutput {
    let now = input.now;
    let generation = input.catalogue.metadata.generation;
    let cond = |t: &str, ok: bool, reason: &str, msg: &str| {
        condition(input.prev_conditions, t, ok, reason, msg, now, generation)
    };
    let mut status = SandboxTrapCatalogueStatus {
        observed_generation: generation,
        bundle_version: input.prev_version,
        bundle_digest: input.prev_digest.map(str::to_string),
        ..Default::default()
    };
    let requeue = (input.bundle_lifetime / 2).max(SignedDuration::from_secs(MIN_REQUEUE_SECONDS));
    let out = |status, bundle, findings| TrapCatalogueEvalOutput {
        status,
        bundle,
        findings,
        requeue_after: requeue,
    };

    let findings = lint_trap_catalogue(&input.catalogue.spec.catalogue());
    if has_errors(&findings) {
        let msg = summarize(&findings);
        status.conditions = vec![
            cond("Valid", false, "InvalidCatalogue", &msg),
            cond(
                "Ready",
                false,
                "InvalidCatalogue",
                "no bundle compiled for this generation",
            ),
        ];
        return out(status, None, findings);
    }
    let valid_msg = valid_message("trap catalogue", &findings);
    let content = trap_catalogue_content(input.catalogue);
    let not_canonical = |mut status: SandboxTrapCatalogueStatus, why: &str| {
        status.conditions = vec![
            cond("Valid", true, "Valid", &valid_msg),
            cond("Ready", false, "NotCanonical", why),
        ];
        status
    };
    let digest = match content.digest() {
        Ok(d) => d,
        Err(e) => return out(not_canonical(status, &e.to_string()), None, findings),
    };
    let version = match (input.prev_digest, input.prev_version) {
        (Some(d), Some(v)) if d == digest => v,
        (_, v) => {
            let Some(next) = next_version(v) else {
                status.conditions = vec![
                    cond("Valid", true, "Valid", &valid_msg),
                    cond("Ready", false, REASON_VERSION_EXHAUSTED, VERSION_EXHAUSTED),
                ];
                return out(status, None, findings);
            };
            next
        }
    };
    let not_after = now + input.bundle_lifetime;
    let bundle = match TrapCatalogueBundlePayload::new(
        BundleMeta {
            version,
            issued_at: now,
            not_after,
        },
        content,
    ) {
        Ok(b) => b,
        Err(e) => return out(not_canonical(status, &e.to_string()), None, findings),
    };
    status.bundle_version = Some(version);
    status.bundle_digest = Some(digest);
    status.bundle_not_after = Some(not_after);
    status.conditions = vec![
        cond("Valid", true, "Valid", &valid_msg),
        cond(
            "Ready",
            true,
            "Compiled",
            "bundle compiled, awaiting signature and publication",
        ),
    ];
    out(status, Some(bundle), findings)
}

#[cfg(test)]
#[path = "traps_tests.rs"]
mod traps_tests;
