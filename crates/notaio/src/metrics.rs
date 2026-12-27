// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Prometheus metrics (ADR-0010, decision 4).
//!
//! Gauges are computed at scrape time from the controller's caches, so a deleted object leaves no
//! stale series. Counters count since start. `render` is a function of its inputs, and `now` comes
//! in as an argument, so a test can pin every value.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use sandboxpolicy_api::{
    Condition, GrantPhase, KnobGrant, SandboxAudience, SandboxPolicy, SandboxProfile,
    SandboxTrapCatalogue,
};

/// The content type of `render`'s output.
pub const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

type Labels = Vec<(String, String)>;

/// The fail-open checks (`crate::guard`), each a stable label value of `notaio_fail_open_total`.
pub const FAIL_OPEN_CHECKS: [&str; 7] = [
    "no-ceiling",
    "error-findings",
    "expired-relaxation",
    "already-expired",
    "subjects-mismatch",
    "grant-clamp",
    "ceiling-coverage",
];

/// Every kind notaio watches, each a stable label value of `notaio_undecodable_objects_total`.
pub const WATCHED_KINDS: [&str; 6] = [
    "SandboxProfile",
    "SandboxPolicy",
    "KnobGrant",
    "ExposureCeiling",
    "SandboxAudience",
    "SandboxTrapCatalogue",
];

/// The signer kinds, each a stable label value of `notaio_signer_configured` (ADR-0051). `none`
/// publishes nothing; `development` signs with a seed on disk, for local experiments only.
pub const SIGNER_NONE: &str = "none";
pub const SIGNER_DEVELOPMENT: &str = "development";
pub const SIGNER_OPENBAO: &str = "openbao";
pub const SIGNER_KINDS: [&str; 3] = [SIGNER_NONE, SIGNER_DEVELOPMENT, SIGNER_OPENBAO];

/// Counters the controller increments as things happen. Cloning shares the values.
#[derive(Clone, Default)]
pub struct Counters {
    pub bundles_published: Counter,
    pub reconcile_errors: Counter,
    /// 1 on the replica holding the leader Lease, 0 on the others (ADR-0011).
    pub leader: Gauge,
    /// 1 when the platform audience namespace is set and audience definitions are checked, 0 when
    /// it is unset (ADR-0020, decision 2, amended). Set once at start.
    pub audience_catalog_enabled: Gauge,
    fail_open: Family<Labels, Counter>,
    undecodable: Family<Labels, Counter>,
    version_annotation_ignored: Family<Labels, Counter>,
    /// 1 for each shipped admission policy found installed and enforcing, 0 otherwise (ADR-0040).
    admission: Family<Labels, Gauge>,
    /// Signing attempts that failed, by the kind of the object signed (ADR-0051).
    signing_failures: Family<Labels, Counter>,
    /// Published objects found missing or not matching status, and written again (ADR-0051).
    republished: Family<Labels, Counter>,
    /// 1 for the configured signer kind, 0 for the others (ADR-0051).
    signer: Family<Labels, Gauge>,
}

impl Counters {
    /// Count one refused publication for `check`, one of `FAIL_OPEN_CHECKS`.
    pub fn fail_open(&self, check: &str) {
        self.fail_open
            .get_or_create(&vec![("check".to_string(), check.to_string())])
            .inc();
    }

    /// Count one object of `kind` that a watch skipped because it does not decode (ADR-0037).
    pub fn undecodable(&self, kind: &str) {
        self.undecodable
            .get_or_create(&vec![("kind".to_string(), kind.to_string())])
            .inc();
    }

    /// Count one version annotation ignored on a published object of `kind`, one of
    /// [`crate::published::KINDS`] (ADR-0038, decision 6).
    pub fn version_annotation_ignored(&self, kind: &str) {
        self.version_annotation_ignored
            .get_or_create(&vec![("kind".to_string(), kind.to_string())])
            .inc();
    }

    /// Count one failed signing attempt for an object of `kind`, one of
    /// [`crate::published::KINDS`] (ADR-0051).
    pub fn signing_failure(&self, kind: &str) {
        self.signing_failures
            .get_or_create(&vec![("kind".to_string(), kind.to_string())])
            .inc();
    }

    /// Count one published object of `kind`, one of [`crate::published::KINDS`], found missing or
    /// not matching status and written again (ADR-0051).
    pub fn republished(&self, kind: &str) {
        self.republished
            .get_or_create(&vec![("kind".to_string(), kind.to_string())])
            .inc();
    }

    /// Record the configured signer, one of [`SIGNER_KINDS`] (ADR-0051).
    pub fn set_signer(&self, kind: &str) {
        for k in SIGNER_KINDS {
            self.signer
                .get_or_create(&vec![("kind".to_string(), k.to_string())])
                .set(i64::from(k == kind));
        }
    }

    /// Record whether the admission policy `policy` (one of `crate::admission::EXPECTED`) is
    /// installed and enforcing (ADR-0040).
    pub fn set_admission_installed(&self, policy: &str, installed: bool) {
        self.admission
            .get_or_create(&vec![("policy".to_string(), policy.to_string())])
            .set(i64::from(installed));
    }
}

/// What the gauges are computed from: the controller's caches at scrape time.
pub struct Snapshot<'a> {
    pub policies: &'a [std::sync::Arc<SandboxPolicy>],
    pub profiles: &'a [std::sync::Arc<SandboxProfile>],
    pub grants: &'a [std::sync::Arc<KnobGrant>],
    /// Empty when audiences are off.
    pub audiences: &'a [std::sync::Arc<SandboxAudience>],
    /// Empty when no trap catalogue is named.
    pub trap_catalogues: &'a [std::sync::Arc<SandboxTrapCatalogue>],
    pub now: Timestamp,
    /// The configured bundle lifetime, so a bundle's age follows from its `notAfter`.
    pub bundle_lifetime: SignedDuration,
}

fn find<'c>(conditions: &'c [Condition], type_: &str) -> Option<&'c Condition> {
    conditions.iter().find(|c| c.type_ == type_)
}

fn is_false(conditions: &[Condition], type_: &str) -> bool {
    find(conditions, type_).is_some_and(|c| c.status == "False")
}

fn label(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn seconds(d: SignedDuration) -> f64 {
    d.as_secs_f64()
}

fn phase_name(p: GrantPhase) -> &'static str {
    match p {
        GrantPhase::Pending => "Pending",
        GrantPhase::Active => "Active",
        GrantPhase::Rejected => "Rejected",
        GrantPhase::Expired => "Expired",
    }
}

/// The `notAfter` of a published bundle, from a status's `(bundleVersion, bundleNotAfter)`: only
/// when both are set, as for a policy.
fn published_not_after(status: Option<(Option<u64>, Option<Timestamp>)>) -> Option<Timestamp> {
    let (version, not_after) = status?;
    version?;
    not_after
}

/// The text exposition of every metric, for `GET /metrics`.
pub fn render(counters: &Counters, snap: &Snapshot<'_>) -> String {
    let mut registry = Registry::default();
    let now = snap.now;

    let policies = Family::<Labels, Gauge>::default();
    let mut by_reason: BTreeMap<String, i64> = BTreeMap::new();
    for p in snap.policies {
        let conditions = p
            .status
            .as_ref()
            .map(|s| s.conditions.as_slice())
            .unwrap_or_default();
        let reason = find(conditions, "Ready").map_or("Pending", |c| c.reason.as_str());
        *by_reason.entry(reason.to_string()).or_default() += 1;
    }
    for (reason, n) in &by_reason {
        policies
            .get_or_create(&label(&[("reason", reason)]))
            .set(*n);
    }
    registry.register(
        "notaio_policies",
        "Sandbox policies by the reason of their Ready condition",
        policies,
    );

    let lint = Family::<Labels, Gauge>::default();
    let failing =
        |conditions: Option<&[Condition]>| conditions.is_some_and(|c| is_false(c, "Valid"));
    let profiles_failing = snap
        .profiles
        .iter()
        .filter(|p| failing(p.status.as_ref().map(|s| s.conditions.as_slice())))
        .count();
    let policies_failing = snap
        .policies
        .iter()
        .filter(|p| failing(p.status.as_ref().map(|s| s.conditions.as_slice())))
        .count();
    let grants_rejected = snap
        .grants
        .iter()
        .filter(|g| {
            g.status
                .as_ref()
                .is_some_and(|s| s.phase == GrantPhase::Rejected)
        })
        .count();
    for (kind, n) in [
        ("SandboxProfile", profiles_failing),
        ("SandboxPolicy", policies_failing),
        ("KnobGrant", grants_rejected),
    ] {
        lint.get_or_create(&label(&[("kind", kind)]))
            .set(i64::try_from(n).unwrap_or(i64::MAX));
    }
    registry.register(
        "notaio_lint_failures",
        "Objects failing lint now: profiles and policies with Valid false, rejected grants",
        lint,
    );

    let relaxations = Family::<Labels, Gauge>::default();
    let age = Family::<Labels, Gauge<f64, std::sync::atomic::AtomicU64>>::default();
    let expires_in = Family::<Labels, Gauge<f64, std::sync::atomic::AtomicU64>>::default();
    let past_expiry: Gauge = Gauge::default();
    for phase in [
        GrantPhase::Pending,
        GrantPhase::Active,
        GrantPhase::Rejected,
        GrantPhase::Expired,
    ] {
        let _ = relaxations.get_or_create(&label(&[("phase", phase_name(phase))]));
    }
    for g in snap.grants {
        let phase = g.status.as_ref().map(|s| s.phase).unwrap_or_default();
        relaxations
            .get_or_create(&label(&[("phase", phase_name(phase))]))
            .inc();
        if phase != GrantPhase::Active {
            continue;
        }
        let ns = g.metadata.namespace.as_deref().unwrap_or_default();
        let name = g.metadata.name.as_deref().unwrap_or_default();
        let key = label(&[("namespace", ns), ("grant", name)]);
        if let Some(created) = g.metadata.creation_timestamp.as_ref().map(|t| t.0) {
            age.get_or_create(&key)
                .set(seconds(now.duration_since(created)));
        }
        expires_in
            .get_or_create(&key)
            .set(seconds(g.spec.expires_at.duration_since(now)));
        if g.spec.expires_at <= now {
            past_expiry.inc();
        }
    }
    registry.register(
        "notaio_relaxations",
        "Knob grants (relaxations) by phase",
        relaxations,
    );
    registry.register(
        "notaio_relaxation_age_seconds",
        "Age of each active relaxation",
        age,
    );
    registry.register(
        "notaio_relaxation_expires_in_seconds",
        "Time until each active relaxation expires",
        expires_in,
    );
    registry.register(
        "notaio_relaxations_past_expiry",
        "Active relaxations whose expiresAt has passed. Must be 0",
        past_expiry,
    );

    let bundle_age = Family::<Labels, Gauge<f64, std::sync::atomic::AtomicU64>>::default();
    let bundle_expires_in = Family::<Labels, Gauge<f64, std::sync::atomic::AtomicU64>>::default();
    for p in snap.policies {
        let Some(status) = &p.status else { continue };
        let (Some(_), Some(not_after)) = (status.bundle_version, status.bundle_not_after) else {
            continue;
        };
        let ns = p.metadata.namespace.as_deref().unwrap_or_default();
        let name = p.metadata.name.as_deref().unwrap_or_default();
        let key = label(&[("namespace", ns), ("policy", name)]);
        bundle_age.get_or_create(&key).set(seconds(
            now.duration_since(not_after - snap.bundle_lifetime),
        ));
        bundle_expires_in
            .get_or_create(&key)
            .set(seconds(not_after.duration_since(now)));
    }
    let lifetime: Gauge = Gauge::default();
    lifetime.set(snap.bundle_lifetime.as_secs());
    registry.register(
        "notaio_bundle_lifetime_seconds",
        "The configured bundle lifetime: alert on time left as a fraction of it (ADR-0018)",
        lifetime,
    );
    registry.register(
        "notaio_bundle_age_seconds",
        "Age of each policy's published bundle",
        bundle_age,
    );
    registry.register(
        "notaio_bundle_expires_in_seconds",
        "Time until each policy's published bundle passes notAfter",
        bundle_expires_in,
    );

    // The audience and trap catalogue bundles expire like a policy's (ADR-0051).
    let audience_expires_in = Family::<Labels, Gauge<f64, std::sync::atomic::AtomicU64>>::default();
    for a in snap.audiences {
        let Some(not_after) = published_not_after(
            a.status
                .as_ref()
                .map(|s| (s.bundle_version, s.bundle_not_after)),
        ) else {
            continue;
        };
        let ns = a.metadata.namespace.as_deref().unwrap_or_default();
        let name = a.metadata.name.as_deref().unwrap_or_default();
        audience_expires_in
            .get_or_create(&label(&[("namespace", ns), ("audience", name)]))
            .set(seconds(not_after.duration_since(now)));
    }
    registry.register(
        "notaio_audience_bundle_expires_in_seconds",
        "Time until each audience's published bundle passes notAfter",
        audience_expires_in,
    );
    let catalogue_expires_in =
        Family::<Labels, Gauge<f64, std::sync::atomic::AtomicU64>>::default();
    for c in snap.trap_catalogues {
        let Some(not_after) = published_not_after(
            c.status
                .as_ref()
                .map(|s| (s.bundle_version, s.bundle_not_after)),
        ) else {
            continue;
        };
        let ns = c.metadata.namespace.as_deref().unwrap_or_default();
        let name = c.metadata.name.as_deref().unwrap_or_default();
        catalogue_expires_in
            .get_or_create(&label(&[("namespace", ns), ("catalogue", name)]))
            .set(seconds(not_after.duration_since(now)));
    }
    registry.register(
        "notaio_trap_catalogue_bundle_expires_in_seconds",
        "Time until the trap catalogue's published bundle passes notAfter",
        catalogue_expires_in,
    );

    registry.register(
        "notaio_leader",
        "1 on the replica holding the leader Lease, 0 on the others",
        counters.leader.clone(),
    );
    registry.register(
        "notaio_audience_catalog_enabled",
        "1 when the platform audience namespace is set and grants are checked against audience definitions, 0 when it is unset",
        counters.audience_catalog_enabled.clone(),
    );
    registry.register(
        "notaio_bundles_published",
        "Bundles signed and published",
        counters.bundles_published.clone(),
    );
    // Every kind is present from the start, so an alert compares a value, not an absence.
    for kind in crate::published::KINDS {
        let _ = counters
            .signing_failures
            .get_or_create(&label(&[("kind", kind)]));
        let _ = counters
            .republished
            .get_or_create(&label(&[("kind", kind)]));
    }
    registry.register(
        "notaio_signing_failures",
        "Signing attempts that failed, so nothing was published, by the kind of the object signed",
        counters.signing_failures.clone(),
    );
    registry.register(
        "notaio_bundles_republished",
        "Published objects found missing or not matching status, and written again",
        counters.republished.clone(),
    );
    for kind in SIGNER_KINDS {
        let _ = counters.signer.get_or_create(&label(&[("kind", kind)]));
    }
    registry.register(
        "notaio_signer_configured",
        "1 for the configured signer kind, 0 for the others; development signs with a seed on disk and is for local experiments only",
        counters.signer.clone(),
    );
    registry.register(
        "notaio_reconcile_errors",
        "Reconciles that returned an error and were retried",
        counters.reconcile_errors.clone(),
    );
    // Every check is present from the start, so "must be 0" is a series, not an absence.
    for check in FAIL_OPEN_CHECKS {
        let _ = counters
            .fail_open
            .get_or_create(&label(&[("check", check)]));
    }
    registry.register(
        "notaio_fail_open",
        "Publications refused because the bundle failed a check the evaluator should have made. Must be 0",
        counters.fail_open.clone(),
    );

    // Every watched kind is present from the start, like the fail-open checks.
    for kind in WATCHED_KINDS {
        let _ = counters
            .undecodable
            .get_or_create(&label(&[("kind", kind)]));
    }
    registry.register(
        "notaio_undecodable_objects",
        "Objects a watch skipped because they do not decode into their kind; each watch and each relist counts again, so alert on an increase",
        counters.undecodable.clone(),
    );
    // Every kind is present from the start, so an alert can compare against a series.
    for kind in crate::published::KINDS {
        let _ = counters
            .version_annotation_ignored
            .get_or_create(&label(&[("kind", kind)]));
    }
    registry.register(
        "notaio_version_annotation_ignored",
        "Version annotations above status that no signed envelope backed, so the version followed status (ADR-0038)",
        counters.version_annotation_ignored.clone(),
    );
    // Both policies are present from the start, at 0 until a check finds them, so "must be 1" is a
    // series, not an absence (ADR-0040).
    for expected in &crate::admission::EXPECTED {
        let _ = counters
            .admission
            .get_or_create(&label(&[("policy", expected.policy)]));
    }
    registry.register(
        "notaio_admission_installed",
        "1 when the admission policy is installed and enforcing, 0 when it is missing, not bound to Deny, \
         does not match every policy kind, or cannot be read. Must be 1",
        counters.admission.clone(),
    );

    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = encode(&mut out, &registry);
    out
}

#[cfg(test)]
#[path = "metrics_tests.rs"]
mod tests;
