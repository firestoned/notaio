// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The fail-open guard (ADR-0010, decision 4).
//!
//! Before a bundle is signed, the controller checks it again, independently of the evaluator in
//! `sandboxpolicy-core`. Each check is something the evaluator already guarantees, so in a correct
//! build none of them ever fails. If one does, nothing is published and
//! `notaio_fail_open_total{check}` counts it.

use jiff::Timestamp;
use sandboxpolicy_api::ExposureCeilingSpec;
use sandboxpolicy_bundle::BundleContent;
use sandboxpolicy_core::lint::{is_read_rule, Finding, Severity};
use sandboxpolicy_types::{Access, DataScope};

/// What a policy bundle is checked against its ceiling with (ADR-0010 decision 4, amended by
/// ADR-0048): the compiled content, read again here rather than the evaluator's `maxExposure`.
pub struct Coverage<'a> {
    pub content: &'a BundleContent,
    pub ceiling: &'a ExposureCeilingSpec,
    /// The data scope of the profile the content was compiled from.
    pub profile_scope: DataScope,
}

/// What the guard needs to know about an evaluation that produced a bundle.
pub struct Evaluated<'a> {
    /// The bundle's `meta.notAfter`.
    pub not_after: Timestamp,
    /// Whether an `ExposureCeiling` for the policy existed (ADR-0007).
    pub has_ceiling: bool,
    /// The content and the ceiling, for a policy bundle with a ceiling. `None` for an audience or
    /// a trap catalogue, which have no ceiling of their own, and for a policy without one, which
    /// `no-ceiling` refuses.
    pub coverage: Option<Coverage<'a>>,
    pub findings: &'a [Finding],
    /// The expiry of every grant the bundle applies, by grant name.
    pub active_grant_expiries: &'a [(String, Timestamp)],
    /// The groups the bundle signs, `subjects.groups` (ADR-0024, ADR-0026 decision 7).
    pub signed_groups: &'a [String],
    /// The policy's own `subjects.groups`, read from the object, not from the evaluator. A
    /// composite's are its own (ADR-0023 decision 2).
    pub policy_groups: &'a [String],
}

/// The checks `e` fails, by their stable names in `crate::metrics::FAIL_OPEN_CHECKS`. Empty means
/// the bundle may be signed.
pub fn check(e: &Evaluated<'_>, now: Timestamp) -> Vec<&'static str> {
    let mut failed = Vec::new();
    if !e.has_ceiling {
        failed.push("no-ceiling");
    }
    if e.findings.iter().any(|f| f.severity == Severity::Error) {
        failed.push("error-findings");
    }
    if e.active_grant_expiries.iter().any(|(_, t)| *t <= now) {
        failed.push("expired-relaxation");
    }
    if e.not_after <= now {
        failed.push("already-expired");
    }
    let mut want = e.policy_groups.to_vec();
    want.sort();
    if e.signed_groups != want.as_slice() {
        failed.push("subjects-mismatch");
    }
    // A bundle never outlives a relaxation it applies (`notAfter` clamped to the earliest expiry).
    // A lapsed one fails this too: `notAfter` was clamped to its expiry, and is past it now.
    if e.active_grant_expiries
        .iter()
        .any(|(_, t)| e.not_after > *t)
    {
        failed.push("grant-clamp");
    }
    if e.coverage.as_ref().is_some_and(|c| !covered(c)) {
        failed.push("ceiling-coverage");
    }
    failed
}

/// `Read` below `Write`.
fn access_rank(a: Access) -> u8 {
    match a {
        Access::Read => 0,
        Access::Write => 1,
    }
}

/// Whether the ceiling covers the compiled content, recomputed from the content alone: a Security
/// approval with a reference (ADR-0056); the profile listed, or with none listed not `LabOnly` (ADR-0048); every audience in
/// the ceiling with no more access, no longer a token and only approved endpoints, classified
/// `LabOnly` under a `LabOnly` profile, and carrying only read rules under an approved `Read`;
/// every egress host and tool approved; the lease no longer. What needs an audience's definition
/// (the definition half of L014, an empty `rules` under `Read`) stays the evaluator's.
fn covered(c: &Coverage<'_>) -> bool {
    let ceiling = c.ceiling;
    let content = c.content;
    if !ceiling
        .approvals
        .iter()
        .any(|a| a.role == sandboxpolicy_types::Role::Security && !a.reference.trim().is_empty())
    {
        return false;
    }
    let profile_ok = if ceiling.profiles.is_empty() {
        c.profile_scope != DataScope::LabOnly
    } else {
        ceiling.profiles.contains(&content.profile.name)
    };
    if !profile_ok {
        return false;
    }
    let audiences_ok = content.audiences.iter().all(|a| {
        let grant = &a.grant;
        let Some(approved) = ceiling.audiences.iter().find(|x| x.name == grant.name) else {
            return false;
        };
        let lab_ok = c.profile_scope != DataScope::LabOnly
            || approved.data_scope == Some(DataScope::LabOnly);
        let read_ok = approved.access != Access::Read || grant.rules.iter().all(is_read_rule);
        access_rank(grant.access) <= access_rank(approved.access)
            && grant.ttl_seconds.unwrap_or(0) <= approved.max_ttl_seconds
            && grant
                .endpoints
                .iter()
                .all(|e| approved.endpoints.contains(e))
            && lab_ok
            && read_ok
    });
    audiences_ok
        && content
            .egress
            .iter()
            .all(|e| ceiling.egress_hosts.contains(&e.rule.endpoint))
        && content
            .tools
            .iter()
            .all(|t| ceiling.tools.contains(&t.tool.name))
        && content.lease.max_duration_seconds <= ceiling.max_lease_seconds
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
