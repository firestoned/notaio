// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! `evaluate` is the whole decision: given a policy, its profile and its grants at an instant, say
//! what is valid, what the compiled bundle is, and what the status should be.
//!
//! It performs no I/O and reads no clock. The controller supplies `now` and the stored objects.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_api::{
    Condition, ExposedAudience, ExposureCeiling, GrantPhase, KnobGrant, MaxExposure, SandboxPolicy,
    SandboxPolicyStatus, SandboxProfile, SandboxProfileSpec, MAX_INCLUDES,
};
use sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
use sandboxpolicy_bundle::{
    BundleAudience, BundleContent, BundleEgress, BundleError, BundleMeta, BundlePayload,
    BundleTool, IncludeRef, PolicyRef, ProfileRef, Subjects,
};
use sandboxpolicy_types::{Access, AudienceGrant, EndpointRule, KnobId, Step};
use sha2::{Digest, Sha256};

use crate::audience::{lint_definitions_against_ceiling, lint_grants, AudienceCatalog};
use crate::ceilings::Ceilings;
use crate::compose::{compose, ComposeError, EffectivePolicy, Included};
use crate::lint::{self, has_errors, step_of, summarize, Finding};
use crate::registry::REGISTRY;

pub struct EvalInput<'a> {
    pub now: Timestamp,
    pub policy: &'a SandboxPolicy,
    /// `None` when the referenced profile does not exist.
    pub profile: Option<&'a SandboxProfile>,
    /// The policy's approved maximum exposure (ADR-0007). `None` when there is none, which
    /// fails closed (lint L015).
    pub exposure_ceiling: Option<&'a ExposureCeiling>,
    /// Grants visible to the policy. Grants for other policies are ignored.
    pub grants: &'a [KnobGrant],
    /// Highest version ever published for this policy (status, or the published object).
    pub prev_version: Option<u64>,
    pub prev_digest: Option<&'a str>,
    pub prev_conditions: &'a [Condition],
    /// How long a compiled bundle stays valid. This is the upper bound on staleness.
    pub bundle_lifetime: SignedDuration,
    pub ceilings: &'a Ceilings,
    /// Every audience definition, once the platform audience namespace is configured (ADR-0020).
    /// `None` leaves policies as they were before it: no L027, L028 or definition half of L014.
    pub audiences: Option<&'a AudienceCatalog<'a>>,
    /// Policies this one may include (ADR-0023): those it names are picked by name from the ones
    /// in its own namespace, and the rest are ignored. Empty for a policy with no `includes`.
    pub includes: &'a [SandboxPolicy],
    /// The highest ceiling serial accepted for this policy so far (`status.ceilingSerial`,
    /// ADR-0043). A ceiling below it publishes nothing. `None` when nothing was recorded, and
    /// always in `notaio lint`, which has no history.
    pub prev_ceiling_serial: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct GrantResult {
    pub name: String,
    pub phase: GrantPhase,
    pub message: String,
    /// The findings behind a rejection, each with its code (ADR-0006). Empty otherwise.
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct EvalOutput {
    pub status: SandboxPolicyStatus,
    pub grants: Vec<GrantResult>,
    /// Present only when the policy is valid. Never signed here.
    pub bundle: Option<BundlePayload>,
    pub findings: Vec<Finding>,
    pub requeue_after: SignedDuration,
}

/// The `Ready` reason when a policy names an include that does not exist in its namespace
/// (ADR-0023, decision 6).
pub const REASON_INCLUDE_NOT_FOUND: &str = "IncludeNotFound";
/// The `Ready` reason for a valid policy with `publish: false` (ADR-0023, decision 8).
pub const REASON_NOT_PUBLISHED: &str = "NotPublished";

/// The `Ready` reason when the policy's ceiling carries a lower serial than the one recorded for
/// it, or none once one was recorded: an older ceiling has come back (ADR-0043).
pub const REASON_CEILING_SERIAL_BELOW_RECORDED: &str = "CeilingSerialBelowRecorded";

/// The `Ready` reason when no further bundle version can be issued.
pub const REASON_VERSION_EXHAUSTED: &str = "VersionExhausted";
pub(crate) const VERSION_EXHAUSTED: &str =
    "the previous bundle version is at the largest a consumer can read exactly; \
     recreate the object to start a new version series";

/// The version a changed content is signed at: the one after `prev`, or `now` in Unix seconds
/// when that is higher (ADR-0055). `None` when it would pass [`MAX_SAFE_INTEGER`]: beyond it a
/// JSON consumer no longer reads the number exactly, and at `u64::MAX` the next one would wrap to
/// 0, which every consumer's floor refuses as a downgrade. The previous version is never trusted
/// to be small, whoever supplied it.
///
/// The clock is a floor under the series, never the series itself: the result is always above
/// `prev`, so the version still never goes backwards when the clock does. What the clock adds is
/// recovery. A version series that has to start again from older state (a status restored from a
/// backup, a status lost with no published envelope that verifies) moves, at its first content
/// change, above every version issued before it, since each of those was at most the clock of
/// its own time, give or take changes within the same second.
pub(crate) fn next_version(prev: Option<u64>, now: Timestamp) -> Option<u64> {
    let next = prev.unwrap_or(0).checked_add(1)?;
    // A clock before 1970 adds nothing: the series moves by one as it did before.
    let clock = u64::try_from(now.as_second()).unwrap_or(0);
    Some(next.max(clock)).filter(|v| *v <= MAX_SAFE_INTEGER)
}

/// `prev`, when it may be signed again for unchanged content: at most [`MAX_SAFE_INTEGER`], the
/// bound every signed version keeps, not only a bumped one (ADR-0038, decision 7). `None` is
/// refused as `VersionExhausted`, like a next version past the bound.
pub(crate) fn keepable_version(prev: u64) -> Option<u64> {
    (prev <= MAX_SAFE_INTEGER).then_some(prev)
}

/// The version to sign at: `prev` again when the content is `unchanged` and `prev` is keepable,
/// the next one ([`next_version`], at least `now` in Unix seconds) when it changed. `None` when
/// neither may be signed: `VersionExhausted`.
pub(crate) fn version_for(prev: Option<u64>, unchanged: bool, now: Timestamp) -> Option<u64> {
    match prev {
        Some(v) if unchanged => keepable_version(v),
        _ => next_version(prev, now),
    }
}

/// `sha256:<hex>` of a profile spec. Maps are ordered, so the bytes are stable.
pub fn profile_digest(spec: &SandboxProfileSpec) -> String {
    let bytes = serde_json::to_vec(spec).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    format!(
        "sha256:{}",
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// Build a condition, keeping the previous transition time when the status did not change.
pub fn condition(
    prev: &[Condition],
    type_: &str,
    ok: bool,
    reason: &str,
    message: &str,
    now: Timestamp,
    generation: Option<i64>,
) -> Condition {
    let status = if ok { "True" } else { "False" };
    let last_transition_time = prev
        .iter()
        .find(|c| c.type_ == type_ && c.status == status)
        .map(|c| c.last_transition_time)
        .unwrap_or(now);
    Condition {
        type_: type_.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
        last_transition_time,
        observed_generation: generation,
    }
}

/// The instant a grant was issued, for L012 (ADR-0047): its `creationTimestamp`, which the API
/// server sets, and never later than `now`, so a creation time in the future (clock skew, or one
/// written into a file `notaio lint` reads) buys no lifetime. Without one, as in `notaio lint`,
/// `now`.
pub fn grant_issued_at(g: &KnobGrant, now: Timestamp) -> Timestamp {
    g.metadata
        .creation_timestamp
        .as_ref()
        .map_or(now, |t| t.0.min(now))
}

fn full_knobs(effective: &BTreeMap<KnobId, Step>) -> BTreeMap<KnobId, Step> {
    REGISTRY
        .iter()
        .map(|d| (KnobId::new(d.id), step_of(effective, d.id)))
        .collect()
}

/// The rules of the definition `name` resolves to from `ns`, when definitions are configured and
/// it resolves (ADR-0020). An unresolved one is L027's.
fn definition_rules<'c>(
    catalog: Option<&AudienceCatalog<'c>>,
    ns: &str,
    name: &str,
) -> Option<&'c [EndpointRule]> {
    catalog?
        .resolve(ns, name)
        .ok()
        .map(|a| a.spec.definition.rules.as_slice())
}

/// What the compiled content exposes. The methods of a grant with no rules come from its
/// definition, when definitions are configured (ADR-0042).
fn exposure(c: &BundleContent, catalog: Option<&AudienceCatalog<'_>>, ns: &str) -> MaxExposure {
    MaxExposure {
        audiences: c
            .audiences
            .iter()
            .map(|a| ExposedAudience {
                name: a.name.clone(),
                access: a.access,
                ttl_seconds: a.ttl_seconds.unwrap_or(0),
                endpoints: a.endpoints.clone(),
                methods: lint::exposed_methods(&a.rules, definition_rules(catalog, ns, &a.name)),
                read_only: lint::exposed_read_only(
                    &a.rules,
                    definition_rules(catalog, ns, &a.name),
                ),
            })
            .collect(),
        egress_hosts: c.egress.iter().map(|e| e.endpoint.clone()).collect(),
        write_capable: c.audiences.iter().any(|a| a.access == Access::Write),
        tools: c.tools.iter().map(|t| t.name.clone()).collect(),
        lease_max_seconds: c.lease.max_duration_seconds,
    }
}

/// Each entry paired with the include it came from, if any (ADR-0023 decision 7), so the origin
/// survives the sort.
fn with_origins<T>(items: Vec<T>, origins: &[Option<String>]) -> Vec<(T, Option<String>)> {
    items
        .into_iter()
        .enumerate()
        .map(|(i, t)| (t, origins.get(i).cloned().flatten()))
        .collect()
}

fn compile_content(
    policy: &SandboxPolicy,
    profile_name: &str,
    profile_digest: String,
    effective: &BTreeMap<KnobId, Step>,
    composed: &EffectivePolicy,
    ceilings: &Ceilings,
) -> BundleContent {
    let spec = &composed.spec;
    let ttl_default = ceilings.token_ttl(step_of(effective, "K5.1"));
    let audiences: Vec<AudienceGrant> = spec
        .audiences
        .iter()
        .cloned()
        .map(|mut a| {
            a.ttl_seconds = Some(a.ttl_seconds.unwrap_or(ttl_default));
            a.scopes.sort();
            a.endpoints.sort();
            a.rules.sort();
            a
        })
        .collect();
    let mut audiences = with_origins(audiences, &composed.origins.audiences);
    audiences.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    let mut egress = spec.egress.clone();
    for e in &mut egress {
        e.rules.sort();
    }
    let mut egress = with_origins(egress, &composed.origins.egress);
    egress.sort_by(|a, b| a.0.endpoint.cmp(&b.0.endpoint));
    let mut tools = with_origins(spec.tools.clone(), &composed.origins.tools);
    tools.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    let mut groups = spec.subjects.groups.clone();
    groups.sort();
    let subjects = Subjects { groups };
    let includes = composed
        .includes
        .iter()
        .map(|i| IncludeRef {
            name: i.name.clone(),
            uid: i.uid.clone(),
            content_digest: i.content_digest.clone(),
        })
        .collect();

    let k73 = step_of(effective, "K7.3");
    let k43 = step_of(effective, "K4.3");
    BundleContent {
        policy: PolicyRef {
            namespace: policy.metadata.namespace.clone().unwrap_or_default(),
            name: policy.metadata.name.clone().unwrap_or_default(),
            uid: policy.metadata.uid.clone().unwrap_or_default(),
        },
        profile: ProfileRef {
            name: profile_name.to_string(),
            digest: profile_digest,
        },
        knobs: full_knobs(effective),
        audiences: audiences
            .into_iter()
            .map(|(grant, from)| BundleAudience { grant, from })
            .collect(),
        egress: egress
            .into_iter()
            .map(|(rule, from)| BundleEgress { rule, from })
            .collect(),
        tools: tools
            .into_iter()
            .map(|(tool, from)| BundleTool { tool, from })
            .collect(),
        lease: spec
            .lease
            .clone()
            .unwrap_or_else(|| ceilings.lease_limit(k73)),
        budgets: spec
            .budgets
            .clone()
            .unwrap_or_else(|| ceilings.default_budgets(k73, k43)),
        // ADR-0026 decision 1. `resources` (ADR-0019) and `sources` (ADR-0016) are not built.
        subjects,
        includes,
        resources: None,
        sources: None,
    }
}

pub fn evaluate(input: &EvalInput<'_>) -> EvalOutput {
    let now = input.now;
    let generation = input.policy.metadata.generation;
    let policy_name = input.policy.metadata.name.clone().unwrap_or_default();
    let cond = |t: &str, ok: bool, reason: &str, msg: &str| {
        condition(input.prev_conditions, t, ok, reason, msg, now, generation)
    };

    let mut status = SandboxPolicyStatus {
        observed_generation: generation,
        bundle_version: input.prev_version,
        bundle_digest: input.prev_digest.map(str::to_string),
        ceiling_serial: input.prev_ceiling_serial,
        ..Default::default()
    };
    let retry = SignedDuration::from_secs(60);

    let mut my_grants: Vec<&KnobGrant> = input
        .grants
        .iter()
        .filter(|g| g.spec.policy_ref == policy_name)
        .collect();
    my_grants.sort_by_key(|g| g.metadata.name.clone().unwrap_or_default());
    let grant_name = |g: &KnobGrant| g.metadata.name.clone().unwrap_or_default();

    // 1. The profile must exist and be valid.
    let Some(profile) = input.profile else {
        status.conditions = vec![
            cond(
                "ProfileResolved",
                false,
                "ProfileNotFound",
                "the referenced SandboxProfile does not exist",
            ),
            cond(
                "Ready",
                false,
                "ProfileNotFound",
                "no bundle can be compiled",
            ),
        ];
        let grants = my_grants
            .iter()
            .map(|g| GrantResult {
                name: grant_name(g),
                phase: GrantPhase::Pending,
                message: "waiting for the profile".to_string(),
                findings: vec![],
            })
            .collect();
        return EvalOutput {
            status,
            grants,
            bundle: None,
            findings: vec![],
            requeue_after: retry,
        };
    };
    let scope = profile.spec.data_scope;
    let profile_findings = lint::lint_knobs(scope, &profile.spec.knobs);
    if has_errors(&profile_findings) {
        let msg = summarize(&profile_findings);
        status.conditions = vec![
            cond("ProfileResolved", false, "InvalidProfile", &msg),
            cond(
                "Ready",
                false,
                "InvalidProfile",
                "no bundle can be compiled",
            ),
        ];
        let grants = my_grants
            .iter()
            .map(|g| GrantResult {
                name: grant_name(g),
                phase: GrantPhase::Pending,
                message: "waiting for a valid profile".to_string(),
                findings: vec![],
            })
            .collect();
        return EvalOutput {
            status,
            grants,
            bundle: None,
            findings: profile_findings,
            requeue_after: retry,
        };
    }
    let p_digest = profile_digest(&profile.spec);
    status.profile_digest = Some(p_digest.clone());

    // 2. Grants, in name order so the result is deterministic.
    let mut effective = profile.spec.knobs.clone();
    let mut granted: BTreeMap<KnobId, String> = BTreeMap::new();
    let mut grants = Vec::new();
    let mut active = Vec::new();
    let mut earliest: Option<Timestamp> = None;
    for g in my_grants {
        let name = grant_name(g);
        if g.spec.expires_at <= now {
            grants.push(GrantResult {
                name,
                phase: GrantPhase::Expired,
                message: format!("expired at {}", g.spec.expires_at),
                findings: vec![],
            });
            continue;
        }
        let mut f = lint::lint_grant(&profile.spec.knobs, &g.spec, grant_issued_at(g, now));
        // Every approval cites a review, under the operator's prefixes when set (ADR-0056, L048).
        f.extend(lint::lint_approval_references(
            &g.spec.approvals,
            &input.ceilings.approval_reference_prefixes,
        ));
        if let Some(other) = granted.get(&g.spec.knob) {
            f.push(Finding {
                code: "L011",
                severity: lint::Severity::Error,
                path: "knob".into(),
                message: format!("already relaxed by grant {other}"),
            });
        }
        let mut trial = effective.clone();
        if !has_errors(&f) {
            trial.insert(g.spec.knob.clone(), g.spec.step);
            f.extend(lint::lint_knobs(scope, &trial));
        }
        if has_errors(&f) {
            grants.push(GrantResult {
                name,
                phase: GrantPhase::Rejected,
                message: summarize(&f),
                findings: f,
            });
            continue;
        }
        effective = trial;
        granted.insert(g.spec.knob.clone(), name.clone());
        earliest = Some(earliest.map_or(g.spec.expires_at, |e| e.min(g.spec.expires_at)));
        active.push(name.clone());
        grants.push(GrantResult {
            name,
            phase: GrantPhase::Active,
            message: "applied".into(),
            findings: vec![],
        });
    }
    status.active_grants = active;
    status.next_grant_expiry = earliest;

    let policy_ns = input
        .policy
        .metadata
        .namespace
        .as_deref()
        .unwrap_or_default();
    let mut requeue = input.bundle_lifetime / 2;
    if let Some(e) = earliest {
        requeue = requeue.min(e.duration_since(now) + SignedDuration::from_secs(1));
    }
    let requeue = requeue.max(SignedDuration::from_secs(10));

    // 3. Includes (ADR-0023): the composite's own spec with its includes' audiences, egress
    // entries and tools added. Everything after this runs on the effective spec.
    //
    // First, every list of the policy and of each include it names within its bound (L043,
    // ADR-0039), before anything compares one list with another. Each policy is checked as
    // written: the effective spec merges up to five policies' lists.
    let mut bound_findings = lint::lint_policy_bounds(&input.policy.spec);
    // More includes than allowed are L032's, found by `compose`; the first ones are checked here.
    for inc in input.policy.spec.includes.iter().take(MAX_INCLUDES) {
        let Some(p) = input.includes.iter().find(|p| {
            p.metadata.name.as_deref() == Some(inc.name.as_str())
                && p.metadata.namespace.as_deref().unwrap_or_default() == policy_ns
        }) else {
            continue;
        };
        bound_findings.extend(lint::lint_policy_bounds(&p.spec).into_iter().map(|mut f| {
            f.path = format!("includes[{}].{}", inc.name, f.path);
            f
        }));
    }
    if has_errors(&bound_findings) {
        let msg = summarize(&bound_findings);
        status.conditions = vec![
            cond("ProfileResolved", true, "Resolved", "profile is valid"),
            cond("Valid", false, "InvalidPolicy", &msg),
            cond(
                "Ready",
                false,
                "InvalidPolicy",
                "no bundle compiled for this generation",
            ),
        ];
        return EvalOutput {
            status,
            grants,
            bundle: None,
            findings: bound_findings,
            requeue_after: requeue,
        };
    }
    let candidates: Vec<Included<'_>> = input
        .includes
        .iter()
        .filter(|p| p.metadata.namespace.as_deref().unwrap_or_default() == policy_ns)
        .filter_map(|p| {
            Some(Included {
                name: p.metadata.name.as_deref()?,
                uid: p.metadata.uid.as_deref().unwrap_or_default(),
                spec: &p.spec,
            })
        })
        .collect();
    let composed = match compose(&input.policy.spec, &candidates) {
        Ok(c) => c,
        Err(ComposeError::Missing(names)) => {
            status.conditions = vec![
                cond("ProfileResolved", true, "Resolved", "profile is valid"),
                cond(
                    "Ready",
                    false,
                    REASON_INCLUDE_NOT_FOUND,
                    &format!(
                        "no policy named {} in this namespace to include; no bundle compiled",
                        names.join(", ")
                    ),
                ),
            ];
            return EvalOutput {
                status,
                grants,
                bundle: None,
                findings: vec![],
                // Until the controller watches includes (roadmap 04 phase 3), look again soon, as
                // for a missing profile.
                requeue_after: retry,
            };
        }
        Err(ComposeError::Invalid(findings)) => {
            let msg = summarize(&findings);
            status.conditions = vec![
                cond("ProfileResolved", true, "Resolved", "profile is valid"),
                cond("Valid", false, "InvalidPolicy", &msg),
                cond(
                    "Ready",
                    false,
                    "InvalidPolicy",
                    "no bundle compiled for this generation",
                ),
            ];
            return EvalOutput {
                status,
                grants,
                bundle: None,
                findings,
                requeue_after: requeue,
            };
        }
        Err(ComposeError::NotCanonical(e)) => {
            let conditions = vec![
                cond("ProfileResolved", true, "Resolved", "profile is valid"),
                cond("Ready", false, "NotCanonical", &e.to_string()),
            ];
            return not_canonical(status, grants, vec![], requeue, conditions);
        }
    };
    status.includes = composed.includes.clone();
    let spec = &composed.spec;

    // 4. The policy itself, against the effective knobs, and its grants against the audiences'
    // definitions (ADR-0020), with the token lifetime the bundle would carry.
    let uncounted = input
        .audiences
        .map(|catalog| catalog.pull_only_registries(policy_ns, &spec.audiences))
        .unwrap_or_default();
    let mut findings = lint::lint_policy(&effective, spec, input.ceilings, &uncounted);
    if let Some(catalog) = input.audiences {
        let ttl_default = input.ceilings.token_ttl(step_of(&effective, "K5.1"));
        let compiled: Vec<AudienceGrant> = spec
            .audiences
            .iter()
            .cloned()
            .map(|mut a| {
                a.ttl_seconds = Some(a.ttl_seconds.unwrap_or(ttl_default));
                a
            })
            .collect();
        findings.extend(lint_grants(&compiled, policy_ns, catalog));
    }
    // L044 (ADR-0042): `Read` is GET and HEAD, an empty `rules` read through the definition. An
    // unresolved definition is L027's, not repeated here.
    for (i, g) in spec.audiences.iter().enumerate() {
        let def = match input.audiences {
            None => None,
            Some(catalog) => match catalog.resolve(policy_ns, &g.name) {
                Ok(a) => Some(a.spec.definition.rules.as_slice()),
                Err(_) => continue,
            },
        };
        findings.extend(lint::lint_read_access(&format!("audiences[{i}]"), g, def));
    }
    composed.attribute(&mut findings);
    if has_errors(&findings) {
        let msg = summarize(&findings);
        status.conditions = vec![
            cond("ProfileResolved", true, "Resolved", "profile is valid"),
            cond("Valid", false, "InvalidPolicy", &msg),
            cond(
                "Ready",
                false,
                "InvalidPolicy",
                "no bundle compiled for this generation",
            ),
        ];
        return EvalOutput {
            status,
            grants,
            bundle: None,
            findings,
            requeue_after: requeue,
        };
    }

    // No error past this point: `Valid` is true, and names the warnings, if any.
    let valid_msg = lint::valid_message("policy", &findings);

    // 5. Compile. The version moves only when the content moves.
    let content = compile_content(
        input.policy,
        profile
            .metadata
            .name
            .as_deref()
            .unwrap_or(&input.policy.spec.profile_ref),
        p_digest,
        &effective,
        &composed,
        input.ceilings,
    );
    // RFC 8785 has no exact form for floats or integers beyond 2^53 - 1 (ADR-0005). Content
    // without a canonical form is never published: no bundle, and Ready says why.
    // The approved ceiling (ADR-0007). Compared on the compiled content, so active grants count.
    // A policy it does not cover publishes nothing new; its exposure is still reported, so the
    // approvers can see what they are being asked to approve.
    let exposed = exposure(&content, input.audiences, policy_ns);
    // A policy that exists only to be included is checked, never compiled into a bundle, and so
    // needs no ceiling (ADR-0023, decision 8).
    if !spec.publish {
        status.max_exposure = Some(exposed);
        status.conditions = vec![
            cond("ProfileResolved", true, "Resolved", "profile is valid"),
            cond("Valid", true, "Valid", &valid_msg),
            cond(
                "Ready",
                true,
                REASON_NOT_PUBLISHED,
                "publish is false: checked, never signed, for other policies to include",
            ),
        ];
        return EvalOutput {
            status,
            grants,
            bundle: None,
            findings,
            requeue_after: requeue,
        };
    }
    // The ceiling's serial first (ADR-0043): one below the record is an older ceiling come back,
    // and nothing it says is compared. A serial that is not one is L045, refused with the gate.
    let mut gate = Vec::new();
    if let Some(c) = input.exposure_ceiling {
        match lint::ceiling_serial(c) {
            Err(f) => gate.push(f),
            Ok(serial) => {
                let regressed = input
                    .prev_ceiling_serial
                    .is_some_and(|recorded| serial.is_none_or(|s| s < recorded));
                if regressed {
                    let msg = format!(
                        "the ExposureCeiling's serial ({}) is below the highest accepted for this policy ({}): an older ceiling was applied; publish one with a serial at least as high",
                        serial.map_or_else(|| "none".to_string(), |s| s.to_string()),
                        input.prev_ceiling_serial.unwrap_or_default(),
                    );
                    status.max_exposure = Some(exposed);
                    status.conditions = vec![
                        cond("ProfileResolved", true, "Resolved", "profile is valid"),
                        cond("Valid", true, "Valid", &valid_msg),
                        cond("Ready", false, REASON_CEILING_SERIAL_BELOW_RECORDED, &msg),
                    ];
                    return EvalOutput {
                        status,
                        grants,
                        bundle: None,
                        findings,
                        requeue_after: requeue,
                    };
                }
                status.ceiling_serial = status.ceiling_serial.max(serial);
            }
        }
    }
    gate.extend(lint::lint_exposure(
        &exposed,
        input.exposure_ceiling.map(|c| &c.spec),
        profile.spec.data_scope,
    ));
    // The ceiling's approvals cite reviews too (ADR-0056, L048).
    if let Some(c) = input.exposure_ceiling {
        gate.extend(lint::lint_approval_references(
            &c.spec.approvals,
            &input.ceilings.approval_reference_prefixes,
        ));
    }
    // The profile is part of what the ceiling approves (ADR-0048, L046).
    gate.extend(lint::lint_ceiling_profile(
        input.exposure_ceiling.map(|c| &c.spec),
        &content.profile.name,
        profile.spec.data_scope,
    ));
    // A definition opens nothing on its own: its endpoints and lifetime need the ceiling too.
    if let Some(catalog) = input.audiences {
        gate.extend(lint_definitions_against_ceiling(
            content.audiences.iter().map(|a| &a.grant),
            policy_ns,
            catalog,
            input.exposure_ceiling.map(|c| &c.spec),
        ));
    }
    if has_errors(&gate) {
        let reason = if input.exposure_ceiling.is_none() {
            "NoApprovedCeiling"
        } else if gate
            .iter()
            .any(|f| matches!(f.code, "L016" | "L045" | "L048"))
        {
            "CeilingNotApproved"
        } else {
            "ExposureAboveCeiling"
        };
        let msg = summarize(&gate);
        status.max_exposure = Some(exposed);
        status.conditions = vec![
            cond("ProfileResolved", true, "Resolved", "profile is valid"),
            cond("Valid", true, "Valid", &valid_msg),
            cond("Ready", false, reason, &msg),
        ];
        findings.extend(gate);
        return EvalOutput {
            status,
            grants,
            bundle: None,
            findings,
            requeue_after: requeue,
        };
    }
    // The gate's warnings (L046 with no profiles listed) publish, and are named like the policy's.
    findings.extend(gate);
    let valid_msg = lint::valid_message("policy", &findings);

    let refused = |e: &BundleError| {
        vec![
            cond("ProfileResolved", true, "Resolved", "profile is valid"),
            cond("Valid", true, "Valid", &valid_msg),
            cond("Ready", false, "NotCanonical", &e.to_string()),
        ]
    };
    let digest = match content.digest() {
        Ok(d) => d,
        Err(e) => return not_canonical(status, grants, findings, requeue, refused(&e)),
    };
    let unchanged = input.prev_digest == Some(digest.as_str());
    let version = match version_for(input.prev_version, unchanged, now) {
        Some(v) => v,
        None => {
            // Fail closed: nothing is published, and status keeps the last version and
            // digest, which are what consumers hold.
            status.max_exposure = Some(exposed);
            status.conditions = vec![
                cond("ProfileResolved", true, "Resolved", "profile is valid"),
                cond("Valid", true, "Valid", &valid_msg),
                cond("Ready", false, REASON_VERSION_EXHAUSTED, VERSION_EXHAUSTED),
            ];
            return EvalOutput {
                status,
                grants,
                bundle: None,
                findings,
                requeue_after: requeue,
            };
        }
    };
    let mut not_after = now + input.bundle_lifetime;
    if let Some(e) = earliest {
        not_after = not_after.min(e);
    }
    status.bundle_version = Some(version);
    status.bundle_digest = Some(digest);
    status.bundle_not_after = Some(not_after);
    status.max_exposure = Some(exposed);
    status.conditions = vec![
        cond("ProfileResolved", true, "Resolved", "profile is valid"),
        cond("Valid", true, "Valid", &valid_msg),
        cond(
            "Ready",
            true,
            "Compiled",
            "bundle compiled, awaiting signature and publication",
        ),
    ];
    let meta = BundleMeta {
        version,
        issued_at: now,
        not_after,
    };
    let bundle = match BundlePayload::new(meta, content) {
        Ok(b) => b,
        Err(e) => return not_canonical(status, grants, findings, requeue, refused(&e)),
    };
    EvalOutput {
        status,
        grants,
        bundle: Some(bundle),
        findings,
        requeue_after: requeue,
    }
}

/// The fail-closed result for compiled content that has no RFC 8785 canonical form (ADR-0005):
/// no bundle, no digest or version, and the given conditions (`Ready=False`, `NotCanonical`).
fn not_canonical(
    mut status: SandboxPolicyStatus,
    grants: Vec<GrantResult>,
    findings: Vec<Finding>,
    requeue: SignedDuration,
    conditions: Vec<Condition>,
) -> EvalOutput {
    status.bundle_version = None;
    status.bundle_digest = None;
    status.bundle_not_after = None;
    status.max_exposure = None;
    status.conditions = conditions;
    EvalOutput {
        status,
        grants,
        bundle: None,
        findings,
        requeue_after: requeue,
    }
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
mod evaluate_tests;
