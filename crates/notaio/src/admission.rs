// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Whether the admission policies of `deploy/admission/gitops-only.yaml` are installed and
//! enforcing (ADR-0040). A report, never a gate: notaio reads the two ValidatingAdmissionPolicies
//! and their bindings by name, logs a warning for what is missing, and sets
//! `notaio_admission_installed{policy}`. It does not stop signing when they are absent.
//!
//! The judgement is a pure function of the objects read ([`assess`]); [`check`] reads them and
//! [`run`] repeats the check for the life of the process.

use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::admissionregistration::v1::{
    NamedRuleWithOperations, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::{Api, Client};

use crate::metrics::Counters;

/// The API group of every policy kind.
pub const GROUP: &str = "sandbox.firestoned.io";

/// The policy that admits changes to the policy kinds from the GitOps identity alone (T8.2).
pub const GITOPS_ONLY: &str = "sandbox-policy-gitops-only";

/// The policy that admits status writes from notaio alone (ADR-0021).
pub const STATUS_NOTAIO_ONLY: &str = "sandbox-status-notaio-only";

/// How often the check runs again after startup. A policy deleted while notaio runs shows on the
/// gauge within this long; the reads are two `get`s per policy, so the cost is nothing.
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(300);

/// The binding action that refuses a request. `Warn` and `Audit` alone let it through.
const DENY: &str = "Deny";

/// The wildcard admission accepts in a rule's groups, resources and operations.
const ANY: &str = "*";

/// What one shipped policy must match to be the policy notaio ships.
pub struct Expected {
    /// The policy's name, which its binding shares in the shipped manifest.
    pub policy: &'static str,
    /// Every resource (or `resource/status`) of [`GROUP`] it must match.
    pub resources: &'static [&'static str],
    /// Every operation it must match on each of them.
    pub operations: &'static [&'static str],
}

/// The two policies `deploy/admission/gitops-only.yaml` ships. A kind added to the CRDs is added
/// here and there together; `crates/notaio/tests/manifests.rs` fails until both list it.
pub const EXPECTED: [Expected; 2] = [
    Expected {
        policy: GITOPS_ONLY,
        resources: &[
            "sandboxprofiles",
            "sandboxpolicies",
            "knobgrants",
            "exposureceilings",
            "sandboxaudiences",
            "sandboxtrapcatalogues",
        ],
        operations: &["CREATE", "UPDATE", "DELETE"],
    },
    Expected {
        policy: STATUS_NOTAIO_ONLY,
        // ExposureCeiling has no status subresource.
        resources: &[
            "sandboxprofiles/status",
            "sandboxpolicies/status",
            "knobgrants/status",
            "sandboxaudiences/status",
            "sandboxtrapcatalogues/status",
        ],
        operations: &["UPDATE"],
    },
];

/// Why a policy does not count as installed and enforcing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// No ValidatingAdmissionPolicy of that name.
    PolicyMissing,
    /// No ValidatingAdmissionPolicyBinding of that name.
    BindingMissing,
    /// The binding binds another policy.
    BindingNamesOtherPolicy(String),
    /// The binding's actions do not include `Deny`: a request is reported, not refused.
    BindingDoesNotDeny,
    /// The binding selects namespaces or objects, so it applies to part of the cluster only.
    BindingNarrowed,
    /// The policy carries match conditions, which can leave requests out.
    PolicyHasMatchConditions,
    /// The policy does not match this resource and operation, or excludes it.
    NotMatched {
        resource: &'static str,
        operation: &'static str,
    },
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finding::PolicyMissing => write!(f, "the ValidatingAdmissionPolicy is not installed"),
            Finding::BindingMissing => {
                write!(f, "the ValidatingAdmissionPolicyBinding is not installed")
            }
            Finding::BindingNamesOtherPolicy(p) => write!(f, "the binding binds policy {p:?}"),
            Finding::BindingDoesNotDeny => write!(f, "the binding's actions do not include Deny"),
            Finding::BindingNarrowed => {
                write!(f, "the binding selects namespaces or objects")
            }
            Finding::PolicyHasMatchConditions => write!(f, "the policy has match conditions"),
            Finding::NotMatched {
                resource,
                operation,
            } => write!(f, "the policy does not match {operation} of {resource}"),
        }
    }
}

fn has(list: Option<&Vec<String>>, value: &str) -> bool {
    list.is_some_and(|l| l.iter().any(|v| v == value || v == ANY))
}

/// Whether `rule` covers `operation` of `resource` in [`GROUP`], for every object of it. A rule
/// narrowed to some object names covers none of them for this purpose.
fn covers(rule: &NamedRuleWithOperations, resource: &str, operation: &str) -> bool {
    let resource_match = match resource.split_once('/') {
        Some((_, sub)) => {
            has(rule.resources.as_ref(), resource)
                || has(rule.resources.as_ref(), &format!("{ANY}/{sub}"))
        }
        None => has(rule.resources.as_ref(), resource),
    };
    has(rule.api_groups.as_ref(), GROUP)
        && has(rule.api_versions.as_ref(), ANY)
        && has(rule.operations.as_ref(), operation)
        && resource_match
        && rule.resource_names.as_ref().is_none_or(Vec::is_empty)
}

fn selects(selector: Option<&LabelSelector>) -> bool {
    selector.is_some_and(|s| {
        s.match_labels.as_ref().is_some_and(|m| !m.is_empty())
            || s.match_expressions.as_ref().is_some_and(|e| !e.is_empty())
    })
}

/// What keeps `expected` from being installed and enforcing, given the policy and binding read
/// under its name. Empty means installed. Pure: the reads happen in [`check`].
pub fn assess(
    expected: &Expected,
    policy: Option<&ValidatingAdmissionPolicy>,
    binding: Option<&ValidatingAdmissionPolicyBinding>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    match binding.map(|b| &b.spec) {
        None => findings.push(Finding::BindingMissing),
        Some(spec) => {
            if spec.policy_name != expected.policy {
                findings.push(Finding::BindingNamesOtherPolicy(spec.policy_name.clone()));
            }
            if !spec.validation_actions.iter().any(|a| a == DENY) {
                findings.push(Finding::BindingDoesNotDeny);
            }
            let m = spec.match_resources.as_ref();
            if selects(m.and_then(|m| m.namespace_selector.as_ref()))
                || selects(m.and_then(|m| m.object_selector.as_ref()))
            {
                findings.push(Finding::BindingNarrowed);
            }
        }
    }
    let Some(spec) = policy.and_then(|p| p.spec.as_ref()) else {
        findings.push(Finding::PolicyMissing);
        return findings;
    };
    if spec
        .match_conditions
        .as_ref()
        .is_some_and(|c| !c.is_empty())
    {
        findings.push(Finding::PolicyHasMatchConditions);
    }
    let constraints = spec.match_constraints.as_ref();
    let rules = constraints
        .and_then(|c| c.resource_rules.as_deref())
        .unwrap_or_default();
    let excluded = constraints
        .and_then(|c| c.exclude_resource_rules.as_deref())
        .unwrap_or_default();
    for resource in expected.resources {
        for operation in expected.operations {
            let matched = rules.iter().any(|r| covers(r, resource, operation));
            let dropped = excluded.iter().any(|r| covers(r, resource, operation));
            if !matched || dropped {
                findings.push(Finding::NotMatched {
                    resource,
                    operation,
                });
            }
        }
    }
    findings
}

/// The result of one check of one policy: its findings, or the error that kept notaio from
/// reading it. An unreadable policy counts as not installed.
pub type Outcome = Result<Vec<Finding>, kube::Error>;

/// Read each shipped policy and its binding by name, and [`assess`] them. Two `get`s per policy,
/// the only access notaio has to admission objects (ADR-0040).
pub async fn check(client: &Client) -> Vec<(&'static str, Outcome)> {
    let policies: Api<ValidatingAdmissionPolicy> = Api::all(client.clone());
    let bindings: Api<ValidatingAdmissionPolicyBinding> = Api::all(client.clone());
    let mut out = Vec::with_capacity(EXPECTED.len());
    for expected in &EXPECTED {
        let outcome = match (
            policies.get_opt(expected.policy).await,
            bindings.get_opt(expected.policy).await,
        ) {
            (Ok(p), Ok(b)) => Ok(assess(expected, p.as_ref(), b.as_ref())),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        out.push((expected.policy, outcome));
    }
    out
}

/// Set the gauge for each outcome, and log: a warning for each policy not installed, every time it
/// is checked and found so, and an `info` line when one becomes installed. `last` holds what the
/// previous check found, so an installed policy is announced once, not every interval.
pub fn report(
    counters: &Counters,
    outcomes: &[(&'static str, Outcome)],
    last: &mut BTreeMap<&'static str, bool>,
) {
    for (policy, outcome) in outcomes {
        let installed = matches!(outcome, Ok(f) if f.is_empty());
        counters.set_admission_installed(policy, installed);
        let was = last.insert(policy, installed);
        match outcome {
            Ok(f) if f.is_empty() => {
                if was != Some(true) {
                    tracing::info!(policy, "admission policy installed and enforcing");
                }
            }
            Ok(findings) => {
                let findings: Vec<String> = findings.iter().map(ToString::to_string).collect();
                tracing::warn!(
                    policy,
                    findings = ?findings,
                    "admission policy not installed or not enforcing: install deploy/admission/gitops-only.yaml \
                     (the release's admission manifest); signing continues"
                );
            }
            Err(e) => tracing::warn!(
                policy,
                error = %e,
                "could not read the admission policy: reported as not installed; signing continues"
            ),
        }
    }
}

/// Check at startup, then every [`RECHECK_INTERVAL`], for the life of the process. Never returns
/// and never fails the controller.
pub async fn run(client: Client, counters: Counters) {
    let mut last = BTreeMap::new();
    let mut interval = tokio::time::interval(RECHECK_INTERVAL);
    loop {
        interval.tick().await;
        let outcomes = check(&client).await;
        report(&counters, &outcomes, &mut last);
    }
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
