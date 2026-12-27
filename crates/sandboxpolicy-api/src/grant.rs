// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use jiff::Timestamp;
use kube::CustomResource;
use sandboxpolicy_types::{KnobId, Role, Step};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Condition;

/// A recorded approval by a role named in the knob register. `reference` points at the reviewed
/// change (a pull request URL, for example), because policy changes only arrive through review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    pub role: Role,
    /// Where the approval was given: an `https://` link to the reviewed change, with a lowercase
    /// host, a path and no `%` escape, under the operator's allowed prefixes when set (lint L048).
    /// notaio checks where it points, not that the review approved it: the approval is the
    /// author's record.
    pub reference: String,
}

/// A time-boxed relaxation of one knob for one policy. Every relaxation has an owner, a reason, an
/// approver and an expiry, so the knob dashboard is a query over this kind.
#[derive(CustomResource, Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "sandbox.firestoned.io",
    version = "v1alpha2",
    kind = "KnobGrant",
    namespaced,
    status = "KnobGrantStatus",
    shortname = "knobgrant",
    printcolumn = r#"{"name":"Policy","type":"string","jsonPath":".spec.policyRef"}"#,
    printcolumn = r#"{"name":"Knob","type":"string","jsonPath":".spec.knob"}"#,
    printcolumn = r#"{"name":"Step","type":"string","jsonPath":".spec.step"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Expires","type":"string","jsonPath":".spec.expiresAt"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct KnobGrantSpec {
    /// SandboxPolicy in the same namespace.
    pub policy_ref: String,
    pub knob: KnobId,
    /// Target step. Must be exactly one step above the profile's step for this knob.
    pub step: Step,
    /// The team or person accountable for the relaxation.
    pub owner: String,
    /// Why it is needed, for whoever reviews the relaxation dashboard.
    pub reason: String,
    /// When it ends. At most 90, 30 or 7 days away for R1, R2 or R3 (lint L012).
    pub expires_at: Timestamp,
    /// One approval from every role the knob register names for this knob (lint L013), at most
    /// 16 (L043).
    #[serde(default)]
    #[schemars(length(max = sandboxpolicy_types::MAX_APPROVALS))]
    pub approvals: Vec<Approval>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub enum GrantPhase {
    #[default]
    Pending,
    Active,
    Rejected,
    Expired,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct KnobGrantStatus {
    #[serde(default)]
    /// `Pending`, `Active`, `Rejected` or `Expired`.
    pub phase: GrantPhase,
    #[serde(default)]
    /// `Applied`: whether the grant is applied, with the findings when it is not.
    pub conditions: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The generation the status was computed from.
    pub observed_generation: Option<i64>,
}
