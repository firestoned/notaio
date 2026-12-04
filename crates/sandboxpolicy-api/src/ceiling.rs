// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use kube::CustomResource;
use sandboxpolicy_types::{Access, AudienceTraps, DataScope};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Approval;

/// One audience a policy may expose, with the most access and the longest token it may have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CeilingAudience {
    /// The audience.
    pub name: String,
    /// `Write` allows `Read`.
    pub access: Access,
    /// The longest token lifetime, in seconds.
    pub max_ttl_seconds: u32,
    /// The endpoints, `host:port`, at which the audience may be reached (ADR-0013).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// What data the audience serves (ADR-0017): `LabOnly` lets a policy on a `LabOnly` profile
    /// expose it (lint L020). Unset means `Internal`: calling an audience lab is a claim Security
    /// makes on purpose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_scope: Option<DataScope>,
    /// Security's approval of the audience's tripwire mark (ADR-0029): `body: skip` lets a policy
    /// grant the audience when its definition skips body checks (lint L014). Unset means `match`:
    /// no skip is approved.
    #[serde(default, skip_serializing_if = "AudienceTraps::is_default")]
    pub traps: AudienceTraps,
}

/// The approved maximum exposure of the SandboxPolicy with the same name and namespace
/// (ADR-0007). A policy whose computed `status.maxExposure` this does not cover publishes no
/// bundle, and neither does a policy without one. Changes only through review and GitOps, like
/// the other kinds; the controller reads it and never writes it.
#[derive(CustomResource, Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "sandbox.firestoned.io",
    version = "v1alpha2",
    kind = "ExposureCeiling",
    namespaced,
    shortname = "exposureceiling",
    printcolumn = r#"{"name":"Lease","type":"integer","jsonPath":".spec.maxLeaseSeconds"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct ExposureCeilingSpec {
    #[serde(default)]
    /// The audiences the policy may expose.
    pub audiences: Vec<CeilingAudience>,
    /// `host:port`, as in `status.maxExposure.egressHosts`.
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    /// Tool names.
    #[serde(default)]
    pub tools: Vec<String>,
    /// The longest lease, in seconds.
    pub max_lease_seconds: u32,
    /// Must include one from the `Security` role (lint L016).
    pub approvals: Vec<Approval>,
}
