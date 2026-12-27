// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use kube::CustomResource;
use sandboxpolicy_types::{
    Access, AudienceTraps, DataScope, MAX_APPROVALS, MAX_AUDIENCES, MAX_EGRESS, MAX_ENDPOINTS,
    MAX_TOOLS,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{Approval, MAX_INCLUDES};

/// The most audiences a ceiling lists (ADR-0039): as many as a composite policy can expose, its
/// own and each include's.
pub const MAX_CEILING_AUDIENCES: usize = MAX_AUDIENCES * (1 + MAX_INCLUDES);
/// The most egress hosts a ceiling lists (ADR-0039), on the same reasoning.
pub const MAX_CEILING_EGRESS_HOSTS: usize = MAX_EGRESS * (1 + MAX_INCLUDES);
/// The most tools a ceiling lists (ADR-0039), on the same reasoning.
pub const MAX_CEILING_TOOLS: usize = MAX_TOOLS * (1 + MAX_INCLUDES);

/// The most profiles a ceiling names (ADR-0048, L043). A policy names one profile; the list is for
/// the few a ceiling lets it move between, and a long one approves nothing in particular.
pub const MAX_CEILING_PROFILES: usize = 16;

/// The annotation that carries an ExposureCeiling's serial (ADR-0043): a decimal integer from 1 to
/// 2^53 - 1, raised by the policy repository on every change to the ceiling. It is in the object, so
/// it is in whatever Security signs. notaio refuses a ceiling whose serial is below the highest it
/// has recorded for the policy (`status.ceilingSerial`), so an older signed ceiling cannot return.
pub const ANN_CEILING_SERIAL: &str = "sandbox.firestoned.io/ceiling-serial";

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
    /// The endpoints, `host:port`, at which the audience may be reached (ADR-0013), at most 16
    /// (L043).
    #[serde(default)]
    #[schemars(length(max = MAX_ENDPOINTS))]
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
    /// The audiences the policy may expose, at most 160 (L043).
    #[schemars(length(max = MAX_CEILING_AUDIENCES))]
    pub audiences: Vec<CeilingAudience>,
    /// `host:port`, as in `status.maxExposure.egressHosts`, at most 320 (L043).
    #[serde(default)]
    #[schemars(length(max = MAX_CEILING_EGRESS_HOSTS))]
    pub egress_hosts: Vec<String>,
    /// Tool names, at most 320 (L043).
    #[serde(default)]
    #[schemars(length(max = MAX_CEILING_TOOLS))]
    pub tools: Vec<String>,
    /// The `SandboxProfile` names the policy may use (ADR-0048), at most 16 (L043). A policy whose
    /// `profileRef` is not listed publishes nothing (lint L046). Empty approves no `LabOnly`
    /// profile, and any other with an L046 warning, until every ceiling lists its profiles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = MAX_CEILING_PROFILES))]
    pub profiles: Vec<String>,
    /// The longest lease, in seconds.
    pub max_lease_seconds: u32,
    /// Must include one from the `Security` role (lint L016), at most 16 (L043).
    #[schemars(length(max = MAX_APPROVALS))]
    pub approvals: Vec<Approval>,
}
