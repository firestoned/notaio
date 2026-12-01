// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use jiff::Timestamp;
use kube::CustomResource;
use sandboxpolicy_types::AudienceDefinition;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Condition;

/// The definition of one audience (ADR-0020). In the platform audience namespace it is a platform
/// audience, usable wherever a signed grant reaches; in any other namespace it is a team audience,
/// usable and grantable only there. It holds references to credential material, never the
/// material, and grants nothing: `SandboxPolicy` grants, and `ExposureCeiling` bounds. The
/// controller compiles each valid one into its own signed bundle, and never writes the object.
#[derive(CustomResource, Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "sandbox.firestoned.io",
    version = "v1alpha2",
    kind = "SandboxAudience",
    namespaced,
    status = "SandboxAudienceStatus",
    shortname = "sbaudience",
    printcolumn = r#"{"name":"Role","type":"string","jsonPath":".spec.role"}"#,
    printcolumn = r#"{"name":"Backend","type":"string","jsonPath":".spec.credential.backend"}"#,
    printcolumn = r#"{"name":"Placement","type":"string","jsonPath":".spec.credential.placement"}"#,
    printcolumn = r#"{"name":"Version","type":"integer","jsonPath":".status.bundleVersion"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct SandboxAudienceSpec {
    /// The definition, signed as it is.
    #[serde(flatten)]
    pub definition: AudienceDefinition,
    /// The SHA-256 of the exact bytes of the CA that `caRef` names (the ConfigMap's `data[key]`
    /// value, not normalised), as 64 lowercase hexadecimal characters, for example the output of
    /// `kubectl get configmap <name> -o jsonpath='{.data.<key>}' | sha256sum`. Signed beside the
    /// definition; a consumer serves the CA only when the bytes it reads match. A `caRef` without
    /// it is published but not attested, so no consumer routes it (L038, a warning); one without a
    /// `caRef` is an error (ADR-0027).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub ca_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SandboxAudienceStatus {
    #[serde(default)]
    /// `Ready` and `Valid`.
    pub conditions: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The generation the status was computed from.
    pub observed_generation: Option<i64>,
    /// Monotonic version of the definition. Bumps only when the content changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<u64>,
    /// `sha256:<hex>` of the canonical bundle content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    /// The `caSha256` the published bundle signs, if any. With the version and the content
    /// digest, it decides whether the next bundle needs a new version (ADR-0027, decision 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_ca_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// When the published bundle stops being valid.
    pub bundle_not_after: Option<Timestamp>,
}
