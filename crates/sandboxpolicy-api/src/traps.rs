// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use jiff::Timestamp;
use kube::CustomResource;
use sandboxpolicy_types::{TrapCatalogue, TrapCounts, TrapVariable};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Condition;

/// The deployment's trap catalogue (ADR-0033): decoys every sandbox's tripwires may draw, added to
/// the built-in seeds. Read only in the controller's own namespace and only under the name
/// `NOTAIO_TRAP_CATALOGUE`; one anywhere else is never read, since its readers would be that
/// namespace's. Signed into its own bundle and published as the Secret `<name>-traps`, which
/// mediatore's broker alone reads (mediatore ADR-0080). Fields are written as the consumer spells
/// them (snake_case). It names generators and holds no literal value.
#[derive(CustomResource, Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "sandbox.firestoned.io",
    version = "v1alpha2",
    kind = "SandboxTrapCatalogue",
    namespaced,
    status = "SandboxTrapCatalogueStatus",
    shortname = "sbtraps",
    printcolumn = r#"{"name":"Version","type":"integer","jsonPath":".status.bundleVersion"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status"}"#
)]
pub struct SandboxTrapCatalogueSpec {
    /// Seed ports, at most 64, never zero (L040, L041).
    #[serde(default)]
    #[schemars(length(max = sandboxpolicy_types::MAX_CATALOGUE_ENTRIES))]
    pub ports: Vec<u16>,
    /// Host stems, each an RFC 1123 label, at most 64 (L040, L041).
    #[serde(default)]
    #[schemars(length(max = sandboxpolicy_types::MAX_CATALOGUE_ENTRIES))]
    pub host_stems: Vec<String>,
    /// Host suffixes, each a dot and one or more labels (`.prod.internal`), at most 32 of at most
    /// 128 bytes (L040, L041).
    #[serde(default)]
    #[schemars(length(max = sandboxpolicy_types::MAX_CATALOGUE_SUFFIXES))]
    pub host_suffixes: Vec<String>,
    /// Variable names, each an upper-case letter then at most 63 of `A-Z`, `0-9` and `_`, with the
    /// generator of its value on the sandbox VM; at most 64 (L040, L041).
    #[serde(default)]
    #[schemars(length(max = sandboxpolicy_types::MAX_CATALOGUE_ENTRIES))]
    pub variables: Vec<TrapVariable>,
    /// How many traps of each kind a draw has, within the built-in ranges (L042). Absent: the
    /// built-in ranges. It narrows every claim's draw, so leave it out unless you mean that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<TrapCounts>,
}

impl SandboxTrapCatalogueSpec {
    /// The catalogue as the consumer reads it, field for field.
    pub fn catalogue(&self) -> TrapCatalogue {
        TrapCatalogue {
            ports: self.ports.clone(),
            host_stems: self.host_stems.clone(),
            host_suffixes: self.host_suffixes.clone(),
            variables: self.variables.clone(),
            counts: self.counts,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SandboxTrapCatalogueStatus {
    /// `Ready` and `Valid`. A finding names the field and the index, never an entry.
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// The generation the status was computed from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Monotonic version of the catalogue. Bumps only when the content changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<u64>,
    /// `sha256:<hex>` of the canonical bundle content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    /// When the published bundle stops being valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_not_after: Option<Timestamp>,
}
