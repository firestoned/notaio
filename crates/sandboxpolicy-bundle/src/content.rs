// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeMap;

use jiff::Timestamp;
use sandboxpolicy_types::{Budgets, KnobId, Lease, Step};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    jcs, BundleAudience, BundleEgress, BundleError, BundleTool, IncludeRef, Resources, Sources,
    Subjects, PAYLOAD_TYPE_V4, PAYLOAD_TYPE_V5,
};

/// Bundle schema v4 (ADR-0026): v3's members plus `subjects`, `includes`, a per-entry `from`, and
/// places for `resources` and `sources`. v3 was removed in release N+2 (ADR-0026 decision 9).
pub const SCHEMA_V4: &str = "sandbox.firestoned.io/bundle/v4";
/// Bundle schema v5 (ADR-0034): v4, with `keyExchange` on at least one egress entry. Written only
/// for such content; v4 stays the schema of every other bundle.
pub const SCHEMA_V5: &str = "sandbox.firestoned.io/bundle/v5";
/// The schema of a bundle that sets no `keyExchange`: v4. [`BundlePayload::new`] writes the one
/// the content calls for ([`SchemaVersion::for_content`]), and [`crate::verify_bundle`] reads both.
pub const SCHEMA: &str = SCHEMA_V4;

/// A bundle schema this crate reads. Both are current: the content decides which one a bundle is
/// (ADR-0034, decision 6). Adding a variant breaks an exhaustive `match` in a consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchemaVersion {
    V4,
    /// v4 with `keyExchange` on an egress entry (ADR-0034).
    V5,
}

impl SchemaVersion {
    /// Every schema this crate reads.
    const ALL: [SchemaVersion; 2] = [SchemaVersion::V4, SchemaVersion::V5];

    /// The payload's `schema` string.
    pub fn schema(self) -> &'static str {
        match self {
            SchemaVersion::V4 => SCHEMA_V4,
            SchemaVersion::V5 => SCHEMA_V5,
        }
    }

    /// The DSSE payload type that pairs with this schema (ADR-0026 decision 3).
    pub fn payload_type(self) -> &'static str {
        match self {
            SchemaVersion::V4 => PAYLOAD_TYPE_V4,
            SchemaVersion::V5 => PAYLOAD_TYPE_V5,
        }
    }

    /// The schema `content` is published under: v5 when any egress entry, its own or an
    /// include's, is `hybrid-only`, v4 otherwise (ADR-0034, decisions 6 and 7). The verifier
    /// refuses a payload whose schema is not this one.
    pub fn for_content(content: &BundleContent) -> Self {
        if content
            .egress
            .iter()
            .any(|e| e.key_exchange.is_hybrid_only())
        {
            return SchemaVersion::V5;
        }
        SchemaVersion::V4
    }

    /// The schema a payload's `schema` string names, when this crate reads it.
    pub fn from_schema(schema: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.schema() == schema)
    }

    /// The schema an envelope's payload type pairs with, when this crate reads it.
    pub fn from_payload_type(payload_type: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.payload_type() == payload_type)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRef {
    pub namespace: String,
    pub name: String,
    pub uid: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRef {
    pub name: String,
    pub digest: String,
}

/// Everything that decides what a sandbox may do. The canonical form is RFC 8785 (ADR-0005), which
/// sorts members, so field order here does not affect the digest; adding, removing, renaming or
/// retyping a field still does, and is a schema change.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleContent {
    pub policy: PolicyRef,
    pub profile: ProfileRef,
    /// Effective knob steps after applying active grants. Every registry knob is present.
    pub knobs: BTreeMap<KnobId, Step>,
    pub audiences: Vec<BundleAudience>,
    pub egress: Vec<BundleEgress>,
    pub tools: Vec<BundleTool>,
    pub lease: Lease,
    pub budgets: Budgets,
    /// Who may claim a sandbox under the policy (ADR-0024). Required: a payload without it does not
    /// parse and is `Malformed` (ADR-0026 decision 9).
    pub subjects: Subjects,
    /// A composite's includes, sorted by name (ADR-0023 decision 7); omitted when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub includes: Vec<IncludeRef>,
    /// Omitted until ADR-0019 is built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    /// Omitted until ADR-0016 is built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Sources>,
}

impl BundleContent {
    /// RFC 8785 canonical bytes of the content (ADR-0005).
    ///
    /// # Errors
    /// `BundleError::NonCanonical` when the content holds a number RFC 8785 cannot represent
    /// exactly: a float, or an integer outside the I-JSON safe range. Callers fail closed.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BundleError> {
        let value =
            serde_json::to_value(self).map_err(|e| BundleError::NonCanonical(e.to_string()))?;
        jcs::canonicalize(&value)
    }

    /// `sha256:<hex>` over the canonical bytes.
    ///
    /// # Errors
    /// As [`BundleContent::canonical_bytes`].
    pub fn digest(&self) -> Result<String, BundleError> {
        Ok(sha256_digest(&self.canonical_bytes()?))
    }
}

/// `sha256:<hex>` of `bytes`, the digest form every bundle kind uses.
pub(crate) fn sha256_digest(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("sha256:{}", hex_lower(&h.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleMeta {
    /// Monotonic. Bumps only when `contentDigest` changes.
    pub version: u64,
    pub issued_at: Timestamp,
    /// The bundle is worthless after this instant. Bounded by the earliest active grant expiry, so a
    /// relaxation lapses without any revocation mechanism.
    pub not_after: Timestamp,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundlePayload {
    pub schema: String,
    pub meta: BundleMeta,
    pub content: BundleContent,
    pub content_digest: String,
}

impl BundlePayload {
    /// A payload for `content`, with its digest, under the schema the content calls for
    /// ([`SchemaVersion::for_content`]): v4, or v5 when an egress entry is `hybrid-only`.
    ///
    /// # Errors
    /// As [`BundleContent::canonical_bytes`]: content without a canonical form is never wrapped.
    pub fn new(meta: BundleMeta, content: BundleContent) -> Result<Self, BundleError> {
        Self::with_schema(SchemaVersion::for_content(&content), meta, content)
    }

    /// The same as [`BundlePayload::new`], kept for producers written during the migration
    /// (ADR-0026).
    ///
    /// # Errors
    /// As [`BundlePayload::new`].
    pub fn new_v4(meta: BundleMeta, content: BundleContent) -> Result<Self, BundleError> {
        Self::new(meta, content)
    }

    fn with_schema(
        version: SchemaVersion,
        meta: BundleMeta,
        content: BundleContent,
    ) -> Result<Self, BundleError> {
        let content_digest = content.digest()?;
        Ok(BundlePayload {
            schema: version.schema().to_string(),
            meta,
            content,
            content_digest,
        })
    }

    /// Which schema the payload says it is, when this crate knows it.
    pub fn schema_version(&self) -> Option<SchemaVersion> {
        SchemaVersion::from_schema(&self.schema)
    }
}
