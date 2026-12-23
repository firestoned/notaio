// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The definition of one audience (ADR-0020): what it is, how the consumer obtains and places its
//! credential, where it is reached and the widest any grant of it may be. It carries references to
//! credential material, never the material. Shared by the `SandboxAudience` CRD and the signed
//! audience bundle, so it has no Kubernetes dependency.

use serde::{Deserialize, Serialize};

use crate::{EndpointRule, KeyExchange};

/// What an audience is for (ADR-0022).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AudienceRole {
    /// Something the workload calls. Every audience before ADR-0022.
    #[default]
    Api,
    /// An image registry the sandbox's image is pulled from. What that means at run time is the
    /// consumer's; notaio signs the marker and lints the definition (L037).
    Registry,
}

impl AudienceRole {
    /// Is this the default role? Used to leave `role` out of the canonical bytes, so an `api`
    /// definition's digest is what it was before ADR-0022.
    pub fn is_api(&self) -> bool {
        *self == AudienceRole::Api
    }
}

/// Whether the consumer's tripwire matcher reads the bodies of requests on an audience's routes
/// (ADR-0029; mediatore ADR-0069, decision 6).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrapsBody {
    /// Bodies are matched, as on every route. The default.
    #[default]
    Match,
    /// Bodies are not matched; headers, path and query still are. For an audience that carries
    /// the agent's own conversation (a model API). The ceiling must approve it (L014), and a
    /// registry audience may not carry it (L039).
    Skip,
}

impl TrapsBody {
    /// The mark as written in YAML and in the published ConfigMap's annotation.
    pub fn as_str(&self) -> &'static str {
        match self {
            TrapsBody::Match => "match",
            TrapsBody::Skip => "skip",
        }
    }

    /// The mark written as `s`, if it is one.
    pub fn parse(s: &str) -> Option<Self> {
        [TrapsBody::Match, TrapsBody::Skip]
            .into_iter()
            .find(|t| t.as_str() == s)
    }
}

/// How the consumer's tripwires treat an audience's routes (ADR-0029). Signed beside the
/// definition, at the audience bundle payload's top level, and approved per audience by the
/// ceiling.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceTraps {
    /// `match` (the default) or `skip`.
    #[serde(default)]
    pub body: TrapsBody,
}

impl AudienceTraps {
    /// The mark that skips body checks.
    pub const SKIP_BODY: AudienceTraps = AudienceTraps {
        body: TrapsBody::Skip,
    };

    /// Is this the default (`body: match`)? Used to leave `traps` out of what is signed and
    /// stored, so an audience that does not skip is signed byte for byte as before ADR-0029.
    pub fn is_default(&self) -> bool {
        *self == AudienceTraps::default()
    }

    /// Does it skip body checks?
    pub fn skips_body(&self) -> bool {
        self.body == TrapsBody::Skip
    }
}

/// How the consumer obtains the credential, the vocabulary mediatore implements.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    /// The consumer mints a token with its own signing key. Platform audiences only (L022).
    Sts,
    /// An operator-held credential, read from the source.
    Secret,
    /// The requester's own credential, delegated with the claim. Platform audiences only (L022).
    Delegated,
    /// Entra ID On-Behalf-Of with the consumer's app registration. Platform audiences only (L022).
    EntraObo,
    /// No credential: the audience is reached through the proxy, under its endpoints and rules.
    None,
}

/// Where the credential is placed.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Placement {
    /// At the gateway, outside the pool VM.
    Gateway,
    /// In the pool VM's egress proxy: the credential sits in the VM's memory (L029 for a team).
    Proxy,
}

/// What the credential is.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialFormat {
    /// A bearer token.
    #[default]
    Bearer,
    /// A username and a password or token, sent as HTTP Basic.
    Basic,
}

/// A path in the platform's OpenBao, read with the consumer's own identity. Platform audiences
/// only (L023).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenBaoSource {
    /// The KV mount.
    pub mount: String,
    /// The path under the mount.
    pub path: String,
    /// The key in the secret.
    pub key: String,
}

/// A Secret in the audience's own namespace. There is no namespace field on purpose: a reference
/// is always resolved where the audience lives (ADR-0020, decision 4).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRef {
    /// The Secret's name.
    pub name: String,
    /// The key holding the token or password.
    pub token_key: String,
    /// The key holding the username, for `format: basic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_key: Option<String>,
}

/// Where the credential comes from: exactly one of the two.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CredentialSource {
    /// The platform's OpenBao.
    Openbao(OpenBaoSource),
    /// A Secret in the audience's namespace.
    SecretRef(SecretRef),
}

/// One header set on the upstream request with a fixed value.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderPair {
    /// The header name, a lowercase token (L026).
    pub name: String,
    /// The value, as sent: printable ASCII, no line break (L026). Published in the bundle as
    /// written, so never a credential.
    pub value: String,
}

/// How a `delegated` credential is refreshed.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegatedRefresh {
    /// The token endpoint, an `https://` URL.
    pub token_endpoint: String,
    /// The OAuth client id.
    pub client_id: String,
    /// The scope to request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// A key of a ConfigMap in the audience's own namespace (no namespace field, as for
/// [`SecretRef`]).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigMapKeyRef {
    /// The ConfigMap's name.
    pub name: String,
    /// The key holding the PEM bundle.
    pub key: String,
}

/// How the consumer obtains and places the credential.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceCredential {
    /// How the credential is obtained.
    pub backend: Backend,
    /// Where it is placed. Required: a misspelling must never fall back to a default.
    pub placement: Placement,
    /// What it is. Defaults to `bearer`.
    #[serde(default)]
    pub format: CredentialFormat,
    /// Where it comes from, for the `secret` backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<CredentialSource>,
    /// The header the credential is placed in, a lowercase token. Unset means `authorization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Further headers set with fixed values, at most 16 (L043).
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = crate::MAX_EXTRA_HEADERS)))]
    pub extra_headers: Vec<HeaderPair>,
    /// Refresh settings for the `delegated` backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<DelegatedRefresh>,
}

/// The definition of one audience: the spec of a `SandboxAudience`, and the content of its signed
/// bundle.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceDefinition {
    /// What the audience is for: `api` (the default) or `registry` (ADR-0022). Serialised only
    /// when it is `registry`.
    #[serde(default, skip_serializing_if = "AudienceRole::is_api")]
    pub role: AudienceRole,
    /// The credential.
    pub credential: AudienceCredential,
    /// Where the audience is reached, `host:port`, exact names only (L017). Every one must be in
    /// the ceiling of each policy that grants the audience (L014). At most 16 (L043).
    #[cfg_attr(feature = "schema", schemars(length(max = crate::MAX_ENDPOINTS)))]
    pub endpoints: Vec<String>,
    /// The widest any grant may be (L028), at most 32 rules (L043). None means every method and
    /// path.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = crate::MAX_RULES)))]
    pub rules: Vec<EndpointRule>,
    /// The longest token lifetime any grant may have (L028), and no more than the ceiling's (L014).
    pub max_ttl_seconds: u32,
    /// A CA bundle for an upstream on a private PKI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_ref: Option<ConfigMapKeyRef>,
    /// The key exchange the consumer offers the audience's endpoints: `hybrid-first` (the
    /// default, left out when signed) or `hybrid-only`. A `hybrid-only` definition is published
    /// under `audience-bundle/v3` (ADR-0034).
    #[serde(default, skip_serializing_if = "KeyExchange::is_hybrid_first")]
    pub key_exchange: KeyExchange,
}
