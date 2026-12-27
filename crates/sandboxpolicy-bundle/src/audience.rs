// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The signed audience bundle (ADR-0020, decision 9): one `SandboxAudience`'s definition, wrapped
//! like a policy bundle but under its own DSSE payload type and schema. DSSE signs the payload
//! type, so a policy bundle can never verify as an audience bundle, nor the reverse.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sandboxpolicy_types::{AudienceDefinition, AudienceRole, AudienceTraps};
use serde::{Deserialize, Serialize};

use crate::dsse::{pae, sign_all, signed_envelope};
use crate::verify::{check_bounds, check_content_as_signed, check_signature, check_window};
use crate::{
    content::sha256_digest, jcs, BundleError, BundleMeta, Envelope, Signer, SigningInput,
    TrustedKeys, VerifyOptions,
};

/// The schema of an API audience bundle's payload (`role: api`, the field absent).
pub const AUDIENCE_SCHEMA: &str = "sandbox.firestoned.io/audience-bundle/v1";

/// The schema of a registry audience bundle's payload (`role: registry`, ADR-0022 decision 3). A
/// consumer that predates it refuses the bundle at the schema check, so a registry audience is
/// never served as an API one.
pub const AUDIENCE_SCHEMA_V2: &str = "sandbox.firestoned.io/audience-bundle/v2";

/// The schema of an audience bundle whose definition is `keyExchange: hybrid-only`, whatever its
/// role (ADR-0034, decision 5). A consumer that predates it refuses the bundle at the schema
/// check, so it never dials that upstream with a classical fallback.
pub const AUDIENCE_SCHEMA_V3: &str = "sandbox.firestoned.io/audience-bundle/v3";

/// The DSSE payload type of an audience bundle.
pub const AUDIENCE_PAYLOAD_TYPE: &str = "application/vnd.firestoned.sandboxaudience.bundle.v1+json";

/// The length of a SHA-256 digest written as hexadecimal: the form of `caSha256` (ADR-0027).
pub const SHA256_HEX_LEN: usize = 64;

/// Why `digest` is not a `caSha256` a consumer can compare, if it is not: exactly
/// [`SHA256_HEX_LEN`] characters of `0-9a-f` (ADR-0027, decisions 3 and 4). Shared by the lint
/// (`L038`) and the verifier, so both refuse the same values.
pub fn ca_sha256_problem(digest: &str) -> Option<&'static str> {
    let well_formed = digest.len() == SHA256_HEX_LEN
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if well_formed {
        return None;
    }
    Some("caSha256 is 64 lowercase hexadecimal characters")
}

/// Which `SandboxAudience` the bundle defines. The namespace decides whether it is a platform or a
/// team audience, and the consumer derives that from its own configuration, never from a field
/// here (ADR-0020, decision 2).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceRef {
    pub namespace: String,
    pub name: String,
    /// The incarnation, for the version floor (ADR-0008).
    pub uid: String,
}

/// Everything the audience bundle asserts. RFC 8785 canonical form (ADR-0005); adding, removing,
/// renaming or retyping a field is a schema change.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceBundleContent {
    pub audience: AudienceRef,
    pub definition: AudienceDefinition,
}

impl AudienceBundleContent {
    /// The schema this content is published under: `v3` for a `hybrid-only` definition of either
    /// role (ADR-0034, decision 5), else `v2` for a registry definition and `v1` for an API one
    /// (ADR-0022, decision 3).
    pub fn schema(&self) -> &'static str {
        if self.definition.key_exchange.is_hybrid_only() {
            return AUDIENCE_SCHEMA_V3;
        }
        match self.definition.role {
            AudienceRole::Api => AUDIENCE_SCHEMA,
            AudienceRole::Registry => AUDIENCE_SCHEMA_V2,
        }
    }

    /// RFC 8785 canonical bytes of the content (ADR-0005).
    ///
    /// # Errors
    /// `BundleError::NonCanonical` for content RFC 8785 cannot represent exactly.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BundleError> {
        let value =
            serde_json::to_value(self).map_err(|e| BundleError::NonCanonical(e.to_string()))?;
        jcs::canonicalize(&value)
    }

    /// `sha256:<hex>` over the canonical bytes.
    ///
    /// # Errors
    /// As [`AudienceBundleContent::canonical_bytes`].
    pub fn digest(&self) -> Result<String, BundleError> {
        Ok(sha256_digest(&self.canonical_bytes()?))
    }
}

/// The payload of an audience bundle: the same meta as a policy bundle (version, `issuedAt`,
/// `notAfter`), its own schema and content, and signed facts outside the content.
///
/// A field at this level is signed (DSSE covers the whole payload) but outside `contentDigest`, so
/// a consumer that does not know it ignores it and still verifies the bundle. notaio adds one only
/// when a consumer that ignores it fails closed (ADR-0027, decision 7).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudienceBundlePayload {
    pub schema: String,
    pub meta: BundleMeta,
    pub content: AudienceBundleContent,
    pub content_digest: String,
    /// The SHA-256 of the exact bytes of the CA that `content.definition.caRef` names, as 64
    /// lowercase hexadecimal characters (ADR-0027). Present only with a `caRef`. A consumer serves
    /// the CA only when this is present and the bytes it reads match; a `caRef` without it is not
    /// attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9a-f]{64}$")))]
    pub ca_sha256: Option<String>,
    /// How the consumer's tripwires treat the audience's routes (ADR-0029). Present only for
    /// `body: skip`: a bundle without it reads as `match`, and a `match` audience is signed byte
    /// for byte as before. A consumer that does not know it matches the body, the stricter
    /// behaviour, so it meets the forward rule (ADR-0027, decision 7).
    #[serde(default, skip_serializing_if = "AudienceTraps::is_default")]
    pub traps: AudienceTraps,
}

impl AudienceBundlePayload {
    /// A payload for `content`, with its digest, under the schema its role calls for
    /// ([`AudienceBundleContent::schema`]).
    ///
    /// # Errors
    /// As [`AudienceBundleContent::canonical_bytes`].
    pub fn new(meta: BundleMeta, content: AudienceBundleContent) -> Result<Self, BundleError> {
        let content_digest = content.digest()?;
        Ok(AudienceBundlePayload {
            schema: content.schema().to_string(),
            meta,
            content,
            content_digest,
            ca_sha256: None,
            traps: AudienceTraps::default(),
        })
    }

    /// The same payload signing `ca_sha256`, the digest of the CA its `caRef` names (ADR-0027,
    /// decision 2). The content and its digest do not change.
    #[must_use]
    pub fn with_ca_sha256(mut self, ca_sha256: Option<String>) -> Self {
        self.ca_sha256 = ca_sha256;
        self
    }

    /// The same payload signing `traps`, the tripwire mark (ADR-0029, decision 2). The content and
    /// its digest do not change.
    #[must_use]
    pub fn with_traps(mut self, traps: AudienceTraps) -> Self {
        self.traps = traps;
        self
    }
}

/// The bytes to sign for an audience `payload`, for a signer that signs out of band (OpenBao
/// transit, ADR-0004): sign `message`, then call [`audience_envelope`].
///
/// # Errors
/// `BundleError::Malformed` if the payload cannot be serialised.
pub fn audience_signing_input(
    payload: &AudienceBundlePayload,
) -> Result<SigningInput, BundleError> {
    let bytes = serde_json::to_vec(payload).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let message = pae(AUDIENCE_PAYLOAD_TYPE, &bytes);
    Ok(SigningInput {
        payload_type: AUDIENCE_PAYLOAD_TYPE,
        payload: bytes,
        message,
    })
}

/// The audience envelope for `payload` (from [`audience_signing_input`]) with one signature.
pub fn audience_envelope(payload: &[u8], key_id: &str, signature: &[u8]) -> Envelope {
    signed_envelope(AUDIENCE_PAYLOAD_TYPE, payload, key_id, signature)
}

/// Signs an audience `payload` with one in-process signer. Deprecated: sign with
/// [`sign_audience_bundle_with`] and both signers (ADR-0030).
///
/// # Errors
/// From [`audience_signing_input`] and from the signer.
#[deprecated(
    since = "0.14.0",
    note = "signs with one key; use the _with variant with both signers (ADR-0030)"
)]
pub fn sign_audience_bundle(
    payload: &AudienceBundlePayload,
    signer: &dyn Signer,
) -> Result<Envelope, BundleError> {
    let input = audience_signing_input(payload)?;
    let sig = signer.sign(&input.message)?;
    Ok(audience_envelope(&input.payload, signer.key_id(), &sig))
}

/// Signs an audience `payload` with every signer, in order, into one envelope (ADR-0030).
///
/// # Errors
/// As [`crate::sign_bundle_with`].
pub fn sign_audience_bundle_with(
    payload: &AudienceBundlePayload,
    signers: &[&dyn Signer],
) -> Result<Envelope, BundleError> {
    let input = audience_signing_input(payload)?;
    sign_all(input.payload_type, &input.payload, &input.message, signers)
}

/// Verify an audience envelope and return the payload. Fails closed on every check, in the same
/// order as [`crate::verify_bundle`]: payload type, signature, schema (and that the schema matches
/// the definition's role), digest, the CA digest's form, the tripwire mark, validity window,
/// minimum version.
///
/// Unknown top-level payload fields are ignored: they are signed, outside the content digest, and
/// notaio adds one only when ignoring it fails closed (ADR-0027, decision 7). Inside the content
/// nothing unknown is ignored: the digest is taken over the content exactly as signed, and content
/// holding a member written `null`, or one the schema does not model, is refused (ADR-0053).
///
/// # Errors
/// `BundleError::PayloadType` for anything but [`AUDIENCE_PAYLOAD_TYPE`] (a policy bundle
/// included), `BundleError::Schema` for a schema that is not [`AUDIENCE_SCHEMA`],
/// [`AUDIENCE_SCHEMA_V2`] or [`AUDIENCE_SCHEMA_V3`], or that does not match the definition (a `v1`
/// payload carrying `role`, a `v2` payload that is not `role: registry`, a `v1` or `v2` payload
/// carrying `keyExchange`, a `v3` payload without it: ADR-0022 decision 3, ADR-0034 decision 5),
/// `BundleError::Malformed` for a `keyExchange` value that does not parse,
/// `BundleError::DigestMismatch` when `contentDigest` is not the digest of the content as signed,
/// `BundleError::Malformed` for content with a member its schema does not model or written `null`
/// (ADR-0053), `BundleError::Malformed` for a
/// `caSha256` that is not 64 lowercase hexadecimal characters or that comes without a `caRef`
/// (ADR-0027, decision 4), `BundleError::Malformed` for `traps.body: skip` on a registry
/// definition or a `traps.body` that is neither `match` nor `skip` (ADR-0029, decisions 5 and 8),
/// and otherwise as [`crate::verify_bundle`].
pub fn verify_audience_bundle(
    env: &Envelope,
    keys: &TrustedKeys,
    opts: &VerifyOptions,
) -> Result<AudienceBundlePayload, BundleError> {
    check_bounds(env)?;
    if env.payload_type != AUDIENCE_PAYLOAD_TYPE {
        return Err(BundleError::PayloadType(env.payload_type.clone()));
    }
    let bytes = STANDARD
        .decode(&env.payload)
        .map_err(|e| BundleError::Malformed(e.to_string()))?;
    check_signature(env, &bytes, keys, opts.signatures)?;
    let raw: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let payload: AudienceBundlePayload =
        serde_json::from_value(raw.clone()).map_err(|e| BundleError::Malformed(e.to_string()))?;
    if payload.schema != payload.content.schema() {
        return Err(BundleError::Schema(payload.schema));
    }
    check_content_as_signed(
        &raw,
        &payload.content_digest,
        &payload.content.canonical_bytes()?,
    )?;
    if let Some(ca) = payload.ca_sha256.as_deref() {
        if let Some(why) = ca_sha256_problem(ca) {
            return Err(BundleError::Malformed(why.to_string()));
        }
        if payload.content.definition.ca_ref.is_none() {
            return Err(BundleError::Malformed(
                "caSha256 without a caRef pins nothing".to_string(),
            ));
        }
    }
    if payload.traps.skips_body() && payload.content.definition.role == AudienceRole::Registry {
        return Err(BundleError::Malformed(
            "traps.body: skip on a registry audience, which carries no conversation".to_string(),
        ));
    }
    check_window(&payload.meta, opts)?;
    Ok(payload)
}
