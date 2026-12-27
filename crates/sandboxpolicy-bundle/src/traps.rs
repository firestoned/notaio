// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The signed trap catalogue bundle (ADR-0033, decision 4): one `SandboxTrapCatalogue`, wrapped
//! like a policy bundle but under its own DSSE payload type and schema. DSSE signs the payload
//! type, so neither a policy nor an audience bundle can ever verify as a catalogue, nor the
//! reverse.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sandboxpolicy_types::TrapCatalogue;
use serde::{Deserialize, Serialize};

use crate::dsse::{pae, sign_all, signed_envelope};
use crate::verify::{check_bounds, check_signature, check_window};
use crate::{
    content::sha256_digest, jcs, BundleError, BundleMeta, Envelope, Signer, SigningInput,
    TrustedKeys, VerifyOptions,
};

/// The schema of a trap catalogue bundle's payload.
pub const TRAP_CATALOGUE_SCHEMA: &str = "sandbox.firestoned.io/trap-catalogue-bundle/v1";

/// The DSSE payload type of a trap catalogue bundle.
pub const TRAP_CATALOGUE_PAYLOAD_TYPE: &str =
    "application/vnd.firestoned.sandboxtrapcatalogue.bundle.v1+json";

/// Which `SandboxTrapCatalogue` the bundle carries.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrapCatalogueRef {
    pub namespace: String,
    pub name: String,
    /// The incarnation, for the version floor (ADR-0008).
    pub uid: String,
}

/// Everything the catalogue bundle asserts. RFC 8785 canonical form (ADR-0005); adding, removing,
/// renaming or retyping a field, here or in `TrapCatalogue`, is a schema change.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrapCatalogueContent {
    pub catalogue: TrapCatalogueRef,
    /// The catalogue, in the consumer's own wire form (mediatore's `TrapCatalogue`).
    pub traps: TrapCatalogue,
}

impl TrapCatalogueContent {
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
    /// As [`TrapCatalogueContent::canonical_bytes`].
    pub fn digest(&self) -> Result<String, BundleError> {
        Ok(sha256_digest(&self.canonical_bytes()?))
    }
}

/// The payload of a catalogue bundle: the shared meta (version, `issuedAt`, `notAfter`), its own
/// schema, the content and its digest.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrapCatalogueBundlePayload {
    pub schema: String,
    pub meta: BundleMeta,
    pub content: TrapCatalogueContent,
    pub content_digest: String,
}

impl TrapCatalogueBundlePayload {
    /// A payload for `content`, with its digest, under [`TRAP_CATALOGUE_SCHEMA`].
    ///
    /// # Errors
    /// As [`TrapCatalogueContent::canonical_bytes`].
    pub fn new(meta: BundleMeta, content: TrapCatalogueContent) -> Result<Self, BundleError> {
        let content_digest = content.digest()?;
        Ok(TrapCatalogueBundlePayload {
            schema: TRAP_CATALOGUE_SCHEMA.to_string(),
            meta,
            content,
            content_digest,
        })
    }
}

/// The bytes to sign for a catalogue `payload`, for a signer that signs out of band (OpenBao
/// transit, ADR-0004): sign `message`, then call [`trap_catalogue_envelope`].
///
/// # Errors
/// `BundleError::Malformed` if the payload cannot be serialised.
pub fn trap_catalogue_signing_input(
    payload: &TrapCatalogueBundlePayload,
) -> Result<SigningInput, BundleError> {
    let bytes = serde_json::to_vec(payload).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let message = pae(TRAP_CATALOGUE_PAYLOAD_TYPE, &bytes);
    Ok(SigningInput {
        payload_type: TRAP_CATALOGUE_PAYLOAD_TYPE,
        payload: bytes,
        message,
    })
}

/// The catalogue envelope for `payload` (from [`trap_catalogue_signing_input`]) with one
/// signature.
pub fn trap_catalogue_envelope(payload: &[u8], key_id: &str, signature: &[u8]) -> Envelope {
    signed_envelope(TRAP_CATALOGUE_PAYLOAD_TYPE, payload, key_id, signature)
}

/// Signs a catalogue `payload` with one in-process signer. Deprecated: sign with
/// [`sign_trap_catalogue_bundle_with`] and both signers (ADR-0030).
///
/// # Errors
/// From [`trap_catalogue_signing_input`] and from the signer.
#[deprecated(
    since = "0.14.0",
    note = "signs with one key; use the _with variant with both signers (ADR-0030)"
)]
pub fn sign_trap_catalogue_bundle(
    payload: &TrapCatalogueBundlePayload,
    signer: &dyn Signer,
) -> Result<Envelope, BundleError> {
    let input = trap_catalogue_signing_input(payload)?;
    let sig = signer.sign(&input.message)?;
    Ok(trap_catalogue_envelope(
        &input.payload,
        signer.key_id(),
        &sig,
    ))
}

/// Signs a catalogue `payload` with every signer, in order, into one envelope (ADR-0030).
///
/// # Errors
/// As [`crate::sign_bundle_with`].
pub fn sign_trap_catalogue_bundle_with(
    payload: &TrapCatalogueBundlePayload,
    signers: &[&dyn Signer],
) -> Result<Envelope, BundleError> {
    let input = trap_catalogue_signing_input(payload)?;
    sign_all(input.payload_type, &input.payload, &input.message, signers)
}

/// Verify a catalogue envelope and return the payload. Fails closed on every check, in order:
/// payload type, signature, schema, that the content holds only members its type models, the
/// content digest, the catalogue's bounds, the validity window and the minimum version.
///
/// # Errors
/// `BundleError::PayloadType` for anything but [`TRAP_CATALOGUE_PAYLOAD_TYPE`] (a policy or an
/// audience bundle included); `BundleError::Schema` for a schema other than
/// [`TRAP_CATALOGUE_SCHEMA`]; `BundleError::Malformed` for a payload that does not parse, content
/// with a member its type does not model, or a catalogue outside the consumer's bounds
/// (`TrapCatalogue::validate`, ADR-0033 decision 2); `BundleError::DigestMismatch`; and otherwise
/// as [`crate::verify_bundle`].
pub fn verify_trap_catalogue_bundle(
    env: &Envelope,
    keys: &TrustedKeys,
    opts: &VerifyOptions,
) -> Result<TrapCatalogueBundlePayload, BundleError> {
    check_bounds(env)?;
    if env.payload_type != TRAP_CATALOGUE_PAYLOAD_TYPE {
        return Err(BundleError::PayloadType(env.payload_type.clone()));
    }
    let bytes = STANDARD
        .decode(&env.payload)
        .map_err(|e| BundleError::Malformed(e.to_string()))?;
    check_signature(env, &bytes, keys, opts.signatures)?;
    let raw: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let Some(schema) = raw.get("schema").and_then(serde_json::Value::as_str) else {
        return Err(BundleError::Malformed(
            "payload has no schema string".to_string(),
        ));
    };
    if schema != TRAP_CATALOGUE_SCHEMA {
        return Err(BundleError::Schema(schema.to_string()));
    }
    // The content types refuse unknown members, so a payload that parses holds only what they
    // model; the digest is then taken over the content exactly as signed.
    let payload: TrapCatalogueBundlePayload =
        serde_json::from_value(raw.clone()).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let signed = raw
        .get("content")
        .ok_or_else(|| BundleError::Malformed("payload has no content".to_string()))?;
    let signed_bytes = jcs::canonicalize(signed)?;
    if sha256_digest(&signed_bytes) != payload.content_digest {
        return Err(BundleError::DigestMismatch);
    }
    if payload.content.canonical_bytes()? != signed_bytes {
        return Err(BundleError::Malformed(
            "content is not what its schema models".to_string(),
        ));
    }
    payload
        .content
        .traps
        .validate()
        .map_err(BundleError::Malformed)?;
    check_window(&payload.meta, opts)?;
    Ok(payload)
}
