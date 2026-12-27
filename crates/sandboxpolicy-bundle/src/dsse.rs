// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};

use crate::{BundleError, BundlePayload};

/// The payload type of a v4 bundle (ADR-0026).
pub const PAYLOAD_TYPE_V4: &str = "application/vnd.firestoned.sandboxpolicy.bundle.v4+json";
/// The payload type of a v5 bundle: v4 with `keyExchange` on an egress entry (ADR-0034).
pub const PAYLOAD_TYPE_V5: &str = "application/vnd.firestoned.sandboxpolicy.bundle.v5+json";
/// The payload type that pairs with [`crate::SCHEMA`]: v4, the type of every bundle that sets no
/// `keyExchange` (ADR-0034, decision 6).
pub const PAYLOAD_TYPE: &str = PAYLOAD_TYPE_V4;

/// DSSE envelope, https://github.com/secure-systems-lab/dsse
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    pub payload_type: String,
    /// Standard base64 of the payload bytes.
    pub payload: String,
    pub signatures: Vec<Signature>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub keyid: String,
    /// Standard base64 of the raw signature: 64 bytes for Ed25519, 3309 for ML-DSA-65. Which one
    /// it is comes from the trusted key `keyid` names, never from this length (ADR-0030).
    pub sig: String,
}

impl Envelope {
    /// The envelope in `json`, read the way a consumer should read one: refused unparsed when it
    /// is over [`crate::MAX_ENVELOPE_BYTES`], and refused when it carries more than
    /// [`crate::MAX_SIGNATURES`] signature entries (ADR-0044). The verifiers check the same bounds
    /// on an envelope parsed any other way.
    ///
    /// # Errors
    /// `BundleError::EnvelopeTooLarge` before any parsing, `BundleError::Malformed` for JSON that
    /// is not an envelope, `BundleError::TooManySignatures`.
    pub fn from_json(json: &[u8]) -> Result<Self, BundleError> {
        if json.len() > crate::MAX_ENVELOPE_BYTES {
            return Err(BundleError::EnvelopeTooLarge {
                bytes: json.len(),
                max: crate::MAX_ENVELOPE_BYTES,
            });
        }
        let env: Envelope =
            serde_json::from_slice(json).map_err(|e| BundleError::Malformed(e.to_string()))?;
        crate::verify::check_bounds(&env)?;
        Ok(env)
    }

    /// The same envelope with one more signature over the same payload: the second half of a
    /// hybrid (ADR-0030, decision 1), for a signer that signs out of band.
    #[must_use]
    pub fn with_signature(mut self, key_id: &str, signature: &[u8]) -> Self {
        self.signatures.push(Signature {
            keyid: key_id.to_string(),
            sig: STANDARD.encode(signature),
        });
        self
    }
}

/// DSSE pre-authentication encoding. Signatures cover this, never the bare payload.
pub(crate) fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

/// Something that can sign. The production implementation must not hold the key in the controller's
/// memory or on its disk (T8.2); ADR-0004 backs it with a non-exportable OpenBao transit key.
/// `Ed25519Signer` is for development and tests.
pub trait Signer {
    fn key_id(&self) -> &str;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, BundleError>;
}

pub struct Ed25519Signer {
    key_id: String,
    key: ed25519_dalek::SigningKey,
}

impl Ed25519Signer {
    pub fn from_seed(key_id: &str, seed: [u8; 32]) -> Self {
        Ed25519Signer {
            key_id: key_id.to_string(),
            key: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// Seed as standard base64 of 32 bytes, for example the content of a mounted file.
    pub fn from_seed_b64(key_id: &str, b64: &str) -> Result<Self, BundleError> {
        let raw = STANDARD
            .decode(b64.trim())
            .map_err(|e| BundleError::Key(e.to_string()))?;
        let seed: [u8; 32] = raw
            .try_into()
            .map_err(|_| BundleError::Key("seed must be 32 bytes".to_string()))?;
        Ok(Self::from_seed(key_id, seed))
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
}

/// An in-process ML-DSA-65 signer (ADR-0030), for development and tests, like [`Ed25519Signer`]:
/// production signs with a non-exportable OpenBao transit key of type `mldsa-65` (ADR-0004).
/// Deterministic, pure ML-DSA with an empty context, which is what [`crate::verify_bundle`] checks.
pub struct MlDsa65Signer {
    key_id: String,
    key: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl MlDsa65Signer {
    /// The key FIPS 204 `ML-DSA.KeyGen_internal` derives from the 32-byte `seed`.
    pub fn from_seed(key_id: &str, seed: [u8; 32]) -> Self {
        MlDsa65Signer {
            key_id: key_id.to_string(),
            key: ml_dsa::SigningKey::from_seed(&seed.into()),
        }
    }

    /// Seed as standard base64 of 32 bytes, for example the content of a mounted file.
    ///
    /// # Errors
    /// `BundleError::Key` for anything but 32 bytes of standard base64.
    pub fn from_seed_b64(key_id: &str, b64: &str) -> Result<Self, BundleError> {
        let raw = STANDARD
            .decode(b64.trim())
            .map_err(|e| BundleError::Key(e.to_string()))?;
        let seed: [u8; 32] = raw
            .try_into()
            .map_err(|_| BundleError::Key("seed must be 32 bytes".to_string()))?;
        Ok(Self::from_seed(key_id, seed))
    }

    /// The FIPS 204 encoding of the public key, what a consumer trusts with
    /// [`crate::TrustedKeys::insert_ml_dsa_65`].
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        ml_dsa::signature::Keypair::verifying_key(&self.key)
            .encode()
            .to_vec()
    }
}

impl Signer for MlDsa65Signer {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, BundleError> {
        let sig = self
            .key
            .try_sign(message)
            .map_err(|e| BundleError::Signing(e.to_string()))?;
        Ok(sig.encode().to_vec())
    }
}

impl Signer for Ed25519Signer {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, BundleError> {
        Ok(self.key.sign(message).to_bytes().to_vec())
    }
}

/// What a signer signs for one bundle, and the payload bytes the envelope will carry.
pub struct SigningInput {
    /// The payload type the signature covers, which the envelope must carry (ADR-0026 decision 3).
    pub payload_type: &'static str,
    /// The serialised payload, exactly as it goes into the envelope.
    pub payload: Vec<u8>,
    /// The DSSE pre-authentication encoding of `payload`: the bytes the signature covers.
    pub message: Vec<u8>,
}

/// The bytes to sign for `payload`, under the payload type its schema pairs with. For a signer that
/// signs out of band, such as OpenBao transit (ADR-0004): sign `message`, then call [`envelope`]
/// with this input.
///
/// # Errors
/// `BundleError::Schema` if the payload's schema is not one this crate writes,
/// `BundleError::Malformed` if the payload cannot be serialised.
pub fn signing_input(payload: &BundlePayload) -> Result<SigningInput, BundleError> {
    let version = payload
        .schema_version()
        .ok_or_else(|| BundleError::Schema(payload.schema.clone()))?;
    let payload_type = version.payload_type();
    let bytes = serde_json::to_vec(payload).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let message = pae(payload_type, &bytes);
    Ok(SigningInput {
        payload_type,
        payload: bytes,
        message,
    })
}

/// The envelope for `input` (from [`signing_input`]) with one signature by `key_id`, under the
/// payload type the signature covers.
pub fn envelope(input: &SigningInput, key_id: &str, signature: &[u8]) -> Envelope {
    signed_envelope(input.payload_type, &input.payload, key_id, signature)
}

/// An envelope of `payload_type` with one signature: the shape every bundle kind shares.
pub(crate) fn signed_envelope(
    payload_type: &str,
    payload: &[u8],
    key_id: &str,
    signature: &[u8],
) -> Envelope {
    Envelope {
        payload_type: payload_type.to_string(),
        payload: STANDARD.encode(payload),
        signatures: vec![Signature {
            keyid: key_id.to_string(),
            sig: STANDARD.encode(signature),
        }],
    }
}

/// Signs `payload` with one in-process signer: an envelope with one signature, which a consumer's
/// default (`SignatureRequirement::Hybrid`) refuses. Deprecated: sign with [`sign_bundle_with`] and
/// both an Ed25519 and an ML-DSA-65 signer (ADR-0030).
///
/// # Errors
/// From [`signing_input`] and from the signer.
#[deprecated(
    since = "0.14.0",
    note = "signs with one key; use the _with variant with both signers (ADR-0030)"
)]
pub fn sign_bundle(payload: &BundlePayload, signer: &dyn Signer) -> Result<Envelope, BundleError> {
    let input = signing_input(payload)?;
    let sig = signer.sign(&input.message)?;
    Ok(envelope(&input, signer.key_id(), &sig))
}

/// Signs `payload` with every signer, in order, into one envelope: a hybrid when `signers` holds an
/// Ed25519 and an ML-DSA-65 signer (ADR-0030, decision 1).
///
/// # Errors
/// `BundleError::Signing` for no signer, and from [`signing_input`] and each signer: no envelope
/// carries half a hybrid.
pub fn sign_bundle_with(
    payload: &BundlePayload,
    signers: &[&dyn Signer],
) -> Result<Envelope, BundleError> {
    let input = signing_input(payload)?;
    sign_all(input.payload_type, &input.payload, &input.message, signers)
}

/// One envelope of `payload_type` over `payload`, signed by each of `signers` over `message`.
pub(crate) fn sign_all(
    payload_type: &str,
    payload: &[u8],
    message: &[u8],
    signers: &[&dyn Signer],
) -> Result<Envelope, BundleError> {
    let Some((first, rest)) = signers.split_first() else {
        return Err(BundleError::Signing("no signer".to_string()));
    };
    let mut env = signed_envelope(payload_type, payload, first.key_id(), &first.sign(message)?);
    for s in rest {
        env = env.with_signature(s.key_id(), &s.sign(message)?);
    }
    Ok(env)
}
