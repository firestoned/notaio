// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use jiff::{SignedDuration, Timestamp};
use ml_dsa::signature::Verifier as _;
use serde::{Deserialize, Serialize};

use crate::content::sha256_digest;
use crate::dsse::pae;
use crate::{jcs, BundleError, BundleMeta, BundlePayload, Envelope, SchemaVersion};

/// Length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of an encoded ML-DSA-65 public key (FIPS 204, table 2).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Length of an encoded ML-DSA-65 signature (FIPS 204, table 2).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// The most signature entries an envelope may carry (ADR-0044). notaio's hybrid is two; a key
/// rotation that signs under the old and the new pair at once is four. mediatore's broker holds
/// the same number. An envelope with more is refused before any signature is decoded or checked.
pub const MAX_SIGNATURES: usize = 4;

/// The largest envelope a verifier reads, in bytes (ADR-0044): 1 MiB, the most a Kubernetes
/// ConfigMap or Secret holds, so no envelope notaio publishes comes near it. Checked on the raw
/// JSON before it is parsed ([`crate::Envelope::from_json`]), and on a parsed envelope before any
/// of it is decoded.
pub const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;

/// A signature algorithm a trusted key is for (ADR-0030, decision 4). The algorithm belongs to the
/// key a consumer configures, never to a signature: a signature is checked only with its key's
/// algorithm, and its length decides nothing.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum SignatureAlgorithm {
    /// RFC 8032. Every key before ADR-0030.
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519,
    /// FIPS 204, ML-DSA-65 (NIST category 3), pure, empty context.
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

impl SignatureAlgorithm {
    /// Every algorithm a hybrid requires, in order.
    pub const HYBRID: [SignatureAlgorithm; 2] =
        [SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa65];

    /// The stable name, as in configuration and in errors.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::MlDsa65 => "ml-dsa-65",
        }
    }

    /// The algorithm named `s`, exactly.
    pub fn parse(s: &str) -> Option<Self> {
        Self::HYBRID.into_iter().find(|a| a.as_str() == s)
    }
}

/// Which signatures an envelope must carry to verify (ADR-0030, decision 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureRequirement {
    /// One valid signature from a trusted key, of either algorithm: what every consumer did before
    /// ADR-0030. Accepts a bundle a quantum attacker could forge from the Ed25519 public key, so a
    /// consumer chooses it explicitly, and only while its signer is not hybrid yet.
    Any,
    /// A valid Ed25519 signature **and** a valid ML-DSA-65 signature, each from a trusted key. A
    /// missing, forged or untrusted half is refused. The default since release N+1 (ADR-0030,
    /// decision 7, step 4).
    #[default]
    Hybrid,
}

impl SignatureRequirement {
    /// Is this `Any`, the requirement a consumer must ask for by name?
    pub fn is_any(&self) -> bool {
        *self == SignatureRequirement::Any
    }

    /// Do signatures of the algorithms in `verified` meet this requirement?
    fn is_met_by(&self, verified: &BTreeSet<SignatureAlgorithm>) -> bool {
        match self {
            SignatureRequirement::Any => !verified.is_empty(),
            SignatureRequirement::Hybrid => SignatureAlgorithm::HYBRID
                .iter()
                .all(|a| verified.contains(a)),
        }
    }
}

enum TrustedKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    MlDsa65(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
}

impl TrustedKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            TrustedKey::Ed25519(_) => SignatureAlgorithm::Ed25519,
            TrustedKey::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
        }
    }

    /// Does `sig` verify `message` under this key, with this key's algorithm?
    fn verifies(&self, message: &[u8], sig: &[u8]) -> bool {
        match self {
            // Strict: a signature whose `R` is of small order, or that only verifies under the
            // cofactored equation, is refused; an honest RFC 8032 signer never makes one.
            TrustedKey::Ed25519(key) => ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| key.verify_strict(message, &s).is_ok()),
            TrustedKey::MlDsa65(key) => ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig)
                .is_ok_and(|s| key.verify(message, &s).is_ok()),
        }
    }
}

/// The set of public keys a consumer trusts, by key id, each with its algorithm.
#[derive(Default)]
pub struct TrustedKeys(BTreeMap<String, TrustedKey>);

impl TrustedKeys {
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust the Ed25519 key `public` under `key_id`.
    ///
    /// # Errors
    /// `BundleError::Key` when `public` is not an Ed25519 public key, when it is a point of small
    /// order (no private key stands behind one, and signatures under it can be made without
    /// one), or when `key_id` is already trusted, under any algorithm: a second key under the same
    /// id would silently replace the first, and which one a consumer trusts would depend on the
    /// order its configuration lists them.
    pub fn insert(&mut self, key_id: &str, public: [u8; 32]) -> Result<(), BundleError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public)
            .map_err(|e| BundleError::Key(e.to_string()))?;
        if key.is_weak() {
            return Err(BundleError::Key(format!(
                "the Ed25519 key for {key_id} is a point of small order"
            )));
        }
        self.add(key_id, TrustedKey::Ed25519(key))
    }

    /// Trust the ML-DSA-65 key `public` (its FIPS 204 encoding) under `key_id` (ADR-0030).
    ///
    /// # Errors
    /// `BundleError::Key` when `public` is not [`ML_DSA_65_PUBLIC_KEY_LEN`] bytes, or when
    /// `key_id` is already trusted.
    pub fn insert_ml_dsa_65(&mut self, key_id: &str, public: &[u8]) -> Result<(), BundleError> {
        let encoded =
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public).map_err(|_| {
                BundleError::Key(format!(
                    "an ML-DSA-65 public key is {ML_DSA_65_PUBLIC_KEY_LEN} bytes, not {}",
                    public.len()
                ))
            })?;
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded);
        self.add(key_id, TrustedKey::MlDsa65(Box::new(key)))
    }

    /// Trust `public` under `key_id` as a key of `algorithm`: for a consumer whose configuration
    /// names the algorithm of each key.
    ///
    /// # Errors
    /// As [`TrustedKeys::insert`] and [`TrustedKeys::insert_ml_dsa_65`], and `BundleError::Key`
    /// for an Ed25519 key that is not [`ED25519_PUBLIC_KEY_LEN`] bytes.
    pub fn insert_key(
        &mut self,
        key_id: &str,
        algorithm: SignatureAlgorithm,
        public: &[u8],
    ) -> Result<(), BundleError> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let raw: [u8; ED25519_PUBLIC_KEY_LEN] = public.try_into().map_err(|_| {
                    BundleError::Key(format!(
                        "an Ed25519 public key is {ED25519_PUBLIC_KEY_LEN} bytes, not {}",
                        public.len()
                    ))
                })?;
                self.insert(key_id, raw)
            }
            SignatureAlgorithm::MlDsa65 => self.insert_ml_dsa_65(key_id, public),
        }
    }

    fn add(&mut self, key_id: &str, key: TrustedKey) -> Result<(), BundleError> {
        if self.0.contains_key(key_id) {
            return Err(BundleError::Key(format!(
                "key id {key_id} is already trusted"
            )));
        }
        self.0.insert(key_id.to_string(), key);
        Ok(())
    }

    /// The algorithm of the key trusted under `key_id`, if any.
    pub fn algorithm(&self, key_id: &str) -> Option<SignatureAlgorithm> {
        self.0.get(key_id).map(TrustedKey::algorithm)
    }

    /// The trusted key ids, in order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

/// The key ids only: what a log line needs, and nothing a reader could mistake for the keys.
impl std::fmt::Debug for TrustedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.ids()).finish()
    }
}

/// The longest bundle lifetime a consumer accepts by default: one day, the upper bound of the
/// controller's own `NOTAIO_BUNDLE_LIFETIME_SECONDS` (ADR-0018), so every bundle notaio can sign
/// passes, and a bundle signed to outlive that is refused (ADR-0002, decision 5).
pub const MAX_BUNDLE_LIFETIME_SECONDS: i64 = 86_400;

/// How far a bundle's `issuedAt` may run ahead of the consumer's clock by default.
const DEFAULT_MAX_CLOCK_SKEW_SECONDS: i64 = 60;

pub struct VerifyOptions {
    pub now: Timestamp,
    /// Reject anything older than this version. Consumers persist the highest version they have
    /// accepted, which is what stops a downgrade to a looser bundle.
    pub min_version: Option<u64>,
    pub max_clock_skew: SignedDuration,
    /// Reject a bundle whose `notAfter` is further than this from its `issuedAt`. Expiry is what
    /// ends a relaxation on its own (ADR-0002, decision 4); a bundle signed with a far `notAfter`,
    /// by a compromised or misconfigured signer, would otherwise stay valid for as long as it says.
    /// A consumer may lower it, never usefully raise it past what notaio signs, and should lower
    /// it to the lifetime its controller signs ([`VerifyOptions::with_max_lifetime`]).
    pub max_lifetime: SignedDuration,
    /// Which signatures must verify (ADR-0030, decision 5). `Hybrid` from [`VerifyOptions::at`]
    /// since release N+1: an Ed25519-only envelope is refused unless the consumer asks for `Any`.
    pub signatures: SignatureRequirement,
}

impl VerifyOptions {
    /// The defaults at `now`: no minimum version, the default clock skew and lifetime, and both
    /// halves of a hybrid signature required (ADR-0030).
    pub fn at(now: Timestamp) -> Self {
        VerifyOptions {
            now,
            min_version: None,
            max_clock_skew: SignedDuration::from_secs(DEFAULT_MAX_CLOCK_SKEW_SECONDS),
            max_lifetime: SignedDuration::from_secs(MAX_BUNDLE_LIFETIME_SECONDS),
            signatures: SignatureRequirement::Hybrid,
        }
    }

    /// These options with another longest accepted lifetime. A consumer sets it to the lifetime
    /// its controller signs (`NOTAIO_BUNDLE_LIFETIME_SECONDS`, 900 seconds by default), so that a
    /// bundle signed to last longer, by a misconfigured or compromised signer, is refused well
    /// before the one-day default allows (ADR-0002 decision 5, as amended by ADR-0053). Raising it
    /// past [`MAX_BUNDLE_LIFETIME_SECONDS`] accepts nothing notaio signs that the default refuses.
    #[must_use]
    pub fn with_max_lifetime(mut self, max_lifetime: SignedDuration) -> Self {
        self.max_lifetime = max_lifetime;
        self
    }

    /// These options with another signature requirement. `Any` is the downgrade a consumer takes
    /// on purpose, for a signer that is not hybrid yet; it is never the default.
    #[must_use]
    pub fn with_signatures(mut self, signatures: SignatureRequirement) -> Self {
        self.signatures = signatures;
        self
    }
}

/// Verify an envelope and return the payload. Fails closed on every check.
///
/// Bundle schemas v4 and v5 are read (ADR-0026 decision 9, ADR-0034): any other payload type, the
/// v3 one included, is `PayloadType`, before the signature is checked.
///
/// # Errors
/// `TooManySignatures` or `EnvelopeTooLarge` for an envelope over [`MAX_SIGNATURES`] or
/// [`MAX_ENVELOPE_BYTES`], before anything else is read (ADR-0044). `BundleError` for a wrong
/// payload type, no signature from a trusted key, a wrong schema, a
/// digest that does not match the content, a lifetime over `opts.max_lifetime`, a bundle not yet
/// valid or expired, or a version below `opts.min_version` (ADR-0002, decision 5; T5.4).
/// `Schema` for a payload whose schema is not the one its payload type pairs with (ADR-0026
/// decision 3), or not the one its content calls for (v5 exactly when an egress entry carries
/// `keyExchange`, ADR-0034); `Malformed` for a payload without `subjects`, which v4 and v5 always
/// carry, or with a `keyExchange` value that is not `hybrid-only` or `hybrid-first`.
pub fn verify_bundle(
    env: &Envelope,
    keys: &TrustedKeys,
    opts: &VerifyOptions,
) -> Result<BundlePayload, BundleError> {
    check_bounds(env)?;
    let Some(by_type) = SchemaVersion::from_payload_type(&env.payload_type) else {
        return Err(BundleError::PayloadType(env.payload_type.clone()));
    };
    let bytes = STANDARD
        .decode(&env.payload)
        .map_err(|e| BundleError::Malformed(e.to_string()))?;
    check_signature(env, &bytes, keys, opts.signatures)?;

    let raw: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| BundleError::Malformed(e.to_string()))?;
    check_schema(&raw, by_type)?;
    let payload: BundlePayload =
        serde_json::from_value(raw.clone()).map_err(|e| BundleError::Malformed(e.to_string()))?;
    check_digest(&raw, &payload)?;
    check_content_schema(&payload, by_type)?;
    check_window(&payload.meta, opts)?;
    Ok(payload)
}

/// The schema is the one the content calls for (ADR-0034, decision 6): a v4 payload carrying
/// `keyExchange`, or a v5 payload in which no entry does, is `Schema`. Checked after the digest,
/// on the content as parsed, so a value the types do not model has already been refused.
fn check_content_schema(
    payload: &BundlePayload,
    by_type: SchemaVersion,
) -> Result<(), BundleError> {
    if SchemaVersion::for_content(&payload.content) != by_type {
        return Err(BundleError::Schema(payload.schema.clone()));
    }
    Ok(())
}

/// The digest is taken over the content exactly as signed, as a verifier in any language takes it,
/// and the content must be exactly what its schema models (ADR-0026 decision 8): a member written
/// `null`, or one the types do not have, is refused rather than silently read as absent.
fn check_digest(raw: &serde_json::Value, payload: &BundlePayload) -> Result<(), BundleError> {
    check_content_as_signed(
        raw,
        &payload.content_digest,
        &payload.content.canonical_bytes()?,
    )
}

/// `contentDigest` is the digest of `raw.content` exactly as signed, and `modelled`, the canonical
/// bytes of the content as the types read it, are those same bytes: a member written `null`, or
/// one the types do not have, is refused rather than silently dropped. Shared by the policy and
/// audience verifiers (ADR-0026 decision 8, ADR-0053), so a verifier in another language, which
/// digests what was signed, reaches the same verdict.
///
/// # Errors
/// `Malformed` for a payload without `content`, `DigestMismatch` when the digest of the signed
/// content is not `content_digest`, `Malformed` when the content holds members its schema does
/// not model.
pub(crate) fn check_content_as_signed(
    raw: &serde_json::Value,
    content_digest: &str,
    modelled: &[u8],
) -> Result<(), BundleError> {
    let signed = raw
        .get("content")
        .ok_or_else(|| BundleError::Malformed("payload has no content".to_string()))?;
    let signed_bytes = jcs::canonicalize(signed)?;
    if sha256_digest(&signed_bytes) != content_digest {
        return Err(BundleError::DigestMismatch);
    }
    if modelled != signed_bytes.as_slice() {
        return Err(BundleError::Malformed(
            "content holds members its schema does not model".to_string(),
        ));
    }
    Ok(())
}

/// The payload's schema is the one its payload type pairs with (ADR-0026 decision 3). Read from the
/// payload as signed, before it is parsed into the v4 types, so a payload of another schema is
/// `Schema` whatever members it lacks; a payload with no `schema` string is `Malformed`.
fn check_schema(raw: &serde_json::Value, by_type: SchemaVersion) -> Result<(), BundleError> {
    let Some(schema) = raw.get("schema").and_then(serde_json::Value::as_str) else {
        return Err(BundleError::Malformed(
            "payload has no schema string".to_string(),
        ));
    };
    if SchemaVersion::from_schema(schema) != Some(by_type) {
        return Err(BundleError::Schema(schema.to_string()));
    }
    Ok(())
}

/// The bounds every verifier checks first, for every bundle kind (ADR-0044): at most
/// [`MAX_SIGNATURES`] signature entries, and at most [`MAX_ENVELOPE_BYTES`] of payload type,
/// payload, key ids and signatures together. Nothing is decoded before they hold. The sum is
/// below the envelope's JSON length, so an envelope [`crate::Envelope::from_json`] accepted is
/// never refused here for its size.
pub(crate) fn check_bounds(env: &Envelope) -> Result<(), BundleError> {
    let count = env.signatures.len();
    if count > MAX_SIGNATURES {
        return Err(BundleError::TooManySignatures {
            count,
            max: MAX_SIGNATURES,
        });
    }
    let bytes = env.signatures.iter().fold(
        env.payload_type.len().saturating_add(env.payload.len()),
        |n, s| n.saturating_add(s.keyid.len()).saturating_add(s.sig.len()),
    );
    if bytes > MAX_ENVELOPE_BYTES {
        return Err(BundleError::EnvelopeTooLarge {
            bytes,
            max: MAX_ENVELOPE_BYTES,
        });
    }
    Ok(())
}

/// The signatures over the DSSE encoding of `bytes`, under the envelope's payload type, from
/// trusted keys, that `required` asks for. Stops as soon as the requirement is met, and checks at
/// most one valid signature per algorithm (ADR-0044).
pub(crate) fn check_signature(
    env: &Envelope,
    bytes: &[u8],
    keys: &TrustedKeys,
    required: SignatureRequirement,
) -> Result<(), BundleError> {
    let message = pae(&env.payload_type, bytes);
    // The algorithms with a valid signature from a trusted key. A signature under an unknown key
    // id, or one that does not decode, counts for nothing; one of an algorithm already verified
    // adds nothing, so it is not checked.
    let mut verified = BTreeSet::new();
    for s in &env.signatures {
        if required.is_met_by(&verified) {
            break;
        }
        let Some(key) = keys.0.get(&s.keyid) else {
            continue;
        };
        let algorithm = key.algorithm();
        if verified.contains(&algorithm) {
            continue;
        }
        let Ok(raw) = STANDARD.decode(&s.sig) else {
            continue;
        };
        if key.verifies(&message, &raw) {
            verified.insert(algorithm);
        }
    }
    if verified.is_empty() {
        return Err(BundleError::NoValidSignature);
    }
    if required.is_any() {
        return Ok(());
    }
    // Hybrid: name the first algorithm, in `HYBRID` order, with no valid signature.
    let missing = SignatureAlgorithm::HYBRID
        .into_iter()
        .find(|a| !verified.contains(a));
    match missing {
        None => Ok(()),
        Some(a) => Err(BundleError::HybridIncomplete {
            missing: a.as_str().to_string(),
        }),
    }
}

/// The bounds on `meta` itself, then the lifetime, the validity window and the minimum version,
/// shared by every bundle kind. The bounds come first, so a bundle that breaks one is refused for
/// it whatever the consumer's clock says (ADR-0038, decision 7).
pub(crate) fn check_window(meta: &BundleMeta, opts: &VerifyOptions) -> Result<(), BundleError> {
    if meta.version > jcs::MAX_SAFE_INTEGER {
        return Err(BundleError::VersionOutOfRange {
            version: meta.version,
            max: jcs::MAX_SAFE_INTEGER,
        });
    }
    if meta.not_after <= meta.issued_at {
        return Err(BundleError::InvertedWindow {
            issued_at: meta.issued_at.to_string(),
            not_after: meta.not_after.to_string(),
        });
    }
    let lifetime = meta.not_after.duration_since(meta.issued_at);
    if lifetime > opts.max_lifetime {
        return Err(BundleError::LifetimeTooLong {
            lifetime_seconds: lifetime.as_secs(),
            max_seconds: opts.max_lifetime.as_secs(),
        });
    }
    if meta.issued_at > opts.now + opts.max_clock_skew {
        return Err(BundleError::NotYetValid(meta.issued_at.to_string()));
    }
    if meta.not_after <= opts.now {
        return Err(BundleError::Expired(meta.not_after.to_string()));
    }
    if let Some(min) = opts.min_version {
        if meta.version < min {
            return Err(BundleError::Downgrade {
                got: meta.version,
                min,
            });
        }
    }
    Ok(())
}
