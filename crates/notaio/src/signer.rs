// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use std::sync::Arc;

use anyhow::Context as _;
use notaio::openbao::{choose_signer, unpinned_key_versions, SignerChoice, TransitSigner};
use notaio::signing_log::{self, Signed, Subject};
use sandboxpolicy_bundle::BundleMeta;
use sandboxpolicy_bundle::{
    audience_envelope, audience_signing_input, envelope, sign_audience_bundle_with,
    sign_bundle_with, sign_trap_catalogue_bundle_with, signing_input, trap_catalogue_envelope,
    trap_catalogue_signing_input, verify_audience_bundle, verify_bundle,
    verify_trap_catalogue_bundle, AudienceBundlePayload, BundleError, BundlePayload, Ed25519Signer,
    Envelope, MlDsa65Signer, Signer, TrapCatalogueBundlePayload, TrustedKeys, VerifyOptions,
};
use tracing::Instrument as _;

use crate::error::Error;

/// The key that signs bundles (ADR-0004). Unsigned bundles are never published: with no signer the
/// controller validates and reports, and publishes nothing.
pub enum BundleSigner {
    /// A seed on disk, opt-in for local experiments only. Anyone who can read the Secret can sign,
    /// which the threat model forbids for production (T8.2). It signs hybrid, as OpenBao does
    /// (ADR-0030).
    Development {
        ed25519: Ed25519Signer,
        /// Boxed: an expanded ML-DSA-65 key is tens of kilobytes.
        ml_dsa: Box<MlDsa65Signer>,
    },
    /// A non-exportable OpenBao transit key: notaio may ask for signatures, never hold the key.
    OpenBao(TransitSigner),
}

pub type SharedSigner = Arc<BundleSigner>;

impl BundleSigner {
    /// The signed envelope for `payload`, a bundle for `subject`. Logs the signing record, or the
    /// failure, naming `subject` (ADR-0040).
    ///
    /// The envelope is verified, both halves required, under the signer's own public keys before
    /// it is returned ([`BundleSigner::verified`], ADR-0045).
    ///
    /// # Errors
    /// `Error::Bundle` if the payload cannot be serialised, `Error::Signing` if OpenBao does not
    /// sign or its public keys cannot be read, `Error::Unverified` if the envelope does not verify
    /// under them. Nothing is published on any of these.
    pub async fn sign(
        &self,
        subject: &Subject<'_>,
        payload: &BundlePayload,
    ) -> Result<Envelope, Error> {
        let signed = async {
            let input = signing_input(payload)?;
            let env = match self {
                BundleSigner::Development { ed25519, ml_dsa } => {
                    sign_bundle_with(payload, &local_signers(ed25519, ml_dsa))?
                }
                BundleSigner::OpenBao(t) => {
                    let (key_id, sig) = t.sign(&input.message).await?;
                    let env = envelope(&input, &key_id, &sig);
                    add_ml_dsa(t, env, &input.message).await?
                }
            };
            let env = self.verified(env, &payload.meta, verify_bundle).await?;
            Ok::<_, Error>((env, input.message))
        };
        recorded(subject, &payload.meta, &payload.content_digest, signed).await
    }

    /// The signed envelope for an audience `payload` (ADR-0020, decision 9): the same keys and
    /// custody as a policy bundle (ADR-0004, ADR-0030), under the audience payload type.
    ///
    /// # Errors
    /// As [`BundleSigner::sign`].
    pub async fn sign_audience(
        &self,
        subject: &Subject<'_>,
        payload: &AudienceBundlePayload,
    ) -> Result<Envelope, Error> {
        let signed = async {
            let input = audience_signing_input(payload)?;
            let env = match self {
                BundleSigner::Development { ed25519, ml_dsa } => {
                    sign_audience_bundle_with(payload, &local_signers(ed25519, ml_dsa))?
                }
                BundleSigner::OpenBao(t) => {
                    let (key_id, sig) = t.sign(&input.message).await?;
                    let env = audience_envelope(&input.payload, &key_id, &sig);
                    add_ml_dsa(t, env, &input.message).await?
                }
            };
            let env = self
                .verified(env, &payload.meta, verify_audience_bundle)
                .await?;
            Ok::<_, Error>((env, input.message))
        };
        recorded(subject, &payload.meta, &payload.content_digest, signed).await
    }

    /// The signed envelope for a trap catalogue `payload` (ADR-0033, decision 4): the same keys and
    /// custody as a policy bundle, under the catalogue payload type.
    ///
    /// # Errors
    /// As [`BundleSigner::sign`].
    pub async fn sign_trap_catalogue(
        &self,
        subject: &Subject<'_>,
        payload: &TrapCatalogueBundlePayload,
    ) -> Result<Envelope, Error> {
        let signed = async {
            let input = trap_catalogue_signing_input(payload)?;
            let env = match self {
                BundleSigner::Development { ed25519, ml_dsa } => {
                    sign_trap_catalogue_bundle_with(payload, &local_signers(ed25519, ml_dsa))?
                }
                BundleSigner::OpenBao(t) => {
                    let (key_id, sig) = t.sign(&input.message).await?;
                    let env = trap_catalogue_envelope(&input.payload, &key_id, &sig);
                    add_ml_dsa(t, env, &input.message).await?
                }
            };
            let env = self
                .verified(env, &payload.meta, verify_trap_catalogue_bundle)
                .await?;
            Ok::<_, Error>((env, input.message))
        };
        recorded(subject, &payload.meta, &payload.content_digest, signed).await
    }

    /// The TLS key exchange group the signer's server negotiates, for the startup log (ADR-0031);
    /// `None` for a signer that opens no connection. Retried while it cannot connect, since the
    /// pod's NetworkPolicy may not be in force yet at startup ([`notaio::tls::retry_probe`]).
    pub async fn probe_tls(&self) -> Option<Result<rustls::NamedGroup, notaio::tls::TlsError>> {
        match self {
            BundleSigner::Development { .. } => None,
            BundleSigner::OpenBao(t) => Some(
                notaio::tls::retry_probe(
                    notaio::tls::PROBE_ATTEMPTS,
                    notaio::tls::PROBE_FIRST_BACKOFF,
                    || t.probe_tls(),
                )
                .await,
            ),
        }
    }

    /// The public halves of the keys this signer signs with, as a verifier trusts them, so the
    /// controller can tell an envelope it signed from one it did not (ADR-0038, decision 5). The
    /// development signer derives them from its seeds; the OpenBao signer reads them from transit
    /// (public keys only) and keeps them for five minutes.
    ///
    /// # Errors
    /// `Error::Bundle` for a development key that does not load, `Error::Signing` when OpenBao
    /// does not answer or its policy does not allow the read.
    pub async fn trusted_keys(&self) -> Result<Arc<TrustedKeys>, Error> {
        match self {
            BundleSigner::Development { ed25519, ml_dsa } => {
                let mut keys = TrustedKeys::new();
                keys.insert(ed25519.key_id(), ed25519.verifying_key_bytes())?;
                keys.insert_ml_dsa_65(ml_dsa.key_id(), &ml_dsa.verifying_key_bytes())?;
                Ok(Arc::new(keys))
            }
            BundleSigner::OpenBao(t) => Ok(t.trusted_keys().await?),
        }
    }

    /// `env`, once it verifies with `verify`, the verifier of its bundle kind, under this signer's
    /// own public keys, both halves of the hybrid required (ADR-0045). A wrong key, a key id that
    /// does not resolve, or an ML-DSA-65 signature in another mode never reaches a consumer, and
    /// status never says `Published` for a bundle every consumer refuses. The OpenBao signer's
    /// keys are cached (ADR-0038, decision 5): an envelope that does not verify under the cached
    /// keys is checked once more under a fresh read, so a key rotated since the last read is not
    /// refused.
    ///
    /// # Errors
    /// `Error::Signing` when the keys cannot be read, `Error::Unverified` when the envelope does
    /// not verify under them.
    async fn verified<T>(
        &self,
        env: Envelope,
        meta: &BundleMeta,
        verify: Verifier<T>,
    ) -> Result<Envelope, Error> {
        let keys = self.trusted_keys().await?;
        let first = checked(&env, &keys, meta, verify);
        let (Err(_), BundleSigner::OpenBao(t)) = (&first, self) else {
            return first.map(|()| env);
        };
        let keys = t.fresh_trusted_keys().await?;
        checked(&env, &keys, meta, verify)?;
        Ok(env)
    }

    /// The signer's kind, a label value of `notaio_signer_configured` (ADR-0051).
    pub fn kind(&self) -> &'static str {
        match self {
            BundleSigner::Development { .. } => notaio::metrics::SIGNER_DEVELOPMENT,
            BundleSigner::OpenBao(_) => notaio::metrics::SIGNER_OPENBAO,
        }
    }

    /// For the startup log.
    pub fn describe(&self) -> String {
        let ed25519 = match self {
            BundleSigner::Development { ed25519, .. } => {
                format!("development key {:?}", ed25519.key_id())
            }
            BundleSigner::OpenBao(t) => match t.key_version() {
                Some(v) => format!("OpenBao transit key {:?}, pinned to version {v}", t.key()),
                None => format!("OpenBao transit key {:?}, latest version", t.key()),
            },
        };
        let ml_dsa = match self {
            BundleSigner::Development { ml_dsa, .. } => {
                format!("development ML-DSA-65 key {:?}", ml_dsa.key_id())
            }
            BundleSigner::OpenBao(t) => {
                let k = t.ml_dsa_key();
                match k.version {
                    Some(v) => format!("ML-DSA-65 transit key {:?}, pinned to version {v}", k.name),
                    None => format!("ML-DSA-65 transit key {:?}, latest version", k.name),
                }
            }
        };
        format!("{ed25519}, hybrid with {ml_dsa}")
    }
}

/// One of the three bundle verifiers: `verify_bundle`, `verify_audience_bundle`,
/// `verify_trap_catalogue_bundle`.
type Verifier<T> = fn(&Envelope, &TrustedKeys, &VerifyOptions) -> Result<T, BundleError>;

/// Does `env` verify with `verify` under `keys`, both halves required (the verifier's default,
/// ADR-0030)? Checked as of the bundle's own `issuedAt`, as ADR-0038 checks a published envelope:
/// the question is whether these keys signed it, and the controller reads no clock for it. Every
/// other check of the verifier applies (payload type, schema, digest, lifetime, bounds).
///
/// # Errors
/// `Error::Unverified` with the verifier's refusal.
fn checked<T>(
    env: &Envelope,
    keys: &TrustedKeys,
    meta: &BundleMeta,
    verify: Verifier<T>,
) -> Result<(), Error> {
    verify(env, keys, &VerifyOptions::at(meta.issued_at))
        .map(|_| ())
        .map_err(Error::Unverified)
}

/// A hybrid is two signatures, one per algorithm (ADR-0030, decision 1).
const HYBRID_SIGNERS: usize = 2;

/// The development signers, Ed25519 first.
fn local_signers<'a>(
    ed25519: &'a Ed25519Signer,
    ml_dsa: &'a MlDsa65Signer,
) -> [&'a dyn Signer; HYBRID_SIGNERS] {
    [ed25519, ml_dsa]
}

/// Run `signing` inside a span naming `subject`, so the signer's own lines carry the object, then
/// log the signing record or the failure (ADR-0040). `signing` yields the envelope and the bytes it
/// sent to the signer, the DSSE pre-authentication encoding both halves sign.
async fn recorded(
    subject: &Subject<'_>,
    meta: &BundleMeta,
    content_digest: &str,
    signing: impl std::future::Future<Output = Result<(Envelope, Vec<u8>), Error>>,
) -> Result<Envelope, Error> {
    match signing.instrument(signing_log::span(subject)).await {
        Ok((envelope, signed_bytes)) => {
            signing_log::log_signed(
                subject,
                &Signed {
                    version: meta.version,
                    content_digest,
                    not_after: meta.not_after,
                    envelope: &envelope,
                    signed_bytes: &signed_bytes,
                },
            );
            Ok(envelope)
        }
        Err(e) => {
            signing_log::log_signing_failed(subject, &e);
            Err(e)
        }
    }
}

/// `env` with the ML-DSA-65 signature of `message` added. A failure fails the whole envelope: no
/// bundle is published with half a hybrid (ADR-0030, decision 6).
async fn add_ml_dsa(
    t: &TransitSigner,
    env: Envelope,
    message: &[u8],
) -> Result<Envelope, notaio::openbao::SignError> {
    let (key_id, sig) = t.sign_ml_dsa(message).await?;
    Ok(env.with_signature(&key_id, &sig))
}

/// The signer the environment configures (`notaio::openbao::choose_signer`).
///
/// # Errors
/// A configuration that names both signers, an OpenBao address without `https://` or a CA, a
/// signer with an Ed25519 key alone (ADR-0030), or a development seed that cannot be read.
pub fn from_env() -> anyhow::Result<Option<SharedSigner>> {
    match choose_signer(|name| std::env::var(name).ok())? {
        SignerChoice::None => Ok(None),
        SignerChoice::Development {
            key_file,
            key_id,
            ml_dsa,
        } => {
            let raw = std::fs::read_to_string(&key_file)
                .with_context(|| format!("reading {}", key_file.display()))?;
            let ed25519 = Ed25519Signer::from_seed_b64(&key_id, &raw)?;
            let (ml_file, ml_id) = ml_dsa;
            let ml_raw = std::fs::read_to_string(&ml_file)
                .with_context(|| format!("reading {}", ml_file.display()))?;
            let ml_dsa = Box::new(MlDsa65Signer::from_seed_b64(&ml_id, &ml_raw)?);
            Ok(Some(Arc::new(BundleSigner::Development {
                ed25519,
                ml_dsa,
            })))
        }
        SignerChoice::OpenBao(cfg) => {
            let unpinned = unpinned_key_versions(&cfg);
            if !unpinned.is_empty() {
                // ADR-0004 decision 4, as amended by ADR-0052: pinned is the production setting.
                tracing::warn!(
                    unpinned = ?unpinned,
                    "transit key versions not pinned: notaio signs with the latest, so a rotation \
                     in OpenBao changes the signing key before consumers trust it; pin both in \
                     production"
                );
            }
            Ok(Some(Arc::new(BundleSigner::OpenBao(TransitSigner::new(
                cfg,
            )?))))
        }
    }
}

#[cfg(test)]
#[path = "signer_tests.rs"]
mod signer_tests;
