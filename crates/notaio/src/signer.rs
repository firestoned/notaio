// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use std::sync::Arc;

use anyhow::Context as _;
use notaio::openbao::{choose_signer, SignerChoice, TransitSigner};
use sandboxpolicy_bundle::{
    audience_envelope, audience_signing_input, envelope, sign_audience_bundle_with,
    sign_bundle_with, signing_input, AudienceBundlePayload, BundlePayload, Ed25519Signer, Envelope,
    MlDsa65Signer, Signer,
};

use crate::error::Error;

/// The key that signs bundles (ADR-0004). Unsigned bundles are never published: with no signer the
/// controller validates and reports, and publishes nothing.
pub enum BundleSigner {
    /// A seed on disk, opt-in for local experiments only. Anyone who can read the Secret can sign,
    /// which the threat model forbids for production (T8.2). With an ML-DSA-65 seed it signs
    /// hybrid (ADR-0030).
    Development {
        ed25519: Ed25519Signer,
        /// Boxed: an expanded ML-DSA-65 key is tens of kilobytes.
        ml_dsa: Option<Box<MlDsa65Signer>>,
    },
    /// A non-exportable OpenBao transit key: notaio may ask for signatures, never hold the key.
    OpenBao(TransitSigner),
}

pub type SharedSigner = Arc<BundleSigner>;

impl BundleSigner {
    /// The signed envelope for `payload`.
    ///
    /// # Errors
    /// `Error::Bundle` if the payload cannot be serialised, `Error::Signing` if OpenBao does not
    /// sign. Nothing is published on either.
    pub async fn sign(&self, payload: &BundlePayload) -> Result<Envelope, Error> {
        match self {
            BundleSigner::Development { ed25519, ml_dsa } => {
                Ok(sign_bundle_with(payload, &local_signers(ed25519, ml_dsa))?)
            }
            BundleSigner::OpenBao(t) => {
                let input = signing_input(payload)?;
                let (key_id, sig) = t.sign(&input.message).await?;
                let env = envelope(&input, &key_id, &sig);
                Ok(add_ml_dsa(t, env, &input.message).await?)
            }
        }
    }

    /// The signed envelope for an audience `payload` (ADR-0020, decision 9): the same keys and
    /// custody as a policy bundle (ADR-0004, ADR-0030), under the audience payload type.
    ///
    /// # Errors
    /// As [`BundleSigner::sign`].
    pub async fn sign_audience(&self, payload: &AudienceBundlePayload) -> Result<Envelope, Error> {
        match self {
            BundleSigner::Development { ed25519, ml_dsa } => Ok(sign_audience_bundle_with(
                payload,
                &local_signers(ed25519, ml_dsa),
            )?),
            BundleSigner::OpenBao(t) => {
                let input = audience_signing_input(payload)?;
                let (key_id, sig) = t.sign(&input.message).await?;
                let env = audience_envelope(&input.payload, &key_id, &sig);
                Ok(add_ml_dsa(t, env, &input.message).await?)
            }
        }
    }

    /// Does every envelope carry an ML-DSA-65 signature beside the Ed25519 one (ADR-0030)?
    pub fn is_hybrid(&self) -> bool {
        match self {
            BundleSigner::Development { ml_dsa, .. } => ml_dsa.is_some(),
            BundleSigner::OpenBao(t) => t.ml_dsa_key().is_some(),
        }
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
            BundleSigner::Development {
                ml_dsa: Some(m), ..
            } => {
                format!(", hybrid with development ML-DSA-65 key {:?}", m.key_id())
            }
            BundleSigner::OpenBao(t) => match t.ml_dsa_key() {
                Some(k) => match k.version {
                    Some(v) => format!(
                        ", hybrid with ML-DSA-65 transit key {:?}, pinned to version {v}",
                        k.name
                    ),
                    None => format!(
                        ", hybrid with ML-DSA-65 transit key {:?}, latest version",
                        k.name
                    ),
                },
                None => ", Ed25519 alone (ADR-0030: not hybrid)".to_string(),
            },
            BundleSigner::Development { ml_dsa: None, .. } => {
                ", Ed25519 alone (ADR-0030: not hybrid)".to_string()
            }
        };
        format!("{ed25519}{ml_dsa}")
    }
}

/// The development signers, Ed25519 first.
fn local_signers<'a>(
    ed25519: &'a Ed25519Signer,
    ml_dsa: &'a Option<Box<MlDsa65Signer>>,
) -> Vec<&'a dyn Signer> {
    let mut signers: Vec<&dyn Signer> = vec![ed25519];
    if let Some(m) = ml_dsa {
        signers.push(m.as_ref());
    }
    signers
}

/// `env` with the ML-DSA-65 signature of `message` added, when an ML-DSA key is configured. A
/// failure fails the whole envelope: no bundle is published with half a hybrid (ADR-0030,
/// decision 6).
async fn add_ml_dsa(
    t: &TransitSigner,
    env: Envelope,
    message: &[u8],
) -> Result<Envelope, notaio::openbao::SignError> {
    match t.sign_ml_dsa(message).await {
        None => Ok(env),
        Some(signed) => {
            let (key_id, sig) = signed?;
            Ok(env.with_signature(&key_id, &sig))
        }
    }
}

/// The signer the environment configures (`notaio::openbao::choose_signer`).
///
/// # Errors
/// A configuration that names both signers, an OpenBao address without `https://` or a CA, or a
/// development seed that cannot be read.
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
            let ml_dsa = match ml_dsa {
                None => None,
                Some((file, id)) => {
                    let raw = std::fs::read_to_string(&file)
                        .with_context(|| format!("reading {}", file.display()))?;
                    Some(Box::new(MlDsa65Signer::from_seed_b64(&id, &raw)?))
                }
            };
            Ok(Some(Arc::new(BundleSigner::Development {
                ed25519,
                ml_dsa,
            })))
        }
        SignerChoice::OpenBao(cfg) => Ok(Some(Arc::new(BundleSigner::OpenBao(
            TransitSigner::new(cfg)?,
        )))),
    }
}

#[cfg(test)]
#[path = "signer_tests.rs"]
mod signer_tests;
