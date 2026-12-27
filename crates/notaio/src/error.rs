// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("kubernetes api error: {0}")]
    Kube(#[from] kube::Error),
    #[error("bundle error: {0}")]
    Bundle(#[from] sandboxpolicy_bundle::BundleError),
    #[error("serialisation error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("object has no namespace")]
    NoNamespace,
    #[error("signing failed: {0}")]
    Signing(#[from] notaio::openbao::SignError),
    /// The envelope the signer returned does not verify, both halves required, under the
    /// signer's own public keys: nothing is published (ADR-0045).
    #[error("signing failed: the signed envelope does not verify under the signer's own public keys: {0}")]
    Unverified(sandboxpolicy_bundle::BundleError),
}
