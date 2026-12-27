// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! What the fuzz targets share: fixed keys, a fixed clock, and DSSE's pre-authentication
//! encoding, so a target can sign whatever payload the fuzzer makes up and reach the checks that
//! run only behind a valid signature.

use std::sync::OnceLock;

use jiff::Timestamp;
use sandboxpolicy_bundle::{Ed25519Signer, MlDsa65Signer, TrustedKeys, VerifyOptions};

/// Key ids of the fixed keys. Never trusted by anything outside these targets.
pub const ED25519_KEY_ID: &str = "fuzz-ed25519";
pub const ML_DSA_KEY_ID: &str = "fuzz-ml-dsa-65";
const ED25519_SEED: [u8; 32] = [1; 32];
const ML_DSA_SEED: [u8; 32] = [2; 32];
/// A fixed `now`, so a run is reproducible from its input alone.
const NOW_SECONDS: i64 = 1_800_000_000;

/// The Ed25519 signer whose public key [`trusted_keys`] trusts.
pub fn ed25519_signer() -> &'static Ed25519Signer {
    static SIGNER: OnceLock<Ed25519Signer> = OnceLock::new();
    SIGNER.get_or_init(|| Ed25519Signer::from_seed(ED25519_KEY_ID, ED25519_SEED))
}

/// Both halves of a hybrid key, trusted under their key ids. Built once: ML-DSA key generation
/// is slow next to one fuzz iteration.
pub fn trusted_keys() -> &'static TrustedKeys {
    static KEYS: OnceLock<TrustedKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut keys = TrustedKeys::new();
        let ml_dsa = MlDsa65Signer::from_seed(ML_DSA_KEY_ID, ML_DSA_SEED);
        // The fixed keys are valid by construction; a failure here is a broken harness, and
        // panicking is how a fuzz target reports one.
        keys.insert(ED25519_KEY_ID, ed25519_signer().verifying_key_bytes())
            .expect("the fixed Ed25519 key is valid");
        keys.insert_ml_dsa_65(ML_DSA_KEY_ID, &ml_dsa.verifying_key_bytes())
            .expect("the fixed ML-DSA-65 key is valid");
        keys
    })
}

/// The consumer defaults at the fixed `now`: both halves of a hybrid required.
pub fn options() -> VerifyOptions {
    let now = Timestamp::from_second(NOW_SECONDS).expect("the fixed clock is a valid timestamp");
    VerifyOptions::at(now)
}

/// DSSE pre-authentication encoding (DSSE v1), what a signature covers.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + payload_type.len() + 32);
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
