// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Any bytes as a payload, correctly signed by a trusted Ed25519 key, so the checks behind the
//! signature run on them: payload JSON, schema, digest, lifetime and version. The first byte
//! picks the v4 or v5 payload type. Verified with `Any`, which accepts the one Ed25519 half: the
//! hybrid rule is not under test here, the payload checks are.
#![no_main]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use libfuzzer_sys::fuzz_target;
use notaio_fuzz::{ed25519_signer, options, pae, trusted_keys};
use sandboxpolicy_bundle::{
    verify_bundle, Envelope, Signature, SignatureRequirement, Signer as _, PAYLOAD_TYPE_V4,
    PAYLOAD_TYPE_V5,
};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let payload_type = if selector % 2 == 0 { PAYLOAD_TYPE_V4 } else { PAYLOAD_TYPE_V5 };
    let signer = ed25519_signer();
    let Ok(sig) = signer.sign(&pae(payload_type, payload)) else {
        return;
    };
    let env = Envelope {
        payload_type: payload_type.to_string(),
        payload: STANDARD.encode(payload),
        signatures: vec![Signature {
            keyid: signer.key_id().to_string(),
            sig: STANDARD.encode(sig),
        }],
    };
    let opts = options().with_signatures(SignatureRequirement::Any);
    let _ = verify_bundle(&env, trusted_keys(), &opts);
});
