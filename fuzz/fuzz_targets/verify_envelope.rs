// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Any bytes as an envelope, read and verified the way a consumer does: `Envelope::from_json`,
//! then `verify_bundle` with the hybrid default. Nothing may panic, and nothing unsigned by the
//! fixed keys may verify.
#![no_main]

use libfuzzer_sys::fuzz_target;
use notaio_fuzz::{options, trusted_keys};
use sandboxpolicy_bundle::{verify_bundle, Envelope};

fuzz_target!(|data: &[u8]| {
    let Ok(env) = Envelope::from_json(data) else {
        return;
    };
    let verified = verify_bundle(&env, trusted_keys(), &options());
    assert!(verified.is_err(), "an envelope the fuzzer made up verified under the hybrid default");
});
