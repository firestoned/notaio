// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Any JSON through the JCS canonicaliser the bundle digest rests on. Nothing may panic, and
//! canonical form is a fixed point: canonicalising the canonical bytes again changes nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sandboxpolicy_bundle::jcs::canonicalize;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let Ok(canonical) = canonicalize(&value) else {
        return;
    };
    let again: serde_json::Value =
        serde_json::from_slice(&canonical).expect("canonical JSON parses");
    let twice = canonicalize(&again).expect("canonical JSON canonicalises");
    assert_eq!(canonical, twice, "JCS is not a fixed point");
});
