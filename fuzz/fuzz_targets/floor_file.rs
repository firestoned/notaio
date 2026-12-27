// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Any bytes as a consumer's version floor file. `FileFloor::open` either reads it or refuses
//! it; it never panics, and a file it refuses is never read as an empty floor.
#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sandboxpolicy_bundle::floor::{FileFloor, VersionFloor as _};

fn path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| std::env::temp_dir().join(format!("notaio-fuzz-floor-{}.json", std::process::id())))
}

fuzz_target!(|data: &[u8]| {
    if std::fs::write(path(), data).is_err() {
        return;
    }
    let Ok(floor) = FileFloor::open(path()) else {
        return;
    };
    let _ = floor.get("default", "policy");
});
