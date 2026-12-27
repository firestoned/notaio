// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The consumer loop (ADR-0008): verify a bundle, check it against the persisted version floor,
//! record the new floor, and only then act on it. mediatore, mediatore-guest and the gateway do
//! exactly this, with their own way of obtaining the envelope and the trusted keys.
//!
//! ```sh
//! cargo run -p sandboxpolicy-bundle --example verify_and_record -- \
//!     bundle.dsse.json <key-id> <public-key-base64> <ml-dsa-key-id> <ml-dsa-public-key-base64> \
//!     /var/lib/consumer/floor.json <namespace> <policy>
//! ```
//!
//! `bundle.dsse.json` is the `bundle.dsse.json` key of a published `<policy>-bundle` ConfigMap,
//! and `<namespace>` and `<policy>` name the policy you asked for: a bundle signed for any other
//! policy is refused (ADR-0008, decision 7). A consumer trusts two keys, the signer's Ed25519 key
//! and its ML-DSA-65 key, and a bundle must carry a valid signature from each (ADR-0030): that is
//! the verifier's default, and this example changes nothing about it.
//!
//! The envelope is read the way a consumer should read one (ADR-0044): never more than
//! `MAX_ENVELOPE_BYTES` from the file, and through `Envelope::from_json`, which refuses an envelope
//! over that size before parsing it and one with more than `MAX_SIGNATURES` signature entries.
//! Exit codes: 0 accepted, 1 refused, 2 bad arguments or unreadable input.

use std::io::Read as _;
use std::path::Path;
use std::process::ExitCode;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use jiff::Timestamp;
use sandboxpolicy_bundle::floor::{accept, FileFloor};
use sandboxpolicy_bundle::{Envelope, SignatureAlgorithm, TrustedKeys, MAX_ENVELOPE_BYTES};

const EXIT_REFUSED: u8 = 1;
const EXIT_USAGE: u8 = 2;

/// One trusted key from the command line: its id and its base64 public key.
struct KeyArg<'a> {
    id: &'a str,
    public_b64: &'a str,
    algorithm: SignatureAlgorithm,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [envelope, key_id, public_key, ml_key_id, ml_public_key, floor, namespace, name] =
        args.as_slice()
    else {
        eprintln!(
            "usage: verify_and_record <envelope.json> <key-id> <public-key-base64> \
             <ml-dsa-key-id> <ml-dsa-public-key-base64> <floor.json> <namespace> <policy>"
        );
        return ExitCode::from(EXIT_USAGE);
    };
    let keys = [
        KeyArg {
            id: key_id,
            public_b64: public_key,
            algorithm: SignatureAlgorithm::Ed25519,
        },
        KeyArg {
            id: ml_key_id,
            public_b64: ml_public_key,
            algorithm: SignatureAlgorithm::MlDsa65,
        },
    ];
    match run(envelope, &keys, floor, (namespace, name)) {
        Ok(Ok(summary)) => {
            println!("accepted: {summary}");
            ExitCode::SUCCESS
        }
        Ok(Err(refusal)) => {
            // Keep the last good bundle and carry on: never act on this one.
            eprintln!("refused: {refusal}");
            ExitCode::from(EXIT_REFUSED)
        }
        Err(input) => {
            eprintln!("error: {input}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// The trust store: each key under its own algorithm, never inferred from its length (ADR-0030,
/// decision 4).
fn trust(keys: &[KeyArg<'_>]) -> Result<TrustedKeys, String> {
    let mut trusted = TrustedKeys::new();
    for key in keys {
        let raw = STANDARD
            .decode(key.public_b64.trim())
            .map_err(|e| format!("public key {}: {e}", key.id))?;
        trusted
            .insert_key(key.id, key.algorithm, &raw)
            .map_err(|e| format!("public key {}: {e}", key.id))?;
    }
    Ok(trusted)
}

/// Outer `Err` is bad input; inner `Err` is a refusal by the verifier or the floor.
fn run(
    envelope: &str,
    keys: &[KeyArg<'_>],
    floor: &str,
    (namespace, name): (&str, &str),
) -> Result<Result<String, String>, String> {
    // One byte more than the bound, so an envelope over it is seen as over it, and no more is
    // ever held in memory however large the file is.
    let mut raw = Vec::new();
    std::fs::File::open(envelope)
        .and_then(|f| f.take(MAX_ENVELOPE_BYTES as u64 + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{envelope}: {e}"))?;
    let env = match Envelope::from_json(&raw) {
        Ok(env) => env,
        Err(refusal) => return Ok(Err(refusal.to_string())),
    };
    let keys = trust(keys)?;
    let mut floor = FileFloor::open(Path::new(floor)).map_err(|e| e.to_string())?;

    Ok(
        accept(&env, &keys, Timestamp::now(), namespace, name, &mut floor)
            .map(|p| {
                format!(
                    "{}/{} version {} (uid {}), valid until {}",
                    p.content.policy.namespace,
                    p.content.policy.name,
                    p.meta.version,
                    p.content.policy.uid,
                    p.meta.not_after
                )
            })
            .map_err(|e| e.to_string()),
    )
}
