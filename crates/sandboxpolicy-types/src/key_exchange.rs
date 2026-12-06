// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! How the consumer negotiates the key exchange with an upstream a bundle names (ADR-0034):
//! mediatore's per-upstream `key_exchange` setting (its ADR-0087, decision 4), signed so that only
//! the author of the audience or the policy decides it. notaio carries the setting; it never opens
//! a connection for it.

use serde::{Deserialize, Serialize};

/// The key exchange a consumer offers an upstream. Written in kebab-case. Absent means
/// `hybrid-first`, and only `hybrid-only` is serialised, so a definition or an egress entry
/// without it keeps its canonical bytes (ADR-0034, decision 3). Any other value does not parse:
/// it is refused, never read as the default (decision 4).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchange {
    /// `X25519MLKEM768` offered first and the classical groups after it: an upstream without
    /// ML-KEM still gets a session. The default.
    #[default]
    HybridFirst,
    /// `X25519MLKEM768` alone: an upstream that cannot negotiate it fails the handshake, so
    /// nothing sent to it is ever classical.
    HybridOnly,
}

impl KeyExchange {
    /// The setting as written in YAML and JSON.
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyExchange::HybridFirst => "hybrid-first",
            KeyExchange::HybridOnly => "hybrid-only",
        }
    }

    /// The setting written as `s`, if it is one.
    pub fn parse(s: &str) -> Option<Self> {
        [KeyExchange::HybridFirst, KeyExchange::HybridOnly]
            .into_iter()
            .find(|k| k.as_str() == s)
    }

    /// Is this the default, `hybrid-first`? Used to leave the field out of what is signed and
    /// stored.
    pub fn is_hybrid_first(&self) -> bool {
        *self == KeyExchange::HybridFirst
    }

    /// Is this `hybrid-only`, the value that moves a bundle to the newer schema (ADR-0034,
    /// decisions 5 and 6)?
    pub fn is_hybrid_only(&self) -> bool {
        *self == KeyExchange::HybridOnly
    }
}

#[cfg(test)]
#[path = "key_exchange_tests.rs"]
mod key_exchange_tests;
