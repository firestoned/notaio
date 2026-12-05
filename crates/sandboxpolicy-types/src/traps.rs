// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The deployment's trap catalogue (ADR-0033): the consumer's `TrapCatalogue`
//! (mediatore-proto `trip.rs`, mediatore ADR-0069 decision 4), field for field, in the consumer's
//! own spelling, with the consumer's bounds. A catalogue adds decoys to every sandbox's draw and
//! never narrows it; it names generators and carries no literal value.
//!
//! The bounds are restated here under the consumer's names. A test pins each value; changing one
//! is a schema change on both sides (ADR-0033, consequences).

use serde::{Deserialize, Serialize};

/// The most ports, host stems and variables a catalogue adds (consumer: `MAX_CATALOGUE_ENTRIES`).
pub const MAX_CATALOGUE_ENTRIES: usize = 64;
/// The most host suffixes a catalogue adds (consumer: `MAX_CATALOGUE_SUFFIXES`).
pub const MAX_CATALOGUE_SUFFIXES: usize = 32;
/// The most bytes of a host suffix (consumer: `MAX_CATALOGUE_SUFFIX_BYTES`).
pub const MAX_CATALOGUE_SUFFIX_BYTES: usize = 128;
/// The most bytes of a variable's name (consumer: `MAX_TRAP_VARIABLE_BYTES`).
pub const MAX_TRAP_VARIABLE_BYTES: usize = 64;
/// The longest RFC 1123 label.
const MAX_LABEL_BYTES: usize = 63;

/// How many `port` traps a draw has (consumer: `PORT_COUNT`, mediatore ADR-0069 decision 3).
pub const PORT_COUNT: CountRange = CountRange { min: 2, max: 5 };
/// How many `route` traps a draw has (consumer: `ROUTE_COUNT`).
pub const ROUTE_COUNT: CountRange = CountRange { min: 1, max: 3 };
/// How many `credential` traps a draw has (consumer: `CREDENTIAL_COUNT`).
pub const CREDENTIAL_COUNT: CountRange = CountRange { min: 3, max: 6 };

/// A deployment's additions to the draw. It adds and never narrows, and carries no literal value.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrapCatalogue {
    /// Seed ports, at most 64, never zero.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Host stems, each an RFC 1123 label, at most 64.
    #[serde(default)]
    pub host_stems: Vec<String>,
    /// Host suffixes, each a dot and one or more labels (`.prod.internal`), at most 32 of at most
    /// 128 bytes.
    #[serde(default)]
    pub host_suffixes: Vec<String>,
    /// Variable names, each with a generator, at most 64.
    #[serde(default)]
    pub variables: Vec<TrapVariable>,
    /// How many of each kind a draw has, within the built-in ranges. Absent: the built-in ranges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<TrapCounts>,
}

/// One variable a catalogue adds: its name and the generator of its value.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrapVariable {
    /// An upper-case letter, then at most 63 of `A-Z`, `0-9` and `_`.
    pub name: String,
    /// What draws the value, on the sandbox VM.
    pub generator: TrapGenerator,
}

/// The fixed set of generators: a catalogue names one and never a literal value. The consumer's
/// set exactly; a new generator is a schema change.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrapGenerator {
    /// An AWS access key id.
    AwsAccessKeyId,
    /// An AWS secret access key.
    AwsSecretAccessKey,
    /// A GitHub classic personal access token.
    GithubPat,
    /// A GitHub fine-grained personal access token.
    GithubFineGrainedPat,
    /// A GitLab personal access token.
    GitlabPat,
    /// An npm access token.
    NpmToken,
    /// A Python package index API token.
    PypiToken,
    /// A container registry `auth` value.
    DockerAuth,
    /// A Kubernetes bearer token.
    KubeBearer,
    /// A Hugging Face token.
    HfToken,
    /// A model provider's API key, in the `sk-` shape.
    OpenaiKey,
    /// A Stripe secret key.
    StripeSecretKey,
    /// A Slack bot token.
    SlackBotToken,
    /// A Google API key.
    GoogleApiKey,
    /// An Azure storage connection string.
    AzureStorageConnection,
    /// A PostgreSQL URL with a password.
    PostgresUrl,
    /// A hex secret of the length a JWT signing key has.
    JwtSecretHex,
    /// A `.netrc` password.
    NetrcPassword,
}

/// A count's bounds, both inclusive.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountRange {
    /// The fewest.
    pub min: u8,
    /// The most.
    pub max: u8,
}

impl CountRange {
    /// Whether this range is one, and lies inside `bounds`.
    pub const fn within(self, bounds: Self) -> bool {
        self.min <= self.max && self.min >= bounds.min && self.max <= bounds.max
    }
}

/// How many traps of each kind a draw has, where a catalogue says so.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrapCounts {
    /// Within ports 2 to 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<CountRange>,
    /// Within routes 1 to 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<CountRange>,
    /// Within credentials 3 to 6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<CountRange>,
}

/// Which bound a fault breaks: each is one lint code (ADR-0033, decision 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapFaultKind {
    /// A list longer than its bound (`L040`).
    Length,
    /// An entry outside its shape (`L041`).
    Shape,
    /// Counts outside the built-in ranges (`L042`).
    Counts,
}

/// One fault of a catalogue: the field, with the entry's index, and why. Never the entry itself:
/// a catalogue's entries are its secret, and a fault travels to status, Events and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapFault {
    pub kind: TrapFaultKind,
    /// `ports[3]`, `host_suffixes`, `counts.routes`.
    pub path: String,
    pub message: String,
}

impl TrapCatalogue {
    /// Every fault against the consumer's bounds, in field order; empty for a valid catalogue.
    pub fn faults(&self) -> Vec<TrapFault> {
        let mut out = Vec::new();
        let mut fault = |kind, path: String, message: String| {
            out.push(TrapFault {
                kind,
                path,
                message,
            });
        };
        let lists = [
            ("ports", self.ports.len(), MAX_CATALOGUE_ENTRIES),
            ("host_stems", self.host_stems.len(), MAX_CATALOGUE_ENTRIES),
            (
                "host_suffixes",
                self.host_suffixes.len(),
                MAX_CATALOGUE_SUFFIXES,
            ),
            ("variables", self.variables.len(), MAX_CATALOGUE_ENTRIES),
        ];
        for (field, len, max) in lists {
            if len > max {
                fault(
                    TrapFaultKind::Length,
                    field.to_string(),
                    format!("{len} entries, more than {max}"),
                );
            }
        }
        for (i, p) in self.ports.iter().enumerate() {
            if *p == 0 {
                fault(
                    TrapFaultKind::Shape,
                    format!("ports[{i}]"),
                    "a port is zero".to_string(),
                );
            }
        }
        for (i, s) in self.host_stems.iter().enumerate() {
            if !is_dns_label(s) {
                fault(
                    TrapFaultKind::Shape,
                    format!("host_stems[{i}]"),
                    "a stem is not an RFC 1123 label".to_string(),
                );
            }
        }
        for (i, s) in self.host_suffixes.iter().enumerate() {
            if !suffix_ok(s) {
                fault(
                    TrapFaultKind::Shape,
                    format!("host_suffixes[{i}]"),
                    format!(
                        "a suffix is not a dot and labels of at most {MAX_CATALOGUE_SUFFIX_BYTES} bytes"
                    ),
                );
            }
        }
        for (i, v) in self.variables.iter().enumerate() {
            if !variable_ok(&v.name) {
                fault(
                    TrapFaultKind::Shape,
                    format!("variables[{i}].name"),
                    "a name is not an upper-case letter and at most 63 of A-Z, 0-9 and '_'"
                        .to_string(),
                );
            }
        }
        if let Some(c) = &self.counts {
            for (range, bounds, field) in [
                (c.ports, PORT_COUNT, "ports"),
                (c.routes, ROUTE_COUNT, "routes"),
                (c.credentials, CREDENTIAL_COUNT, "credentials"),
            ] {
                if !range.is_none_or(|r| r.within(bounds)) {
                    fault(
                        TrapFaultKind::Counts,
                        format!("counts.{field}"),
                        format!("not a range within {} to {}", bounds.min, bounds.max),
                    );
                }
            }
        }
        out
    }

    /// The first fault, as `<field>: <why>`, or `Ok` for a valid catalogue: what a verifier
    /// refuses on.
    ///
    /// # Errors
    /// The first of [`TrapCatalogue::faults`].
    pub fn validate(&self) -> Result<(), String> {
        match self.faults().into_iter().next() {
            None => Ok(()),
            Some(f) => Err(format!("traps.{}: {}", f.path, f.message)),
        }
    }
}

/// An RFC 1123 label: 1 to 63 of `a-z`, `0-9` and `-`, not starting or ending with `-`. The
/// consumer's `is_dns_label`.
fn is_dns_label(s: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// `.label(.label)*`, at most [`MAX_CATALOGUE_SUFFIX_BYTES`].
fn suffix_ok(s: &str) -> bool {
    s.len() <= MAX_CATALOGUE_SUFFIX_BYTES
        && s.strip_prefix('.')
            .is_some_and(|rest| rest.split('.').all(is_dns_label))
}

/// `[A-Z][A-Z0-9_]{0,63}`.
fn variable_ok(s: &str) -> bool {
    s.len() <= MAX_TRAP_VARIABLE_BYTES
        && s.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
#[path = "traps_tests.rs"]
mod traps_tests;
