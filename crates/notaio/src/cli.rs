// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The `notaio` command line (ADR-0006): one binary, the roles as subcommands.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use jiff::Timestamp;

/// How long a bundle stays valid, in seconds. A consumer refuses a bundle past `notAfter`, so this
/// bounds how long a policy that turns invalid stays honoured, and how long the signer may be down
/// before bundles expire (ADR-0018).
pub const ENV_BUNDLE_LIFETIME: &str = "NOTAIO_BUNDLE_LIFETIME_SECONDS";
/// 15 minutes: the shortest lifetime whose signer-outage budget a person can act within
/// (ADR-0018, decision 1).
pub const DEFAULT_BUNDLE_LIFETIME_SECONDS: i64 = 900;
/// Below 5 minutes a brief signer restart already expires bundles (ADR-0018, decision 2).
pub const MIN_BUNDLE_LIFETIME_SECONDS: i64 = 300;
/// Above a day an invalid policy stays honoured long after anyone watches for it (ADR-0018). The
/// same constant consumers refuse a longer lifetime by (ADR-0002, decision 5), so the two cannot
/// drift apart.
pub const MAX_BUNDLE_LIFETIME_SECONDS: i64 = sandboxpolicy_bundle::MAX_BUNDLE_LIFETIME_SECONDS;

/// The bundle lifetime from the raw value of [`ENV_BUNDLE_LIFETIME`], or the default when unset.
///
/// # Errors
/// A value that is not a whole number of seconds, or is outside
/// [`MIN_BUNDLE_LIFETIME_SECONDS`]..=[`MAX_BUNDLE_LIFETIME_SECONDS`]: the controller refuses to
/// start rather than fall back to a lifetime nobody chose (ADR-0018, decision 2).
pub fn bundle_lifetime_seconds(raw: Option<&str>) -> anyhow::Result<i64> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_BUNDLE_LIFETIME_SECONDS);
    };
    let secs: i64 = raw.trim().parse().map_err(|_| {
        anyhow::anyhow!("{ENV_BUNDLE_LIFETIME}={raw:?} is not a whole number of seconds")
    })?;
    if !(MIN_BUNDLE_LIFETIME_SECONDS..=MAX_BUNDLE_LIFETIME_SECONDS).contains(&secs) {
        anyhow::bail!(
            "{ENV_BUNDLE_LIFETIME}={secs} is outside {MIN_BUNDLE_LIFETIME_SECONDS} to \
             {MAX_BUNDLE_LIFETIME_SECONDS} seconds"
        );
    }
    Ok(secs)
}
/// The setting that chose the bundle schema, `v3` or `v4`, in the releases that read both (ADR-0026
/// decision 5). Removed with v3 in release N+2 (decision 9): notaio signs v4 only. Read only to
/// refuse a value that asks for anything else.
pub const ENV_BUNDLE_SCHEMA: &str = "NOTAIO_BUNDLE_SCHEMA";
/// The one value of [`ENV_BUNDLE_SCHEMA`] that still starts the controller: what it does anyway.
const REMOVED_BUNDLE_SCHEMA_HARMLESS: &str = "v4";

/// Checks the removed [`ENV_BUNDLE_SCHEMA`]. `Ok(false)` when it is unset; `Ok(true)` when it is
/// `v4` (surrounding whitespace ignored), which changes nothing and which the caller logs as a
/// setting to delete.
///
/// # Errors
/// Any other value, `v3` above all: an operator still relying on the v3 rollback must not silently
/// get v4, so the controller refuses to start and says why (ADR-0026 decision 9).
pub fn removed_bundle_schema(raw: Option<&str>) -> anyhow::Result<bool> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    if raw.trim() == REMOVED_BUNDLE_SCHEMA_HARMLESS {
        return Ok(true);
    }
    anyhow::bail!(
        "{ENV_BUNDLE_SCHEMA}={raw:?}: the variable was removed in this release and v3 is no \
         longer signed; notaio signs bundle schema v4 only (ADR-0026). Every consumer must run \
         v0.9.0 or later; then delete {ENV_BUNDLE_SCHEMA}"
    )
}

/// The platform audience namespace (ADR-0020, decision 2). Unset, `SandboxAudience` is not
/// reconciled and policies behave as before the ADR; set, every audience rule applies. No default:
/// the consumer names the same namespace, and a guess on either side is a refusal.
pub const ENV_AUDIENCE_PLATFORM_NAMESPACE: &str = "NOTAIO_AUDIENCE_PLATFORM_NAMESPACE";
/// The longest Kubernetes namespace name (an RFC 1123 label).
const MAX_NAMESPACE_LEN: usize = 63;

/// The platform audience namespace from the raw value of [`ENV_AUDIENCE_PLATFORM_NAMESPACE`]:
/// `None` when unset or empty, which leaves audiences off.
///
/// # Errors
/// A value that is not a Kubernetes namespace name: the controller refuses to start rather than
/// classify audiences against a namespace that cannot exist.
pub fn audience_platform_namespace(raw: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(ns) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let label = ns.len() <= MAX_NAMESPACE_LEN
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !ns.starts_with('-')
        && !ns.ends_with('-');
    if !label {
        anyhow::bail!("{ENV_AUDIENCE_PLATFORM_NAMESPACE}={ns:?} is not a namespace name");
    }
    Ok(Some(ns.to_string()))
}

/// Whether the controller may start with the audience catalog as configured (ADR-0020 decision 2,
/// amended): `platform` is the parsed [`ENV_AUDIENCE_PLATFORM_NAMESPACE`], `audiences_present`
/// whether the cluster holds any `SandboxAudience`. Set, or unset with none present, it starts.
///
/// # Errors
/// Unset while audiences exist: a variable dropped in an upgrade or a Deployment patch would
/// otherwise turn L027, L028 and the definition half of L014 off for every policy, so the
/// controller refuses to start and says how to proceed.
pub fn audience_catalog_check(
    platform: Option<&str>,
    audiences_present: bool,
) -> anyhow::Result<()> {
    if platform.is_some() || !audiences_present {
        return Ok(());
    }
    anyhow::bail!(
        "{ENV_AUDIENCE_PLATFORM_NAMESPACE} is unset, but the cluster holds SandboxAudience objects: \
         without it no policy grant is checked against its audience's definition (L027, L028, L014). \
         Set it to the platform audience namespace, or delete every SandboxAudience to run without \
         audience definitions (ADR-0020)"
    )
}

/// The prefixes every approval reference must start with (ADR-0056, L048), comma separated, for
/// example the pull request path of the policy repository. Unset or empty, an approval reference
/// is checked for its shape alone.
pub const ENV_APPROVAL_REFERENCE_PREFIXES: &str = "NOTAIO_APPROVAL_REFERENCE_PREFIXES";

/// Validates each allowed approval reference prefix (ADR-0056 decision 2): an `https://` link
/// ending in `/`, as `sandboxpolicy_core::lint::approval_prefix_problem` judges it.
///
/// # Errors
/// The first prefix that is not one, with the reason, so a typo never widens or empties the list.
pub fn approval_reference_prefixes(values: &[String]) -> Result<Vec<String>, String> {
    for p in values {
        if let Some(problem) = sandboxpolicy_core::lint::approval_prefix_problem(p) {
            return Err(format!("approval reference prefix {p:?}: {problem}"));
        }
    }
    Ok(values.to_vec())
}

/// The allowed approval reference prefixes from the raw value of
/// [`ENV_APPROVAL_REFERENCE_PREFIXES`]: empty when unset or blank.
///
/// # Errors
/// A malformed prefix: the controller refuses to start rather than run with a list other than the
/// one the operator wrote.
pub fn approval_reference_prefixes_from_env(raw: Option<&str>) -> anyhow::Result<Vec<String>> {
    let values: Vec<String> = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect();
    approval_reference_prefixes(&values)
        .map_err(|e| anyhow::anyhow!("{ENV_APPROVAL_REFERENCE_PREFIXES}: {e}"))
}

/// The name of the one `SandboxTrapCatalogue` the controller reconciles, in its own namespace
/// (ADR-0033, decision 3). Unset, no catalogue is read and none is published.
pub const ENV_TRAP_CATALOGUE: &str = "NOTAIO_TRAP_CATALOGUE";
/// The suffix of the Secret a trap catalogue is published to (ADR-0033, decision 6).
pub const TRAP_CATALOGUE_SECRET_SUFFIX: &str = "-traps";

/// Is `s` an RFC 1123 label of at most `max` bytes?
fn is_label(s: &str, max: usize) -> bool {
    s.len() <= max
        && !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// The trap catalogue's name from the raw value of [`ENV_TRAP_CATALOGUE`]: `None` when unset or
/// empty, which leaves catalogues off.
///
/// # Errors
/// A value that is not an RFC 1123 label short enough for `<name>-traps` to be one too: the
/// controller refuses to start rather than publish under a name the consumer cannot name.
pub fn trap_catalogue_name(raw: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(name) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if !is_label(name, MAX_NAMESPACE_LEN - TRAP_CATALOGUE_SECRET_SUFFIX.len()) {
        anyhow::bail!(
            "{ENV_TRAP_CATALOGUE}={name:?} is not a name of at most {} lowercase letters, digits and '-'",
            MAX_NAMESPACE_LEN - TRAP_CATALOGUE_SECRET_SUFFIX.len()
        );
    }
    Ok(Some(name.to_string()))
}

/// Whether the controller offers only post-quantum TLS key exchange groups, so it fails to reach a
/// server that offers none (ADR-0031, decision 3). On by default since ADR-0031 was amended on
/// 2026-12-05; `0` or `false` turns it off for a server older than Kubernetes 1.33 or OpenBao 2.7.
pub const ENV_TLS_REQUIRE_PQ: &str = "NOTAIO_TLS_REQUIRE_PQ";

/// [`ENV_TLS_REQUIRE_PQ`]: unset or empty is on (fail closed, the post-quantum rule); `1` and
/// `true` are on, `0` and `false` off.
///
/// # Errors
/// Any other value, naming the variable: a typo must stop the controller, never be read as off.
pub fn tls_require_pq(raw: Option<&str>) -> anyhow::Result<bool> {
    match raw.unwrap_or_default() {
        "" | "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => anyhow::bail!("{ENV_TLS_REQUIRE_PQ}={other:?}: use true or false"),
    }
}

/// `1` for JSON logs.
pub const ENV_LOG_JSON: &str = "NOTAIO_LOG_JSON";
/// The health and metrics listener's address (ADR-0010). Default `crate::http::DEFAULT_ADDR`.
pub const ENV_HTTP_ADDR: &str = "NOTAIO_HTTP_ADDR";
/// The pod's name, from the downward API: this replica's identity in leader election (ADR-0011)
/// and in the Events it records. Required by `notaio controller`.
pub const ENV_POD_NAME: &str = "NOTAIO_POD_NAME";
/// The namespace that holds the leader Lease: the pod's own, from the downward API.
pub const ENV_NAMESPACE: &str = "NOTAIO_NAMESPACE";
pub const DEFAULT_NAMESPACE: &str = "notaio-system";

#[derive(Debug, Parser)]
#[command(
    name = "notaio",
    version,
    about = "Sandbox policy compiler and validator"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the controller: watch policy objects, publish signed bundles.
    Controller,
    /// Check SandboxProfile, SandboxPolicy, KnobGrant, ExposureCeiling and SandboxAudience files,
    /// for pull requests.
    Lint(LintArgs),
}

#[derive(Debug, clap::Args)]
pub struct LintArgs {
    /// Files or directories to check. Directories are searched for *.yaml and *.yml.
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
    /// Evaluate grants at this instant (RFC 3339) instead of now.
    #[arg(long)]
    pub now: Option<Timestamp>,
    /// The platform audience namespace (ADR-0020), as the controller's
    /// NOTAIO_AUDIENCE_PLATFORM_NAMESPACE. With it, SandboxAudience objects are linted and policy
    /// grants are checked against their definitions; without it, neither is.
    #[arg(long)]
    pub platform_audience_namespace: Option<String>,
    /// A prefix every approval reference must start with (ADR-0056, L048), as the controller's
    /// NOTAIO_APPROVAL_REFERENCE_PREFIXES; repeat it for several. Each is an https:// link ending
    /// in /. Without it, a reference is checked for its shape alone.
    #[arg(long = "approval-reference-prefix", value_name = "PREFIX")]
    pub approval_reference_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Sarif,
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod cli_tests;
