// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Lint rules. Every rule has a stable code so findings can be documented, tested and alerted on.
//!
//! | Code | Rule |
//! | ---- | ---- |
//! | L001 | Unknown knob id |
//! | L002 | Step above the loosest step the knob has |
//! | L003 | Toxic combination: sensitive data, untrusted content and an outbound channel together |
//! | L004 | Lab-only knob relaxed on a profile that is not `LabOnly` |
//! | L005 | Audience set does not fit K5.3, or an audience is malformed or a wildcard |
//! | L006 | Write access without K5.2, or token TTL above the K5.1 ceiling |
//! | L007 | Egress entry does not fit K4.1, or its host is not a lowercase name or is an IP literal in any spelling |
//! | L008 | Tool entry does not fit K1.3, or is not pinned by digest |
//! | L009 | Lease or budget above the K7.3 or K4.3 ceiling |
//! | L010 | Policy binds no subjects |
//! | L011 | Grant is not exactly one step above the profile, or duplicates another grant |
//! | L012 | Grant outlives the maximum lifetime for its target step |
//! | L013 | Grant lacks an approval from a required role |
//! | L014 | The policy's exposure is not covered by its approved ceiling |
//! | L015 | The policy has no approved ceiling |
//! | L016 | The ceiling lacks an approval from the `Security` role with a reference |
//! | L017 | An audience endpoint or rule is malformed (a host that is not a lowercase name, or is an IP literal in any spelling, included), a rule path past its bounds included (more than one `**`, 64 segments or 1024 bytes) |
//! | L018 | An endpoint is reachable two ways: in two audiences, or in an audience and direct egress |
//! | L019 | A direct egress entry the gateway cannot enforce: method and path rules, or a wildcard host |
//! | L020 | A policy on a `LabOnly` profile exposes an audience its ceiling does not classify `LabOnly` |
//! | L021 | Two ceilings classify the same audience differently (a warning, from `notaio lint`) |
//! | L022 | A team audience with a backend other than `secret` or `none` |
//! | L023 | A team audience with an `openbao` source |
//! | L024 | A team audience and a platform audience with the same name (on the newcomer) |
//! | L025 | An endpoint held by two audiences visible from one namespace (on the newcomer) |
//! | L026 | A header name that is not a lowercase token or is reserved, or a header value that is not printable ASCII |
//! | L027 | A policy grants an audience no definition is visible for, or a team audience from another namespace |
//! | L028 | A grant's endpoints, rules or token lifetime wider than its audience's definition |
//! | L029 | A team audience placed in the proxy (a warning, it publishes) |
//! | L037 | A registry audience (`role: registry`) with no rules, or a rule that is not `GET` or `HEAD` on a path under `/v2/` |
//! | L038 | An audience `caSha256` that is not 64 lowercase hexadecimal characters, or one without `caRef` (a `caRef` without `caSha256` is a warning, it publishes) |
//! | L039 | A registry audience (`role: registry`) marked `traps.body: skip` |
//! | L040 | A trap catalogue list longer than its bound: 64 ports, host stems or variables; 32 host suffixes |
//! | L041 | A trap catalogue entry outside its shape: a port of zero, a host stem that is not an RFC 1123 label, a host suffix that is not a dot and labels of at most 128 bytes, a variable name that is not an upper-case letter then at most 63 of `A-Z`, `0-9` and `_` |
//! | L042 | Trap catalogue counts outside the built-in ranges (ports 2 to 5, routes 1 to 3, credentials 3 to 6), or with `min` above `max` |
//! | L031 | Two included policies supply the same audience, egress endpoint or tool, and the including policy does not declare it |
//! | L032 | An include that has includes of its own, more than four includes, one named twice, or includes on a policy with `publish: false` |
//! | L033 | The including policy's groups are not all in an included policy's groups |
//! | L034 | A subject group that is empty, has leading or trailing whitespace, holds a pattern character (`*?[]{}`), or repeats another |
//! | L043 | A policy, audience, grant or ceiling list longer than its bound: 32 audiences or rules, 16 endpoints, headers or approvals, 32 scopes, 64 groups, egress entries or tools; a ceiling's audiences, egress hosts and tools five times the policy's, and 16 profiles |
//! | L044 | A grant with `access: Read` and a rule that does not read (`GET`, `HEAD`, or `POST` to a path ending in `/git-upload-pack`, a git fetch), or with no rules where they do not resolve to such rules of its definition |
//! | L045 | A ceiling serial (`sandbox.firestoned.io/ceiling-serial`) that is not a decimal integer from 1 to 2^53 - 1 |
//! | L046 | A policy whose profile its ceiling does not list, or a `LabOnly` profile under a ceiling that lists none (with none listed, any other profile is a warning, it publishes) |
//! | L048 | An approval reference, on a grant or a ceiling, that is not an `https://` link with one spelling (a lowercase host name, no user information, a path with no empty, `.` or `..` segment, no `%` escape, at most 512 bytes), or outside the operator's allowed prefixes |
//!
//! L022 to L029 and the definition half of L014 are ADR-0020's, and apply only once the platform
//! audience namespace is configured (`crate::audience`). L031 to L033 are ADR-0023's and are found
//! by `crate::compose`. L034 is ADR-0024's. Reserved by proposed ADRs, not implemented: L030
//! (ADR-0019), L035 and L036 (ADR-0025). L037 is ADR-0022's, L038 is ADR-0027's
//! and L039 is ADR-0029's; all three apply with the audience rules. ADR-0029 also adds the tripwire
//! mark to the definition half of L014. L040 to L042 are ADR-0033's, on a `SandboxTrapCatalogue`
//! (`crate::traps`). L043 is ADR-0039's, which also bounds a rule's path under L017 (one `**`,
//! 64 segments, 1024 bytes). L044 is ADR-0042's, found by `evaluate`, where a grant's definition is
//! known. L045 is ADR-0043's, on the ceiling's serial; the comparison with the recorded serial has
//! no code, since it needs history a lint run does not have. L046 is ADR-0048's, checked with the
//! ceiling. ADR-0049 tightens L007 and L017: an endpoint host is a lowercase name, and one whose
//! last label is numeric is an IP literal. L048 is ADR-0056's, checked by `evaluate` on every
//! approval of a grant and of the policy's ceiling; ADR-0056 also makes L016 need a reference.
//! L047 was never assigned and stays unused, so no code is reused. The next free code is L049.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_api::{
    Approval, CeilingAudience, ExposureCeiling, ExposureCeilingSpec, KnobGrantSpec, MaxExposure,
    SandboxPolicySpec, ANN_CEILING_SERIAL, MAX_CEILING_AUDIENCES, MAX_CEILING_EGRESS_HOSTS,
    MAX_CEILING_PROFILES, MAX_CEILING_TOOLS,
};
use sandboxpolicy_bundle::jcs::MAX_SAFE_INTEGER;
use sandboxpolicy_types::{
    Access, AudienceGrant, DataScope, EndpointRule, KnobId, Role, Step, MAX_APPROVALS,
    MAX_AUDIENCES, MAX_EGRESS, MAX_ENDPOINTS, MAX_GROUPS, MAX_RULES, MAX_RULE_DOUBLE_STARS,
    MAX_RULE_PATH_BYTES, MAX_RULE_PATH_SEGMENTS, MAX_SCOPES, MAX_TOOLS,
};

use crate::ceilings::Ceilings;
use crate::registry::{self, LAB_ONLY_KNOBS};

/// A grant lifetime is counted in whole days; a timestamp only adds hours (jiff keeps calendar
/// days for zoned time).
const HOURS_PER_DAY: i64 = 24;

/// Every lint rule as `(code, meaning)`, in code order: the table above, as data, for tools that
/// describe findings (`notaio lint --format sarif`).
pub const RULES: &[(&str, &str)] = &[
    ("L001", "Unknown knob id"),
    ("L002", "Step above the loosest step the knob has"),
    (
        "L003",
        "Toxic combination: sensitive data, untrusted content and an outbound channel together",
    ),
    (
        "L004",
        "Lab-only knob relaxed on a profile that is not LabOnly",
    ),
    (
        "L005",
        "Audience set does not fit K5.3, or an audience is malformed or a wildcard",
    ),
    (
        "L006",
        "Write access without K5.2, or token TTL above the K5.1 ceiling",
    ),
    ("L007", "Egress entry does not fit K4.1, or its host is not a lowercase name or is an IP literal in any spelling"),
    (
        "L008",
        "Tool entry does not fit K1.3, or is not pinned by digest",
    ),
    ("L009", "Lease or budget above the K7.3 or K4.3 ceiling"),
    ("L010", "Policy binds no subjects"),
    (
        "L011",
        "Grant is not exactly one step above the profile, or duplicates another grant",
    ),
    (
        "L012",
        "Grant outlives the maximum lifetime for its target step",
    ),
    ("L013", "Grant lacks an approval from a required role"),
    (
        "L014",
        "The policy's exposure is not covered by its approved ceiling",
    ),
    ("L015", "The policy has no approved ceiling"),
    (
        "L016",
        "The ceiling lacks an approval from the `Security` role with a reference",
    ),
    (
        "L017",
        "An audience endpoint or rule is malformed (a host that is not a lowercase name, or is an IP literal in any spelling, included), a rule path past its bounds included (more than one `**`, 64 segments or 1024 bytes)",
    ),
    (
        "L018",
        "An endpoint is reachable two ways: in two audiences, or in an audience and direct egress",
    ),
    (
        "L019",
        "A direct egress entry the gateway cannot enforce: method and path rules, or a wildcard host",
    ),
    (
        "L020",
        "A policy on a LabOnly profile exposes an audience its ceiling does not classify LabOnly",
    ),
    (
        "L021",
        "Two ceilings classify the same audience differently",
    ),
    (
        "L022",
        "A team audience with a backend other than `secret` or `none`",
    ),
    ("L023", "A team audience with an `openbao` source"),
    (
        "L024",
        "A team audience and a platform audience with the same name",
    ),
    (
        "L025",
        "An endpoint held by two audiences visible from one namespace",
    ),
    (
        "L026",
        "A header name that is not a lowercase token or is reserved, or a header value that is not printable ASCII",
    ),
    (
        "L027",
        "A policy grants an audience no definition is visible for, or a team audience from another namespace",
    ),
    (
        "L028",
        "A grant's endpoints, rules or token lifetime wider than its audience's definition",
    ),
    (
        "L029",
        "A team audience placed in the proxy",
    ),
    (
        "L037",
        "A registry audience (`role: registry`) with no rules, or a rule that is not `GET` or `HEAD` on a path under `/v2/`",
    ),
    (
        "L038",
        "An audience `caSha256` that is not 64 lowercase hexadecimal characters, or one without `caRef` (a `caRef` without `caSha256` is a warning, it publishes)",
    ),
    (
        "L039",
        "A registry audience (`role: registry`) marked `traps.body: skip`",
    ),
    (
        "L040",
        "A trap catalogue list longer than its bound: 64 ports, host stems or variables; 32 host suffixes",
    ),
    (
        "L041",
        "A trap catalogue entry outside its shape: a port of zero, a host stem that is not an RFC 1123 label, a host suffix that is not a dot and labels of at most 128 bytes, a variable name that is not an upper-case letter then at most 63 of `A-Z`, `0-9` and `_`",
    ),
    (
        "L042",
        "Trap catalogue counts outside the built-in ranges (ports 2 to 5, routes 1 to 3, credentials 3 to 6), or with `min` above `max`",
    ),
    (
        "L031",
        "Two included policies supply the same audience, egress endpoint or tool, and the including policy does not declare it",
    ),
    (
        "L032",
        "An include that has includes of its own, more than four includes, one named twice, or includes on a policy with `publish: false`",
    ),
    (
        "L033",
        "The including policy's groups are not all in an included policy's groups",
    ),
    (
        "L034",
        "A subject group that is empty, has leading or trailing whitespace, holds a pattern character (`*?[]{}`), or repeats another",
    ),
    (
        "L043",
        "A policy, audience, grant or ceiling list longer than its bound: 32 audiences or rules, 16 endpoints, headers or approvals, 32 scopes, 64 groups, egress entries or tools; a ceiling's audiences, egress hosts and tools five times the policy's, and 16 profiles",
    ),
    (
        "L044",
        "A grant with `access: Read` and a rule that does not read (`GET`, `HEAD`, or `POST` to a path ending in `/git-upload-pack`, a git fetch), or with no rules where they do not resolve to such rules of its definition",
    ),
    (
        "L045",
        "A ceiling serial (`sandbox.firestoned.io/ceiling-serial`) that is not a decimal integer from 1 to 2^53 - 1",
    ),
    (
        "L046",
        "A policy whose profile its ceiling does not list, or a LabOnly profile under a ceiling that lists none (with none listed, any other profile is a warning, it publishes)",
    ),
    (
        "L048",
        "An approval reference, on a grant or a ceiling, that is not an `https://` link with one spelling (a lowercase host name, no user information, a path with no empty, `.` or `..` segment, no `%` escape, at most 512 bytes), or outside the operator's allowed prefixes",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub path: String,
    pub message: String,
}

impl Finding {
    pub(crate) fn err(
        code: &'static str,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Finding {
            code,
            severity: Severity::Error,
            path: path.into(),
            message: message.into(),
        }
    }
    pub(crate) fn warn(
        code: &'static str,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Finding {
            severity: Severity::Warning,
            ..Finding::err(code, path, message)
        }
    }
}

pub fn has_errors(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::Error)
}

/// The errors among `findings`, each as `code path: message`, for a `Valid=False` condition.
pub fn summarize(findings: &[Finding]) -> String {
    join_severity(findings, Severity::Error)
}

/// The message of a `Valid=True` condition for a `kind` ("policy", "audience", "profile").
///
/// Without warnings it is `<kind> passes every lint rule`, as before. With warnings it names
/// each, as `summarize` names errors, so an author sees a warning (an unpinned CA, `L038`; no
/// groups bound, `L010`) on the object itself and not only from `notaio lint`. The status and
/// reason stay `True` and `Valid`: a warning publishes.
pub fn valid_message(kind: &str, findings: &[Finding]) -> String {
    let warnings = join_severity(findings, Severity::Warning);
    if warnings.is_empty() {
        return format!("{kind} passes every lint rule");
    }
    format!("{kind} has no lint error, with warnings: {warnings}")
}

fn join_severity(findings: &[Finding], severity: Severity) -> String {
    findings
        .iter()
        .filter(|f| f.severity == severity)
        .map(|f| format!("{} {}: {}", f.code, f.path, f.message))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Step of a knob; absent means the locked default.
pub fn step_of(knobs: &BTreeMap<KnobId, Step>, id: &str) -> Step {
    knobs.get(&KnobId::new(id)).copied().unwrap_or(Step::R0)
}

/// The three legs of the exfiltration triangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Triangle {
    pub sensitive_data: bool,
    pub untrusted_content: bool,
    pub outbound_channel: bool,
}

impl Triangle {
    pub fn complete(&self) -> bool {
        self.sensitive_data && self.untrusted_content && self.outbound_channel
    }
}

/// Section 9, "No toxic combinations": sensitive data is K2.2 or K5.3 above R0, untrusted content
/// is K1.1 at R2 or above, an outbound channel is K4.1 at R2 or above or any K5.2 write scope. A
/// `LabOnly` profile holds no sensitive data by construction, so its first leg is never active.
pub fn triangle(scope: DataScope, knobs: &BTreeMap<KnobId, Step>) -> Triangle {
    Triangle {
        sensitive_data: scope == DataScope::Internal
            && (step_of(knobs, "K2.2") > Step::R0 || step_of(knobs, "K5.3") > Step::R0),
        untrusted_content: step_of(knobs, "K1.1") >= Step::R2,
        outbound_channel: step_of(knobs, "K4.1") >= Step::R2 || step_of(knobs, "K5.2") >= Step::R1,
    }
}

/// Knob level rules: L001, L002, L003, L004. Applies to a profile and to an effective knob set.
pub fn lint_knobs(scope: DataScope, knobs: &BTreeMap<KnobId, Step>) -> Vec<Finding> {
    let mut out = Vec::new();
    for (id, step) in knobs {
        let path = format!("knobs.{id}");
        match registry::knob(id.as_str()) {
            None => out.push(Finding::err("L001", path, "unknown knob")),
            Some(def) => {
                if *step > def.max {
                    out.push(Finding::err(
                        "L002",
                        &path,
                        format!(
                            "{step} is above the loosest step for {} ({})",
                            def.id, def.max
                        ),
                    ));
                }
                if scope != DataScope::LabOnly
                    && LAB_ONLY_KNOBS.contains(&def.id)
                    && *step > Step::R0
                {
                    out.push(Finding::err(
                        "L004",
                        path,
                        format!("{} may only be relaxed on a LabOnly profile", def.id),
                    ));
                }
            }
        }
    }
    let t = triangle(scope, knobs);
    if t.complete() {
        out.push(Finding::err(
            "L003",
            "knobs",
            "sensitive data, untrusted content and an outbound channel are all reachable; \
             keep one of the three at R0",
        ));
    }
    out
}

/// Whether `host` is an IP literal in any spelling a resolver reads as one (ADR-0049): what parses
/// as an `IpAddr`, or a host whose last label is numeric, all decimal digits or `0x` and hex
/// digits. That covers every `inet_aton` shorthand (`2130706433`, `127.1`, `0x7f.0.0.1`,
/// `0177.0.0.1`), since `inet_aton` needs every part to be a number, and a DNS top-level label
/// is never numeric.
pub(crate) fn is_ip_literal(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let last = host.rsplit_once('.').map_or(host, |(_, last)| last);
    is_numeric_part(last)
}

/// One part of an `inet_aton` address: decimal (octal with a leading zero) or `0x` hex.
fn is_numeric_part(part: &str) -> bool {
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
}

/// The longest DNS name, in bytes (RFC 1035).
const MAX_HOST_BYTES: usize = 253;
/// The longest DNS label, in bytes (RFC 1035).
const MAX_LABEL_BYTES: usize = 63;

/// Why `host` is not a lowercase name, if it is not (ADR-0049): ASCII lowercase letters, digits,
/// `-`, `_` and `*` (which the wildcard rules judge), labels of 1 to 63 bytes between single
/// dots, at most 253 bytes. Refused rather than normalised, so every endpoint comparison (L014,
/// L018, L025, L028) compares one spelling, and nothing a terminal or a CI log would read as a
/// control reaches a message.
pub(crate) fn host_problem(host: &str) -> Option<&'static str> {
    let allowed = |b: u8| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'*' | b'.')
    };
    if !host.bytes().all(allowed) {
        return Some(
            "a host is a lowercase name: a-z, 0-9, - and _, no upper case, space or control character",
        );
    }
    if host.len() > MAX_HOST_BYTES
        || host
            .split('.')
            .any(|label| label.is_empty() || label.len() > MAX_LABEL_BYTES)
    {
        return Some(
            "a host is labels of 1 to 63 bytes between single dots, at most 253 bytes, with no leading or trailing dot",
        );
    }
    None
}

/// The longest approval reference L048 accepts, in bytes (ADR-0056). A link to a review fits in
/// far less; the bound keeps a reference from carrying a document.
pub const MAX_APPROVAL_REFERENCE_BYTES: usize = 512;
/// The only scheme an approval reference may use (ADR-0056).
const HTTPS_SCHEME: &str = "https://";

/// The bytes an approval reference may hold (ADR-0056): RFC 3986's unreserved and reserved
/// characters, without `%`, so a reference has one spelling and no escaped dot segment.
fn is_reference_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
}

/// Why `reference` is not a link to a review an approval may cite, if it is not (L048,
/// ADR-0056): an `https://` URL of at most [`MAX_APPROVAL_REFERENCE_BYTES`] URL bytes with no `%`
/// escape, whose host is a lowercase name (never an IP literal or a wildcard) with no user
/// information and an optional port from 1 to 65535, and whose path is not empty and holds no
/// empty, `.` or `..` segment. Refused rather than normalised, so a prefix match (decision 2)
/// compares the one spelling a reader follows.
pub fn approval_reference_problem(reference: &str) -> Option<&'static str> {
    if reference.len() > MAX_APPROVAL_REFERENCE_BYTES {
        return Some("an approval reference is at most 512 bytes");
    }
    if !reference.bytes().all(is_reference_byte) {
        return Some(
            "an approval reference is a URL: letters, digits and -._~:/?#[]@!$&'()*+,;= only, no space, no % escape",
        );
    }
    let Some(rest) = reference.strip_prefix(HTTPS_SCHEME) else {
        return Some("an approval reference is an https:// link to the review");
    };
    let Some((authority, after)) = rest.split_once('/') else {
        return Some("an approval reference names a path after its host");
    };
    if authority.contains('@') {
        return Some("an approval reference carries no user information");
    }
    let host = match authority.split_once(':') {
        None => authority,
        Some((host, port)) => {
            let valid_port = !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p > 0);
            if !valid_port {
                return Some("an approval reference's port is from 1 to 65535");
            }
            host
        }
    };
    if host.is_empty() || host.contains('*') || is_ip_literal(host) {
        return Some("an approval reference's host is a name, never an IP literal or a wildcard");
    }
    if let Some(problem) = host_problem(host) {
        return Some(problem);
    }
    let path = after.split(['?', '#']).next().unwrap_or_default();
    if path.is_empty() {
        return Some("an approval reference names a path after its host");
    }
    // A trailing `/` leaves one empty last segment, which names the same review.
    let segments: Vec<&str> = path.split('/').collect();
    let last = segments.len().saturating_sub(1);
    if segments
        .iter()
        .enumerate()
        .any(|(i, s)| matches!(*s, "." | "..") || (s.is_empty() && i < last))
    {
        return Some("an approval reference's path has no empty, . or .. segment");
    }
    None
}

/// Why `prefix` cannot be an allowed approval reference prefix, if it cannot (ADR-0056 decision
/// 2): it is an approval reference itself, its path may be empty, and it ends in `/`, so
/// `https://bar.foo.io/org/` never admits `https://bar.foo.io/org-other/`.
pub fn approval_prefix_problem(prefix: &str) -> Option<&'static str> {
    if !prefix.ends_with('/') {
        return Some("an approval reference prefix ends in /");
    }
    // A prefix of the host alone has an empty path: check it as the host's root plus one segment.
    let probe = format!("{prefix}x");
    approval_reference_problem(&probe)
}

/// L048 on every approval of a KnobGrant or an ExposureCeiling, whatever its role (ADR-0056):
/// each reference is a link to a review ([`approval_reference_problem`]), and, when `prefixes` is
/// not empty, starts with one of them. The caller validated each prefix with
/// [`approval_prefix_problem`].
pub fn lint_approval_references(approvals: &[Approval], prefixes: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, a) in approvals.iter().enumerate() {
        let path = format!("approvals[{i}].reference");
        if let Some(problem) = approval_reference_problem(&a.reference) {
            out.push(Finding::err("L048", path, problem));
            continue;
        }
        if !prefixes.is_empty() && !prefixes.iter().any(|p| a.reference.starts_with(p.as_str())) {
            out.push(Finding::err(
                "L048",
                path,
                format!(
                    "an approval reference starts with one of the allowed prefixes: {}",
                    prefixes.join(", ")
                ),
            ));
        }
    }
    out
}

/// The host and port of an endpoint, `host:port` with a port from 1 to 65535 and a non-empty host
/// without surrounding spaces; None for anything else (ADR-0013).
fn split_endpoint(e: &str) -> Option<(&str, u16)> {
    let (host, port) = e.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    (!host.is_empty() && host.trim() == host).then_some((host, port))
}

/// An IP literal, bracketed IPv6 included.
fn endpoint_is_ip(host: &str) -> bool {
    is_ip_literal(host.trim_start_matches('[').trim_end_matches(']'))
}

/// Why `e` is not an audience endpoint the proxy can route exactly, if it is not (L017).
pub(crate) fn endpoint_problem(e: &str) -> Option<&'static str> {
    match split_endpoint(e) {
        None => Some("endpoint must be host:port, with a port from 1 to 65535"),
        Some((host, _)) if host.contains('*') => {
            Some("an audience endpoint is an exact name, never a wildcard")
        }
        Some((host, _)) if endpoint_is_ip(host) => {
            Some("an audience endpoint is a name, never an IP literal")
        }
        Some((host, _)) => host_problem(host),
    }
}

/// Why `r` is not a rule mediatore's broker accepts, if it is not: the method is `*` or ASCII
/// letters, and the path is one a request could have: it starts with `/`, has no `.` or `..`
/// segment, no empty segment but a trailing slash's, no backslash or control character, and no
/// escape a consumer refuses. A path a consumer would refuse as a request can never match, yet a
/// coverage check (L028) would read `/v2/../admin/**` as inside `/v2/**`.
///
/// The path is also bounded (ADR-0039): at most [`MAX_RULE_PATH_BYTES`] bytes,
/// [`MAX_RULE_PATH_SEGMENTS`] segments and [`MAX_RULE_DOUBLE_STARS`] `**` segment, as mediatore's
/// `EndpointRule::validate`, so what one rule costs the coverage check is a small constant.
pub(crate) fn rule_problem(r: &EndpointRule) -> Option<String> {
    let method_ok = r.method == "*"
        || (!r.method.is_empty() && r.method.bytes().all(|b| b.is_ascii_alphabetic()));
    if !method_ok {
        return Some("a rule's method is an HTTP method or *".into());
    }
    let Some(rest) = r.path.strip_prefix('/') else {
        return Some("a rule's path starts with /".into());
    };
    if r.path.len() > MAX_RULE_PATH_BYTES {
        return Some(format!(
            "a rule's path is at most {MAX_RULE_PATH_BYTES} bytes"
        ));
    }
    if r.path.chars().any(|c| c == '\\' || c.is_control()) {
        return Some("a rule's path has no backslash or control character".into());
    }
    if !escapes_are_plain(r.path.as_bytes()) {
        return Some(
            "a rule's path has only well-formed % escapes, none decoding to a dot, a slash, a backslash or a control character".into(),
        );
    }
    let mut count = 0;
    let mut double_stars = 0;
    let mut segments = rest.split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        if segment == "." || segment == ".." || (segment.is_empty() && !last) {
            return Some("a rule's path has no . or .. segment and no empty segment".into());
        }
        count += usize::from(!segment.is_empty());
        double_stars += usize::from(segment == "**");
    }
    if count > MAX_RULE_PATH_SEGMENTS {
        return Some(format!(
            "a rule's path has at most {MAX_RULE_PATH_SEGMENTS} segments"
        ));
    }
    if double_stars > MAX_RULE_DOUBLE_STARS {
        return Some(format!(
            "a rule's path has at most {MAX_RULE_DOUBLE_STARS} `**` segment: a second says nothing the first does not"
        ));
    }
    None
}

/// Length of a percent escape: `%` and two hex digits.
const ESCAPE_LEN: usize = 3;
/// Base of the two digits of a percent escape.
const HEX_RADIX: u32 = 16;
/// The first byte that is not an ASCII control character (space).
const FIRST_PRINTABLE: u32 = 0x20;
/// Bytes a rule path may not carry escaped: `.`, `/`, `\` and DEL. A consumer refuses a request
/// path holding them (mediatore's `path_is_canonical`), because an upstream may decode them into
/// another path than the one the rule was matched on.
const REFUSED_ESCAPES: [u32; 4] = [0x2e, 0x2f, 0x5c, 0x7f];

/// Whether every `%` in `path` starts a well-formed escape that decodes to none of
/// [`REFUSED_ESCAPES`] and to no control character.
fn escapes_are_plain(path: &[u8]) -> bool {
    let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(HEX_RADIX));
    let mut i = 0;
    while i < path.len() {
        if path[i] != b'%' {
            i += 1;
            continue;
        }
        let (Some(hi), Some(lo)) = (hex(path.get(i + 1)), hex(path.get(i + ESCAPE_LEN - 1))) else {
            return false;
        };
        let decoded = hi * HEX_RADIX + lo;
        if REFUSED_ESCAPES.contains(&decoded) || decoded < FIRST_PRINTABLE {
            return false;
        }
        i += ESCAPE_LEN;
    }
    true
}

fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Characters a group matcher would read as a pattern. Groups are matched exactly (ADR-0024), so
/// an author who writes one means something the consumer will never do.
const GROUP_PATTERN_CHARS: &[char] = &['*', '?', '[', ']', '{', '}'];

/// L034 (ADR-0024 decision 3): every group is a literal a consumer can match exactly, once. A group
/// is opaque, so nothing is normalised: case and prefixes are the identity provider's spelling.
fn lint_subject_groups(groups: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut first_seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, g) in groups.iter().enumerate() {
        let earlier = first_seen.get(g.as_str()).copied();
        first_seen.entry(g.as_str()).or_insert(i);
        let Some(message) = group_problem(g, earlier) else {
            continue;
        };
        out.push(Finding::err(
            "L034",
            format!("subjects.groups[{i}]"),
            message,
        ));
    }
    out
}

/// What is wrong with one group, if anything; `earlier` is the index of an identical group before
/// it.
fn group_problem(g: &str, earlier: Option<usize>) -> Option<String> {
    if g.is_empty() {
        return Some("an empty group name".to_string());
    }
    if g.trim() != g {
        return Some(format!("{g:?} has leading or trailing whitespace"));
    }
    if g.contains(GROUP_PATTERN_CHARS) {
        return Some(format!(
            "{g:?} holds a pattern character; groups are matched exactly"
        ));
    }
    earlier.map(|first| format!("{g:?} repeats subjects.groups[{first}]"))
}

/// L043 (ADR-0039): the list at `path` holds `len` items, more than its bound `max`. The bound is
/// the CRD's `maxItems`, checked again here so `notaio lint` refuses first and so nothing that
/// compares two lists ever runs on a longer one.
pub(crate) fn list_bound(path: impl Into<String>, len: usize, max: usize) -> Option<Finding> {
    (len > max).then(|| Finding::err("L043", path, format!("at most {max} entries, found {len}")))
}

/// L043 (ADR-0039) on a policy's own lists: subject groups, audience grants and each grant's
/// scopes, endpoints and rules, direct egress entries and each entry's rules, and tools. Checked
/// on each policy as written, never on a composite's effective spec, which merges up to
/// `1 + MAX_INCLUDES` policies' lists.
pub fn lint_policy_bounds(spec: &SandboxPolicySpec) -> Vec<Finding> {
    let mut out: Vec<Finding> = [
        list_bound("subjects.groups", spec.subjects.groups.len(), MAX_GROUPS),
        list_bound("audiences", spec.audiences.len(), MAX_AUDIENCES),
        list_bound("egress", spec.egress.len(), MAX_EGRESS),
        list_bound("tools", spec.tools.len(), MAX_TOOLS),
    ]
    .into_iter()
    .flatten()
    .collect();
    for a in &spec.audiences {
        let path = format!("audiences[{}]", a.name);
        out.extend(
            [
                list_bound(format!("{path}.scopes"), a.scopes.len(), MAX_SCOPES),
                list_bound(
                    format!("{path}.endpoints"),
                    a.endpoints.len(),
                    MAX_ENDPOINTS,
                ),
                list_bound(format!("{path}.rules"), a.rules.len(), MAX_RULES),
            ]
            .into_iter()
            .flatten(),
        );
    }
    for (i, e) in spec.egress.iter().enumerate() {
        out.extend(list_bound(
            format!("egress[{i}].rules"),
            e.rules.len(),
            MAX_RULES,
        ));
    }
    out
}

/// L043 (ADR-0039) on a ceiling's lists. Its audiences, egress hosts and tools may each hold what a
/// composite exposes, its own and each include's.
fn ceiling_bounds(c: &ExposureCeilingSpec) -> Vec<Finding> {
    let mut out: Vec<Finding> = [
        list_bound("audiences", c.audiences.len(), MAX_CEILING_AUDIENCES),
        list_bound(
            "egressHosts",
            c.egress_hosts.len(),
            MAX_CEILING_EGRESS_HOSTS,
        ),
        list_bound("tools", c.tools.len(), MAX_CEILING_TOOLS),
        list_bound("profiles", c.profiles.len(), MAX_CEILING_PROFILES),
        list_bound("approvals", c.approvals.len(), MAX_APPROVALS),
    ]
    .into_iter()
    .flatten()
    .collect();
    for a in &c.audiences {
        out.extend(list_bound(
            format!("audiences[{}].endpoints", a.name),
            a.endpoints.len(),
            MAX_ENDPOINTS,
        ));
    }
    out
}

/// Policy level rules against the effective knobs: L005 to L010, and L034 on the subjects.
/// `uncounted` names the grants K5.3 leaves out (ADR-0028): registry audiences whose credential, if
/// any, is placed at the gateway, known only from the audience catalog, so empty without one.
pub fn lint_policy(
    effective: &BTreeMap<KnobId, Step>,
    spec: &SandboxPolicySpec,
    ceilings: &Ceilings,
    uncounted: &BTreeSet<String>,
) -> Vec<Finding> {
    let mut out = Vec::new();

    if spec.subjects.groups.is_empty() {
        out.push(Finding::warn(
            "L010",
            "subjects.groups",
            "no groups bound: nobody can claim a sandbox under this policy",
        ));
    }
    out.extend(lint_subject_groups(&spec.subjects.groups));

    // Audiences (K5.3, K5.2, K5.1).
    let k53 = step_of(effective, "K5.3");
    let limit = match k53 {
        Step::R0 => Some(0),
        Step::R1 => Some(1),
        _ => None,
    };
    if let Some(n) = limit {
        // A registry that places nothing in the pool VM is outside the audience set (ADR-0028).
        let counted = spec
            .audiences
            .iter()
            .filter(|a| !uncounted.contains(&a.name))
            .count();
        if counted > n {
            out.push(Finding::err(
                "L005",
                "audiences",
                format!(
                    "K5.3 is {k53}: at most {n} audience(s) allowed, found {counted}{}",
                    if counted == spec.audiences.len() {
                        String::new()
                    } else {
                        " (registries placing nothing in the pool VM not counted, ADR-0028)"
                            .to_string()
                    }
                ),
            ));
        }
    }
    let ttl_ceiling = ceilings.token_ttl(step_of(effective, "K5.1"));
    let writes_allowed = step_of(effective, "K5.2") >= Step::R1;
    let mut seen = BTreeSet::new();
    for (i, a) in spec.audiences.iter().enumerate() {
        let path = format!("audiences[{i}]");
        if a.name.trim().is_empty() || a.name.contains('*') {
            out.push(Finding::err(
                "L005",
                &path,
                "audience must be named and never a wildcard",
            ));
        }
        if !seen.insert(a.name.clone()) {
            out.push(Finding::err(
                "L005",
                &path,
                format!("duplicate audience {:?}", a.name),
            ));
        }
        if a.access == Access::Write && !writes_allowed {
            out.push(Finding::err(
                "L006",
                &path,
                "write access needs K5.2 at R1 or above",
            ));
        }
        if let Some(ttl) = a.ttl_seconds {
            if ttl == 0 || ttl > ttl_ceiling {
                out.push(Finding::err(
                    "L006",
                    &path,
                    format!(
                        "ttlSeconds {ttl} must be between 1 and the K5.1 ceiling {ttl_ceiling}"
                    ),
                ));
            }
        }
    }

    // Egress (K4.1).
    let k41 = step_of(effective, "K4.1");
    if k41 == Step::R0 && !spec.egress.is_empty() {
        out.push(Finding::err(
            "L007",
            "egress",
            "K4.1 is R0: no egress entries allowed, all calls are brokered",
        ));
    }
    for (i, e) in spec.egress.iter().enumerate() {
        let path = format!("egress[{i}]");
        match split_endpoint(&e.endpoint) {
            None => out.push(Finding::err(
                "L007",
                &path,
                "endpoint must be host:port, with a port from 1 to 65535",
            )),
            Some((host, _)) => {
                if endpoint_is_ip(host) {
                    out.push(Finding::err(
                        "L007",
                        &path,
                        "direct-IP egress is never allowed, use a name",
                    ));
                } else if let Some(why) = host_problem(host) {
                    out.push(Finding::err("L007", &path, why));
                }
                if host.contains('*') && k41 < Step::R3 {
                    out.push(Finding::err(
                        "L007",
                        &path,
                        "wildcard hosts need K4.1 at R3",
                    ));
                }
                // The gateway admits an exact host:port only (mediatore ADR-0030 decision 3).
                if host.contains('*') {
                    out.push(Finding::warn(
                        "L019",
                        &path,
                        "the gateway matches an exact host:port, so a wildcard host is not served: name each host (an IP literal or a missing port is refused outright, L007)",
                    ));
                }
            }
        }
        if !e.rules.is_empty() && k41 < Step::R2 {
            out.push(Finding::err(
                "L007",
                &path,
                "method and path rules need K4.1 at R2 or above",
            ));
        }
        // The gateway sees an authority, not a path: it cannot hold an entry to some calls, so it
        // does not serve one that asks (mediatore ADR-0030 decision 3). Valid policy, not reached.
        if !e.rules.is_empty() {
            out.push(Finding::warn(
                "L019",
                &path,
                "the gateway does not enforce method and path rules on direct egress, so this entry is not served; reach it as an audience, whose rules the broker's proxy enforces (an IP literal or a missing port is refused outright, L007)",
            ));
        }
        for (j, r) in e.rules.iter().enumerate() {
            if let Some(why) = rule_problem(r) {
                out.push(Finding::err("L007", format!("{path}.rules[{j}]"), why));
            }
        }
    }

    // Audience endpoints and rules (ADR-0013): brokered, so any K4.1 step allows them, but each
    // must be a name the proxy can route exactly.
    for a in &spec.audiences {
        let path = format!("audiences[{}]", a.name);
        for e in &a.endpoints {
            if let Some(why) = endpoint_problem(e) {
                out.push(Finding::err("L017", format!("{path}.endpoints[{e}]"), why));
            }
        }
        for (j, r) in a.rules.iter().enumerate() {
            if let Some(why) = rule_problem(r) {
                out.push(Finding::err("L017", format!("{path}.rules[{j}]"), why));
            }
        }
    }

    // One endpoint, one way (ADR-0013, decision 4).
    let mut owner: BTreeMap<&str, String> = BTreeMap::new();
    let owners = spec
        .audiences
        .iter()
        .flat_map(|a| {
            let unique: BTreeSet<&str> = a.endpoints.iter().map(String::as_str).collect();
            unique
                .into_iter()
                .map(move |e| (e, format!("audience {}", a.name)))
        })
        .chain(
            spec.egress
                .iter()
                .map(|e| (e.endpoint.as_str(), "direct egress".to_string())),
        );
    for (endpoint, by) in owners {
        if let Some(first) = owner.get(endpoint) {
            out.push(Finding::err(
                "L018",
                format!("endpoints[{endpoint}]"),
                format!("reachable through {first} and through {by}"),
            ));
        } else {
            owner.insert(endpoint, by);
        }
    }

    // Tools (K1.3).
    let k13 = step_of(effective, "K1.3");
    if k13 == Step::R0 && !spec.tools.is_empty() {
        out.push(Finding::err(
            "L008",
            "tools",
            "K1.3 is R0: only built-in tools, no tool entries allowed",
        ));
    }
    let mut tool_names = BTreeSet::new();
    for (i, t) in spec.tools.iter().enumerate() {
        let path = format!("tools[{i}]");
        if !valid_digest(&t.manifest_digest) {
            out.push(Finding::err(
                "L008",
                &path,
                "manifestDigest must be sha256:<64 hex>",
            ));
        }
        if !tool_names.insert(t.name.clone()) {
            out.push(Finding::err(
                "L008",
                &path,
                format!("duplicate tool {:?}", t.name),
            ));
        }
    }

    // Lease and budgets (K7.3, K4.3).
    let lease_cap = ceilings.lease_limit(step_of(effective, "K7.3"));
    if let Some(l) = &spec.lease {
        if l.max_duration_seconds == 0 || l.max_duration_seconds > lease_cap.max_duration_seconds {
            out.push(Finding::err(
                "L009",
                "lease.maxDurationSeconds",
                format!(
                    "must be between 1 and the K7.3 ceiling {}",
                    lease_cap.max_duration_seconds
                ),
            ));
        }
        if l.max_concurrent == 0 || l.max_concurrent > lease_cap.max_concurrent {
            out.push(Finding::err(
                "L009",
                "lease.maxConcurrent",
                format!(
                    "must be between 1 and the K7.3 ceiling {}",
                    lease_cap.max_concurrent
                ),
            ));
        }
    }
    if let Some(b) = &spec.budgets {
        let cap = ceilings.egress_limit(step_of(effective, "K4.3"));
        if b.max_egress_bytes > cap {
            out.push(Finding::err(
                "L009",
                "budgets.maxEgressBytes",
                format!("above the K4.3 ceiling {cap}"),
            ));
        }
        if b.max_tool_calls == 0 || b.max_wall_clock_seconds == 0 {
            out.push(Finding::err(
                "L009",
                "budgets",
                "tool call and wall clock budgets must be above zero",
            ));
        }
    }
    out
}

/// Grant rules against the profile's own knob steps: L001, L002, L011, L012, L013. The caller
/// handles expiry and the combined knob lint (L003, L004) when it applies the grant.
///
/// L012 measures the grant's lifetime from `issued_at`, the instant it was created (ADR-0047),
/// never from the instant it is checked: a grant refused for outliving its step stays refused as
/// time passes. The evaluator passes the grant's `creationTimestamp`, no later than `now`.
pub fn lint_grant(
    profile_knobs: &BTreeMap<KnobId, Step>,
    spec: &KnobGrantSpec,
    issued_at: Timestamp,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(def) = registry::knob(spec.knob.as_str()) else {
        out.push(Finding::err("L001", "knob", "unknown knob"));
        return out;
    };
    if spec.step > def.max {
        out.push(Finding::err(
            "L002",
            "step",
            format!(
                "{} is above the loosest step for {} ({})",
                spec.step, def.id, def.max
            ),
        ));
    }
    let base = step_of(profile_knobs, def.id);
    if base.next() != Some(spec.step) {
        out.push(Finding::err(
            "L011",
            "step",
            format!("profile is at {base}: a grant must be exactly one step looser, never a jump"),
        ));
    }
    if spec.step > Step::R0 {
        let max_days = registry::max_grant_lifetime_days(spec.step);
        if spec.expires_at > issued_at + SignedDuration::from_hours(HOURS_PER_DAY * max_days) {
            out.push(Finding::err(
                "L012",
                "expiresAt",
                format!(
                    "{} grants may last at most {max_days} days from their creation ({issued_at})",
                    spec.step
                ),
            ));
        }
    }
    out.extend(list_bound("approvals", spec.approvals.len(), MAX_APPROVALS));
    let have: BTreeSet<Role> = spec
        .approvals
        .iter()
        .filter(|a| !a.reference.trim().is_empty())
        .map(|a| a.role)
        .collect();
    for role in def.approvers {
        if !have.contains(role) {
            out.push(Finding::err(
                "L013",
                "approvals",
                format!(
                    "{} needs an approval from {role:?} with a reference",
                    def.id
                ),
            ));
        }
    }
    if spec.owner.trim().is_empty() || spec.reason.trim().is_empty() {
        out.push(Finding::err(
            "L013",
            "owner",
            "owner and reason are required",
        ));
    }
    out
}

/// `Read` below `Write`, for comparing an exposed audience with its ceiling.
fn access_rank(a: Access) -> u8 {
    match a {
        Access::Read => 0,
        Access::Write => 1,
    }
}

/// The methods a `Read` grant may carry on any path (ADR-0042, L044): the two that read a
/// resource. A git fetch is the one POST also allowed ([`is_read_rule`]). RFC 9110
/// also calls OPTIONS and TRACE safe, but OPTIONS reads nothing an agent needs and TRACE echoes the
/// request, the credential the proxy injected included, back to the sandbox. K5.2 at R0 is "read
/// only", and the registry rule (L037) allows the same two.
pub const READ_METHODS: [&str; 2] = ["GET", "HEAD"];

/// The method that stands for every method in a rule, and in `maxExposure`.
pub const ANY_METHOD: &str = "*";

/// Whether `method` is one of [`READ_METHODS`], in any case, as the consumer matches methods.
pub fn is_read_method(method: &str) -> bool {
    READ_METHODS.iter().any(|m| m.eq_ignore_ascii_case(method))
}

/// The one write method a `Read` grant may carry, and only for a git fetch (ADR-0042, as
/// amended 2026-12-26).
pub const GIT_FETCH_METHOD: &str = "POST";

/// The last path segment of git's smart-HTTP fetch. A fetch is `GET .../info/refs` and then
/// `POST .../git-upload-pack`: the POST carries the fetch negotiation and returns objects, it
/// writes nothing to the repository. A push is `git-receive-pack` and stays a write.
pub const GIT_UPLOAD_PACK_SEGMENT: &str = "git-upload-pack";

/// Whether `rule` reads (ADR-0042, L044): a [`READ_METHODS`] method on any path, or a git fetch,
/// [`GIT_FETCH_METHOD`] on a path whose last segment is exactly [`GIT_UPLOAD_PACK_SEGMENT`]. The
/// segment is compared literally, so a glob in it (`git-upload-pack*`, `*`, `**`) is not a fetch:
/// it would cover more than one.
pub fn is_read_rule(rule: &EndpointRule) -> bool {
    if is_read_method(&rule.method) {
        return true;
    }
    if !rule.method.eq_ignore_ascii_case(GIT_FETCH_METHOD) {
        return false;
    }
    matches!(rule.path.rsplit_once('/'), Some((_, last)) if last == GIT_UPLOAD_PACK_SEGMENT)
}

/// L044 (ADR-0042): a grant with `access: Read` carries only `GET` and `HEAD` rules. An empty
/// `rules` is the definition's (ADR-0020), so it passes only when `definition_rules` is given, not
/// empty, and every one of them is a read; with no definition, or a definition with no rules, it
/// is every method and path, and is refused. `path` is the grant's (`audiences[i]`). A `Write`
/// grant is not this rule's.
pub fn lint_read_access(
    path: &str,
    grant: &AudienceGrant,
    definition_rules: Option<&[EndpointRule]>,
) -> Vec<Finding> {
    if grant.access != Access::Read {
        return Vec::new();
    }
    if grant.rules.is_empty() {
        let resolved = definition_rules.unwrap_or_default();
        if !resolved.is_empty() && resolved.iter().all(is_read_rule) {
            return Vec::new();
        }
        let why = match definition_rules {
            None => "Read access with no rules is every method and path: list GET or HEAD rules",
            Some(_) => {
                "Read access with no rules takes the definition's, which allow more than reads: list GET, HEAD or git fetch rules"
            }
        };
        return vec![Finding::err("L044", format!("{path}.rules"), why)];
    }
    grant
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !is_read_rule(r))
        .map(|(j, r)| {
            Finding::err(
                "L044",
                format!("{path}.rules[{j}]"),
                format!(
                    "{} {} under Read access: Read allows GET and HEAD, and POST only for a git fetch (a path ending in /git-upload-pack)",
                    r.method, r.path
                ),
            )
        })
        .collect()
}

/// The methods a grant opens (ADR-0042), for `maxExposure`: its rules' methods, or, when it has
/// none, its definition's, upper case, sorted and each once. Every method is `["*"]`: a `*` rule,
/// or no rules all the way down.
pub fn exposed_methods(
    grant_rules: &[EndpointRule],
    definition_rules: Option<&[EndpointRule]>,
) -> Vec<String> {
    let rules = if grant_rules.is_empty() {
        definition_rules.unwrap_or_default()
    } else {
        grant_rules
    };
    if rules.is_empty() || rules.iter().any(|r| r.method == ANY_METHOD) {
        return vec![ANY_METHOD.to_string()];
    }
    let methods: BTreeSet<String> = rules
        .iter()
        .map(|r| r.method.to_ascii_uppercase())
        .collect();
    methods.into_iter().collect()
}

/// Whether every rule a grant opens reads (ADR-0042), for `maxExposure`: its rules, or, when it
/// has none, its definition's, each [`is_read_rule`]. Empty all the way down, or a `*` rule, is
/// every method, so never read only.
pub fn exposed_read_only(
    grant_rules: &[EndpointRule],
    definition_rules: Option<&[EndpointRule]>,
) -> bool {
    let rules = if grant_rules.is_empty() {
        definition_rules.unwrap_or_default()
    } else {
        grant_rules
    };
    !rules.is_empty() && rules.iter().all(is_read_rule)
}

/// L045 (ADR-0043): the ceiling's serial, from its `sandbox.firestoned.io/ceiling-serial`
/// annotation. `Ok(None)` when it has none. A value that is not a plain decimal integer from 1 to
/// [`MAX_SAFE_INTEGER`] (a sign, spaces, a leading zero, anything else) is refused: a serial is
/// compared with a record, and one that could be read two ways is not a serial.
///
/// # Errors
/// The L045 finding for a malformed serial.
pub fn ceiling_serial(ceiling: &ExposureCeiling) -> Result<Option<u64>, Finding> {
    let Some(raw) = ceiling
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANN_CEILING_SERIAL))
    else {
        return Ok(None);
    };
    let plain = !raw.is_empty() && !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit());
    raw.parse::<u64>()
        .ok()
        .filter(|v| plain && (1..=MAX_SAFE_INTEGER).contains(v))
        .map(Some)
        .ok_or_else(|| {
            Finding::err(
                "L045",
                format!("metadata.annotations[{ANN_CEILING_SERIAL}]"),
                format!(
                    "{raw:?} is not a serial: a decimal integer from 1 to {MAX_SAFE_INTEGER}, with no sign, space or leading zero"
                ),
            )
        })
}

/// L046 (ADR-0048): does the approved `ceiling` approve the policy's `profile`, whose data scope is
/// `scope`? Listed, the profile must be in the list. With none listed, a `LabOnly` profile is
/// refused, since it turns the sensitive-data leg of L003 off and only Security naming it may do
/// that, and any other profile is a warning that asks for the list. `None` is L015's.
pub fn lint_ceiling_profile(
    ceiling: Option<&ExposureCeilingSpec>,
    profile: &str,
    scope: DataScope,
) -> Vec<Finding> {
    let Some(c) = ceiling else {
        return Vec::new();
    };
    if !c.profiles.is_empty() {
        if c.profiles.iter().any(|p| p == profile) {
            return Vec::new();
        }
        return vec![Finding::err(
            "L046",
            "profiles",
            format!(
                "the ceiling does not approve profile {profile:?}: it lists {}",
                c.profiles.join(", ")
            ),
        )];
    }
    if scope == DataScope::LabOnly {
        return vec![Finding::err(
            "L046",
            "profiles",
            format!(
                "profile {profile:?} is LabOnly, and the ceiling lists no profiles: a LabOnly profile needs the ceiling to name it"
            ),
        )];
    }
    vec![Finding::warn(
        "L046",
        "profiles",
        format!(
            "the ceiling lists no profiles, so it approves {profile:?} without naming it: list the profiles it approves"
        ),
    )]
}

/// Is `exposure` covered by the approved `ceiling` (ADR-0007)? Every exposed audience must be in
/// the ceiling with no more access and no longer a token, every egress host and tool must be in
/// it, and the lease no longer. `None` is no ceiling at all (L015). Under a `LabOnly` `scope`,
/// every exposed audience must also be one the ceiling classifies `LabOnly` (ADR-0017, L020):
/// `triangle` relies on a lab policy holding no sensitive data, and this is what makes it so.
pub fn lint_exposure(
    exposure: &MaxExposure,
    ceiling: Option<&ExposureCeilingSpec>,
    scope: DataScope,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(c) = ceiling else {
        out.push(Finding::err(
            "L015",
            "",
            "no ExposureCeiling with this policy's name and namespace",
        ));
        return out;
    };
    // A ceiling past a bound is refused before any lookup into it.
    let bounds = ceiling_bounds(c);
    if !bounds.is_empty() {
        return bounds;
    }
    // A Security approval counts only with a reference, as L013 requires of a grant's (ADR-0056).
    if !c
        .approvals
        .iter()
        .any(|a| a.role == Role::Security && !a.reference.trim().is_empty())
    {
        out.push(Finding::err(
            "L016",
            "approvals",
            "the ceiling has no approval from the Security role with a reference",
        ));
    }
    for a in &exposure.audiences {
        let path = format!("audiences[{}]", a.name);
        let Some(approved) = c.audiences.iter().find(|x| x.name == a.name) else {
            out.push(Finding::err(
                "L014",
                path,
                "audience not in the approved ceiling",
            ));
            continue;
        };
        // Unclassified is Internal: a lab classification is Security's claim to make.
        if scope == DataScope::LabOnly && approved.data_scope != Some(DataScope::LabOnly) {
            out.push(Finding::err(
                "L020",
                path.clone(),
                "the profile is LabOnly, and the ceiling does not classify this audience LabOnly",
            ));
        }
        if access_rank(a.access) > access_rank(approved.access) {
            out.push(Finding::err(
                "L014",
                path.clone(),
                format!(
                    "{:?} access above the approved {:?}",
                    a.access, approved.access
                ),
            ));
        }
        // ADR-0042: an approved `Read` is GET and HEAD, and POST only when every rule reads (a git
        // fetch), whatever the grant calls its access.
        if approved.access == Access::Read {
            let wider: Vec<&str> = a
                .methods
                .iter()
                .map(String::as_str)
                .filter(|m| {
                    !is_read_method(m) && !(a.read_only && m.eq_ignore_ascii_case(GIT_FETCH_METHOD))
                })
                .collect();
            if !wider.is_empty() {
                out.push(Finding::err(
                    "L014",
                    format!("{path}.methods"),
                    format!(
                        "methods {} above the approved Read, which allows GET and HEAD, and POST only for a git fetch",
                        wider.join(", ")
                    ),
                ));
            }
        }
        if a.ttl_seconds > approved.max_ttl_seconds {
            out.push(Finding::err(
                "L014",
                path.clone(),
                format!(
                    "token lifetime {}s above the approved {}s",
                    a.ttl_seconds, approved.max_ttl_seconds
                ),
            ));
        }
        // ADR-0013: approving an audience approves only the endpoints listed for it.
        for e in &a.endpoints {
            if !approved.endpoints.contains(e) {
                out.push(Finding::err(
                    "L014",
                    format!("{path}.endpoints[{e}]"),
                    "audience endpoint not in the approved ceiling",
                ));
            }
        }
    }
    for host in &exposure.egress_hosts {
        if !c.egress_hosts.contains(host) {
            out.push(Finding::err(
                "L014",
                format!("egressHosts[{host}]"),
                "egress host not in the approved ceiling",
            ));
        }
    }
    for tool in &exposure.tools {
        if !c.tools.contains(tool) {
            out.push(Finding::err(
                "L014",
                format!("tools[{tool}]"),
                "tool not in the approved ceiling",
            ));
        }
    }
    if exposure.lease_max_seconds > c.max_lease_seconds {
        out.push(Finding::err(
            "L014",
            "leaseMaxSeconds",
            format!(
                "lease {}s above the approved {}s",
                exposure.lease_max_seconds, c.max_lease_seconds
            ),
        ));
    }
    out
}

/// The data scope a ceiling gives an audience: unset is `Internal` (ADR-0017, decision 2).
fn effective_scope(a: &CeilingAudience) -> DataScope {
    a.data_scope.unwrap_or(DataScope::Internal)
}

/// Audiences that two of `ceilings` classify differently, as an `L021` warning on each ceiling
/// that takes part, paired with that ceiling's index in `ceilings`. Each entry is `(label, spec)`;
/// the label names the ceiling in the other findings' messages.
///
/// Every ceiling is Security's signature, so notaio does not pick a winner: each policy is checked
/// against its own ceiling (`L020`). But an audience that is lab in one place and internal in
/// another is a mistake in one of them, and only a tool that sees several ceilings at once can
/// say so (ADR-0017, Consequences). The controller reconciles one policy at a time and never
/// reports this; `notaio lint` does, across the files it is given.
pub fn lint_classifications(ceilings: &[(&str, &ExposureCeilingSpec)]) -> Vec<(usize, Finding)> {
    // Audience name to every (ceiling, audience index, scope) that names it.
    let mut by_name: BTreeMap<&str, Vec<(usize, usize, DataScope)>> = BTreeMap::new();
    for (ci, (_, spec)) in ceilings.iter().enumerate() {
        for (ai, a) in spec.audiences.iter().enumerate() {
            by_name
                .entry(a.name.as_str())
                .or_default()
                .push((ci, ai, effective_scope(a)));
        }
    }
    let mut out = Vec::new();
    for (name, uses) in by_name {
        let Some(&(_, _, first)) = uses.first() else {
            continue;
        };
        if uses.iter().all(|(_, _, s)| *s == first) {
            continue;
        }
        for &(ci, ai, scope) in &uses {
            let others: Vec<String> = uses
                .iter()
                .filter(|(oc, _, os)| *oc != ci && *os != scope)
                .map(|(oc, _, os)| format!("{os:?} in {}", ceilings[*oc].0))
                .collect();
            out.push((
                ci,
                Finding::warn(
                    "L021",
                    format!("spec.audiences[{ai}].dataScope"),
                    format!(
                        "audience {name:?} is {scope:?} here but {}",
                        others.join(", ")
                    ),
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
#[path = "lint_tests.rs"]
mod lint_tests;
