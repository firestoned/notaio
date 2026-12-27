# ADR-0049: An endpoint host has one spelling, and a numeric one is an IP literal

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md) (an audience endpoint is
  an exact name, never an IP literal: L017) and [ADR-0006](0006-notaio-lint-cli.md) (the text
  output); lint rules L007, L014, L017, L018, L025, L028; threat model K4.1

Implemented with this ADR: `crates/sandboxpolicy-core/src/lint.rs` (`is_ip_literal`,
`host_problem`, `endpoint_problem`, the egress checks), `crates/notaio/src/lint.rs`
(`render_text`). The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

Endpoints are compared as strings: a grant's endpoints with its definition's (L028), with the
ceiling's (L014), with each other (L018, L025). Two spellings of one host are two strings, and a
resolver treats them as one name: `API.example.com`, `api.example.com.` and `api.example.com` reach
the same server. An endpoint could also carry whitespace or control characters, which reached
`notaio lint`'s text output unchanged, where a line feed starts a new line in a CI log.

"Never an IP literal" (L007 for direct egress, L017 for audience endpoints) was a parse as an
`IpAddr`. The C resolver also reads the older `inet_aton` forms as IPv4 addresses: `2130706433`,
`127.1`, `0x7f.0.0.1`, `0177.0.0.1` all name `127.0.0.1`, and none parses as an `IpAddr`.

## Decision

1. **An endpoint host is a lowercase name:** ASCII lowercase letters, digits, `-` and `_`,
   labels separated by single dots, no empty label (so no leading or trailing dot), at most 63
   bytes a label and 253 bytes in all. `*` stays where the existing rules allow a wildcard. Anything
   else, an upper-case letter, whitespace or a control character included, is refused: L017 for an
   audience endpoint (in a policy or a definition), L007 for direct egress. Refused, not
   normalised: what is signed is what was reviewed, and every comparison stays exact.
2. **A host whose last label is numeric is an IP literal:** all decimal digits, or `0x` and hex
   digits. That is every form `inet_aton` reads, since it needs each part to be a number, and a
   DNS top-level label is never numeric. `0xdead.example.com` stays a name.
3. **`notaio lint` text output escapes control characters** (and the Unicode line and paragraph
   separators) in every field it prints, as `\n`, `\u{1b}` and so on, so one finding is one line.
   SARIF output is JSON, which already escapes them.

## Consequences

- Each host has one spelling, so the string comparisons of L014, L018, L025 and L028 compare
  hosts. A ceiling that lists an upper-case host now matches nothing: fail closed.
- A policy or definition with an upper-case or trailing-dot endpoint, or a numeric shorthand host,
  stops publishing at upgrade, with L017 or L007 saying why.
- Consumers that check endpoints themselves (mediatore's broker and the guest's resolver) should
  apply the same two rules; that is their change to make.
