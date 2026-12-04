# ADR-0032: SHA-256 stays the digest for content, CA and image pins

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Erick Bourgeois
- **Related:** Roadmap 06 (decision 6); `.claude/rules/post-quantum-cryptography.md`; ADR-0002 and
  ADR-0005 (the content digest), ADR-0027 (`caSha256`).

## Context

notaio compares SHA-256 digests in several contracts: a bundle's `contentDigest`, an audience's
`caSha256`, and the `sha256:` pins of images and tools. The post-quantum rule accepts SHA-256 or
stronger. Grover's algorithm halves preimage resistance, which leaves SHA-256 at 128 bits; the
best known quantum collision attack does not beat the classical one by enough to matter. CNSA 2.0
asks for SHA-384, for national security systems.

Moving would change every digest a consumer compares: a bundle schema change (ADR-0026's whole
migration again), a new `caSha256` form, and pins that registries and `sha256sum` produce today.

## Decision

1. **SHA-256 stays** for every digest notaio computes or compares. It meets the rule.
2. **A new digest notaio introduces is SHA-256 or stronger**, and names its algorithm (a
   `sha256:` prefix or a field name that says so), so a later move is a new value, not a
   reinterpretation.
3. **Revisit** if a quantum attack on SHA-256 better than Grover is published, or if a deployment
   must meet CNSA 2.0.

## Consequences

- No schema change, no consumer change.
- A deployment under CNSA 2.0 is not served by this ADR, and would need its own.

## Alternatives rejected

- **SHA-384 everywhere now.** A schema migration and a new pin format for a margin SHA-256 already
  has.
