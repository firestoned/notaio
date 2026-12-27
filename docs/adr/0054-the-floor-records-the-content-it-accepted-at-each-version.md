# ADR-0054: The floor records the content it accepted at each version

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0008](0008-consumer-version-floor.md) decisions 1, 2 and 5 (what the
  floor holds, the same-version rule, the file); [ADR-0002](0002-bundle-contract.md) decision 3
  (the version moves only with the digest); [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md)
  (who may set a version); [ADR-0055](0055-a-changed-bundles-version-is-never-below-the-clock.md)
  (where a version series restarts). Threat model T5.4.

Implemented with this ADR: `crates/sandboxpolicy-bundle/src/floor.rs` (`FloorEntry::content_digest`,
`next_floor` and its audience and trap catalogue forms), `crates/sandboxpolicy-bundle/src/error.rs`
(`BundleError::ConflictingContent`), the conformance kit
(`crates/sandboxpolicy-bundle/examples/conformance.rs`, `conformance/vectors.json`,
`conformance/audience-vectors.json`), tests in `crates/sandboxpolicy-bundle/tests/floor.rs` and
`tests/conformance.rs`. The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

ADR-0002 makes a version name one content: the version moves when, and only when, the content
digest moves. The floor (ADR-0008) kept the version and not the digest, so it could not hold a
producer to that. At the version it held, any validly signed bundle of the same incarnation was a
"re-delivery" and was accepted, whatever its content. Two different contents signed at one version
were both acted on, in whichever order they arrived, and a consumer that saw the second after the
first could not tell it from a refresh.

notaio does not sign two contents at one version while its status is intact. It can after its
state goes back in time: a series that restarts below what consumers hold (a lost status, a
restore) reaches the held version again with whatever content the policy has then. ADR-0055 moves
such a series above the held versions; this ADR makes the consumer refuse the case whatever the
producer does, as the floor already refuses a lower version whatever the producer does.

## Decision

1. **A floor entry records the content digest accepted at its version** (`FloorEntry::content_digest`,
   `contentDigest` in JSON). It is the payload's `contentDigest`, which verification has already
   checked against the content as signed, so it costs no hashing.
2. **At the floor's own version, another digest is refused** (`BundleError::ConflictingContent`),
   for the same incarnation. The same digest again is a re-delivery and is accepted as before, with
   the later `issuedAt` kept. A higher version records its own digest; a lower one is still
   `Downgrade`; another incarnation is still ordered by `issuedAt` and records its digest when
   accepted. The rule is in `next_floor`, so `accept`, `accept_audience`, `accept_trap_catalogue`
   and every consumer that calls the pure function apply the same one.
3. **Existing floors migrate, never reset.** The file keeps its schema,
   `sandbox.firestoned.io/floor/v1`; the new member is optional. An entry written before this ADR
   loads with no digest. Its version still refuses a downgrade, and the next bundle accepted for
   that policy, at the held version or above, records its digest; from then on decision 2 holds. An
   older consumer that reads a file written now ignores the member it does not know, keeps working,
   and drops the digests when it next writes, which a newer consumer then learns again.
4. **The conformance kit carries the rule.** Every accepted vector's `floorAfter` holds the
   digest. The policy and audience suites gain `refused-same-version-other-content` and
   `accepted-same-version-floor-without-digest`, and `accepted-same-version` now seeds a floor
   that holds the matching digest.

## Consequences

- A consumer never acts on two contents at one version. After the producer's state goes back in
  time, the worst a consumer does is refuse and keep its last good bundle until a higher version
  arrives, which ADR-0055 makes the next content change.
- **Breaking for consumers built on the crate.** `FloorEntry` gains a public field, so a consumer
  that constructs one with a struct literal must add it, and `BundleError` gains a variant and is
  not `#[non_exhaustive]`, so an exhaustive match needs a new arm. A consumer that keeps its own
  floor store (mediatore keeps it in a database and calls `next_floor`) must also persist
  `content_digest` and give it back: a store that drops it gets decision 3's first-sight behaviour
  on every bundle, which is no worse than before but does not hold the rule. A consumer of the
  conformance JSON must compare `floorAfter.contentDigest`.
- During migration, the first bundle accepted at the held version is taken on first sight: the
  floor cannot know which content it accepted there before it kept digests. That is the behaviour
  every consumer had until now, for one bundle per policy.
- The digest is the content's. Members a payload carries beside the content (an audience's
  `caSha256` and `traps`) are not covered by it; notaio moves the version when they change
  (ADR-0027, ADR-0029), so it never signs two of them at one version, but the floor does not check
  that.
- A consumer that rolls back to a release without this ADR keeps working on the same file.
- **CALM step deferred:** `docs/architecture.md` records the change.
