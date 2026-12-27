# ADR-0055: A changed bundle's version is never below the clock

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0002](0002-bundle-contract.md) decision 3 (how far the version moves)
  and [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md)
  decision 4 (a series that restarts); [ADR-0008](0008-consumer-version-floor.md) (the floor);
  [ADR-0054](0054-the-floor-records-the-content-it-accepted-at-each-version.md) (one version, one
  content); [ADR-0021](0021-status-written-only-by-notaio.md) (status is notaio's record). Threat
  model T5.4.

Implemented with this ADR: `crates/sandboxpolicy-core/src/evaluate.rs` (`next_version`,
`version_for`), its callers in `evaluate.rs`, `audience.rs` and `traps.rs`, tests in
`crates/sandboxpolicy-core/src/evaluate_tests.rs`, and the `e2e_bundle` suite. The CALM step is
deferred: notaio has no CALM model yet, and `docs/architecture.md` records the change.

## Context

Every consumer refuses a version below its floor (ADR-0008). The controller takes the previous
version from the object's status, or from a published envelope that verifies under its own keys
(ADR-0038), and moves it by one when the content digest changes (ADR-0002). Both sources live in the
cluster's store. When that store goes back in time (an etcd restore from a backup, or a status lost
with no published envelope that verifies), the series goes back with it:

- **The content changed since the backup.** The restored spec is the backup's, so the content is,
  too. At the next change the version moves by one from the restored value. Consumers that accepted
  versions issued after the backup refuse every bundle as `Downgrade` until enough changes have
  been made to pass them, which may be many.
- **A lost status with no envelope that verifies** restarts the series at 1 (ADR-0038, decision 4),
  below every floor, until an operator resets the floors (ADR-0038, decision 8).
- **The content did not change** (the common case right after a restore): the controller signs it
  again at the restored version, below the floors, and nothing moves it until the next change.

The object's `uid` survives a restore, so the incarnation rule does not help. Nothing in the
cluster records that a restore happened: status, the published ConfigMap and its annotations are
all restored to the same moment and agree with each other. Whatever the controller uses to get
above the floors cannot come from that store, and must not come from anything a namespace writer
can set (ADR-0038).

## Decision

1. **A version that moves, moves to at least the clock.** When the content changes, the version is
   `max(previous + 1, now in Unix seconds)`, still bounded by 2^53 - 1 (ADR-0038, decision 7), and
   a first version (no previous one) is `now` in Unix seconds. This holds for policies, audiences
   and the trap catalogue, which share `version_for`. `now` is the evaluator's input, the same
   instant as `issuedAt`, so `sandboxpolicy-core` stays pure.
2. **The clock is a floor under the series, never the series.** The result is always above the
   previous version, so a clock that goes backwards, or a leader whose clock trails, never moves a
   version back; it only adds nothing. A clock before 1970 adds nothing either.
3. **An unchanged content keeps its version**, as ADR-0002 decision 3 says. A refresh re-signs at
   the same version whatever the clock, so a consumer still reads a moved version as moved content.
4. **No new input.** The controller takes nothing from the published object or the policy that it
   did not take before; the clock is the controller's own.

## Why this recovers a restore

Every version this rule issues is at most the clock of its own time, give or take changes made
within the same second, and every version issued before the rule landed is a small counter. A
series restored from older state therefore moves, at its first content change after the restore,
above every version issued before the restore. A lost status that restarts the series (ADR-0038,
decision 4) starts at the clock, not at 1, and passes every floor at once.

## What is left: the unchanged content after a restore

Decision 3 leaves one case: right after a restore, an unchanged policy is re-signed at the restored
version, below the floors, until its content next changes. Consumers refuse it as `Downgrade` and
keep their last good bundle, which then expires at its `notAfter`, and the policy fails closed. The
controller cannot tell this state from the normal one without a memory outside the store, and
ADR-0038 rules out taking one from anything a namespace writer can set.

Options, for the maintainer to decide:

- **(a) Move the version with the clock on every signing,** changed content or not:
  `version = max(previous, now in Unix seconds)` for unchanged content. Every refresh after a
  restore, which happens within half a bundle lifetime anyway, then passes the floors with no
  operator step. It changes ADR-0002 decision 3: a moved version no longer means moved content, so
  a consumer that reloads on a new version (rather than a new digest) reloads every refresh, about
  every 7.5 minutes per policy by default, and every refresh moves every consumer's floor.
  ADR-0054 keeps it safe: a new version with the same digest is accepted, and one version still
  names one content.
- **(b) An operator-set epoch on the controller,** for example `NOTAIO_VERSION_EPOCH` in Unix
  seconds on the Deployment in `notaio-system`: every signing uses at least that version, unchanged
  content included, until the version passes it. After a restore the operator sets it to the
  current time and every object republishes above the floors at once. Only whoever can change the
  controller's Deployment can set it, the same bar as changing the signer. It is a new setting and
  a manual step after every restore.
- **(c) Document and alert only.** The restore runbook says to make a content change on, or
  recreate, each policy whose consumers report `Downgrade`, and consumers alert on `Downgrade`
  refusals. No code change; recovery depends on someone acting before the last good bundles
  expire.

**Recommendation: (a).** It needs no operator step and no new setting, and it takes nothing from
the store or from a namespace writer. Its cost falls on consumers: the bundle guide tells a
consumer of audience bundles to key on the version, because `caSha256` and `traps` move the version
and not the content digest, so under (a) such a consumer re-applies an unchanged bundle at every
refresh unless it also compares the digest and those members. That is a contract change for
mediatore and the gateway, made with them, not from this repository alone. Until a decision is
made, (c) is what applies: the signing key rotation guide describes the restore case and the
reset.

## Consequences

- Versions jump once, at each object's next content change after the upgrade, from a small counter
  to the current time in Unix seconds (about 1.8 * 10^9 in 2026), far below 2^53 - 1. An unchanged
  object keeps its version, so the upgrade itself republishes nothing.
- Within one second, versions still move by one, so the series stays strictly increasing.
- After a restore, the first content change recovers every consumer with no reset; ADR-0038
  decision 8's reset is left for the unchanged-content case above and for a floor pinned above
  2^53 - 1.
- A new object's first version is the clock, not 1. Nothing depended on 1: a consumer orders
  incarnations by `issuedAt` (ADR-0008, decision 3).
- Recovery assumes the controller's clock is roughly right when it signs. A clock far in the future
  would raise versions early, never lower them, and the bound of 2^53 - 1 is millions of years of
  seconds away.
- **CALM step deferred:** `docs/architecture.md` records the change.
