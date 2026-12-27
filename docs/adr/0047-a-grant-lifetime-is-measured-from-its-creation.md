# ADR-0047: A grant's lifetime is measured from its creation, and its activation is an Event

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0010](0010-health-metrics-and-events.md) (decision 5: a grant that
  becomes `Active` after being refused or lapsed records an Event); lint rule L012 and the
  per-step lifetime caps of the knob register (`registry::max_grant_lifetime_days`); threat model
  "expiring relaxations, per-step lifetime caps"

Implemented with this ADR: `crates/sandboxpolicy-core/src/evaluate.rs` (`grant_issued_at`),
`crates/sandboxpolicy-core/src/lint.rs` (`lint_grant`, L012), `crates/notaio/src/events.rs`
(`grant`). The CALM step is deferred: notaio has no CALM model yet, and `docs/architecture.md`
records the change.

## Context

A `KnobGrant` relaxes one knob by one step until its `expiresAt`. The knob register caps how long a
grant at each step may last (R1 90 days, and shorter above), and lint rule L012 enforces the cap.
Until now L012 compared `expiresAt` with `now`, on every reconcile. A grant whose `expiresAt` was
past the cap was `Rejected` when it was created, and then, with no change to the object, became
`Active` on the first reconcile after `expiresAt - now` fell under the cap. The relaxation went
live at a time nobody reviewed, and lived longer in total than its step allows. The only trace was
the policy's next `Published` Event: grant Events covered `Expired` and `Rejected`, never `Active`.

The same comparison let a grant be renewed indefinitely by moving `expiresAt` forward before it
lapsed, each edit inside the cap measured from the edit, so the cap bounded nothing over the life
of the object.

## Decision

1. **L012 is measured from the grant's creation.** The evaluator passes `lint_grant` the instant
   the grant was issued: its `metadata.creationTimestamp`, which the API server sets and an author
   cannot. A grant passes L012 when `expiresAt` is at most the step's maximum lifetime after that
   instant. The evaluator stays pure: the timestamp is part of its input, not a clock read.
2. **Never later than `now`.** A creation time in the future (clock skew, or a value written into a
   file that `notaio lint` reads) is not trusted: the issued instant is the earlier of the two. A
   grant with no creation time (every grant in `notaio lint`, which reads files) is measured from
   `now`, the moment the pull request is checked, as before.
3. **So a grant refused for L012 stays refused** as time passes. Only an edit that brings
   `expiresAt` inside the cap from creation, or a new grant, changes the outcome. A grant is
   renewed by a new `KnobGrant` (a new name), which is reviewed as one; moving `expiresAt` forward
   past the cap from creation is refused.
4. **A grant that becomes `Active` after being `Rejected` or `Expired` records a Normal Event,**
   reason `Applied`, on the grant. A new grant becoming `Active` from `Pending` records none, as
   before: that is the ordinary path, and the policy's `Published` Event already marks it.

## Consequences

- A relaxation cannot start, or last, outside the window its approvers saw.
- Renewing a relaxation needs a new grant object. In a GitOps repository that is a rename in the
  same pull request; the old object is pruned. Extending an existing grant's `expiresAt` works
  only while the total stays inside the cap.
- An upgrade re-evaluates every grant against its creation time. A grant renewed earlier by
  editing `expiresAt` past the cap from creation turns `Rejected` (L012), with a `Rejected` Event,
  and the relaxation stops at the next bundle. The changelog says to check
  `kubectl get knobgrants -A` before upgrading.
- `notaio lint` is unchanged for a new grant: no creation time, measured from `now`.
