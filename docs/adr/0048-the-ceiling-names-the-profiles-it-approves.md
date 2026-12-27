# ADR-0048: The ceiling names the profiles it approves

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0007](0007-exposure-ceiling.md) (what a ceiling approves) and
  [ADR-0017](0017-audience-classification.md) (a `LabOnly` profile relies on Security's
  classification); bounded by [ADR-0039](0039-endpoint-rule-paths-and-lists-are-bounded.md) (L043);
  amends [ADR-0010](0010-health-metrics-and-events.md) decision 4 through the fail-open guard's
  `ceiling-coverage` check; threat model T8.2, section 9 (no toxic combinations)

Implemented with this ADR: `crates/sandboxpolicy-api/src/ceiling.rs` (`profiles`,
`MAX_CEILING_PROFILES`), `crates/sandboxpolicy-core/src/lint.rs` (`lint_ceiling_profile`, L046),
`crates/sandboxpolicy-core/src/evaluate.rs` (the gate), `crates/notaio/src/guard.rs`. The CALM step
is deferred: notaio has no CALM model yet, and `docs/architecture.md` records the change.

## Context

A policy's knobs are its profile's steps, plus one step for each active grant. A grant needs
approvals from the roles the knob register names, and Security approves the exposure in the
ceiling. But the ceiling did not name the profile, and `profileRef` may name any cluster-scoped
`SandboxProfile`. A policy author could move a policy from `standard` to `lab` under the same
Security-approved ceiling, with no grant and no approval: several knobs rise by steps a grant could
never take, and on a `LabOnly` profile the toxic-combination check (L003) treats the sensitive-data
leg as absent. L020 stops a lab policy from exposing an audience the ceiling does not classify
`LabOnly`, but a lab policy with no audience passes it.

The profile is the largest single choice in a policy. It belongs in what Security approves.

## Decision

1. **`ExposureCeilingSpec` gains `profiles`,** a list of the `SandboxProfile` names the ceiling
   approves, at most `MAX_CEILING_PROFILES` (16, L043).
2. **A policy whose `profileRef` is not listed publishes nothing (L046, error),** with
   `Ready=False` and reason `ExposureAboveCeiling`, like any other exposure the ceiling does not
   cover. It is checked with the ceiling, so a policy with `publish: false` (included, never
   signed) needs no listing.
3. **A ceiling with no `profiles` approves no `LabOnly` profile (L046, error).** A lab profile
   turns a leg of the toxic-combination check off; only Security naming it turns that on.
4. **A ceiling with no `profiles` and a profile that is not `LabOnly` publishes, with an L046
   warning** naming the profile and asking for the list. This keeps every existing ceiling working
   through the upgrade. A field rather than an annotation (unlike ADR-0043's serial) because it is
   a statement Security makes about exposure, and a CRD that does not know it would prune it: the
   controller is upgraded first, then the ceilings list their profiles.
5. **The fail-open guard checks the same** before signing (ADR-0010, decision 4): a listed
   profile, or, with none listed, a profile that is not `LabOnly`.

## Consequences

- Switching a policy's profile is a ceiling change, reviewed and signed by Security, like widening
  its audiences.
- Every existing ceiling shows the L046 warning, on the policy's `Valid` condition and in
  `notaio lint`, until it lists its profiles.
- **Follow-up:** once policy repositories list their profiles, a later release makes a missing
  `profiles` an error for every profile, and decision 4 is superseded. Until then, a policy author
  can still move between two non-lab profiles under a ceiling that lists none.
- The CRD gains `spec.profiles` and is regenerated.
