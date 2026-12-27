# ADR-0043: A ceiling carries a serial, and notaio never lets it go backwards

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0007](0007-exposure-ceiling.md) (decision 3: a ceiling that went
  backwards publishes nothing) and [ADR-0015](0015-signed-policy-delivery.md) (decision 5: a
  signature says who, the serial says how new); [ADR-0021](0021-status-written-only-by-notaio.md)
  (status is notaio's record); threat model T8.2

## Context

With signed delivery (ADR-0015) the ceilings reach the cluster as an OCI artifact that Flux
applies only with Security's signature. Flux follows a tag and verifies the digest the tag
resolves to. A signature is over a digest and says who signed it, not when, and not that nothing
newer exists. Every ceiling Security ever signed stays a valid artifact. Whoever can move the tag
in the registry can point it at an older one, and Flux applies it: a ceiling Security has since
narrowed is wide again, with a valid signature, and nothing in the cluster notices. With
`prune: true`, an artifact older than a ceiling removes it.

The registry can make that harder (write access to the package limited to the publishing
workflow, immutable content tags, an alert when the tag moves without a publish run), but those
are settings outside both repositories and outside the signed content. The content itself has to
say how new it is, and something that remembers has to compare.

notaio already remembers per policy: its status, which only notaio writes (ADR-0021), holds the
version series of the bundle. The ceiling is named after its policy, one to one (ADR-0007).

## Decision

1. **A ceiling may carry a serial:** the annotation `sandbox.firestoned.io/ceiling-serial`, a
   decimal integer from 1 to 2^53 - 1 (the largest a JSON reader holds exactly, as for bundle
   versions). It is in the object, so it is in the artifact Security signs. An annotation rather
   than a spec field: a ceiling carrying it applies to a cluster running an earlier notaio, whose
   CRD and `notaio lint` do not know a new field, so a policy repository can adopt it before the
   controller is upgraded.
2. **A serial that is not one is refused, as lint rule L045.** Not a decimal integer, zero, above
   the bound, or with a sign, spaces or leading zeros: the policy publishes nothing
   (`Ready=False`, `CeilingNotApproved`, L045), at pull request and in the cluster.
3. **notaio records the highest serial it has accepted** for each policy's ceiling in the policy's
   own status, `status.ceilingSerial`. It is a status field, written with the rest of the status;
   the controller gains no permission.
4. **A ceiling below the record publishes nothing.** A serial lower than `status.ceilingSerial`,
   or a ceiling with no serial once one has been recorded, is a ceiling that went backwards:
   `Ready=False` with reason `CeilingSerialBelowRecorded`, no new bundle, the record unchanged.
   Consumers keep the last bundle until it expires, which was signed under the newer ceiling. An
   equal serial is the same ceiling and is accepted. A higher one raises the record.
5. **Adoption is per ceiling and needs no flag.** A ceiling with no serial and no record behaves
   as before. The first serial notaio accepts starts the record, and from then on that ceiling can
   only move forward. An older artifact holds ceilings with no serial, which is why "no serial
   after a record" is refused.
6. **Raising the serial is the policy repository's job.** Every change to a ceiling's content
   raises its serial; CI refuses a pull request that changes a ceiling without raising it, or that
   lowers one. Undoing a ceiling change is a new change with a higher serial, never an old serial
   again. Security checks the serials when it signs.

### Edge cases

- **Deleting and recreating a ceiling.** The record is on the policy, not the ceiling, so it
  survives: a ceiling pruned by an older artifact, then recreated from an even older one, is still
  compared with the record.
- **Deleting and recreating the policy.** A new object has a new status and no record, as it
  starts a new bundle version series (ADR-0002). The first ceiling it sees starts the record
  again. Deleting a policy is a change to the `policies` artifact, which is bounded by the current
  ceiling but is not serial-checked (below); this is the residual case.
- **etcd restore.** Status and ceilings come back together, as of the backup, so the record is the
  one the restored ceiling was accepted under. Flux then applies the current artifact, whose
  serials are at least as high. A restore can lower the record to what it was at the backup; it
  never refuses the current ceiling.
- **A serial set too high by mistake** (Security signed `1000` for `10`): every later ceiling must
  be at least that. Recovery is a ceiling at or above it, or recreating the policy.
- **Without signed delivery** (ceilings applied from git), the serial still stops a revert that
  takes the serial back, and costs nothing otherwise.

### Policies

The serial covers ceilings, not the `policies` artifact (SandboxPolicies, KnobGrants,
SandboxAudiences, profiles). A rollback of that artifact can restore an older policy or remove a
newer one, and with `prune: true` stop its bundles until the next publish, but it cannot exceed the
ceilings, which no longer roll back: what is signed stays inside what Security approves now. That
is the bound ADR-0015 already accepts for a `policies` artifact signed by CI. A serial on every
object of that artifact would have to cover four kinds, not one, with their own records, for a
change that stays inside the ceiling. The registry measures (write limited to the publishing
workflow, immutable content tags, an alert when `latest` moves without a publish run) cover the
policies artifact. *Revisit when* a policy can do harm inside its ceiling that a rollback would
bring back.

## Consequences

- Rolling ceilings back through the registry turns from a silent widening into a refusal that
  shows on every affected policy (`Ready=False`, `CeilingSerialBelowRecorded`): an outage at
  worst, until the tag points at the newest artifact again.
- Policy repositories have one more rule: a ceiling change raises its serial. The reference
  repository checks it in CI and in Security's signing script.
- The record is only as good as the status: whoever can write a policy's status can lower it. Only
  notaio's ServiceAccount may (ADR-0021, admission shipped with every release by ADR-0040).
- The CRD gains `status.ceilingSerial` and is regenerated. The ceiling's spec is unchanged.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
