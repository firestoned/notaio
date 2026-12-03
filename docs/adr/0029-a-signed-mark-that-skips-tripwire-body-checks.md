# ADR-0029: A signed mark that skips tripwire body checks on an audience

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Erick Bourgeois
- **Related:** Extends [ADR-0020](0020-sandbox-audience.md) (the `SandboxAudience` definition, and
  decision 8: a definition opens nothing on its own, the ceiling decides) and
  [ADR-0027](0027-a-signed-digest-for-the-ca-reference.md) (signed facts at the payload's top
  level, and the forward rule of its decision 7); ADR-0007 (the `ExposureCeiling` and Security's
  approval); ADR-0008 (the version floor); ADR-0022 (registry audiences). In mediatore: ADR-0069
  (tripwires; decisions 5 and 6, and its open question 5), ADR-0055 (audiences from signed
  bundles). Issue #141.

## Context

mediatore's ADR-0069 lays tripwires in each sandbox VM: bait values the workload has no honest
reason to send anywhere. The guest's proxy checks every request's headers, path and query for
them, and streams the body through a matcher; a match ends the sandbox's run under
`policy.traps: enforce`. One kind of route must not have its body matched: the model API that
carries the agent's own conversation. An honest agent that reads a bait file and quotes it to its
model is discovering, not exfiltrating, and matching that body would end honest runs. ADR-0069
marks such an audience `traps_body: skip`, and on its routes only the headers, path and query
count.

The mark lives today in the broker's own configuration (`audiences[].traps_body`), so only
audiences defined there can carry it. A `SandboxAudience` cannot: its signed bundle has no field
for it. mediatore therefore refuses `policy.traps: enforce` under
`policy.audience_definitions.mode: bundles`, and a deployment has to choose between audiences from
signed bundles (ADR-0020, mediatore ADR-0055) with tripwires stuck at `shadow`, and tripwires on
`enforce` with the audiences kept in the broker's file.

The mark widens what leaves the VM unchecked: every body on the audience's routes. It belongs
under the same controls as the audience's other widening fields: signed, so that it cannot be
added or removed outside the signature, and approved by Security for each policy that exposes the
audience, so that a team cannot exempt a route Security did not approve.

Three facts from ADR-0027 shape where it goes:

- `AudienceBundleContent` is in RFC 8785 canonical form, and a consumer recomputes its digest
  from what it deserialised. A field added to the content is dropped by an older consumer, which
  then refuses the bundle with `DigestMismatch`. The audience that carries the mark (the model
  API) would vanish from every consumer that has not upgraded.
- A field at the payload's top level is signed (DSSE covers the whole payload) and ignored by a
  consumer that does not know it.
- ADR-0027's forward rule: notaio adds a top-level fact only when a consumer that ignores it fails
  closed.

A consumer that ignores `skip` matches the body, which is the stricter behaviour: at worst a false
`would_trip` under `shadow`. And no consumer that predates this ADR allows `enforce` under bundles.
The mark meets the forward rule.

## Decision

1. **The author marks the audience in `spec.traps.body`.** `SandboxAudienceSpec` gains an optional
   `traps` object with one field, `body`: `match` (the default) or `skip`. `skip` says the proxy
   does not match the bodies of requests on this audience's routes; their headers, path and query
   are still matched. Unset, or `traps: {}`, reads as `match`. The field is on the CRD spec beside
   the flattened definition, so `AudienceDefinition` in the shared `sandboxpolicy-types` does not
   change; the `AudienceTraps` and `TrapsBody` types are new in that crate, so a consumer
   deserialises the payload with the same types.

2. **Signed beside the content, as `traps` on the payload.** `AudienceBundlePayload` gains an
   optional top-level `traps`, present exactly when the spec says `body: skip`. A `match` mark is
   left out, so an audience that does not skip is signed byte for byte as before. It is outside
   the content, so the content, its canonical form, its digest and its schemas (`audience-bundle/v1`
   and `v2`) do not change. It is inside the DSSE payload, so adding it, removing it or flipping
   it breaks the signature. A bundle without it reads as `match`.

3. **The ceiling approves it, per audience (`L014`).** `ExposureCeiling.spec.audiences[]` gains
   the same optional `traps.body`. A policy that grants an audience whose definition says `skip`
   publishes no bundle unless its ceiling's entry for that audience also says `skip`: the
   definition half of `L014` (ADR-0020, decision 8) gains this row. So a team can mark its own
   audience, but no sandbox uses it with unmatched bodies until Security has approved the skip for
   the policy that exposes it. A ceiling that says `skip` approves either mark, as an approved
   endpoint does not require the definition to list it.

4. **A new stable code, `L039`: no skip on a registry audience.** A `role: registry` audience
   (ADR-0022) serves the image puller, which never carries the agent's conversation, and its
   rules are `GET` and `HEAD`. `skip` there is an error, and the audience is not published. It
   applies to platform and team audiences alike, in the controller and in `notaio lint`, and like
   `L022` to `L029`, `L037` and `L038` only while the platform audience namespace is set.

5. **The verifier refuses what the lint refuses.** `verify_audience_bundle` refuses with
   `BundleError::Malformed` a payload that marks `skip` on a registry definition, so a consumer
   never receives a mark the lint would have blocked.

6. **A change of mark re-signs at a new version.** The version moves when the content digest,
   `caSha256` or the mark changes, so adding or removing `skip` bumps the version, and the version
   floor (ADR-0008) refuses a replay of the bundle with the old mark once the new one has been
   accepted. `status.bundleTraps` and a `sandbox.firestoned.io/traps-body` annotation on the
   published ConfigMap record the mark last signed, read the same way as `bundleCaSha256` and
   `ca-sha256` (ADR-0027, decision 6). Both are left out for `match`, and the status write sends
   an explicit `null` for an absent `bundleTraps` or `bundleCaSha256`, so a merge patch clears
   the field when the mark or the digest is removed. Before this ADR it did not: a removed
   `caSha256` left a stale `bundleCaSha256` in status, which moved the version on every reconcile.

7. **What the consumer does with it is the consumer's.** notaio signs the mark; mediatore reads it
   from the admitted bundle into `Tripwires::body_skip` (its ADR-0069) and lifts its refusal of
   `enforce` under bundles, gated on the notaio release that ships this ADR. That needs a mediatore
   ADR-0069 amendment and a threat model pass there. This row is "Supported, enforced elsewhere".

8. **The forward rule, for `traps`.** A future field under `traps` is a top-level fact too, so it
   meets ADR-0027's decision 7: a consumer that ignores it must fail closed. A new value of `body`
   is not compatible (an older consumer fails to deserialise the payload and refuses the
   audience), so it needs its own ADR.

9. **Rollout.** Nothing has to happen in order. Every audience is signed as before until its author
   marks it `skip`, which bumps that audience's version once. An older consumer accepts the new
   bundle and matches the body; a newer consumer accepts an older bundle and reads `match`. A
   policy that grants a `skip` audience needs its ceiling updated by Security first, or it stops
   publishing (its last bundle serves until it expires, ADR-0018).

Implemented 2026-12-03 (threat model pass done the same day).

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A team exempts a route of its own audience from body checks, and exfiltrates bait through it | E | The ceiling must approve `skip` for every policy that grants the audience (decision 3, `L014`) |
| `traps` added to or removed from a bundle in transit | T | It is inside the DSSE payload: changing it breaks the signature (decision 2) |
| A bundle with the old mark replayed after the mark changed | T | The change bumps the version (decision 6); the version floor (ADR-0008) refuses the replay |
| A consumer that predates this ADR ignores `skip` | D | It matches the body: the stricter behaviour, at worst a false `would_trip` (decision 2) |
| A mark on a route that carries no conversation, widening checks for nothing | E | `L039` and the verifier refuse it on a registry audience (decisions 4, 5); elsewhere, Security's approval (decision 3) |
| An upgrade refuses audience bundles or moves every version | D | Decisions 2 and 9: content and schemas unchanged; only an audience marked `skip` moves |

What it does not do: notaio cannot tell whether an audience carries model prompts. It checks that
Security approved the mark, not that the mark is right. And `skip` means the bait can leave in the
body of a request to that audience; ADR-0069 states this as the cost of not ending honest runs.

## Consequences

- A deployment can define its model API as a `SandboxAudience` and run tripwires on `enforce`,
  once mediatore lifts its refusal.
- The ceiling gains a field Security sets. A ceiling without it approves no skip, so every
  existing ceiling keeps its meaning.
- The audience payload carries a second signed top-level fact. The content digest identifies
  less of what is signed; the version identifies all of it (ADR-0027, decision 6).
- The conformance suite gains vectors: a `skip` mark accepted, a `match` payload without the
  field accepted as `match`, a mark on a registry refused (`Malformed`), and a tampered mark
  refused (`Signature`). The `v1` and `v2` schemas gain the optional `traps`.
- `AudienceBundlePayload`, `SandboxAudienceSpec`, `SandboxAudienceStatus` and `CeilingAudience`
  gain a field, so code that builds them in a struct literal adds it.
- The controller's RBAC does not change.

## Alternatives rejected

- **The mark in the content, under the existing schemas.** An older consumer drops it, recomputes
  a different digest and refuses the model API's bundle with `DigestMismatch` (ADR-0027 rejected
  the same for `caSha256`).
- **The mark in the content, under new schemas.** An older consumer refuses the bundle at the
  schema check: the audience that most needs the mark is the one that disappears until every
  consumer upgrades. The top level gives the same signature without that.
- **Platform audiences only.** Simpler, but it would keep a team that brings its own model API
  (ADR-0020's "bring your own credential") on the broker's file. Security's approval per policy
  already says who may skip.
- **No ceiling approval, a warning only.** The mark widens what leaves the VM unchecked, and every
  other widening of an audience is bounded by the ceiling (ADR-0020, decision 8).
