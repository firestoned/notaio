# ADR-0038: A bundle version is taken only from a published envelope that verifies

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-26 (decision 5: the `read` on the keys is required, by ADR-0045);
  2026-12-26 (decision 4 and Consequences: a restarted series starts at the clock, by ADR-0055)
- **Related:** Amends [ADR-0002](0002-bundle-contract.md) decisions 3 and 5 (the version rule,
  verification), [ADR-0005](0005-canonical-form-rfc-8785.md) decision 2 (the integer bound covers
  `meta.version`), [ADR-0008](0008-consumer-version-floor.md) (resetting a floor) and
  [ADR-0004](0004-signing-key-custody.md) decision 2 (notaio may read its keys' public halves);
  uses [ADR-0010](0010-health-metrics-and-events.md) (Events and metrics) and
  [ADR-0021](0021-status-written-only-by-notaio.md) (only notaio writes status);
  [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md) (both halves);
  [ADR-0033](0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md) (the trap
  catalogue's Secret). Threat model T5.4, T8.2.

Implemented with this ADR: `crates/notaio/src/published.rs` (the check), `reconcile.rs`,
`audience.rs` and `traps.rs` (its three callers), `BundleSigner::trusted_keys` and
`TransitSigner::trusted_keys` (the keys), `crates/sandboxpolicy-core/src/evaluate.rs`
(`keepable_version`), `crates/sandboxpolicy-bundle/src/verify.rs` (`check_window`). The CALM step
is deferred: notaio has no CALM model yet, and `docs/architecture.md` records the change.

## Context

A bundle's version must never go backwards (ADR-0002, decision 3): every consumer keeps the highest
version it has accepted as a floor (ADR-0008) and refuses anything below it. The controller works
the next version out from the previous one, and until now it took the previous one from two places:
the object's status, and the `bundle-version` and `bundle-digest` annotations on the published
ConfigMap (for the trap catalogue, its Secret), whichever was higher. The second source was there so
that a lost status could not restart the series below what consumers hold.

Status is written by notaio alone, cluster administrators included (ADR-0021). The annotations are
not: anyone who may write ConfigMaps in a policy namespace, or who created the bundle ConfigMap
before the policy with notaio's `managed-by` label, can set them. With the digest copied from status,
a raised version was kept as it stood, since the version moves only when the digest changes; the
controller then signed the unchanged content at that version, every consumer's floor moved there,
and once the version reached the largest number a JSON consumer reads exactly no further version
could be issued. A tightening was never delivered, and the object failed closed at `notAfter`, until
it was recreated. `next_version` bounded a bumped version, not a kept one, and the verifier did not
bound `meta.version` at all, nor refuse a `notAfter` before `issuedAt`.

The published object does carry something only notaio can make: the signed envelope. Its
`meta.version` and `contentDigest` are under both signatures.

## Decision

1. **The annotations are a hint, never a version.** A previous version is taken from the published
   object only when its envelope verifies under the controller's own public keys, both halves of the
   hybrid as the verifier's default requires (ADR-0030); names this object, by namespace, name and
   `uid`; and carries exactly the version and content digest the annotations state. The values used
   are the envelope's. Otherwise the published object contributes nothing.
2. **The envelope is checked only when it could matter:** when its version annotation is above
   status's version, or status has none. When the annotation is at or below status, status is used
   as before, and the published object is not read further.
3. **It is verified as of its own `issuedAt`.** The question is whether notaio signed it, not
   whether a consumer would accept it now, so an expired envelope still proves its version. Every
   other check (payload type, schema, digest, lifetime, the bounds of decision 7) applies.
4. **The fallback is status, which only notaio writes.** An envelope that does not back its
   annotation leaves the previous version and digest at status's. With no status either, there is
   no previous version and the series starts again at 1; a consumer whose floor is above that
   refuses the new bundle as a downgrade until the floor is reset (decision 8). This is also the
   path after a key rotation: an envelope signed by a key version the controller no longer trusts
   does not verify, so the policy falls back to status and carries on from it. It never freezes.

   *Amended 2026-12-26 by [ADR-0055](0055-a-changed-bundles-version-is-never-below-the-clock.md):*
   with no previous version the series starts at the current time in Unix seconds, not at 1, and
   a moved version is never below it, so a restarted series passes every floor at once.
5. **The keys come from the signer, with no new setting.** The development signer derives them from
   its two seeds. The OpenBao signer reads `transit/keys/<key>` for its Ed25519 and its ML-DSA-65
   key, which returns each version's public key and nothing private, and keeps the result for five
   minutes. Its OpenBao policy gains `read` on those two paths and nothing else; it still cannot
   sign with another key, export, rotate or configure (ADR-0004, decision 2, amended here). A
   deployment whose policy lacks the `read` keeps working: the keys are unavailable, so the
   published object never contributes, which is decision 4's fallback.

   *Amended 2026-12-26 by [ADR-0045](0045-a-signed-envelope-is-verified-before-it-is-published.md):*
   the signer verifies every envelope it signs under these keys before it is published, so a
   deployment whose policy lacks the `read` no longer publishes: the key read fails, which is a
   signing failure (`SigningFailed`).
6. **An ignored annotation is reported.** When the annotation was above status and the envelope did
   not back it, the controller records a Warning Event, reason `VersionAnnotationIgnored`, on the
   object, saying why (ADR-0010, decision 5), and counts it in
   `notaio_version_annotation_ignored_total`, labelled by kind. An annotation at or below status is
   not reported: after a key rotation that is the normal state.
7. **No version above 2^53 - 1 is ever signed or accepted.**
   - The evaluator keeps a previous version for unchanged content only when it is at most
     `MAX_SAFE_INTEGER`; above it the object is `Ready=False, VersionExhausted`, as when the next
     version would pass the bound. This holds for policies, audiences and the trap catalogue.
   - The verifier refuses `meta.version` above `MAX_SAFE_INTEGER` (`VersionOutOfRange`) and a
     `notAfter` that is not after `issuedAt` (`InvertedWindow`), for all three bundle kinds, before
     the clock checks. ADR-0005's integer bound covers `meta` from now on, though `meta` is still
     not canonicalised. The conformance kit gains a vector for each, in the policy and the audience
     suites.
8. **A floor that is too high is reset by the operator,** never by the controller: recreate the
   object (a new `uid` is a new incarnation, accepted on its first bundle, ADR-0008), or delete the
   consumer's floor entry for it. The procedure is in the signing key rotation guide.
9. **For an audience, the CA digest and the tripwire mark come from the verified payload** with
   the version, not from the `ca-sha256` and `traps-body` annotations. For the trap catalogue,
   the Secret's data is read only when decision 2 asks for the check; otherwise only its metadata
   is fetched, as before.

## Consequences

- A ConfigMap writer in a policy namespace can no longer move a version, only delete the bundle,
  which the next refresh republishes. A pre-created `<policy>-bundle` carrying notaio's label
  contributes nothing unless it holds an envelope notaio signed for that very policy.
- A lost status with a published envelope that verifies still keeps the series monotonic, as
  before. A lost status with one that does not (no `read` on the keys, or a key since removed from
  OpenBao) restarts at 1, and consumers that held a higher version need decision 8. That is the same
  position as a restore from a backup taken before the last publication.
- The controller reads its keys' public halves from OpenBao when an annotation outranks status, at
  most once per five minutes. `dev/openbao/check.sh` now expects the read to be allowed, and still
  expects export, rotation and signing with any other key to be refused.
- `BundleError` gains two variants. It is not `#[non_exhaustive]`, so a consumer matching on it
  exhaustively (mediatore) must add the two arms; the change is marked breaking in the changelog.
  A consumer that pinned a floor above `MAX_SAFE_INTEGER` before upgrading keeps refusing until the
  floor is reset.
- Not covered: the same-content-same-version replay after a backup restore (the version moves only
  with the digest), which is a separate question from who may set the version. *Amended
  2026-12-26:* [ADR-0055](0055-a-changed-bundles-version-is-never-below-the-clock.md) recovers it
  at the first content change after the restore and records the options for an unchanged content;
  [ADR-0054](0054-the-floor-records-the-content-it-accepted-at-each-version.md) makes a consumer
  refuse a second content at a version it holds.
- **CALM step deferred:** `docs/architecture.md` records the change.
