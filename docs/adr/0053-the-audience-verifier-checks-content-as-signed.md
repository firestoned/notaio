# ADR-0053: The audience verifier checks content as signed, and a consumer bounds lifetime to what its controller signs

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0020](0020-sandbox-audience.md) decision 9 and
  [ADR-0002](0002-bundle-contract.md) decision 5; applies
  [ADR-0026](0026-bundle-schema-v4-and-its-rollout.md) decision 8 to audience bundles. Threat model
  T5.4.

Implemented with this ADR: `crates/sandboxpolicy-bundle/src/audience.rs`
(`verify_audience_bundle`), `crates/sandboxpolicy-bundle/src/verify.rs`
(`check_content_as_signed`, `VerifyOptions::with_max_lifetime`), the conformance kit
(`crates/sandboxpolicy-bundle/conformance/audience-vectors.json`). The CALM step is deferred:
notaio has no CALM model yet, and `docs/architecture.md` records the change.

## Context

**The audience digest.** ADR-0026 decision 8 made the policy verifier take the content digest over
the content exactly as signed, and refuse content its schema does not model: a member written
`null`, or one the types do not have, is refused rather than read as absent. The trap catalogue
verifier does the same. The audience verifier did not: it parsed the payload into its types and
digested their re-serialisation. A member the types drop (an unknown name, or `null` for an
optional field) vanished before the digest, so the bundle verified with the digest of the content
without it. A verifier in another language, digesting what was signed, refuses the same bundle:
two consumers reach two verdicts on one signed object. It needs the signing key, since the content
is signed, but the bundle crate's own claim is that every verifier agrees.

**The consumer's lifetime bound.** ADR-0002 decision 5 (amended 2026-11-22) makes a consumer refuse
a bundle whose `notAfter` is more than `max_lifetime` after its `issuedAt`. The default is one day,
the upper bound of `NOTAIO_BUNDLE_LIFETIME_SECONDS`, so every bundle any notaio can sign passes.
The controller's default lifetime is 900 seconds. A consumer that keeps the default therefore
accepts a bundle signed to last 96 times longer than its controller ever signs, which is what a
misconfigured or compromised signer would produce, and what bounds how long a captured bundle can
be replayed to a consumer that lost its floor.

## Decision

1. **The audience verifier checks the content as signed** (amends ADR-0020 decision 9). The digest
   is taken over the RFC 8785 form of `content` exactly as it appears in the signed payload, and
   the canonical bytes of the content as the types read it must be those same bytes. A digest that
   does not match is `DigestMismatch`; content that matches its digest but holds a member written
   `null`, or one its schema does not model, is `Malformed`. The policy and audience verifiers
   share one function for it (`check_content_as_signed`). Unknown fields at the payload's top level
   stay ignored: they are outside the content digest, under the forward rule of ADR-0027
   decision 7.
2. **No schema change.** The canonical form of the content does not change, and neither does any
   audience schema. notaio serialises the content from the same types it verifies with, so every
   audience bundle notaio has published verifies as before
   (`content_signed_by_notaio_still_verifies_byte_for_byte`, `e2e_audience`).
3. **The conformance kit says so.** The audience suite gains `refused-null-member` and
   `refused-unmodelled-member` (`DigestMismatch`) and `refused-unmodelled-member-digested`
   (`Malformed`). `refused-key-exchange-hybrid-first-written` now expects `Malformed`, the verdict
   the policy suite already gives for the same shape: the digest over the content as signed
   matches, and `hybrid-first` written out is a member only absent may express.
4. **A consumer bounds the lifetime to what its controller signs** (amends ADR-0002 decision 5).
   The default stays one day, so no consumer starts refusing what a controller configured for a
   longer lifetime signs. `VerifyOptions::with_max_lifetime` sets the bound, and the consumer guide
   recommends setting it to the controller's `NOTAIO_BUNDLE_LIFETIME_SECONDS` (900 seconds by
   default), with room only for a planned change of that setting.

## Consequences

- **For consumers (mediatore):** after taking this version of `sandboxpolicy-bundle`, an audience
  bundle whose signed content carries a member its schema does not model, or one written `null`,
  is refused. No bundle notaio publishes has either. A runner that compares refusal names sees
  `Malformed` instead of `DigestMismatch` for `refused-key-exchange-hybrid-first-written`. No public
  type or enum changes.
- **For consumers (mediatore):** nothing changes until a consumer lowers `max_lifetime`. mediatore
  keeps the one-day default today; a setting for it (a `max_lifetime_seconds` in its policy
  configuration) is mediatore's change to make.
- A future audience schema that adds a content member is refused by consumers that predate it, at
  the schema check and now also at the content check. That was already the rule for a field inside
  the content (ADR-0027).
- **CALM step deferred:** `docs/architecture.md` records the change.
