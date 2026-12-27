# ADR-0044: The verifier bounds an envelope before it decodes it

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0002](0002-bundle-contract.md) decision 5 (verification); keeps
  [ADR-0014](0014-consumer-distribution.md) (the bundle crate stays small) and
  [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md) (both halves required);
  mirrors mediatore's broker bounds. Threat model T5.4.

Implemented with this ADR: `crates/sandboxpolicy-bundle/src/verify.rs` (`MAX_SIGNATURES`,
`MAX_ENVELOPE_BYTES`, `check_bounds`, `check_signature`, `TrustedKeys::insert`),
`crates/sandboxpolicy-bundle/src/dsse.rs` (`Envelope::from_json`), `audience.rs` and `traps.rs`
(the same bounds), `error.rs` (two variants), the conformance kit and
`examples/verify_and_record.rs`. The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

Every consumer of a bundle (mediatore's broker today, mediatore-guest once it verifies bundles
itself, the gateway) calls one of the three verifiers in `sandboxpolicy-bundle`. Each verifier
decoded and checked every signature entry whose key id it trusted, and nothing bounded how many
entries an envelope carried or how large it was. One envelope with many copies of a valid signature
under a trusted key id cost one full signature check per copy, and still verified. mediatore's
broker bounds both before it calls the verifier, but the bound lived in one consumer, not in the
contract: a consumer written from the crate alone, or the crate's own example, had none.

mediatore-guest runs as root in every sandbox VM (ADR-0014). The cost of reading one envelope there
should be bounded by a constant the project chose, whoever placed the envelope.

The same code accepted an Ed25519 trusted key that is a point of small order, and checked Ed25519
signatures with the permissive equation. Neither matters while the ML-DSA-65 half is required, but
a consumer that asks for `Any` by name has only the classical half.

## Decision

1. **Two bounds, in the crate, for every bundle kind.** `MAX_SIGNATURES = 4`: notaio's hybrid is
   two, a rotation that signs under the old and the new pair at once is four, and mediatore's broker
   holds the same number. `MAX_ENVELOPE_BYTES = 1 MiB`: the most a Kubernetes ConfigMap or Secret
   holds, so no envelope notaio publishes comes near it.
2. **Checked first.** `verify_bundle`, `verify_audience_bundle` and `verify_trap_catalogue_bundle`
   check both bounds before anything else, the payload type included: more than `MAX_SIGNATURES`
   entries is `TooManySignatures`; more than `MAX_ENVELOPE_BYTES` of payload type, payload, key ids
   and signatures together is `EnvelopeTooLarge`. Nothing is base64-decoded before they hold.
3. **Before parsing, for a consumer that reads JSON.** `Envelope::from_json` refuses input over
   `MAX_ENVELOPE_BYTES` with `EnvelopeTooLarge` before it parses it, then applies the count bound.
   The size the verifier sums is below the JSON length, so an envelope `from_json` accepted is never
   refused for its size later. `examples/verify_and_record.rs` reads at most one byte past the bound
   from the file and goes through `from_json`.
4. **Stop once the requirement is met.** The verifier checks at most one valid signature per
   algorithm and stops as soon as the requirement is met: one valid signature under `Any`, an
   Ed25519 and an ML-DSA-65 one under `Hybrid`. A missing or forged half is still refused, whatever
   the other entries are.
5. **Ed25519 keys and signatures are strict.** `TrustedKeys::insert` (and `insert_key`) refuse a
   key that is a point of small order (`Key`). Ed25519 signatures are checked with the strict
   equation, which refuses a signature whose `R` is of small order. An honest RFC 8032 signer, the
   OpenBao transit key included, never makes either.
6. **No schema change.** The canonical form of `BundleContent` and every payload are unchanged; the
   envelope's shape is unchanged. `SCHEMA` does not move.
7. **The conformance kit carries the bounds.** The hybrid suite gains, for each bundle kind, an
   envelope of four entries (the hybrid plus a pair nobody trusts yet, as during a rotation) that is
   accepted and one of five that is refused `TooManySignatures`, and for policy bundles an envelope
   past 1 MiB, its excess in an entry under a key id nobody trusts, refused `EnvelopeTooLarge`.
   They sit in the hybrid suite so every consumer that runs it checks them with no change of its
   own.

## Consequences

- One envelope costs at most two signature checks under `Hybrid` that verify, and at most
  `MAX_SIGNATURES` attempts in all, whatever it holds; its size is bounded before it is parsed.
- `BundleError` gains `TooManySignatures` and `EnvelopeTooLarge`. It is not `#[non_exhaustive]`, so
  a consumer that matches on it exhaustively must add the two arms; the change is marked breaking
  in the changelog. mediatore names refusals through `conformance::error_name`, which covers them.
- mediatore's broker already refuses more than four signatures with its own `TooManySignatures`,
  the same name, so its conformance run reaches the kit's verdict. Its tighter payload bound
  (512 KiB) is its own; the oversized vector carries its excess outside the payload, so the broker
  hands it to the verifier and gets `EnvelopeTooLarge` too.
- A consumer whose configuration trusts a small-order Ed25519 key now fails at startup with `Key`.
- `hybrid-vectors.json` grows past 1 MiB for the oversized vector. It is only read by tests.
- A rotation that signs under three pairs at once (six entries) is refused. Rotations sign under
  at most two.
- **CALM step deferred:** `docs/architecture.md` records the change.
