# ADR-0045: A signed envelope is verified under the signer's own keys before it is published

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md)
  decision 5 (the `read` on the keys' public halves becomes required) and
  [ADR-0004](0004-signing-key-custody.md) decision 2; uses
  [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md) (both halves),
  [ADR-0010](0010-health-metrics-and-events.md) (Events and metrics) and
  [ADR-0044](0044-the-verifier-bounds-an-envelope-before-it-decodes-it.md) (the verifier's
  bounds). Threat model T5.4, T8.2.

Implemented with this ADR: `crates/notaio/src/signer.rs` (`BundleSigner::verified`, `checked`),
`crates/notaio/src/openbao.rs` (`TransitSigner::fresh_trusted_keys`), `crates/notaio/src/error.rs`
(`Error::Unverified`). The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

The OpenBao signer asks transit for two signatures over the DSSE encoding of a bundle, checks that
each answer has the `vault:v<N>:` prefix and the right length, and assembles the envelope. Nothing
checked that the signatures verify. A transit key that is not the one consumers trust (a wrong key
name, a key replaced or restored from another environment) or an ML-DSA-65 key in another mode
(prehashed, or with a context) returns signatures of the right length that every consumer refuses.
The controller then wrote the bundle, status said `Published`, and every consumer kept its last
good bundle until it expired: a silent outage of every relaxation and tightening.

Since ADR-0038 the controller holds the public halves of its own keys, read from transit (public
keys only) or derived from the development seeds.

## Decision

1. **Every envelope is verified before it leaves the signer.** `BundleSigner::sign`,
   `sign_audience` and `sign_trap_catalogue` verify the assembled envelope with the verifier of its
   kind (`verify_bundle`, `verify_audience_bundle`, `verify_trap_catalogue_bundle`) under
   `BundleSigner::trusted_keys`, with the verifier's default requirement: both halves (ADR-0030).
   The development signer goes through the same check.
2. **As of its own `issuedAt`,** as ADR-0038 decision 3 checks a published envelope: the question is
   whether the controller's keys signed it, and no clock is read for it. Every other check of the
   verifier applies: payload type, schema, digest, lifetime, the bounds of ADR-0044.
3. **A refusal is a signing failure.** The signer returns `Error::Unverified` with the verifier's
   reason. Nothing is published; the object reports `Ready=False, SigningFailed`, a `SigningFailed`
   warning Event is recorded and `notaio_signing_failures_total` rises, as for any other signing
   failure; the signing log records the failure, naming the object (ADR-0040).
4. **One fresh read after a rotation.** The OpenBao signer caches its keys for five minutes
   (ADR-0038). An envelope that does not verify under the cached keys is checked once more under a
   fresh read (`TransitSigner::fresh_trusted_keys`), so a key version created since the last read is
   not refused. Only a second failure refuses.
5. **The `read` is required** (amends ADR-0038 decision 5). An OpenBao policy without `read` on
   `transit/keys/<key>` for both keys can no longer publish: the key read fails, and that is a
   signing failure. Its custody is unchanged: the read returns public keys only, and the controller
   still cannot export, rotate or configure (ADR-0004 decision 2).

## Consequences

- A bundle that the controller's own keys do not verify is never published, and status never says
  `Published` for one. The wrong key, the wrong ML-DSA-65 mode, and a key id that does not resolve
  surface as `SigningFailed` at the first reconcile, on the object.
- Each signature costs one verification per half in the controller, and at most one key read per
  five minutes (two after a rotation).
- **Upgrade note:** a deployment whose OpenBao policy predates ADR-0038 must add the two `read`
  paths before upgrading, or it stops publishing. `dev/openbao/setup.sh` and the OpenBao guide
  already grant them.
- The check proves the controller's keys signed the envelope, not that consumers trust those keys:
  a consumer configured with other keys still refuses. That stays an operational check (the
  rotation guide).
- **CALM step deferred:** `docs/architecture.md` records the change.
