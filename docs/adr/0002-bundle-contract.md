# ADR-0002: The bundle contract

- Status: Proposed
- Date: 2026-09-30
- Amended: 2026-10-16 (open decisions 1, 2 and 4 resolved by ADR-0003, ADR-0004 and ADR-0005)
- Amended: 2026-10-20 (decisions 1 and 2: RFC 8785 canonical form and schema v2, from ADR-0005)
- Amended: 2026-11-22 (decision 5: a consumer refuses a lifetime over one day)
- Amended: 2026-11-26 (decisions 1, 2 and 5: schema v4 and its rollout, by ADR-0026; not implemented)
- Amended: 2026-11-30 (decisions 1 and 2: schema v4 the only schema, v3 removed, by ADR-0026 decision 9)
- Amended: 2026-12-05 (decision 1: signed with Ed25519 and ML-DSA-65, both required by default, by ADR-0030)
- Amended: 2026-12-06 (decisions 1, 2 and 5: schema v5 beside v4, for a `keyExchange` on an egress entry, by ADR-0034)
- Amended: 2026-12-21 (decisions 3 and 5: where the previous version comes from, and the bounds on `meta`, by ADR-0038)
- Amended: 2026-12-26 (decision 5: the envelope's signature count and size are bounded before anything is decoded, by ADR-0044)
- Amended: 2026-12-26 (decision 5: a consumer bounds the lifetime to what its controller signs, by ADR-0053)

## Context

Notaio produces something the runtime must trust without trusting notaio's network
position. The guest must never evaluate policy for itself, and a stale or downgraded bundle must not
loosen a running sandbox.

## Decision

1. **Envelope.** A DSSE envelope, payload type
   `application/vnd.firestoned.sandboxpolicy.bundle.v2+json` (v1 before ADR-0005), signed with
   Ed25519 and ML-DSA-65, one signature each, both required by default
   ([ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md); Ed25519 alone before v0.13.0). Signatures cover the DSSE pre-authentication encoding, never the bare payload.
2. **Content.** Policy and profile references, the effective step of every register knob, sorted
   audiences, egress, tools, lease and budgets. Canonical form: RFC 8785, integers only and within
   the I-JSON safe range ([ADR-0005](0005-canonical-form-rfc-8785.md); before it, fixed field order,
   ordered maps, sorted lists, no floats). The digest is SHA-256 over those bytes. Schema
   `sandbox.firestoned.io/bundle/v2`, frozen: any change to the content's fields, names or types
   is a v3 and an ADR. `canonical_bytes_are_rfc_8785` in `crates/sandboxpolicy-bundle/tests/`
   pins a golden digest computed outside this crate, so such a change cannot land unnoticed.
3. **Version.** Monotonic, and it bumps only when the content digest changes. `issuedAt` and
   `notAfter` refresh without a version bump.

   *Amended 2026-12-21 by [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md):*
   the previous version is the object's status, written by notaio alone. The published object's
   annotations never set it: the published envelope raises it only when it verifies under the
   controller's own keys, both halves, names the object, and carries the annotated version and
   digest. No version above 2^53 - 1 is signed, a kept one included.

   *Amended 2026-12-26 by [ADR-0055](0055-a-changed-bundles-version-is-never-below-the-clock.md):*
   when the digest changes, the version moves to the next one or to the current time in Unix
   seconds, whichever is higher, and a first version is the current time. An unchanged content
   still keeps its version. A series restored from older state then passes every floor at its
   first change.
4. **Validity.** `notAfter` is at most one bundle lifetime away and never later than the earliest
   active grant expiry. A relaxation therefore ends on its own.
5. **Verification.** A consumer checks the payload type, a signature from a trusted key, the schema,
   that the content digest matches the content, that `issuedAt` is not in the future beyond a small
   skew, that `notAfter` has not passed, and that the version is not below the highest it has already
   accepted. Any failure is a refusal.

   *Amended 2026-11-22:* a consumer also refuses a bundle whose `notAfter` is more than one day
   after its `issuedAt` (`LifetimeTooLong`). Decision 4 bounds the lifetime on the signing side
   only: a bundle signed with a far `notAfter`, by a misconfigured or compromised signer, would
   otherwise stay valid for as long as it says, and expiry is what ends a relaxation. One day is
   the upper bound of `NOTAIO_BUNDLE_LIFETIME_SECONDS` ([ADR-0018](0018-tightening-latency.md)),
   and the controller takes its bound from the same constant, `MAX_BUNDLE_LIFETIME_SECONDS` in
   `sandboxpolicy-bundle`, so every bundle notaio can sign passes. `VerifyOptions::max_lifetime`
   lets a consumer demand less. No schema change: the fields are the same, only the rule is new.
   The conformance vectors gain `refused-lifetime-too-long` for both bundle kinds.

   *Amended 2026-12-21 by [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md):*
   a consumer also refuses `meta.version` above 2^53 - 1 (`VersionOutOfRange`) and a `notAfter`
   that is not after `issuedAt` (`InvertedWindow`), before the clock checks, for every bundle kind.
   No schema change. The conformance vectors gain `refused-version-above-max-safe` and
   `refused-not-after-before-issued-at` for policy and audience bundles.

   *Amended 2026-12-26 by [ADR-0044](0044-the-verifier-bounds-an-envelope-before-it-decodes-it.md):*
   before anything else, a consumer refuses an envelope with more than `MAX_SIGNATURES` (4)
   signature entries (`TooManySignatures`) or more than `MAX_ENVELOPE_BYTES` (1 MiB) of payload
   type, payload, key ids and signatures (`EnvelopeTooLarge`), for every bundle kind;
   `Envelope::from_json` refuses JSON over that size before parsing it. The verifier stops once
   the signature requirement is met, refuses a small-order Ed25519 trusted key, and checks Ed25519
   signatures strictly. No schema change: `SCHEMA` does not move. The hybrid conformance suite
   gains four- and five-entry envelopes for each kind and an oversized one.

   *Amended 2026-12-26 by [ADR-0053](0053-the-audience-verifier-checks-content-as-signed.md):*
   the one-day default admits every lifetime any notaio can sign, far above the 900 seconds the
   controller signs by default. A consumer sets `max_lifetime` to its controller's
   `NOTAIO_BUNDLE_LIFETIME_SECONDS` (`VerifyOptions::with_max_lifetime`). The default does not
   change, so no consumer starts refusing what a controller configured for longer signs.

## Open decisions

1. **Distribution.** *Resolved by [ADR-0003](0003-bundle-distribution.md): the ConfigMap stays;
   mediatore reads it through the API and relays the envelope to guests over its mutual-TLS
   stream.* v0 publishes the envelope to a ConfigMap next to the policy. That makes every
   consumer a Kubernetes API reader, which sits badly with "mediatore never watches CRDs" and "the
   guest never talks to a Kubernetes API server". Alternatives: an OCI artifact in a registry,
   consumed by mediatore over its existing trust path, or a push from notaio to mediatore.
   The format above is independent of the choice.
2. **Signing key custody.** *Resolved by [ADR-0004](0004-signing-key-custody.md): a
   non-exportable OpenBao transit key.* T8.2 says the signing key must not be held by cluster administrators.
   The development signer reads a seed from a Secret, which they can read. The production signer must
   be a `Signer` implementation backed by a KMS, HSM or TPM, with the public key distributed to
   consumers out of band.
3. **Tightening latency.** *Resolved by [ADR-0018](0018-tightening-latency.md): the watch already
   pushes a tightened policy and the consumer's floor holds it; the lifetime, now 15 minutes by
   default and bounded, limits only a policy that turns invalid and consumers that do not watch.*
   With no revocation channel, a tightened or deleted policy takes up to one
   bundle lifetime to stop being honoured by a consumer that does not re-fetch. Options: a shorter
   lifetime, a version floor pushed to mediatore, or both.
4. **Canonicalisation.** *Resolved by [ADR-0005](0005-canonical-form-rfc-8785.md): RFC 8785,
   with `SCHEMA` bumped to v2.* The current form is deterministic by construction. RFC 8785 would make it
   verifiable by non-Rust consumers. Decide before the schema is frozen.
5. **Cedar.** If conditional rules appear, the bundle carries a compiled Cedar policy set next to the
   declarative content. The consumer stays mediatore. The envelope does not change.

*Amended 2026-10-31 by [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md):* schema v3. Each
audience carries its `endpoints` and `rules`, and direct egress is `{ endpoint, rules }`; the
payload type is `application/vnd.firestoned.sandboxpolicy.bundle.v3+json`.

*Amended 2026-11-26 by [ADR-0026](0026-bundle-schema-v4-and-its-rollout.md), built in releases N to N+2:*
schema v4. The content gains `subjects` (always), `includes` and a per-entry `from` (on a
composite), and places for `resources` and `sources`; a payload type pairs with its own schema
only. For two releases a consumer verifies v3 and v4 and refuses a v3 payload carrying any v4
member; the producer switches with `NOTAIO_BUNDLE_SCHEMA`, and a third release removes v3.
Decision 5's digest check is taken over the content exactly as signed, and content its schema
does not model is refused (built 2026-11-26, with the v4 verifier).

*Amended 2026-11-30 by [ADR-0026](0026-bundle-schema-v4-and-its-rollout.md) decision 9, release
N+2:* schema v4 is the only schema. `SCHEMA` is `sandbox.firestoned.io/bundle/v4` and the payload
type `application/vnd.firestoned.sandboxpolicy.bundle.v4+json`; a consumer refuses any other
payload type, v3's included, and `subjects` is required. notaio no longer signs v3, and
`NOTAIO_BUNDLE_SCHEMA` set to anything but `v4` stops the controller.

*Amended 2026-12-06 by [ADR-0034](0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md):* schema v5 beside v4. A direct
egress entry may carry `keyExchange: hybrid-only`, the key exchange the consumer offers that
endpoint. A bundle with such an entry is `sandbox.firestoned.io/bundle/v5` under the payload type
`application/vnd.firestoned.sandboxpolicy.bundle.v5+json`; every other bundle stays v4, byte for
byte. The content chooses the schema, and decision 5's schema check also refuses a schema that is
not the one the content calls for (`Schema`). `SCHEMA` and `PAYLOAD_TYPE` stay v4's.

## Consequences

Consumers need one small crate and a set of trusted public keys. Notaio is the only writer.
Anything that can read the bundle can verify it, and anything that cannot verify it gets nothing.
