# ADR-0058: The conformance schemas carry the verifier's bounds

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** Erick Bourgeois
- **Related:** Extends the conformance kit of roadmap 00 phase 0; describes, without changing, the
  checks of [ADR-0005](0005-canonical-form-rfc-8785.md) decision 2,
  [ADR-0026](0026-bundle-schema-v4-and-its-rollout.md) decision 8,
  [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md),
  [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md)
  decision 7, [ADR-0044](0044-the-verifier-bounds-an-envelope-before-it-decodes-it.md) and
  [ADR-0053](0053-the-audience-verifier-checks-content-as-signed.md); keeps the forward rule of
  [ADR-0027](0027-a-signed-digest-for-the-ca-reference.md) decision 7. Threat model T5.4.

Implemented with this ADR: the conformance generator
(`crates/sandboxpolicy-bundle/examples/conformance.rs`), the kit it writes
(`crates/sandboxpolicy-bundle/conformance/`, with the new `envelope.schema.json`),
`sandboxpolicy_bundle::conformance::ENVELOPE_SCHEMA_JSON`, and the conformance reference page. The
verifier does not change. The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

The conformance kit is how a consumer in another language proves it reaches the verdicts
`sandboxpolicy-bundle` reaches: signed vectors with their verdicts, and a JSON Schema for each
payload. The vectors grew with every check the verifier gained: the envelope bounds (ADR-0044),
the version and window bounds (ADR-0038), content as signed (ADR-0026 decision 8, ADR-0053), the
hybrid requirement (ADR-0030). The schemas did not.

The payload schemas are generated with schemars from the payload types, in schemars' default
contract, which describes what serde **deserialises**. The verifier accepts much less than that.
It takes the digest over the content exactly as signed and requires the content to be the
canonical bytes of what the types read, so inside `content`:

- a member the types do not have is refused, yet no content object said
  `additionalProperties: false`;
- an optional member written `null` is refused, yet every `Option` field said
  `["string", "null"]` or `anyOf [..., null]`;
- a member serde fills from a default but the serialiser always writes (an audience grant's
  `access`, `scopes`, `endpoints`, `rules`) is refused when absent, yet the schema made it
  optional and offered a `default`;
- a member the serialiser leaves out at its default (`includes: []`, `keyExchange: hybrid-first`,
  `role: api`) is refused when written out, and the schema allowed it.

Integers had a `minimum: 0` and no maximum: the verifier refuses a 64-bit integer above 2^53 - 1,
in the content (RFC 8785, ADR-0005) and in `meta.version` (ADR-0038), and serde refuses a value
past a narrower field's width. `contentDigest` had no form. And there was no schema for the
envelope at all, so the bounds of ADR-0044 and the strict base64 of the payload lived only in
vectors and in Rust.

A consumer that validates with the published schemas therefore accepts payloads notaio refuses,
and nothing in the kit told it so until a vector happened to cover the case.

## Decision

1. **A payload schema describes what the verifier accepts, not what serde reads.** Inside
   `content`, and in every definition reachable from it:
   - every object is closed (`additionalProperties: false`);
   - a member the serialiser always writes is `required`, and loses its `default`;
   - a member the serialiser leaves out when it is `None` does not admit `null`;
   - a member the serialiser leaves out at its default does not admit that default: an array has
     `minItems: 1`, a map `minProperties: 1`, any other value `not: {const: <default>}`.

   The payload's top level and `meta` stay open: a consumer ignores a top-level field it does not
   know (ADR-0027 decision 7), and the verifier reads them through serde, not as signed bytes.
2. **Every integer carries its maximum.** A field of `uint8`, `uint16` or `uint32` has the width's
   maximum; a 64-bit field has 2^53 - 1, the bound of ADR-0005 decision 2 in the content and of
   ADR-0038 decision 7 on `meta.version`. `contentDigest` has the pattern `^sha256:[0-9a-f]{64}$`,
   the only form a computed digest takes.
3. **The kit has an envelope schema**, `envelope.schema.json` (`ENVELOPE_SCHEMA_JSON`), for every
   bundle kind: `payloadType` one of the four types the verifiers read; `payload` canonical padded
   standard base64, the only form the verifier decodes; one to `MAX_SIGNATURES` signatures. The
   byte bound of ADR-0044 is a sum over the payload type, the payload, and every key id and
   signature, which JSON Schema cannot state: each of those strings has `maxLength`
   `MAX_ENVELOPE_BYTES` and the description states the sum. A signature's `sig` has no pattern,
   because the verifier skips an entry it cannot decode rather than refusing the envelope. Members
   the envelope does not define are ignored, as the verifier ignores them.
4. **The rules are derived, never listed by hand.** The generator takes the deserialise-contract
   schema it always wrote and refines it with the serialise-contract schema of the same types,
   which says which members are always written. Which members are `Option` comes from the `null`
   the deserialise schema carries. The defaults of enum members the serialiser leaves out come
   from the Rust `Default` of their types. A new member left out at a default the generator cannot
   name fails `make conformance`, so a schema never silently stops describing the verifier.
   `make conformance-check` keeps the files exact, as before.
5. **Vectors pin the bounds and the canonical form**, on both sides of each bound where the
   envelope allows it:
   - policy and audience: `accepted-version-at-max-safe` (2^53 - 1),
     `accepted-lifetime-at-max` (exactly one day), `refused-not-after-equals-issued-at`
     (`InvertedWindow`, a window of zero);
   - policy: `v4-refused-integer-above-max-safe` (a content integer of 2^53, `NonCanonical`),
     `v4-refused-null-member-digested`, `v4-refused-default-member-absent` (an audience grant
     without `access`) and `v4-refused-default-member-written` (`includes: []`), each `Malformed`;
     `refused-payload-base64-unpadded` and `refused-payload-base64-trailing-bits`, payloads a
     lenient base64 decoder reads as the signed bytes and this verifier refuses (`Malformed`);
   - audience: `refused-null-member-digested` and `refused-default-member-absent` (`Malformed`).

   An envelope at exactly `MAX_ENVELOPE_BYTES` gets no accepted vector: its JSON is longer than
   the bound, so a consumer that bounds the raw JSON first, as `Envelope::from_json` does, refuses
   it, and both are right.
6. **What a schema cannot say stays in the vectors.** Signatures and the hybrid requirement, the
   digest's value, the agreement between schema and content (v5 exactly when an egress entry
   carries `keyExchange`, an audience role against its schema), the window against the clock, the
   floor, and the envelope byte sum. A payload that validates is necessary for acceptance, never
   sufficient; the reference page says so.

## Consequences

- **For consumers:** a consumer that validates with the schema files refuses what notaio refuses,
  for every rule a schema can express. A payload notaio signs validates; the tests check that every
  accepted vector's payload meets the stricter rules.
- No change to the verifier, the canonical form, any bundle schema string or `SCHEMA`; no
  `BundleError` variant. `ENVELOPE_SCHEMA_JSON` is a new constant; `Envelope` and `Signature`
  derive `JsonSchema` only under the `schema` feature, which consumers do not enable, so
  `make bundle-deps-check` is unchanged.
- Every schema file changes, so a consumer that copied the files takes the new ones with the tag.
  A consumer that read `default` from the content definitions to fill absent members was already
  wrong: the verifier refuses those absences.
- The trap catalogue payload still has no schema file of its own; its envelope is covered by
  `envelope.schema.json`, and its vectors by the hybrid suite.
- **CALM step deferred:** `docs/architecture.md` records the change.
