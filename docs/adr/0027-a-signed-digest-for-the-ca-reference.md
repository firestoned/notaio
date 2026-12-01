# ADR-0027: A signed digest for an audience's CA reference

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** Erick Bourgeois
- **Related:** Extends [ADR-0020](0020-sandbox-audience.md) (the `SandboxAudience` definition,
  `caRef`, decision 4) and [ADR-0022](0022-a-registry-audience-marked-by-role.md) (the audience
  schemas); ADR-0005 (canonical form); ADR-0008 (the version floor); ADR-0010 (what the controller
  may read). In mediatore: ADR-0084 (the broker serves `caRef`, pinning the proxy route to the CA).
  Threat model T5.3, K5.3.

## Context

ADR-0020 gave an audience `caRef`, a key of a ConfigMap in the audience's own namespace holding
the PEM bundle of a private PKI's CA, for an upstream whose certificate no public root vouches for.
notaio signs `{ name, key }` and nothing else, and never reads the ConfigMap: the controller has no
access to ConfigMaps outside its own namespace (ADR-0010), and it should not gain it for this.

mediatore's ADR-0084 builds the consumer side. The broker reads the ConfigMap, takes the PEM under
the key and pins the audience's proxy route to it: the guest's proxy then trusts those
certificates and no others for that upstream, and the audience's credential goes to whatever they
vouch for. With only a name and a key signed, the trust anchor is chosen by whoever may write
ConfigMaps in the audience's namespace, not by the signed policy. A principal who can edit that
ConfigMap but not the `SandboxAudience` can swap the CA and receive the credential at a host of
their choosing. Erick chose to close this before the broker serves `caRef`, rather than record it
as a risk.

The change must be backward and forward compatible: a consumer on an older bundle crate keeps
accepting every audience bundle, a newer consumer keeps accepting bundles signed by an older
notaio, and no audience's content, digest or version moves unless its author adds a digest. Three
facts about the current code shape how:

- `AudienceBundleContent` is in RFC 8785 canonical form, and a consumer recomputes its digest from
  what it deserialised. A field added inside the content is dropped by an older consumer, which
  then refuses the bundle with `DigestMismatch`. Inside the content, nothing can be added
  compatibly.
- No payload type denies unknown fields. An older consumer ignores a field it does not know at
  the payload's top level, and the content digest does not cover that level.
- DSSE signs the whole payload, top level included, so a fact there is as signed as the content.

`caRef` itself lives in `sandboxpolicy-types`, which mediatore and banlieue share. The digest is
notaio's to sign and the consumer's to check; the shared type does not need it.

One audience on the test cluster already carries a `caRef` without a digest.

## Decision

1. **The author states the digest in `spec.caSha256`.** `SandboxAudienceSpec` gains `caSha256`,
   the SHA-256 of the exact bytes of the ConfigMap's `data[key]` value, as 64 lowercase
   hexadecimal characters. Nothing is normalised: no PEM parsing, no line-ending or whitespace
   changes, no ordering of certificates. The author computes it, for example
   `kubectl get configmap <name> -o jsonpath='{.data.<key>}' | sha256sum`; notaio still never reads
   the ConfigMap. Rotating the CA is an edit of the `SandboxAudience`, which re-signs the audience:
   that is the point. `binaryData` is not supported; the key is a `data` key, as before. The field
   is on the CRD spec, beside the flattened definition, so `ConfigMapKeyRef` and the shared
   `sandboxpolicy-types` do not change. The CRD carries the format as a `pattern`, so the API
   server refuses a malformed value at apply.

2. **The digest is signed beside the content, as `caSha256` on the payload.**
   `AudienceBundlePayload` gains an optional top-level `caSha256`, present exactly when the spec
   has one. It is outside the content, so the content, its canonical form, its digest and its
   schema stay byte for byte what they are today: `audience-bundle/v1` for an API definition and
   `v2` for a registry one (ADR-0022), with no third schema. It is inside the DSSE payload, so it
   is signed. `status.bundleDigest` and the `bundle-digest` annotation keep meaning the content
   digest.

3. **A new stable code, `L038`.** It applies to platform and team audiences alike, in the
   controller and in `notaio lint`, and like `L022` to `L029` and `L037` only while the platform
   audience namespace is set:

   | Spec | Finding |
   | --- | --- |
   | `caRef` and a well-formed `caSha256` | none |
   | `caRef` without `caSha256` | warning: published as today, but no consumer routes it (decision 5) |
   | `caSha256` that is not 64 characters of `0-9a-f` | error, not published |
   | `caSha256` without `caRef` | error, not published |

   A missing digest is a warning, not an error, so that an audience signed before this release
   keeps being re-signed, with the same content at the same version, instead of expiring.

4. **The verifier checks the digest's form, not the CA.** `verify_audience_bundle` refuses with
   `BundleError::Malformed` a payload whose `caSha256` is not 64 lowercase hexadecimal characters,
   or whose content has no `caRef`, so a consumer never receives a digest it cannot compare or one
   that pins nothing. A payload without `caSha256` is accepted, with or without `caRef`: it is a
   bundle from before this ADR, or one whose author has not pinned the CA yet.

5. **What the consumer does with it is the consumer's.** notaio signs the digest; it does not fetch
   the CA. The consumer (mediatore ADR-0084) serves a `caRef` only when the payload carries
   `caSha256`: it reads `data[key]` in the audience's namespace, hashes those bytes before it
   parses them, and routes the audience only when the digest matches. A `caRef` without
   `caSha256` is not attested; the consumer admits the audience without a route, as it does on a
   mismatch, a missing ConfigMap or a missing key. It never falls back to the public roots in the
   CA's place. This row is "Supported, enforced elsewhere".

6. **A change of digest re-signs at a new version.** The version moves when the content digest or
   `caSha256` changes, so rotating the CA bumps the version, and the version floor (ADR-0008)
   refuses a replay of the bundle that pinned the old CA once the new one has been accepted.
   `status.bundleCaSha256` and a `sandbox.firestoned.io/ca-sha256` annotation on the published
   ConfigMap record the digest last signed, beside the version and the content digest, and are
   read the same way: the published object wins when its version is the higher. A consumer
   keys on the version, never on the content digest alone, to notice a rotation.

7. **The forward rule.** Consumers ignore a top-level payload field they do not know; that is what
   makes decision 2 compatible, and the conformance suite states it. In return, notaio adds a
   fact at the payload's top level only when a consumer that ignores it fails closed. `caSha256`
   meets this: a consumer that does not know it does not serve `caRef` at all, and one that serves
   `caRef` requires it (decision 5). A fact a consumer must not ignore goes in the content, under
   a new schema, as ADR-0022 did.

8. **Rollout.** Nothing has to happen in order. Every audience is signed exactly as before until
   its author adds `caSha256`, which bumps that audience's version once. An older consumer accepts
   the new bundle and ignores the digest; a newer consumer accepts an older bundle and treats its
   `caRef` as not attested. An audience with `caRef` has a route only where the consumer runs
   ADR-0084 and the author has pinned the CA.

Implemented 2026-12-01 (threat model pass done the same day).

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A principal who may write ConfigMaps in the audience's namespace swaps the CA and receives the credential at a host of their choosing | S/E | The digest is signed (decisions 1, 2); the consumer serves the CA only when its bytes match (decision 5) |
| A `caRef` served without a digest | E | Decision 5: the consumer routes a `caRef` only with `caSha256`; `L038` warns the author (decision 3) |
| A signed digest that pins nothing, or that cannot be compared | T | `L038` blocks the publication and the verifier refuses the payload (`Malformed`, decision 4) |
| `caSha256` stripped from a bundle in transit | T | It is inside the DSSE payload: removing it breaks the signature (decision 2) |
| An older bundle, pinning an old CA or none, replayed after a rotation | T | The rotation bumps the version (decision 6); the version floor (ADR-0008) refuses the replay |
| A missing or mismatched CA served with the public roots instead | S | Decision 5: no route, never a fallback |
| An upgrade refuses audience bundles or moves every version | D | Decisions 2 and 8: content and schemas unchanged; only an audience given a digest moves |

## Consequences

- The CA an audience's credential is sent under is a signed fact, as its endpoints and rules are.
  Rotating it needs whoever may edit the `SandboxAudience`, not only the ConfigMap.
- The audience payload has a top level that carries signed facts outside the content. The content
  digest no longer identifies everything signed; the version does (decision 6).
- The audience schemas stay `v1` and `v2`. A consumer built before this ADR keeps working for every
  audience, and never routes a `caRef` it cannot check.
- The conformance suite gains vectors: a pinned CA accepted, an unpinned `caRef` accepted, a
  malformed digest refused (`Malformed`), a digest without `caRef` refused (`Malformed`), and an
  unknown top-level field ignored. The `v1` and `v2` schemas gain the optional `caSha256`.
- `AudienceBundlePayload` gains a field, so code that builds one in a struct literal adds
  `ca_sha256`; `AudienceBundlePayload::new` leaves it out.
- The controller's RBAC does not change: it still never reads a ConfigMap outside its namespace.

## Alternatives rejected

- **`sha256` inside `caRef`, under a new `audience-bundle/v3` schema.** Implemented first, then
  replaced the same day. A `v3` is refused by every older consumer, the field changes
  `ConfigMapKeyRef` in the shared types crate, and an audience whose author had not added the
  digest would stop being signed at the upgrade and expire. Neither direction was compatible.
- **The digest in the content, under the existing schemas.** An older consumer drops the field,
  recomputes a different digest and refuses the bundle with `DigestMismatch`, an error that reads
  as tampering.
- **`L038` as an error for a missing digest.** An audience signed before this release would stop
  being re-signed and expire, for a pin no older consumer reads.
- **A digest over a set of certificate fingerprints.** Robust to reordering and re-encoding, but
  both sides would have to parse PEM and agree on a canonical set before they could compare
  anything, and the consumer would parse untrusted bytes before checking them. The exact-bytes
  digest is computed with `sha256sum` and checked before parsing.
- **The controller reads the ConfigMap and signs its contents.** It would need read access to
  ConfigMaps in every audience namespace (ADR-0010 keeps it out), and a bundle carrying the PEM
  itself would grow with every CA.
