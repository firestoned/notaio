# ADR-0034: A signed key exchange setting for the upstreams a bundle names

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0002](0002-bundle-contract.md) (decisions 1, 2 and 5: a second current
  bundle schema, v5) and [ADR-0026](0026-bundle-schema-v4-and-its-rollout.md) (decision 9: v4 is no
  longer the only schema); extends [ADR-0020](0020-sandbox-audience.md) (the audience definition),
  [ADR-0022](0022-a-registry-audience-marked-by-role.md) (the schema names the shape of the content)
  and [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md) (direct egress as `{ endpoint, rules }`);
  follows [ADR-0027](0027-a-signed-digest-for-the-ca-reference.md) decision 7 (the forward rule);
  [ADR-0005](0005-canonical-form-rfc-8785.md) (canonical form); [ADR-0023](0023-composed-policies.md)
  (composition); [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md) (the signatures
  that cover it). Roadmap 06. In mediatore: roadmap 19 register row K-2, ADR-0087 decision 4
  (`key_exchange` per upstream), ADR-0088 (a `hybrid-only` route is withheld from a guest that does
  not declare it). The post-quantum rule (`.claude/rules/post-quantum-cryptography.md`).

## Context

mediatore dials the upstreams a sandbox may reach. Its ADR-0087 gives every outbound client to a
system it does not operate a `key_exchange` setting: `hybrid-first` offers `X25519MLKEM768` first
and the classical groups after it, so an upstream without ML-KEM still gets a session;
`hybrid-only` offers `X25519MLKEM768` alone and fails the handshake with an upstream that cannot
negotiate it, so nothing sent there is ever classical (a recording of it is no use to a future
quantum attacker). The setting reaches audiences and registries configured in mediatore's own file.
Two places where a notaio bundle names an upstream cannot carry it, and stay open as mediatore's
register row K-2:

- an audience from a signed audience bundle (mediatore's `policy.audience_definitions.mode: bundles`);
- a policy bundle's direct egress entry, read by mediatore in `CatalogView::add`.

The setting has to be inside what notaio signs. Whoever decides that an upstream must be reached
post-quantum only is the author of the audience or the policy, the same person who decides where it
is reached, and a consumer must not learn it from anywhere a principal without that authority can
write.

Four facts about the current code shape where it goes:

- **The forward rule (ADR-0027, decision 7).** A field at an audience payload's top level is signed
  but outside `contentDigest`, and a consumer that does not know it ignores it. notaio adds one
  there only when ignoring it fails closed. A consumer that ignores `hybrid-only` dials with
  `hybrid-first`, which accepts a classical session: that fails open. The setting cannot go at the
  top level.
- **Inside the content, a field is a schema change.** Both content types are in RFC 8785 canonical
  form, and their doc comments, ADR-0002 decision 2 and CLAUDE.md all say that adding a field is a
  schema change. An older consumer would refuse such a bundle anyway (it drops the field it does not
  model and the digest no longer matches), but ADR-0022 called that refusal "a side effect, not a
  decision", with an error that names the wrong cause.
- **ADR-0022's precedent: the schema names the shape of the content.** A registry audience is
  published under `audience-bundle/v2` and an API one stays under `v1`, byte for byte as before.
  The verifier refuses a schema that does not match the content (`Schema`).
- **A policy bundle has one current schema, v4 (ADR-0026, decision 9),** with its own DSSE payload
  type. The verifier picks the schema from the payload type, reads the schema string before it
  parses the payload, and refuses content its schema does not model (`Malformed`).

## Decision

1. **One setting, `keyExchange`: `hybrid-first` or `hybrid-only`.** `sandboxpolicy-types` gains
   `KeyExchange`, an enum of two values written in kebab-case, `HybridFirst` the default. It has the
   shape and the meaning of mediatore's `mediatore_proto::tls::KeyExchange`. notaio carries the
   setting and signs it; it never opens a connection for it, and it does not decide what a
   consumer's TLS stack offers.

2. **Where it is written.** `AudienceDefinition` gains `key_exchange` (`keyExchange` in YAML and
   JSON, like every other member), so a `SandboxAudience` spec carries it, and so does its signed
   audience bundle. `EgressRule` gains `key_exchange`, so a `SandboxPolicy`'s `spec.egress[]` entry
   carries it, and so does each egress entry of its policy bundle. Audience grants
   (`spec.audiences[]`) do not: the upstream of a granted audience is the audience's, and its
   definition says how to reach it.

3. **Absent means `hybrid-first`, and only `hybrid-only` is written.** The field is serialised only
   when it is `hybrid-only`. A bundle without it has exactly the bytes, digest and version it has
   today, and every bundle published before this ADR keeps verifying and keeps its meaning.
   `hybrid-first` written out in a CRD is accepted and signed as absent. In a signed payload it is
   not canonical: a policy bundle carrying it is refused as `Malformed` (content its schema does
   not model, ADR-0026 decision 8), and an audience bundle as `DigestMismatch`.

4. **An unknown value is refused, never dropped.** The CRDs carry the enum, so the API server
   refuses another value at apply. `notaio lint` and the controller refuse it when they parse the
   object. A consumer's verifier refuses a signed payload carrying one as `Malformed`: the enum does
   not parse, and no default is taken.

5. **An audience with `hybrid-only` is published under `audience-bundle/v3`.** Which schema a
   definition is published under:

   | Definition | Schema |
   | --- | --- |
   | `role: api`, no `keyExchange` | `sandbox.firestoned.io/audience-bundle/v1`, as today |
   | `role: registry`, no `keyExchange` | `sandbox.firestoned.io/audience-bundle/v2`, as today |
   | `keyExchange: hybrid-only`, either role | `sandbox.firestoned.io/audience-bundle/v3` |

   `role` stays in the content and says which role a `v3` definition has. The DSSE payload type does
   not change: the schema string tells the shapes apart, as it did for `v2`. The verifier's existing
   check refuses a schema that is not the one the content calls for (`Schema`): a `v1` or `v2`
   payload carrying `keyExchange`, and a `v3` payload without it. A consumer built on an older
   crate refuses a `v3` bundle at the schema check, with the right cause.

6. **A policy with a `hybrid-only` egress entry is published under bundle schema v5.** Schema
   `sandbox.firestoned.io/bundle/v5`, payload type
   `application/vnd.firestoned.sandboxpolicy.bundle.v5+json`. Its content is v4's, with
   `keyExchange` allowed on an egress entry. The schema is chosen by the content, as for audiences:
   v5 when at least one egress entry carries `keyExchange`, v4 otherwise. v5 does not replace v4, so
   this is not a rollout like ADR-0026's. Both are current, and the verifier reads both. It refuses
   a v5 payload in which no entry carries the field, and a v4 payload in which one does
   (`Schema`). An older consumer refuses a v5 bundle by its payload type, before it reads anything
   else. `SchemaVersion` gains `V5`. `SCHEMA` and `PAYLOAD_TYPE` stay v4's, the schema of every
   bundle that does not use the setting.

7. **Composition carries it.** An include's egress entry carries its `keyExchange` into the
   composite, which ADR-0023's rules already govern. A composite that declares the same endpoint
   uses its own entry, setting included. The include's `contentDigest` covers the setting, so
   changing it changes the digest the composite records. A composite is v5 when any entry of its
   effective content carries the setting, its own or an include's.

8. **No ceiling approval and no lint.** `hybrid-only` only narrows what the consumer accepts: it
   opens no endpoint, no method and no credential. Dropping it brings back what every bundle allows
   today, through an edit that is reviewed, signed and versioned like any other. Security's ceiling
   is about what may be reached, not how. notaio also does not encode which consumer paths can
   honour the setting. mediatore refuses `hybrid-only` where the connection is made by the
   gateway's Envoy (its ADR-0087 decision 4) and withholds the route from a guest that does not
   declare the field (its ADR-0088). A lint here would freeze one consumer's current limits into the
   producer.

9. **The conformance kit.** Policy vectors: `v5-accepted-key-exchange-hybrid-only`,
   `v4-accepted-key-exchange-absent`, `v5-refused-key-exchange-unknown` (`Malformed`),
   `v5-refused-key-exchange-hybrid-first-written` (`Malformed`), `v4-refused-key-exchange-under-v4`
   (`Schema`), `v5-refused-without-key-exchange` (`Schema`) and `v5-refused-v5-under-v4-type`
   (`Schema`). Audience vectors: `accepted-key-exchange-hybrid-only-v3`,
   `accepted-registry-key-exchange-hybrid-only-v3`, `accepted-key-exchange-absent`,
   `refused-key-exchange-unknown` (`Malformed`), `refused-key-exchange-hybrid-first-written`
   (`DigestMismatch`), `refused-v1-with-key-exchange`, `refused-v2-with-key-exchange` and
   `refused-v3-without-key-exchange` (`Schema`). The kit gains `bundle-v5.schema.json` and
   `audience-bundle-v3.schema.json`. The v4, v1 and v2 schema files describe a payload without
   `keyExchange`.

10. **Rollout.** Nothing changes until an author writes `hybrid-only`. Before an author writes it, every consumer of that
    audience or policy must run a crate that reads `audience-bundle/v3` or bundle v5. A consumer that
    does not refuses the bundle, and the audience or the policy is unavailable at that consumer
    until it upgrades: fail closed, never a classical session. Setting or removing the field
    changes the content digest, so the version bumps and the consumer's floor (ADR-0008) refuses a
    replay of the bundle from before the change.

Implemented 2026-12-06: the types, the verifiers, the producer's schema choice, the CRDs and the
conformance kit; shipped in v0.15.0. mediatore reads the field in its own repository (roadmap 19,
K-2).

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A recording of the traffic to an upstream is decrypted by a future quantum attacker | I | `hybrid-only`, signed, makes the consumer refuse a classical handshake to that upstream (decisions 1, 2) |
| `hybrid-only` is stripped from a bundle in transit, or a payload re-labelled as v4 or `v1` | T | The field is inside the content, covered by the content digest and both signatures (ADR-0030); the schema must match the content (decisions 5, 6) |
| A consumer that does not know the field reads the bundle and dials with a classical fallback | T/I | The bundle is published under a schema or payload type that consumer refuses (decisions 5, 6), not as a top-level field it would ignore |
| A misspelt or future value is read as the default | T | The enum does not parse: refused at apply, at lint, in the controller and at verification (decision 4) |
| An old bundle with no setting is replayed after `hybrid-only` was added | T | The version bumps with the content digest; the floor refuses it (decision 10) |
| Someone who may write a ConfigMap or the consumer's configuration weakens it | E | Only the signed definition or policy carries it; the consumer reads it from the verified bundle (decision 2) |

## Consequences

- `AudienceDefinition` and `EgressRule` gain a field, so code that builds either in a struct literal
  (mediatore, banlieue) adds `key_exchange` or uses `..Default::default()` where it can.
  `SchemaVersion` gains a variant, which breaks an exhaustive `match` in a consumer. Both are
  breaking changes for a crate user and are marked so in the changelog.
- A consumer that wants the setting accepts `audience-bundle/v3` and bundle v5 and carries
  `keyExchange` to whatever dials the upstream. mediatore does this in its repository.
- `SCHEMA`, `PAYLOAD_TYPE` and `BundlePayload::new` keep their names. `new` picks v4 or v5 from the
  content, and `signing_input` pairs the payload type with the schema, as before.
- The CRDs gain an optional enum field on `SandboxAudience.spec` and on
  `SandboxPolicy.spec.egress[]`. No stored object changes, and no bundle changes until an author
  writes the field.
- The ceiling cannot require `hybrid-only` for an endpoint. If Security wants that, it is a new
  ADR, and a ceiling field with a lint.

## Alternatives rejected

- **`keyExchange` at the audience payload's top level, beside `caSha256` and `traps`.** It breaks
  the forward rule: a consumer that ignores it falls back to `hybrid-first` and accepts a classical
  session. ADR-0029 put `traps` there because an older consumer ignoring it does the stricter
  thing. Here it would do the looser one.
- **The field under the current schemas, relying on `DigestMismatch`.** An older consumer would
  still refuse, but by accident and with an error that names the wrong cause, which ADR-0022
  rejected. It would also break the rule that a change to the canonical form is a schema change.
- **Every bundle under v5, with a rollout like ADR-0026's.** Every policy's bytes and version would
  move, and every consumer would need several releases, all for a field most policies never set.
  Choosing the schema from the content leaves every bundle that does not use the setting exactly as
  it is.
- **`Option<KeyExchange>`.** `None` and `Some(HybridFirst)` would be two encodings of one meaning,
  with two digests. A defaulted enum serialised only when it is not the default has one, the
  pattern `role` and `traps` already follow.
- **The setting on audience grants as well.** A grant chooses which audience a policy uses, not how
  its upstream is reached. Two grants of one audience with different settings would make the
  definition ambiguous.
