# Consume a bundle

--8<-- "snippets/status-consumers.md"

For authors of the components that enforce policy: mediatore, mediatore-guest and the egress
gateway. A consumer never evaluates policy; it verifies the bundle and enforces what it says
(see [The bundle](../concepts/bundle.md)). `sandboxpolicy-bundle` is the only crate you need,
and it has no Kubernetes dependency.

## Depend on the crate

Pin a release tag:

```toml
[dependencies]
sandboxpolicy-bundle = { git = "https://github.com/firestoned/notaio", tag = "v0.18.0" }
```

and allow the source in your `deny.toml`:

```toml
[sources]
allow-git = ["https://github.com/firestoned/notaio"]
```

The crate has no Kubernetes, async, networking or TLS dependency, and notaio's CI keeps it that
way (`make bundle-deps-check`). Move the tag deliberately, with the release notes: a new bundle
schema is called out there.

## Where the bundle is

A ConfigMap `<policy>-bundle` in the policy's namespace, key `bundle.dsse.json`. mediatore reads it
through the API server and verifies it. Where you read it from does not affect whether you trust
it.

The design relays the envelope unchanged to the guest, which has no route to any API server and
verifies it itself, with keys from its image and a floor of its own. **That is not built yet.**
Today mediatore-guest receives no envelope and verifies nothing: it renders its firewall rules,
its egress proxy routes and its jail from the routes the broker sends it, which the broker derives
from a bundle it verified. The guest enforces whatever that answer says, so until the guest
verifies, the broker and the channel to it are trusted for what runs inside the sandbox. When the
guest verifies, it links this crate like any other consumer and the rest of this guide applies to
it.

## Which keys to trust

The public keys of the signer, by key id `notaio:v<N>` (Ed25519) and `notaio-mldsa:v<N>`
(ML-DSA-65), from [the signer setup](openbao-signer.md#4-give-consumers-the-public-keys). Configure
them; never read them from the same place as the bundle.

```rust
let mut keys = TrustedKeys::new();
keys.insert("notaio:v1", public_key_bytes)?;     // [u8; 32]
```

During a [key rotation](rotate-the-signing-key.md) you trust two versions for a while.

### Hybrid signatures

notaio signs each bundle twice, Ed25519 and ML-DSA-65 (FIPS 204), so that a quantum computer
that breaks Ed25519 still cannot forge one, and the verifier
requires both signatures by default. Trust the ML-DSA key by its own key id
(`notaio-mldsa:v<N>`), with its algorithm; the algorithm comes from your configuration, never
from the signature:

```rust
keys.insert("notaio:v1", ed25519_public)?;                    // [u8; 32]
keys.insert_ml_dsa_65("notaio-mldsa:v1", &ml_dsa_public)?;    // 1952 bytes, FIPS 204
// or, from configuration that names each key's algorithm:
keys.insert_key(id, SignatureAlgorithm::parse("ml-dsa-65").unwrap(), &raw)?;

let opts = VerifyOptions::at(now);                            // both halves required
let payload = verify_bundle(&envelope, &keys, &opts)?;
```

`VerifyOptions::at` defaults to `SignatureRequirement::Hybrid`: an envelope missing a valid
signature of either algorithm from a trusted key is refused with
`BundleError::HybridIncomplete { missing }`. `floor::accept` and `floor::accept_audience` use the
same default. So a consumer that trusts only the Ed25519 key refuses every bundle once it builds
against this release: add the ML-DSA key to your trust store **before** you move your pin.

`SignatureRequirement::Any`, one valid signature from a trusted key of either algorithm, is what
every release before v0.13 did. It is still there, asked for by name, for a consumer whose signer
is not hybrid yet and as the way back: see [Move to hybrid, and back](#move-to-hybrid-and-back).

The `hybrid-vectors.json` conformance suite (`conformance::hybrid_suite`, `run_hybrid`) covers
both requirements. The policy and audience suites are signed hybrid, like every bundle notaio
publishes, and are verified under the default `Hybrid`, as `conformance::run` and
`run_audience` do. Their `trustedKeys` list one key of each algorithm, each with an `algorithm`
(`ed25519` when absent): load each key as its algorithm, never by its length.

## Bound the lifetime to what your controller signs

`VerifyOptions::at` accepts a bundle whose `notAfter` is up to one day after its `issuedAt`, the
longest lifetime any notaio can be configured to sign. The controller signs 900 seconds by
default (`NOTAIO_BUNDLE_LIFETIME_SECONDS`). Set the consumer's bound to the lifetime your
controller signs, so a bundle signed to last longer, by a misconfigured or compromised signer, is
refused at once rather than accepted for up to a day:

```rust
let opts = VerifyOptions::at(now)
    .with_max_lifetime(SignedDuration::from_secs(900));      // NOTAIO_BUNDLE_LIFETIME_SECONDS
```

A longer bundle is refused with `BundleError::LifetimeTooLong`. When you raise
`NOTAIO_BUNDLE_LIFETIME_SECONDS`, raise the consumers' bound first, or they refuse the new
bundles until you do.

## Move to hybrid, and back

**Forward.** A consumer that still verifies with `SignatureRequirement::Any` (a pin before
v0.13.0, or `Any` asked for by name) moves in this order:

1. Trust both keys, `notaio:v<N>` and `notaio-mldsa:v<N>`, while still on `Any`. notaio (v0.13.0
   or later, or v0.12.x with `NOTAIO_OPENBAO_ML_DSA_KEY` set) already signs every bundle with both.
2. Switch to the default `Hybrid`: drop the `with_signatures(SignatureRequirement::Any)` and go
   back from the `_with` calls to `floor::accept`, `floor::accept_audience` and
   `floor::accept_trap_catalogue`, or move your pin to v0.13.0 or later. A consumer that switches
   before it trusts the ML-DSA key refuses every bundle (`HybridIncomplete`).

**When to go back.** Only when the ML-DSA-65 half cannot be used: the ML-DSA key is lost or
OpenBao cannot sign with it, or a flaw is found in the `ml-dsa` crate (the verifier) that makes
its answer untrustworthy. A bundle accepted under `Any` is one a quantum attacker could forge from
the Ed25519 public key, so go back only as long as the cause lasts.

**Back: every consumer first, then notaio.**
While a consumer requires `Hybrid`, it refuses a bundle signed by Ed25519 alone, so notaio must
not drop the ML-DSA signature before every consumer has stepped back.

1. Every consumer asks for `Any` by name, through whichever call it uses:
   `VerifyOptions::at(now).with_signatures(SignatureRequirement::Any)` with `verify_bundle`, or
   `floor::accept_with`, `floor::accept_audience_with` and `floor::accept_trap_catalogue_with`
   with those options. Keep the Ed25519 key trusted.
2. Then notaio. Since v0.13.0 the controller refuses an Ed25519 key alone: it does not start
   without `NOTAIO_OPENBAO_ML_DSA_KEY` (or, with the development signer,
   `NOTAIO_SIGNING_ML_DSA_KEY_FILE`). There is no switch to sign Ed25519 alone. Stepping notaio
   back means one of:
    - restore or re-create the ML-DSA key (a new `mldsa-65` key, or a new version of
      `notaio-mldsa`), give consumers its public key, and keep signing hybrid; or
    - run a v0.12.x image, which signs with Ed25519 alone when `NOTAIO_OPENBAO_ML_DSA_KEY` is
      unset. v0.12.x predates the trap catalogue, so it publishes no trap catalogue bundle while
      it runs, and the last one expires like any other bundle.

To come forward again, repeat the forward steps once the cause is fixed.

## Verify, record, then act

Keep the highest version accepted per policy across restarts, and write it down before acting on
a bundle:

```rust
use sandboxpolicy_bundle::floor::{accept, FileFloor};

let mut floor = FileFloor::open(Path::new("/var/lib/consumer/floor.json"))?;
match accept(&envelope, &keys, Timestamp::now(), &wanted_namespace, &wanted_name, &mut floor) {
    Ok(payload) => enforce(payload),          // verified, and the floor is already on disk
    Err(refusal) => keep_last_good(refusal),  // forged, expired, substituted, a downgrade, a replay
}
```

`accept` runs every check of [`verify_bundle`](../concepts/bundle.md#how-a-consumer-decides-to-trust-it),
checks the bundle is the policy you asked for, then compares with the floor:

| Refusal | Cause |
| --- | --- |
| `NoValidSignature` | No signature verifies against a trusted key |
| `DigestMismatch`, `Schema`, `PayloadType`, `Malformed` | The payload is not what notaio produces |
| `LifetimeTooLong` | `notAfter` is more than one day after `issuedAt`, longer than notaio ever signs |
| `NotYetValid`, `Expired` | Outside its validity window (60 seconds of skew allowed) |
| `WrongSubject` | Validly signed, but for another policy than the one you asked for |
| `Downgrade` | A lower version than the floor, for the same incarnation of the policy |
| `ConflictingContent` | The floor's own version, with another content digest than the one accepted at that version |
| `StaleIncarnation` | A bundle from an earlier incarnation of a recreated policy |
| `Floor` | The floor could not be read or stored. The bundle is refused, never accepted unrecorded. |

`FileFloor` writes atomically (a temporary file, synced, renamed), and a damaged file is an error,
never an empty floor. The temporary file is created exclusively, never through an existing file
or symlink, and the floor is readable by its owner only. Keep it in a directory only the consumer
can write: whoever can replace the file can lower the floor. Implement `VersionFloor` for another
store if a file does not suit you.

The floor records the content digest it accepted with each version: one version names one content,
so a second, different bundle signed at the version you already hold is refused. A floor file
written by an older release has no digest yet. It still loads, its versions still refuse a
downgrade, and the next bundle accepted for each policy records its digest. If you store the floor
yourself, store `content_digest` with the rest of the entry, or the rule cannot hold across a
restart.

Run one `FileFloor` per file. If two processes do share one, each write takes an exclusive lock on
the floor's directory and reads the file again first: neither drops the other's entries, and a
write whose entry the other process moved in between is refused as `Floor`, so the bundle is
evaluated again against the current floor.

## Check it is the bundle you asked for

A valid signature says notaio compiled the bundle, not that it is the one for your sandbox. The
ConfigMap is only where the bundle travels: anyone who can write ConfigMaps in a namespace can put
another policy's bundle there, validly signed. `accept` takes the namespace and name you looked
up and refuses any other (`WrongSubject`), before the floor is read. If you keep the floor yourself,
call the same check, `floor::check_policy(&payload, namespace, name)`.

Key everything you keep (the floor, a cache) by the namespace and name inside the signed payload,
never by the ConfigMap's own.

## Audience bundles

With audience definitions on, each
[SandboxAudience](../concepts/audiences.md) is published the same way: ConfigMap
`<audience>-audience`, key `audience.dsse.json`. Verify it with `verify_audience_bundle` and keep
its floor with `floor::accept_audience` (or `floor::check_audience` and `next_audience_floor`); a
policy bundle never verifies as an audience bundle, nor
the reverse. The same check applies: use `payload.content.audience.namespace` and `name`, and
decide platform or team from that signed namespace and your own configuration.

If your store is async, or the floor lives in a database row you read and write in one
transaction, call the decision on its own and keep the order: verify, decide, store, then act.

```rust
use sandboxpolicy_bundle::floor::{check_policy, next_floor};

let payload = verify_bundle(&envelope, &keys, &VerifyOptions::at(Timestamp::now()))?;
check_policy(&payload, &wanted_namespace, &wanted_name)?;           // WrongSubject
let held = store.floor(&wanted_namespace, &wanted_name).await?;      // in your transaction
let next = next_floor(held.as_ref(), &payload)?;                   // Downgrade, ConflictingContent, StaleIncarnation
store.set_floor(&wanted_namespace, &wanted_name, &next).await?;      // commit, then
enforce(payload);
```

## Try it

```sh
kubectl -n team-docs get configmap docs-agent-bundle \
  -o jsonpath='{.data.bundle\.dsse\.json}' > bundle.dsse.json
cargo run -p sandboxpolicy-bundle --example verify_and_record -- \
    bundle.dsse.json notaio:v1 <public-key-base64> \
    notaio-mldsa:v1 <ml-dsa-public-key-base64> floor.json team-docs docs-agent
# accepted: team-docs/docs-agent version 1798243200 (uid ...), valid until ...
```

Run it twice with an older bundle to see the floor refuse it. Exit codes: 0 accepted, 1 refused,
2 bad input.

## Test against the conformance vectors

notaio publishes signed bundles with the verdict every consumer must reach: accepted (first sight,
the same version, a newer one, a new incarnation) and refused (a downgrade, another content at the
floor's version, a stale incarnation, a
forged signature, an untrusted key, expired, not yet valid, a digest mismatch, an old schema, an old
payload type, a malformed payload). They are listed in [Conformance Vectors](../reference/conformance.md)
and come with the crate:

```rust
use sandboxpolicy_bundle::conformance::{suite, Expect};

let s = suite()?;
let keys = s.keys()?;                       // the vectors' own, test-only keys, one per algorithm
for v in &s.vectors {
    // Your verifier and your floor, seeded with v.floor for s.policy, at clock v.now.
    let got = your_verify_and_record(&v.envelope, &keys, v.now, v.floor.clone());
    match (&v.expect, got) {
        (Expect::Accepted { version, floor_after }, Ok(accepted)) => { /* compare both */ }
        (Expect::Refused { error }, Err(e)) => { /* compare with error_name(&e) */ }
        (want, got) => panic!("{}: expected {want:?}, got {got:?}", v.name),
    }
}
```

A consumer in another language reads `crates/sandboxpolicy-bundle/conformance/vectors.json` from
the tag it pins, and the JSON Schemas beside it: `bundle-v4.schema.json` and
`bundle-v5.schema.json` for the payload, `envelope.schema.json` for the envelope. Run them in your
CI, so a change to your relay, your key configuration or your floor store that would accept what
notaio refuses fails there first.

The schemas describe what the verifier accepts, not merely what parses: inside `content` every
object is closed, a member the signer always writes is required, a member left out when it has no
value never takes `null`, a member left out at its default never takes the default, and every
integer has its maximum (2^53 - 1 for 64 bits). The envelope schema limits the payload types, the
signature count and the payload's base64 to its one canonical form. Validating against them is a
cheap first refusal, never a verdict: signatures, the digest's value, the schema against the
content, the clock and the floor are checked only by verifying, and the vectors are what prove
you do. The rules such a verifier must follow to agree with notaio's:

- **The digest is taken over `content` exactly as signed**, in its RFC 8785 form, not over the
  content after your types have read it. A member written `null` is not the same as an absent one
  (`DigestMismatch`), and a member your schema does not have is refused (`Malformed`), even when
  the digest covers it.
- **Only v4 and v5 are read.** Any other payload type, v3's included, is `PayloadType`. Under
  each type, a schema other than the one it pairs with is `Schema`, read before the payload is
  parsed, and a payload without `subjects` is `Malformed`. After the digest, the schema must also
  be the one the content calls for: v5 exactly when an egress entry carries `keyExchange`
  (`Schema` otherwise).
- **Only canonical forms are read.** The payload is padded standard base64 with its unused bits
  zero, the content is exactly the RFC 8785 form of what the schema models (a member always
  written must be present, a default left out must not be written), and an integer above
  2^53 - 1 in the content is `NonCanonical`. A lenient decoder that accepts what notaio refuses
  disagrees with it on a validly signed envelope, and the `refused-payload-base64-` and
  `-default-member-` vectors catch it.
- **The bounds are exact.** A version of 2^53 - 1 is accepted and 2^53 refused; a lifetime of
  exactly one day is accepted by default and longer refused; `notAfter` equal to `issuedAt` is
  refused as inverted; four signatures are accepted and five refused.

## Bundle schema v4

notaio signs bundle schema v4,
which adds who may use the policy (`subjects`), a composite's includes and the include behind each
entry (`includes`, `from`), and places for `resources` and `sources`. Since v0.10.0 (release N+2),
v3 is gone from the verifier, the types and the
conformance vectors, notaio no longer signs it, and a v3 bundle is refused by its payload type
(`PayloadType`). There is nothing to turn on: every bundle you accept states its subjects, and
`[]` means nobody.

**API changes in v0.10.0 (N+2).** Code that pins the release that removes v3 changes where it
named v3:

- Removed: `SCHEMA_V3`, `PAYLOAD_TYPE_V3`, `SchemaVersion::V3`, `BundlePayload::new_v3`,
  `BundleContent::has_v4_members` and `VerifyOptions::min_schema`. Drop `min_schema` from a
  `VerifyOptions` literal; every bundle is v4, so it has nothing left to refuse.
- Changed: `BundleContent.subjects` is `Subjects`, no longer `Option<Subjects>`. Read
  `content.subjects.groups` directly, and write `subjects: Subjects { groups: vec![] }` where a
  test built `None`.
- Changed: `SCHEMA` and `PAYLOAD_TYPE` are the v4 values, and `BundlePayload::new` writes v4;
  `new_v4` stays, the same as `new`.
- Kept: `SCHEMA_V4`, `PAYLOAD_TYPE_V4`, and `SchemaVersion` with `V4` alone, with `schema()`,
  `payload_type()`, `from_schema` and `from_payload_type`, kept for a future schema.
- The conformance kit: `bundle-v3.schema.json` is gone, `PAYLOAD_SCHEMA_JSON` is the v4 schema
  (`PAYLOAD_SCHEMA_V4_JSON` is the same string), and `vectors.json` is all v4 with `v3-refused`
  added.

Two API changes came with v0.9.0, the release that reads v4. A bundle's audiences, egress rules and
tools are the bundle crate's own types (`BundleAudience`, `BundleEgress`, `BundleTool`), which add
`from` to the shared type and dereference to it, so code that reads them is unchanged and code that
builds a payload, in a test, writes `.into()` where it put a shared `AudienceGrant`, `EgressRule` or
`ToolRef`. And `envelope()` takes the `SigningInput`, so the payload type follows the schema being
signed.

v0.9.1 adds registry audiences: a
definition carries `role: api | registry`, and a registry definition is published under
`sandbox.firestoned.io/audience-bundle/v2`. `verify_audience_bundle` accepts `v1` and `v2` and
refuses a schema and role that disagree (`Schema`). A consumer on v0.9.0 or earlier refuses every
`v2` bundle at the schema check: the registry audience is absent there, never served as an API, and
every other audience is unchanged. Code that builds an `AudienceDefinition` writes `role` (or
`Default::default()`) in the struct literal.

v0.10.0 also pins an audience's CA, compatibly in both directions.
`AudienceBundlePayload` gains `ca_sha256: Option<String>` (`caSha256` in JSON), the SHA-256 of the
exact bytes of the ConfigMap's `data[key]` that the definition's `caRef` names. It sits at the
payload's top level: signed, but outside the content and its digest, so the schemas stay `v1` and
`v2` and an older consumer verifies the bundle and ignores it. `verify_audience_bundle` refuses a
`caSha256` that is not 64 lowercase hexadecimal characters, or one without a `caRef`
(`Malformed`), and accepts a `caRef` without one. A consumer that serves the CA does so only when
`caSha256` is present: it reads `data[key]`, hashes those bytes before parsing them, and routes the
audience only when they match. A `caRef` without `caSha256`, a mismatch, a missing ConfigMap or a
missing key gets no route, and never the public roots in the CA's place. Adding or rotating the
digest moves the bundle's version but not its content digest, so key on the version. Ignore any
top-level payload field you do not know: notaio adds one only when ignoring it fails closed. Code
that builds an `AudienceBundlePayload` in a struct literal writes `ca_sha256`;
`AudienceBundlePayload::new` leaves it out and `with_ca_sha256` sets it.

v0.12.0 signs a tripwire mark the same way.
`AudienceBundlePayload` gains `traps: AudienceTraps` (`traps` in JSON, `{"body": "skip"}`), from
`sandboxpolicy-types`, present only when the audience's request bodies are not to be matched for
tripwire bait. A payload without it reads as `body: match` (`AudienceTraps::default()`), and a
`match` audience is signed byte for byte as before. `verify_audience_bundle` refuses `skip` on a
registry definition, and a `body` that is neither `match` nor `skip` (`Malformed`). A consumer
that does not know the field matches every body, which is the stricter behaviour. One that knows
it reads `payload.traps.skips_body()` from the verified payload and matches only headers, path and
query on that audience's routes. notaio publishes a `skip` audience to a policy only once the
policy's ceiling approves it, so the consumer does not check the approval again. Adding or
removing the mark moves the version, not the content digest. Code that builds an
`AudienceBundlePayload` in a struct literal writes `traps`; `with_traps` sets it.

## Bundle schema v5 and `audience-bundle/v3`

v0.15.0 adds a key exchange setting for the upstreams a bundle names. A direct egress entry, and an
audience definition, may carry `keyExchange: hybrid-only`, which means: offer that upstream the
post-quantum hybrid `X25519MLKEM768` alone and fail the handshake with one that cannot negotiate
it. Absent means `hybrid-first` (X25519MLKEM768 first and a classical fallback), and only
`hybrid-only` is ever signed. notaio never connects to the upstream: making the connection is your
part.

The setting is inside the signed content, so it cannot be stripped without breaking the
signatures. A bundle that carries it moves to a schema a consumer that does not know the setting
refuses. If the field were merely ignored, the consumer would dial with the classical fallback.

- **A policy bundle with a `hybrid-only` egress entry is schema v5**, `sandbox.firestoned.io/bundle/v5`
  under the payload type `application/vnd.firestoned.sandboxpolicy.bundle.v5+json`. It is v4 with
  the field allowed on an egress entry. Every other bundle stays v4, byte for byte. `verify_bundle`
  reads both, and refuses a schema that is not the one the content calls for (`Schema`): v5
  without the field, or the field under v4.
- **An audience with `keyExchange: hybrid-only` is `audience-bundle/v3`**, whatever its `role`;
  `role` is still in the content. The payload type does not change. `verify_audience_bundle`
  refuses `v1` or `v2` carrying the field and `v3` without it (`Schema`).
- **An unknown value is `Malformed`**, never read as the default, and `hybrid-first` written out is
  refused too: for a policy bundle as `Malformed`, for an audience bundle as `DigestMismatch`.

Read it as `payload.content.egress[i].key_exchange` and `payload.content.definition.key_exchange`,
a `sandboxpolicy_types::KeyExchange` (`HybridFirst`, the default, or `HybridOnly`; `as_str()`
gives `hybrid-first` or `hybrid-only`). If one of your paths cannot offer `X25519MLKEM768`
alone, refuse to serve a `hybrid-only` upstream on it. Never serve it with the fallback.

**API changes in v0.15.0.** `EgressRule` and `AudienceDefinition` gain `key_exchange`, so a
struct literal adds `key_exchange: Default::default()` (or `KeyExchange::HybridOnly`).
`SchemaVersion` gains `V5`, so an exhaustive `match` on it gains an arm. New: `SCHEMA_V5`,
`PAYLOAD_TYPE_V5`, `SchemaVersion::for_content`, `AUDIENCE_SCHEMA_V3`, and in the conformance kit
`bundle-v5.schema.json` (`PAYLOAD_SCHEMA_V5_JSON`) and `audience-bundle-v3.schema.json`
(`AUDIENCE_PAYLOAD_SCHEMA_V3_JSON`). `SCHEMA` and `PAYLOAD_TYPE` stay v4's, and
`BundlePayload::new` writes the schema the content calls for. The v4, `v1` and `v2` schema files
are unchanged and do not carry `keyExchange`. `vectors.json` gains seven vectors and
`audience-vectors.json` eight.

## Floor content and API changes in v0.17.0

v0.18.0 changes nothing here: moving a pin from v0.17.0 to v0.18.0 needs no code change.

From v0.17.0 the floor records the content digest it accepted at each version, so a second,
different bundle signed at the version a consumer already holds is refused as
`ConflictingContent` (see [Verify, record, then act](#verify-record-then-act)). A floor file written by an older release
loads, and learns each policy's digest from the next bundle accepted for it. Bundle versions
follow the clock: a changed policy's next version is at least the current Unix time in seconds,
so expect one large step forward per policy after the controller upgrades. The JSON Schemas beside
the conformance vectors now describe what the verifier accepts, not merely what parses, and
`envelope.schema.json` is new. No signed byte changes, and no bundle notaio signs is refused.

**API changes in v0.17.0.** `FloorEntry` gains a public field, `content_digest`
(`contentDigest` in JSON, optional when read), so a struct literal needs it; take it from the
payload as `next_floor` does, or write `None` for an entry you have no digest for. `BundleError`
gains `ConflictingContent { version }`, so an exhaustive `match` on it gains an arm
(`conformance::error_name` names it). If you store the floor yourself, store `content_digest` with
the rest of the entry. `vectors.json` and `audience-vectors.json` gain vectors for the conflicting
content rule, the exact bounds and the canonical forms, and a vector's floor entries now carry
`contentDigest`: a runner that compares the floor after a vector compares it too.

## Envelope bounds and API changes in v0.16.0

From v0.16.0 every verifier bounds what one envelope can cost before it decodes any of it: more
than `MAX_SIGNATURES` (4) signature entries is refused as `TooManySignatures`, and more than
`MAX_ENVELOPE_BYTES` (1 MiB) of payload type, payload, key ids and signatures as
`EnvelopeTooLarge`. `Envelope::from_json` refuses JSON over 1 MiB before parsing it. Signature
checking stops once the requirement is met. An Ed25519 key of small order is refused when it is
added to `TrustedKeys`, and Ed25519 signatures are checked strictly. The verifier also refuses a
`meta.version` above 2^53 - 1 (`VersionOutOfRange`) and a `notAfter` that is not after `issuedAt`
(`InvertedWindow`), for every bundle kind. `verify_audience_bundle` now takes the content digest
over the content as signed and refuses content holding a member its schema does not model, or one
written `null`, as `verify_bundle` already did. No bundle notaio signs is refused by any of these,
and no signed byte changes: the schemas, payload types and canonical form are v0.15's.

**API changes in v0.16.0.** `BundleError` gains four variants, `VersionOutOfRange`,
`InvertedWindow`, `TooManySignatures` and `EnvelopeTooLarge`, so an exhaustive `match` on it gains
four arms (`conformance::error_name` names them all). `TrustedKeys::insert` and `insert_key` return
`Key` for a small-order Ed25519 key, so a consumer configured with one fails at startup. New:
`MAX_SIGNATURES`, `MAX_ENVELOPE_BYTES` and `VerifyOptions::with_max_lifetime` (see
[Which keys to trust](#which-keys-to-trust)) in `sandboxpolicy-bundle`, and the bounds an author's
lists are held to in `sandboxpolicy-types` (`MAX_RULES`, `MAX_ENDPOINTS`, `MAX_AUDIENCES` and the
rest). The payload schemas `bundle-v4.schema.json` and `bundle-v5.schema.json` gain the same
`maxItems`. `vectors.json` gains two vectors, `audience-vectors.json` five and
`hybrid-vectors.json` seven, and the audience vector `refused-key-exchange-hybrid-first-written`
now expects `Malformed`, not `DigestMismatch`: a runner that compares refusal names updates it.

## What to enforce

Everything in `payload.content`: every knob's step (all of them are present, grants applied), the
audiences with their access and token lifetime, the egress allowlist with each entry's key
exchange, the pinned tools, the lease and the budgets; and `subjects.groups` (matched exactly, `[]` meaning nobody). The schema is
checked exactly, so a bundle with a different layout is refused before your code sees it.
