# ADR-0030: Hybrid bundle signatures, Ed25519 and ML-DSA-65

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-05 (the policy and audience conformance suites signed hybrid and run
  under the defaults; `Any` kept on purpose, as the rollback path); 2026-12-05 (every signed
  artifact closed against the post-quantum rule: `accept_trap_catalogue_with`, downgrade vectors
  for every kind, a conformance key's `algorithm` required, the one-signature helpers deprecated)
- **Related:** Roadmap 06 (decisions 1 to 4); `.claude/rules/post-quantum-cryptography.md`;
  ADR-0002 (the bundle contract), ADR-0004 (signing key custody), ADR-0008 (the consumer's floor),
  ADR-0014 (what the bundle crate may depend on), ADR-0020 (audience bundles), ADR-0026 (a
  consumers-first rollout). In mediatore: ADR-0026 (it verifies notaio's bundles). Threat model
  T5.4, T8.2.

## Context

Every bundle and audience bundle is signed with one Ed25519 key, in OpenBao transit in production
(ADR-0004) and from a seed file in development. A quantum computer running Shor's algorithm
recovers an Ed25519 private key from its public key, and every consumer holds the public key. A
bundle is the authorization a sandbox runs under, so the attacker could sign any grant. A short
bundle lifetime does not help: the attacker signs a fresh one. The post-quantum rule requires
signatures to be hybrid, Ed25519 and ML-DSA-65, both verified.

Facts that shape the decision, checked 2026-12-03:

- **The envelope already holds several signatures.** `Envelope.signatures` is a list of
  `{ keyid, sig }` (DSSE). `check_signature` accepts the envelope when **any** signature verifies
  under a trusted key, and skips one whose key id it does not trust
  (`crates/sandboxpolicy-bundle/src/verify.rs`). A consumer on any release so far therefore
  accepts an envelope with an extra signature under an unknown key id, on the Ed25519 one alone.
- **OpenBao transit has ML-DSA.** OpenBao 2.7.0 added transit key types `mldsa-44`, `mldsa-65`
  and `mldsa-87`, and pure ML-DSA signatures (openbao PR 3909). The development OpenBao in
  `dev/openbao/openbao.yaml` is 2.7.1. ADR-0004's custody (non-exportable, sign-only policy,
  audited) carries over to a second key.
- **A pure Rust ML-DSA exists.** RustCrypto's `ml-dsa` 0.1.2, `Apache-2.0 OR MIT`, passes
  `deny.toml` and `make bundle-deps-check` (48 crates, none forbidden, against 34 today). Its
  README says it has never been independently audited.
- **Size.** An ML-DSA-65 signature is 3309 bytes (about 4.4 KB in base64), its public key 1952
  bytes. One more signature per bundle is far inside a ConfigMap's 1 MiB.

## Decision

1. **Two signatures, one per algorithm.** Every envelope notaio publishes carries an Ed25519
   signature and an ML-DSA-65 signature over the same DSSE pre-authentication encoding, each
   under its own key id. No composite signature format and no new envelope: the DSSE list already
   holds both, and a consumer that knows only Ed25519 keeps working (Context).
2. **ML-DSA-65.** NIST category 3, the rule's choice. ML-DSA-87 is not needed for a signature
   whose message lives at most one day.
3. **The ML-DSA key lives in OpenBao transit**, type `mldsa-65`, non-exportable, beside the
   Ed25519 key, with ADR-0004's custody: notaio's policy allows `update` on
   `transit/sign/<key>` for each and nothing else. The development signer derives an ML-DSA-65
   key from its own seed. No key file in the cluster.
4. **The algorithm belongs to the trusted key, never to the signature.** `TrustedKeys` maps a key
   id to a typed public key (Ed25519 or ML-DSA-65), so a consumer configures which algorithm each
   key id is. A signature is checked only with its key's algorithm; its length decides nothing.
   The payload type and the schemas do not change: what is signed is unchanged, only who signs.
5. **The verifier gains a signature requirement.** `VerifyOptions` gains `signatures`:
   - `Any` (the current behaviour, the default until step 4, release N+1): one valid signature from a trusted
     key of either algorithm;
   - `Hybrid`: at least one valid Ed25519 and one valid ML-DSA-65 signature, each from a trusted
     key. A missing or failing half is `BundleError::NoValidSignature` naming the algorithm.
   The same option governs `verify_bundle` and `verify_audience_bundle`.
6. **The guard refuses a bundle that would not satisfy `Hybrid`** once both signers are
   configured: a signing failure on either key publishes nothing (`Ready=False, SigningFailed`),
   as a failure on the one key does today. No path publishes half a hybrid.
7. **Rollout, in order; nothing breaks between steps.**
   1. *Release N:* the bundle crate verifies ML-DSA-65 and offers `Hybrid`; `Any` stays the
      default. notaio can sign with both keys, behind configuration.
   2. Operators create the `mldsa-65` transit key and configure notaio with it. Bundles carry two
      signatures. Every consumer, old or new, still accepts them (Context).
   3. Consumers add the ML-DSA public key to their trust store and switch to `Hybrid`.
   4. *Release N+1:* `Hybrid` becomes the default of `VerifyOptions`, and notaio refuses to start
      with an Ed25519 key alone. The threat model mapping moves this to "Implemented here".
8. **The conformance kit gains vectors:** a hybrid envelope accepted under `Any` and `Hybrid`;
   accepted under `Any` with only an Ed25519 or only an ML-DSA signature; refused under `Hybrid`
   with either half missing, forged, or under an untrusted key; an ML-DSA signature presented
   under an Ed25519 key id refused.

Release N built 2026-12-03 (decision 7, step 1), with three changes made at implementation:

- **The error is `BundleError::HybridIncomplete { missing }`**, a new variant, instead of
  `NoValidSignature` naming the algorithm: `NoValidSignature` is a unit variant consumers match on,
  and giving it a field would break them. `NoValidSignature` still means that no signature at all
  verified, under either requirement.
- **The hybrid vectors are a file of their own**, `hybrid-vectors.json` (`conformance::hybrid_suite`,
  `run_hybrid`), so the policy and audience suites, and every consumer's runner for them, are
  unchanged: mediatore's runner decodes every suite key as 32 Ed25519 bytes.
- **The ML-DSA key has its own version pin**, `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION`, beside
  `NOTAIO_OPENBAO_KEY_VERSION`, so each key's rotation is staged at every consumer on its own
  (ADR-0004, amended).

Configuration: `NOTAIO_OPENBAO_ML_DSA_KEY` names the transit key (unset, Ed25519 alone; refused if
it names the Ed25519 key); the development signer takes `NOTAIO_SIGNING_ML_DSA_KEY_FILE`, a 32-byte
seed, and refuses it beside OpenBao. OpenBao 2.7.1 was checked at its source
(`sdk/helper/keysutil/policy.go`): an `mldsa-65` key is not prehashed, signs pure ML-DSA
(`crypto.Hash(0)`), verifies with an empty context, and publishes its public key as base64 of the
FIPS 204 encoding, all of which `ml-dsa` checks; `e2e_openbao` proves it end to end. Steps 2 to 4
are operators', consumers' and release N+1's.

Release N+1 built 2026-12-04 (decision 7, step 4), with these choices made at implementation:

- **`Hybrid` is the default of the type and of every entry point**: `SignatureRequirement`'s
  `Default`, `VerifyOptions::at`, and so `floor::accept` and `floor::accept_audience`, which take
  no options. A consumer that changes nothing requires both halves.
- **`Any` stays, asked for by name**: `VerifyOptions::with_signatures`, and `floor::accept_with`
  and `floor::accept_audience_with`, which take the consumer's options. It is the downgrade a
  consumer takes on purpose while its signer is not hybrid yet, never a default.
- **The policy and audience conformance suites are unchanged**, signed with one Ed25519 key, and
  `conformance::run` and `run_audience` verify them under `Any`: they exercise everything but the
  signature requirement, and re-signing them would change the key format every consumer's runner
  reads. The hybrid suite is where a consumer proves it requires both halves.
- **The signer cannot be built with one key.** `TransitConfig::ml_dsa` and the development
  signer's ML-DSA key are no longer optional, so there is no value of the signer types that signs
  Ed25519 alone; `choose_signer` refuses OpenBao without `NOTAIO_OPENBAO_ML_DSA_KEY` and a
  development seed without `NOTAIO_SIGNING_ML_DSA_KEY_FILE`, naming the variable, and the
  controller stops at startup. The ML-DSA transit key has no default name: a controller upgraded
  without one must say so at startup, not fail every signature later.
- **The shipped deployment names the ML-DSA key** (`notaio-mldsa`), and the development patch
  already carried both seeds.

Shipped in v0.13.0 (2026-12-05). A consumer that moves its pin to it without the ML-DSA key
refuses every bundle, so it trusts the key first (step 3).

Amended 2026-12-05, after the first consumer (mediatore, its ADR-0085) required `Hybrid` on a
deployment:

- **The policy and audience conformance suites are signed hybrid** and verified under the
  consumer's defaults, which supersedes the release N+1 choice above. Every envelope in
  `vectors.json` and `audience-vectors.json` carries an Ed25519 and an ML-DSA-65 signature, as
  every bundle notaio publishes does, and `conformance::run` and `run_audience` verify with
  `VerifyOptions::at`, so `Hybrid`. The suites' `trustedKeys` list one key of each algorithm, each
  entry with an `algorithm` (`ed25519` when absent, so a kit read before this amendment means
  what it did). The reason given above, that mediatore's runner decoded every key as 32 Ed25519
  bytes, no longer holds: mediatore reads an algorithm per key since its ADR-0085. A consumer
  runner that ignores `algorithm` refuses the ML-DSA key, and so fails loudly, not open. Two
  verdicts change: `refused-forged-signature` (the Ed25519 half flipped, the ML-DSA half intact)
  is `HybridIncomplete` in both suites. The hybrid suite is unchanged; it is still where each
  requirement, and each half missing, forged or untrusted, is checked.
  `every_accepted_vector_is_refused_with_its_ml_dsa_half_stripped` fails if either suite goes back
  to `Any` or to Ed25519-only envelopes.
- **`Any` stays**, asked for by name, and is not deprecated. Roadmap 06 first planned to refuse an
  Ed25519-only envelope outright at release N+2. That would remove the one way back: while a
  consumer requires `Hybrid`, notaio must not return to Ed25519 alone, and if the ML-DSA transit
  key is lost or a flaw is found in `ml-dsa`, the consumers move to `Any` first and notaio second
  (mediatore ADR-0085, decision 4). A consumer that cannot say `Any` has no rollback but to
  stop. `Any` is never a default, every entry point that takes no options requires both halves,
  and choosing it is visible at the call site (`with_signatures`, `accept_with`,
  `accept_audience_with`). This replaces phase 6's last step in roadmap 06.

Amended again 2026-12-05, a pass over every signed artifact against the post-quantum rule:

- **The trap catalogue has the same rollback.** `floor::accept_trap_catalogue_with` takes the
  consumer's `VerifyOptions`, as `accept_with` and `accept_audience_with` do, so a trap catalogue
  consumer (ADR-0033) can ask for `Any` by name too. `accept_trap_catalogue` still requires
  `Hybrid`.
- **Every signed artifact has a downgrade vector** (rule item 4). The conformance kit gains a
  trap catalogue kind, with hybrid vectors: accepted, the ML-DSA half stripped, either half
  forged, and Ed25519 alone. The audience suite gains the stripped and forged-half vectors the
  policy suite has.
- **A conformance key's `algorithm` is required**, never defaulted to `ed25519` (rule item 3).
  This supersedes the default in the first 2026-12-05 amendment above: a kit entry without one
  is refused when the kit is read, not taken as an Ed25519 key.
- **The one-signature helpers are deprecated**, not removed, so consumers that call them still
  build: `sign_bundle`, `sign_audience_bundle` and `sign_trap_catalogue_bundle`. Their `_with`
  variants, given both signers, are the way to sign (rule item 2): a new caller of a
  one-signature helper would be a new classical-only path, and the deprecation warns it.

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A quantum attacker forges a bundle from the Ed25519 public key | S/T | Under `Hybrid` the ML-DSA-65 signature is also required (decisions 1, 5) |
| A flaw in ML-DSA or in the unaudited `ml-dsa` crate | S/T | The Ed25519 half still has to verify: each algorithm must fall (decision 1) |
| Stripping the ML-DSA signature (a downgrade) | T | Refused under `Hybrid`, the default since v0.13.0 (decisions 5, 7); Ed25519 alone is accepted only under `Any`, which a consumer asks for by name as its rollback path |
| A signature checked with the wrong algorithm | T | The algorithm comes from the trusted key, never from the signature (decision 4) |
| A second key stolen from the cluster | E | It lives in OpenBao transit, non-exportable, sign-only (decision 3, ADR-0004) |
| An upgrade refuses every bundle | D | Old consumers accept the hybrid envelope; `Hybrid` is opt-in until N+1 (decision 7). At N+1 the controller names the missing key at startup instead of failing signatures, and the upgrade order is in the install guide |

## Consequences

- Each bundle carries about 4.4 KB more. Signing makes two transit calls.
- `TrustedKeys::insert` takes a typed key; the existing call taking 32 bytes stays for Ed25519 so
  consumers' code keeps compiling.
- `sandboxpolicy-bundle` gains `ml-dsa` (pure Rust), so mediatore-guest links it when it verifies
  bundles itself (roadmap 00 phase 3). The dependency count goes from 34 to 48.
- Consumers configure a second public key, and an OpenBao that predates 2.7 cannot be used for
  the ML-DSA key.

## Alternatives rejected

- **A composite signature (draft-ietf-lamps-pq-composite-sigs).** One object instead of two, but a
  new envelope every consumer must parse before it can verify anything, and an old consumer
  refuses it. DSSE's list gives the same guarantee with no format change.
- **ML-DSA alone.** No classical fallback if ML-DSA or its implementation has a flaw; the rule
  requires hybrid while the algorithms are young.
- **SLH-DSA.** Hash-based and conservative, but its signatures are 7 to 50 KB, and OpenBao transit
  does not offer it.
- **Inferring the algorithm from the signature's length.** The rule forbids it: a verifier would
  pick its own check from attacker-controlled input.
- **A key file for the ML-DSA key.** ADR-0004 moved signing out of the cluster; a second key must
  not move it back.
