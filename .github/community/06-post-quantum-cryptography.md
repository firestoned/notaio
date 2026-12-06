<!-- Copyright (c) 2026 Erick Bourgeois, notaio -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmap 06: post-quantum cryptography, hybrid first, consumers first

- **Status:** Opened 2026-12-03. Phase 0 drafted the same day: ADR-0030 (hybrid signatures),
  ADR-0031 (post-quantum TLS) and ADR-0032 (SHA-256 stays), Accepted; the open facts are
  checked (section 3). Section 2 is the survey as it was on 2026-12-03; section 7 says where
  each site stands now. Release N shipped in v0.12.0 and release N+1 in v0.13.0
  (2026-12-05); a consumer requires `Hybrid` when it pins v0.13.0 or asks for it by name.
  Amended 2026-12-05: the conformance suites are signed hybrid, `Any` stays as the rollback path
  (ADR-0030), and post-quantum TLS is required by default (ADR-0031). Amended again 2026-12-05
  after an audit of the tree: every signed artifact has downgrade vectors in the conformance kit,
  the trap catalogue has its own `Any` rollback, and the external sites are surveyed with the
  upstream work each waits on (section 8). Shipped in v0.14.0 (2026-12-06).
- **Milestone:** M4 in [`ROADMAPS.md`](../../ROADMAPS.md)
- **Related:** `.claude/rules/post-quantum-cryptography.md` (the rule this roadmap brings the
  repository up to); ADR-0002 (the bundle contract), ADR-0004 (signing key custody in OpenBao
  transit), ADR-0008 (the consumer's floor), ADR-0009 (release and supply chain), ADR-0014 (what
  the bundle crate may depend on), ADR-0015 (signed policy delivery), ADR-0020 and ADR-0027 (the
  audience bundle), ADR-0026 (the last migration of a signed format, whose consumers-first rollout
  this follows). In mediatore: ADR-0026 (verification of notaio's bundles). Threat model T5.4,
  T8.2.

## 1. Goal

Every signature a consumer verifies, and every session notaio opens, holds against an attacker
with a cryptographically relevant quantum computer, and still holds if the young post-quantum
algorithms turn out to be weak. Concretely:

- **Bundles are signed twice**, Ed25519 and ML-DSA-65 (FIPS 204), and a consumer requires both.
  Forging a bundle then needs both algorithms broken.
- **Every TLS connection notaio opens negotiates `X25519MLKEM768`**, so a recording of today's
  traffic cannot be decrypted later ("harvest now, decrypt later").
- **The external pieces** (Sigstore, Flux, the API server, OpenBao) are tracked, and adopted as
  each offers PQC.

Why it matters for this project in particular: a bundle is the authorization a sandbox runs
under. Whoever can forge one can grant any sandbox any audience. With Ed25519 alone, the public
key, which every consumer holds and which is not secret, is all a quantum attacker needs to forge
one. A bundle's short lifetime (ADR-0018) does not help: the attacker signs a fresh one.

## 2. What we knew from the code (survey of 2026-12-03)

Surveyed 2026-12-03, notaio at v0.11.1 plus ADR-0029.

| # | Site | Cryptography on 2026-12-03 | PQC? | Where |
| --- | --- | --- | --- | --- |
| S1 | Policy and audience bundle signatures (DSSE) | Ed25519 only; the verifier holds Ed25519 public keys and checks one algorithm | **No** | `crates/sandboxpolicy-bundle/src/dsse.rs`, `verify.rs`, `audience.rs`; `ed25519-dalek` |
| S2 | Production signer | OpenBao transit key of type `ed25519`, non-exportable; `ED25519_SIGNATURE_LEN` checked on the response | **No** | `crates/notaio/src/openbao.rs`, ADR-0004 |
| S3 | Development signer | `Ed25519Signer` from a seed file | **No** | `crates/notaio/src/signer.rs` |
| S4 | TLS from notaio to OpenBao | rustls 0.23, TLS 1.3 only, the **`ring`** provider: X25519, P-256, P-384 key exchange, no ML-KEM group | **No** (harvest now, decrypt later: the OpenBao login and token travel here) | `openbao.rs` (`rustls::crypto::ring::default_provider()`) |
| S5 | TLS from notaio to the Kubernetes API | `kube` 5.2 with `rustls-tls` and its `ring` feature: the same key exchange as S4 | **No** | `crates/notaio/Cargo.toml` |
| S6 | Content digests, `caSha256`, image and tool pins | SHA-256 | **Yes** (128-bit preimage under Grover) | `content.rs`, `jcs.rs`, `audience.rs` |
| S7 | Health and metrics listener | Plain HTTP, three fixed `GET` paths, no cryptography (ADR-0010) | n/a | `crates/notaio/src/http.rs` |
| S8 | Image, release manifest and binary signatures | Sigstore keyless: Fulcio certificates are ECDSA P-256; GitHub build attestations | **No**, upstream | `Makefile` (`release-manifest-sign`, `release-binary-sign`), `.github/workflows/build.yaml`, ADR-0009 |
| S9 | Policy delivery (ADR-0015) | Flux verifies cosign signatures on OCI artifacts | **No**, upstream | `docs/src/guides/deliver-signed-policies.md` |
| S10 | The API server's and OpenBao's own TLS | Chosen by the server: a Go 1.24 or later server offers `X25519MLKEM768` by default | **Depends** on the deployment | out of the repository |

Constraints the code imposes:

- **The bundle crate may not take `ring`, `aws-lc-rs`, TLS or a C build** (ADR-0014,
  `make bundle-deps-check`): mediatore-guest links it as root. The ML-DSA verifier there must be
  pure Rust. RustCrypto's `ml-dsa` crate is the candidate; whether it has had an independent
  review is a phase 0 question.
- **rustls's `aws-lc-rs` provider has `X25519MLKEM768`, and prefers it** (`prefer-post-quantum`,
  a default feature of rustls 0.23.46); the `ring` provider does not. Moving S4 and S5 is a
  provider switch, but `aws-lc-rs` builds C (`aws-lc-sys`), so it has to pass `deny.toml` and
  the image build. Confined to the `notaio` binary, it does not touch the bundle crate.
- **The verifier's trust store maps a key id to Ed25519 bytes** (`TrustedKeys`), and an envelope
  can carry several signatures (DSSE). A hybrid fits the envelope: one signature per algorithm,
  each under its own key id. The trust store, the conformance kit and the floor need an algorithm
  per key.
- **Changing what the verifier requires is a contract change.** It follows ADR-0026's order:
  consumers take a release that verifies both shapes, then notaio signs hybrid, then the
  classical-only shape is refused.

## 3. Decisions (phase 0)

Decisions 1 to 4 are one ADR, ADR-0030, because they are one contract; decision 5 is ADR-0031,
decision 6 ADR-0032. Facts checked 2026-12-03, in a scratch copy and against upstream release
notes:

- **OpenBao transit has ML-DSA** from 2.7.0: key types `mldsa-44`, `mldsa-65`, `mldsa-87`, pure
  ML-DSA signatures (openbao PR 3909). `dev/openbao` runs 2.7.1. OpenBao 2.7 listeners also take
  `X25519MLKEM768` (PR 3769). Decision 3 is answered: the key stays in OpenBao.
- **RustCrypto `ml-dsa` 0.1.2**: `Apache-2.0 OR MIT`, pure Rust, passes `deny.toml` and
  `make bundle-deps-check` (48 crates, none forbidden). Its README: never independently audited.
  Acceptable inside a hybrid only (the rule, item 6).
- **`aws-lc-rs` 1.19 and `aws-lc-sys` 0.47** pass `deny.toml` and build on Linux; `kube-client`
  5.2 has an `aws-lc-rs` feature.
- **Kubernetes 1.33 and later** negotiate `X25519MLKEM768` by default (built with Go 1.24).
- **Sigstore** has no released post-quantum signing in cosign, Fulcio or Rekor; ML-DSA work and
  algorithm agility are in progress upstream. S8 stays an upstream gap.
- **The rollout is simpler than section 4 first assumed.** `check_signature` accepts an envelope
  when any signature verifies under a trusted key and skips unknown key ids, so every existing
  consumer accepts a hybrid envelope on its Ed25519 signature. notaio can sign hybrid before
  consumers verify it (ADR-0030, decision 7).

The decisions as first listed:


1. **The hybrid signature shape.** Two DSSE signatures (Ed25519 and ML-DSA-65, separate key ids)
   or one composite signature (draft-ietf-lamps-pq-composite-sigs). The two-signature shape needs
   no new envelope; the composite one is one object to carry. Recommendation: two signatures, the
   verifier requiring one valid signature of each algorithm from its trust store.
2. **The ML-DSA parameter set.** ML-DSA-65 (NIST category 3) by default; ML-DSA-87 if the platform
   wants category 5. Signatures are about 3.3 KB at 65, against 64 bytes for Ed25519: check the
   ConfigMap size budget with several signatures on a large composite bundle.
3. **Where the ML-DSA key lives.** OpenBao transit with an ML-DSA key type, if the OpenBao release
   in use supports one (to verify); otherwise an interim custody with its own ADR, never a key
   file in the cluster (ADR-0004).
4. **How a consumer learns the algorithm.** Per key in the trust store, never inferred from a
   signature's length (the rule, item 3). Whether the payload type or schema moves with it.
5. **The TLS provider for the controller**: `aws-lc-rs` with `prefer-post-quantum`, or `ring`
   plus a separate ML-KEM implementation. Recommendation: `aws-lc-rs`, screened by `deny.toml`,
   one provider for both S4 and S5, and refuse a handshake that does not negotiate
   `X25519MLKEM768` once the servers are known to offer it.
6. **SHA-256 or SHA-384 for digests.** SHA-256 meets the rule; CNSA 2.0 asks for SHA-384. Moving
   is a schema change for every digest a consumer compares. Recommendation: keep SHA-256, record
   why.

## 4. Work, in order

The plan as written in phase 0. Section 7 replaces phases 2 to 6.

### Phase 0: design

ADRs for decisions 1 to 6. Verify the open facts: OpenBao transit ML-DSA support in the version
deployed; the review status of RustCrypto `ml-dsa`; `aws-lc-rs` against `deny.toml`; which
Kubernetes and OpenBao versions offer `X25519MLKEM768`. Threat model mapping: S1 to S5 stated as
classical under "Not covered yet" until each phase lands.

### Phase 1: TLS key exchange (S4, S5)

The controller's rustls provider becomes `aws-lc-rs` with `X25519MLKEM768` preferred, for OpenBao
and the API server. A test proves the client offers the hybrid group first; `e2e_openbao` proves
it is negotiated against a server that supports it. No contract changes, so this can ship alone.

### Phase 2: the bundle crate verifies hybrid (S1, consumer side)

`sandboxpolicy-bundle` gains a pure-Rust ML-DSA-65 verifier and a trust store with an algorithm
per key. `verify_bundle` and `verify_audience_bundle` accept an Ed25519-only envelope (as now) and
a hybrid one; in a hybrid both must verify. `make bundle-deps-check` still passes. Release N.

### Phase 3: the conformance kit

Vectors: a hybrid bundle accepted; a hybrid with the ML-DSA signature forged, refused; with it
stripped, refused under `Hybrid`; an Ed25519-only bundle refused under `Hybrid` and accepted only under
`Any`. The same for audience bundles and, since 2026-12-05, trap catalogue bundles.

### Phase 4: consumers take release N

mediatore (and banlieue, if it verifies) pin release N and keep a switch for "require hybrid",
off by default.

### Phase 5: notaio signs hybrid (S2, S3)

The signers produce both signatures: OpenBao transit for each key type, or the interim custody of
decision 3. The development signer does the same. The guard refuses to publish a bundle missing
either signature. Release N+1.

### Phase 6: require hybrid

Consumers turn on "require hybrid"; then the bundle crate's default refuses an Ed25519-only
envelope. Release N+2. The threat model mapping moves S1 to S3 to "Implemented here".
**Dropped 2026-12-05** (ADR-0030 amended): the default refuses an Ed25519-only envelope from
release N+1, and `Any` stays, asked for by name, as the rollback path.

### Phase 7: external signatures (S8, S9, S10, and S11, S12 from section 8)

Track Sigstore (Fulcio and Rekor PQC support), Flux's verifier, and the platform's Kubernetes and
OpenBao versions. Adopt each as it ships PQC; until then they stay in the threat model mapping's
"Not covered yet".

## 5. Done when

- No classical-only signature is accepted under the current release's defaults (S1 to S3).
  `Any` accepts one, only when a consumer asks for it by name, as the rollback path (ADR-0030,
  amended 2026-12-05). Every signed artifact (policy, audience, trap catalogue) has a downgrade
  vector in the conformance kit.
- Every TLS connection notaio opens negotiates `X25519MLKEM768` (S4, S5), unless an operator sets
  `NOTAIO_TLS_REQUIRE_PQ=false` for an older server.
- The external sites (S8 to S12) are either post-quantum or listed as upstream gaps in the threat
  model mapping, with the upstream issue they wait on (section 8).
- Each consumer has moved to `Hybrid` (section 7, step 4). This is the consumers' change, tracked
  in their repositories.

## 6. Risks

- **Young implementations.** Hybrid is the mitigation: a flaw in the ML-DSA crate alone does not
  forge a bundle.
- **Size.** ML-DSA signatures and keys are large; a composite bundle with several signatures must
  still fit a ConfigMap.
- **Custody.** If OpenBao cannot hold an ML-DSA transit key, the interim custody is the weakest
  point of the chain until it can; its ADR must say so.
- **A C provider in the controller.** `aws-lc-rs` adds a C build to the `notaio` binary. It stays
  out of the bundle crate, and the image scanning of ADR-0012 covers it.

## 7. Revised order, after phase 0

ADR-0030's rollout replaces phases 2 to 6 above, since an old consumer accepts a hybrid envelope:

1. Phase 1 (ADR-0031): the controller's TLS on `aws-lc-rs`, `X25519MLKEM768` preferred.
   **Done 2026-12-03**: `crates/notaio/src/tls.rs`, `ring` out of the build, the negotiated group
   logged per server, `NOTAIO_TLS_REQUIRE_PQ`; `e2e_openbao` negotiates `X25519MLKEM768` with
   OpenBao 2.7. S4 and S5 are post-quantum wherever the server offers it.
   **Required by default since 2026-12-05** (ADR-0031, decision 3 amended): unset,
   `NOTAIO_TLS_REQUIRE_PQ` is on, and `false` allows the classical fallback for a server before
   OpenBao 2.7 or Kubernetes 1.33. The e2e kind clusters run Kubernetes 1.36.
2. Release N: the bundle crate verifies ML-DSA-65 and offers `Hybrid`; notaio can sign with both
   keys; conformance vectors. **Built 2026-12-03**: typed `TrustedKeys`, `SignatureRequirement`,
   `HybridIncomplete`, `MlDsa65Signer`, `sign_bundle_with`; `NOTAIO_OPENBAO_ML_DSA_KEY` and its
   version pin; `hybrid-vectors.json` (12 vectors); `dev/openbao` creates `notaio-mldsa`;
   `e2e_openbao` signs hybrid through OpenBao 2.7.1 and verifies under `Hybrid`. **Shipped in
   v0.12.0** (2026-12-04), with the shipped manifests showing how to turn it on.
3. Operators add the `mldsa-65` transit key; bundles carry both signatures. **Done on the test
   cluster 2026-12-04**: the controller signs with both transit keys and runs with
   `NOTAIO_TLS_REQUIRE_PQ=true`, negotiating `X25519MLKEM768` with OpenBao and the API server.
4. Consumers trust the ML-DSA key and switch to `Hybrid`. Open: this is each consumer's change
   (mediatore's is tracked in its own repository). A consumer that pins v0.13.0 gets `Hybrid` as
   the default; it must trust the ML-DSA key before it moves its pin.
5. Release N+1: `Hybrid` is the default, notaio refuses an Ed25519 key alone. **Shipped in
   v0.13.0** (2026-12-05): `SignatureRequirement::Hybrid` is the default of
   `VerifyOptions::at`, `floor::accept` and `floor::accept_audience`; `Any` is asked for by name
   (`with_signatures`, `accept_with`, `accept_audience_with`); `choose_signer` refuses OpenBao
   without `NOTAIO_OPENBAO_ML_DSA_KEY` and a development seed without its ML-DSA seed, and the
   signer types hold both keys; `deploy/controller/20-deployment.yaml` names the ML-DSA key;
   every e2e suite verifies with the defaults. ~~The policy and audience conformance suites stay
   signed with one Ed25519 key and are run under `Any`~~ (superseded by the amendment below). A consumer
   that moves its pin to v0.13.0 without the ML-DSA key refuses every bundle.
   **Amended 2026-12-05** (ADR-0030): the policy and audience suites are signed hybrid, list a
   key of each algorithm with its `algorithm`, and are verified under the defaults. Phase 6's
   last step (the crate refusing an Ed25519-only envelope outright) is dropped: `Any` stays,
   asked for by name, because it is how consumers step back before notaio may (mediatore
   ADR-0085, decision 4).
6. Phase 7 (external signatures): surveyed 2026-12-05, section 8. No upstream offers a hybrid
   signature yet; every one waits on upstream work.
7. **Audit of 2026-12-05.** A pass over the tree against the rule found no regression, and these
   gaps, closed in the same change (ADR-0030 amended 2026-12-05):
   - `floor::accept_trap_catalogue_with`: a trap catalogue consumer had no `Any` rollback through
     the floor, unlike policy and audience consumers.
   - The conformance kit verifies trap catalogue bundles and carries their hybrid vectors
     (accepted, ML-DSA stripped, either half forged, Ed25519 alone); the audience suite gains its
     stripped and forged-half vectors. Every signed artifact now has a downgrade vector (rule,
     item 4).
   - A conformance key's `algorithm` is required, never defaulted to Ed25519 (rule, item 3).
   - `sign_bundle`, `sign_audience_bundle` and `sign_trap_catalogue_bundle`, which sign with one
     key, are deprecated in favour of the `_with` variants with both signers (rule, item 2).
     Production never called them.
   - The controller's TLS falls back to the post-quantum-only provider if none was installed, so
     a client built before `install()` fails closed (ADR-0031). Latent: `run_controller`
     installs it first.
   - The guides, ADR-0002, ADR-0004, ADR-0008, ADR-0014, `docs/architecture.md` and
     `SECURITY.md` say two keys where they said one, and `consume-a-bundle.md` documents moving
     to `Hybrid` and stepping back.
8. **A consumer's key exchange to the upstreams a bundle names (2026-12-06, ADR-0034).** notaio
   opens none of these connections, so they were not in section 2. But only the bundle can carry
   the author's choice, and mediatore's roadmap 19 register row K-2 waited on a field for it. An
   audience definition and a direct egress entry may now carry `keyExchange: hybrid-only`. It is
   signed inside the content, and it moves the bundle to `audience-bundle/v3` or bundle schema v5,
   which an older consumer refuses rather than dialling with a classical fallback. Done on notaio's
   side, shipped in v0.15.0. Open: mediatore reads it once it pins v0.15.0 (its K-2 row).

## 8. The external sites (phase 7), surveyed 2026-12-05

Checked against the upstream repositories and release notes on 2026-12-05. Where upstream has
post-quantum signatures at all, they are **ML-DSA alone, not hybrid**: Sigstore's Bundle v2
deliberately keeps classical and post-quantum algorithms apart, and Kubernetes signs tokens with
ML-DSA alone. Neither meets the hybrid rule as it stands. Adopting either needs an ADR saying so.

| # | Site | State on 2026-12-05 | Waits on |
| --- | --- | --- | --- |
| S8 | Image, release manifest and binary signatures (cosign keyless) | cosign has no released ML-DSA signing (v3.1.6, v2.6.6); experimental flags are planned. Fulcio issues ML-DSA certificates server side, experimental, on Go 1.27; the public instance is ECDSA. Rekor v2 has ML-DSA entries in progress. sigstore-go verifies ML-DSA (experimental). | [sigstore/cosign#5269](https://github.com/sigstore/cosign/issues/5269), [sigstore/fulcio#2486](https://github.com/sigstore/fulcio/issues/2486), [sigstore/rekor-tiles#827](https://github.com/sigstore/rekor-tiles/issues/827) |
| S8 | GitHub build attestations | Ephemeral ECDSA P-256 keys with a Fulcio certificate. No public plan found. | The Sigstore work above |
| S9 | Flux verification of signed policy (ADR-0015) | No support. Flux closed its request as not planned, to follow cosign. | [fluxcd/flux2#6036](https://github.com/fluxcd/flux2/issues/6036) (closed), then cosign above |
| S10 | The API server's and OpenBao's key exchange | Post-quantum by default from Kubernetes 1.33 (Go 1.24) and OpenBao 2.7.0; notaio requires it by default (ADR-0031). | Nothing: done wherever the platform runs those versions |
| S11 | The ServiceAccount token notaio presents to OpenBao (a JWT the API server signs, RS256 or ES256) | ML-DSA for JOSE is RFC 9964. Kubernetes merged ML-DSA token signing for v1.38 (ML-DSA alone). OpenBao's Kubernetes auth would have to verify it. | [kubernetes/kubernetes#141838](https://github.com/kubernetes/kubernetes/issues/141838), [kubernetes/kubernetes#142397](https://github.com/kubernetes/kubernetes/pull/142397) |
| S12 | Server certificates notaio checks (OpenBao listener, API server) | Classical (the `dev/openbao` certificates are ECDSA P-256). OpenBao 2.7 can serve ML-DSA certificates. An attacker needs a quantum computer at connection time, not later, so this is behind key exchange in priority. notaio's TLS stack verifies ML-DSA certificates: rustls 0.23.48 on `aws-lc-rs` lists ML-DSA-44, 65 and 87, and a handshake against OpenSSL 3.5 serving an ML-DSA-65 chain succeeded (refused under a different CA), checked 2026-12-05 by hand. An e2e against `dev/openbao` with an ML-DSA certificate would make it a test. | The platform's PKI |

S11 and S12 were not in the survey of section 2. They authenticate notaio to OpenBao and OpenBao
to notaio, and do not sign anything a consumer verifies.
