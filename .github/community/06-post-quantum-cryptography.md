<!-- Copyright (c) 2026 Erick Bourgeois, notaio -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmap 06: post-quantum cryptography, hybrid first, consumers first

- **Status:** Opened 2026-12-03. Phase 0 (design) not started. Nothing in the repository is
  post-quantum today (section 2).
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

## 2. What we know from the code

Surveyed 2026-12-03, notaio at v0.11.1 plus ADR-0029.

| # | Site | Cryptography today | PQC? | Where |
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

## 3. Decisions to make (phase 0, one ADR each)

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
stripped, refused once the consumer requires hybrid; an Ed25519-only bundle accepted before that,
refused after. The same for audience bundles.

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

### Phase 7: external signatures (S8, S9, S10)

Track Sigstore (Fulcio and Rekor PQC support), Flux's verifier, and the platform's Kubernetes and
OpenBao versions. Adopt each as it ships PQC; until then they stay in the threat model mapping's
"Not covered yet".

## 5. Done when

- No classical-only signature is accepted by a consumer on the current release (S1 to S3).
- Every TLS connection notaio opens negotiates `X25519MLKEM768` (S4, S5).
- The external sites (S8 to S10) are either post-quantum or listed as upstream gaps in the threat
  model mapping, with the upstream issue they wait on.

## 6. Risks

- **Young implementations.** Hybrid is the mitigation: a flaw in the ML-DSA crate alone does not
  forge a bundle.
- **Size.** ML-DSA signatures and keys are large; a composite bundle with several signatures must
  still fit a ConfigMap.
- **Custody.** If OpenBao cannot hold an ML-DSA transit key, the interim custody is the weakest
  point of the chain until it can; its ADR must say so.
- **A C provider in the controller.** `aws-lc-rs` adds a C build to the `notaio` binary. It stays
  out of the bundle crate, and the image scanning of ADR-0012 covers it.
