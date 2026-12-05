# Post-Quantum Cryptography

> **All cryptography in notaio is post-quantum (PQC), or hybrid with a
> post-quantum algorithm.** A cryptographically relevant quantum computer
> breaks Ed25519, ECDSA, RSA and every elliptic-curve key exchange (Shor). A
> signature notaio verifies, or a session notaio opens, must not rest on those
> alone.

Where the repository does not meet this yet, the gap is tracked in roadmap 06
(`.github/community/06-post-quantum-cryptography.md`). This rule governs every
change made while that roadmap is open, and after.

## Approved algorithms

| Use | Required | Standard |
| --- | --- | --- |
| Signatures (bundles, audience bundles, anything a consumer verifies) | **Hybrid**: Ed25519 **and** ML-DSA-65, both verified, neither alone accepted by default (`Any` remains, asked for by name only, as the rollback path: ADR-0030, amended 2026-12-05). SLH-DSA (FIPS 205) is an acceptable alternative to ML-DSA where an ADR says why | FIPS 204 (ML-DSA), RFC 8032 (Ed25519) |
| Key exchange (every TLS connection notaio opens or accepts) | **Hybrid** `X25519MLKEM768`, TLS 1.3 only | FIPS 203 (ML-KEM), draft-ietf-tls-ecdhe-mlkem |
| Hashes and digests | SHA-256 or stronger (SHA-384, SHA-512, SHA3). Grover halves preimage strength, which leaves SHA-256 at 128 bits | FIPS 180-4, FIPS 202 |
| Symmetric encryption, if ever added | AES-256-GCM or ChaCha20-Poly1305 (256-bit keys) | |

Hybrid, not pure PQC, because the post-quantum algorithms are young: a flaw
found in ML-DSA or ML-KEM, or in an implementation of one, must not be enough
to forge a bundle or read a session. Each half has to fall.

## The rule

1. **No new classical-only cryptography.** A new signature, verification path,
   key type, TLS client or listener, or signed artifact uses the algorithms
   above. A change that cannot (a dependency or a service without PQC support)
   needs an ADR that names the gap, links its row in roadmap 06, and says when
   it closes. Never add one silently.
2. **Never deepen an existing classical-only path.** The sites listed in
   roadmap 06 section 2 may stay as they are until their phase lands. A change
   to one must not add a second caller, a new artifact signed the same way, or
   a format that has room for one algorithm only.
3. **The algorithm is stated in the data, never implied.** A signature or key
   carries what it is (an algorithm identifier, a key id that resolves to one),
   so a verifier can require both halves of a hybrid and refuse a missing one.
   Never infer the algorithm from a length.
4. **A verifier fails closed on algorithms.** Once hybrid signing is the
   contract, a bundle that carries only the classical half is refused by
   default, not accepted with a warning. `Any` remains, asked for by name only,
   as the rollback path (ADR-0030, amended 2026-12-05); never a default, never
   a fallback taken silently (`rules/rust-style.md`, fail closed). A downgrade
   from hybrid to classical is a downgrade attack, and the conformance kit has
   a vector for it.
5. **`sandboxpolicy-bundle` stays small.** mediatore-guest links it as root in
   every sandbox VM (ADR-0014). Its post-quantum verifier is pure Rust: no
   `ring`, no `aws-lc-rs`, no C build, no TLS (`make bundle-deps-check`). The
   controller's TLS stack may use a C provider where an ADR screens it.
6. **Every new crypto dependency is screened** like any other (`deny.toml`,
   permissive and foundation friendly, maintained), and the ADR says whether
   the implementation has had an independent review. An unaudited PQC crate is
   acceptable only inside a hybrid, where the classical half still holds.
7. **Tests prove the hybrid.** A signature path lands with tests that fail
   when either half is dropped or forged, as a lint rule lands with the test
   that fails when it is weakened (CLAUDE.md).

## Out of this repository's hands

Some cryptography notaio depends on is chosen elsewhere: Sigstore keyless
signing of images and release assets (Fulcio issues ECDSA P-256 certificates),
GitHub's build attestations, Flux's verification of signed artifacts
(ADR-0015), the Kubernetes API server's TLS, and OpenBao's transit key types.
These are tracked in roadmap 06 as external dependencies: notaio adopts PQC
there as soon as the upstream offers it, and the threat model mapping says
which are still classical. Do not add a new dependency on a classical-only
upstream when a PQC-capable one exists.

## Checklist (any change touching cryptography)

- [ ] Signatures hybrid Ed25519 + ML-DSA-65, key exchange `X25519MLKEM768`, digests SHA-256 or stronger
- [ ] No new classical-only path; an unavoidable one has an ADR and a roadmap 06 row
- [ ] Algorithm identified in the data; the verifier requires both halves
- [ ] `make bundle-deps-check` still passes: no C crypto or TLS in the bundle crate
- [ ] New crypto dependency screened (`make deny`) and its review status in the ADR
- [ ] Tests fail when either half of a hybrid is removed or forged
- [ ] `docs/threat-model-mapping.md` updated where a site moved to PQC
