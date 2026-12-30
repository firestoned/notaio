# ADR-0046: Nothing is published before its gates, and the inputs to a build are pinned

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-29 (Decision 8: the fuzz targets run in CI, seeded)
- **Related:** Amends [ADR-0009](0009-release-and-supply-chain.md) decisions 2 and 3
  (when an image is tagged and signed) and [ADR-0012](0012-image-scanning-and-vex.md) decision 6
  (the review blocks a release on a stale statement); uses
  [ADR-0014](0014-consumer-distribution.md) (the bundle crate's forbidden
  dependencies) and [ADR-0031](0031-post-quantum-key-exchange-for-the-controller.md) (aws-lc-rs
  is the TLS provider). Threat model T5.4 (the signed bundle rests on the code that signs it).

Implemented with this ADR: `Makefile` (`ci-code-changed`, `ci-code-changed-test`,
`workflow-gates-check`, `workflow-gates-test`, `toolchain-pinned-check`, `toolchain-pinned-test`,
`sast-gate`, `sast-gate-test`, `image-sign`, `image-tag`, `fuzz-smoke`, the `VEX_REVIEW_STRICT=stale`
mode, `GITLEAKS_CONFIG_REF`, the pinned kind checksums), `scripts/check_workflow_gates.py`,
`scripts/check_toolchain_pin.py`, `scripts/check_sarif_gate.py`, `scripts/check_vex_review.py`,
`scripts/dependabot_classify.py` and their tests, `rust-toolchain.toml`, `deny.toml` (`[bans]`),
`fuzz/`, and the workflows `build.yaml`, `e2e.yaml`, `sast.yaml`, `gitleaks.yaml`,
`dependabot-auto-merge.yaml`. The CALM step is deferred (CALM is not bootstrapped);
`docs/architecture.md` carries the change.

## Context

The bundle is only as trustworthy as the binary that signs it, and that binary is only as
trustworthy as the pipeline that builds and publishes it. Several parts of that pipeline let a
build or a publish run ahead of the checks meant to stand in front of it:

1. **The path filter was a list of build paths.** `make ci-code-changed` ran the Rust jobs only
   when a pull request touched a path on a list. The list did not have `.cargo/` (where a
   `[patch]`, a source replacement or `rustflags` change what is built), the toolchain file, the
   CodeQL configuration, the gitleaks configuration, or any workflow but `build.yaml`. A pull
   request touching only those showed its Rust jobs as skipped, and cargo-deny's source checks ran
   for the first time after the merge. The e2e workflow's `paths:` had the same gap.
2. **The image was published before its gates.** The `docker` job needed `build` and `test`, not
   `lint`, the audit or cargo-deny, and it pushed the `latest` or `vX.Y.Z` tag and the cosign
   signature in the same job that built the image. The scan and its gate ran afterwards. The
   documented install takes the release manifest, which waited for the scan, so a user following
   it was not exposed; anyone pulling `latest` was, for the length of a scan.
3. **Dependabot's "minor" is not Cargo's.** `ml-dsa` 0.1 to 0.2 is a breaking change under Cargo's
   semver and a minor update to Dependabot, so it merged itself after e2e. The crates the hybrid
   signature, the digests and TLS rest on deserve a maintainer's reading on every update, whatever
   the number says.
4. **The toolchain moved.** Every job installed `stable`, so the same commit built with a
   different compiler from one week to the next, and a release was not reproducible. The test job
   installed PyYAML with an unpinned `pip install` although a hash-pinned requirements file was
   already in the repository.
5. **"ring is not in the controller" was true but unchecked.** mediatore bans `ring`, and the
   controller's TLS provider is aws-lc-rs (ADR-0031), but nothing failed if a new dependency or
   feature brought `ring` or a second TLS stack back.
6. **SAST and the VEX review only reported.** Semgrep ran with `--error || true`, so nothing it
   found, and no failure of Semgrep itself, could fail a check. The VEX review warned and never
   failed, on a release too.
7. **gitleaks read its allowlist from the pull request.** A pull request could add the allowlist
   entry that hid its own finding.
8. **No fuzzing.** The envelope parser, the verifier, JCS and the floor file read untrusted bytes
   and had only example-based tests.

## Decision

1. **The path filter is an allowlist of documentation.** A pull request runs every build job
   unless every path it touches is documentation: `docs/` (but not `docs/air/`,
   `docs/framework-mapping.md` or `docs/src/reference/`, which the test job checks), Markdown at
   the repository root, `.claude/`, `.wolf/`, `.opencode/`, `.github/community/` and `LICENSE`.
   Renames count both paths. A path nobody thought of runs the build. `make ci-code-changed-test`
   pins the cases (`.cargo/config.toml`, `rust-toolchain.toml` and every workflow each run the
   build). `e2e.yaml` uses the same allowlist as a negated `paths:` filter.
2. **Every job that can publish needs the gates; every job that signs or tags needs the scan.**
   `docker` needs `lint`, `test`, the audit and cargo-deny, and pushes the image under
   `sha-<commit>` only. A new `publish` job, which needs `scan`, signs the image by digest
   (`make image-sign`) and points the tags people pull at it (`make image-tag`, which reads each
   tag back and fails if it names another digest). `release-binaries` needs the same gates as
   `docker`, and `upload-release-assets` needs `publish`. `make workflow-gates-check` reads
   `build.yaml` and fails when a job with a write permission does not transitively need every
   gate, when a job that signs, tags or uploads a release does not need `scan`, or when a job
   before `scan` sets a pulled tag or signs. The attestations stay where they were: provenance
   says how an image was built, true whatever a scan later finds, and the VEX attestation is
   written by the scan job itself.
3. **Updates to crypto and TLS crates, and breaking 0.x updates, are held.** The Dependabot
   classifier holds an update to any crate in its `SENSITIVE_CRATES` list or `SENSITIVE_PREFIXES`
   families (`ml-dsa`, `ed25519-dalek`, `curve25519-dalek`, `sha2`, `getrandom`, `rustls*`,
   `aws-lc*` and the crates under them), and any 0.x minor or 0.0.x patch update, for every
   dependency of a grouped pull request (fetch-metadata's `updated-dependencies-json`). An
   approval from a writer releases the hold, as it does a major. The 7-day cooldown stays.
4. **One exact toolchain.** `rust-toolchain.toml` names an exact `X.Y.Z` release with clippy and
   rustfmt. Every `dtolnay/rust-toolchain` step passes the same version as `toolchain:`, and
   `make toolchain-pinned-check` fails when the file stops being exact or a workflow differs. The
   test job gets PyYAML from `make python-tools` (the hash-pinned requirements file) instead of
   `pip install`. A toolchain bump is its own pull request.
5. **`deny.toml` bans `ring`, `openssl`, `openssl-sys` and `native-tls`.** cargo-deny already runs
   on every pull request and, with decision 2, before anything publishes. Lifting a ban needs an
   ADR. `make bundle-deps-check` still holds the bundle crate to its stricter list (ADR-0014).
6. **SAST blocks on error-level results; the release VEX review blocks on stale statements.**
   Semgrep runs without `--error || true`, so a scan that fails fails the job, and a `gate` job
   fails on any error-level result that no `nosemgrep` comment suppresses (`make sast-gate`).
   Warnings and notes still go to Code Scanning only: the registry rulesets move, and a new
   warning-level rule must not turn every pull request red with no code change. On a release the
   VEX review runs with `VEX_REVIEW_STRICT=stale`: a statement no finding matches fails the
   release, since removing it waits on nobody. A statement covering a finding that has a fix
   still only warns, because the fix may not be in a published base yet, and the image gate
   already fails on any fixable High or Critical a statement does not cover. A review against an
   invalid or empty database fails, as it always did.
7. **gitleaks takes its allowlist from the base branch on a pull request.** `make gitleaks` reads
   `.gitleaks.toml` and `.gitleaksignore` from `GITLEAKS_CONFIG_REF` when it is set, and the
   workflow sets it to the pull request's base. An allowlist change takes effect from the commit
   after it merges.
8. **Fuzz targets for the parsers of untrusted bytes.** `fuzz/` holds cargo-fuzz targets for the
   envelope reader and verifier (`verify_envelope`), the payload checks behind a valid signature
   (`verify_signed_payload`), JCS (`jcs_canonicalize`, which also asserts canonical form is a
   fixed point) and the floor file (`floor_file`). `make fuzz-smoke` runs each for
   `FUZZ_SECONDS`. *(Amended 2026-12-29.)* The Fuzz workflow (`fuzz.yaml`) runs them, a minute each
   on a pull request that is not documentation only and ten minutes each every night, with a
   nightly toolchain pinned by date, cargo-fuzz pinned by version, and the workspace's own
   `Cargo.lock`, so what is fuzzed is what ships. The corpora are seeded from the conformance
   vectors (`make fuzz-seeds`): unseeded, libFuzzer makes inputs of at most 4 KiB, shorter than one
   hybrid envelope. The run is not a required check, since a crash in old code can turn up on a pull
   request that did not cause it. The log names the target that crashed and withholds the input,
   and nothing is uploaded: the repository is public, and a crash is a private report first.
9. **Smaller pins.** The kind CLI is checked against a SHA-256 pinned in the Makefile per
   platform, not one read from the same release page. A Dependabot review that is not an approval
   runs in a concurrency group of its own, so it cannot cancel a gate already running.

## Consequences

- A docs-only pull request still skips the expensive jobs; anything else runs them, including
  changes to files that never affect a build (`.gitignore`, `CODEOWNERS`). That costs minutes,
  not correctness.
- `latest` and `vX.Y.Z` appear a scan later than before, and an image whose scan or gate failed
  stays in the registry under `sha-<commit>`, unsigned. Nothing documented pulls by that tag.
- More Dependabot pull requests wait for a maintainer: every crypto or TLS crate update, and
  every 0.x minor, which in a pre-1.0 Rust tree is a good share of them.
- A compiler release no longer reaches CI on its own; a bump is deliberate and may bring new
  clippy lints with it in the same pull request.
- A new error-level Semgrep rule can turn pull requests red with no code change. The answer is a
  fix, a `nosemgrep` comment with its reason, or an `--exclude-rule` in `sast.yaml` with its
  reason, each reviewed.
- A pull request that adds a genuine false positive and the allowlist entry for it fails gitleaks
  until the allowlist change lands first, or a maintainer merges over the check.
- Follow-ups: the audit job's `firestoned/github-actions` `rust/security-scan` composite chooses
  its own toolchain, so pinning it to `rust-toolchain.toml` is a change in that repository and
  then a bump of the pin here. The nightly fuzz run starts from the seeds each time; keeping the
  corpus it grows between runs is a follow-up.
