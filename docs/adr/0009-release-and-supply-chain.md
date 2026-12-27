# ADR-0009: Release images and their supply chain

- **Status:** Accepted
- **Date:** 2026-10-23
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-21 (Decision 6: a patch release does not bump `Cargo.toml`); 2026-12-21
  (Decision 5: the admission policies are a signed release asset, ADR-0040); 2026-12-26
  (Decisions 2 and 3: tags and the signature only after the gates and the scan, ADR-0046)
- **Related:** banlieue ADR-0006 (release and supply-chain pipeline), whose core this ports; ROADMAP
  M2 ("image build, signing and provenance; pin the deployment by digest")

## Context

Every notaio image so far was built by hand on a workstation and pushed with a personal
credential. `deploy/controller/20-deployment.yaml` names `ghcr.io/firestoned/notaio:0.0.1`, which
was never published. Nothing records how an image was built or proves it came from this
repository.

notaio sits on the trust path of every sandbox: it signs what mediatore and mediatore-guest
enforce. Its image is therefore as sensitive as its signing key. A consumer, a GitOps reconciler
or an auditor has to be able to check, without trusting the registry, that a given image digest
was built by this repository's CI from a given commit.

banlieue solved this in its ADR-0006 with multi-arch images, keyless Cosign signatures, SBOMs and
build provenance. Its Chainguard image variant and its Grype and VEX triage are the parts notaio
does not need yet.

## Decision

1. **One image, `ghcr.io/firestoned/notaio`,** from the existing distroless `Dockerfile`, for
   `linux/amd64` and `linux/arm64`. Each architecture's binary is built on a native runner and
   copied in; nothing is compiled inside the image build.
2. **When:** every pull request builds both binaries and the multi-arch image, and pushes nothing,
   so a fork's pull request needs no write access. A push to `main` publishes `sha-<short sha>`,
   `main-<date>` and `latest`. A published GitHub Release publishes `v<X.Y.Z>` and `v<X.Y>`, built
   with the workspace version set to the tag's.

   *Amended 2026-12-26 ([ADR-0046](0046-nothing-is-published-before-its-gates.md)):* the image
   job needs lint, the tests, the audit and cargo-deny, and pushes `sha-<short sha>` only. The
   other tags are set by a `publish` job that needs the image scan, pointed at the scanned digest.
3. **Every published image is signed and attested by digest:**
   - a keyless Cosign signature (GitHub's OIDC identity for this workflow, no key to hold),
     made by the `publish` job once the scan passed (amended 2026-12-26, ADR-0046);
   - BuildKit's SBOM and provenance attestations, attached to the image;
   - a GitHub build-provenance attestation (`actions/attest-build-provenance`);
   - a CycloneDX SBOM of the image, kept as a workflow artifact and, for a release, a release
     asset.

     *Amended 2026-10-27:* the SBOM of v0.1.0 listed only the distroless base's packages, because a
     plain release binary carries no record of its crates. The binary is now built with
     `cargo auditable` (Rust Secure Code working group, MIT OR Apache-2.0), which embeds its
     dependency tree, so the SBOM lists every Rust crate at the version built, and
     `make sbom-check` fails the image job when it does not.
4. **The digest pin is a release asset.** Each release attaches `notaio-<version>.yaml`: the CRDs,
   the controller manifests and the built-in profiles, with the image pinned to that release's
   digest. It is signed with keyless Cosign (`notaio-<version>.yaml.sigstore.json`), and its
   SHA-256 is in `checksums.sha256`. The repository's `deploy/` stays the readable source, naming
   `ghcr.io/firestoned/notaio:latest`; CI never rewrites tracked files.
   *Amended 2026-10-31:* the CRDs ship as their own asset, `notaio-<version>-crds.yaml`, signed and
   checksummed the same way, applied and waited for before `notaio-<version>.yaml`. In one file the
   built-in profiles failed a first install, because `kubectl` reads every kind before creating
   any. The per-namespace bundle Role left the install manifest for
   `deploy/policy-namespace/`: it named an example namespace every install would have had to
   create or edit. Both found by installing a release on a real cluster (roadmap 01).

   *Amended 2026-11-05:* the CLI ships as release assets too, `notaio-linux-amd64` and
   `notaio-linux-arm64`, each with a keyless Cosign bundle and a line in `checksums.sha256`. They are
   the binaries the image carries, not a second build. A policy repository runs `notaio lint` in
   CI on runners that have no container runtime, so an image alone left it with no way to lint
   (found by the first pull request of an on-premises policy repository). They are glibc-linked,
   like the image, so a runner older than the build host's glibc cannot run them; the release job
   logs the version each needs. A static musl build would remove that limit and is not done here.
5. **The admission policy is not in the install manifest.** `deploy/admission/gitops-only.yaml`
   names the site's GitOps identity, so each installation adapts and applies it itself.
   *Amended 2026-12-21 ([ADR-0040](0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md)):*
   still not in the install manifest, but a release asset of its own,
   `notaio-<version>-admission.yaml`, signed and checksummed like the other two. It admits the
   default GitOps identity, and its header says how to name another. A release without it, or with
   policies that do not match every kind in the CRDs, fails `make release-manifest-test` and
   `make release-assets-check`.
6. **The logic lives in the Makefile** (`release-binary`, `release-manifest`, `set-version`) and
   is tested there, per the workflow rules. The workflow installs tools, and calls Make targets and
   the actions that can only run in CI (buildx, Cosign, attestation, release upload).

   *Amended 2026-11-03:* **the tag is the version.** `make release-version` stamps it into
   `Cargo.toml` and matches `Cargo.lock` offline (`cargo update --workspace --offline`, which
   moves only the workspace crates), so the `--locked` build holds whatever the tree said, and a
   release needs no release-prep commit. When `Cargo.toml` disagreed it warns, without failing: the
   source at the tag keeps the old version, caught up on `main` afterwards (the root `CHANGELOG.md`
   this once mentioned was retired on 2026-11-21: `.claude/CHANGELOG.md` is the one changelog). `--locked` stays: no dependency can change between the
   reviewed lock and the released binary. v0.3.4's first build, cut before its prep commit, failed
   because only `Cargo.toml` was stamped.

   *Amended 2026-12-21:* **a patch release does not bump `Cargo.toml`.** The workspace version on
   `main` names the major.minor line being released (`0.16.0` for every `v0.16.x`), and the tag
   stamps the patch into the build: the binary, its embedded dependency tree, the image label and
   the release assets all say the tag. Release prep bumps `Cargo.toml` and `Cargo.lock` only for a
   major or minor release. So `make release-version` warns ("Released without release prep") only
   when the tag's major.minor differs from the tree's, the case where a prep commit was due and is
   missing; a patch on the same line is stamped with an ordinary log line.
   `make release-version-test` proves both, and that the `--locked` build holds after each, on
   every pull request. The source at a patch tag keeps the version the line's prep commit set; a consumer that
   pins the git tag sees the crates as that version in its own `Cargo.lock`, which changes nothing
   it compiles. Before this, every patch release carried a prep commit that only moved the patch
   digit, or ran with a warning that said nothing was wrong.

## Consequences

- An image digest from a release can be verified end to end without trusting the registry:
  `cosign verify` against this repository's workflow identity, and `gh attestation verify` for the
  build provenance.
- A GitOps installation pins the release manifest's digest, not a tag, so a re-pushed tag cannot
  change what runs.
- `latest` moves with `main`. It is for test clusters; production follows releases.
- Fork pull requests exercise the build and the image, but not the signing or the push, which run
  only for this repository's own events.
- Scanning the image (Grype) and VEX documents are left out, as is a second image variant. They are
  the follow-ups banlieue already runs, and fit after the first release.
- The first release is a decision of its own: cutting it exercises the release-only path (version
  stamping, the manifest and the asset upload) for the first time.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
