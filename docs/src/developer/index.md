# Local Development

Rust 1.89 or newer. Every target below is the same one CI runs, so green locally is green in CI.

## Build, lint, test

```sh
make help              # every target, with a one-line description
make lint              # rustfmt check + clippy, warnings denied
make test              # unit and integration tests, offline
make manifests         # regenerate deploy/crds/ and deploy/profiles/ from the Rust types
make manifests-check   # fail if those generated files drifted
make air-check         # fail if docs/framework-mapping.md drifted from docs/air/
make deny              # licences, advisories and sources (deny.toml)
make fuzz-install      # once: the pinned nightly compiler and cargo-fuzz
make fuzz-smoke        # every fuzz target for a minute each, from seeds (FUZZ_SECONDS=600 for longer)
```

`deploy/crds/` and `deploy/profiles/` are generated. Never edit them by hand.

## End-to-end tests on kind

The e2e suites deploy notaio from `deploy/` (real image, RBAC, NetworkPolicy, restricted Pod Security)
into a local kind cluster and check it the way a consumer would. They need `kind`, `kubectl` and a
container runtime.

```sh
make kind-e2e                  # every suite, in sequence, on one cluster
make kind-e2e-install          # one suite
make kind-e2e-logs             # controller and policy state, when a suite fails
make kind-delete               # remove the cluster
```

| Suite | Proves |
| --- | --- |
| `install` | the CRDs are established, the controller comes up, every built-in profile is judged Valid, and `examples/` passes a server-side dry run; the controller answers `/healthz`, `/readyz` and `/metrics`, and both must-be-zero series are 0 |
| `bundle` | a policy and a grant compile to a signed bundle a consumer verifies with the public key; a wrong key and a downgrade are both refused |
| `rbac` | the controller can read and write status and record Events, and cannot create, edit or delete policy objects, read Events back, or read Secrets |
| `admission` | the GitOps-only admission policy denies cluster-admin, admits the GitOps identity, and leaves status writes alone |

On macOS, `make kind-load` cross-compiles and needs a gcc cross toolchain
(`brew tap messense/macos-cross-toolchains && brew install x86_64-unknown-linux-gnu`, or the
`aarch64` one on Apple silicon). With rootless podman instead of Docker:

```sh
KIND_EXPERIMENTAL_PROVIDER=podman make kind-e2e CONTAINER_TOOL=podman
```

## Checking policies with `notaio lint`

```sh
make policy-lint      # this repository's examples and profiles, with a pinned clock
```

Running it in a policy repository, its exit and input codes, and the GitHub Actions job are in
[Lint a policy repository](../guides/lint-in-ci.md).

## Smoke-testing an installation

`e2e_smoke` checks a running installation and changes nothing, so it runs against any cluster,
including one with GitOps-only admission, where the other suites cannot create their fixtures:

```sh
make cluster-smoke CLUSTER_KUBECONFIG=<kubeconfig> OPENBAO_PUBLIC_KEY="notaio:v<N> <base64>" \
    OPENBAO_ML_DSA_PUBLIC_KEY="notaio-mldsa:v<N> <base64>"
```

It checks that the controller is fully rolled out and leads exactly once, that every replica is
ready with both must-be-zero series at 0, that every SandboxPolicy is `Ready=True, Published` with
a bundle that verifies against the key and matches its status, and that a direct edit is denied
(a server-side dry run, which admission sees and nothing persists). Run it after installing a
release and after a policy merge.

## A test OpenBao for the signer

The production signer is an OpenBao transit key. `dev/openbao/` stands one up on a
test cluster: a single OpenBao 2.7 with PostgreSQL 18 as its storage backend, TLS 1.3 from a
namespaced cert-manager CA, the audit device on, and exactly what the production signer needs. That's a
non-exportable ed25519 key `notaio` and a non-exportable mldsa-65 key `notaio-mldsa`, a
policy that allows `update` on `transit/sign/notaio` and `transit/sign/notaio-mldsa`, `read` on
the two keys for their public halves, and nothing else, and a Kubernetes auth role for `notaio-system/notaio` (audience `openbao`, 15 minute
tokens). Only `notaio-system` can reach it.

```sh
make openbao-dev       OPENBAO_KUBECONFIG=<kubeconfig> OPENBAO_STATE=<dir outside the repo>
make openbao-dev-check OPENBAO_KUBECONFIG=<kubeconfig> OPENBAO_STATE=<same dir>
```

`openbao-dev-check` checks it from the outside, the way the signer will use it: the storage
backend, each key's type and exportability, that `notaio-system/notaio` can sign and can do
nothing else (no export, rotation or configuration of either key), that no root token is kept,
that another ServiceAccount cannot log in, that another namespace cannot reach it, and that the
audit log records the signature. It exits non-zero on any surprise and removes what it creates.
`make kind-e2e-openbao` runs it after the suite.

It needs cert-manager and a default StorageClass. The recovery key goes to
`$OPENBAO_STATE/init.json` (mode 600) with `openbao-dev-audit`, a read-only token. No root token
is kept: the run that initialises OpenBao configures it with the root token and revokes it on
exit, and a root token an earlier version left in `init.json` is used once the same way, then
revoked and removed. Later runs, and `openbao-dev-check`, only verify, with the audit token: if
the policy or role differs from what `setup.sh` writes, the run fails. To change a configured
instance, recreate it, or take a root token from the recovery key, the break-glass credential:
OpenBao refuses its unauthenticated generate-root endpoints by default, so set
`disable_unauthed_generate_root_endpoints = false` in the listener of
`dev/openbao/openbao.yaml`, restart OpenBao, run `bao operator generate-root` with the recovery
key, make the change, revoke the token, and set the option back. No token or key is ever an argument of `kubectl exec`, whose arguments travel in the
request URI; they go on stdin (`make scripts-secret-argv-check` holds every script to that). The
public keys consumers trust go to
`$OPENBAO_STATE/notaio-public-key.txt` and `$OPENBAO_STATE/notaio-mldsa-public-key.txt`. It unseals itself after a restart, with the `static` seal
and its key in Secret `openbao-seal` (roadmap 02); running the target against an instance set up
before that migrates it, with its old unseal key, which becomes the recovery key. It is a test
instance: one replica, one recovery share, and the seal key in the cluster beside the storage, so
whoever reads Secrets in namespace `openbao` can bring up a copy and use the keys. It does not
give the custody a production OpenBao needs: see the signer guide's custody section.

## Signing with OpenBao

The controller signs with an OpenBao transit key, as it ships. It trusts only the CA in
ConfigMap `openbao-ca` (key `ca.crt`) and logs in with a projected ServiceAccount token, so a
cluster needs an OpenBao first; `dev/openbao` provides a test one. Every kind e2e suite runs that
way: `kind-deploy` installs cert-manager and dev/openbao, and `dev/openbao/use-signer.sh ca`
copies the CA.

```sh
make kind-e2e-openbao                       # kind: cert-manager, dev/openbao, the suite
make openbao-e2e CLUSTER_KUBECONFIG=<kubeconfig> OPENBAO_STATE=<dir> \
    NOTAIO_IMAGE=ghcr.io/firestoned/notaio@sha256:<digest>   # a test cluster with dev/openbao
```

`e2e_openbao` checks that the controller holds no development seed, that a bundle is signed by
`notaio:v<N>` and `notaio-mldsa:v<N>` and verifies against OpenBao's public keys, and that with OpenBao gone nothing is
published and the policy reports `Ready=False, SigningFailed`. Both targets unseal OpenBao
afterwards.

For a local experiment without OpenBao, `dev/openbao/use-signer.sh <kubeconfig> development`
switches to development seeds (`deploy/signer/development-patch.yaml`), and `openbao` switches
back. The development signer signs hybrid, an Ed25519 seed and an ML-DSA-65 seed, key ids `dev`
and `dev-mldsa`. Never in production: anyone who can read the seeds' Secret can sign.

## Consuming a bundle

The consumer loop, with `sandboxpolicy_bundle::floor`, is in
[Consume a bundle](../guides/consume-a-bundle.md). To run it against a published bundle:

```sh
cargo run -p sandboxpolicy-bundle --example verify_and_record -- \
    bundle.dsse.json <key-id> <public-key-base64> <ml-dsa-key-id> <ml-dsa-public-key-base64> \
    floor.json <namespace> <policy>
```

## Verifying a release

Images come only from this repository's Build workflow: `latest`, `main-<date>` and
`sha-<sha>` from `main`, `v<X.Y.Z>` from a release. Install from a release's
`notaio-<version>.yaml`, which pins the image by digest. To check what you are about to run:

```sh
IMAGE=ghcr.io/firestoned/notaio@sha256:<digest from notaio-<version>.yaml>
ID='^https://github.com/firestoned/notaio/.github/workflows/build.yaml@refs/(heads/main|tags/v.+)$'

# The image was signed by this repository's workflow, keyless.
cosign verify "$IMAGE" --certificate-identity-regexp "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# It was built by this repository's CI, from a commit you can see.
gh attestation verify "oci://$IMAGE" --repo firestoned/notaio

# The install manifests are the ones the release built: the CRDs, and the rest.
for f in notaio-<version>-crds.yaml notaio-<version>.yaml; do
  cosign verify-blob "$f" --bundle "$f.sigstore.json" \
    --certificate-identity-regexp "$ID" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
sha256sum -c checksums.sha256
```

!!! note "Cosign 3 or later"
    Images are signed by Cosign 3, which stores signatures as OCI referrers in the new bundle
    format. Cosign 2 does not look there and reports `no signatures found`, which reads like an
    unsigned image. Check `cosign version` first.

!!! note "`gh attestation verify` says the token was denied"
    `gh` reads ghcr.io through your Docker credential store. A stale ghcr login there is refused
    even though the image is public. Run it with an empty Docker config, which reads anonymously:
    `DOCKER_CONFIG=$(mktemp -d) gh attestation verify ...`

The image's SBOM (`notaio-image.cdx.json` on each release) lists the base image's packages and
every Rust crate in the binary, at the version built: the binary is built with `cargo auditable`,
which embeds its dependency tree, and `make sbom-check` fails the build if the SBOM loses it.

Each image also carries its VEX document, attested with Cosign, and each release attaches it as
`notaio.vex.json`:

```sh
cosign verify-attestation "$IMAGE" --type openvex --certificate-identity-regexp "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r '.payload | @base64d | fromjson | .predicate.statements[].vulnerability.name'
```

Every statement in `.vex/` is backed by `.vex/.evidence.json`: a library the binary does not link,
symbols it does not import, no RPATH, or the architectures it is built for. `make vex-evidence
BINARY=target/release/notaio` checks them; CI runs it for both architectures on every pull request,
so adding a dependency that, say, links zlib reopens the zlib findings at once. To add a statement,
add the CVE's `.vex/<CVE>.json` and its evidence entry together; the check refuses one without the
other.

The release logic is tested on every pull request: `make release-manifest-test` (the image is
pinned by digest exactly once, every kind is there, the admission policy is not),
`make set-version-test` and `make release-version-test`.

To cut a release, tag it: `gh release create v<version> --target main`. The build takes the
version from the tag (`make release-version`: `Cargo.toml` stamped, `Cargo.lock` matched,
the binary still built `--locked`), so the binary, the image and the release assets all carry the
tag's version.

Only a major or minor release bumps the workspace version in `Cargo.toml` first, in its
release-prep commit. A patch release leaves it alone: `main` says the line (for example `0.16.0`)
and the tag stamps the patch (`v0.16.3`) into the build. A tag whose major or minor differs from
`Cargo.toml` still builds correctly, with a "Released without release prep" warning on the run,
because a prep commit was due.

## Documentation

```sh
make docs         # build the site into docs/site/, strict
make docs-serve   # live reload at http://127.0.0.1:8000
```

See `docs/README.md` for how the site pulls in the canonical documents.

## How changes are made

notaio is built decision first. An architecturally significant change starts with a recorded
decision (see [Architecture decisions](../adr/index.md)), then tests, then code, and ends with a pass over the
[Threat Model Mapping](../security/threat-model-mapping.md). The full rules are in the repository's
`CLAUDE.md` and `.claude/rules/`.
