# Roadmap

Ordered by consequence, like the AgentSandbox security roadmap this project belongs to. The
contracts (types, bundle, version rules) have to be stable before Roadmap A phase 1 of the threat
model finishes, because the attestation chain delivers a bundle.

## Status board

One row per roadmap; the detail is in `.github/community/`. Update the row in the same pull
request that changes a roadmap's state.

| # | Roadmap | Status | Detail |
| --- | --- | --- | --- |
| 00 | M3: integrate the consumers | In progress (audited 2026-11-21): phases 0 and 1 done; phase 2 built in mediatore behind switches that default to shadow and proven on kind, not yet enforced live, eligibility by group open; phase 3 (the guest verifies) not started; D4 and D6 open | [00-m3-integrate-the-consumers.md](https://github.com/firestoned/notaio/blob/main/.github/community/00-m3-integrate-the-consumers.md) |
| 01 | Run notaio for real | Done: phases A to D on the test cluster (2026-10-31) | [01-run-notaio-for-real.md](https://github.com/firestoned/notaio/blob/main/.github/community/01-run-notaio-for-real.md) |
| 02 | OpenBao unseals itself | Done: the static seal, proven on kind and on the test cluster (2026-11-01) | [02-unseal-the-signer.md](https://github.com/firestoned/notaio/blob/main/.github/community/02-unseal-the-signer.md) |
| 03 | Policies delivered as signed OCI artifacts | Done: the test cluster on two signed artifacts, every refusal shown; ADR-0015 and a guide (2026-11-02) | [03-signed-policy-artifacts.md](https://github.com/firestoned/notaio/blob/main/.github/community/03-signed-policy-artifacts.md) |
| 04 | A policy composed of others, signed as one bundle | In progress: decided in [ADR-0023](https://github.com/firestoned/notaio/blob/main/docs/adr/0023-composed-policies.md), the composition, `notaio lint`, the controller and the threat model pass done (2026-11-25), its includes and the include behind each entry signed in bundle v4 (roadmap 05); next, the policy repository composed and mediatore naming the include: `spec.includes`, one ceiling over the composite; replaces mediatore roadmap 16 | [04-composed-policies.md](https://github.com/firestoned/notaio/blob/main/.github/community/04-composed-policies.md) |
| 05 | Bundle schema v4, one migration, consumers first | Decided in [ADR-0026](https://github.com/firestoned/notaio/blob/main/docs/adr/0026-bundle-schema-v4-and-its-rollout.md) (2026-11-26), `L034`, the v3 and v4 verifier, the conformance kit and the producer's switch done, release N out as v0.9.0 (2026-11-28) and taken by mediatore, v4 the default in N+1 (v0.9.2), the test cluster on v4 (2026-11-28), mediatore on v0.9.2 there with eligibility in shadow (2026-11-30), the code of N+2 that removes v3 done (2026-11-30), its release next: `subjects` (ADR-0024), `includes` and `from` (ADR-0023), the places for `resources` and `sources` (ADR-0019, ADR-0016); three releases, a switch for the producer | [05-bundle-schema-v4.md](https://github.com/firestoned/notaio/blob/main/.github/community/05-bundle-schema-v4.md) |
| 06 | Post-quantum cryptography, hybrid first, consumers first | Opened 2026-12-03; phase 0 done (ADR-0030 to ADR-0032, Accepted); phase 1 done: the controller's TLS offers `X25519MLKEM768` (ADR-0031); release N shipped in v0.12.0: hybrid bundle signatures, opt-in (ADR-0030); the test cluster signs hybrid and requires post-quantum TLS since 2026-12-04; release N+1 shipped in v0.13.0: `Hybrid` the verifier's default, the controller refuses an Ed25519 key alone. Since 2026-12-05: the conformance suites signed hybrid, `Any` kept as the rollback path, post-quantum TLS required by default; after an audit, downgrade vectors for every signed artifact (trap catalogue included), `Any` for trap catalogue consumers, the one-key signing helpers deprecated, and the external sites surveyed with their upstream trackers (shipped in v0.14.0). Since 2026-12-06: a signed `keyExchange: hybrid-only` for the upstreams an audience or a direct egress entry names, under `audience-bundle/v3` and bundle schema v5 (ADR-0034, mediatore's K-2; shipped in v0.15.0). Left: the consumers' switch, and upstream (Sigstore, Flux, Kubernetes token signing), none of which offers a hybrid signature yet. The rule is `.claude/rules/post-quantum-cryptography.md` | [06-post-quantum-cryptography.md](https://github.com/firestoned/notaio/blob/main/.github/community/06-post-quantum-cryptography.md) |

## M0: scaffold and contracts (this repository state)

Done: types, CRDs, knob register and built-in profiles transcribed from the threat model, lint rules
L001 to L013, `evaluate`, bundle format with DSSE signing and verification, controller skeleton,
generated manifests, raw deployment manifests, ADR-0001 and ADR-0002, 39 tests.

Not done: nothing has run on a cluster.

## M1: make the contracts trustworthy

- Run the controller on a k0s test cluster end to end: CRDs, profiles, a policy, a grant, a bundle
  published and verified by a small consumer. Fix what breaks. Try the admission policy there too.
  **Done 2026-10-14** on a three-node k0s cluster (Kubernetes 1.36, kube-router), image pulled from
  the registry by digest: all four e2e suites pass, `examples/` pass a server-side dry run, and the
  controller's NetworkPolicy is enforced (a listener carrying the controller's label is unreachable
  from another namespace, the same listener without it is reachable). Nothing broke. Two follow-ups:
  - The CRDs carry `format: uint8/16/32/64` (schemars, for unsigned Rust types). Kubernetes 1.36
    warns `unrecognized format` on every apply; kind 1.31 does not. Validation is unaffected, since
    unknown formats are ignored. **Fixed 2026-10-15:** `crdgen` maps them to `int32`/`int64`, and a
    test fails on any format Kubernetes does not recognise.
  - Deleting a grant can queue a reconcile of a policy already deleted, which kube-runtime logs at
    WARN ("not found in local store"). Noise, not a failure.
- `notaio lint` CLI that runs the same `sandboxpolicy-core` on files, for pull request checks. This
  is the threat model's "toxic-combination lint on every policy pull request". **Done 2026-10-20**
  (ADR-0006): `notaio lint`, text and SARIF, input codes I001 to I007; the controller is now
  `notaio controller`.
- Approved-ceiling check: a way to record the approved maximum exposure of a profile or policy and
  fail a change that exceeds it (the "maximum exposure compared with its approved ceiling" test).
  **Done 2026-10-20** (ADR-0007): an `ExposureCeiling` per policy, approved by `Security`, checked
  by `notaio lint` and by the controller (L014 to L016, I008). No ceiling, no bundle.
- Decide ADR-0002 open decisions 1, 2 and 4 (distribution, signing key custody, canonicalisation),
  then freeze bundle schema v1. **Decided 2026-10-16:** ADR-0003 (ConfigMap, relayed by mediatore),
  ADR-0004 (OpenBao transit), ADR-0005 (RFC 8785, which bumps the schema to v2). **Done
  2026-10-20:** RFC 8785 and the 2^53 - 1 integer bound implemented, schema v2 frozen (ADR-0002).
  The OpenBao signer is M2; the relay is M3.
- Example verifier for mediatore and mediatore-guest, with persisted "highest version accepted".
  **Done 2026-10-21** (ADR-0008): `sandboxpolicy_bundle::floor` (`accept`, `FileFloor`), keyed by
  namespace and name with the incarnation's `uid` ordered by `issuedAt`, and the
  `verify_and_record` example. **M1 is complete.**

## M2: production controller

- Leader election and more than one replica. **Done 2026-10-26** (ADR-0011): two replicas, a Lease
  in the controller's namespace, our own loop with a pure `decide`; the leader exits when it cannot
  renew, and releases on a clean shutdown; `e2e_leader` deletes the leader and checks the other
  takes over and publishes.
- Health endpoints, Prometheus metrics (relaxations by age and past expiry, lint failures, bundle
  age, fail-open counters that must be zero), Kubernetes Events. **Done 2026-10-23** (ADR-0010):
  one listener on 8080 serving `/healthz`, `/readyz` and `/metrics` and nothing else, ingress from
  the monitoring namespace only; gauges computed from the caches at scrape time; a fail-open guard
  before signing; Events on transitions, with `create`/`patch` on `events.k8s.io` Events added to
  the ClusterRole.
- OpenBao transit `Signer` (ADR-0004): Kubernetes auth bound to notaio's ServiceAccount, a sign-only
  OpenBao policy, one egress rule. Remove the development signer path from the default deployment.
  **Done 2026-10-23:** the signer (`crates/notaio/src/openbao.rs`, 2026-10-22) is the default in
  `deploy/controller/`, every e2e suite runs with it, and the development seed is an opt-in patch
  (`deploy/signer/development-patch.yaml`).
- Image build, signing and provenance. Pin the deployment by digest. **Done 2026-10-23**
  (ADR-0009): multi-arch distroless image from native-runner builds, keyless Cosign by digest,
  SBOM, build provenance; each release attaches `notaio-<version>.yaml` pinned by digest and
  signed. Grype scanning and VEX: **done 2026-10-29** (ADR-0012), with an SBOM that covers every
  Rust crate and VEX statements re-checked against the binary on every pull request.
- Pin the transit key version the controller signs with, so a rotation can be staged at every
  consumer before notaio starts using the new version. **Done 2026-10-30** (ADR-0004, amended):
  `NOTAIO_OPENBAO_KEY_VERSION`, sent with every sign request, a signature from any other version
  refused; `e2e_openbao` pins a version OpenBao lacks (refused) and the one it has (used).

## M3: integrate the consumers

Planned in [roadmap 00](https://github.com/firestoned/notaio/blob/main/.github/community/00-m3-integrate-the-consumers.md): six decisions first
(how consumers get the crates, bundle schema v3 for mediatore's egress model, where the policy is
named, how the guest gets the bundle and the keys, whether the gateway verifies, what a token
carries), then four phases.

**Phase 0, notaio's contract, is done: v0.3.0** (2026-10-31). D1 (ADR-0014: consumers pin a release
tag; the bundle crate's dependencies are kept small in CI) and D2 (ADR-0013: bundle v3 with
endpoints and rules per audience, API v1alpha2) are decided and built, and the conformance kit
says what every consumer must accept and refuse. **Phase 1 is done too,** in mediatore
(2026-11-02, its roadmap 09 and ADR-0026): it reads, verifies and floors every bundle and reports
every gap between its configuration and the bundle, enforcing nothing. D3 is decided for that
shadow phase.

**Phase 2 is built and switched off by default** (audited 2026-11-21). In mediatore, claims and
mints follow the verified policy bundle under `policy.audiences: enforce` (its ADR-0053), direct
egress reaches the gateway under `policy.egress: enforce` (its ADR-0030), and each audience's
definition comes from notaio's signed `SandboxAudience` bundle in `bundles` mode (its ADR-0055, on
notaio [ADR-0020](https://github.com/firestoned/notaio/blob/main/docs/adr/0020-sandbox-audience.md)).
All three are proven on kind against notaio v0.7.0-rc.2; none is the default, and no live cluster
enforces the first or the third yet. Still open: eligibility by `subjects.groups` (K7.2), the
guest verifying the bundle itself (phase 3, D4 undecided), and the policy version in the token
(D6). D5 is decided. Next: the live rollout of phase 2, then phase 3.

Running notaio for real, before any consumer reads it, is planned in
[roadmap 01](https://github.com/firestoned/notaio/blob/main/.github/community/01-run-notaio-for-real.md):
installed from the signed release on a long-lived test cluster, with Flux, a private policy
repository, GitOps-only admission, a read-only `e2e_smoke` suite, and a policy change proven from
pull request to verified bundle. **Stage 1 is done** (2026-10-31): a tightening went from pull request to
a verified bundle and a moved floor, a widening past the ceiling failed `L014`, and a sealed
OpenBao stopped signing without breaking the published bundle, recovering on unseal.

That recovery needed a person. [Roadmap 02](https://github.com/firestoned/notaio/blob/main/.github/community/02-unseal-the-signer.md)
made OpenBao unseal itself (the `static` seal, its key in a Secret); done 2026-11-01, a restarted
OpenBao signs again within seconds.

[Roadmap 03](https://github.com/firestoned/notaio/blob/main/.github/community/03-signed-policy-artifacts.md)
delivers the policy repository as signed OCI artifacts that Flux verifies before applying:
`policies` signed by CI after lint, `ceilings` signed by Security alone. It closes the free-plan
review gap where it matters, at the ceilings; notaio's bundle signature stays, since it covers what
notaio computes in the cluster.

- AgentSandbox (mediatore, since mediatore ADR-0008 took the claim from banlieue): names a policy,
  admission checks eligibility with it as the parameter, the claim records the policy version. No
  policy logic in banlieue or mediatore beyond verifying and enforcing the bundle.
- Mediatore: verify the bundle, evaluate at every mint, stamp the version into tokens, refuse stale
  versions.
- Mediatore-guest: render the jail, nftables and managed settings from the verified bundle.
- Gateway: allowlist from the same bundle.

## M4: tighten and extend

- Tightening latency (ADR-0002, decision 3): version floor pushed to mediatore, shorter lifetime.
  Done 2026-11-07 ([ADR-0018](https://github.com/firestoned/notaio/blob/main/docs/adr/0018-tightening-latency.md)):
  the watch already is the pushed floor; a 15-minute default lifetime, bounded and checked at
  startup, with alerts relative to it.
- Audience classification, so "Lab audiences only" becomes enforceable. Done 2026-11-07
  ([ADR-0017](https://github.com/firestoned/notaio/blob/main/docs/adr/0017-audience-classification.md)):
  a `dataScope` on each ceiling audience, Security's to set, and lint `L020`.
- K2.4 resource sizes once the model defines them. Proposed 2026-11-08
  ([ADR-0019](https://github.com/firestoned/notaio/blob/main/docs/adr/0019-resource-sizes.md)):
  sizes per step in the ceilings, `spec.resources`, lint `L030`, bundle schema v4 (one migration
  with ADR-0016's `sources`); waiting on the model's numbers. The schema half is
  [roadmap 05](https://github.com/firestoned/notaio/blob/main/.github/community/05-bundle-schema-v4.md),
  which leaves `resources` absent until the numbers come.
- Bundle schema v4 and eligibility by group (K7.2). Planned in
  [roadmap 05](https://github.com/firestoned/notaio/blob/main/.github/community/05-bundle-schema-v4.md):
  the policy's groups signed into the bundle
  ([ADR-0024](https://github.com/firestoned/notaio/blob/main/docs/adr/0024-subjects-in-the-signed-bundle.md)),
  with the include behind each grant of a composite, consumers first, over three releases.
- Cedar: compile a Cedar policy set into the bundle when the declarative form runs out.
- Audience definitions signed like policies, and teams' own credentials. Done 2026-11-20
  ([ADR-0020](https://github.com/firestoned/notaio/blob/main/docs/adr/0020-sandbox-audience.md)):
  `SandboxAudience`, platform and team audiences by namespace, its own signed bundle, lint `L022`
  to `L029`, opt-in with `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE`. mediatore's consumer side is its
  ADR-0055.
- A registry audience, marked by `role` on the definition. Done 2026-11-28
  ([ADR-0022](https://github.com/firestoned/notaio/blob/main/docs/adr/0022-a-registry-audience-marked-by-role.md)):
  `role: api | registry`, lint `L037`, bundle schema `audience-bundle/v2` for a registry (an API
  audience stays `v1`), conformance vectors. Open, in mediatore: its pin moves, it reads `role`,
  and its R-63 closes (its ADR-0063 and ADR-0055).
- An audience's CA pinned by a signed digest. Done 2026-12-01
  ([ADR-0027](https://github.com/firestoned/notaio/blob/main/docs/adr/0027-a-signed-digest-for-the-ca-reference.md)):
  `spec.caSha256` over the exact bytes of the ConfigMap's key, signed beside the content as the
  payload's `caSha256` (no new schema, backward and forward compatible), lint `L038`, a new version
  on every change of digest, conformance vectors. Open, in mediatore: the broker serves the CA only
  when its bytes match (its ADR-0084).
- A signed mark that skips tripwire body checks on an audience. Done 2026-12-03
  ([ADR-0029](https://github.com/firestoned/notaio/blob/main/docs/adr/0029-a-signed-mark-that-skips-tripwire-body-checks.md),
  issue #141): `spec.traps.body: match | skip`, signed beside the content as the payload's `traps`
  (no new schema), approved per audience by the ceiling (`L014`), refused on a registry (`L039`),
  a new version on every change of mark, conformance vectors. Open, in mediatore: read the mark
  into `Tripwires::body_skip` and lift the refusal of `enforce` under bundles (its ADR-0069).
- The deployment's trap catalogue as a kind of its own. Done 2026-12-04
  ([ADR-0033](https://github.com/firestoned/notaio/blob/main/docs/adr/0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md)):
  `SandboxTrapCatalogue`, the consumer's `TrapCatalogue` field for field, lint `L040` to `L042`,
  bundle schema `trap-catalogue-bundle/v1` under its own payload type, published as the Secret
  `<name>-traps` in notaio's own namespace (`NOTAIO_TRAP_CATALOGUE`,
  `deploy/trap-catalogue/notaio-traps.yaml`), the floor `traps/<name>`. Proven on kind (`e2e_traps`, `e2e_rbac`). Open: in mediatore, its pin moves and `tripwires.catalogue.source: bundle`
  is built (its ADR-0080).
- Post-quantum cryptography. Opened 2026-12-03 in
  [roadmap 06](https://github.com/firestoned/notaio/blob/main/.github/community/06-post-quantum-cryptography.md):
  bundles signed Ed25519 and ML-DSA-65 with consumers requiring both, `X25519MLKEM768` on every TLS
  connection notaio opens, and the Sigstore, Flux and server-side pieces tracked upstream.
  Done here: hybrid signatures the default since v0.13.0, post-quantum TLS required by default,
  downgrade vectors for every signed artifact. Open: each consumer's move to `Hybrid`, and
  upstream, surveyed 2026-12-05 (roadmap 06, section 8).
- Policies composed of others, signed as one bundle. In progress in
  [roadmap 04](https://github.com/firestoned/notaio/blob/main/.github/community/04-composed-policies.md):
  `spec.includes`, the composite under its own ceiling, so a sandbox that needs several
  policies' grants still names one policy and reads one bundle.
- Knob dashboard over `KnobGrant`. Done 2026-11-07: a Grafana dashboard in `deploy/monitoring/`
  (health, policies, bundles, and every active grant by expiry and age), in
  [Observe notaio](https://firestoned.github.io/notaio/guides/observability/#dashboard).

## M5: public edition

A separate, status-labelled edition of the docs (implemented, planned, proposed), a SECURITY.md, and
a licence review. Confirm employer sign-off first.

Done: `SECURITY.md` (private vulnerability reporting), a MkDocs site (`make docs`, published to
GitHub Pages from `main`) that pulls in the canonical docs, and the Apache-2.0 `LICENSE` with SPDX
headers on every source file, checked in CI, and a status on every page (2026-11-06): each is
marked Implemented, Partly implemented or Planned in the navigation, and the partly implemented
ones open with what is built and what is not (the consumers' enforcement, roadmap 00 phases 2 to
4). Still open: employer sign-off.
