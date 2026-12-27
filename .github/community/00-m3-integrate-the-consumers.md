# Roadmap 00: M3, integrate the consumers

- **Status:** In progress, audited 2026-11-21 against the mediatore tree. Phases 0 and 1 are
  complete. Phase 2 is built in mediatore behind switches that default to shadow, and proven on
  kind, but no live cluster enforces it yet, and eligibility by group is not built. Phase 3 has not
  started: D4 is undecided and the guest verifies nothing. Phase 4 follows the bundle when phase
  2's switches are on. D6 is open. Since this plan was written the audience's definition moved
  into a signed bundle of its own (notaio [ADR-0020](../../docs/adr/0020-sandbox-audience.md),
  v0.7.0; mediatore ADR-0055), which phase 2 now also builds on.
- **Milestone:** M3 in [`ROADMAPS.md`](../../ROADMAPS.md)
- **Related:** ADR-0002 (the bundle contract), ADR-0003 (distribution), ADR-0004 (signing keys),
  ADR-0008 (the consumer's version floor); mediatore ADR-0008 (AgentSandbox), ADR-0024 (Landlock),
  ADR-0025 (the egress proxy) and its roadmap 07; banlieue ADR-0109 (sandbox network and egress)

## 1. Goal

Today the broker's configuration is the policy. notaio publishes a signed bundle beside it that
nobody reads (mediatore `docs/guides/research-agent-walkthrough.md`, section 5). M3 moves the
authority into the bundle: mediatore verifies it at every mint and enforces it, the guest verifies
it again and renders the jail from it, and the gateway's allowlist comes from it. Nothing a
consumer does may be looser than the bundle it verified.

## 2. Where things stand

Facts as of 2026-10-30, from the mediatore and banlieue trees.

| Area | Today | File |
| --- | --- | --- |
| Policy source | the broker's `audiences[]` config: per audience a backend, `max_ttl`, `egress` endpoints and `rules` | mediatore `crates/mediatore/src/config.rs` |
| Claim | `AgentSandboxSpec { subject, pool_ref, ttl_seconds, audiences, workload }`; no policy field | mediatore `crates/mediatore-claims/src/sandbox.rs` |
| Claim record | no policy or version field | mediatore `crates/mediatore-store/src/lib.rs` |
| Egress | `Route { audience, endpoint, rules }`, `EndpointRule { method, path }` with `*`/`**` segment globs; every endpoint belongs to one audience; no host wildcards | mediatore `crates/mediatore-proto/src/lib.rs` |
| Guest input | `GET /v1/me` over SPIFFE mTLS only; renders nftables, the egress proxy routes, nsjail and Landlock from it | mediatore `crates/mediatore-guest/src/guest.rs` |
| Signatures | none verified anywhere; image layers by digest only | |
| Tokens | ES256; `iss sub aud exp iat nbf jti act claim_uid upstream_iss groups`; no policy version, scopes or access | mediatore `crates/mediatore-sts/src/lib.rs` |
| TTL | per-audience `max_ttl` is collapsed to the maximum across audiences when the STS is built | mediatore `crates/mediatore/src/main.rs` |
| Group eligibility | one `required_group` per issuer; no admission by group anywhere | mediatore `crates/mediatore-entra/src/lib.rs` |
| Kubernetes | kube 4, k8s-openapi 0.28; watches AgentSandbox; reads no ConfigMaps; no RBAC for them | mediatore `deploy/base/rbac.yaml` |
| Dependencies | edition 2024, MSRV 1.96; `unknown-git = "deny"`, git allowed only for banlieue; `ring` and `openssl-sys` banned; no `ed25519-dalek` yet; sha2 0.11, base64 0.23, serde_json 1 match notaio's | mediatore `deny.toml`, `Cargo.toml` |
| banlieue claims | `VirtualMachineClaimSpec { pool_ref, subject, ttl_seconds }`; no policy; the AgentSandbox CRD moved to mediatore | banlieue `crates/banlieue-api/src/banlieue/virtualmachineclaim.rs`, ADR-0055 |

Two things in the existing plans are out of date and are corrected here:

- **"Banlieue: claims name a policy and profile"** (ROADMAPS M3). The claim a person makes is
  mediatore's `AgentSandbox` now; banlieue's `VirtualMachineClaim` is made by the broker. The policy
  is named on the `AgentSandbox`.
- **"Whether the gateway also verifies the notaio bundle itself is open in mediatore ADR-0023"**
  (banlieue ADR-0109). mediatore's ADR-0023 is the Kairos VM image; the gateway ADR it means
  (`0023-egress-gateway-envoy-with-spiffe-identity`) is not in the mediatore tree, and its number is
  taken. The question has no home yet.

## 3. Decisions needed first

Each is an ADR in the repository that owns it. Nothing in section 4 starts before D1 to D3.

**D1. How consumers get the crates** (notaio). The workspace is `publish = false`. *Decided:*
[ADR-0014](../../docs/adr/0014-consumer-distribution.md), as recommended below.

- *Recommended:* a git dependency pinned to a release tag,
  `sandboxpolicy-bundle = { git = "https://github.com/firestoned/notaio", tag = "v0.3.0" }`, with
  notaio added to mediatore's `allow-git`. Releases are already signed and attested; a tag is the
  unit consumers pin.
- *Alternative:* publish `sandboxpolicy-types` and `sandboxpolicy-bundle` to crates.io. Better for
  third parties, but a public API commitment before 1.0.
- Either way, `sandboxpolicy-types` puts `schemars` behind a feature, so the guest, which runs as
  root in every VM, does not compile the CRD schema machinery.

**D2. The egress model in the bundle** (notaio, schema v3, amends ADR-0002). *Decided:*
[ADR-0013](../../docs/adr/0013-bundle-v3-routes-and-v1alpha2.md), as recommended below, with the
API moving to v1alpha2. The bundle's
`audiences[]` carry no endpoints, and its `egress[]` is direct, with `methods[] x paths[]`.
mediatore's proxy has no direct egress: every endpoint belongs to an audience, and rules are
`(method, path-glob)` pairs. Options:

- *Recommended:* bundle v3 gives each audience its `endpoints[]` and `rules[]` in mediatore's
  shape (exact `host:port`, `{ method, path }` with `*` one segment and `**` any), and keeps a
  separate, normally empty, `egress[]` for direct hosts a knob step allows. Lint checks rules the
  same way the broker does (method `*` or letters, path starting `/`), and an endpoint in two
  audiences is refused, as the broker refuses it.
- *Alternative:* keep v2 and let mediatore translate. Rejected in advance: two renderings of one
  policy is what M3 removes.

The ExposureCeiling gains endpoints per audience to match (an L014 extension).

**D3. Where the policy is named, and who may use it** (mediatore, amends its ADR-0008).

- `AgentSandbox.spec.policyRef`, immutable like the rest of the spec, resolved in the claim's
  namespace; the claim record keeps the policy's uid and the bundle version it was admitted at.
- Eligibility (K7.2): a ValidatingAdmissionPolicy on `AgentSandbox` with the named `SandboxPolicy`
  as its parameter, admitting the request only if the requester is in `spec.subjects.groups`. It
  replaces nothing yet; the issuer's `required_group` stays as an outer gate.

**D4. How the guest gets the bundle and the keys** (mediatore).

- The bundle rides `GET /v1/me` unchanged, as ADR-0003 already says: the broker relays the exact
  envelope it verified.
- The trusted public keys must not come from the broker: a broker that could choose the keys
  could choose the policy. They come in the VM image (the Kairos derivative of mediatore ADR-0023),
  or through banlieue's `guestinfo` at boot. Recommended: in the image, so a key rotation is an
  image release, which is already signed.

**D5. Whether the gateway verifies the bundle** (mediatore; the ADR banlieue ADR-0109 points to,
which needs writing). *Decided 2026-11-02, as recommended, in mediatore ADR-0028:* no. The gateway authorizes on the broker's per-claim answer,
and the broker is the verifier. A gateway that verified too would need the keys, the floor and
the policy namespace, for no gain over mTLS to a broker that already did it.

**D6. What a token carries** (mediatore). A `policy` claim with namespace, name, uid and bundle
version, so a resource server or an audit can tell which policy a token was minted under; and
whether `access` and `scopes` from the bundle become token claims (`scp`), which the walkthrough
lists as not expressed today.

## 4. Work, in order

Each phase is shippable and leaves the system no looser than before.

### Phase 0: notaio, the contract consumers build on

- [x] D1 decided ([ADR-0014](../../docs/adr/0014-consumer-distribution.md)): a git dependency on
      a release tag; `schemars` behind a `schema` feature; `make bundle-deps-check` in CI.
- [x] D2 decided ([ADR-0013](../../docs/adr/0013-bundle-v3-routes-and-v1alpha2.md)): bundle
      schema v3 with endpoints and rules per audience and direct egress as `{ endpoint, rules }`,
      lint `L017` and `L018`, the ExposureCeiling extended, the API at v1alpha2.
- [x] Conformance vectors: 14 signed bundles in `crates/sandboxpolicy-bundle/conformance/`, each
      with its verdict, generated deterministically (`make conformance`), checked in CI
      (`make conformance-check`) and run through notaio's own `accept`; exposed as
      `sandboxpolicy_bundle::conformance` and listed in the reference.
- [x] A JSON Schema for the v3 payload, generated from the types (`bundle-v3.schema.json`).
- [x] The schemas carry the verifier's strictness, not only the shape serde reads, and the kit
      has an envelope schema (`envelope.schema.json`) with the bounds of ADR-0044, so a consumer
      in another language refuses what notaio refuses before it verifies; bound and canonical
      form vectors on both sides of each bound (2026-12-27,
      [ADR-0058](../../docs/adr/0058-the-conformance-schemas-carry-the-verifiers-bounds.md)).
- [x] A release, v0.3.0, which is what consumers pin (2026-10-31): signed, attested and scanned
      like every release, its CRDs at v1alpha2 only, and its conformance vectors identical to what
      the generator produces.

### Phase 1: mediatore reads and verifies, in shadow

Tracked in detail by mediatore's roadmap 09, built on its ADR-0026.

- [x] A Role per policy namespace for `get`, `list` and `watch` on ConfigMaps labelled
      `app.kubernetes.io/managed-by=notaio`. Done in mediatore's `deploy/`.
- [x] Watch the bundle ConfigMaps, verify each with `verify_bundle`, keep a floor (a `VersionFloor`
      over `mediatore-store`, so it survives restarts with the claims). Done 2026-11-02, with one
      change of shape: the floor rule became a pure function, `next_floor` (v0.3.3, ADR-0008
      amended), because the store is async; mediatore pins v0.3.3, keeps the floor in a
      `policy_floors` table moved by a compare and set, verifies through `admit` in its
      `mediatore-policy` crate (all 14 conformance vectors pass through it), reads its trusted
      keys from its own configuration, and watches the bundles with a reflector on every replica.
- [x] Compare each claim's broker configuration with its bundle and log and count every place the
      broker would allow more. Enforce nothing yet: this phase finds the gaps safely. Done
      2026-11-02: the gaps `P001` to `P011` (ADR-0026), each a log line and a `PolicyConformant`
      condition on the `AgentSandbox`, since the broker has no metrics endpoint;
      `AgentSandbox.spec.policyRef` names the policy (optional in this phase); proven live by
      mediatore's `make kind-e2e-policy`, with notaio installed from its release.

### Phase 2: mediatore enforces the bundle

Built behind two switches in the broker's configuration, both `shadow` by default:
`policy.audiences` (claims and mints follow the policy bundle; mediatore ADR-0053, 2026-11-19) and
`policy.egress` (direct egress at the gateway; mediatore ADR-0030). A third,
`policy.audience_definitions.mode: bundles`, takes each audience's definition from notaio's signed
`SandboxAudience` bundle and no longer from the broker's file (mediatore ADR-0055, 2026-11-20).

- [ ] D3: `AgentSandbox.spec.policyRef`, and the eligibility admission policy. *Partly.*
      `policyRef` is required under `policy.audiences: enforce` (the API answers
      `policy_required`, the reconciler fails the sandbox), and optional otherwise. Which policies
      a namespace may name is decided and built (mediatore ADR-0054). Eligibility by
      `spec.subjects.groups` (K7.2) is not built and has no ADR: who may claim is still the
      broker's own namespace-to-groups mapping.
- [ ] At claim: the policy's audiences are the ceiling for the claim's; the lease is the ceiling
      for `ttl_seconds`; a claim under a policy with no valid bundle is refused. *Built, not
      live.* Under `enforce` a claim is admitted only if its policy resolves, the bundle is
      verified and unexpired, every audience is a grant and `ttl_seconds` is within the lease;
      proven by mediatore's `make kind-e2e-policy` (2026-11-19, and on notaio v0.7.0-rc.2 on
      2026-11-21). No live cluster runs `policy.audiences: enforce` yet.
- [ ] At every mint: the audience is in the verified bundle, the TTL is the bundle's (which also
      fixes the collapsed per-audience `max_ttl`), and the token carries the policy version (D6).
      A bundle that expired since the claim refuses the mint. A bundle superseded since the claim
      is followed only while the running sandbox is still inside the new version: the claim would
      be admitted under it, and nothing the sandbox was rendered with is wider than it allows
      (with phase 3, its knobs and tools too). Otherwise the mint is refused and the sandbox is
      claimed again (decided 2026-11-21, replacing both "always refuse" and "always follow").
      *Partly.* Under `enforce` every mint, `/v1/me` and gateway answer reads the current bundle
      of the claim's policy: the audience must be granted there, the lifetime is the smallest of
      the grant's, the audience's and its definition's, and an expired, missing or unverified
      bundle drops the claim's audiences. A newer version is followed today without the "still
      inside" check; mediatore builds it, shadow first. The token does not carry the policy
      version (D6, open).
- [x] The broker config's `egress` and `rules` are removed, or kept only as a ceiling the bundle
      must fit inside. Done as a ceiling (2026-11-19): under `enforce` the effective grant is the
      bundle's, inside the audience's own endpoints and rules. In `bundles` mode that ceiling is
      the signed `SandboxAudience` bundle, proven on kind with notaio v0.7.0-rc.1 and rc.2
      (a team's Secret served and rotated through a real Envoy); the move from `shadow` to
      `bundles` on a live cluster is open.
- [ ] *First slice (mediatore ADR-0030, roadmap 11):* the verified bundle's direct `egress[]`
      joins a claim's gateway allowlist, behind `policy.egress`; entries the gateway cannot
      enforce exactly (method and path `rules`, wildcard hosts) are not served, which notaio's
      `L019` warns about. *Proven through the real gateway on kind (2026-11-08)*: under `shadow`
      the entry is refused and logged, under `enforce` it opens, an entry with rules is never
      served. `enforce` is on in one test environment since 2026-11-08, where no policy names
      direct egress yet, so none has been served live. The rollout beyond it is open.

### Phase 3: the guest verifies and renders

Not started (re-audited 2026-12-27).

- [ ] D4: `GET /v1/me` carries the envelope; the trusted keys ship in the VM image. Undecided:
      there is no mediatore ADR, `/v1/me` carries rendered routes and no envelope, and no key is
      in the image.
- [ ] The guest verifies the envelope and keeps its own floor before rendering anything; a bundle
      it refuses means no workload starts. The guest does not link `sandboxpolicy-bundle`.
- [ ] nftables, the proxy routes and Landlock are rendered from the bundle's v3 egress model, one
      rendering for both layers, as mediatore roadmap 07 asks. Today they are rendered from the
      broker's answer, which under `enforce` is computed from the verified bundle, but which the
      guest takes on trust.

**Until then** (audited 2026-12-27 against the mediatore tree): `mediatore-guest` does not depend
on `sandboxpolicy-bundle`, `GET /v1/me` carries routes and no envelope, and the guest checks no
signature, floor, expiry or bound of its own before it renders nftables, the proxy routes, nsjail
and Landlock. What runs in the sandbox is what the broker's answer says; the broker and the
SPIFFE mTLS channel to it are trusted for it. `docs/threat-model-mapping.md` ("Enforcement of
egress, tools, leases, budgets, jail and guard settings") and the consumer guide say the same.

**What the guest needs from `sandboxpolicy-bundle`** (measured 2026-12-27 at v0.15.1):

- **std, not `no_std`.** The guest is a std Linux binary on tokio, so `no_std` buys nothing. The
  crate needs std: `jiff` with `std`, `serde_json`, and `FileFloor` on `std::fs`. No change to the
  crate is needed for the guest to link it.
- **Default features only.** `schema` (schemars) is off by default and must stay off in the guest.
  `make bundle-deps-check` keeps kube, k8s-openapi, schemars, async, networking and TLS out of the
  crate's normal dependencies (ADR-0014).
- **Dependencies:** 43 crates in the normal graph, proc macros and the crate itself included, all pure Rust, no C build, no `ring` and no
  `aws-lc-rs`: `base64`, `ed25519-dalek` (with `curve25519-dalek`), `ml-dsa` (with its SHA-3 and
  lattice crates), `jiff`, `serde`, `serde_json`, `sha2`, `thiserror` and `sandboxpolicy-types`.
  The guest already has `serde`, `serde_json`, `sha2`, `base64` and `jiff` at the same majors; the
  new ones are the two signature stacks, `thiserror` and `sandboxpolicy-types`.
- **Size:** the crate's own `verify_and_record` example, which verifies an envelope and records a
  floor, is 1.2 MB stripped in release on linux/amd64, against 0.3 MB for an empty std binary:
  about 0.9 MB added, before what the guest already links is shared.
- **What it calls:** `Envelope::from_json` on the relayed bytes, which bounds the JSON before
  parsing it (ADR-0044), then `floor::accept_with` with the keys from the image, the default
  `Hybrid` requirement and `VerifyOptions::with_max_lifetime` set to the controller's lifetime
  (ADR-0053). A refusal starts no workload. The floor lives on the guest's own storage, and the
  guest is its only writer.
- **Conformance:** the guest runs `conformance::run`, `run_audience` and `run_hybrid` in its CI,
  as mediatore does; the kit's JSON Schemas carry the verifier's bounds for anything not written in
  Rust (ADR-0058).

### Phase 4: the gateway

- [x] D5 recorded in mediatore. Done 2026-11-02: mediatore ADR-0028, the egress gateway (Envoy,
      SPIFFE identity) authorizing each connection on the broker's per-claim answer; built as
      mediatore's roadmap 10.
- [ ] The gateway's per-claim allowlist, answered by the broker, comes from the verified bundle.
      *Built, behind the switches.* With `policy.audiences: enforce` the audience endpoints and
      the credential routes come from the verified policy bundle's grant inside the audience's
      definition, and with `bundles` mode that definition is a verified bundle too; direct egress
      comes from the bundle under `policy.egress: enforce`. Proven on kind; neither switch is the
      default, so this closes with phase 2's rollout.

### What is left, in order

1. Run `policy.audiences: enforce` and `bundles` mode on a live cluster (the shadow comparison
   first, as phase 1 did), then make them the default.
2. Decide eligibility by `subjects.groups` (K7.2) in mediatore, and build it.
3. Decide D4 and build phase 3: the guest verifies the relayed envelope with keys from its image.
4. Decide D6: the policy and its version in the token.

## 5. Done when

The research-agent walkthrough's section 5 table can be rewritten with every row's "Under M3"
column moved to "Enforced today", and its sentence "mediatore does not read, verify or relay the
bundle yet" removed. On a cluster: change a policy through GitOps, and the next mint, the next guest
render and the gateway follow it, with a downgraded or forged bundle refused at each.

## 6. Risks

- **A schema change while consumers adopt.** Phase 0 settles v3 before any consumer pins, which is
  why D2 is first.
- **Shadow mode finds the broker allows more than the policies say.** That is its purpose: tighten
  the policies or the broker before phase 2 enforces, not after.
- **Key distribution in the image** couples a key rotation to an image release. The key-version pin
  (ADR-0004, amended) lets a rotation be staged around that release.
