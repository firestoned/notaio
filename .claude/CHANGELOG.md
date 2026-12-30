# Changelog

Newest first. Every entry carries `**Author:**` (`update-changelog` skill).

## [2026-12-29 21:00] - Release v0.18.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.18.0 (`Cargo.toml`, `Cargo.lock`); the consume-a-bundle guide pins v0.18.0
  and says a pin on v0.17.0 moves with no code change.
- `docs/src/guides/install.md`: an upgrade-table row (v0.13.0 to v0.17.0 go straight to v0.18.0),
  and the "Upgrading to v0.18.0" warning says which earlier notes still apply.

### Why
A minor release, not v0.17.1: #211 makes a ceiling with no `profiles` approve none (L046, ADR-0048
amended), which v0.17.0 let publish with a warning. It also carries the watch on published bundles
(ADR-0060) and the fuzz targets in CI (ADR-0046), and the link checker's lockfile (#210).

Consumers: `sandboxpolicy-bundle` and `sandboxpolicy-types`, the conformance vectors included, are
v0.17.0's apart from the version number. mediatore pins v0.17.0 and needs no change. No
`Derived from` copy exists to check against RustSec (ADR-0035).

VEX review (`.claude/rules/vex-review.md`, release prep): the base tag
`gcr.io/distroless/cc-debian13:nonroot` still resolves to
`sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`, the digest on the
`FROM` line. The Build run on `main` at 2b13b12 (2026-12-30 UTC) reviewed the image it pushed,
`sha256:27552f5ea44fcb6630f5cbd0c12d79ea753067dc23809fd53b8de0745f40ac9a`: 5 statements, 0 stale,
0 covering a finding that has a fix, and the fixable High and Critical gate passed. Nothing bumped,
removed or added.

### Tests
On the build host: the full gate (`lint`, `test`, `manifests-check`, `docs-reference-check`,
`bundle-deps-check`, `conformance-check`, `air-check`, `toolchain-pinned-check`,
`workflow-gates-check`, `fuzz-seeds-test`, `license-check`) and `release-tests`: 820 tests passed,
none failed. On the workstation: the docs build (strict); gitleaks clean. Every workflow on `main`
at 2b13b12 passed, e2e included.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): L046, as above; no schema change.
- [x] Requires cluster rollout (CRDs, profiles or controller): list `profiles` on every ceiling
  before the controller moves; apply the `notaio-bundles` Role in each policy namespace.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-29 16:30] - A ceiling must name its profiles; published bundles are watched; fuzzing runs in CI

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-core/src/lint.rs`, `crates/notaio/src/guard.rs`: a ceiling with no
  `profiles` approves none, for every profile and not only a `LabOnly` one (L046, ADR-0048
  amended). `lint_ceiling_profile` loses its `scope` parameter. The CRD field stays optional, so an
  old ceiling is still read, and refused with a finding that says what to add.
- `crates/notaio/src/bundle_watch.rs` (new), `reconcile.rs`, `audience.rs`, `main.rs`: one
  metadata-only watch per policy namespace on the bundle ConfigMaps notaio labels, so a deleted or
  edited one is written again within seconds (ADR-0060, new; ADR-0051 amended). At most one wake per
  object every ten seconds. The one-minute check stays, and is all there is where the watch is
  refused and for the trap catalogue's Secret.
- `deploy/policy-namespace/notaio-bundles.yaml`: the per-namespace Role gains `list` and `watch` on
  ConfigMaps. The ClusterRole is unchanged.
- `.github/workflows/fuzz.yaml` (new), `scripts/fuzz_seeds.py` (new), `Makefile` (`fuzz-install`,
  `fuzz-seeds`, `fuzz-seeds-test`, `fuzz-smoke`): the four fuzz targets run in CI from generated
  seeds, a minute each on a pull request and ten minutes each every night, on a pinned nightly
  compiler and cargo-fuzz (ADR-0046 decision 8 amended). Not a required check.
- `docs/threat-model-mapping.md`: full pass against ADR-0060. The T5.4, metrics and "notaio's own
  record" rows changed; every other row walked and unchanged. `docs/air/mapping.yaml`: `L046`.

### Why
An unset `profiles` left the choice of profile to the policy author, which is Security's decision
(T8.2). A deleted bundle was an outage of up to a minute at every consumer that looked it up. The
fuzz targets existed and ran only when someone remembered to.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): a ceiling with no `profiles` stops
  its policy from publishing, and the last bundle expires. Before upgrading, list the approved
  profiles on every ExposureCeiling (raising its serial, and signing it where delivery is signed).
  `lint_ceiling_profile` changed signature.
- [x] Requires cluster rollout (CRDs, profiles or controller): apply the new
  `notaio-bundles` Role in each policy namespace. Until then a republish takes up to a minute, and
  the controller logs the refused watch once.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-27 17:00] - The link checker's lockfile takes the fixed undici, domutils, brace-expansion, glob and minimatch

**Author:** Erick Bourgeois

### Changed
- `.github/tools/linkinator/package-lock.json`: `npm audit fix` moves undici, domutils and
  brace-expansion to their fixed versions, within the ranges linkinator 8.1.0 asks for.
- `.github/tools/linkinator/package.json`: an `overrides` entry, `glob` `^14.0.6`. linkinator
  8.1.0 (the latest) asks for glob `^13`, and every glob 13 is in the advisory's range, as is the
  minimatch 10 it brings; glob 14.0.9 brings minimatch 11.0.28. Remove the override once a
  linkinator release asks for glob 14.

### Why
21 Dependabot alerts (8 high, 13 moderate), all in this lockfile, some open since 2026-11-21. The
tool runs only in the Documentation workflow and `make docs-linkcheck`, over the built site; none
of it reaches the controller, its image or the bundle crate.

### Tests
`npm audit`: 0 vulnerabilities. `make docs-linkcheck` after a strict build: 164 links, none
broken; with a broken link added to the built site it fails and names it.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only
- [x] CI tooling only

## [2026-12-27 16:30] - v0.17.0 upgrade note: v0.16.0 did ship

**Author:** Erick Bourgeois

### Changed
- `docs/src/guides/install.md`, "Upgrading to v0.17.0": no longer says v0.16.0 published no image
  or assets. Its steps are what changed since v0.16.0; from v0.15.x or earlier, v0.16.0's note
  applies first. The v0.17.0 GitHub release notes were corrected the same way.

### Why
v0.16.0's first build was cancelled, but a later run of its release build (2026-12-27 18:36 UTC)
published its image and 13 assets. The v0.17.0 release entry below said otherwise; v0.17.0 is
still a minor release for the breaking changes it lists.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-27 15:00] - Release v0.17.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.17.0 (`Cargo.toml`, `Cargo.lock`); the consume-a-bundle guide pins v0.17.0
  and gains "Floor content and API changes in v0.17.0".
- `docs/src/guides/install.md`: an upgrade-table row (v0.13.0 to v0.16.0 go straight to v0.17.0)
  and an "Upgrading to v0.17.0" warning: v0.16.0 shipped no image or assets, so its steps still
  apply; approval references are links (L048, #203) and `NOTAIO_APPROVAL_REFERENCE_PREFIXES`;
  bundle versions follow the clock (#202); the admission manifest's token and applier policies
  after the controller, with the kubelet identity they need (#205); the consumer changes.

### Why
A minor release, not v0.16.1: since the v0.16.0 tag, #202 (ADR-0054, ADR-0055) gives `FloorEntry`
a public field and `BundleError` a variant, and #203 (ADR-0056, L048) refuses approval references
that v0.16.0 accepted. The v0.16.0 tag exists and the consumer guide pinned it, so a patch could
break a git pin. v0.16.0's build was cancelled and published nothing, so v0.17.0 is the first
release to carry ADR-0037 to ADR-0059 (#184 to #207). ADR-0036 is Proposed and has no code. No
signed byte changes: `SCHEMA`, the payload types and the canonical form are v0.16.0's; the
conformance schemas gain the verifier's bounds (#204, ADR-0058) and `envelope.schema.json`.

mediatore: its `main` (629182c) pins v0.15.0. Built with `sandboxpolicy-bundle` and
`sandboxpolicy-types` pointed at this tree, `cargo check --workspace --tests` stops at one site:
the `FloorEntry` literal in `mediatore-policy/src/lib.rs` needs `content_digest`. Nothing matches
`BundleError` exhaustively there. That change goes with mediatore adopting the floor digest. No `Derived from` copy exists to check against RustSec
(ADR-0035).

VEX review (`.claude/rules/vex-review.md`, release prep): the base tag
`gcr.io/distroless/cc-debian13:nonroot` still resolves to
`sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`, the digest on the
`FROM` line. The Build run on `main` at c9e845b (2026-12-27) reviewed the image it pushed: 5
statements, 0 stale, 0 covering a finding that has a fix, and the fixable High and Critical gate
passed. Nothing bumped, removed or added.

### Tests
On the build host: the full gate (`lint`, `test`, `manifests-check`, `docs-reference-check`,
`bundle-deps-check`, `conformance-check`, `air-check`, `toolchain-pinned-check`,
`workflow-gates-check`) and `release-tests`, 42 test runs, none failed. On the workstation:
`make license-check` (163 files) and the docs build (strict); gitleaks clean.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): the bundle crate's public API and
  L048, as above; no bundle schema change.
- [x] Requires cluster rollout (CRDs, profiles or controller): v0.16.0's steps, then the admission
  manifest after the controller.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-27 14:00] - The image says its release in its version label (ADR-0046)

**Author:** Erick Bourgeois

### Fixed
- `.github/workflows/build.yaml`: the image's `org.opencontainers.image.version` label is set to the
  release's tag (`v1.2.3`), or to the build's version off a release. Since ADR-0046 the image is
  pushed under `sha-<commit>` only, and docker/metadata-action takes the label from that tag and
  overrides the Dockerfile's, so the v0.16.0 image said `sha-5ce80e3`.

### Added
- `make image-version-check IMAGE=... VERSION=...`: reads the label of every platform back from the
  registry. The Build workflow runs it on each image it pushes, before the image is attested,
  scanned, signed or tagged, so a wrong label stops a release.
- `scripts/test_image_version_check.sh` and `make image-version-check-test`, in `release-tests` and
  as a Build step: a build tag, one platform that differs, a missing label and a missing image are
  each refused.

### Tests
`make release-tests`, `workflow-gates-check`, `workflow-gates-test`, `license-check`. Against the
published images, `image-version-check` accepts v0.15.1 and refuses v0.16.0.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Build and release only

## [2026-12-27 14:00] - Tokens for notaio only to its Pods; impersonated appliers guarded (ADR-0059)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md`
  (Accepted), with its stub, index row and nav entry. Amends ADR-0041 decisions 5 and 7.
- `deploy/admission/notaio-service-account.yaml`: a third policy, `notaio-tokens-only-for-its-pods`.
  `create` on `serviceaccounts/token` for ServiceAccount `notaio` is admitted only from a node
  (`system:node:*` in group `system:nodes`) with the token bound to a Pod named `notaio-*`; the
  Node authorizer and NodeRestriction make that a Pod of the Deployment on that node. A Secret of
  type `kubernetes.io/service-account-token` for `notaio` is refused.
- `deploy/admission/gitops-appliers.yaml`: `sandbox-gitops-appliers-only-impersonated`,
  cluster-wide, refuses a Pod running as an applier ServiceAccount, a TokenRequest for one and a
  token Secret for one, from every requester. Flux's kustomize-controller acts as an applier by
  impersonation only (fluxcd/pkg `runtime/client/impersonator.go`), so it needs none of these.
- `make admission-manifest` renders the appliers list from `ADMISSION_GITOPS_USERS` and
  `ADMISSION_CEILINGS_USERS`: every ServiceAccount username, less `ADMISSION_GITOPS_CONTROLLERS`
  (new; default Flux's `kustomize-controller` and Argo CD's `argocd-application-controller`, the
  reconcilers that act as themselves). The shipped file and the release asset hold an empty list.
- `e2e_admission`: `a_token_for_notaio_is_issued_only_to_the_kubelet_for_its_pods` (cluster-admin's
  TokenRequest, bound or not, and token Secret refused; a node's request bound to a running notaio
  Pod issued; another ServiceAccount unaffected) and `a_pod_or_a_token_as_an_impersonated_applier_is_denied`;
  the replaced-Pod test now waits for the replacement to be ready.

### Changed
- `notaio-<version>-admission.yaml` is three files, six policies and six bindings; its header
  names the two new policies. `scripts/check_release_manifest.py` requires both and the resources
  each matches; `make release-manifest-test` refuses an asset without the token policy, without
  the appliers policy, or matching no token Secrets. `make admission-manifest-test` covers the
  appliers render, the reconciler exemption and a bad `ADMISSION_GITOPS_CONTROLLERS`.
- `make kind-deploy` renders two test applier ServiceAccounts (`notaio-e2e-appliers/policies` and
  `/ceilings`) into the lists.
- `dev/openbao/check.sh` takes notaio's token as the node of a running notaio Pod, bound to that
  Pod (the image is distroless, so the projected file cannot be read with `kubectl exec`, and an
  ephemeral container is refused), pipes it into the probe's Secret instead of passing it as an
  argument, and where the token policy is installed proves the caller's own TokenRequest for
  notaio is refused. With no notaio Pod it falls back to the TokenRequest API, and says why when
  the policy refuses that.
- Docs: `docs/architecture.md`, `docs/threat-model-mapping.md` (full pass, stamp to ADR-0059; the
  T8.2 signing key row, the signed-delivery row and "An admission policy that is installed but
  admits more" changed), the install guide, the OpenBao signer guide (who can request signatures),
  the signed-delivery guide (the appliers policy and who may impersonate the appliers),
  `docs/src/security/index.md`, the headers of `deploy/admission/`.
- Merged with ADR-0057, whose list of permissions that reach notaio named `create` on
  `serviceaccounts/token`: ADR-0059 amends its decisions 1, 2 and 4, and every place that states
  the list (ADR-0004, ADR-0015, `SECURITY.md`, `docs/architecture.md`, the mapping, the signer and
  signed-delivery guides, the security page) now names `impersonate` on a node that runs a replica
  instead, and says an applier's token and Pod are refused only once the appliers policy lists it.

### Why
A Pod as notaio was admitted only from its Deployment, but a token for its ServiceAccount, of
audience `openbao`, could still be had from the TokenRequest API by whoever holds `create` on
`serviceaccounts/token` in its namespace, and a legacy token Secret by whoever can create Secrets
there. An applier Flux impersonates could be run as a Pod or issued a token the same way. Each is
now refused at admission; what still acts as notaio is a cluster-admin-level or node-level
permission, listed in the T8.2 signing key row, and an applier is acted as only by impersonation,
which RBAC must keep to the reconciler.

### Tests
On a build host: `make lint test manifests-check docs-reference-check`, `make admission-manifest-test`,
`make release-manifest-test`; `make kind-e2e-ci` for `admission` (9 passed), `leader` (2),
`install` (8) and `openbao` (3, then `dev/openbao/check.sh` all as expected, its token requested as
the node of a running notaio Pod and the caller's own TokenRequest refused). `make docs` (strict),
gitleaks. A first e2e run found that a request with no subresource carries no `subResource` field;
both policies now test it with `has()`.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (apply the new admission asset after the controller)
- [ ] Config or examples change only
- [ ] Documentation only

An installation that names an applier as Flux's decryption or workload identity ServiceAccount is
refused on its next reconcile; one whose GitOps applier is another reconciler's own identity adds
it to `ADMISSION_GITOPS_CONTROLLERS`. A token Secret for `notaio` or an applier made earlier is not
removed by the policies.

## [2026-12-27 13:20] - The conformance schemas carry the verifier's bounds (ADR-0058)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0058-the-conformance-schemas-carry-the-verifiers-bounds.md`, with its site stub,
  index row and nav entry. CALM step deferred; `docs/architecture.md` ("The bundle") records it.
- `crates/sandboxpolicy-bundle/conformance/envelope.schema.json` and
  `sandboxpolicy_bundle::conformance::ENVELOPE_SCHEMA_JSON`: the DSSE envelope of every bundle
  kind, with the four payload types, canonical padded standard base64 for the payload, one to
  `MAX_SIGNATURES` signatures, `maxLength` `MAX_ENVELOPE_BYTES` on each string and the byte sum in
  its description. `Envelope` and `Signature` derive `JsonSchema` under the `schema` feature only.
- Vectors. Policy suite: `accepted-version-at-max-safe`, `accepted-lifetime-at-max`,
  `refused-not-after-equals-issued-at`, `refused-payload-base64-unpadded`,
  `refused-payload-base64-trailing-bits`, `v4-refused-null-member-digested`,
  `v4-refused-default-member-absent`, `v4-refused-default-member-written`,
  `v4-refused-integer-above-max-safe` (`NonCanonical`). Audience suite:
  `accepted-version-at-max-safe`, `accepted-lifetime-at-max`,
  `refused-not-after-equals-issued-at`, `refused-null-member-digested`,
  `refused-default-member-absent`. `hybrid-vectors.json` is unchanged byte for byte.
- `crates/sandboxpolicy-bundle/tests/schemas.rs`: each schema rule fails a test when dropped, and
  a small validator checks every accepted vector's payload against its schema and every envelope
  against the envelope schema, and that the schemas refuse the vectors refused for their form.
- The conformance reference page has a "The schemas" section: what the schemas carry, and what
  only the vectors check. `reference_tests` checks it.
- Roadmap 00 phase 3 records the guest's current state, audited against the mediatore tree, and
  what the guest needs from `sandboxpolicy-bundle` (std, default features, 43 pure Rust crates,
  about 0.9 MB stripped); phase 0 records ADR-0058.

### Changed
- Every payload schema file (`bundle-v4`, `bundle-v5`, `audience-bundle-v1` to `-v3`) now
  describes what the verifier accepts: inside `content`, objects closed, members always written
  required without a `default`, no `null` for an `Option` left out, a default left out refused
  when written (`minItems`, `minProperties`, `not const`); every integer with its maximum (2^53 - 1
  for 64 bits, `meta.version` included); `contentDigest` with its pattern. The top level and
  `meta` stay open. Generated by `make conformance` from the deserialise-contract schema refined
  with the serialise-contract schema of the same types; a member left out at a default the
  generator cannot name fails generation.
- Consumer guide: the guest's gap stated precisely (it receives no envelope and verifies
  nothing); the envelope schema, what validating does and does not prove, and two more rules
  (canonical forms only, exact bounds).
- `docs/threat-model-mapping.md`: full pass, stamp bumped to ADR-0058; the T5.4 row records the
  schemas and the new vectors; the "Enforcement of egress..." row states the guest gap against the
  mediatore tree. Every other row walked and unchanged; no AIR control moved.
- `docs/architecture.md`: the mediatore-guest row says it verifies nothing today.

### Not changed
- The verifier, the canonical form, `SCHEMA`, every schema string and `BundleError`. No public
  enum variant added; nothing breaking for mediatore.

## [2026-12-27 13:10] - Approval references are links to a review; the signing and admission bars stated as permissions (ADR-0056, ADR-0057)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0056-an-approval-reference-is-a-link-to-a-review-under-an-allowed-prefix.md` and
  `docs/adr/0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md`,
  with site stubs, index rows and nav entries. ADR-0056 amends ADR-0007 (decision 3); ADR-0057
  amends ADR-0004 (Consequences) and ADR-0015 (Consequences). CALM step deferred;
  `docs/architecture.md` records both.
- Lint rule L048 (`crates/sandboxpolicy-core/src/lint.rs`): every approval reference on a
  KnobGrant or an ExposureCeiling, whatever its role, is an `https://` link with one spelling (a
  lowercase host name that is not an IP literal or wildcard, no user information, an optional port
  from 1 to 65535, a non-empty path with no empty, `.` or `..` segment, URL characters only with no
  `%` escape, at most 512 bytes), and starts with one of the operator's allowed prefixes when they
  are set. `approval_reference_problem`, `approval_prefix_problem`, `lint_approval_references`,
  `MAX_APPROVAL_REFERENCE_BYTES`. Checked in `evaluate` on each grant (a finding rejects it) and on
  the policy's ceiling (a finding publishes nothing, `Ready=False, CeilingNotApproved`), so in the
  controller and in `notaio lint` alike.
- `NOTAIO_APPROVAL_REFERENCE_PREFIXES` (controller, comma separated) and
  `notaio lint --approval-reference-prefix` (repeatable): the allowed prefixes, each an `https://`
  link ending in `/`. A malformed one stops the controller at startup and is an input error (exit
  2) for `notaio lint`. Carried in `Ceilings::approval_reference_prefixes`, empty by default.
  Documented in `docs/src/reference/environment.md` and `cli.md` (generated).
- Tests: `lint_tests` (`l048_accepts_review_links`,
  `l048_refuses_a_reference_that_is_not_a_followable_https_link`,
  `l048_checks_every_approval_whatever_its_role`,
  `l048_with_prefixes_refuses_a_reference_outside_them`, `a_prefix_is_a_reference_that_ends_in_a_slash`,
  `l016_needs_a_security_approval_with_a_reference`, `l048_is_in_the_rule_table`);
  `evaluate_tests` (`a_grant_whose_approval_cites_no_link_is_rejected_with_l048`,
  `a_grant_citing_a_review_outside_the_allowed_prefixes_is_rejected`,
  `a_ceiling_whose_approval_cites_no_link_publishes_nothing`,
  `a_ceiling_whose_security_approval_has_no_reference_publishes_nothing`); `cli_tests` (prefix
  parsing); `tests/cli.rs` (`a_free_text_approval_reference_is_l048`,
  `approval_reference_prefixes_bound_where_references_point`); a `guard_tests` case for a
  Security approval with a blank reference.
- `docs/src/guides/observability.md`: "Who wrote a policy object, and who reached notaio's
  identity", an API server audit policy and a query that separate the GitOps reconciler from
  someone acting as it.

### Changed
- L016 counts a `Security` approval only with a reference that is not blank, as L013 already
  required of a grant's approvals. The fail-open guard (`crates/notaio/src/guard.rs`) holds to the
  same rule independently of the evaluator.
- `Approval.reference` doc comment (CRD description) says what L048 checks; `make manifests` run.
- The signing bar and the admission bar are stated as the permissions that reach them, in
  `docs/threat-model-mapping.md` (the T8.2 signing key and silent edit rows), `SECURITY.md`,
  `docs/src/security/index.md`, `docs/src/guides/openbao-signer.md` (new "Who can ask for a
  signature as notaio"), `docs/src/guides/deliver-signed-policies.md`,
  `docs/architecture.md` and the header of `deploy/admission/gitops-only.yaml` (a comment only).
  No admission behaviour changes.
- Guides and concept pages for grants, ceilings, policies, troubleshooting, linting in CI and the
  glossary name L048 and the reference L016 needs. `docs/air/mapping.yaml` lists L048 under ri-22;
  `make air` regenerated `docs/framework-mapping.md`.
- `crates/sandboxpolicy-core/tests/evaluate.rs`: the rule table has 44 entries.

### Why
An approval was free text: `reference: ok` satisfied L013, and a ceiling's Security approval
needed no reference at all. The controller cannot ask a forge who approved (no network beyond the
API server and OpenBao, no new credential), so notaio checks what it can offline: that each
reference is a link a reviewer can follow, with one spelling, under the review location the
operator names. Whether the review approved the change stays the policy repository's to enforce,
and the threat model mapping says so under "Not covered yet". Separately, the documents that said
who can have a bundle signed, or what GitOps-only admission proves, named a role rather than the
permissions; they now name the same list everywhere, and say that admission proves the applying
identity, not provenance. No label-based provenance signal is added: the labels are written by the
identity admission admits.

### Impact
- [x] Breaking change: a grant or ceiling whose approval reference is not an `https://` link with
  one spelling, or a ceiling whose Security approval has a blank reference, stops applying on
  upgrade (a grant is `Rejected`, a policy under such a ceiling publishes nothing new). Run
  `notaio lint` over the policy repository before upgrading.
- [x] Requires cluster rollout: the new image; setting `NOTAIO_APPROVAL_REFERENCE_PREFIXES` is optional.
- [x] Threat model pass: the stamp names ADR-0056 and ADR-0057; every row walked; the "Approver
  per knob", ceiling validation, fail-open guard, T8.2 signing key and T8.2 silent edit rows
  changed; two "Not covered yet" rows added (authenticated approval; provenance of admitted
  objects). No RBAC, network, listener or admission behaviour change.

## [2026-12-27 13:00] - The floor records each version's content and serialises its writers; a moved version is never below the clock (ADR-0054, ADR-0055)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0054-the-floor-records-the-content-it-accepted-at-each-version.md` and
  `docs/adr/0055-a-changed-bundles-version-is-never-below-the-clock.md`, with site stubs, index
  rows and nav entries. ADR-0054 amends ADR-0008 (decisions 1, 2 and 5); ADR-0055 amends ADR-0002
  (decision 3) and ADR-0038 (decision 4 and Consequences), and records the options for an
  unchanged content right after a restore, recommending one. ADR-0008 decision 5 is also amended
  directly (writers on one file). CALM step deferred; `docs/architecture.md` records all three.
- `FloorEntry::content_digest` (`contentDigest`, optional in JSON) and
  `BundleError::ConflictingContent { version }`: a bundle at the floor's own version with another
  content digest than the one recorded there is refused, for policy, audience and trap catalogue
  floors alike (`next_floor`, `next_audience_floor`, `next_trap_catalogue_floor`).
- Conformance vectors `refused-same-version-other-content` and
  `accepted-same-version-floor-without-digest` in the policy and audience suites (34 and 43
  vectors); every accepted vector's `floorAfter` carries `contentDigest`, and
  `accepted-same-version` seeds a floor holding the matching digest. `docs/src/reference/conformance.md`
  regenerated.
- Tests: `tests/floor.rs` (`same_version_different_content_is_refused`,
  `a_floor_file_written_before_digests_still_loads_and_learns_the_digest`,
  `two_file_floors_on_one_path_never_lower_an_entry`,
  `two_file_floors_on_one_path_keep_each_others_entries`, and the digest cases of
  `next_floor_is_the_rule_accept_applies`); `evaluate_tests`
  (`a_restored_status_still_yields_a_version_above_the_last_published`,
  `a_first_version_is_the_clock`,
  `a_changed_content_moves_to_the_clock_or_the_next_version_whichever_is_higher`,
  `a_clock_before_the_epoch_moves_the_series_by_one`,
  `the_clock_never_takes_a_version_past_max_safe`,
  `an_unchanged_content_keeps_its_version_whatever_the_clock`); `e2e_bundle` checks the first and
  the moved version against the clock.

### Changed
- **Breaking for consumers of `sandboxpolicy-bundle`:** `FloorEntry` has a new public field, so a
  struct literal needs `content_digest`; `BundleError` has a new variant and is not
  `#[non_exhaustive]`, so an exhaustive match needs a `ConflictingContent` arm (mediatore). A
  consumer that keeps its own floor store must persist `content_digest` for the rule to hold
  across restarts. A consumer of the conformance JSON compares `floorAfter.contentDigest`.
- Floor files keep schema `sandbox.firestoned.io/floor/v1`. A file an older release wrote loads as
  before; its entries have no digest until the next bundle accepted for each policy records one, so
  the first bundle at a held version is taken on first sight, as every bundle at an equal version
  was before. An older release reading a new file ignores the digests and keeps working.
- `FileFloor::set` takes an exclusive `flock` on the floor's directory (`std::fs::File::lock`, no
  new dependency, within the workspace's Rust 1.89), reads the file again under it, keeps entries
  another writer recorded, and refuses the write (`Floor`) when the entry it replaces changed since
  this instance read it, adopting the fresh floor so a retry applies the rule to it.
- The controller signs a changed content at `max(previous + 1, now in Unix seconds)`, and a first
  version at the clock, for policies, audiences and the trap catalogue (`next_version`,
  `version_for` in `sandboxpolicy-core`). An unchanged content keeps its version, so the upgrade
  republishes nothing; each object's version jumps once, at its next content change. A series that
  restarts from older state (a status restored from a backup, a lost status with no envelope that
  verifies) passes every consumer's floor at its first content change.
- Docs: `docs/src/concepts/bundle.md` (the version rule, the floor's digest, the vector count, now
  34), `docs/src/guides/consume-a-bundle.md` (`ConflictingContent`, storing the digest, one
  `FileFloor` per file), `docs/src/guides/rotate-the-signing-key.md` (the restore case and when a
  reset is still needed), `docs/src/glossary.md`.

### Threat model pass
- Full pass over `docs/threat-model-mapping.md` against ADR-0001 to ADR-0055 (ADR-0025 and ADR-0036
  left out, as before): the T5.4 row (the floor's digest, `FileFloor` writers, the clock floor under a moved
  version), "notaio's own record" (a restarted series recovers at its first change; the unchanged
  content after a restore stays as remaining) and "Downgrade protection at each consumer" (the
  digest, and what a consumer with its own store must persist) changed. No RBAC, network,
  admission or credential change; no AIR control moved; every other row walked and unchanged.
  Stamp bumped.

## [2026-12-27 12:00] - `make image-tag` takes one tag per line (ADR-0046)

**Author:** Erick Bourgeois

### Fixed
- `make image-tag` read `TAGS` by expanding it into the recipe. docker/metadata-action prints its
  tags one per line, and a newline in a make expansion ends the shell line in the middle of the
  loop (`/bin/sh: Syntax error: end of file unexpected`). Every Build run with two tags failed in
  "Sign and Tag Image" after the image was built, scanned and signed: each push to `main` since
  #194 (`latest` and `main-<date>` stopped moving) and the v0.16.0 release (run 52055170884, no
  assets, no `v0.16.0` or `v0.16` tag). The recipe now reads `TAGS` from its environment
  (`image-tag: export TAGS`), so newlines and spaces both separate tags.

### Added
- `scripts/test_image_tag.sh` and `make image-tag-test`, in `release-tests` and as a Build step:
  a stand-in `docker` on `PATH`; two tags one per line in the environment and on the command line
  (as the workflow passes them), two separated by a space, no tags, a tag reading back another
  digest, and an `IMAGE` without a digest. The Makefile before this fix fails it with the error
  the Build run printed.

### Why
Nothing that pushes a tag was exercised offline: the workflow-gates check proves the order of the
jobs, not that the tagging command runs. The v0.16.0 release is cut again on the commit that
carries this fix, since a re-run uses the tagged commit's Makefile.

### Tests
`make image-tag-test` with GNU Make 3.81 and 4.4.1; `make release-tests`, `workflow-gates-check`,
`workflow-gates-test`, `toolchain-pinned-check`, `license-check` (161 files).

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Build and release only: the next push to `main` moves `latest` again, and a release gets its
  tags and assets.

## [2026-12-27 11:00] - v0.16.0 docs: #197 in the release entry and the consumer guide

**Author:** Erick Bourgeois

### Changed
- `.claude/CHANGELOG.md`, the "Release v0.16.0" entry: v0.16.0 ships ADR-0037 to ADR-0053 (#184
  to #197), not to ADR-0051 (#196). #197 merged after the prep was written and before it merged,
  so it was in the first v0.16.0 tag (3286270) but missing from the entry and the consumer guide.
  That tag's release was cancelled before its build ran (nothing published) and deleted; v0.16.0
  is cut again on the commit that carries this change.
- `docs/src/guides/consume-a-bundle.md`, "Envelope bounds and API changes in v0.16.0":
  `verify_audience_bundle` refuses unmodelled and `null` members (ADR-0053); `VerifyOptions::with_max_lifetime`
  is new; `audience-vectors.json` gains five vectors, not two, and
  `refused-key-exchange-hybrid-first-written` now expects `Malformed`.

### Tests
mediatore's `main` (7baf1eb), built with `sandboxpolicy-bundle` and `sandboxpolicy-types` patched
to the tagged commit 3286270, passes its workspace tests (25 suites, 2477 passed, 0 failed).
`make docs` (strict).

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-27 10:00] - Release v0.16.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.16.0 (`Cargo.toml`, `Cargo.lock`); the consume-a-bundle guide pins v0.16.0
  and gains "Envelope bounds and API changes in v0.16.0".
- `docs/src/guides/install.md`: an upgrade-table row (v0.13.0 to v0.15.1 go straight to v0.16.0,
  after the OpenBao `read`, `notaio lint`, the grant check and the CRDs) and one "Upgrading to
  v0.16.0" warning, which takes in #195's "Upgrading past v0.15.1: four checks first": the OpenBao
  `read` on both transit keys, `notaio lint` from v0.16.0 (L044, L043, L017, L007), grant lifetimes
  from creation (L012), the audience namespace, the CRDs before the controller with `profiles` on
  the ceilings of `LabOnly` policies before it moves, the admission asset after it, `profiles` on
  the other ceilings, and the ceiling serial, and from #196 the per-kind signing failure series, the optional alert
  rules and the refused `insecure-skip-tls-verify` kubeconfig.

### Why
A minor release: it ships ADR-0037 to ADR-0053 (#184 to #197). `BundleError` gains four variants
(it is not `#[non_exhaustive]`) and `TrustedKeys::insert` refuses a small-order Ed25519 key; a
`Read` grant with a non-read rule stops publishing (L044); the CRDs gain bounds that refuse objects
the v0.15 CRDs accepted; the controller needs `read` on its transit keys; grants past their cap
from creation, endpoints spelled another way and `LabOnly` policies under a ceiling without
`profiles` stop publishing (ADR-0047 to ADR-0049); `verify_audience_bundle` refuses unmodelled
and `null` members (ADR-0053, behaviour only). No signed byte changes:
the content types gain schema bounds and constants only, and `SCHEMA` and the payload types are
v0.15's. ADR-0036 is Proposed and has no code; it is not part of this release.

mediatore: its `main` (7baf1eb), built with `sandboxpolicy-bundle` and `sandboxpolicy-types`
patched to this tree, compiles and passes its workspace tests (25 suites, 2477 passed); it
constructs `BundleError::WrongSubject` and matches the enum nowhere exhaustively, so it needs no
code change to move its pin. #197 (ADR-0053) merged after this prep was written and changed the
bundle crate; mediatore's `main` was built again against the tagged commit 3286270: 25 suites,
2477 passed, 0 failed. No `Derived from` copy exists to check against RustSec (ADR-0035).

VEX review (`.claude/rules/vex-review.md`, release prep; a stale statement now fails a release,
ADR-0046): the base tag `gcr.io/distroless/cc-debian13:nonroot` still resolves to
`sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`, the digest on the
`FROM` line. The review ran against an image built on the build host from this tree with the
`cargo auditable` release binary (local image id
`sha256:81f5a16553141627ca358177d8ec1fa7612adb9667f674175ec5ed9c49943ba6`, not pushed), Grype
database built 2026-12-26, status `valid`. Nothing bumped, removed or added: 5 statements stand.

### Tests
On the build host: the full gate (`fmt-check`, `clippy`, `test`, `manifests-check`,
`docs-reference-check`, `bundle-deps-check`, `conformance-check`, `air-check`,
`toolchain-pinned-check`, `workflow-gates-check`) and `release-tests`;
`VEX_REVIEW_STRICT=1 make vex-review` (5 statements, 0 stale, 0 covering a finding with a fix),
`make vex-evidence` (5 hold), `make vex-assemble` and `make image-gate` (no vulnerabilities found),
`make vex-evidence-test` and `make vex-review-test`. On the workstation: `make license-check` and
`make docs` (strict).

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): the bundle crate's public API and
  the CRD bounds, as above; no bundle schema change.
- [x] Requires cluster rollout (CRDs, profiles or controller): the CRDs before the controller, the
  OpenBao policy's `read`, the admission asset after.
- [ ] Config or examples change only
- [ ] Documentation only
## [2026-12-26 22:00] - Bounded Lease and API requests, published objects restored, alert rules shipped (ADR-0050, ADR-0051)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0050-the-leader-and-the-api-server-connection-trust-no-value-they-cannot-bound.md` and
  `docs/adr/0051-published-objects-are-checked-every-minute-and-the-alert-rules-ship.md`, with
  site stubs, index rows and nav entries. ADR-0050 amends ADR-0011 (decisions 2 to 4) and ADR-0031
  (decision 1); ADR-0051 amends ADR-0010 (decision 4). CALM step deferred; `docs/architecture.md`
  records both.
- `deploy/monitoring/notaio-alerts.yaml`: the alert rules as an optional Prometheus Operator
  `PrometheusRule`, outside the install manifest and the dashboard's kustomization; new alerts
  `NotaioAudienceBundleNearExpiry`, `NotaioTrapCatalogueBundleNearExpiry`,
  `NotaioBundleRepublished`, `NotaioVersionAnnotationIgnored`, `NotaioDevelopmentSigner`,
  `NotaioNoSigner`. `crates/notaio/tests/monitoring.rs` parses it in `make test` and fails when a
  rule reads a metric the controller does not serve. Checked once with `promtool check rules`
  (Prometheus v3.5.0): 15 rules.
- Metrics: `notaio_audience_bundle_expires_in_seconds{namespace,audience}`,
  `notaio_trap_catalogue_bundle_expires_in_seconds{namespace,catalogue}` (from a listener cache of
  the one named catalogue, so every replica reports it), `notaio_bundles_republished_total{kind}`,
  `notaio_signer_configured{kind}`.
- `leader.rs`: `MAX_LEASE_SECONDS`, `MAX_RENEW_AHEAD`, `effective_duration`, `lease_problem`,
  `keep_renewed` (the renewal loop, testable with a stalled renewal), `Elector::observe`.
- `refresh.rs`: `PUBLISHED_CHECK_EVERY` (60 s) and `needs_republish`.
- `tls.rs`: `check_api_server`.
- Tests: `leader_tests` (`a_lease_renewed_in_year_9999_does_not_panic`,
  `an_absurd_lease_duration_is_capped`, `a_zero_or_negative_lease_duration_counts_as_ours`,
  `a_renew_time_ahead_by_less_than_the_skew_allowance_is_taken_as_written`,
  `hold_gives_up_when_a_renew_request_hangs`, `the_deadline_counts_from_when_the_lease_was_won`,
  and others); `metrics_tests` (`audience_and_catalogue_expiry_are_exported`,
  `the_signer_kind_is_exported`, `signing_failures_are_counted_by_kind_from_zero`,
  `republished_objects_are_counted_by_kind_from_zero`); `refresh_tests` (`needs_republish`);
  `tls_tests` (`the_provider_carries_tls13_suites_only`,
  `a_client_with_default_versions_refuses_a_tls12_server`, `insecure_skip_tls_verify_is_refused`);
  e2e `e2e_leader::a_lease_with_values_out_of_range_is_taken_over`,
  `e2e_bundle::a_deleted_bundle_configmap_is_republished_within_a_minute`,
  `e2e_install::the_signer_kind_and_the_per_kind_series_are_served`.

### Changed
- The elector bounds a Lease's duration (1 to 150 s, otherwise 15 s) and renew time (more than
  15 s ahead counts from when the replica first saw the Lease), with checked arithmetic, so no
  Lease value can panic a replica or park it. Each renewal is bounded by what is left of the 10 s
  deadline since the last successful renewal was sent; `acquire` returns when its winning write
  was sent, and `hold` takes it. `acquire` attempts and the release are bounded by 10 s too. A
  change of holder is logged once (`warn` when it took the Lease from this replica), and a Lease
  whose values are not taken as written is logged at `warn` with its holder.
- The kube client gets a 300 s read timeout, reset on each write, above the watches' 290 s.
- The crypto provider keeps TLS 1.3 cipher suites only, so every client, the kube client included,
  is TLS 1.3 only with or without `NOTAIO_TLS_REQUIRE_PQ`.
- A kubeconfig with `insecure-skip-tls-verify` stops the controller at startup; a plain `http` API
  server URL logs a warning.
- Policy, audience and trap catalogue reconciles requeue an unchanged published object after at most
  60 s, and sign and write it again when it is missing, has no bundle, or carries a version or
  digest other than status records. No RBAC change: the reconcile already `get`s the object.
- `notaio_signing_failures_total` carries `kind`, every kind present from 0.
- A development signer logs its startup line at `warn`.
- Docs: `docs/src/guides/observability.md` (includes the shipped rules instead of copying them),
  `docs/src/guides/troubleshooting.md`, `docs/architecture.md`, ADR-0010, ADR-0011, ADR-0031,
  `docs/src/reference/metrics.md` (generated).
- Threat model pass: stamp bumped to ADR-0050 and ADR-0051; the T8.2 signing key, post-quantum key
  exchange, metrics and "notaio's own record" rows changed; the two monitoring rows under "Not
  covered yet" merged and narrowed; every other row walked, unchanged; no AIR control moved.

### Why
A value written into the Lease, or a request that never answers, must not decide how long the
controller stops signing or whether two replicas lead. A bundle object removed under the
controller should come back in a minute, not half a lifetime later, and every published kind, and
the signer in use, should be visible to an alert that ships with notaio.

### Impact
- [ ] Breaking change: no for in-cluster installs. Running the controller with a kubeconfig that sets
  `insecure-skip-tls-verify` no longer starts. A PromQL query that matched the bare
  `notaio_signing_failures_total` series without aggregating now sees one series per kind.
- [x] Requires cluster rollout: the new image. Applying `deploy/monitoring/notaio-alerts.yaml` is
  optional.
- API load: one reconcile a minute per published object while nothing changes (reads only).

## [2026-12-26 21:00] - Grant lifetime from creation; ceilings name profiles; one spelling per endpoint host (ADR-0047, ADR-0048, ADR-0049)

**Author:** Erick Bourgeois

### Added
- ADR-0047 (a grant's lifetime is measured from its creation, and re-activation is an Event),
  ADR-0048 (the ceiling names the profiles it approves), ADR-0049 (an endpoint host has one
  spelling, and a numeric one is an IP literal), each with its site stub, index row and nav entry.
  ADR-0010 amended (decision 4: the fail-open guard's `grant-clamp` and `ceiling-coverage` checks,
  `notaio_audience_catalog_enabled`; decision 5: the `Applied` grant Event). ADR-0020 amended
  (decision 2: unset with audiences present, the controller refuses to start). CALM step deferred;
  `docs/architecture.md` records the changes.
- `ExposureCeilingSpec.profiles` (at most 16, `MAX_CEILING_PROFILES`, L043) and lint rule L046
  (`lint_ceiling_profile`): a policy whose profile the ceiling does not list publishes nothing; with
  none listed, a `LabOnly` profile publishes nothing and any other publishes with a warning, named on
  the policy's `Valid` condition and in `notaio lint`. CRDs regenerated.
- The fail-open guard (`crates/notaio/src/guard.rs`) recomputes ceiling coverage from the compiled
  content alone (`ceiling-coverage`) and checks `notAfter` against every applied grant's expiry
  (`grant-clamp`); both are `notaio_fail_open_total{check}` labels from the start.
- `KnobGrant` Event `Applied` (Normal) when a grant applies after being `Rejected` or `Expired`.
- `notaio_audience_catalog_enabled` gauge; `cli::audience_catalog_check`.
- Tests: `lint_tests` (`inet_aton_shorthand_is_an_ip_literal`,
  `an_endpoint_with_a_control_character_is_refused`, the L046 cases, the L043 profile bound,
  `l012_is_measured_from_the_issued_instant_not_from_the_check`), `evaluate_tests`
  (`a_grant_rejected_for_l012_stays_rejected_as_time_passes`,
  `a_creation_time_in_the_future_is_not_trusted`), `tests/evaluate.rs`
  (`a_profile_the_ceiling_does_not_list_publishes_nothing` and two more), `guard_tests`
  (`exposure_above_the_ceiling_is_refused_even_if_evaluate_missed_it` and three more),
  `events_tests::rejected_to_active_records_an_event`,
  `cli_tests::audiences_present_but_catalog_unset_is_refused`, `metrics_tests`, and
  `tests/lint.rs::text_output_escapes_control_characters`. Each was checked to fail when its rule
  is weakened.

### Changed
- L012 measures a grant's lifetime from its `creationTimestamp`, no later than now (`now` when it
  has none, as in `notaio lint`): a grant refused for its lifetime stays refused as time passes, and
  moving `expiresAt` out cannot extend one past its step's cap. `lint_grant` takes the issued
  instant; `evaluate::grant_issued_at` supplies it.
- L007 and L017: an endpoint host is a lowercase name (a-z, 0-9, `-`, `_`, labels of 1 to 63 bytes
  between single dots, at most 253 bytes; no upper case, trailing dot, whitespace or control
  character), and a host whose last label is numeric (decimal or `0x` hex) is an IP literal, which
  covers every `inet_aton` shorthand.
- `notaio lint` text output escapes control characters and the Unicode line and paragraph
  separators in every field.
- The controller logs a warning, not an info line, when `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` is
  unset, and refuses to start when it is unset and any `SandboxAudience` exists.
- `make kind-e2e-audience` deletes every `SandboxAudience` before it unsets the namespace.
- Examples: both ExposureCeilings list their profile. Docs: concepts (ceilings, grants, policies,
  audiences), guides (install upgrade warning, grant a relaxation, platform audiences,
  observability, troubleshooting), `deploy/controller/20-deployment.yaml` comment,
  `docs/architecture.md`, generated reference pages.

### Threat model pass
- Full pass over `docs/threat-model-mapping.md`, stamp extended to ADR-0047 to ADR-0049. Rows
  changed: per-step lifetime caps, toxic combinations, egress and direct IP, the ceiling comparison
  (it now names the profile), the fail-open guard, the audience definition. Every other row walked
  and unchanged; no RBAC change. AIR `mi-6` gains L046; `make air` regenerated.

### Before upgrading
- A grant renewed by editing `expiresAt` past its cap from creation turns `Rejected` (L012): replace
  it with a new grant. An endpoint with an upper-case letter, a trailing dot or a numeric last
  label stops its policy or audience (L017, L007). A policy on a `LabOnly` profile stops until its
  ceiling lists the profile. With audiences in the cluster, keep the namespace variable set.

## [2026-12-26 20:00] - Nothing is published before its gates; the inputs to a build are pinned (ADR-0046)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0046-nothing-is-published-before-its-gates.md`, with its site stub, index row and nav
  entry. Amends ADR-0009 (decisions 2 and 3: tags and the signature after the scan) and ADR-0012
  (decision 6: a stale statement fails a release). CALM step deferred; `docs/architecture.md`
  ("Building and publishing notaio") records it.
- `build.yaml` job `publish`: needs `scan`; signs the image by digest (`make image-sign`) and points
  `main-<date>`, `latest`, `vX.Y.Z` and `vX.Y` at it (`make image-tag`, which reads each tag back and
  fails on any other digest).
- `make workflow-gates-check` / `workflow-gates-test` (`scripts/check_workflow_gates.py`): every
  `build.yaml` job with a write permission needs `verify-commits`, `lint`, `test`, `security` and
  `cargo-deny`; a job that signs, tags or uploads a release needs `scan`; no job before `scan` sets a
  pulled tag or signs.
- `rust-toolchain.toml` (1.101.0, clippy, rustfmt) and `make toolchain-pinned-check` /
  `toolchain-pinned-test` (`scripts/check_toolchain_pin.py`): the channel is an exact release and
  every `dtolnay/rust-toolchain` step passes the same `toolchain:`.
- `make sast-gate` / `sast-gate-test` (`scripts/check_sarif_gate.py`) and a `gate` job in
  `sast.yaml`: fails on an unsuppressed error-level Semgrep result.
- `make ci-code-changed-test`: fixture paths for the CI filter (`.cargo/config.toml`,
  `rust-toolchain.toml`, every workflow, `docs/air/`, `docs/src/reference/` run the build).
- `fuzz/`: cargo-fuzz targets `verify_envelope`, `verify_signed_payload`, `jcs_canonicalize`
  (canonical form is a fixed point) and `floor_file`; `make fuzz-smoke` (`FUZZ_SECONDS`, nightly
  toolchain, `cargo-fuzz`). Its own workspace, not in CI; `Cargo.lock` not tracked. New dependency
  for that crate only: `libfuzzer-sys` 0.4 (MIT OR Apache-2.0 OR NCSA).
- `deny.toml` `[bans] deny`: `ring`, `openssl`, `openssl-sys`, `native-tls`.

### Changed
- `make ci-code-changed`: a pull request runs every build job unless every path it touches is
  documentation (`CI_DOCS_ONLY_RE`, minus `CI_DOCS_EXCEPT_RE`); renames count both paths.
  `e2e.yaml`'s `paths:` is the same allowlist, negated.
- `build.yaml`: `docker` needs `lint`, `test`, `security` and `cargo-deny`, pushes `sha-<commit>`
  only, and no longer signs; `release-binaries` needs the same gates; `upload-release-assets`
  needs `publish`. The test job runs the new checks and gets PyYAML from `make python-tools`
  (hash-pinned) instead of `pip install pyyaml`. Every toolchain step passes `toolchain: 1.101.0`
  (also `e2e.yaml`).
- `build.yaml` scan: the VEX review runs with `VEX_REVIEW_STRICT=stale` on a release, and the image
  gate runs even when the review failed. `scripts/check_vex_review.py` takes `--strict=stale`;
  `make vex-review VEX_REVIEW_STRICT=stale`. `.claude/rules/vex-review.md` updated.
- `scripts/dependabot_classify.py`: holds an update to a crypto or TLS crate (`SENSITIVE_CRATES`,
  `SENSITIVE_PREFIXES`) and any 0.x minor or 0.0.x patch, for every dependency of a group
  (`UPDATED_DEPENDENCIES_JSON` from fetch-metadata's `updated-dependencies-json`); a writer's
  approval releases it.
- `dependabot-auto-merge.yaml`: a review that is not an approval runs in its own concurrency group,
  so it no longer cancels a running gate.
- `sast.yaml`: Semgrep runs without `--error || true`, so a failed scan fails the job.
- `make gitleaks`: `GITLEAKS_CONFIG_REF` reads `.gitleaks.toml` and `.gitleaksignore` from a ref;
  `gitleaks.yaml` sets it to a pull request's base.
- `make kind-install`: checks the download against `KIND_SHA256_<os>_<arch>` pinned in the
  Makefile, not a checksum file from the same release.
- `.claude/rules/github-workflows.md`: "Nothing Publishes Before Its Gates".

### Threat model pass
- Full pass over `docs/threat-model-mapping.md`, stamp bumped to ADR-0046. Rows changed: the
  integrity of notaio's own image, known vulnerabilities, T5.4 (fuzz targets), the controller's
  post-quantum TLS (`ring` banned). One "Not covered yet" row added: budget ceilings. Every other row
  walked and unchanged; no RBAC, admission or listener change; no AIR control moved.

## [2026-12-26 20:00] - OpenBao custody keeps no standing root token; the audience verifier checks content as signed (ADR-0052, ADR-0053)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0052-openbao-custody-keeps-no-standing-root-token.md` and
  `docs/adr/0053-the-audience-verifier-checks-content-as-signed.md`, with their site stubs, index
  rows and nav entries. ADR-0052 amends ADR-0004 (decisions 2, 4 and 6, and the accepted risks);
  ADR-0053 amends ADR-0020 decision 9 and ADR-0002 decision 5. CALM step deferred;
  `docs/architecture.md` records both.
- `dev/openbao/lib.sh`: the harness's OpenBao calls. A token or the recovery key goes to
  `kubectl exec` on stdin, never as an argument (exec arguments travel in the request URI).
- `make scripts-secret-argv-check`, run in the Build workflow: fails when a script under `dev/` or
  `scripts/` puts an OpenBao or Vault token in exec arguments, after proving its pattern matches a
  known bad line.
- `dev/openbao/check.sh`: `init.json` holds no root token; no token carries the root policy; the
  audit token can neither write notaio's policy nor configure a key; notaio's token cannot
  configure either key. The key type and exportability checks run as notaio, not as root.
- `notaio::openbao::bounded_detail` and `MAX_DETAIL_BYTES` (256), and
  `notaio::openbao::unpinned_key_versions`, with `openbao_tests`
  (`an_error_body_is_bounded_and_sanitised_in_the_message`, `an_unpinned_key_version_is_reported`
  and four more).
- `sandboxpolicy_bundle::VerifyOptions::with_max_lifetime`, and
  `tests/bundle.rs::max_lifetime_is_honoured_below_the_default`.
- Audience conformance vectors `refused-null-member`, `refused-unmodelled-member`
  (`DigestMismatch`) and `refused-unmodelled-member-digested` (`Malformed`); `tests/audience.rs`
  `a_member_the_schema_does_not_model_is_refused`, `a_member_written_null_is_refused`,
  `content_signed_by_notaio_still_verifies_byte_for_byte`.

### Changed
- `dev/openbao/setup.sh` keeps no root token: only the run that configures an instance holds one
  (from initialisation, or one an earlier setup left in `init.json`, used once), and revokes it on
  exit whatever the outcome. That run creates `openbao-dev-audit`, a periodic read-only token kept
  in `init.json` beside the recovery key; later runs verify with it and write nothing, and fail if
  the policy or role differs. A change to a configured instance needs a new instance or a root
  token from the recovery key (developer guide). The migration from Shamir passes the recovery key on stdin. Policy `notaio-sign` also
  denies `transit/keys/+/config`, `transit/keys/+/rotate`, `transit/export/*`, `transit/backup/*`
  and `transit/restore` by name.
- `make kind-e2e-openbao` runs `dev/openbao/check.sh` after the suite, so the `openbao` e2e job
  gates on it.
- `SignError`'s `Transport`, `Status` and `Response` messages show what came from OpenBao through
  `bounded_detail`: at most 256 bytes of printable ASCII. A refusal's whole body is logged at
  `warn` by the controller instead of reaching `Ready`.
- The controller logs a `warn` at startup naming each unset transit key version variable.
  `deploy/controller/20-deployment.yaml` and the signer guide document pinning as the production
  setting; the shipped default stays unpinned.
- **Breaking (bundle consumers, behaviour only):** `verify_audience_bundle` takes the content digest
  over the content as signed and refuses content holding a member its schema does not model, or
  one written `null` (`check_content_as_signed`, shared with `verify_bundle`). No bundle notaio
  publishes has either; no schema, type or enum changes. The audience vector
  `refused-key-exchange-hybrid-first-written` now expects `Malformed`, not `DigestMismatch`.
- Docs: the signer guide (custody section, pinning, the policy's denies, bounded status), the
  consumer guide (bounding the lifetime to what the controller signs), `docs/src/concepts/bundle.md`,
  `docs/src/security/index.md`, `docs/src/developer/index.md`, `docs/architecture.md`; the
  generated conformance reference.
- Threat model pass: stamp bumped to ADR-0052 and ADR-0053; the T8.2 signing key, T5.4 and
  "Downgrade protection at each consumer" rows changed; every other row walked, unchanged; no AIR
  control moved.

### Why
"A cluster administrator cannot take the key" holds only with a seal and storage outside their
reach and no root token kept; the test OpenBao kept a root token and passed it in exec arguments,
and the documents did not say what its static seal gives. What OpenBao answers no longer reaches
tenant-readable status unbounded, and an unpinned key version is no longer silent. The audience
verifier now reaches the verdict a verifier in another language reaches, as the policy and trap
catalogue verifiers already did, and a consumer can bound the lifetime it accepts to what its
controller signs.

### Impact
- [x] Breaking change: for bundle consumers, behaviour only, as above. mediatore picks it up with
  the crate; nothing to change unless its conformance runner compares refusal names. A setting
  for `max_lifetime` is mediatore's to add.
- [ ] Requires cluster rollout: no. An existing `dev/openbao` is converted on the next
  `make openbao-dev` (its kept root token used once, then revoked); keep `init.json`, the recovery
  key is now the only way to change OpenBao by hand, and a later change to `setup.sh`'s policy
  needs it or a new instance.

## [2026-12-26 18:00] - Each delivery identity admitted for its own kinds; notaio's ServiceAccount runs only from its Deployment (ADR-0041)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0041-each-delivery-identity-admitted-for-its-own-kinds-and-notaios-identity-only-from-its-deployment.md`,
  with its site stub, index row and nav entry. Amends ADR-0015 (decisions 3 and 6, Consequences:
  the guarantee for ceilings stated with four preconditions) and ADR-0040 (decision 1: the asset
  holds two files and three parameters). CALM step deferred; `docs/architecture.md` records it.
- `deploy/admission/notaio-service-account.yaml`: `notaio-pods-only-from-its-deployment` admits a
  Pod as ServiceAccount `notaio` in notaio's namespace only from the ReplicaSet controller with a
  controller ownerReference to a ReplicaSet `notaio-*`, and refuses any change to such a Pod's spec
  (image, ephemeral containers); `notaio-replicasets-only-from-its-deployment` admits a ReplicaSet
  as `notaio` only from the Deployment controller, owned by Deployment `notaio`. Both bound `Deny`.
- `ADMISSION_CEILINGS_USERS` and `ADMISSION_NOTAIO_NAMESPACE` for `make admission-manifest`; the
  former defaults to `ADMISSION_GITOPS_USERS`, the latter to `notaio-system`, checked as a DNS label.
- `e2e_admission`: `an_exposure_ceiling_from_the_policies_identity_is_denied`,
  `an_exposure_ceiling_from_the_ceilings_identity_is_admitted`,
  `a_pod_as_notaio_outside_its_deployment_is_denied` (bare Pod, forged ReplicaSet owner, forged
  ReplicaSet), `a_running_notaio_pod_keeps_its_spec_and_is_replaced_by_its_deployment`.

### Changed
- `deploy/admission/gitops-only.yaml`: `sandbox-policy-gitops-only` holds two rules, ExposureCeiling
  from the ceilings' identities and the other five kinds from the policies' identities. Both still
  default to `kustomize-controller`, so an installation with one GitOps identity behaves as before.
  The ceilings' denial message still contains "may only be changed by the GitOps reconciler".
- `make release-manifest`: `notaio-<version>-admission.yaml` is both files, with a header naming the
  identities and the namespace. `scripts/check_release_manifest.py` requires four policies and four
  bindings, the ceilings rule before the policies rule, and the service account policies' match;
  `make release-manifest-test` refuses an asset without them or with one rule for every kind.
- `make kind-deploy` renders the policies with a policies-only and a ceilings-only test identity
  and notaio's namespace, before the Deployment, so every suite starts from an admitted rollout.
  `cluster-undeploy` deletes everything in `deploy/admission/`.
- `dev/openbao/check.sh` probes notaio's OpenBao role with a token from the TokenRequest API in a
  Pod running as another ServiceAccount, since a Pod as `notaio` outside its Deployment is refused.
- Docs: `docs/src/guides/install.md` (step 5, two identities and the service account policies),
  `docs/src/guides/deliver-signed-policies.md` (the four preconditions, a CI check of the rendered
  artifact's kinds, per-artifact ServiceAccounts and RBAC, an admission policy for the ceilings
  source), `docs/src/security/index.md`, `docs/src/concepts/life-of-a-change.md`,
  `docs/architecture.md`.
- Threat model pass: stamp bumped to ADR-0041; the T8.2 silent edit and signing key rows and the
  "installed but admits more" row changed; one "Supported, enforced elsewhere" row added for the
  delivery's preconditions; every other row walked, unchanged; no AIR control moved.

### Why
A ceiling signed by Security bounds what notaio signs only if nothing but the ceilings' applier can
write an ExposureCeiling, and notaio's ServiceAccount is a credential that can request any
signature. Admission now names the two appliers separately and keeps that ServiceAccount inside
notaio's Deployment; the delivery's own part is stated as preconditions.

### Impact
- [ ] Breaking change: no. Installations that apply the release asset unchanged keep one identity.
  An installation that runs a Pod as `notaio` outside Deployment `notaio` (a debug Pod, a custom
  workload) is refused once the new asset is applied.
- [x] Requires cluster rollout: apply the new admission asset, rendered with both identities where
  the ceilings have their own applier.
- [ ] Config change only
- [x] Documentation only: in part.

## [2026-12-26 12:00] - The verifier bounds an envelope before decoding it; a signed envelope is verified before it is published (ADR-0044, ADR-0045)

**Author:** Erick Bourgeois

### BREAKING
- `sandboxpolicy_bundle::BundleError` gains `TooManySignatures { count, max }` and
  `EnvelopeTooLarge { bytes, max }`. The enum is not `#[non_exhaustive]`: a consumer that matches
  on it exhaustively must add the two arms. `conformance::error_name` names both.
- `TrustedKeys::insert` (and `insert_key` for Ed25519) refuses a small-order key with `Key`: a
  consumer configured with one fails at startup.
- The controller requires `read` on `transit/keys/<key>` for both OpenBao keys. A deployment whose
  OpenBao policy lacks it no longer publishes (`SigningFailed`); before upgrading, add the two
  `read` paths (`docs/src/guides/openbao-signer.md`, `dev/openbao/setup.sh` already has them).

### Added
- `docs/adr/0044-the-verifier-bounds-an-envelope-before-it-decodes-it.md` and
  `docs/adr/0045-a-signed-envelope-is-verified-before-it-is-published.md`, with site stubs, index
  rows and nav entries. ADR-0044 amends ADR-0002 decision 5; ADR-0045 amends ADR-0038 decision 5 and
  ADR-0004 decision 2. No `SCHEMA` change. CALM step deferred; `docs/architecture.md` records both.
- `sandboxpolicy-bundle`: `MAX_SIGNATURES` (4) and `MAX_ENVELOPE_BYTES` (1 MiB), checked first by
  `verify_bundle`, `verify_audience_bundle` and `verify_trap_catalogue_bundle`, before the payload
  type and before anything is base64-decoded. `Envelope::from_json` refuses JSON over the size bound
  before parsing it, then applies the count bound. No new dependency (`make bundle-deps-check`).
- Conformance kit: seven vectors in `hybrid-vectors.json` (`accepted-four-signatures`,
  `refused-five-signatures`, `refused-oversized-envelope`, and the audience and trap catalogue
  four- and five-signature pairs), regenerated by `make conformance`. The file grows past 1 MiB for
  the oversized vector.
- Tests: `tests/bundle.rs` (`an_envelope_with_too_many_signatures_is_refused`,
  `an_oversized_envelope_is_refused_before_parsing`, `a_valid_hybrid_envelope_at_the_limit_still_verifies`,
  `at_the_limit_either_half_dropped_or_forged_is_still_refused`,
  `from_json_reads_a_published_envelope_and_applies_the_count_bound`), `tests/hybrid.rs`
  (`a_small_order_ed25519_key_is_refused`, the audience bound), `tests/traps.rs` (the catalogue
  bounds), `tests/conformance.rs` (`the_bound_vectors_sit_on_the_bounds`); `signer_tests`
  (`a_signature_from_another_key_is_never_published`, one per half: classical from another key,
  ML-DSA-65 from another key, ML-DSA-65 over a prehash, a key id the signer does not hold, and the
  development signer's check).
- `TransitSigner::fresh_trusted_keys`: re-reads the public keys whatever the cache holds.

### Changed
- `check_signature` checks at most one valid signature per algorithm and stops once the
  requirement is met; Ed25519 signatures are checked with `verify_strict`.
- `BundleSigner::sign`, `sign_audience` and `sign_trap_catalogue` verify the assembled envelope
  with its kind's verifier, both halves required, under the signer's own public keys, as of its
  `issuedAt`, for OpenBao and the development signer alike. A refusal is `Error::Unverified`,
  handled as every signing failure: nothing published, `Ready=False, SigningFailed`, the Event and
  `notaio_signing_failures_total`. The OpenBao signer re-reads its keys once before refusing, so a
  key rotated within the five-minute cache is not refused.
- `examples/verify_and_record.rs` reads at most `MAX_ENVELOPE_BYTES + 1` bytes and goes through
  `Envelope::from_json`.
- `docs/architecture.md`, `docs/src/guides/openbao-signer.md` (the `read` is required),
  ADR-0002, ADR-0004, ADR-0038.

### Threat model pass
- Full pass over `docs/threat-model-mapping.md`, stamp bumped to ADR-0044 and ADR-0045. Rows
  changed: T5.4, T8.2 signing key, "notaio's own record" (the `read` no longer optional), and "A
  bundle a quantum attacker cannot forge". No other row changed; no AIR control moved.

### Impact
- mediatore consumes `sandboxpolicy-bundle`: on its next tag bump it needs no code change for
  `error_name`; its broker's own `TooManySignatures` matches the new vectors, and the oversized
  vector reaches the verifier past its payload bound. Its hybrid-suite count assertion still holds.


## [2026-12-26 12:00] - A ceiling carries a serial, and notaio never lets it go backwards (ADR-0043)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0043-a-ceiling-serial-never-goes-backwards.md`, with its site stub, index row and nav
  entry. Amends ADR-0007 (decision 3) and ADR-0015 (decision 5). CALM step deferred;
  `docs/architecture.md` records the change.
- `ANN_CEILING_SERIAL` (`sandbox.firestoned.io/ceiling-serial`) in `sandboxpolicy-api`: a decimal
  integer from 1 to 2^53 - 1 on an ExposureCeiling, raised on every change to it.
- `SandboxPolicyStatus.ceilingSerial`: the highest serial accepted for the policy's ceiling. CRD
  regenerated (`make manifests`).
- Lint rule L045 (`ceiling_serial` in `crates/sandboxpolicy-core/src/lint.rs`): a serial that is
  not a plain decimal integer in range is refused (`Ready=False`, `CeilingNotApproved`), in the
  controller and `notaio lint`.
- `evaluate` compares the serial with `EvalInput::prev_ceiling_serial` before the ceiling check: a
  lower serial, or none once one was recorded, publishes nothing (`Ready=False`,
  `CeilingSerialBelowRecorded`, the record unchanged); otherwise the record is raised. The
  controller passes the policy's `status.ceilingSerial`; `notaio lint` passes none.
- Tests: `evaluate_tests::a_ceiling_with_a_lower_serial_than_recorded_publishes_nothing` and the
  edge cases (no serial after a record, equal, higher, first, none at all, malformed, invalid policy
  keeps the record, a narrower newer ceiling still raises it); `lint_tests` for L045;
  `tests/lint.rs::l045_a_malformed_ceiling_serial_fails_at_pull_request_time`;
  `e2e_bundle::a_ceiling_serial_below_the_record_publishes_nothing`.

### Changed
- `examples/exposureceiling-*.yaml` carry a serial.
- Docs: `docs/src/concepts/ceilings.md` and `policies.md` (the serial, `ceilingSerial`,
  `CeilingSerialBelowRecorded`), `docs/src/guides/deliver-signed-policies.md` (a new step 3: serials,
  the CI and signing checks, and the registry settings the owner should apply), the threat model
  mapping pass (stamp bumped; ceiling, status and T8.2 rows changed; a "Not covered yet" row for the
  `policies` artifact's freshness).

### Why
- A signature over a digest says who signed it, not that nothing newer exists: a ceiling artifact
  Security signed earlier still verifies after Security has narrowed it. The serial is in the
  signed content, and the record is notaio's own status, so the controller gains no permission.

### Impact
- [ ] Breaking change: no. A ceiling without a serial on a policy without a record behaves as
  before. Once a serial has been accepted, a ceiling without one is refused.
- [x] Requires cluster rollout: the CRD gains a status field.
- [ ] Config change only
- [ ] Documentation only

## [2026-12-26 11:00] - Read access is bounded to GET and HEAD, and the ceiling sees the methods (ADR-0042)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0042-read-access-is-bounded-to-get-and-head.md`, with its site stub, index row and nav
  entry. Amends ADR-0007 (decision 2). CALM step deferred; `docs/architecture.md` records the change.
- Lint rule L044 (`lint_read_access` in `crates/sandboxpolicy-core/src/lint.rs`, checked in
  `evaluate`): a grant with `access: Read` carries only rules that read (`is_read_rule`): `GET` and
  `HEAD` in any case, and git's fetch, `POST` on a path whose last segment is exactly
  `git-upload-pack` (a push, `git-receive-pack`, and any glob in that segment stay writes). With no
  rules it passes only when its audience definition lists rules and all read, and without
  definitions no rules (every method) is refused. OPTIONS and TRACE are left out: neither reads a
  resource, and TRACE echoes the injected credential back.
- `ExposedAudience.methods` and `readOnly` in `status.maxExposure` (`exposed_methods`,
  `exposed_read_only`): the methods the sandbox may call, from the grant's rules or its
  definition's, `*` for every method, and whether every one of those rules reads. CRD regenerated.
- `lint_exposure`: an audience the ceiling approves as `Read` may expose `GET` and `HEAD`, and
  `POST` only when `readOnly` (a git fetch) (L014 on `audiences[<name>].methods`).
- Tests: `lint_tests::read_access_with_a_write_method_is_refused`,
  `read_access_with_empty_rules_over_a_writable_definition_is_refused` and the passing cases,
  `read_access_allows_a_git_fetch`, `read_access_refuses_what_only_looks_like_a_git_fetch`,
  `exposed_read_only_is_true_only_when_every_rule_reads`,
  `a_read_ceiling_allows_a_git_fetch_and_nothing_else_as_post`;
  `tests/evaluate.rs::a_read_ceiling_never_signs_a_write_rule`, `a_read_ceiling_signs_get_and_head_and_reports_the_methods`,
  `a_read_ceiling_signs_a_git_fetch_and_never_a_push`;
  `tests/lint.rs::l044_a_read_grant_with_a_write_rule_fails_at_pull_request_time`.

### Changed
- Test fixtures (`tests/evaluate.rs`, `tests/cli.rs`, `tests/lint.rs`, `tests/common` and
  `e2e_compose`) give their `Read` grants a `GET` rule.
- `docs/air/mapping.yaml`: L044 added to `ri-24`; `make air`.
- Docs: `docs/src/concepts/policies.md`, `ceilings.md`, `docs/src/guides/write-a-policy.md`, the
  threat model mapping (K5.2 and ceiling rows).

### Why
- `access` was a label: no check read the rules, and the consumer enforces rules, not `access`.

### Impact
- [x] Breaking change: a `Read` grant with a rule that does not read (anything but `GET`, `HEAD`
  or a git fetch), or with no rules that resolve to reads, publishes nothing new (`Valid=False`, L044). Run `notaio lint` from this
  release over the policy repository before upgrading the controller.
- [x] Requires cluster rollout: the CRD's `maxExposure` gains two fields.
- [ ] Config change only
- [ ] Documentation only

## [2026-12-21 16:00] - Admission policies ship with every release and their absence is reported; every signature is logged (ADR-0040)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md`, with
  its site stub, index row and nav entry. Amends ADR-0009 (decision 5), ADR-0010 (decisions 4
  and 6) and ADR-0021 (decision 3). CALM step deferred; `docs/architecture.md` records the change.
- `crates/notaio/src/admission.rs`: reads the two admission policies and their bindings by name at
  startup and every five minutes, judges them with a pure `assess` (present, bound to `Deny`, not
  narrowed by a selector or match conditions, matching every resource and operation of every
  kind), and sets `notaio_admission_installed{policy}`, with a warning while one is not installed.
  A report: signing continues. Unit tests in `admission_tests.rs`.
- `crates/notaio/src/signing_log.rs`: the signing record. The signer (`BundleSigner::sign`,
  `sign_audience`, `sign_trap_catalogue`) now takes the object it signs for and logs one `info`
  line, `bundle signed for publishing`, with kind, namespace, name, uid, version, content digest,
  `notAfter`, key ids and `signed_sha256` (the SHA-256 of the DSSE pre-authentication encoding sent
  to the signer), once both signatures return and before the bundle is written. Tests with a
  captured subscriber in `signing_log_tests.rs` and `signer_tests.rs`.
- `make admission-manifest` (renders the admission policies for the usernames in
  `ADMISSION_GITOPS_USERS`, each checked against `[A-Za-z0-9:._@-]`), `make admission-manifest-test`,
  `make release-assets-check` (every manifest and binary with its `.sigstore.json`) and
  `make release-assets-check-test`; all in `release-tests` and the Build workflow.
- `tests/manifests.rs`: the shipped admission manifest is what the startup check expects, and its
  policies cover every kind (and every status subresource) in the CRDs.
- e2e: `e2e_install::admission_policies_are_reported_installed`;
  `e2e_rbac::controller_may_get_the_two_admission_policies_and_nothing_more`; `e2e_admission`
  covers `SandboxTrapCatalogue` (a direct create refused, the GitOps identity admitted).

### Changed
- `make release-manifest` writes `notaio-<version>-admission.yaml`; `release-manifest-sign` signs
  it; `scripts/check_release_manifest.py` requires it (both policies, both bindings with `Deny`, the
  default identity, every CRD kind matched) and `release-manifest-test` proves a release without it,
  or with a copy missing a kind, fails. The upload job checks out the tree and runs
  `make release-assets-check` before uploading.
- `make kind-deploy` installs the admission policies before the controller starts, admitting the
  GitOps identity and the identity the suites run as; `kind-e2e-admission` no longer deletes them,
  so every suite runs under them. `e2e_admission` edits directly as a third identity, a cluster
  administrator by the `system:masters` group.
- `deploy/controller/10-rbac.yaml`: `get` on `validatingadmissionpolicies` and
  `validatingadmissionpolicybindings`, `resourceNames` the two shipped names only.
- Every signing and reconcile failure names its object: `error_policy` logs kind, namespace and
  name; the fail-open, name-taken, findings and Event lines carry the namespace; the OpenBao retry
  warning names the transit key and runs inside a `sign` span naming the object. The trap
  catalogue's own "published" line is replaced by the signing record.
- `crates/notaio/Cargo.toml`: `sha2` (already in the graph through `sandboxpolicy-bundle`, same
  version) for the record's digest.
- Docs: `docs/src/guides/install.md` (three manifests, the admission asset, the gauge),
  `docs/src/guides/observability.md` (the gauge, an alert, the signing record and how to match it
  against OpenBao's audit log), `deploy/admission/gitops-only.yaml` header,
  `docs/architecture.md`, the metrics reference (regenerated), `docs/air/mapping.yaml`.
- `docs/threat-model-mapping.md`: full pass, stamp bumped to ADR-0040. The T8.2 signing-key row
  names the record, the T8.2 silent-edit row the release asset and the check, the status row the
  gauge; a new "Not covered yet" row says the check judges shape, not the CEL expression.

### Why
The admission policies protect what notaio reads, but did not ship with a release and notaio could
not tell whether they were installed; the e2e suites ran without them except for their own. The
signer's audit log could not be matched against anything, because notaio recorded nothing of what
it signed.

### Tests
On the build host: `make fmt-check lint test manifests-check docs-reference-check bundle-deps-check
license-check air air-check release-tests` pass. `make kind-e2e-install`, `kind-e2e-rbac`,
`kind-e2e-admission` and `kind-e2e-traps` pass on kind (1.36, rootless podman), every suite with the
admission policies installed by `kind-deploy`. Not run: `make docs` (no Poetry on the build host),
and the other e2e suites.
## [2026-12-21 16:00] - A bundle version is taken only from a published envelope that verifies (ADR-0038)

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/reconcile.rs`, `audience.rs`, `traps.rs`: the previous bundle version is
  status's, which only notaio writes. The published ConfigMap (the trap catalogue's Secret) raises
  it only when its version annotation is above status and its envelope verifies under the
  controller's own public keys, both halves, names the object by namespace, name and `uid`, and
  carries exactly the annotated version and digest. The values (for an audience also `caSha256`
  and the tripwire mark) come from the signed payload, never the annotations. An annotation no
  envelope backs is ignored: status stands, a Warning Event `VersionAnnotationIgnored` names why,
  and it is counted. The trap catalogue's Secret data is read only when that check runs.
- `crates/sandboxpolicy-core` (`evaluate.rs`, `audience.rs`, `traps.rs`): `version_for` and
  `keepable_version`. Unchanged content keeps its previous version only up to 2^53 - 1; above it
  the object is `Ready=False, VersionExhausted`, as for a next version past the bound. The
  `VersionExhausted` message now says to recreate the object.
- `crates/sandboxpolicy-bundle/src/verify.rs`, `check_window`: refuses `meta.version` above 2^53 - 1
  (`BundleError::VersionOutOfRange`) and a `notAfter` not after `issuedAt`
  (`BundleError::InvertedWindow`), for policy, audience and trap catalogue bundles, before the
  clock checks. `conformance::error_name` maps both.
- **BREAKING for consumers matching `BundleError` exhaustively:** two new variants; the enum is not
  `#[non_exhaustive]`. mediatore must add the two arms (and its conformance runner the two names).
- `BundleSigner` (`signer.rs`): `trusted_keys()`, the signer's own public keys (development: from
  the seeds; OpenBao: `TransitSigner::trusted_keys`, a `read` of `transit/keys/<key>` for both keys,
  public keys only, cached five minutes, `parse_public_keys`).
- OpenBao policy (`dev/openbao/setup.sh`, the OpenBao signer guide, `deploy/controller/20-deployment.yaml`
  comment, developer guide): `read` on `transit/keys/notaio` and `transit/keys/notaio-mldsa`.
  `dev/openbao/check.sh` expects both reads allowed and a read of another key refused.
  A deployment without the `read` keeps signing; it continues each series from status alone.
- ADR-0002 (decisions 3 and 5), ADR-0004 (decision 2), ADR-0005 (decision 2) and ADR-0008
  (Consequences) amended 2026-12-21. `docs/architecture.md` "Monotonic version" rewritten (CALM
  step deferred).
- `docs/threat-model-mapping.md`: full pass, stamp bumped with ADR-0038. Rows changed: "notaio's
  own record, read back as input" (the annotation no longer sets a version; what remains), T5.4
  (the two verifier bounds), T8.2 (the OpenBao policy's `read`), the audience CA digest and
  tripwire rows (no annotation source), and "Downgrade protection at each consumer" (floor reset).
  No other row changed.
- `docs/src/guides/rotate-the-signing-key.md`: "Reset a consumer's version floor" (recreate the
  object through GitOps, or delete the consumer's floor entry).

### Added
- `docs/adr/0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md`, with
  its site stub, index row and nav entry.
- `crates/notaio/src/published.rs`: `needs_check`, `backed_policy_version`,
  `backed_audience_version`, `backed_trap_catalogue_version`, `Ignored`, `ignored_note`.
- Metric `notaio_version_annotation_ignored_total{kind}`, every kind present from zero.
- Conformance vectors `refused-version-above-max-safe` and `refused-not-after-before-issued-at` in
  the policy and audience suites (`make conformance`; the schemas are unchanged).

### Why
The version annotations on a published bundle object can be written by anyone who may write that
object, and the controller took a version from them whenever it was above status's. A raised
version with the digest copied from status was kept for the unchanged content, signed, and became
every consumer's floor, and near 2^53 - 1 no further version could be issued, so a tightening was
never delivered until the object was recreated. The signed envelope is the part of the published
object only notaio can make, so it is what the controller now trusts, and the verifier bounds
`meta` so a signer can no longer pin a floor out of reach.

### Tests
- Unit: `published_tests` (raised annotation with copied digest, other keys, one half only, another
  incarnation, expired envelope still counts, version above the bound, audience and catalogue),
  `evaluate_tests::a_matching_digest_never_keeps_a_version_above_max_safe`, the audience and trap
  catalogue equivalents, `openbao_tests` (key read parsing), `signer_tests`
  (`the_development_signer_trusts_exactly_its_own_two_keys`), `metrics_tests`.
- Integration: `crates/notaio/tests/version_annotation.rs`
  (`a_raised_annotation_with_a_matching_digest_does_not_move_the_version`, lost status recovers
  from a verifying envelope), `crates/sandboxpolicy-core/tests/version.rs`,
  `tests/bundle.rs::a_version_above_max_safe_is_refused`, `not_after_before_issued_at_is_refused`,
  and the audience and trap catalogue equivalents; the conformance suites.
- e2e: `e2e_bundle::a_forged_version_annotation_is_ignored_and_reported`.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): two `BundleError` variants.
- [x] Requires cluster rollout (CRDs, profiles or controller): the controller, and the OpenBao
  policy gains `read` on the two keys.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-21 16:00] - One undecodable object never stops a watch; CRD integer and timestamp bounds (ADR-0037)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0037-one-undecodable-object-never-stops-a-watch.md`, with its site stub, index row and
  nav entry.
- `crates/notaio/src/decode.rs`: watches and lists that decode one object at a time. Every watch
  lists and watches `DynamicObject` and converts each object to its kind on its own; an object
  that does not convert is skipped, logged at warning with its kind, namespace, name and the
  decode error, and counted. An object already cached that stops decoding is removed from the
  cache, as for a delete.
- Metric `notaio_undecodable_objects_total{kind}`, every watched kind present at 0 from the start.
- `crates/notaio/src/leader.rs`: `CACHE_FILL_TIMEOUT` (120 seconds), `LeadError`,
  `wait_for_cache` and `while_holding`.
- `docs/src/guides/observability.md`: the new counter and a `NotaioUndecodableObject` alert.
  `docs/src/guides/troubleshooting.md`: a skipped object, and a leader whose audience cache did not
  fill.

### Changed
- `crates/notaio/src/bin/crdgen.rs`: `uint32` fields get `maximum: 4294967295` and `uint64` fields
  `maximum: 9223372036854774784` (the largest float64 at or below `i64::MAX`) when their format is
  rewritten to `int64`; every `format: date-time` gets a pattern of the RFC 3339 forms jiff parses
  (years 0000 to 9998, upper case `T`, at most nine fractional digits, offsets within 23:59). The
  comment that said validation does not change is corrected. `deploy/crds/` regenerated.
- `crates/notaio/src/main.rs`: every controller and trigger watch, and the listener's caches, use
  the per-object watch (`Controller::for_stream`, `watches_stream`). The leader polls its Lease
  renewal from the moment it acquires it, concurrently with the audience cache wait, which is
  bounded by `CACHE_FILL_TIMEOUT`; on timeout it releases the Lease and exits with a named error.
- `crates/notaio/src/reconcile.rs`: the namespace's grants and policies are listed one object at a
  time, so one undecodable grant or policy no longer fails every reconcile in its namespace; an
  undecodable grant is never applied.
- `crates/notaio/Cargo.toml`: kube's `unstable-runtime` feature (for the stream API); dev-dependency
  `regex` (already in the graph through `tracing-subscriber`; MIT or Apache-2.0) and tokio's
  `test-util`.
- `docs/architecture.md`: the leader renews while its caches fill; one object cannot stop a watch.
- `docs/threat-model-mapping.md`: full pass, stamp bumped with ADR-0037; one row added to
  "Implemented here". No other row changed, no AIR control moved.
- `docs/src/reference/metrics.md` regenerated.

### Why
The CRD schema admitted values the controller's types refuse: a `u32` above `u32::MAX`, a
timestamp with ten fractional digits or a `+99:00` offset. kube's typed watcher decodes a list page
as a whole, so one such object kept a cluster-wide watch from ever filling: no policy reconciled,
the audience cache never filled while the leader waited on it without renewing its Lease, and
`/readyz` stayed 503. Admission now refuses those values, and the controller survives one that is
stored anyway.

### Upgrading
Apply the new CRDs before or with the controller. The API server now refuses an unsigned integer
above its type's maximum and a timestamp outside the pattern, including a lower case `t` or `z`
and a year of 9999. Such an object could not be decoded by the controller before either.

### Tests
- `crdgen_tests` (unit): every non-negative integer in every CRD has a maximum; the `u32` bound is
  `u32::MAX`; the `u64` bound survives float64 and fits int64; every timestamp has the pattern; what
  the pattern accepts jiff parses; what jiff refuses the pattern refuses; what the controller
  writes matches.
- `decode_tests` (unit) and `tests/decode.rs` (integration): a list page with one bad item yields
  the good ones and names the bad one; a store fills and is ready; an object that stops decoding
  leaves the cache; watch errors pass through.
- `leader_tests::the_lease_is_renewed_while_the_audience_cache_waits` (paused clock), and the
  cache that fills, the Lease lost while waiting, a watch that stopped.
- `metrics_tests`: the counter's series exist from the start and accumulate.
- `e2e_install`: an out-of-range integer and three timestamps jiff refuses are refused at admission
  (server-side dry run), with in-range controls admitted.

## [2026-12-21 16:00] - Endpoint rule paths and every authored list are bounded; L028 coverage matched in polynomial time (ADR-0039)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0039-endpoint-rule-paths-and-lists-are-bounded.md`, its site stub, index row and
  nav entry.
- `crates/sandboxpolicy-types/src/bounds.rs`: `MAX_RULE_PATH_BYTES` (1024),
  `MAX_RULE_PATH_SEGMENTS` (64, mediatore's `MAX_PATH_SEGMENTS`), `MAX_RULE_DOUBLE_STARS` (1),
  `MAX_RULES` (32), `MAX_ENDPOINTS` (16), `MAX_SCOPES` (32), `MAX_EXTRA_HEADERS` (16),
  `MAX_AUDIENCES` (32), `MAX_EGRESS` (64), `MAX_TOOLS` (64), `MAX_GROUPS` (64), `MAX_APPROVALS`
  (16). `crates/sandboxpolicy-api/src/ceiling.rs`: `MAX_CEILING_AUDIENCES` (160),
  `MAX_CEILING_EGRESS_HOSTS` (320), `MAX_CEILING_TOOLS` (320), five times the policy's, since a
  ceiling covers a composite and its four includes.
- Lint rule **L043**: a policy, audience, grant or ceiling list longer than its bound
  (`list_bound`, `lint_policy_bounds` in `crates/sandboxpolicy-core/src/lint.rs`; on an audience
  in `lint_audience`; on a grant's approvals in `lint_grant`; on a ceiling in `lint_exposure`,
  before any lookup into it).
- `crates/notaio/tests/crd_list_bounds.rs`: every list in `deploy/crds/` has `maxItems` (status
  lists, written by the controller alone, are named there and exempt), every rule path has
  `maxLength: 1024`, and each CRD bound equals its lint constant.
- `e2e_install`: `the_api_server_refuses_a_rule_list_or_path_past_its_bound`, a server-side dry
  run that 32 rules and a 1024-byte path are admitted and 33 rules or a 1025-byte path are
  refused with 422.

### Changed
- `rule_problem` (L017, and L007 on direct egress rules) refuses a rule path of more than 1024
  bytes, 64 non-empty segments or one `**` segment, as mediatore's `EndpointRule::validate`. It
  now returns `Option<String>`. The L017 meaning in `RULES` says so.
- `glob_covers` (`crates/sandboxpolicy-core/src/audience.rs`) is a dynamic program in
  `O(outer x inner)` time and `O(inner)` space with the same answers as before. `lint_grants`
  splits each definition rule once per grant, skips the rule comparison when either rule list is
  past its bound (L043), and leaves out a rule that fails L017 on either side.
- `evaluate` checks L043 on the policy as written and on each include it names (findings
  prefixed `includes[<name>].`) before composing, and stops with `Valid=False, InvalidPolicy`.
- CRDs (`make manifests`): `maxItems` on `SandboxPolicy.spec.subjects.groups`, `.audiences`,
  `.audiences[].scopes`, `.endpoints`, `.rules`, `.egress`, `.egress[].rules`, `.tools`;
  `SandboxAudience.spec.endpoints`, `.rules`, `.credential.extraHeaders`;
  `KnobGrant.spec.approvals`; `ExposureCeiling.spec.audiences`, `.audiences[].endpoints`,
  `.egressHosts`, `.tools`, `.approvals`; `SandboxTrapCatalogue.spec.ports`, `.host_stems`,
  `.host_suffixes`, `.variables` (the bounds L040 already enforced). `maxLength: 1024` on every
  rule `path`. `docs/src/reference/` regenerated.
- Conformance kit (`make conformance`): the payload schemas (`bundle-v4`, `bundle-v5`,
  `audience-bundle-v1` to `v3`) carry the same `maxItems` and `maxLength`, generated from the same
  types. The canonical form of every bundle is unchanged.
- Docs: `docs/architecture.md` (Evaluation), the glossary, and the policies, audiences, ceilings
  and grants concept pages state the bounds.
- `docs/threat-model-mapping.md`: full pass, stamp bumped with ADR-0039; one "Implemented here"
  row added for bounded evaluation cost. No other row changed: the checks they cite are the same,
  with more inputs refused. `docs/air/` unchanged (no AIR control moved; `make air-check` passes).

### Why
A definition rule with many `**` segments made the old recursive matcher take C(n + k, k) steps,
and no rule path or list had a size bound short of the object size limit, so the cost of one
evaluation, in the controller and in `notaio lint`, was chosen by whoever wrote the object, a team
included. The bounds sit far above what any policy writes, and make the worst L028 for one grant
about four million cell updates.

### Tests
- `audience_tests`: `glob_covers_matches_the_old_matcher_on_every_small_pattern` (every pair up
  to four segments over `a`, `b`, `*`, `**`, the old recursion kept as the oracle),
  `glob_covers_matches_the_old_matcher_on_generated_patterns` (20,000 seeded pairs),
  `glob_covers_is_polynomial` (14 `**` against 40 segments under 50 ms in debug),
  `l028_at_the_bounds_is_cheap_even_when_nothing_covers`, `l028_refuses_rule_lists_past_the_maximum`,
  `l028_never_compares_a_rule_past_the_path_bounds`,
  `l043_audience_lists_at_their_bound_pass_and_one_past_is_refused`.
- `lint_tests`: `a_rule_with_two_double_stars_is_refused`,
  `a_rule_path_past_the_segment_bound_is_refused`, `a_rule_path_past_the_byte_bound_is_refused`,
  `a_policy_grant_rule_with_two_double_stars_is_l017`,
  `the_rule_path_and_list_bounds_are_the_adr_values` (fails when a bound is raised), L043 at and one
  past each policy, grant and ceiling bound, `l043_is_in_the_rule_table`.
- `tests/evaluate.rs`: `a_policy_list_past_its_bound_is_invalid_and_never_compiled`,
  `an_include_list_past_its_bound_makes_the_composite_invalid`; the `RULES` count is 40.
- `make lint test manifests-check docs-reference-check conformance-check bundle-deps-check
  license-check air-check` pass.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): new `maxItems`/`maxLength` refuse
  objects past the bounds; `rule_problem` is crate-private, no public signature changed.
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-21 10:00] - A patch release is stamped from its tag, with no `Cargo.toml` bump (ADR-0009 amended)

**Author:** Erick Bourgeois

### Changed
- `Makefile`, `release-version`: the "Released without release prep" warning fires only when the
  tag's major.minor differs from the workspace version in `Cargo.toml` (any `-prerelease` or
  `+build` dropped before comparing). A patch on the same line is stamped with an ordinary log
  line. The stamping itself is unchanged: `Cargo.toml` set to the tag, `Cargo.lock` matched, the
  binary built `--locked`.
- `Makefile`: `SELF`, the Makefile's absolute path, so `release-version` calls `set-version`
  through it and the release path runs from a scratch copy of the workspace.
- `.github/workflows/build.yaml`: the test job runs `make release-version-test`; the comment on
  the stamping step says a patch release is stamped by design.
- `docs/adr/0009-release-and-supply-chain.md`: decision 6 amended 2026-12-21. Release prep bumps
  `Cargo.toml` and `Cargo.lock` only for a major or minor release.
- `docs/src/developer/index.md`: cutting a release says the same.
- `docs/threat-model-mapping.md`: full pass, stamp bumped to 2026-12-21; the image integrity row
  names `release-version-test`. No other row changed: the stamped version, the signatures, the
  SBOM and the manifests are what they were.

### Added
- `make release-version-test` (in `release-tests`): from a workspace seeded at 4.5.0, 4.5.1 and
  4.5.7-rc.1 are stamped with no warning; 4.6.0, 5.0.0 and 4.4.9 warn; after each, `Cargo.toml`
  says the tag and `cargo metadata --locked` holds.

### Why
The maintainer asked that a patch release not need a `Cargo.toml` bump: the release job already
stamps the tag into the binary, its embedded dependency tree, the image label and the release
assets, so a prep commit that only moved the patch digit added nothing, and skipping it raised a
warning that said nothing was wrong. A minor or major release still bumps `Cargo.toml` in its prep
commit, and still warns without one. v0.15.1 was prepared before this change and keeps its bump.

### Tests
`make release-version-test` passes, and fails against both wrong versions of the check: one that
always warns (the old behaviour) and one that never does. `make release-tests`, `make
license-check` and `make docs` (strict).

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: the release workflow and its Makefile targets.
- [ ] Documentation only

## [2026-12-22 10:00] - ci(dependabot): only a writer's approval releases a held update

**Author:** Erick Bourgeois

### Changed
- `.github/workflows/dependabot-auto-merge.yaml`: the Classify step runs `make dependabot-classify`
  from a checkout of the base branch, never the pull request, and passes the reviewer's login.
- `Makefile`: `dependabot-classify` looks up the reviewer's permission with the collaborators API
  (`gh api repos/<repo>/collaborators/<login>/permission`) and runs
  `scripts/dependabot_classify.py`; `dependabot-classify-test` runs its tests.
- `scripts/dependabot_classify.py` (new): the classification that was inline shell. An approval
  releases a held major or Poetry update only when the reviewer's permission is `admin`,
  `maintain` or `write`; an empty or failed lookup never counts. Otherwise the hold stays and the
  comment says whose approval did not count. patch, minor, SHA-only and Poetry rules unchanged.
- `scripts/test_dependabot_classify.py` (new), run by the Build workflow's test job.

### Why
A `pull_request_review` event fires for a review from any GitHub account, and the workflow took
any `approved` review as the maintainer's sign-off. Classification also moves out of the workflow
into a Makefile target, so it runs and is tested the same way locally
(`.claude/rules/github-workflows.md`).

### Tests
`make dependabot-classify-test`: 12 tests, including `an_approval_from_a_non_collaborator_keeps_the_hold`
and `a_maintainer_approval_releases_it`; 8 of them fail when the writer check is made to accept
anyone. CI only, no ADR: no controller, bundle or deployment change, and no row of
`docs/threat-model-mapping.md` describes this workflow.

## [2026-12-20 10:00] - Release v0.15.1

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.15.1 (`Cargo.toml`, `Cargo.lock`); the consume-a-bundle guide pins v0.15.1.
- `docs/src/guides/install.md`: the upgrade table gains a row (v0.13.0 to v0.15.0 go straight to
  v0.15.1, nothing to do first), the paragraph under it names v0.15.1, and an "Upgrading to
  v0.15.1" note says there is nothing for an operator or a consumer to change.

### Why
A patch release: no CRD, bundle schema, signed byte or public API change since v0.15.0. It ships
what landed on `main` since: `serde_json` 1.0.157 clearing RUSTSEC-2026-0649 and 0650 (#167),
`hex` dropped under ADR-0035 with the same digest output (#166), the `cargo update` of #179 (kube
5.3, ml-dsa 0.1.3, aws-lc-rs 1.20), serde-saphyr 3.0 (#180), the distroless base for glibc
deb13u6 (#181), gitleaks in CI (#168), and the README and install guide rewrites. ADR-0036 is
Proposed and has no code; it is not part of this release.

VEX review (`.claude/rules/vex-review.md`, release prep): the base tag
`gcr.io/distroless/cc-debian13:nonroot` still resolves to
`sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`, the digest on the
`FROM` line, so nothing to bump. The review ran against an image built on the build host from this
tree with the `cargo auditable` release binary (local image id
`sha256:180fc33d9c4451adb27272381c4cf0c7da1e5ec22b3b84ca9b8d4c318132c24b`, not pushed), Grype
database built 2026-12-20, status `valid`. Nothing was bumped, removed or added: 5 statements
stand.

### Tests
On the build host: `VEX_REVIEW_STRICT=1 make vex-review` (5 statements, 0 stale, 0 covering a
finding with a fix), `make vex-evidence` (5 hold for the release binary), `make vex-assemble` and
`make image-gate` (no vulnerabilities found), `make vex-evidence-test` and `make vex-review-test`,
the full gate (`fmt-check`, `clippy`, `test`, `manifests-check`, `docs-reference-check`,
`bundle-deps-check`, `conformance-check`, `license-check`, `air-check`) and `release-tests`;
`make docs` (strict) on the workstation.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): the controller image only, for the
  rebuilt base and dependencies; the CRDs are unchanged.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-19 09:00] - Distroless base bumped for glibc deb13u6; VEX review: the gettext statement removed

**Author:** Erick Bourgeois

### Changed
- `Dockerfile`: `gcr.io/distroless/cc-debian13:nonroot` from
  `sha256:46bae1955087b0be4992274c775bbc94896c664fad4a45c0ab0cbbb6d4cf47ea` to
  `sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`, the digest the tag
  resolves to today. No other file pins the base.

### Removed
- `.vex/CVE-2026-84243.json` (glibc gettext) and its `.vex/.evidence.json` entry. 5 statements
  remain.

### Why
The Build workflow on `main` failed at `make image-gate` after #179: the base's `libc6`
2.41-12+deb13u5 has a fixable High, CVE-2026-136270, and six fixable Medium or Low findings, all
fixed in 2.41-12+deb13u6. Unrelated to #179: any push would have failed. Under
`.claude/rules/vex-review.md`, with the Grype database built 2026-12-18 (status `valid`):
- The base tag had moved, and the new base ships `libc6` 2.41-12+deb13u6. A scan of it finds
  nothing with a fix.
- CVE-2026-84243 matched deb13u5 with the fix in deb13u6, and matches nothing in the new base, so
  its statement is stale.
- The five that stay (CVE-2010-4756, CVE-2018-20796 and CVE-2019-9192 in glibc; CVE-2026-102010
  and CVE-2026-95619 in the gcc-14 runtime) still match findings with no fix. No new statement
  was written.

### Tests
On the build host, with the `cargo auditable` release binary and an image built from it on the
new base:
- `VEX_REVIEW_STRICT=1 make vex-review`: 5 statements, 0 stale, 0 covering a finding with a fix.
- `make vex-evidence`: the 5 statements hold for the release binary.
- `make vex-assemble` (5 statements) and `make image-gate` with the VEX applied: no fixable
  High or Critical.
- `make vex-evidence-test` and `make vex-review-test` pass.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: a new base image; the VEX document goes from 6 statements
  to 5.
- [ ] Documentation only

## [2026-12-09 11:00] - README: How it works as a Mermaid diagram

**Author:** Erick Bourgeois

### Changed
- `README.md`, How it works: the box-drawing diagram is now a Mermaid flowchart, which GitHub
  renders. It also shows what the text diagram left out: a policy that fails the checks
  publishes nothing, and the signing keys stay in OpenBao.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-09 10:00] - README: short, plain, and up front about the cryptography

**Author:** Erick Bourgeois

### Changed
- `README.md` rewritten for a first-time reader (192 lines to about 140): what notaio is in two
  sentences, the four steps from Git to enforcer, a table of what it signs and connects with
  (hybrid Ed25519 and ML-DSA-65 in DSSE, non-exportable OpenBao transit keys, TLS 1.3 with
  `X25519MLKEM768`, SHA-256, 15-minute expiry) and what is still classical, what it refuses,
  the six resources, one example policy, where it fits in AgentSandbox, and the crates.
- The stale "v0 scaffold" status and badge are gone; the status says what runs today (a test
  cluster, mediatore verifying in shadow mode, the guest not verifying yet, the gateway open).
  The long Mermaid diagram moved out; `docs/architecture.md` keeps the full picture.
- Nothing about building or the code: the crates, `make` targets and toolchain are in the
  developer docs, linked from Contributing. Get started is links to the guides.

### Why
The README read like an architecture document. A reader landing on the repository could not
tell in a minute that notaio is a policy controller, what it signs with, or that it is
post-quantum.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-07 11:30] - serde_json 1.0.157, two RustSec advisories cleared

**Author:** Erick Bourgeois

### Changed
- serde_json 1.0.154 to 1.0.157 (`Cargo.lock`), and the requirement in all five crates raised
  to `1.0.157` so no build resolves back to an affected version.

### Why
`make deny` failed on `main` with RUSTSEC-2026-0649 (deserializing a `RawValue` from a `Map`
skips JSON validation) and RUSTSEC-2026-0650 (a crafted input bypasses the nesting limit and
overflows the stack). Both are published advisories; 1.0.157 clears them. serde_json produces
the bytes notaio signs, so the conformance kit was regenerated and compared: all 30 vectors and
the payload schema are byte for byte unchanged (`make conformance-check`). `make deny`,
`make bundle-deps-check`, clippy, the full test suite and `make manifests-check` pass.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Dependency update, no behaviour change

## [2026-12-07 10:00] - A dependency used for under 500 lines is brought in (ADR-0035)

**Author:** Erick Bourgeois

### Added
- ADR-0035: when the code notaio uses from a dependency is under 500 lines (non-blank,
  non-comment, non-test, reachable from what notaio calls, in the locked version), notaio writes
  or copies it instead, provided the crate then leaves the graph. Cryptography and TLS, types
  shared across a crate boundary, procedural macros and dev-dependencies are exempt. A copy keeps
  its copyright line and a `Derived from <crate> <version> (<licence>), <path>` comment, and is
  checked against RustSec at release prep, since cargo-audit no longer sees it.
- The rule in `.claude/rules/rust-style.md`, Dependency Management; the ADR on the docs site.
- `the_content_digest_is_lowercase_hex_sha256_of_the_canonical_contribution`, a known-answer
  test pinning the include `contentDigest` form, written before the change and green both sides.

### Changed
- `sandboxpolicy-core`: `content_digest` in `compose.rs` writes lowercase hex with `format!`, as
  `profile_digest` in the same crate already did; the `hex` dependency is removed and the crate
  is gone from the graph. The digest is unchanged.
- `docs/threat-model-mapping.md`: the known-vulnerabilities row says copied code is outside
  cargo-audit's view and how it is covered instead. Full pass, stamp bumped to ADR-0035; no
  other row changed (the include digest row holds: same value, now pinned by a test).

### Why
An audit of every direct dependency against its source in the cargo registry found `hex` used
for one call (about 40 reachable lines). Nothing else qualifies: `base64`'s `STANDARD` engine is
over 1,000 reachable lines and `kube`, `pem` and `serde-saphyr` pull it in anyway; `futures`,
`http-body-util`, `hyper-util`, `bytes`, `tokio-rustls` and `rustls-pki-types` stay in the graph
through `kube`, `hyper` or `rustls`; `prometheus-client`'s text encoder is over 1,700 lines;
`anyhow` relies on `unsafe`; the cryptography crates are exempt.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Code change with no behaviour change; dependency removed

## [2026-12-06 17:05] - Install guide: the upgrade path

**Author:** Erick Bourgeois

### Changed
- `docs/src/guides/install.md`, the Upgrading section: "The upgrade path" (which releases a
  controller may skip, the stops it may not, and who moves first, consumers or the controller),
  "Upgrade a running controller" (verify, carry the site edits, record every object's published
  state, CRDs then controller, the startup lines, compare after one bundle lifetime, step back),
  and a "Notes for each release" heading over the existing per-release notes.

### Why
The guide had a note per release but no path across several. The stops come from those notes:
v0.9.2 before `NOTAIO_BUNDLE_SCHEMA=v3` can go (v0.10.0 refuses to start with it), and v0.12.x
before v0.13.0 (the ML-DSA-65 transit key and `NOTAIO_OPENBAO_ML_DSA_KEY` exist there first).
v0.13.0 goes straight to v0.15.0: v0.14.0 changed only the bundle crate. The running-controller
sequence is the one a two-replica test cluster went through from v0.13.0 to v0.15.0 on
2026-12-06: the controller diff was the image alone, both replicas started with post-quantum key
exchange to the API server and OpenBao, still emitting bundle v4 and signing with both keys, and
the consumer kept admitting bundles under its hybrid requirement.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-06 09:20] - Release v0.15.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.15.0 (`Cargo.toml`, `Cargo.lock`); the consume-a-bundle guide pins
  v0.15.0; the install guide's upgrade section says what an operator and a consumer do for
  v0.15.0; ADR-0034, roadmap 06 and `ROADMAPS.md` say the key exchange setting shipped in v0.15.0.

### Why
A minor release, not a patch: it ships ADR-0034 (#163), the signed `keyExchange` for the upstreams
an audience or a direct egress entry names, with bundle schema v5 and `audience-bundle/v3`.
`EgressRule` and `AudienceDefinition` gain a field and `SchemaVersion` gains `V5`, which breaks a
struct literal and an exhaustive `match` in a consumer. The CRDs gain an optional field. No
published bundle changes until an author writes `keyExchange: hybrid-only`. mediatore needs this
tag for its roadmap 19 row K-2.

VEX review (`.claude/rules/vex-review.md`, release prep): the base tag
`gcr.io/distroless/cc-debian13:nonroot` still resolves to
`sha256:46bae1955087b0be4992274c775bbc94896c664fad4a45c0ab0cbbb6d4cf47ea`, the digest on the
`FROM` line, so nothing to bump. The review ran against an image built on the build host from this
tree with the `cargo auditable` release binary (local image id
`sha256:9364da51e5798555565cd0080b80d368e7c83f0e77e45dd5779d867d1f57f504`, not pushed), Grype
database built 2026-12-06, status `valid`. Nothing was bumped, removed or added: 6 statements
stand.

### Tests
On the build host: `VEX_REVIEW_STRICT=1 make vex-review` (6 statements, 0 stale, 0 covering a
finding with a fix), `make vex-evidence` (6 hold for the release binary), `make vex-assemble` and
`make image-gate` (no vulnerabilities found), the full gate (`fmt-check`, `clippy`, `test`,
`manifests-check`, `docs-reference-check`, `bundle-deps-check`, `conformance-check`,
`license-check`, `air-check`) and `release-tests`; `make docs` (strict) on the workstation.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): the bundle crate's public API as
  above; an additive optional CRD field; bundle schema v5 and `audience-bundle/v3`, used only when
  `keyExchange: hybrid-only` is written.
- [x] Requires cluster rollout (CRDs, profiles or controller): the release manifest's CRDs.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-06 08:59] - A signed key exchange setting for upstreams: bundle schema v5, audience-bundle/v3 (ADR-0034)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md`: ADR-0034, with
  its stub, index row and nav entry in `docs/src/adr/` and `docs/mkdocs.yml`.
- `crates/sandboxpolicy-types/src/key_exchange.rs`: `KeyExchange`, `hybrid-first` (the default) or
  `hybrid-only`, kebab-case, with `as_str`, `parse`, `is_hybrid_first`, `is_hybrid_only`; unit tests
  in `key_exchange_tests.rs`.
- `crates/sandboxpolicy-types/src/parts.rs`, `audience.rs`: `EgressRule.key_exchange` and
  `AudienceDefinition.key_exchange` (`keyExchange` in YAML and JSON), serialised only for
  `hybrid-only`, so `SandboxPolicy.spec.egress[]` and `SandboxAudience.spec` carry it.
- `crates/sandboxpolicy-bundle`: `SCHEMA_V5` (`sandbox.firestoned.io/bundle/v5`),
  `PAYLOAD_TYPE_V5` (`application/vnd.firestoned.sandboxpolicy.bundle.v5+json`),
  `SchemaVersion::V5`, `SchemaVersion::for_content`, `AUDIENCE_SCHEMA_V3`
  (`sandbox.firestoned.io/audience-bundle/v3`); `tests/key_exchange.rs`.
- Conformance kit: `bundle-v5.schema.json`, `audience-bundle-v3.schema.json`
  (`PAYLOAD_SCHEMA_V5_JSON`, `AUDIENCE_PAYLOAD_SCHEMA_V3_JSON`); seven policy vectors
  (`v5-accepted-key-exchange-hybrid-only`, `v4-accepted-key-exchange-absent`,
  `v5-refused-key-exchange-unknown`, `v5-refused-key-exchange-hybrid-first-written`,
  `v4-refused-key-exchange-under-v4`, `v5-refused-without-key-exchange`,
  `v5-refused-v5-under-v4-type`) and eight audience vectors
  (`accepted-key-exchange-hybrid-only-v3`, `accepted-registry-key-exchange-hybrid-only-v3`,
  `accepted-key-exchange-absent`, `refused-key-exchange-unknown`,
  `refused-key-exchange-hybrid-first-written`, `refused-v1-with-key-exchange`,
  `refused-v2-with-key-exchange`, `refused-v3-without-key-exchange`).

### Changed
- `content.rs`: `BundlePayload::new` writes the schema the content calls for, v5 when any egress
  entry (an include's too) is `hybrid-only`, v4 otherwise. `SCHEMA` and `PAYLOAD_TYPE` stay v4's.
- `verify.rs`: `verify_bundle` reads v4 and v5, and refuses a payload whose schema is not the one
  its content calls for (`Schema`, `check_content_schema`).
- `audience.rs`: `AudienceBundleContent::schema` is `v3` for a `hybrid-only` definition of either
  role; the existing schema check refuses `v1` or `v2` carrying the field and `v3` without it.
- `examples/conformance.rs`: the v4, `v1` and `v2` schema files are generated without
  `keyExchange` and are byte for byte unchanged.
- `deploy/crds/sandbox.firestoned.io.yaml`, `docs/src/reference/` (`make manifests`): the optional
  `keyExchange` enum on both CRDs, and the new vectors; `crates/notaio/src/reference.rs` names the
  new schema files.
- Struct literals of `EgressRule` and `AudienceDefinition` in tests and the conformance generator
  gain `key_exchange`.
- ADR-0002 (decisions 1, 2, 5), ADR-0026 (decision 9) and ADR-0022 (decision 3) amended;
  `docs/architecture.md`; `docs/src/concepts/bundle.md`, `audiences.md`, `policies.md`;
  `docs/src/guides/consume-a-bundle.md` (schema v5, `audience-bundle/v3`, API changes) and
  `install.md` (upgrade warning); roadmap 06 section 7 item 8 and `ROADMAPS.md`.
- `docs/threat-model-mapping.md`: full pass, stamp bumped to 2026-12-06 against ADR-0001 to
  ADR-0034. Rows corrected where they said v4 was the only schema (T5.4, subjects, includes) or
  named only `v1` and `v2` (registry). A new "Implemented here" row covers the signed setting, a
  "Supported, enforced elsewhere" row covers mediatore making the connection, and the quantum
  resistance gap now covers upstream traffic left on `hybrid-first`. Trigger questions: the
  bundle format changed (T5.4 rows updated) and there is a new consumer-facing contract
  (Supported row). No lint rule, knob, ceiling, RBAC, admission, listener or credential changed,
  `registry.rs` and `builtin.rs` are untouched, and no control moved in `docs/air/`.

### Why
mediatore roadmap 19 register row K-2: its per-upstream `key_exchange` (its ADR-0087 decision 4)
could not reach audiences from signed bundles or a policy's direct egress, because notaio's schema
had no field for it. The author of the audience or policy decides it, so it is signed inside the
content. A top-level field would break ADR-0027's forward rule: a consumer ignoring `hybrid-only`
falls back to a classical handshake. The setting therefore moves the bundle to a schema an older
consumer refuses. The content chooses that schema (ADR-0022's precedent), so no bundle without the
field changes. Post-quantum rule; T5.4 applied to the setting.

### Tests
On the build host: `make fmt-check`, `make clippy`, `make test`, `make manifests-check`,
`make docs-reference-check`, `make conformance-check`, `make bundle-deps-check` and
`make license-check` pass. `tests/key_exchange.rs` and `key_exchange_tests.rs` were red before the
implementation.

### Impact
- [x] Breaking change (public API: `EgressRule` and `AudienceDefinition` gain a field, so struct
      literals change; `SchemaVersion` gains `V5`, breaking an exhaustive `match`. Bundle schema:
      v5 and `audience-bundle/v3` are new, refused by consumers on v0.14.0 or earlier, and used
      only when an author sets `keyExchange: hybrid-only`)
- [x] Requires cluster rollout (CRDs gain an optional field)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-06 09:00] - Release v0.14.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.14.0 (`Cargo.toml`, `Cargo.lock`); the consume-a-bundle guide pins
  v0.14.0; the install guide's upgrade section says what a consumer changes when it moves its
  pin; roadmap 06 and `ROADMAPS.md` say the audit shipped in v0.14.0.

### Why
A minor release, not a patch: `conformance::BundleKind` gained `TrapCatalogue`, which breaks an
exhaustive `match`, and the one-key signing helpers are deprecated `since = "0.14.0"`. It ships
the roadmap 06 audit (#159), the docs without ADR citations (#160) and the rebuilt base image
with its VEX review (#161). The controller, the CRDs and the bundle format are unchanged from
v0.13.0.

### Tests
On the build host, from this branch: the full gate (`fmt-check`, `clippy`, `test`,
`manifests-check`, `docs-reference-check`, `bundle-deps-check`, `conformance-check`,
`license-check`, `air-check`) and `release-tests`; `make docs` (strict). The VEX review of the
image is #161's: six statements, none stale, none hiding a fix, `image-gate` green. mediatore
builds and passes its suite against this content through a cargo patch, with its trap
catalogue arm and the `_with` helpers.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): the bundle crate's public API, as
  above; no CRD or bundle schema change.
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-05 20:55] - Distroless base bumped; VEX review: the 13 OpenSSL statements removed

**Author:** Erick Bourgeois

### Changed
- `Dockerfile`: `gcr.io/distroless/cc-debian13:nonroot` from
  `sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2` to
  `sha256:46bae1955087b0be4992274c775bbc94896c664fad4a45c0ab0cbbb6d4cf47ea`, the digest the tag
  resolves to today. No other file pins the base.

### Removed
- `.vex/`, `.vex/.evidence.json`: the statements for CVE-2026-35190, CVE-2026-84785,
  CVE-2026-84786, CVE-2026-88822, CVE-2026-88823, CVE-2026-95691, CVE-2026-95692,
  CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 and
  CVE-2026-124709, with their evidence entries. 6 statements remain.

### Why
Release prep for v0.14.0, under `.claude/rules/vex-review.md`, against an image built from this
branch on the build host with the Grype database built 2026-12-05 (status `valid`):
- The new base ships `libssl3t64` 3.5.10-1~deb13u1, the fix the 13 OpenSSL statements waited on
  (review of 2026-12-05 14:40). A scan with no VEX applied matches none of them.
- The six that stay (CVE-2010-4756, CVE-2018-20796, CVE-2019-9192 and CVE-2026-84243 in glibc;
  CVE-2026-102010 and CVE-2026-95619 in the gcc-14 runtime) still match findings Debian marks
  `not-fixed` or `wont-fix`. None covers a finding that has a fix, and the base is already the
  newest published, so there is nothing further to bump.
- The scan shows no new fixable High or Critical, so no new statement was written.

### Tests
On the build host, with the `cargo auditable` release binary and the image built from it:
- `VEX_REVIEW_STRICT=1 make vex-review`: 6 statements, 0 stale, 0 covering a finding with a fix.
- `make vex-evidence`: the 6 statements hold for the release binary.
- `make vex-assemble` (6 statements) and `make image-gate` with the VEX applied: no fixable
  High or Critical.
- `make vex-evidence-test` and `make vex-review-test` pass.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: a new base image; the VEX document goes from 19 statements
  to 6.
- [ ] Documentation only

## [2026-12-05 20:30] - Docs pages stop citing ADRs; roadmap 06's unverified items checked

**Author:** Erick Bourgeois

### Changed
- The hand-written pages of the documentation site (guides, concepts, the security and developer
  pages, the glossary, the home page) no longer mention ADRs: about 110 citations and links
  removed, the reason stated in a plain clause or linked to a concept page where it matters. Log
  lines quoted verbatim keep what the controller prints. `.claude/rules/documentation.md` makes
  it a rule.
- `docs/src/guides/troubleshooting.md`: the exact error a post-quantum-only controller gets from
  a classical server (`TLS handshake: received fatal alert: HandshakeFailure`).
- `docs/src/guides/consume-a-bundle.md`: stepping notaio back to v0.12.x also stops the trap
  catalogue bundle, which v0.12.x predates.
- Roadmap 06 (S12) and the threat model mapping: notaio's TLS stack verifies ML-DSA server
  certificates, checked rather than assumed.
- The previous entry's Impact corrected: adding `BundleKind::TrapCatalogue` is breaking for an
  exhaustive `match`.

### Why
The maintainer asked that guides and docs not cite ADRs directly. Three claims of the previous
change were unverified; each is now checked.

### Tests
By hand on the build host, 2026-12-05:
- rustls 0.23.48 on `aws-lc-rs` (notaio's versions), against OpenSSL 3.5 serving an ML-DSA-65
  CA and leaf: handshake succeeds with `X25519MLKEM768`; refused with `UnknownIssuer` under a
  different ML-DSA-65 CA. ML-DSA-44, 65 and 87 are in the provider's verification algorithms.
- A client offering only `X25519MLKEM768` against a server offering only `X25519`:
  `received fatal alert: HandshakeFailure`; with every group offered, `X25519`.
- The v0.12.0 `choose_signer` signs Ed25519 alone with `NOTAIO_OPENBAO_ML_DSA_KEY` unset.
- mediatore builds against this branch through a cargo patch: the `_with` swap is clean, and
  its conformance runner fails on the new `BundleKind` variant (fixed on its side at its pin
  bump).
`make docs` (strict) passes.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-05 19:14] - Roadmap 06 audit: downgrade vectors for every signed artifact, `Any` for trap catalogues, the external sites surveyed

**Author:** Erick Bourgeois

### Added
- `floor::accept_trap_catalogue_with`: a trap catalogue consumer can step back to `Any` by name,
  as policy and audience consumers already could (`accept_with`, `accept_audience_with`).
  `accept_trap_catalogue` delegates to it under the default, `Hybrid`.
- Conformance kit: `BundleKind::TrapCatalogue` (`trapCatalogue` in the JSON), and eight vectors in
  `hybrid-vectors.json` (12 to 20): the trap catalogue accepted hybrid, refused with its ML-DSA
  half stripped, either half forged, or Ed25519 alone; the audience suite gains its stripped and
  forged-half vectors. Tests require every kind to carry an accepted hybrid vector and a
  `HybridIncomplete` refusal.
- Roadmap 06 section 8: the external sites (S8 to S12) surveyed against upstream on 2026-12-05,
  each with the issue it waits on. S11 (the ServiceAccount token notaio presents to OpenBao) and
  S12 (the server certificates notaio checks) were not in the first survey.
- `docs/src/guides/consume-a-bundle.md`: "Move to hybrid, and back", the forward order and the
  rollback order (every consumer to `Any` first, then notaio, which since v0.13.0 means restoring
  the ML-DSA key or running v0.12.x).

### Changed
- A conformance key's `algorithm` is required; a key without one no longer parses as Ed25519
  (post-quantum rule, item 3).
- `sign_bundle`, `sign_audience_bundle` and `sign_trap_catalogue_bundle` are deprecated (since
  0.14.0) in favour of the `_with` variants with both signers (rule, item 2). Not removed, so
  consumers keep compiling. Production never called them.
- `tls::current()` falls back to the post-quantum-only provider when none is installed, so a
  client built before `install()` fails closed (ADR-0031). Latent: `run_controller` installs it
  first.
- ADR-0030 amended again (2026-12-05) for the above; ADR-0002, ADR-0004, ADR-0008 and ADR-0014
  amended to say two keys and the `_with` variants; `docs/architecture.md`, `SECURITY.md`, the
  deployment comment and `.claude/rules/post-quantum-cryptography.md` say `Hybrid` by default,
  `Any` by name only.
- Guides (OpenBao signer, key rotation, troubleshooting, install, platform audiences, developer,
  bundle concepts): two keys where they said one, rotation of `notaio-mldsa` with its own pin,
  start-up failures for a missing ML-DSA key and for a server with no post-quantum group.
- Roadmap 06: section 2 dated as the 2026-12-03 survey, phases 2 to 6 marked as replaced by
  section 7, phase 6's last step marked dropped, "Done when" rewritten for `Any` as the rollback
  path. `ROADMAPS.md` row and M4 entry updated.
- Threat model mapping: full pass, stamp bumped.

### Why
An audit of the tree against the post-quantum rule after v0.13.0 found no regression, but the trap
catalogue (ADR-0033) had no downgrade vector and no `Any` rollback through the floor, the kit
inferred Ed25519 from a missing field, one-key signing helpers stayed public, and the docs still
described one signing key in a dozen places.

### Tests
On the build host: `fmt-check`, `clippy`, `test`, `manifests-check`, `docs-reference-check`,
`bundle-deps-check`, `conformance-check`, `license-check`, `air-check` pass; `make docs` (strict)
passes. New: `tests/traps.rs` (Ed25519-only catalogue refused by default, accepted under `Any`;
hybrid accepted under both), `tests/conformance.rs` (every kind has its hybrid and downgrade
vectors; a key without `algorithm` fails to parse), `tls_tests.rs` (no installed provider offers
post-quantum groups only). The TLS tests were written alongside the fix, not before it.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): `conformance::BundleKind` gained
  `TrapCatalogue`, so an exhaustive `match` on it no longer compiles (mediatore's conformance
  runner, found 2026-12-05). The deprecations warn; a consumer building with `-D warnings` must
  move to the `_with` variants when it takes this release.
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: the conformance kit's JSON (a new kind, eight vectors, a
  required field).
- [ ] Documentation only

## [2026-12-05 20:40] - The script targets run on any machine: a pinned virtualenv for PyYAML

**Author:** Erick Bourgeois

### Added
- `.github/requirements/scripts.in`, `scripts.txt`: PyYAML, hash-pinned, for the scripts under
  `scripts/` that read YAML.
- `Makefile`: `python-tools` uses the system `python3` when it already has PyYAML, and otherwise
  creates `.tools/venv` from that file (`--require-hashes`);
  `release-tests` runs every offline test of the release path in one command
  (`release-manifest-test`, `release-binary-assets-test`, `check-version-test`,
  `set-version-test`).

### Changed
- `Makefile`: `air`, `air-check` and `release-manifest-test` run their script with the Python
  `python-tools` chose.

### Why
`make release-manifest-test` and `make air-check` failed on a stock Python with
`ModuleNotFoundError: No module named 'yaml'`: they only ran where PyYAML happened to be
installed (the build host, a GitHub runner). So the release check could not be run on a laptop
before a release, and the five-against-six CRD failure of v0.13.0 was first seen in the release
build itself. The workflow rule is that a target works the same locally and in CI
(`.claude/rules/github-workflows.md`); these two did not.

### Tests
On macOS with a Python that has no PyYAML (the virtualenv), on the build host (system PyYAML,
no virtualenv created) and in a `python:3.11-slim` container (the virtualenv):
`make release-tests`, `make air-check`, the two VEX checker suites and `license-check` pass, and
`release-manifest-test` fails when the expected CRD count is set wrong.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: build tooling.
- [ ] Documentation only

## [2026-12-05 18:40] - The release manifest check expects six CRDs

**Author:** Erick Bourgeois

### Fixed
- `scripts/check_release_manifest.py`: `notaio-<version>-crds.yaml` holds six
  CustomResourceDefinitions, not five. `SandboxTrapCatalogue` (ADR-0033) added the sixth, and
  the check was not updated with it, so `make release-manifest-test` failed in the Build
  workflow on `main` and on the v0.13.0 release run, which then published no image, manifest or
  binary.
- `README.md`, `docs/src/index.md`, `docs/src/guides/install.md`: "the six CRDs".

### Why
The trap catalogue change was gated with lint, test, the generated-file checks and every e2e
suite, but not with the release-path tests the Build workflow also runs
(`release-manifest-test`, `release-binary-assets-test`, `check-version-test`,
`set-version-test`). All four pass now.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: release tooling. The v0.13.0 tag and release are deleted
  and created again on the commit that carries this fix; a consumer that pinned the first
  v0.13.0 by commit refreshes its lock.
- [ ] Documentation only

## [2026-12-05 17:30] - Trap catalogue and the K5.3 amendment brought onto release N+1; filelock 4.3.0

**Author:** Erick Bourgeois

### Changed
- The two entries of 2026-12-05 10:00 and 10:30 below (ADR-0028 amended, ADR-0033) were written
  against v0.12.1. They are now on the tree where hybrid signatures are required (ADR-0030,
  release N+1), and ship in v0.13.0.
- `crates/notaio/src/signer.rs`: `sign_trap_catalogue` uses the signer as it is now, both keys
  always; the `is_hybrid` it came with is not brought back.
- `crates/sandboxpolicy-bundle/tests/traps.rs`: every catalogue is signed with Ed25519 and
  ML-DSA-65 and verified with the defaults. New tests: the defaults refuse a catalogue carrying
  either half alone, a consumer with the Ed25519 key alone refuses a hybrid catalogue,
  `accept_trap_catalogue` refuses an Ed25519-only catalogue and leaves the floor untouched, and
  `Any` accepts one only when asked for by name.
- ADR-0033 (decision 4), `docs/src/guides/trap-catalogue.md`: the catalogue bundle always carries
  both signatures and its consumer trusts both keys. There is no `accept_trap_catalogue_with`: no
  catalogue signed with Ed25519 alone has ever been published, so there is no legacy to accept.
- `docs/threat-model-mapping.md`: the rows of both changes merged into the pass of 2026-12-04
  for ADR-0030; the post-quantum row names the catalogue verifier and its floor entry point.
  Stamp 2026-12-05, ADR-0001 to ADR-0033.
- `.github/requirements/poetry.txt`: filelock 3.32.2 to 4.3.0, recompiled with the command in the
  file's header (Python 3.11, linux). Dependabot's own recompile dropped the packages Python 3.11
  needs, for the third time, and its docs build failed on a hash-checked install.
- The release prep entry for v0.13.0 below lists what the release now carries.

### Tests
fmt-check, clippy, `make test`, deny, manifests-check, docs-reference-check, policy-lint,
bundle-deps-check, conformance-check, air-check and the two VEX checker suites; license-check and
`make docs`. `pip install --require-hashes` of the recompiled file in `python:3.11-slim`.
`make kind-e2e-ci E2E_SUITE=all` on a fresh kind cluster: ten suites, `traps` among them.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): none beyond the two entries below
  and release N+1; a new kind and a new payload type are additions.
- [x] Requires cluster rollout (CRDs, profiles or controller): the CRDs gain `SandboxTrapCatalogue`.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-05 17:00] - Post-quantum defaults: hybrid conformance suites, `Any` kept, PQ TLS required

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/conformance.rs`: `TrustedKey` gains `algorithm` (`ed25519` when
  absent); `Suite::keys` and `AudienceSuite::keys` load each key as its algorithm;
  `run` and `run_audience` verify under the defaults (`Hybrid`), no longer `Any`.
- `crates/sandboxpolicy-bundle/examples/conformance.rs`, `conformance/vectors.json`,
  `conformance/audience-vectors.json`: every policy and audience envelope signed Ed25519 and
  ML-DSA-65; `trustedKeys` lists one key of each algorithm; an untrusted envelope has no trusted
  half; `refused-forged-signature` is now `HybridIncomplete`. `hybrid-vectors.json` unchanged.
- `crates/sandboxpolicy-bundle/tests/conformance.rs`: both suites trust a key of each algorithm;
  every accepted vector, its ML-DSA half stripped, is refused `HybridIncomplete`.
- `crates/notaio/src/cli.rs`, `cli_tests.rs`, `main.rs`: `NOTAIO_TLS_REQUIRE_PQ` unset or empty is
  on; `false` or `0` allows a classical fallback and logs a `warn` at startup.
- `crates/notaio/src/reference.rs`, `docs/src/reference/`: the variable's default and the
  conformance kit's keys.
- `deploy/controller/20-deployment.yaml`: the commented example is now the opt-out.
- `Makefile`, `.github/workflows/e2e.yaml`: kind 0.33.0, node `kindest/node:v1.36.4` pinned by
  digest (Kubernetes 1.31 offers no post-quantum group).
- ADR-0030 and ADR-0031 amended; roadmap 06, `ROADMAPS.md`, `docs/architecture.md`, the install,
  OpenBao signer and consume-a-bundle guides, `deploy/admission/gitops-only.yaml` comment.
- `docs/threat-model-mapping.md`: full pass, stamped 2026-12-05. Rows changed: T8.2 signing key
  (key exchange required), PQ TLS (required by default, the opt-out an accepted risk), PQ
  signatures (suites hybrid, `Any` as the rollback path), "Resistance to a quantum attacker"
  (mediatore ADR-0085; TLS classical only by opt-out). Every other row checked, no change.

### Why
Roadmap 06 follow-ups once core's broker required hybrid (mediatore ADR-0085). The conformance
suites now test what consumers get by default. `Any` is kept because removing it removes the
rollback path (consumers step back before notaio may). PQ TLS fails closed, per the
post-quantum rule; every supported Kubernetes and OpenBao 2.7 offer `X25519MLKEM768`.

### Impact
- [x] Breaking change (public API): `conformance::TrustedKey` has a new field; the suites'
  envelopes carry two signatures, so a consumer runner must load keys by `algorithm`.
- [x] Requires cluster rollout (controller): against Kubernetes before 1.33 or OpenBao before 2.7,
  set `NOTAIO_TLS_REQUIRE_PQ=false` before upgrading.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-05 15:30] - CI reviews the VEX statements on every published image

**Author:** Erick Bourgeois

### Added
- `scripts/check_vex_review.py`, `scripts/test_check_vex_review.py`: compares `.vex/` with a Grype
  scan that applied no VEX. Names each statement no finding matches (stale) and each statement
  covering a finding that has a fix, with the package and the fixed version. A scan with no
  findings or an invalid database is an error, never a list of stale statements.
- `Makefile`: `vex-review IMAGE=<image@digest>` (the scan, then the check; `VEX_REVIEW_STRICT=1`
  fails on a finding) and `vex-review-test`.
- `.github/workflows/build.yaml`: `make vex-review-test` beside the evidence checker's tests, and
  `make vex-review` in the scan job before the gate, as warning annotations.
- `.gitignore`: `grype.review.json`.

### Changed
- `.claude/rules/vex-review.md`: says what CI does and what stays a person's job (whether the
  base tag has moved; reading the warnings).

### Why
The rule alone relies on someone opening the repository. With 13 statements waiting on a rebuilt
base image, each Build run on `main` now says so until the base is bumped and they are removed.
It warns and does not fail: a statement with checked evidence is allowed to wait for a base that
does not exist yet, and a red `main` for it would hide a real gate failure.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: build tooling and CI.
- [ ] Documentation only

## [2026-12-05 14:40] - VEX review: 15 statements removed

**Author:** Erick Bourgeois

### Removed
- `.vex/`, `.vex/.evidence.json`: the statements for CVE-2026-5435, CVE-2026-6238,
  CVE-2026-6368, CVE-2026-6791, CVE-2026-18374, CVE-2026-19499, CVE-2026-19542, CVE-2026-27171,
  CVE-2026-76844, CVE-2026-77117, CVE-2026-80489, CVE-2026-85091, CVE-2026-86805, CVE-2026-95818
  and CVE-2026-97399, with their evidence entries. 19 statements remain.

### Why
The first review under `.claude/rules/vex-review.md`, against
`ghcr.io/firestoned/notaio@sha256:6ceff9cc05beca484a4f5f2c60d54b29de44c37a4f53946c73bd159514584c7c`
(the image built from `main` on 2026-12-05) with the Grype database built 2026-12-05:
- The base tag `distroless/cc-debian13:nonroot` still resolves to the digest in the `Dockerfile`:
  nothing to bump.
- A scan with no VEX applied matches none of the 15: twelve are fixed by the base's glibc
  2.41-12+deb13u5, two by its zlib, and the database no longer lists CVE-2026-76844 (zlib) for
  Debian 13. Earlier base bumps took the fixes; the statements hid nothing.
- The 13 OpenSSL statements cover findings with a fix (3.5.10) that no published base has yet:
  they stay until the base moves. The six others (glibc, libstdc++) cover findings Debian has not
  fixed.

`make vex-evidence` holds with 19 statements and `make image-gate` passes on that image.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: the VEX document goes from 34 statements to 19.
- [ ] Documentation only

## [2026-12-05 14:10] - Rule: review VEX statements against what is available now

**Author:** Erick Bourgeois

### Added
- `.claude/rules/vex-review.md`: at every release, base image bump, `.vex/` change and
  `make image-gate` failure, compare the statements with a scan that applies no VEX and with the
  base tag's current digest. A statement that covers a finding whose fix is in a published base
  means bump the base; a statement no scan matches is removed with its evidence entry.
- `CLAUDE.md`: the rule in the list.

### Why
`make vex-evidence` proves a statement is still true of the binary, not that it is still needed
or that its finding still has no fix. The 13 OpenSSL statements of 2026-12-05 wait on a rebuilt
base image, and nothing would have said when that base arrived.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-05 13:30] - VEX for 13 OpenSSL findings in the base image

**Author:** Erick Bourgeois

### Changed
- `.vex/`: one statement each for CVE-2026-35190, CVE-2026-84785, CVE-2026-84786,
  CVE-2026-88822, CVE-2026-88823, CVE-2026-95691, CVE-2026-95692, CVE-2026-107493,
  CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 and CVE-2026-124709, all in
  the base image's `libssl3t64` (OpenSSL 3.5.9, fixed in 3.5.10).
- `.vex/.evidence.json`: each rests on `libraries_not_linked`: `libssl.so.3` and
  `libcrypto.so.3`. `make vex-evidence` holds with 34 statements.

### Why
The Build workflow on `main` failed at `make image-gate`: Debian published OpenSSL 3.5.10, so ten
High findings in the base image became fixable. The `distroless/cc-debian13:nonroot` tag still
resolves to the pinned digest, so there is no rebuilt base to bump to yet. notaio does not load
OpenSSL: its TLS is rustls with `aws-lc-rs` compiled in (ADR-0031), its signatures are pure Rust,
and the binary's `DT_NEEDED` has neither library, which CI re-checks on every pull request
(ADR-0012). The statements stay true after the base is bumped; the findings then disappear on
their own.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only: the VEX document attested to the image and attached to the
  release gains 13 statements.
- [ ] Documentation only

## [2026-12-05 12:50] - Release prep for v0.13.0

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: workspace version 0.13.0.
- `docs/src/guides/consume-a-bundle.md`: the pin example at `v0.13.0`.
- `.github/community/06-post-quantum-cryptography.md`, `ROADMAPS.md`, ADR-0030: release N+1 is
  shipped in v0.13.0, no longer "built, to merge once consumers require `Hybrid`".

### Why
v0.13.0 is release N+1 of ADR-0030 (decision 7, step 4): `SignatureRequirement::Hybrid` is the
default of the bundle crate's verifier, and the controller refuses to start with an Ed25519 key
alone. A minor release because it breaks both sides on purpose.

It also carries (added to the release after this entry was written):
- `SandboxTrapCatalogue` (ADR-0033): a sixth kind, signed under its own payload type and
  published as a Secret in notaio's own namespace, opt-in with `NOTAIO_TRAP_CATALOGUE`. The CRDs
  change, so apply them before the controller.
- ADR-0028 as amended: a registry whose credential is placed in the proxy counts under K5.3
  again. A `hardened` or `standard` policy that grants one beside its audience gets `L005` and
  stops publishing: move the credential to the gateway or add a K5.3 `R2` grant before upgrading.
- The VEX review (ADR-0012, decision 6) and the 13 OpenSSL statements.

Before upgrading (the install guide has the order):
- The controller needs the `mldsa-65` transit key and `NOTAIO_OPENBAO_ML_DSA_KEY` (the shipped
  deployment sets it to `notaio-mldsa`), or the ML-DSA seed with the development signer. Without
  it the controller does not start, and names the missing variable.
- A consumer trusts the ML-DSA public key before it pins v0.13.0. One that trusts the Ed25519
  key alone refuses every bundle (`HybridIncomplete`) unless it asks for `Any` by name.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): the verifier's default and the
  controller's required configuration. The bundle format and the CRDs are unchanged.
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller image, after the
  ML-DSA key is in place.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-05 10:30] - SandboxTrapCatalogue, the deployment's trap catalogue signed (ADR-0033)

**Author:** Erick Bourgeois

### Added
- ADR-0033: a sixth kind, `SandboxTrapCatalogue`, for mediatore's ADR-0080 `bundle` source.
- `crates/sandboxpolicy-types/src/traps.rs`: `TrapCatalogue` and its parts, mediatore's wire type
  field for field (snake_case, unknown fields refused), with the consumer's bounds as `faults()`
  and `validate()`.
- `crates/sandboxpolicy-api/src/traps.rs`: the CRD (`sbtraps`), `deploy/crds` regenerated.
- `crates/sandboxpolicy-core/src/traps.rs`: lint `L040` to `L042` and `evaluate_trap_catalogue`
  (findings name the field and index, never an entry).
- `crates/sandboxpolicy-bundle/src/traps.rs`: payload type
  `application/vnd.firestoned.sandboxtrapcatalogue.bundle.v1+json`, schema
  `sandbox.firestoned.io/trap-catalogue-bundle/v1`, sign and verify (bounds checked at
  verification, unmodelled members refused); `floor.rs`: `traps/<name>`,
  `next_trap_catalogue_floor`, `check_trap_catalogue`, `accept_trap_catalogue`.
- `crates/notaio/src/traps.rs`: the reconciler, publishing the Secret `<name>-traps` (key
  `traps.dsse.json`) in the controller's own namespace, only under `NOTAIO_TRAP_CATALOGUE`;
  `BundleSigner::sign_trap_catalogue`; `notaio lint` checks the kind.
- `deploy/trap-catalogue/notaio-traps.yaml` (opt-in Role), `examples/sandboxtrapcatalogue.yaml`,
  `docs/src/guides/trap-catalogue.md`.

### Changed
- `deploy/admission/gitops-only.yaml`: the kind and its status in both policies.
- `docs/architecture.md`, `ROADMAPS.md`, "the six kinds" across the docs site.
- `docs/threat-model-mapping.md`: full pass, stamp to ADR-0033. `docs/air/` unchanged: no existing
  control moved.

### Why
mediatore's catalogue must be signed, replay-protected and readable by its broker alone, never by a
tenant or the `view` role (mediatore ADR-0080 decisions 2 and 3).

### Tests
`tests/traps.rs` (bundle: golden digest, payload types, bounds, floor, hybrid), `traps_tests.rs`
in types and core, the `notaio lint` test, `cli_tests`. On kind: `e2e_traps` (new suite,
`make kind-e2e-traps`, in `E2E_SUITES` and the e2e workflow matrix) and `e2e_rbac` (no Secret
access without the opt-in Role), both passed on the build host with podman.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-05 10:00] - A registry credential placed in the proxy counts under K5.3 (ADR-0028 amended)

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-core/src/audience.rs`: `is_pull_only_registry` is `role: registry` and
  either `credential.backend: none` or `credential.placement: gateway`; a registry whose credential
  is placed in the proxy is counted by `L005` again.
- `crates/sandboxpolicy-core/src/lint.rs`: the comments and the `L005` message say which registries
  are left out.
- `docs/adr/0028-a-pull-only-registry-is-outside-the-audience-set.md`: amended 2026-12-04
  (decision 1, consequences, the STRIDE table, an "Amendment of 2026-12-04" section).
- `docs/architecture.md`, `docs/src/guides/install.md`, `docs/src/guides/write-a-policy.md`: the
  rule as amended, and what to do before upgrading.
- `examples/sandboxaudience-registry.yaml`: says why its gateway placement keeps it out of K5.3.

### Why
v0.11.1 left every registry out of the K5.3 count because its credential is the puller's, not
the workload's. A credential placed in the proxy is in the pool VM's memory for the claim (the
`L029` warning), where root on the VM can read it, so the sandbox does hold a token for that
registry. With every registry uncounted a `hardened` policy could grant any number of them. A
registry with no credential, or with its credential at the gateway, puts nothing in the VM and
stays exempt.

### Tests
`crates/sandboxpolicy-core/tests/evaluate.rs`: a registry at the gateway and a team's at the
gateway are not counted, a registry and a team's in the proxy are (both failed before the change),
a registry with no credential is not counted at either placement.

### Threat model
Full pass over `docs/threat-model-mapping.md`, stamp bumped to 2026-12-04: the K5.3 row names the
placement and cites `is_pull_only_registry`; no other row changed (the registry row, the team row
and the CA row still hold as written). `docs/air/` unchanged: no control moved.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): a policy that grants a proxy-placed
  registry beside its one audience on `hardened` or `standard` gets `L005` and stops publishing;
  move the credential to the gateway or add a K5.3 `R2` grant first.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-04 20:45] - Hybrid signatures required: release N+1 (ADR-0030, roadmap 06)

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/verify.rs`: `SignatureRequirement::Hybrid` is the default of
  the type and of `VerifyOptions::at`; `VerifyOptions::with_signatures` asks for `Any` by name.
- `crates/sandboxpolicy-bundle/src/floor.rs`: `accept_with` and `accept_audience_with` take the
  consumer's options; `accept` and `accept_audience` use the defaults, so they require both
  halves.
- `crates/sandboxpolicy-bundle/src/conformance.rs`: `run` and `run_audience` verify the policy
  and audience suites under `Any`, by name. The vector files are unchanged.
- `crates/sandboxpolicy-bundle/examples/verify_and_record.rs`: takes the ML-DSA key id and public
  key beside the Ed25519 ones.
- `crates/notaio/src/openbao.rs`: `choose_signer` refuses OpenBao without
  `NOTAIO_OPENBAO_ML_DSA_KEY` and a development seed without `NOTAIO_SIGNING_ML_DSA_KEY_FILE`,
  naming the variable; `TransitConfig::ml_dsa` and the development ML-DSA key are no longer
  optional; `sign_ml_dsa` returns its result directly.
- `crates/notaio/src/signer.rs`, `main.rs`: the signer always holds both keys; `is_hybrid` and the
  `hybrid` log field are gone, the description names both keys.
- `crates/notaio/src/reference.rs`, `docs/src/reference/`: the variables as required; the
  conformance page says which requirement each suite runs under.
- `deploy/controller/20-deployment.yaml`: `NOTAIO_OPENBAO_ML_DSA_KEY=notaio-mldsa` is set.
- `Makefile`: the e2e targets need the ML-DSA public key; `cluster-smoke` takes
  `OPENBAO_ML_DSA_PUBLIC_KEY`; `openbao-e2e` passes it.
- `crates/notaio/tests/common/mod.rs`, `e2e_openbao.rs`: every suite trusts both keys and verifies
  with the defaults; a consumer with the Ed25519 key alone is refused, and accepted under `Any`.
- Docs: ADR-0030 (release N+1 notes), `architecture.md`, `guides/consume-a-bundle.md`,
  `guides/openbao-signer.md`, `guides/install.md` (upgrade order), `developer/index.md`,
  roadmap 06, `ROADMAPS.md`.

### Why
With `Any` the default, a consumer that set nothing accepted a bundle a quantum attacker could
forge from the Ed25519 public key (post-quantum rule, items 1 and 4; ADR-0030, decision 7, step
4). Not to merge before consumers trust the ML-DSA key: one that moves its pin without it refuses
every bundle.

### Tests
`tests/hybrid.rs`: the default is `Hybrid`, the default refuses an Ed25519-only envelope and
accepts a hybrid one, `accept` and `accept_audience` refuse it and leave the floor alone,
`accept_with` under `Any` takes it. `openbao_tests`: an Ed25519 key alone is refused for both
signers, naming the variable. `signer_tests`: both halves signed, either key missing at the
consumer refuses. `tests/floor.rs` signs hybrid; `bundle.rs`, `audience.rs` and `v4.rs` ask for
`Any` by name. fmt-check, lint, test (492), manifests-check, docs-reference-check,
conformance-check, bundle-deps-check, air-check, license-check, policy-lint and `make docs` green.
`make kind-e2e-ci E2E_SUITE=all` on a fresh cluster: all nine suites, 24 of 24, every bundle
verified with the defaults against both of OpenBao's keys.

### Threat model pass
Full pass, stamp bumped to 2026-12-04. The hybrid row is now required on both sides; the T8.2
custody row names two keys and the refusal of one; the "Not covered yet" quantum row narrows to
consumers on an earlier crate or on `Any` by name. No knob, lint rule, RBAC, admission or network
change. `docs/air/` unchanged.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API): `VerifyOptions::at`, `accept` and
  `accept_audience` require both signatures; `TransitConfig`, `SignerChoice` and `sign_ml_dsa`
  changed shape. The bundle format is unchanged.
- [x] Requires cluster rollout (CRDs, profiles or controller): a controller without
  `NOTAIO_OPENBAO_ML_DSA_KEY` no longer starts.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-04 15:30] - Release prep for v0.12.1

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: workspace version 0.12.1.
- `docs/src/guides/consume-a-bundle.md`: the pin example at `v0.12.1`.

### Why
v0.12.1 carries two changes since v0.12.0:
- The startup TLS probe retries while it cannot connect (ADR-0031, amended). On a cluster whose
  network plugin refuses a new pod's connections until it has synced the pod's NetworkPolicy
  rules (kube-router), the OpenBao probe was refused at every start, so the group OpenBao
  negotiates was never logged.
- The shipped manifests show how to switch on hybrid signing and post-quantum-only TLS
  (ADR-0030, ADR-0031), as comments; the development signer signs hybrid.

A patch release: no public API, CRD or bundle change.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller image; the CRDs
  are unchanged from v0.12.0.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-04 14:30] - The startup TLS probe retries while it cannot connect (ADR-0031)

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/tls.rs`: `retry_probe`, `probe_backoff`, `PROBE_ATTEMPTS` (6) and
  `PROBE_FIRST_BACKOFF` (1 s, doubling: 31 s of waits in all). Only `TlsError::Connect` (refused,
  unreachable, timed out) is retried; a failed handshake returns at once.
- `crates/notaio/src/signer.rs`: the OpenBao probe goes through `retry_probe`.
- `crates/notaio/src/main.rs`: so does the API server probe.
- `crates/notaio/src/tls_tests.rs`: six tests: refused three times then connected, refused on every
  attempt and given up after the last, a failed handshake tried once, a first-time connect tried
  once, the backoff schedule, and a closed loopback port reported as `Connect` (what the retry keys
  on).
- `docs/adr/0031-post-quantum-key-exchange-for-the-controller.md`: an amendment note.

### Why
On a k0s cluster running kube-router, every controller pod logged `could not probe the TLS key
exchange` for OpenBao with `Connection refused`, while signing through the same address worked
seconds later. kube-router refuses a new pod's traffic until it has synced the pod's
NetworkPolicy rules, and the probe ran once, at startup, inside that window. So the group OpenBao
negotiates was never logged, and `NOTAIO_TLS_REQUIRE_PQ` could not be switched on with evidence
behind it. The probe still only logs and still runs in the background: startup does not wait for
it.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

Controller code only: the startup log changes, nothing else. No threat model change: the probe
enforces nothing (the connections themselves enforce `NOTAIO_TLS_REQUIRE_PQ`).

## [2026-12-04 11:50] - Hybrid signing in the shipped manifests (ADR-0030, roadmap 06 step 2)

**Author:** Erick Bourgeois

### Changed
- `deploy/controller/20-deployment.yaml`: commented `NOTAIO_OPENBAO_ML_DSA_KEY` and
  `NOTAIO_TLS_REQUIRE_PQ` blocks beside the signer settings, saying what each needs (an `mldsa-65`
  transit key on OpenBao 2.7 or later and its sign path in the policy; Kubernetes 1.33 or later
  for the API server). Comments only: the deployment as shipped is unchanged.
- `deploy/signer/development-patch.yaml`: the development signer signs hybrid; the Secret holds
  `seed` and `mldsa-seed`, and the patch sets `NOTAIO_SIGNING_ML_DSA_KEY_FILE`.
- `dev/openbao/use-signer.sh`: `development` creates both seeds, and replaces a Secret from before
  ADR-0030 that has no `mldsa-seed`.
- `docs/src/developer/index.md`: the development signer is hybrid.

### Why
v0.12.0 can sign hybrid, but the manifest an operator installs did not say how (ADR-0030,
decision 7, step 2), and the development path was still Ed25519 alone (post-quantum rule, item 2).

### Tests
Both manifests parse; `shellcheck dev/openbao/use-signer.sh` clean. The development patch was not
applied to a cluster here: no e2e suite uses the development signer.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only
- [ ] Documentation only

## [2026-12-04 07:30] - Release prep for v0.12.0

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: workspace version 0.12.0.
- `docs/src/guides/consume-a-bundle.md`: the pin example at `v0.12.0`; the tripwire mark named
  as v0.12.0's.
- `docs/src/guides/install.md`: the ADR-0029 note names v0.12.0.

### Why
v0.12.0 carries three changes since v0.11.1:
- ADR-0029: `SandboxAudience` `spec.traps.body`, signed as the payload's top-level `traps`,
  approved per audience by the ceiling (`L014`), refused on a registry (`L039`). The audience
  schemas stay v1 and v2, and an unmarked audience is signed byte for byte as before.
- ADR-0030, release N: hybrid Ed25519 and ML-DSA-65 signatures, opt-in for the controller;
  `VerifyOptions::at` still accepts any one valid signature.
- ADR-0031: the controller offers `X25519MLKEM768` to OpenBao and the API server.

The minor version moves because `AudienceBundlePayload` and `VerifyOptions` gain a public field
and `BundleError` a variant: a struct literal or an exhaustive match must add them.
`VerifyOptions::at` and `TrustedKeys::insert` are unchanged, and the signed bundles stay readable
by v0.11 consumers.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API): additive, as above.
- [x] Requires cluster rollout (CRDs, profiles or controller): the `SandboxAudience` CRD and a new
  controller image.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-03 23:45] - Hybrid bundle signatures, release N (ADR-0030, roadmap 06)

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/verify.rs`: `SignatureAlgorithm` (`ed25519`, `ml-dsa-65`);
  `TrustedKeys` holds a typed key per id (`insert` unchanged for Ed25519, `insert_ml_dsa_65`,
  `insert_key`, `algorithm`); `SignatureRequirement::{Any, Hybrid}` on `VerifyOptions`, `Any` from
  `at()`; the check verifies each signature with its key's algorithm and, under `Hybrid`, requires
  one valid signature of each.
- `crates/sandboxpolicy-bundle/src/error.rs`: `BundleError::HybridIncomplete { missing }`.
- `crates/sandboxpolicy-bundle/src/dsse.rs`, `audience.rs`, `lib.rs`: `MlDsa65Signer`,
  `Envelope::with_signature`, `sign_bundle_with`, `sign_audience_bundle_with`; length constants.
- `crates/sandboxpolicy-bundle/src/conformance.rs`, `examples/conformance.rs`,
  `conformance/hybrid-vectors.json` (new): the hybrid suite, 12 vectors, `run_hybrid`. The policy and
  audience suites are unchanged.
- `crates/notaio/src/openbao.rs`: `NOTAIO_OPENBAO_ML_DSA_KEY` and `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION`,
  `TransitKey`, `sign_ml_dsa`, `parse_signature_of`, `ensure_version_of`; development
  `NOTAIO_SIGNING_ML_DSA_KEY_FILE` and `NOTAIO_ML_DSA_KEY_ID`.
- `crates/notaio/src/signer.rs`: both signers sign hybrid when configured; either half failing
  publishes nothing; `is_hybrid`, logged at startup. Tests in `signer_tests.rs`.
- `crates/notaio/src/reference.rs`: the four variables; the conformance page lists the hybrid suite.
- `dev/openbao/setup.sh`, `check.sh`: a non-exportable `mldsa-65` key `notaio-mldsa`, sign-only in
  the policy, its public key written for the e2e; `Makefile` passes it
  (`NOTAIO_E2E_OPENBAO_ML_DSA_PUBLIC_KEY`) and forbids `aws-lc-rs`/`aws-lc-sys` in the bundle crate.
- `crates/notaio/tests/e2e_openbao.rs`: `a_hybrid_controller_signs_with_both_transit_keys`.
- Docs: ADR-0030 (implementation notes), `guides/consume-a-bundle.md`, `guides/openbao-signer.md`,
  `architecture.md`, roadmap 06, `ROADMAPS.md`, `docs/src/reference/`.

### Why
A quantum attacker can forge an Ed25519 signature from the public key every consumer holds. With
both signatures required, each algorithm must fall. Existing consumers accept a hybrid envelope on
its Ed25519 half, so notaio can sign hybrid before they upgrade.

### Dependencies
`ml-dsa` 0.1.2 in `sandboxpolicy-bundle` (RustCrypto, `Apache-2.0 OR MIT`, pure Rust, default
features off, `zeroize` on). Never independently audited, per its README: acceptable only inside a
hybrid (post-quantum rule, item 6). `make deny` ok; `make bundle-deps-check`: 42 crates, none of
17 forbidden.

### Tests
`tests/hybrid.rs` (22): each half stripped, forged, untrusted or under the wrong key id; old
consumers; typed keys; deterministic seeds; audience bundles. 12 hybrid conformance vectors.
OpenBao configuration and signature parsing tests; signer tests. Full gate green. `make kind-e2e-ci
E2E_SUITE=openbao` on a fresh cluster: 3 of 3, the controller signing through `notaio` and
`notaio-mldsa` on OpenBao 2.7.1 and the bundle verifying under `Hybrid`. `dev/openbao/check.sh`
gained the ML-DSA checks; it was not run here.

### Threat model pass
Full pass, stamp updated (ADR-0030 release N built, N+1 not). A new "Implemented here" row for
hybrid signatures, stating that `Any` is still the default; the T8.2 custody row covers the second
key; the "Not covered yet" quantum row now says signatures are post-quantum only where both sides
opted in. `docs/air/` unchanged.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API): additive. `VerifyOptions` and
  `BundleError` gain a member, so a struct literal or an exhaustive match adds it;
  `VerifyOptions::at` and `TrustedKeys::insert` are unchanged.
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller image; hybrid is
  opt-in.
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-03 22:30] - Post-quantum key exchange for the controller (ADR-0031, roadmap 06 phase 1)

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/tls.rs` (new): the controller's crypto provider, rustls on `aws-lc-rs` with
  `X25519MLKEM768` offered first; `install` sets it as the process default before any client, so
  `kube` uses it; `is_post_quantum`; `negotiated_group` and `probe_uri`, a startup probe that logs
  the group each server negotiates (`info` post-quantum, `warn` classical), five-second timeout,
  never fatal. Tests in `tls_tests.rs`.
- `crates/notaio/src/cli.rs`: `NOTAIO_TLS_REQUIRE_PQ` (`true`/`1`, `false`/`0`, unset off; any
  other value stops the controller): offer only post-quantum groups.
- `crates/notaio/src/openbao.rs`: the transit client uses the process provider (was `ring`);
  `probe_tls`. `crates/notaio/src/signer.rs`: `BundleSigner::probe_tls`.
- `crates/notaio/src/main.rs`: installs the provider first; `kube::Config::infer` then
  `Client::try_from`; probes the API server and OpenBao in the background.
- `crates/notaio/src/reference.rs`, `docs/src/reference/environment.md`: the new variable.
- `crates/notaio/Cargo.toml`, `Cargo.lock`: `rustls` (`aws_lc_rs`, `prefer-post-quantum`),
  `hyper-rustls` and `kube` (`aws-lc-rs`, kube's default features off) in place of `ring`;
  `tokio-rustls` for the probe; `rcgen` (dev, `aws_lc_rs`) for test certificates. `ring` is no
  longer compiled for any target.
- `crates/notaio/tests/e2e_openbao.rs`: `a_controller_negotiates_x25519mlkem768_with_openbao`.
- Docs: ADR-0031 implemented, `architecture.md`, `guides/openbao-signer.md`, roadmap 06, `ROADMAPS.md`.

### Why
The `ring` provider has no ML-KEM group, so a recording of the controller's traffic (the OpenBao
login and token included) could be decrypted by a later quantum attacker. Post-quantum rule.

### Dependencies
`aws-lc-rs` 1.19 / `aws-lc-sys` 0.47 (ISC, Apache-2.0, MIT, BSD-3-Clause; builds C, in the `notaio`
binary only, never in the bundle crate), `tokio-rustls` 0.26 (MIT/Apache-2.0, already in the tree
through `hyper-rustls`), `rcgen` 0.14 (MIT/Apache-2.0, dev only). `make deny`: advisories,
bans, licenses and sources ok.

### Tests
`tls_tests`: loopback handshakes negotiate `X25519MLKEM768`, fall back to `X25519` against a
classical server, refuse a classical server when PQ is required, still reach a PQ one; `cli_tests`
for the variable. fmt-check, clippy, test, manifests-check, docs-reference-check, conformance-check,
bundle-deps-check green. `make kind-e2e-ci E2E_SUITE=openbao` on a fresh cluster: 2 of 2, the
controller negotiating `X25519MLKEM768` with OpenBao 2.7.1.

### Threat model pass
Full pass, stamp bumped against ADR-0032. A new "Implemented here" row for the controller's key
exchange; the T8.2 signing-key row notes the key exchange; the "Not covered yet" quantum row now
covers signatures only (ADR-0030 accepted, not implemented) and classical API servers before
Kubernetes 1.33. ADR-0032 changes nothing. `docs/air/` unchanged.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller image
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-03 21:10] - Roadmap 06 phase 0: three proposed ADRs, facts checked

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md` (Proposed): two DSSE
  signatures, Ed25519 and ML-DSA-65, the ML-DSA key in OpenBao transit (`mldsa-65`), the algorithm
  per trusted key, a `Hybrid` verifier requirement, rollout in which old consumers keep working.
- `docs/adr/0031-post-quantum-key-exchange-for-the-controller.md` (Proposed): rustls on
  `aws-lc-rs` with `X25519MLKEM768` preferred, for OpenBao and the API server;
  `NOTAIO_TLS_REQUIRE_PQ` to require it later.
- `docs/adr/0032-sha-256-stays-for-digests.md` (Proposed).
- Site stubs, ADR index and nav for the three; `.github/community/06-post-quantum-cryptography.md`
  (facts, revised order); `ROADMAPS.md` row 06.

### Why
Facts checked 2026-12-03: OpenBao 2.7 transit has `mldsa-65` (the dev OpenBao is 2.7.1);
RustCrypto `ml-dsa` 0.1.2 and `aws-lc-rs` 1.19 pass `deny.toml`, and `ml-dsa` passes
`bundle-deps-check` (never independently audited, acceptable inside a hybrid); Kubernetes 1.33 and
later negotiate `X25519MLKEM768`; Sigstore has no released PQC. The verifier accepts any one
valid signature, so existing consumers accept a hybrid envelope.

### Also
`make kind-e2e-ci E2E_SUITE=audience` on a fresh cluster: 4 of 4, including ADR-0029's new test.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-03 20:05] - Post-quantum rule and roadmap 06

**Author:** Erick Bourgeois

### Changed
- `.claude/rules/post-quantum-cryptography.md`: new rule. All cryptography is post-quantum or
  hybrid: signatures Ed25519 and ML-DSA-65 (both verified), TLS key exchange `X25519MLKEM768`,
  digests SHA-256 or stronger; no new classical-only path; the bundle crate's verifier stays pure
  Rust (ADR-0014).
- `CLAUDE.md`: points at the rule.
- `.github/community/06-post-quantum-cryptography.md`: new roadmap, with an audit of every
  cryptographic site (S1 to S10), the decisions for phase 0, and a consumers-first rollout like
  roadmap 05.
- `ROADMAPS.md`: status row 06 and an M4 entry.
- `docs/threat-model-mapping.md`: a "Not covered yet" row for quantum resistance.

### Why
Audit, 2026-12-03: nothing is post-quantum. Bundle signatures are Ed25519 only (`ed25519-dalek`,
OpenBao transit `ed25519`); the controller's TLS to OpenBao and the API server uses rustls's `ring`
provider, which has no ML-KEM group; Sigstore signs with ECDSA P-256. SHA-256 digests are
acceptable.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-03 19:18] - A signed mark that skips tripwire body checks on an audience (ADR-0029)

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0029-a-signed-mark-that-skips-tripwire-body-checks.md`: new ADR, with its site stub,
  index row and nav entry. Issue #141.
- `crates/sandboxpolicy-types/src/audience.rs`: `AudienceTraps { body: TrapsBody }`,
  `TrapsBody::{Match, Skip}`, `match` by default.
- `crates/sandboxpolicy-api/src/audience.rs`: `SandboxAudienceSpec.traps`,
  `SandboxAudienceStatus.bundleTraps`, and `SandboxAudienceStatus::merge_patch`, which sends an
  absent `bundleCaSha256` or `bundleTraps` as `null` (tests in `audience_tests.rs`).
- `crates/sandboxpolicy-api/src/ceiling.rs`: `CeilingAudience.traps`, Security's approval of `skip`.
- `crates/sandboxpolicy-bundle/src/audience.rs`: `AudienceBundlePayload.traps`, signed at the
  payload's top level and left out for `match`; `with_traps`; the verifier refuses `skip` on a
  registry and an unknown mark (`Malformed`).
- `crates/sandboxpolicy-core/src/audience.rs`, `lint.rs`: `L039` (no `skip` on a registry); the
  definition half of `L014` refuses a `skip` the ceiling does not approve; the version moves with
  the mark.
- `crates/notaio/src/audience.rs`: reads the last signed mark from status or the new
  `sandbox.firestoned.io/traps-body` annotation, writes the annotation, writes status with
  `merge_patch`.
- Conformance kit: vectors `accepted-traps-body-skip`, `refused-traps-body-skip-on-registry`,
  `refused-traps-body-tampered`; the v1 and v2 audience schemas gain the optional `traps`.
- `deploy/crds/`, `docs/src/reference/`: regenerated.
- Docs: `concepts/audiences.md`, `concepts/ceilings.md`, `guides/consume-a-bundle.md`,
  `guides/install.md`, `architecture.md`, `ROADMAPS.md`.

### Fixed
- A `caSha256` removed from a `SandboxAudience` left `status.bundleCaSha256` in place: the status
  was written as a JSON merge patch that left the absent field out. Each reconcile then saw a
  changed CA digest and moved the version again. The status write now clears it.

### Why
mediatore refuses `policy.traps: enforce` with bundle-defined audiences because a model API
cannot be marked to skip body checks (its ADR-0069). The mark is signed outside the content
digest, as `caSha256` is (ADR-0027 decision 7): a consumer that ignores it matches every body,
the stricter side, and no audience's content, schema or version moves unless it is marked. It
widens what leaves the VM unchecked, so the ceiling approves it per audience (ADR-0020 decision 8).

### Tests
Unit and integration (bundle round trip, absent field reads as `match`, tampered mark refused,
L039, L014, versioning, merge patch), three conformance vectors, and a new `e2e_audience` test.
`make fmt-check clippy test manifests-check docs-reference-check conformance-check
bundle-deps-check` green.

### Threat model pass
Full pass over `docs/threat-model-mapping.md`, stamp bumped to 2026-12-03 against ADR-0029. Rows
changed: the ceiling comparison (L014), a new "Implemented here" row for the mark, the status
read-back row (and the cleared status field), a "Supported" row for mediatore's tripwires, and a
"Not covered" row: notaio cannot tell that a `skip` audience really carries the conversation.
`docs/air/` maps no audience rule; unchanged.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API): additive only. Struct literals of
  `AudienceBundlePayload`, `SandboxAudienceSpec`, `SandboxAudienceStatus` and `CeilingAudience`
  gain a field.
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-02 13:50] - Release prep for v0.11.1

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: workspace version 0.11.1.
- `docs/src/guides/consume-a-bundle.md`: the pin example at `v0.11.1`.

### Why
v0.11.1 carries ADR-0028 as amended: every registry audience, with or without a credential, is
outside K5.3. No CRD, bundle or schema change; `lint_policy`'s signature is the one v0.11.0 has.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-02 13:40] - Any registry audience is outside K5.3 (ADR-0028 amended)

**Author:** Erick Bourgeois

### Changed
- `L005` leaves out of the K5.3 count every grant whose definition is `role: registry`, with or
  without a credential (`is_pull_only_registry` in `crates/sandboxpolicy-core/src/audience.rs`).
  v0.11.0 left out only `credential.backend: none`, so a team's private registry with its pull
  secret still used up the one audience `hardened` and `standard` allow.
- ADR-0028 amended (decision 1, the consequences and the threat table); `docs/architecture.md`,
  `docs/threat-model-mapping.md`, the install and policy guides name the rule from v0.11.1.

### Tests
- `crates/sandboxpolicy-core/tests/evaluate.rs`: a registry is not counted, anonymous, with a
  credential, or a team's own; an API audience and any grant without a catalog still are.

### Why
A registry's credential is the image puller's, never the workload's: mediatore serves a registry's
routes to the puller alone and places its credential at the gateway or in the claim's proxy
(mediatore ADR-0043, ADR-0063). The count was meant to say so from v0.11.0 and did not.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-02 09:20] - Documentation site: no page status icons, an ink and seal theme, a logo

**Author:** Erick Bourgeois

### Changed
- `docs/mkdocs.yml`: the `extra.status` block removed; `logo` and `favicon`; Inter and JetBrains
  Mono.
- `docs/src/stylesheets/extra.css`: a notary palette (ink header, paper background, seal red
  accent, ochre links in dark mode), Source Serif 4 headings, a seal rule under each page title;
  the page status icons removed.
- `docs/src/**/*.md`: the `status:` front matter removed from every page.
- `crates/notaio/src/reference.rs`: generated reference pages no longer open with `status:` front
  matter; `docs/src/reference/` regenerated.

### Added
- `docs/src/assets/logo.svg`, `docs/src/assets/favicon.svg`: a wax seal with a lowercase n.

### Tests
- `crates/notaio/src/reference_tests.rs`: every generated page opens with the generated notice and
  has no `status:` line. `make docs` (strict) passes.

### Why
The status icons beside every navigation entry were noise, and the site had no brand of its own.
notaio is the platform's notary, so the theme is ink, paper and a seal.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-01 20:30] - Release prep for v0.11.0

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: workspace version 0.11.0.
- `docs/src/guides/consume-a-bundle.md`: the pin example at `v0.11.0`.
- `docs/src/guides/install.md`: the L038 warning in `Valid` from v0.11.0; a note on ADR-0028.

### Why
v0.11.0 ships ADR-0028 (a pull-only registry outside K5.3) and lint warnings in the `Valid`
condition. The bundle crate and every schema are unchanged; `lint_policy` in `sandboxpolicy-core`
gains an argument, so the minor version moves.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-01 20:00] - A pull-only registry is outside K5.3's audience set (ADR-0028)

**Author:** Erick Bourgeois

### Changed
- `L005` leaves a grant out of the K5.3 count when its definition is `role: registry` with
  `credential.backend: none` (`AudienceCatalog::pull_only_registries`, `is_pull_only_registry` in
  `crates/sandboxpolicy-core/src/audience.rs`; `lint_policy` takes the set). Without the audience
  catalog every grant counts, as before. A policy on `hardened` or `standard` can grant its one
  audience and the mirror its image comes from, without a K5.3 knob grant.
- `lint_policy` (`sandboxpolicy-core`) gains a fourth argument, the uncounted grant names.

### Added
- ADR-0028; the threat model mapping's K5.3 row; a line in the policy guide.

### Tests
- `crates/sandboxpolicy-core/tests/evaluate.rs`: a pull-only registry is not counted; a registry
  with a credential, an API audience and any grant without a catalog still are.

### Why
Every claim on a cluster whose images come through a mirror pulls through a registry audience,
which each policy must grant to be conformant (mediatore `P001`). Counted under K5.3, that grant
used up the one audience `hardened` and `standard` allow, for a host the workload can never call
and holds no credential for (ADR-0028). The threat model mapping's pass is bumped to ADR-0028.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

`lint_policy` gains an argument (a library API change in `sandboxpolicy-core`, which consumers do
not link). No bundle, schema or version moves: a policy that lints clean today is unchanged.

## [2026-12-01 19:00] - Lint warnings in the Valid condition

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-core/src/lint.rs`: `valid_message(kind, findings)`, the `Valid=True`
  message. Without warnings it is `<kind> passes every lint rule`, unchanged; with warnings it is
  `<kind> has no lint error, with warnings: <code> <path>: <message>; ...`, in the shape
  `summarize` gives errors.
- `crates/sandboxpolicy-core/src/evaluate.rs`, `audience.rs`, `crates/notaio/src/reconcile.rs`:
  policies, audiences and profiles use it. Status and reason stay `True` and `Valid`.
- Tests: three in `lint_tests.rs`, two in `tests/evaluate.rs` (L010), two audience tests now
  assert the message (L029, L038).
- `docs/src/guides/troubleshooting.md`, `docs/src/guides/install.md`: where a warning shows.

### Why
The controller logged findings at debug level only, and `Valid` read "passes every lint rule"
when every finding was a warning, so a warning reached nobody on the cluster. Rolling v0.10.0
out to the test cluster showed it: an audience with a `caRef` and no `caSha256` was published
with its `L038` warning visible only from `notaio lint` (ADR-0027, decision 3).

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

After the upgrade, an object with a warning gets one status write for the new message, and a
policy or audience is re-signed at the same version; its content, digest and version do not move.

## [2026-12-01 18:00] - Retry release-asset downloads in the Makefile

**Author:** Erick Bourgeois

### Changed
- `Makefile`: a `CURL` variable (`curl -sSLf --retry 3 --retry-all-errors --retry-delay 2`) used
  by every download of a pinned release asset: cert-manager (`kind-cert-manager`), kind, Grype
  and vexctl. `kind-cert-manager` now says the download failed instead of reporting a checksum
  mismatch on a file that was never written.

### Why
GitHub's release CDN answered HTTP 618 twice on 2026-12-01, once on the build host and once in
the `compose` e2e job of PR #135, failing a suite before it ran. A retry rides out a transient
failure; the pinned checksum each caller verifies still decides whether the bytes are used.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-12-01 11:00] - Release prep for v0.10.0

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: the workspace at 0.10.0 (`make set-version`).
- `docs/src/guides/consume-a-bundle.md`: the pin is `v0.10.0`; the v3 removal and the CA digest
  are named as v0.10.0's.
- `docs/src/guides/install.md`, `docs/src/concepts/bundle.md`: release N+2 named v0.10.0.

### Why
v0.10.0 carries release N+2 of ADR-0026 (bundle schema v3 removed) and ADR-0027 (an audience's CA
pinned by a signed digest). Both change the crate's public API, hence a minor version.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-12-01 10:00] - An audience's CA pinned by a signed digest (ADR-0027)

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0027-a-signed-digest-for-the-ca-reference.md`: new ADR, Accepted and implemented. Its
  stub, the ADR index and the docs nav.
- `crates/sandboxpolicy-api/src/audience.rs`: `SandboxAudienceSpec` gains `caSha256` (CRD
  `pattern` `^[0-9a-f]{64}$`), the SHA-256 of the exact bytes of the CA that `caRef` names;
  `SandboxAudienceStatus` gains `bundleCaSha256`. `sandboxpolicy-types` is unchanged.
- `crates/sandboxpolicy-bundle/src/audience.rs`: `AudienceBundlePayload` gains an optional
  top-level `caSha256`, signed but outside the content and its digest, so the schemas stay `v1`
  and `v2`; `with_ca_sha256`, `ca_sha256_problem`, `SHA256_HEX_LEN`. `verify_audience_bundle`
  refuses a malformed `caSha256` or one without a `caRef` (`Malformed`) and accepts a `caRef`
  without one. Unknown top-level payload fields are ignored, as before, now stated as a rule.
- `crates/sandboxpolicy-core/src/audience.rs`, `lint.rs`: `L038`, an error for a malformed
  `caSha256` or one without a `caRef`, a warning for a `caRef` without one (it publishes).
  `evaluate_audience` moves the version when the content digest or `caSha256` changes
  (`AudienceEvalInput::prev_ca_sha256`). `RULES` is 35.
- `crates/notaio/src/audience.rs`: the previous `caSha256` is read from status or, when its
  version is higher, from the `sandbox.firestoned.io/ca-sha256` annotation the controller now
  writes on the audience's ConfigMap.
- Conformance kit: five audience vectors, `accepted-ca-pinned`, `accepted-ca-unpinned`,
  `refused-ca-sha256-malformed`, `refused-ca-sha256-without-ca-ref` and
  `accepted-unknown-top-level-field`. The v1 and v2 JSON schemas gain the optional `caSha256`.
- `crates/notaio/tests/e2e_audience.rs`: the API server refuses a malformed digest, a `caRef`
  without one publishes as before, and adding or rotating the digest re-signs at a new version
  with the content digest unchanged.
- `deploy/crds/`, `docs/src/reference/` regenerated.
- Docs: `concepts/audiences.md` (a CA for a private PKI), `guides/consume-a-bundle.md`,
  `guides/install.md` (an upgrade note), `docs/architecture.md`, `ROADMAPS.md` (M4).

### Why
mediatore's ADR-0084 pins an audience's proxy route to the CA its `caRef` names. With only the
ConfigMap's name and key signed, whoever may write ConfigMaps in the audience's namespace chose the
trust anchor the credential is sent under. The digest makes the CA part of what is signed (T5.3,
K5.3). notaio still never reads the ConfigMap. A first design put the digest inside `caRef` under a
new `audience-bundle/v3`; it was replaced the same day, before release, because it was compatible
in neither direction (ADR-0027, alternatives rejected).

### Threat model pass
Full pass, stamp bumped to 2026-12-01 and ADR-0027. New "Implemented here" row for the pinned CA;
the status row names the CA digest read back and what a forged annotation can and cannot do;
mediatore's comparison added to "Supported, enforced elsewhere"; the "credential behind an
audience" gap now says the CA is no longer part of it. Every other row walked, unchanged. No AIR
control moved (the audience lint codes are not in `docs/air/`).

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API): additive only. A struct literal of
      `AudienceBundlePayload` adds `ca_sha256`; no schema changes, no bundle is refused
- [x] Requires cluster rollout (CRDs, profiles or controller): the CRD gains `caSha256` and
      `bundleCaSha256`; nothing has to happen in order
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-30 12:00] - Bundle schema v3 removed (roadmap 05 phase 7, ADR-0026 release N+2)

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle`: `SCHEMA_V3`, `PAYLOAD_TYPE_V3`, `SchemaVersion::V3`,
  `BundlePayload::new_v3`, `BundleContent::has_v4_members` and `VerifyOptions::min_schema` removed.
  `SCHEMA`, `PAYLOAD_TYPE` and `BundlePayload::new` are v4; `new_v4` stays as the same constructor;
  `SchemaVersion` keeps `V4` alone for a future schema. `BundleContent.subjects` is `Subjects`, no
  longer `Option`, so a payload without it is `Malformed`. `verify_bundle` refuses any payload type
  but v4's (`PayloadType`) and reads the schema before parsing the payload (`Schema`); the digest
  rule is unchanged. Rustdoc no longer speaks of v3 or the migration.
- Conformance kit: 23 vectors, all v4. The seventeen semantic vectors keep their names and
  verdicts; `v4-refused-under-v3-type` and `v4-refused-v3-with-v4-member` dropped; `v3-refused`
  added. `bundle-v3.schema.json` deleted; `PAYLOAD_SCHEMA_JSON` is the v4 schema
  (`PAYLOAD_SCHEMA_V4_JSON` the same string). Two audience vectors embed a policy envelope, now a
  v4 one, same verdicts.
- `crates/sandboxpolicy-core`: `EvalInput.bundle_schema` removed; `compile_content` always signs
  the sorted groups, the includes and `from`.
- `crates/notaio`: `NOTAIO_BUNDLE_SCHEMA` removed. Unset starts; `v4` starts with a WARN to delete
  it; any other value, `v3` included, stops the controller (`cli::removed_bundle_schema`).
  `DEFAULT_BUNDLE_SCHEMA` and `Ctx.bundle_schema` removed. The guard's `signed_groups` is
  `&[String]`, checked on every bundle. `e2e_schema_v4` no longer switches the controller and
  asserts the v4 payload type; `make kind-e2e-schema-v4` is a plain suite run.
- `deploy/controller/20-deployment.yaml`: the `NOTAIO_BUNDLE_SCHEMA` comment removed.
- Docs: ADR-0002 and ADR-0026 amended; `concepts/bundle.md`, `guides/consume-a-bundle.md` (API
  changes in N+2), the install guide's bundle v4 box, the glossary, `docs/architecture.md`, the
  generated environment and conformance references; roadmap 05 phase 7 and `ROADMAPS.md` row 05.
- Threat model pass, full: T5.4 (v4 only, `v3-refused`), the guard row (every bundle's groups),
  the signed-groups row (no setting signs without them), the eligibility row (the producer's v3
  rollback caveat replaced by the consumer-side window until the release is taken). No control
  loosened; `docs/air/` unchanged. Stamp bumped to 2026-11-30, ADR-0026 implemented in full.

### Why
ADR-0026 decision 9: release N+2 removes v3 from the verifier, the types, the vectors and the
setting, and makes `subjects` required, so no bundle a consumer accepts can leave out who may claim
it (ADR-0024, K7.2). The setting is refused rather than ignored so an operator still relying on the
v3 rollback is told, not switched to v4 silently.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-30 09:00] - v4 on the test cluster, roadmap 05 phases 5 and 6 done

**Author:** Erick Bourgeois

### Changed
- `docs/src/guides/install.md`: the bundle v4 box names v0.9.2, the release that made v4 the
  default (it said v0.10.0).
- Roadmap 05: phase 5 done (mediatore v0.5.1 on the test cluster, eligibility in shadow), phase 6
  done (release N+1 as v0.9.2, its version caught up in #133; v4 on the test cluster, rolled back
  to v3 and forward, each switch re-signing every policy one version up within half a minute,
  nothing refused by mediatore). ADR-0026's note, `ROADMAPS.md` row 05.
- The v0.9.2 GitHub release gets the hand-written "For consumers" notes of ADR-0026 D8, with D6.

### Why
ADR-0026 decision 9 and roadmap 05: v4 runs on the test cluster against a consumer that reads it
before the release that drops v3.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-29 09:00] - Release prep for v0.9.1 and v0.9.2: version on main, consumer guide

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml` and `Cargo.lock` at 0.9.2 (`make release-version VERSION=0.9.2`). v0.9.1 and v0.9.2
  were tagged on the feature commits (#131, #132) without a version bump, so the release pipeline
  stamped the artifacts correctly and warned "Released without release prep"; `main` still said
  0.9.0.
- `docs/src/guides/consume-a-bundle.md` pins v0.9.2 and says what v0.9.1 changed for a consumer:
  `v2` audience bundles for a registry, refused cleanly by v0.9.0 and earlier, and the new `role`
  field in an `AudienceDefinition` literal.

### Why
`main` should say what was released, and the consumer guide's pin and upgrade notes should name the
current release. Patch releases: no bundle schema moves for an existing audience (v0.9.1), and v4
as the default (v0.9.2) is rolled back with `NOTAIO_BUNDLE_SCHEMA=v3`.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-28 21:00] - Bundle schema v4 is the default (roadmap 05 phase 6, ADR-0026 release N+1)

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/cli.rs`: `DEFAULT_BUNDLE_SCHEMA` is `V4`. An unset `NOTAIO_BUNDLE_SCHEMA`
  signs v4: the policy's groups sorted, a composite's includes and the include behind each entry.
  `v3` stays selectable, as the rollback for a consumer that cannot read v4; release N+2 removes it.
  Test first: `the_bundle_schema_is_v4_unless_set_and_v3_rolls_back`.
- `crates/notaio/src/reference.rs`: the environment reference's default comes from the constant.
  `docs/src/reference/environment.md` regenerated.
- `deploy/controller/20-deployment.yaml`: the comment names v4 the default and v3 the rollback.
- `Makefile` `kind-e2e-schema-v4` and `crates/notaio/tests/e2e_schema_v4.rs`: run against the
  controller as deployed (the default), roll back to v3 and forward; every other kind suite now
  signs v4 too.
- Docs: `concepts/bundle.md` (the v4 payload, its members, the verification order, the v4
  vectors), the glossary, `guides/consume-a-bundle.md` (when to set `min_schema` V4), the install
  guide's upgrade box for v0.10.0 (with ADR-0026 D6, running claims at the cutover) and a box for
  ADR-0022's registry audience (mark one only once every consumer runs v0.9.1), `docs/architecture.md`.
- ADR-0026's implementation note; roadmap 05 (phase 5's mediatore pin done, phase 6 in code and
  docs), roadmap 04 phase 4's notaio half, `ROADMAPS.md` rows 04 and 05.

### Threat model pass
Full pass over `docs/threat-model-mapping.md`, stamp bumped (ADR-0001 to ADR-0024 and ADR-0026).
Two rows added to "Implemented here": the groups that may claim a sandbox, signed and guarded; the
include behind each grant of a composite, signed. One to "Supported, enforced elsewhere":
mediatore's ADR-0066 eligibility check, in shadow. "Not covered yet": eligibility enforced (nothing
refuses a claim yet; a v3 rollback signs no groups), and a consumer naming the include in its
report. The old stamp's "v4 fields not built" corrected. `docs/air/mapping.yaml` mi-12 and
`docs/framework-mapping.md` regenerated. Every other row checked and unchanged.

### Why
ADR-0026 decision 9: release N+1 makes v4 the default once consumers read it. mediatore took
release N in #195.

### Impact
- [x] Breaking change (bundle schema: consumers older than v0.9.0 refuse every bundle by default)
- [x] Requires cluster rollout (controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-28 18:00] - ADR-0022 accepted and implemented: a registry audience, marked by `role`

**Author:** Erick Bourgeois

### Added
- `role: api | registry` on `AudienceDefinition` (default `api`, serialised only when `registry`, so
  no existing audience digest or version moves), and a `Role` printed column on `SandboxAudience`.
- Lint `L037`: a registry audience lists its rules and every one is `GET` or `HEAD` under `/v2/`,
  platform and team audiences alike, in the controller and `notaio lint`.
- Audience bundle schema `audience-bundle/v2` for a registry definition (`AUDIENCE_SCHEMA_V2`);
  an API definition stays `v1`. `verify_audience_bundle` accepts both and refuses a mismatch of
  schema and role with `BundleError::Schema`.
- Conformance: `audience-bundle-v2.schema.json` and the vectors `accepted-registry-v2`,
  `refused-v1-with-role`, `refused-v2-without-role`.

### Changed
- `examples/sandboxaudience-registry.yaml` (a team registry audience, passes `make policy-lint`),
  and `ROADMAPS.md` M4 records ADR-0022 as done, with mediatore's side still open.
- ADR-0022 Accepted. `docs/threat-model-mapping.md`: new row for the registry audience, full pass
  stamped 2026-11-28 (no other row changed). `docs/architecture.md`, the audiences concept page and
  the generated reference are current.
- `refused_in_collision`: `!a || b` in place of `!(a && !b)` (clippy `nonminimal_bool`, no change in
  behaviour).

### Why
mediatore ADR-0063 needs a registry marker a bundle can carry, so an installation with gateways can
move to `audience_definitions.mode: bundles`.

### Impact
- [x] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-28 16:20] - v0.9.0 released, release N of roadmap 05

**Author:** Erick Bourgeois

### Changed
- `.github/community/05-bundle-schema-v4.md` and `ROADMAPS.md` row 05: release N done. v0.9.0 is
  tagged at `f2dc781` (rc.1 plus #128 and #129, no code change), with the "For consumers" notes of
  ADR-0026 D8. Before the tag: the local gate, the strict docs build and the nine kind e2e suites
  at that commit. rc.1 and v0.9.0 ran on the test cluster with the default v3: every bundle
  re-signed, verified and admitted by mediatore on the previous release's crate, nothing refused.
  Next: phase 5, mediatore takes v0.9.0.

### Why
ADR-0026 decision 4: consumers take the release that reads v4 before notaio emits it.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-27 10:00] - Release prep v0.9.0, release N of roadmap 05

**Author:** Erick Bourgeois

v0.9.0 is release N of ADR-0026: the bundle crate reads schema v3 and v4, and the controller can
sign v4 behind `NOTAIO_BUNDLE_SCHEMA`, still signing v3 by default. It also carries composed
policies (`spec.includes`, ADR-0023) and `L034` (ADR-0024).

### Changed
- `Cargo.toml` and `Cargo.lock`: the workspace crates at 0.9.0. Minor, not patch: `envelope()`
  takes the `SigningInput`, and a bundle's audiences, egress rules and tools are the bundle crate's
  own entry types.
- `docs/src/guides/consume-a-bundle.md`: the dependency example pins `v0.9.0`, and the v4 section
  names the two API changes.
- `docs/src/guides/install.md`: an "Upgrading to bundle v4" box (ADR-0026 D8): upgrade, wait for
  every consumer to run v0.9.0, then set `NOTAIO_BUNDLE_SCHEMA=v4`; `v3` rolls it back.
- Roadmap 05: release N prepared.

### Why
ADR-0026 decision 4: consumers take the release that reads v4 before notaio emits it, and the
release says so in hand-written notes (D8).

### Impact
- [x] Breaking change (public API, for a consumer building payloads: see Changed)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-26 22:54] - The controller can emit bundle schema v4, behind NOTAIO_BUNDLE_SCHEMA (roadmap 05 phase 4)

**Author:** Erick Bourgeois

### Added
- `NOTAIO_BUNDLE_SCHEMA` (`crates/notaio/src/cli.rs`): `v3`, the default, or `v4`; anything else,
  an empty value included, stops the controller at startup. In the environment reference and as a
  comment in `deploy/controller/20-deployment.yaml` (ADR-0026 decision 5).
- `EvalInput.bundle_schema`. Under `V4`, `compile_content` signs the policy's groups sorted
  (`subjects`, `[]` for none), a composite's includes as its status records them, and `from` on each
  entry an include supplied, carried through the sort; under `V3` every v4 member is left out and
  the bundle is byte for byte what it was. `notaio lint` evaluates as v3 (it signs nothing).
- The fifth fail-open check, `subjects-mismatch` (`guard.rs`, ADR-0026 decision 7): a v4 bundle
  whose signed groups are not the policy object's own, sorted, is not signed.
  `notaio_fail_open_total` pre-registers it.
- `crates/notaio/tests/e2e_schema_v4.rs`, `make kind-e2e-schema-v4` (sets the variable for the run
  and always unsets it), `E2E_SUITES`, a CI matrix row.
- Tests: six in `tests/evaluate.rs` (v3 by default, groups sorted, `[]` signed as nobody, the
  version moving once each way on a switch and v3's digest coming back, a composite's includes and
  origins, a reordering keeping the v4 digest), the setting's in `cli_tests.rs`, three guard tests.

### Changed
- Docs: ADR-0026 (decisions 5 to 7 built), `docs/architecture.md`'s bundle row, the threat model
  mapping's guard row, roadmap 05 phase 4, `ROADMAPS.md` row 05.

### Why
Roadmap 05 phase 4: release N must be able to emit v4 when an operator chooses, and keep emitting
exactly v3 until then.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller; nothing changes
      until `NOTAIO_BUNDLE_SCHEMA=v4` is set
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-26 22:16] - The bundle crate reads schema v3 and v4 (roadmap 05 phases 2 and 3)

**Author:** Erick Bourgeois

### Added
- `crates/sandboxpolicy-bundle/src/members.rs`: the v4 members (`Subjects`, `IncludeRef`,
  `Resources`, `Sources`) and the bundle's entry types `BundleAudience`, `BundleEgress` and
  `BundleTool`: the shared type flattened with an optional `from`, dereferencing to it, so the CRD
  is unchanged and an entry without `from` serialises exactly as before (ADR-0026 decisions 1, 2).
- `SCHEMA_V3`, `SCHEMA_V4`, `PAYLOAD_TYPE_V3`, `PAYLOAD_TYPE_V4`, `SchemaVersion`;
  `BundlePayload::new_v3` (refuses content with a v4 member), `new_v4` (refuses content without
  `subjects`), `schema_version()`; `BundleContent::has_v4_members()`; `VerifyOptions::min_schema`.
  `SCHEMA`, `PAYLOAD_TYPE` and `BundlePayload::new` still mean v3.
- `tests/v4.rs` (14 tests, first): a v4 round trip, out-of-band signing under the v4 type, each
  refusal, the constructors, `min_schema`, and a v4 golden digest computed outside the crate.
- Conformance kit: seven `v4-` vectors appended (24 in all; the 17 v3 vectors byte for byte as
  before) and `bundle-v4.schema.json`, generated with `subjects` required and the schema pinned.
  `bundle-v3.schema.json` is frozen as checked in. `PAYLOAD_SCHEMA_V4_JSON`.

### Changed
- `verify_bundle` reads v3 and v4: the payload type and schema must pair, a v3 payload carrying a
  v4 member is `Schema`, a v4 payload without `subjects` is `Malformed`, a schema older than
  `min_schema` is `Schema`. The content digest is now taken over the content exactly as signed,
  and content that does not re-serialise to those bytes is `Malformed`: recomputed from the parsed
  types, a member written `null` read as absent and verified, where any other verifier would
  refuse it. Tightens; every bundle notaio has signed verifies as before (the v3 golden, the
  v0.5.2 fixture, the v3 vectors).
- `signing_input` derives the payload type from the payload's schema and `SigningInput` carries
  it; `envelope(&SigningInput, key_id, signature)` uses it, so the OpenBao path cannot envelope a
  v4 payload under the v3 type. `signing_input` refuses a schema this crate does not write.
- The generator forges its refusal vectors itself rather than through `sign_bundle`, which will
  no longer sign an unknown schema.
- `sandboxpolicy-core`: `compile_content` builds the entry types, with every v4 member empty (the
  controller still emits v3); `lint_definitions_against_ceiling` takes any iterator of grants.
- `crates/notaio/src/signer.rs`: the OpenBao signer passes the signing input to `envelope`.
- Docs: ADR-0026 amended (decisions 4 and 8) and partly implemented; ADR-0002's amendment note;
  `guides/consume-a-bundle.md` (both schemas, the two rules another verifier must follow,
  `min_schema`); the generated conformance reference; `docs/architecture.md`'s bundle row (it said
  "schema v2, frozen"); the T5.4 row of the threat model mapping; roadmap 05 phases 0 to 3;
  `ROADMAPS.md` row 05.

### Why
Roadmap 05: consumers must read v4 before notaio emits it (ADR-0026). Release N carries this.

### Impact
- [x] Breaking change (public API): `envelope` takes the `SigningInput`; `BundleContent` gains
      four members and its entries are the bundle's own types (`.into()` from the shared ones);
      `VerifyOptions` gains `min_schema`. mediatore's tests that put an `EgressRule` or
      `AudienceGrant` into a bundle's content need `.into()` when it takes this release.
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-26 16:11] - L034: a subject group a consumer could not match exactly (roadmap 05 phase 1)

**Author:** Erick Bourgeois

### Added
- `crates/sandboxpolicy-core/src/lint.rs`: `L034`, an error, on each `subjects.groups` entry that
  is empty, has leading or trailing whitespace, holds a pattern character (`*?[]{}`), or repeats
  an earlier entry (the finding names it). Matching stays exact: case and prefix variants are
  different groups. In `RULES` and the documented table; runs in `lint_policy`, so in the controller
  and `notaio lint` alike, on the effective spec (a composite's own groups).
- Tests: `lint_tests.rs` (each malformed shape at its index, a repeat naming the first, exact
  matching, an empty list staying `L010`), `tests/evaluate.rs` (a malformed group compiles no
  bundle, `InvalidPolicy`), `crates/notaio/tests/lint.rs` (a repeat is an error at pull request
  time, at `subjects.groups[1]`).

### Changed
- `docs/src/reference/lint-rules.md` regenerated; `RULES` has 33 codes.
- `docs/threat-model-mapping.md`: the eligibility row lists `L034` among the checks on
  `subjects.groups`; the row stays under "Not covered yet" until a consumer checks the signed list.
- ADR-0024 partly implemented (decision 3); roadmap 05 phase 1 done; `ROADMAPS.md` row 05.
- `crates/notaio/src/lint.rs`: `Diagnostic::code`'s doc no longer names a stale range of codes.

### Why
ADR-0024 decision 3: once the groups are signed and a consumer matches them exactly, a pattern, a
stray space or an empty entry is a grant nobody meant. It only adds findings, so it ships before
the schema.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller refuses a policy
      whose groups are malformed, which an older one published
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-26 15:20] - ADR-0026: bundle schema v4 and its rollout (roadmap 05 phase 0)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0026-bundle-schema-v4-and-its-rollout.md`: the one v4 migration. The member table
  (`subjects` always, `includes` and `from` on a composite, places for `resources` and `sources`,
  optional members omitted and never `null`); `from` in bundle-crate wrappers, not the CRD's types;
  payload type and schema paired, and the payload type carried through out-of-band signing; one
  verifier for v3 and v4 for two releases; `NOTAIO_BUNDLE_SCHEMA` as the producer's switch; a fifth
  fail-open check, `subjects-mismatch`; the v4 conformance vectors; three releases with notes
  written for consumers. Accepted, not implemented. Docs-site stub, index row and nav entry.

### Changed
- `docs/adr/0024-subjects-in-the-signed-bundle.md`: accepted with ADR-0026; decision 6's vectors
  path corrected to `crates/sandboxpolicy-bundle/conformance/vectors.json`.
- `docs/adr/0002-bundle-contract.md`: amended by ADR-0026 (not implemented yet).
- `docs/adr/0016-source-in-the-bundle.md`, `docs/adr/0019-resource-sizes.md`,
  `docs/adr/0023-composed-policies.md`: their schema half is ADR-0026's.
- Roadmap 05 phase 0 (the notaio half) done; `ROADMAPS.md` row 05.

### Why
Four ADRs add bundle members and none owned the migration: how consumers read two schemas, how the
producer switches, when v3 ends. ADD's first step for roadmap 05.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-26 14:52] - Roadmap 05: bundle schema v4, one migration, consumers first

**Author:** Erick Bourgeois

### Added
- `.github/community/05-bundle-schema-v4.md`: the one v4 migration that ADR-0016, ADR-0019,
  ADR-0023 decision 7 and ADR-0024 each call for. What a survey of notaio, mediatore and banlieue
  found (the exact schema check, the digest recomputed from parsed content, `envelope()` and
  `signing_input()` fixed to the v3 payload type on the OpenBao path, the CRD's types shared with
  the bundle, mediatore as the only consumer), eight decisions with recommendations (a migration
  ADR, the v4 member table, the dual verifier, `from` in the bundle crate, a producer switch,
  running claims at the cutover, a guard check on the signed groups, hand-written release notes),
  and the work over three releases.

### Changed
- `ROADMAPS.md`: row 05; under M4, the v4 and eligibility bullet, the K2.4 bullet pointing to
  roadmap 05, and roadmap 04 "in progress" rather than "planned".
- Roadmap 04, phase 4: built as part of roadmap 05.

### Why
Eligibility by group (K7.2) is enforced nowhere until the bundle carries the groups, and four
ADRs share one schema change that has to reach consumers before notaio emits it.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-26 14:45] - ADR-0024 and ADR-0025 on the docs site; L030 to ADR-0019, L037 to ADR-0022

**Author:** Erick Bourgeois

### Changed
- `docs/src/adr/0024-subjects-in-the-signed-bundle.md`,
  `docs/src/adr/0025-a-ceiling-shared-by-several-policies.md`, `docs/src/adr/index.md`,
  `docs/mkdocs.yml`: the stubs, index rows and nav entries #117 left out.
- `docs/adr/0022-a-registry-audience-marked-by-role.md`: its lint code is `L037`. ADR-0019
  reserved `L030` first (amended 2026-11-20), and the code already said so.
- `crates/sandboxpolicy-core/src/lint.rs`: the module doc lists every code reserved by a proposed
  ADR (L030, L034 to L037) and the next free one (L038), so the next ADR does not collide.
- Roadmap 04: phase 0 done; mediatore rejected its ADR-0065 and withdrew roadmap 16 (#165).

### Why
Two proposed ADRs claimed `L030`; a stable code is a contract once it ships, so the collision is
fixed while neither is implemented.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-26 11:43] - Poetry lock recompiled for Python 3.11 again

**Author:** Erick Bourgeois

### Fixed
- `.github/requirements/poetry.txt`: recompiled with the command in its header
  (`uv pip compile --python-version 3.11 ...`). Dependabot's poetry 2.3.4 bump (#113) had
  recompiled it without the 3.11 target and dropped eight packages Python 3.11 needs
  (`typing-extensions`, `importlib-metadata`, `zipp`, `cachecontrol`, `backports-tarfile`,
  `backports-zstd`, `lazy-importer`, `pbs-installer`), so the Documentation job failed installing
  Poetry on main. Verified with `pip install --require-hashes` in `python:3.11-slim`.

### Why
The same failure as the msgpack bump (#105). The docs job was red on #113, #114 and #115, and all
three merged: approving a held lock PR enables auto-merge, and the docs check is not required on
`main`.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [x] Config or examples change only (CI)
- [ ] Documentation only

## [2026-11-25 19:43] - kube 5.2.0

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/Cargo.toml`, `crates/sandboxpolicy-api/Cargo.toml`, `Cargo.lock`: kube,
  kube-client, kube-core, kube-derive and kube-runtime 5.1.0 to 5.2.0. `k8s-openapi` stays at
  0.29.0 and no other crate moves.

### Why
Keep the controller on the current kube-rs release. Same licence (Apache-2.0), same maintainers,
no new transitive dependency; `make deny` passes.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller): a new controller image, no CRD
      change (`make manifests-check` passes, the generated CRDs are byte for byte the same)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-25 19:30] - Threat model pass for ADR-0023, composed policies (roadmap 04 phase 5)

**Author:** Erick Bourgeois

### Changed
- `docs/threat-model-mapping.md`: full pass, stamped 2026-11-25 against ADR-0001 to ADR-0023. A
  new "Implemented here" row for composition (L031 to L033, an include's KnobGrants never
  reaching a composite, `publish: false` never signed, a missing include publishing nothing, the
  watch); the O3, ceiling and status rows say what they mean for a composite; the T8.2 "silent
  edit" row notes that an include's owner changes every composite, bounded by each composite's
  ceiling; "Not covered yet" lists the unsigned origin of a grant until bundle schema v4.
- `docs/threat-model-mapping.md`, corrections found by checking banlieue and mediatore during the
  pass: "Profile eligibility by group (K7.2, T7.3)" claimed banlieue admission enforces it, and
  nothing does (`subjects.groups` is not in the bundle and no consumer checks it), so it moves to
  "Not covered yet" with the namespace-per-tenant mitigation and roadmap 00 item D3. The
  enforcement row now says mediatore reads audiences, egress and lease but no knobs, tools or
  budgets; that shadow, its default, means the ceiling bounds what is signed and not what runs;
  and that under `enforce` a notaio outage past the bundle lifetime fails closed.
- `docs/air/mapping.yaml` (`mi-12`) and the generated `docs/framework-mapping.md`: the same gap
  for subjects.
- `docs/adr/0023-composed-policies.md`: implemented but for decision 7's v4 fields.
- Roadmap 04 and `ROADMAPS.md`: the phase 5 threat model item done.
- The ADR is numbered 0023: main took ADR-0022 for the registry audience (#111) while this
  branch was open, and every reference on the branch moved with it.

### Why
ADD's last step: an ADR is not implemented until the pass is done. No knob, profile, RBAC rule,
admission rule, listener or bundle format changed, so `registry.rs` and `builtin.rs` stand as they
are. The corrections are coverage the mapping overstated before this ADR, not a change in notaio. ADR-0022 (registry audience) is proposed and has nothing implemented to map.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-24 08:15] - Composed policies in the controller: the watch, includedBy, e2e (roadmap 04 phase 3)

**Author:** Erick Bourgeois

### Added
- `crates/notaio/src/include.rs` and `include_tests.rs`: `included_by` and `related`, the pure
  relations between composites and includes (ADR-0023).
- `crates/notaio/tests/e2e_compose.rs`, `make kind-e2e-compose`, `E2E_SUITES` and the
  `.github/workflows/e2e.yaml` matrix row: a composite of two `publish: false` policies published
  and verified; the includes publish nothing and report `includedBy`; reordering `includes` keeps
  the digest and version; an include widened past the composite's ceiling stops the re-sign with
  the last bundle kept; a deleted include reports `IncludeNotFound`.

### Changed
- `crates/notaio/src/main.rs`: a second watch on `SandboxPolicy` re-evaluates the policies that
  include the changed one, and the ones it includes now or last included. Deletions included.
- `crates/notaio/src/reconcile.rs`: lists the namespace's policies once per reconcile, from the
  API, to resolve includes and to write `status.includedBy`. Replaces the per-name reads.
- `crates/sandboxpolicy-api/src/policy.rs`: `status.includes` and `status.includedBy` always
  serialized: status is written as a JSON merge patch, so an omitted empty list would never clear.
- `deploy/crds/`, `docs/src/reference/`: regenerated.
- ADR-0023, `docs/architecture.md`, roadmap 04 and `ROADMAPS.md`: phase 3 marked done.

### Why
ADR-0023 decision 6: a change to an include must reach every composite promptly, not at the next
half-life refresh, so a widening past a composite's ceiling stops its re-signing at once.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-24 01:30] - Composed policies: spec.includes, L031 to L033 (roadmap 04 phases 1 and 2)

**Author:** Erick Bourgeois

### Added
- `crates/sandboxpolicy-api/src/policy.rs`: `spec.includes` (at most `MAX_INCLUDES`, four, a
  list-map keyed by `name`), `spec.publish` (default `true`), a CEL rule refusing `includes` with
  `publish: false`, and `status.includes` (`name`, `uid`, `contentDigest`) and
  `status.includedBy` (ADR-0023).
- `crates/sandboxpolicy-core/src/compose.rs` and `compose_tests.rs`: `compose`, the effective
  policy with the origin of every named entry, `content_digest` of what an include contributes,
  and L031 (two includes supply one key), L032 (nested includes, and the list's shape for
  `notaio lint`) and L033 (subjects wider than an include's). Findings on an included entry name
  the include.
- `crates/notaio/src/lint.rs`: includes resolved across the input files; `I012` for an include
  not in the inputs.
- `examples/sandboxpolicy-composite.yaml`, `examples/exposureceiling-build-agent.yaml`: a
  composite of two `publish: false` policies under its own ceiling.

### Changed
- `crates/sandboxpolicy-core/src/evaluate.rs`: `EvalInput.includes`. Lint, the ceiling checks
  (L014 to L016) and compilation run on the effective spec; `IncludeNotFound` (retried every
  minute) and `NotPublished` (Ready, no bundle, no ceiling needed) reasons.
- `crates/notaio/src/reconcile.rs`: fetches a composite's includes by name in its namespace. No
  watch on includes yet (phase 3): an include's change reaches a composite at its next refresh.
- `crates/sandboxpolicy-core/src/lint.rs`: L031 to L033 in `RULES` and the table; L030 stays
  reserved for ADR-0019.
- `deploy/crds/`, `docs/src/reference/`: regenerated (`make manifests`).
- ADR-0023, `docs/architecture.md`, roadmap 04 and `ROADMAPS.md`: phases 1 and 2 marked done.

### Why
ADR-0023: a sandbox that needs several policies' grants names one policy, and one ceiling
approved by Security bounds the combination (ADR-0007, objective O3). The threat model pass is
roadmap 04 phase 5, once the controller watch and the e2e suite land.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [x] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-24 00:11] - ADR-0023: a policy composed of others (roadmap 04 phase 0)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0023-composed-policies.md`: `SandboxPolicy.spec.includes` (one to four policies in the
  same namespace, one level), named parts only, the composite's own entry replacing an include's,
  collisions refused (L031), no nested includes (L032), subjects no wider than every include's
  (L033), L014 to L016 on the effective content against the composite's own ceiling,
  `spec.publish: false` for a policy that exists only to be included, and in bundle v4
  `includes` and per-entry `from` as audit data only. notaio gains no
  `delete` on ConfigMaps: a policy that stops publishing has its old bundle expire (ADR-0018).
- `docs/src/adr/0023-composed-policies.md`, `docs/src/adr/index.md`, `docs/mkdocs.yml`: the site
  stub, index row and nav entry.

### Changed
- `docs/architecture.md`: a "Composed policies" section under Evaluation (the CALM step,
  deferred until the model is bootstrapped).
- `.github/community/04-composed-policies.md`, `ROADMAPS.md`: roadmap 04 in progress, phase 0's
  ADR item done, D6 and D7 decided, the ADR number (0022, not 0023), `I012` for a missing
  include, and phase 1's field in `sandboxpolicy-api` with `make manifests`.

### Why
A sandbox names one policy, and a workload needing several policies' grants had only a copied
policy with no ceiling. Composing in notaio keeps one ceiling approved by Security over the
combination and one signed bundle per sandbox (ADR-0007, T5.4, objective O3), where mediatore
ADR-0065's composition at the broker left the union unbounded.

### Impact
- [ ] Breaking change (CRD schema, bundle schema, public API)
- [ ] Requires cluster rollout (CRDs, profiles or controller)
- [ ] Config or examples change only
- [x] Documentation only

## [2026-11-23 04:30] - Release prep v0.8.0

**Author:** Erick Bourgeois

v0.8.0 is the fixes from the 2026-11-22 security review (#109): status written only by notaio
(ADR-0021), consumers refusing another policy's bundle and a lifetime over one day (ADR-0008
decision 7, ADR-0002 decision 5 as amended), the `FileFloor` temporary file, and `notaio lint`
refusing symlinks. v0.8.0-rc.1 ran on the test cluster first, admission included.

### Changed
- `Cargo.toml` and `Cargo.lock`: the workspace crates at 0.8.0. Minor, not patch: `floor::accept`
  and `floor::accept_audience` changed signature.
- `docs/src/guides/consume-a-bundle.md`: the dependency example pins `v0.8.0` (it said `v0.3.0`,
  older than the `accept` it documents).

### Added, in #109 without an entry
- `.github/workflows/docs.yaml` also runs on `.github/requirements/**`, so a change to the
  hash-locked Poetry runs the job that installs it.
- `.github/workflows/dependabot-auto-merge.yaml`: a Dependabot pull request for
  `/.github/requirements` is held for review, not auto-merged, with a comment saying why
  (`hold-reason`). Dependabot recompiles that lock without its Python 3.11 target (#105), and the
  e2e gate never installs it. An approval still lets it merge.

## [2026-11-22 22:30] - Docs CI: the Poetry lock targets Python 3.11 again

**Author:** Erick Bourgeois

### Fixed
- `.github/requirements/poetry.txt`: Dependabot's msgpack bump (#105) regenerated the lock without
  `--python-version 3.11`, dropping `importlib-metadata` and `zipp`, which `keyring` needs below
  Python 3.12, so the Documentation workflow's `--require-hashes` install failed on the next pull
  request that touched the docs. Regenerated with the command in the file's header, keeping the
  versions the lock held before (`importlib-metadata` 9.0.0, `zipp` 4.1.0) rather than a newer
  release that adds a dependency. Against the last working lock, only Dependabot's certifi and
  msgpack bumps differ. Checked with a hash-pinned install in `python:3.11-slim`.

## [2026-11-22 16:00] - Consumer verification and lint input hardening (ADR-0002, ADR-0008)

**Author:** Erick Bourgeois

The Low findings of the 2026-11-22 security review, in the same pull request as ADR-0021.

### Added
- `sandboxpolicy-bundle`: `VerifyOptions::max_lifetime`, defaulting to the new
  `MAX_BUNDLE_LIFETIME_SECONDS` (one day), and `BundleError::LifetimeTooLong`. A consumer refuses
  a bundle whose `notAfter` is more than that after its `issuedAt`, for policy and audience
  bundles alike (`check_window`). ADR-0002 decision 5, amended.
- `sandboxpolicy-bundle`: `floor::check_policy`, `floor::check_audience` and
  `BundleError::WrongSubject`. ADR-0008 decision 7 (new).
- Conformance vectors: `refused-wrong-policy`, `refused-wrong-audience` and
  `refused-lifetime-too-long` (both kinds), now 17 per suite; existing vectors are byte for byte
  unchanged. `docs/src/reference/conformance.md` regenerated.
- Tests: the lifetime cap (`tests/bundle.rs`, `tests/audience.rs`), the subject check
  (`tests/floor.rs`, `tests/audience.rs`), the file floor's temporary file (a planted symlink, a
  leftover from a crash, mode `0600`), and lint inputs with symlinks (`crates/notaio/tests/lint.rs`,
  red before the fix).

### Changed
- **Breaking (crate API):** `floor::accept` and `floor::accept_audience` take the namespace and
  name the consumer asked for, and refuse any other bundle before the floor is read. No consumer
  called them (mediatore uses `next_floor`). `conformance::run` and `run_audience` ask for the
  suite's own subject. The `verify_and_record` example takes `<namespace> <policy>`.
- `FileFloor` creates its temporary file exclusively (`create_new`, never through an existing file
  or symlink) with mode `0600`, unlinking a leftover from a crashed process with the same pid and
  trying once more. mediatore-guest will run it as root (ADR-0008 decision 5, amended).
- `crates/notaio/src/cli.rs`: `MAX_BUNDLE_LIFETIME_SECONDS` is the bundle crate's constant, so the
  controller's maximum and the consumers' cannot drift.
- `notaio lint` refuses a symlink found while walking a directory (an input error), instead of
  following it: a pull request could loop the walk or have it read outside the tree. A path named
  on the command line is still followed. ADR-0006 decision 3 notes it.
- `docs/src/guides/consume-a-bundle.md`, `docs/src/concepts/bundle.md`,
  `docs/src/developer/index.md`: the new `accept` signature, the two refusals, the floor file's
  permissions, the example's arguments, the vector count.
- `docs/threat-model-mapping.md`: full pass, stamp now also names ADR-0002, ADR-0006 and ADR-0008
  as amended 2026-11-22. T5.4, the lint row and consumer downgrade protection updated; no other
  row changed.
- `docs/src/adr/index.md`: removed a duplicated ADR-0021 row.

### Not changed, by decision
- The Deployment's `:latest` image: release installs use the digest-pinned manifest (ADR-0009).
- NetworkPolicy egress on 443 and 6443: narrowing it to the control plane is a per-site step the
  manifest header and the install guide already require.
- Watching bundle ConfigMaps to republish a deleted one at once: it would widen what the
  controller reads (T8.2) to shorten an outage already bounded by the refresh.

## [2026-11-22 12:00] - Status is written only by notaio (ADR-0021)

**Author:** Erick Bourgeois

### Added
- `docs/adr/0021-status-written-only-by-notaio.md`, with its docs-site stub, index row and nav
  entry. The GitOps-only admission rule named the main resources, which do not match their
  `/status` subresources, while notaio reads status back as input: the previous bundle version and
  digest, the refresh time, and an audience's standing in a collision. Any identity with RBAC to
  patch status could make notaio publish below what consumers hold, or have a platform audience's
  change refused. Found in a security review on 2026-11-22.
- `deploy/admission/gitops-only.yaml`: a second ValidatingAdmissionPolicy and binding,
  `sandbox-status-notaio-only`, matching `UPDATE` of the status of `SandboxProfile`,
  `SandboxPolicy`, `KnobGrant` and `SandboxAudience` and admitting only
  `system:serviceaccount:notaio-system:notaio`. Same file, so it is applied and removed with the
  spec rule.
- `crates/notaio/tests/e2e_admission.rs`: `status_writes_are_denied_even_for_cluster_admin`, and
  the GitOps test now waits for both rules, checks the controller still publishes, and checks
  cluster-admin is refused a status patch on the published policy.

### Changed
- `docs/threat-model-mapping.md`: full pass, stamped 2026-11-22 against ADR-0001 to ADR-0021. A
  new "Implemented here" row for status; the T8.2 and collision rows cite ADR-0021. The guest rows
  now say what the code does: mediatore verifies bundles and keeps the floor with `next_floor`,
  refusing a bundle whose signed namespace is not the one it was read from; mediatore-guest does
  not link `sandboxpolicy-bundle` yet (roadmap 00 phase 3). The docs were ahead of the code.
- `CLAUDE.md`, `CONTRIBUTING.md`, `.claude/rules/rust-style.md`, the `Makefile` comment on
  `bundle-deps-check`: the guest *will* link the bundle crate, not *does*.
- `docs/architecture.md`, `docs/src/guides/install.md`: notaio is the only status writer, and the
  username to change when notaio runs in another namespace.

## [2026-11-21 21:30] - Attest without a storage record; roadmap 00's rule for a superseded bundle

**Author:** Erick Bourgeois

### Changed
- `.github/workflows/build.yaml`: the attest job passes `create-storage-record: false`. Since the
  provenance action's v4, every release warned that `artifact-metadata: write` was missing and
  that no storage record could be made. The record is optional org metadata and verifies nothing;
  the provenance attestation is pushed as before, and the token gains no permission.
- `.github/community/00-m3-integrate-the-consumers.md`, phase 2, "At every mint": a bundle
  superseded since the claim is followed only while the running sandbox is still inside the new
  version (it would be admitted under it, and nothing it was rendered with is wider), otherwise
  the mint is refused and the sandbox claimed again. Decided 2026-11-21, replacing both the
  roadmap's "always refuse" and mediatore's "always follow"; mediatore builds it, shadow first.

## [2026-11-21 21:00] - Roadmap 00 audited against the mediatore tree

**Author:** Erick Bourgeois

### Changed
- `.github/community/00-m3-integrate-the-consumers.md`: status and phases 2 to 4 rewritten from
  the state of mediatore on 2026-11-21 (its ADR-0030, ADR-0053, ADR-0054, ADR-0055). Not complete:
  phase 2 is built behind switches that default to shadow and proven on kind, not enforced live;
  eligibility by group is not built; phase 3 has not started (D4 undecided); D6 is open. One box
  closes (the broker's egress and rules kept only as a ceiling). A "what is left" list is added.
- Recorded, not decided here: mediatore follows a superseded bundle's newer version at a mint
  where this roadmap said the mint is refused.
- `ROADMAPS.md`: the roadmap 00 row and the M3 paragraph say the same.

## [2026-11-21 20:30] - One changelog: the root CHANGELOG.md is removed

**Author:** Erick Bourgeois

### Removed
- `CHANGELOG.md` at the repository root. This file is the project's only changelog from now on;
  release notes are written for each GitHub release from its entries.
- The documentation site's Changelog page (`docs/src/changelog.md`) and its `nav` entry: it only
  pulled in the root file.

### Changed
- `.claude/rules/documentation.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, `README.md`,
  `docs/src/developer/index.md`, ADR-0009 (one sentence) and the `release-version` warning in the
  `Makefile` no longer point at the root file.

## [2026-11-21 19:30] - notaio writes only its own ConfigMaps (ADR-0003 amended, security audit)

**Author:** Erick Bourgeois

### Fixed
- `crates/notaio/src/adopt.rs` (new): `is_foreign` says whether a ConfigMap holding a bundle's
  name is not notaio's (no `app.kubernetes.io/managed-by: notaio` label). `reconcile.rs` and
  `audience.rs` ask it before publishing: a foreign ConfigMap is never applied to, its
  `bundle-version` and `bundle-digest` annotations are never read, and the object reports
  `Ready=False, BundleNameTaken`, requeued every 300 seconds. Before, the forced server-side apply
  and the controller owner reference took over any ConfigMap named `<policy>-bundle` or
  `<audience>-audience`, and deleting the policy garbage-collected it.

### Changed
- ADR-0003 amended (decision 1). `docs/architecture.md`, the troubleshooting table.
- The label key and value are constants in `adopt.rs`, used where the ConfigMaps are built.

- `Makefile` `kind-deploy`: `rollout restart` after the image is set. The tag is always
  `local-dev`, so on an existing cluster the pods kept the previous build; the new e2e first ran
  against the old controller that way (and failed, which is the behaviour it exists to catch).

### Tests
- Five unit tests in `adopt_tests.rs`; `e2e_bundle`:
  `a_bundle_name_held_by_another_configmap_is_left_alone` (content kept, no owner, no annotation,
  survives the policy's deletion).

### Threat model pass
- `docs/threat-model-mapping.md`: one Implemented row added, stamp names ADR-0003 as amended.
  No other row moves; `docs/air/` unchanged.

## [2026-11-21 18:30] - Release prep v0.7.0

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml`, `Cargo.lock`: workspace version 0.7.0 (from 0.5.2; v0.6.0 and the two release
  candidates were stamped from their tags, with no prep commit).
- `CHANGELOG.md`: `[0.7.0] - 2026-11-21` (SandboxAudience and the fixes since rc.1) and, late,
  `[0.6.0] - 2026-11-17` for the jiff change that release shipped.
- `docs/src/guides/consume-a-bundle.md`: a consumer compares the bundle's signed namespace and
  name with what it looked up (from the security audit); a section on audience bundles; the
  example uses `Timestamp::now()`, left at `Utc::now()` by the jiff change. Rustdoc on
  `floor::accept` says the same.
- This file and the `cargo-quality` skill no longer name the maintainer's build hosts
  (`rules/no-real-infrastructure.md`).

## [2026-11-21 17:00] - Hardening from the security audit: version limit, OpenBao body, release version

**Author:** Erick Bourgeois

### Fixed
- `crates/sandboxpolicy-core/src/evaluate.rs`, `audience.rs`: `next_version` replaces
  `prev + 1`. At or past `jcs::MAX_SAFE_INTEGER` nothing is issued (`Ready=False,
  VersionExhausted`, status keeping the last version and digest). The previous version is the
  higher of status and the ConfigMap annotation, which is not notaio's alone to write; `u64::MAX`
  wrapped to 0 in a release build. One test each for a policy and an audience.
- `crates/notaio/src/openbao.rs`: the request and the reading of its body sit under one
  `REQUEST_TIMEOUT`, and the body is capped with `http_body_util::Limited` at
  `MAX_RESPONSE_BYTES` (64 KiB). The timeout used to end at the response head. No new dependency.
  Not covered by a test: the module's tests have no HTTP server to stall.
- `.github/workflows/build.yaml`: the release version reaches `make` through `env:`, never
  interpolated into `run:`. `Makefile`: `check-version` (reads `$VERSION` from the environment)
  is a prerequisite of `release-version`, `set-version`, `release-manifest` and
  `release-manifest-sign`; `check-version-test` in the Test job.

## [2026-11-21 12:00] - ADR-0020 amended: collision standing, header values (security audit)

**Author:** Erick Bourgeois

### Fixed
- `crates/sandboxpolicy-core/src/audience.rs`: `refused_in_collision` now decides on a
  `Standing` (new, changed, stable) per audience, replacing the stable-or-not test. A new audience
  always loses and refuses nothing; changed gives way to stable; two changed audiences of
  different tenants are decided by the namespace (platform kept), of the same kind both refused.
  Before, any two non-stable audiences refused each other, so a refused newcomer parked on a
  platform audience's name or endpoint made that audience's next edit a finding, and it was no
  longer re-signed. Found in the 2026-11-21 security audit, in v0.7.0-rc.1 only.
- `header_value_problem`: `extraHeaders[].value` must be non-empty printable ASCII (inner spaces
  and tabs allowed, no leading or trailing whitespace), under `L026`. Names alone were checked.

- `crates/sandboxpolicy-core/src/lint.rs`: `rule_problem` (L017 on audience and definition
  rules, L007 on direct egress) refuses a rule path a consumer would refuse as a request, the same
  rule as mediatore's `path_is_canonical`, confirmed with the mediatore session: dot segments,
  inner empty segments, backslash, control characters, malformed escapes and escapes decoding to
  `.`, `/`, `\\` or a control character. A dead rule before, never a widening, but L028's coverage
  check read it as inside a wider rule. Two tests in `lint_tests.rs`.

### Changed
- ADR-0020: `Amended: 2026-11-21`, decision 6 rewritten as a table of standings with the reason,
  decision 7 extended to values, two threat rows; status no longer says "Not implemented".
- `L026`'s meaning in `RULES`, the rustdoc table and the reference page.
- `docs/src/concepts/audiences.md`, `docs/architecture.md`, CRD description of `HeaderPair.value`.

### Tests
- 8 new unit tests in `audience_tests.rs`, among them every pair of standings, cross-tenant and
  not, asserting at least one side of a collision is refused.

### Threat model pass
- `docs/threat-model-mapping.md` re-stamped 2026-11-21: the team-audience row now cites the
  standing rule and the value check. No other row moves; `docs/air/` unchanged.

## [2026-11-20 16:00] - ADR-0020 SandboxAudience: signed audience definitions

**Author:** Erick Bourgeois

### Added
- ADR-0020 accepted, with the deciders' resolutions recorded: the platform audience namespace is
  `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` with no default and audiences are opt-in through it; no team
  audience through a mapped-namespace policy; a grant's endpoints are a subset of the definition's
  and an empty list reaches nothing (empty rules mean the definition's); `secretRef` and `caRef`
  carry no namespace field; a collision refuses the newcomer (an audience is stable when its
  published digest is its current content).
- `sandboxpolicy-types`: `AudienceDefinition` and its parts (`Backend`, `Placement`,
  `CredentialFormat`, `CredentialSource`, `SecretRef`, `OpenBaoSource`, `HeaderPair`,
  `DelegatedRefresh`, `ConfigMapKeyRef`). No new dependency.
- `sandboxpolicy-api`: the `SandboxAudience` CRD (`v1alpha2`, namespaced, status like a policy's).
- `sandboxpolicy-bundle`: the audience bundle (`audience.rs`): payload type
  `application/vnd.firestoned.sandboxaudience.bundle.v1+json`, schema `audience-bundle/v1`, golden
  canonical bytes and digest pinned in `tests/audience.rs` (the digest checked independently with
  `shasum`). `verify_audience_bundle` shares the signature and window checks with `verify_bundle`
  (`check_signature`, `check_window`). `floor::accept_audience`, `next_audience_floor`, with an
  audience's floor entry named `audience/<name>` so it never meets a policy's in one store.
- `sandboxpolicy-core`: `audience.rs` with `AudienceCatalog`, `lint_audience` (L017, L022 to L026,
  L029), `lint_grants` (L027, L028), `lint_definitions_against_ceiling` (L014),
  `evaluate_audience`, and `rule_covers` (the same segment glob rule as mediatore's
  `glob_covers`). `EvalInput.audiences`: `None` keeps every earlier behaviour. 49 unit tests, 5
  integration tests in `tests/evaluate.rs`.
- `notaio`: the audience reconciler (`src/audience.rs`), started only with the namespace set; one
  audience cache shared with the policy reconciler and awaited before either runs; policies
  re-evaluated when an audience they grant changes, audiences when one they collide with changes.
  `BundleSigner::sign_audience`, `events::audience`. `notaio lint --platform-audience-namespace`,
  input codes I010 and I011.
- Conformance kit for audience bundles: `conformance/audience-vectors.json` (15 vectors) and
  `audience-bundle-v1.schema.json`, `conformance::audience_suite` and `run_audience`; an optional
  `minVersion` on `Vector` (skipped when unset, so `vectors.json` keeps its shape) and one new
  policy vector, `refused-audience-envelope`. The reference page lists both suites.
- `examples/sandboxaudience-team.yaml`, `examples/sandboxaudience-platform.yaml`; `make
  policy-lint` lints with audiences on.
- e2e: `e2e_audience` (`make kind-e2e-audience`, a matrix row, `E2E_SUITES`): published and
  verified against OpenBao's key, refused as a policy bundle, kept on an L022 finding, deleted with
  its object; an undefined grant publishes nothing. `e2e_rbac` covers `sandboxaudiences`;
  `e2e_admission` refuses a direct `SandboxAudience`.
- Docs: `docs/src/concepts/audiences.md`, `docs/src/guides/bring-your-own-credential.md`,
  `docs/src/guides/platform-audiences.md`; `docs/architecture.md` (the CALM step, deferred as for
  every ADR until the model is bootstrapped); reference pages regenerated.

### Changed
- `deploy/controller/10-rbac.yaml`: read on `sandboxaudiences`, `patch` on its status, `update` on
  its finalizers. Nothing else; notaio still reads no Secret.
- `deploy/admission/gitops-only.yaml` covers `sandboxaudiences`.
- `deploy/controller/20-deployment.yaml`: the variable, commented out.
- `crates/sandboxpolicy-core/src/lint.rs`: `endpoint_problem` factored out of L017 for reuse;
  `RULES` has 29 entries.

### Threat model pass
- Full pass over `docs/threat-model-mapping.md`, stamped against ADR-0001 to ADR-0020: eight rows
  updated, two Implemented rows added (signed definitions; a team's audience kept to its namespace
  and credential), one Supported row (mediatore resolves credentials, ADR-0055), two Not covered
  rows (the Secret behind a reference; no per-audience metrics). `docs/air/mapping.yaml` ri-29 and
  mi-23 moved; `make air` regenerated `docs/framework-mapping.md`. `registry.rs` and `builtin.rs`
  unchanged (no knob or profile change).

## [2026-11-17 09:05] - chrono replaced by jiff across the workspace (#94)

**Author:** Erick Bourgeois

### Changed
- Every crate manifest: `chrono` out, `jiff` 0.2 in (`default-features = false`, `std` and
  `serde`); `schemars` on `jiff02` instead of `chrono04` in `sandboxpolicy-api` and
  `sandboxpolicy-bundle`. `sandboxpolicy-types` had declared `chrono` and `chrono04` without using
  either; both dropped. `jiff` was already in the tree through `k8s-openapi` 0.29, so the lock
  loses `chrono` and gains nothing.
- Public API: `chrono::DateTime<Utc>` is `jiff::Timestamp` and `chrono::Duration` is
  `jiff::SignedDuration` on `BundleMeta`, `VerifyOptions`, `FloorEntry`, the conformance and
  evaluation contexts, `KnobGrantSpec.expires_at`, the status fields and the CLI's `--now`.
- `crates/notaio/src/leader.rs`, `metrics.rs`: the `MicroTime` and `Time` bridges are gone; the
  wrapped `Timestamp` is the same type now.
- `crates/sandboxpolicy-core/src/lint.rs`: a grant's day limit is added as hours
  (`HOURS_PER_DAY`), since `jiff` reserves calendar days for zoned time.
- Error and lint messages print a timestamp as `2026-11-15T16:46:49Z` rather than
  `2026-11-15 16:46:49 UTC`.
- `crates/sandboxpolicy-bundle/tests/fixtures/bundle-v0.5.2.json`, `tests/bundle.rs`: a bundle
  signed by v0.5.2 with sub-second `issuedAt` and `notAfter`, as that release wrote them, still
  verifies. Written first, green on v0.5.2, green after the swap.

### Why
Consolidation on the one time library the Kubernetes types already use, ahead of mediatore's own
move (firestoned/notaio#94). No contract changes: the DSSE signature is checked over the raw
payload bytes before the payload is parsed, `BundleContent` carries no timestamp, and both
libraries read and write RFC 3339 with an offset, so bundles, Grants and statuses written by
either build read under the other. `make manifests-check` shows no CRD drift (`format: date-time`
on both). `make deny` passes; the dependency is not new to the tree.

### Impact
- [x] Breaking change (public API of the `sandboxpolicy-*` crates: a minor bump)
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-11-08 20:30] - Release prep v0.5.2; ADR-0016 and ADR-0019 amended (one v4)

**Author:** Erick Bourgeois

### Changed
- Cargo.toml and Cargo.lock at 0.5.2; CHANGELOG [0.5.2] (L021).
- Recorded late: #89 also carried the amendments to ADR-0016 and ADR-0019. One bundle schema
  change, v4, with `resources` and `sources` both optional, built once by whichever ADR is built
  first; ADR-0019's lint code becomes `L022` (L021 is taken); ROADMAPS M4 says so.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-08 19:40] - L021: ceilings that disagree about an audience; lint tests moved

**Author:** Erick Bourgeois

### Added
- `sandboxpolicy-core/src/lint.rs`: `lint_classifications`, `L021` (a warning): an audience two
  ceilings classify differently, unset counting as `Internal` (ADR-0017 decision 2), reported on
  each ceiling that takes part with the audience's index and the other ceilings named. RULES and
  the module table have it; `make docs-reference` regenerated `lint-rules.md`.
- `crates/notaio/src/lint.rs`: `lint_sources_with` runs it over every ceiling in the inputs;
  `describe_ref` factored out of `describe`. The `Diagnostic.code` doc names the current ranges.
- Tests first: four in `lint_tests.rs` (both warn, unset is Internal, agreement is clean, the
  audience index), two in `tests/lint.rs` (end to end, a warning that does not fail the run);
  `rules_table_matches_the_documented_codes` counts 21.

### Changed
- The inline `mod tests` of `sandboxpolicy-core/src/lint.rs` moved to `lint_tests.rs`, as
  `rules/testing.md` asks; no test changed.
- Docs: ADR-0017 (the follow-up is done), concepts/ceilings, threat model mapping (the Lab
  audiences row), CHANGELOG Unreleased.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-08 19:00] - ADR-0019 proposed: resource sizes for K2.4

**Author:** Erick Bourgeois

### Added
- `docs/adr/0019-resource-sizes.md` (Proposed): sizes per K2.4 step in `Ceilings` (proposed
  1/2/4 vCPUs, 2/4/8 GiB, 10/20/40 GiB, pending the model), optional `spec.resources`, lint
  `L021`, bundle schema v4 with consumers first, enforcement by whatever claims the VM.
- Site stub, ADR index row, mkdocs nav; ROADMAPS M4 K2.4 points at it.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-08 17:40] - Fix: the half-lifetime refresh could slip to notAfter

**Author:** Erick Bourgeois

### Fixed
- `crates/notaio/src/refresh.rs` (new, in the library so it is tested): `is_stale` (moved out of
  `reconcile.rs`) and `next_check`, the wait before reconciling an unchanged policy: the
  evaluator's requeue or the moment the bundle turns stale plus one second, whichever is first,
  never under one second. `reconcile.rs` uses both.
- Found installing v0.5.0 on the test cluster: reconciles ran every 450 s from the restart, one at
  655 s left found the hour bundle fresh, the next re-signed it with 205 s left, and
  `NotaioBundleNearExpiry` fired. Present in every earlier release (with an hour, a refresh could
  come seconds before expiry just the same).
- Tests first in `refresh_tests.rs`: the incident, every phase from 451 s to four lifetimes left,
  the evaluator's earlier grant requeue, no bundle, an already stale bundle. Against the old
  behaviour three of nine fail.
- Docs: CHANGELOG Unreleased (Fixed), ADR-0018 note, architecture ("Refreshes on time"). No
  threat model change: the T5.4 row already says what the controller now does.

### Impact
- [ ] Breaking change
- [x] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-07 22:30] - ADR-0018 implemented: a 15-minute, bounded bundle lifetime

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/cli.rs`: `bundle_lifetime_seconds`, default 900, bounds 300 to 86400, an error
  naming the variable otherwise; `main.rs` uses it with `?` (exit 1). Tests first in
  `cli_tests.rs` (default, in bounds, `15m`, empty, 0, negative, 299, 86401, `1e3`).
- `metrics.rs`: `notaio_bundle_lifetime_seconds` (test in `metrics_tests.rs`; the reference test
  now counts 14 families). `lint.rs` uses the controller's default instead of its own 3600.
- `deploy/controller/20-deployment.yaml`: 900, with a comment on the trade.
- Docs: glossary, bundle concepts, key rotation, observability (alert relative to the lifetime),
  architecture; ADR-0018 Accepted, ADR-0002 open decision 3 marked resolved; threat model pass
  stamped against ADR-0018 (the T5.4 row says the bound); ROADMAPS M4.

### Impact
- [x] Breaking change (the default lifetime, and a refused out-of-bounds value)
- [x] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-07 21:30] - ADR-0018 proposed: tightening latency

**Author:** Erick Bourgeois

### Added
- `docs/adr/0018-tightening-latency.md` (Proposed), resolving ADR-0002 open decision 3: the
  tightened path is already immediate for watching consumers (the watch is the pushed floor); the
  lifetime bounds only a policy that turns invalid and non-watching consumers. Default 900 s,
  bounded 300 s to 86400 s, a bad `NOTAIO_BUNDLE_LIFETIME_SECONDS` a startup error (today it
  silently falls back, and accepts 0 or negative), `notaio_bundle_lifetime_seconds` and a
  `NotaioBundleNearExpiry` relative to it (the fixed 600 s would always fire under a 20-minute
  lifetime). Stub, index row, nav; ROADMAPS M4.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-07 20:30] - Release prep for v0.4.0

**Author:** Erick Bourgeois

### Changed
- `Cargo.toml` and `Cargo.lock` at 0.4.0 (`make set-version`, `cargo update --workspace`; `--locked`
  holds).
- CHANGELOG.md: `[0.4.0]`. The dashboard, L020 and honorLabels entries had been inserted under
  `[0.3.6]` (the first `### Added` after Unreleased was 0.3.6's); moved to 0.4.0.

### Why
L020 can stop an unclassified Lab policy publishing, so a minor version.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-07 19:00] - ADR-0017 implemented: audience classification and L020; honorLabels

**Author:** Erick Bourgeois

### Added
- `crates/sandboxpolicy-api/src/ceiling.rs`: `CeilingAudience.data_scope: Option<DataScope>`
  (additive, v1alpha2). `make manifests` regenerated the CRD and the reference.
- `crates/sandboxpolicy-core/src/lint.rs`: `L020` in `lint_exposure`, which now takes the profile's
  `DataScope`; `evaluate.rs` passes it. Unset is `Internal`.
- Tests first (`tests/evaluate.rs`): a lab policy refused for an unset and an `Internal` audience
  and published for a `LabOnly` one; only the unclassified audience reported; standard policies
  unaffected; `RULES` is 20. `covering_ceiling` classifies lab policies' audiences `LabOnly`.

### Changed
- ADR-0017 Accepted with the strict reading (every audience of a Lab policy), decided in review.
- Threat model full pass, stamped 2026-11-07 against ADR-0001 to ADR-0017: "Lab audiences only"
  moved from Not covered to Implemented (L020); the L003 row notes L020; the distribution and
  downgrade rows say what mediatore built in phase 1 (they still said "not built"); the dashboard
  row points at `deploy/monitoring/`. `docs/air/mapping.yaml` ri-1, mi-4 (stale M2 gap) and mi-6;
  `make air`. `docs/architecture.md` known gaps.
- Concepts: ceilings (a Lab audiences section, the L020 row, upgrade advice), knobs (L003's
  construction is now checked). `examples/exposureceiling-agent-default.yaml` sets `dataScope`.
- Observe notaio: `honorLabels: true` on the PodMonitor (found on the test cluster: the policy
  namespace label was replaced by the pod's).

### Impact
- [x] Breaking change (a LabOnly policy whose ceiling is not classified stops publishing)
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-07 17:30] - ADR-0017 proposed (audience classification); a Grafana dashboard

**Author:** Erick Bourgeois

### Added
- `docs/adr/0017-audience-classification.md` (Proposed): `dataScope` on each ExposureCeiling
  audience, unclassified meaning `Internal`, and lint `L020` refusing a `LabOnly` policy that
  exposes a non-lab audience. Calls out its one interpretation of the model (every audience of a
  Lab policy, because `L003` assumes it) for review. Stub, nav entry, and index rows for ADR-0015
  to ADR-0017 (the index lacked 0015 and 0016).
- `deploy/monitoring/`: `notaio-dashboard.json` (18 panels, Health, Policies, Bundles, Relaxations)
  and a kustomization that wraps it in ConfigMap `notaio-dashboard` with the sidecar label.
  Every query ran against a live Prometheus; Grafana 12.2 imports it.
- Observe notaio: a Dashboard section. ROADMAPS M4: knob dashboard done, audience classification
  proposed.

### Why
M4: the threat model's "lab audiences only" for K5.2 and K5.3 was not enforceable, and the knob
dashboard was a sentence in the guide.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-07 16:00] - v0.3.6 verified: the lost VEX attestation, and a new zlib CVE

**Author:** Erick Bourgeois

### Changed
- `.github/workflows/build.yaml`: `scan` needs `attest`. Both pushed an attestation to the same
  fallback referrers index at once (GHCR has no referrers API; each reads and rewrites the index);
  in v0.3.6 the provenance, pushed half a second after the VEX attestation, dropped it.
- `.vex/CVE-2026-76844.json` and its evidence (libz.so.1 not linked): `make vex-evidence` holds for
  21 statements; a Grype scan of v0.3.6's image with them reports no High.
- CHANGELOG.md Unreleased.

### Why
Verifying v0.3.6: everything else held (checksums; Cosign on the manifests, both CLI binaries and
the image; SLSA provenance; SBOM 194 crates with kube 5.0.0; the amd64 binary reports 0.3.6, stamped
from the tag without a prep commit); the VEX attestation was missing and a new High was unaccounted.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-07 14:00] - After v0.3.5 and v0.3.6: the version and changelog they shipped without

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.3.6; `CHANGELOG.md`'s Unreleased split into `[0.3.6]` (L019, kube 5, the
  docs status labels) and `[0.3.5]` (the CLI release assets), each noting that it was released
  without a prep commit; the install guide's `V=` is 0.3.6.

### Why
Both releases were cut from `main` by tag alone (ADR-0009, the tag is the version); the artifacts
are stamped right, the source on `main` catches up here.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-07 10:00] - L019, and roadmap 00 caught up with mediatore's gateway

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-core/src/lint.rs`: `L019`, a warning on a direct egress entry with method
  and path rules or a wildcard host, which mediatore's gateway does not serve (its ADR-0030
  decision 3). Test `l019_warns_of_direct_egress_the_gateway_cannot_enforce`; the rule count 19;
  the lint reference regenerated.
- Docs: ADR-0013 decision 5 amended; glossary, the policy concept, write-a-policy.
- Roadmap 00: D5 decided (mediatore ADR-0028), phase 4 largely built, phase 2's first slice
  (ADR-0030, behind a switch); `ROADMAPS.md` row 00. CHANGELOG.md Unreleased.

### Why
mediatore's gateway serves an exact host:port only; notaio accepted entries it would never serve,
and an author would learn that only from mediatore's `P007`.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-06 17:00] - ADR-0016 proposed: the source of a policy in its bundle

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0016-source-in-the-bundle.md` (new, Proposed, with its site wrapper and nav entry): an
  annotation `sandbox.firestoned.io/source` the delivery pipeline stamps, copied unverified into
  `content.sources`; no GitOps API; a `bundle/v4` that consumers accept before notaio emits it,
  because `verify_bundle` recomputes the digest from parsed content and refuses an unknown field.
  Waits for a consumer that needs it (roadmap 00 D6).
- Roadmap 03's "later" note points to it.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-06 16:00] - Docs: a status on every page (M5)

**Author:** Erick Bourgeois

### Changed
- `docs/mkdocs.yml` `extra.status` (implemented, partial, planned), icons in
  `docs/src/stylesheets/extra.css`; front matter `status:` on every content page (changelog and
  governance unlabelled, ADRs keep their own Status); `docs/snippets/status-consumers.md`, the
  note at the top of the seven pages that describe consumers enforcing.
- `crates/notaio/src/reference.rs`: generated pages open with `status: implemented` front matter;
  `reference_tests.rs` checks it; `docs/src/reference/` regenerated.
- `docs/src/concepts/bundle.md`: signed delivery is ADR-0015, no longer "planned in roadmap 03".
- `ROADMAPS.md` M5: status labels done; CHANGELOG.md Unreleased.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-06 12:00] - kube 5, k8s-openapi 0.29: the dependency upgrade validated

**Author:** Erick Bourgeois

### Changed
- `cargo upgrade --incompatible` (Erick): kube 4 to 5, k8s-openapi 0.28 to 0.29, tokio 1.54.1,
  serde_json 1.0.154, schemars 1.2.3, serde-saphyr 2.1.1, prometheus-client 0.25.2; 97 lock entries.
- `crates/notaio/tests/e2e_smoke.rs`, `e2e_openbao.rs`: `Deployment.spec` is no longer an `Option`
  in k8s-openapi 0.29 (three uses). No library or controller code changed.
- CHANGELOG.md Unreleased.

### Why
Validated on the build host: lint, 159 tests, manifests/docs-reference/conformance/bundle-deps/license
checks, `cargo deny`, the release build with an SBOM of 194 Rust crates (kube 5.0.0 among them) and
all 20 VEX statements holding, and `make kind-e2e-ci E2E_SUITE=all` on a fresh kind cluster: install,
bundle, rbac, admission, leader, openbao, all passed.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-03 09:00] - v0.3.4: release prep, and a release workflow that survives without it

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.3.4; `CHANGELOG.md` gains its `[0.3.4]` section (the `TrustedKeys` change,
  ADR-0015's guide, the workflow fix); the install guide's `V=` is 0.3.4.
- `make release-version` (new): the tag's version into `Cargo.toml`, `Cargo.lock` matched offline,
  a GitHub warning when `Cargo.toml` said otherwise; the build workflow calls it after installing
  the toolchain, in place of `set-version`. `--locked` stays. `make set-version-test` checks the path
  with `--locked`. ADR-0009 decision 6 amended (the tag is the version); the developer page says
  how to cut a release.

### Why
v0.3.4 was released before its release-prep commit; the stamp moved `Cargo.toml` but not
`Cargo.lock`, and the `--locked` binary build refused. Nothing was published; the release is
recreated on this commit.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-02 17:00] - Roadmap 00 phase 1 done (in mediatore)

**Author:** Erick Bourgeois

### Changed
- Roadmap 00: phase 1's three items ticked from mediatore's finished roadmap 09 (the Role, the
  reflector and floor, the shadow comparison and its live tier); status: phase 2 next.
- `ROADMAPS.md`: row 00 and the M3 prose.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-02 16:00] - Roadmap 03 done: ADR-0015 and the signed-delivery guide

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0015-signed-policy-delivery.md` (new, with its site wrapper): two artifacts, two
  signers, Flux verification; the accepted risk of CI-signed policies; the Cosign 3 details.
- `docs/src/guides/deliver-signed-policies.md` (new): the CI job, Security's procedure (and the
  `COSIGN_KEY` warning), the `OCIRepository` objects, the cutover without a gap, the checks.
- Threat model mapping (T8.2) and the security page's guarantees; the guides index and nav;
  CHANGELOG.md Unreleased.
- Roadmap 03 done; `ROADMAPS.md` row 03.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-02 13:30] - Roadmap 03 phase C: the test cluster on the signed artifacts

**Author:** Erick Bourgeois

### Changed
- Roadmap 03 phase C: the cutover (three steps, no object recreated), the tightening through the
  signed path, the CI-only ceiling refused until Security signed it, smoke after each; the
  signing-config follow-up done; the unsigned `policies` push refused. Phase C done.
- `ROADMAPS.md` row 03.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-02 11:00] - Roadmap 03 phase B done

**Author:** Erick Bourgeois

### Changed
- Roadmap 03: phase B's Security item and documentation item done (Security's key pair, the
  first `ceilings` signed and verified); the `COSIGN_KEY` and deprecated-flag findings recorded;
  a follow-up for a no-transparency-log signing config. Status: phase C next.
- `ROADMAPS.md` row 03.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-02 10:00] - Roadmap 03: D1 and D2 decided, CI publishes

**Author:** Erick Bourgeois

### Changed
- Roadmap 03: D2 decided (CI signs both artifacts keyless; Security also signs `ceilings` with a
  key; Flux requires CI's on `policies`, Security's on `ceilings`); phase B's CI item done, the
  Security item's script and procedure written.
- `ROADMAPS.md` row 03.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-01 23:45] - Roadmap 03 phase A: Flux verifies cosign signatures as assumed

**Author:** Erick Bourgeois

### Changed
- Roadmap 03 phase A ticked, run on the test cluster's Flux v2.10.0 in a throwaway namespace:
  key-signed artifacts verify in both Cosign formats with no transparency log; unsigned, wrong-key
  and a tag moved to an unsigned digest are refused with the reason, the applied content kept. The
  Cosign 3 finding: `--tlog-upload=false` needs `--use-signing-config=false` (or a signing config
  with no transparency log); sign by digest.
- `ROADMAPS.md` row 03 in progress.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-01 23:00] - Roadmap 02 done: the test cluster's OpenBao unseals itself

**Author:** Erick Bourgeois

### Changed
- Roadmap 02 phase B ticked and the roadmap done: on the test cluster, a backup, the migration by
  `setup.sh` (21 s; transit key and public key unchanged), `check.sh` clean, a deleted pod unsealed
  in 4 s, notaio's next re-sign through it, smoke 3 of 3. Commands and names in the policy
  repository's `TESTING.md`.
- `ROADMAPS.md`: row 02 done, the M3 prose; roadmap 01's OpenBao risk resolved.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-02 09:00] - ADR-0004 decision 6: OpenBao unseals itself

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0004-signing-key-custody.md`: decision 6 (the seal is a custody decision; the
  `static` seal for the test instance, `transit` or a KMS for production) and its accepted risk.
- `docs/architecture.md` known gaps: the test cluster's Flux identity (the first bullet was stale)
  and the seal key in the cluster.
- Roadmap 02 phase C done.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-01 22:00] - Roadmap 03: policies delivered as signed OCI artifacts

**Author:** Erick Bourgeois

### Changed
- `.github/community/03-signed-policy-artifacts.md` (new): two artifacts (`policies`, `ceilings`)
  each verified by its own Flux `OCIRepository`; `policies` signed keyless by CI after lint,
  `ceilings` by Security with a key it alone holds; what the artifact signature proves versus the
  bundle signature, which stays; phases A (kind, with the format and Rekor questions to confirm),
  B (the policy repository), C (the test cluster), D (an ADR, a guide, the threat model); the
  source-in-the-bundle idea left to its own ADR.
- `ROADMAPS.md`: M3 points to it, and a status board, one row per roadmap (00 to 03), which it
  lacked; roadmap 02 had been listed only in the M3 prose.

### Why
Roadmap 01's free-plan gap: anyone with push access changes what Flux applies. Signing the
ceilings by hand moves Security's approval from a field to a signature that Flux checks.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-01 21:00] - Roadmap 02 phase A: the test OpenBao unseals itself

**Author:** Erick Bourgeois

### Changed
- `dev/openbao/openbao.yaml`: `seal "static"`, its key in Secret `openbao-seal` mounted read-only
  into the OpenBao pod; the header states where the key sits and what that exposes.
- `dev/openbao/setup.sh`: creates the seal key before OpenBao starts; initialises with one
  recovery share; migrates an instance set up before (Shamir) with its old unseal key, which
  becomes the recovery key; fails, with OpenBao's log, when the key does not open it.
- `dev/openbao/check.sh`: the seal type is `static`, with a recovery seal.
- `crates/notaio/tests/e2e_openbao.rs`: after OpenBao is scaled back, the policy it could not sign
  is published with nobody unsealing anything.
- Docs: the OpenBao signer guide's "Unsealing after a restart" (the seals 2.7 carries, the
  migration, the two failure modes, rotation); troubleshooting's `503`; the developer page; the
  Makefile's comments.
- Roadmap 02: in progress, the static seal decided; phase A and its two documentation items
  ticked.

### Why
Roadmap 02. Proven on kind first: a Shamir instance from the old `dev/openbao` migrated by the new
`setup.sh` (both transit key versions unchanged, `check.sh` clean), a deleted pod unsealed again
in 3 s, a wrong key left sealed with `setup.sh` failing on it.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [x] Config change only
- [ ] Documentation only

## [2026-11-01 16:00] - Roadmap 02: OpenBao unseals itself

**Author:** Erick Bourgeois

### Changed
- `.github/community/02-unseal-the-signer.md` (new): the seal options OpenBao 2.7.1 carries
  (checked against the binary), the recommendation (the `static` seal, its key in a Secret), the
  alternatives (transit against an OpenBao outside the cluster; a cloud KMS) and the rejected
  sidecar; phases A (kind), B (the test cluster), C (docs, ADR-0004 amendment).
- `ROADMAPS.md` M3 and roadmap 01's risk point to it.

### Why
A restarted OpenBao stays sealed until a person unseals it; once mediatore enforces bundles, an
expired bundle refuses claims and mints.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-11-01 15:00] - A key id is trusted once; roadmap 00 phase 1 progress

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/verify.rs`: `TrustedKeys::insert` refuses a duplicate key id;
  `ids()`; `Debug` printing ids only. Test in `tests/bundle.rs`.
- Roadmap 00: status and phase 1 brought up to date with mediatore's roadmap 09 and ADR-0026
  (D3 decided for the shadow phase). CHANGELOG.md.

### Why
Building mediatore's key configuration showed the replacement: mediatore had to guard against it
itself, and every other consumer would have to as well.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-11-01 11:00] - Release prep: v0.3.3

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.3.3; `CHANGELOG.md` gains its `[0.3.3]` section (`next_floor`); the install
  guide's `V=` is 0.3.3.

## [2026-11-01 10:00] - The floor decision as a pure function

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/floor.rs`: `next_floor(held, payload)`, the ADR-0008 decisions
  2 and 3 alone; `accept` calls it, behaviour unchanged. A test drives every case through it.
- ADR-0008 amended (decision 5); the consumer guide shows the async pattern; CHANGELOG.md.

### Why
mediatore ADR-0026 keeps the floor in its async store, written in one transaction so replicas
cannot race it down. notaio's `VersionFloor` is synchronous; the pure function keeps the rule in
notaio and the I/O in the consumer.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-10-31 23:45] - Release prep: v0.3.2

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.3.2; `CHANGELOG.md` gains its `[0.3.2]` section (`make cluster-smoke`, the
  quieter expired watch, the gettext VEX); the install guide's `V=` is 0.3.2.

## [2026-10-31 23:30] - Expired watches logged quietly

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/watch.rs` (new, with `watch_tests.rs`): `deserves_warning` classifies a
  controller stream error. An expired watch (410 Gone), an `ObjectNotFound` and a
  `ReconcilerFailed` (already logged and counted by `error_policy`) are routine; anything else
  warns.
- `crates/notaio/src/main.rs`: both controllers log routine errors at `debug`, others at `warn`.
- Docs: CHANGELOG.md Unreleased; roadmap 01's phase A follow-up ticked.

### Why
Seen on the test cluster (roadmap 01, A7): a watch expiring logged a `WARN` though the watcher
re-lists by itself, which trains readers to ignore warnings.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [ ] Documentation only

## [2026-10-31 23:00] - Roadmap 01 phase D: the loop proven

**Author:** Erick Bourgeois

### Changed
- `.github/community/01-run-notaio-for-real.md`: phase D ticked with results (a tightening to a
  verified bundle and a moved floor; a widening failing `L014`, with the free plan unable to block
  the merge; a sealed signer reporting `SigningFailed` and recovering on unseal). The policy
  repository and the smoke-after-merge items ticked. One follow-up left: the expired-watch `WARN`.
- `ROADMAPS.md`: roadmap 01 stage 1 done.

### Why
The test runs and their commands are in the private policy repository's `TESTING.md`; this records
the results without naming the cluster.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config change only
- [x] Documentation only

## [2026-10-31 22:00] - Roadmap 01 phase C: the read-only smoke suite

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/tests/e2e_smoke.rs` (new) and `make cluster-smoke`: three read-only tests (the
  controller rolled out, ready and leading once with the must-be-zero series at 0 on every
  replica; every policy published with a bundle that verifies against the OpenBao key and matches
  its status and identity; a direct edit denied by GitOps-only admission, via a server-side dry
  run). 3 of 3 on the test cluster; on a cluster without admission the third fails, as it must.
- Docs: the developer page; roadmap 01 phase C; CHANGELOG.md. The commands and the run log live in
  the private policy repository's `TESTING.md`, since they name the cluster.

## [2026-10-31 21:00] - Roadmap 01 phase B done: policies arrive only through Flux

**Author:** Erick Bourgeois

### Changed
- On the test cluster: the Flux Operator v0.62.1 (installer checksum and image signature
  verified) and Flux v2.10.0 through a `FluxInstance`, syncing the private policy repository with
  the maintainer's own read-only deploy key. The `platform` Kustomization applied GitOps-only
  admission; `ns-sandboxes` the namespace, notaio's bundle Role, and the research agent.
- The research agent published bundle version 1, signed by the transit key, verified against
  OpenBao's public key; a direct edit as cluster-admin is denied by the admission policy.
- Roadmap 01: phase B ticked.

## [2026-10-31 20:00] - Roadmap 01 phase B: groups from the identity provider; review on the free plan

**Author:** Erick Bourgeois

### Changed
- On the test cluster: Dex (Helm, chart 0.25.2, revision 4 to 5) gained `loadAllGroups: true` and
  `teamNameField: slug` on its GitHub connector, so tokens carry `org:team` groups; it restricts no
  organisation, so everyone who could log in still can. Rolled out with no errors; discovery offers
  the `groups` scope. Rollback is `helm rollback dex 4`. The team `firestoned:sandbox-users` holds
  the maintainer.
- The policy repository is scaffolded (`notaio lint` clean, kustomize builds, the bundle Role still
  binds `notaio-system/notaio`), with Flux's read-only deploy key generated and GitHub's host keys
  checked against the ones GitHub publishes.
- Roadmap 01: the identity step done; the repository layout as built; a risk recorded: on GitHub's
  free plan a private repository has no branch protection, so review is a habit, not a gate.

## [2026-10-31 18:30] - Roadmap 01 phase A: v0.3.1 installed on the test cluster

**Author:** Erick Bourgeois

### Changed
- notaio v0.3.1 installed on the long-lived test cluster from its verified release files, following
  the install guide step by step: the namespace and OpenBao CA, the CRDs then the rest, the bundle
  Role in the first policy namespace. The NetworkPolicy's API server rule was narrowed to the API
  server's endpoints in a local copy only (real addresses stay out of the repository).
- Checked: two replicas on different nodes, one leader, the built-in profiles Valid, `/readyz`,
  the must-be-zero series at 0, RBAC (ConfigMaps in the policy namespace only, no policy edits). A
  real bundle published and verified through OpenBao, and refused against another key; the test
  objects removed.
- Roadmap 01: phase A ticked; a follow-up to log an expired watch quietly instead of as a warning.

## [2026-10-31 23:50] - VEX for CVE-2026-84243

**Author:** Erick Bourgeois

### Changed
- Verifying v0.3.1 found a new High in the base image, CVE-2026-84243 (glibc gettext reading
  `LANGUAGE`), unfixed upstream, so the gate passed but the finding count went from 6 to 7.
  `.vex/CVE-2026-84243.json` and its evidence: the binary imports none of the gettext family or
  `setlocale`. `make vex-evidence` holds with 20 statements.

## [2026-10-31 23:30] - Release prep: v0.3.1

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.3.1; `CHANGELOG.md` gains its `[0.3.1]` section: the install fixes, with an
  upgrade note for a 0.3.0 install that created the example Role.

## [2026-10-31 22:00] - Install fixes found on a real cluster: CRDs apart, no example namespace

**Author:** Erick Bourgeois

### Changed
- Roadmap 01 phase A began with a server-side dry-run of the v0.3.0 manifest against the test
  cluster. It found that the built-in profiles fail a first apply alongside their CRDs (kubectl
  maps every kind first; `make cluster-deploy` hid it by applying the CRDs separately), and that
  the manifest carried the `notaio-bundles` Role and RoleBinding for an example namespace.
- `make release-manifest` writes `notaio-<v>-crds.yaml` and `notaio-<v>.yaml`; `make
  release-manifest-sign` (new) Cosign-signs both, and the workflow calls it.
  `scripts/check_release_manifest.py` checks both: the CRDs alone in theirs, and no CRD,
  admission policy, or Role or RoleBinding outside `notaio-system` in the other. Checked by putting
  the old Role back: refused.
- `deploy/policy-namespace/notaio-bundles.yaml` (new): the bundle Role and RoleBinding with no
  namespace, out of `deploy/controller/10-rbac.yaml`; `kind-deploy` and `cluster-deploy` apply it
  into the e2e policy namespace.
- Docs: the install guide's download, apply and RBAC steps; the developer page's release
  verification; ADR-0009 amended; roadmap 01 (phase A's finding, and the Flux Operator, recorded
  with why it is used despite being AGPL-3.0 and single-vendor); CHANGELOG.md.

## [2026-10-31 18:00] - Roadmap 01: run notaio for real

**Author:** Erick Bourgeois

### Changed
- `.github/community/01-run-notaio-for-real.md` (new): stage 1 of running end to end. notaio
  installed from the signed release, Flux (raw manifests, pinned), a private policy repository with
  `notaio lint` in CI and CODEOWNERS on ceilings, GitOps-only admission naming Flux's
  kustomize-controller, a read-only `e2e_smoke` suite (the kind suites, which create policies as
  cluster-admin, stay on kind rather than exempting a namespace from admission), and three checks
  that prove the loop. No cluster, host or repository names, per the no-real-infrastructure rule.
- `ROADMAPS.md` M3 links it.
- On the test cluster: OpenBao unsealed (it had sealed on a pod restart); its transit key
  `notaio:v1` is intact, ed25519, not exportable, and matches the saved public key.

## [2026-10-31 15:00] - Docs audit: a glossary, the conformance vectors explained, stale code ranges

**Author:** Erick Bourgeois

### Changed
- `docs/src/glossary.md` (new, in the Reference nav and linked from the home page): the identifier
  families (`K` knobs by boundary, `R` steps, `L` lint rules by family, `I` input codes, the threat
  model's `T`, `S` and `O`, ADR, milestone, roadmap, key id, API and schema versions) and the terms
  used across the docs. Full code lists stay in the generated reference, linked, not copied.
- `docs/src/concepts/bundle.md`: what the conformance vectors are and why they exist, in prose; the
  consumer guide and generated list only showed how to run them.
- Stale ranges fixed: `docs/architecture.md` and the lint guide said `L001` to `L016` and `I001` to
  `I008` (now 18 and 9); both now point at the generated list instead of naming a range that goes
  stale. The security page gains rows for the endpoint rules (L007, L017, L018) and for the
  conformance vectors.

## [2026-10-31 12:00] - Roadmap 00: phase 0 complete with v0.3.0

**Author:** Erick Bourgeois

### Changed
- `.github/community/00-m3-integrate-the-consumers.md`: status "In progress"; the v0.3.0 release
  ticked, with what its verification found (CRDs at v1alpha2 only, conformance vectors identical
  to the generator's output).
- `ROADMAPS.md` M3: phase 0 done with v0.3.0, D1 and D2 decided and built, phase 1 next in
  mediatore, D3 to D6 open.

## [2026-10-31 23:00] - Release prep: v0.3.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.3.0; `CHANGELOG.md` gains its `[0.3.0]` section, opening with the upgrade
  steps for the breaking API and bundle changes.

## [2026-10-31 21:00] - The conformance kit

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/conformance.rs` (new): the `Suite`, `Vector` and `Expect`
  types, `suite()` over the checked-in `vectors.json`, the trusted keys, `error_name` (the stable
  name of a refusal), and `run`, which checks a vector with this crate's `accept`.
- `examples/conformance.rs` (new, needs the new `schema` feature): writes 14 vectors (4 accepted:
  first sight, same version, newer, new incarnation; 10 refused: downgrade, stale incarnation,
  forged signature, untrusted key under the trusted key's id, expired, not yet valid, digest
  mismatch, old schema, old payload type, malformed) with fixed seeds and clocks, and the payload's
  JSON Schema from the types. Deterministic: ed25519 signs deterministically.
- `tests/conformance.rs` (new): every vector gets its verdict from the real `accept`; the suite
  covers every refusal and has unique names; the suite and schema are for bundle v3. Checked by
  mutating one verdict: the test names the vector and both outcomes.
- The bundle crate's `schema` feature: JSON Schema derives on the payload types, off by default;
  `bundle-deps-check` still counts 36 crates.
- `Makefile`: `conformance`, `conformance-check` (in CI), and clippy on the bundle crate with the
  feature, so the example is linted.
- Docs: a generated reference page listing the vectors, a consumer guide section on running them,
  roadmap 00 (both phase 0 items done), CHANGELOG.md.

## [2026-10-31 16:00] - ADR-0014: how consumers get the bundle crates

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0014-consumer-distribution.md` (new), roadmap 00's D1: consumers pin a release tag as a
  git dependency and allow the source in `deny.toml`; nothing on crates.io before 1.0.
- `sandboxpolicy-types`: `schemars` optional, behind a `schema` feature that only
  `sandboxpolicy-api` enables; every `JsonSchema` derive is a `cfg_attr`. The generated CRDs are
  byte for byte unchanged; the types build with and without the feature.
- `make bundle-deps-check` (new, in the CI test job): the bundle crate's own tree may not contain
  schemars, kube, k8s-openapi, tokio, hyper, reqwest, rustls, ring or openssl. 36 crates today, down
  from those plus schemars. Checked both ways: turning the feature on for the bundle crate fails it.
- Docs: the consumer guide's dependency and `deny.toml` lines; CLAUDE.md's code rule names the
  check; roadmap 00 (D1 decided); CHANGELOG.md; the ADR index and nav.

## [2026-10-31 12:00] - ADR-0013: bundle v3, routes per audience, API v1alpha2

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0013-bundle-v3-routes-and-v1alpha2.md` (new), roadmap 00's D2: each audience carries
  `endpoints` and `rules` in mediatore's proxy shape (brokered, so any K4.1 step); direct egress
  becomes `{ endpoint, rules }` with its K4.1 limits kept; one endpoint, one way; `L017`, `L018`;
  ceilings approve endpoints per audience; bundle schema v3; the API moves to v1alpha2 with
  v1alpha1 retired, since serving both needs a conversion webhook (an inbound listener).
- Types: `EndpointRule`; `AudienceGrant.endpoints` and `.rules`; `EgressRule { endpoint, rules }`;
  `ExposedAudience.endpoints`; `CeilingAudience.endpoints`; `SCHEMA` and `PAYLOAD_TYPE` v3; every
  kind at v1alpha2. Endpoints and rules sorted in the canonical form.
- Lint: `L007` on direct egress in its new shape; `L017` and `L018` (new); `L014` per audience
  endpoint. `notaio lint`: `I009` refuses a retired API version by name instead of half-parsing
  it; `I001`'s text names ExposureCeiling too.
- Tests: five new evaluate tests (brokered endpoints at Hardened, every L017 case, L018 three
  ways, L007's new shape, L014 per endpoint and the exposure), the `I009` test, the RFC 8785
  fixture recomputed independently in Python (its bytes match), the schema test at v3, the rules
  table guard at 18. Every test passes.
- Examples, fixtures, generated CRDs, profiles and reference at v1alpha2; the hardened example
  gains an endpoint and a read-only rule, its ceiling the endpoint; `make policy-lint` clean.
- Docs: ADR-0002 amended; concepts (policies, ceilings, bundle), guides (write a policy, approve a
  ceiling, the install guide's upgrade warning), architecture, threat-model mapping, roadmap 00
  (D2 decided), ROADMAPS, CHANGELOG.md (breaking), the ADR index and nav.

## [2026-10-30 23:00] - Roadmap 00: the M3 plan; ROADMAPS.md

**Author:** Erick Bourgeois

### Changed
- `.github/community/00-m3-integrate-the-consumers.md` (new): the M3 plan, grounded in the mediatore
  and banlieue trees. Where things stand (policy is the broker's config; no policy field on any
  claim; the guest's only input is `/v1/me`; no signatures verified; per-audience `max_ttl`
  collapsed). Six decisions first: D1 crate distribution (git tag recommended; `schemars` behind a
  feature for the guest), D2 bundle schema v3 matching mediatore's per-audience endpoints and
  `(method, path-glob)` rules, D3 `AgentSandbox.spec.policyRef` and a group-eligibility admission
  policy, D4 the bundle over `/v1/me` with the keys in the VM image, D5 the gateway trusting the
  broker, D6 the policy version in tokens. Then four phases: notaio's contract and conformance
  vectors, mediatore in shadow, mediatore enforcing, the guest; then the gateway.
- Two stale items corrected: M3 said banlieue claims name a policy (the claim is mediatore's
  AgentSandbox now), and banlieue ADR-0109 defers a question to "mediatore ADR-0023", which is the
  VM image ADR; the gateway ADR it means is not in the mediatore tree.
- `ROADMAP.md` is now `ROADMAPS.md`, the status index of the global roadmap convention, with
  detail plans in `.github/community/`. Every reference updated; the documentation rule now
  describes the layout as in force. M5 no longer lists the LICENSE as open.

## [2026-10-30 21:00] - Release prep: v0.2.0

**Author:** Erick Bourgeois

### Changed
- Workspace version 0.2.0 (`make set-version`); `CHANGELOG.md` gains its `[0.2.0]` section,
  adding the base image bump and the SPDX headers to what Unreleased already held.

## [2026-10-30 18:00] - SPDX licence headers and their check

**Author:** Erick Bourgeois

### Changed
- An SPDX header (`Copyright (c) 2026 Erick Bourgeois, notaio`,
  `SPDX-License-Identifier: Apache-2.0`, banlieue's format) on every tracked Rust, shell, Python,
  Makefile, Dockerfile and `.github` workflow file: 80 files, after any shebang.
- `scripts/check_license_headers.sh` (new) and `make license-check`: tracked files only, so local
  `node_modules` and virtualenvs never trip it, and the exact identifier, not any SPDX line. It
  rejects a file without a header and one under another licence. Generated output and Markdown
  are not checked, as in banlieue.
- `build.yaml`: a `license-check` job on every pull request, never gated on changed paths; the
  header's last "not here yet" note is gone. Make rather than banlieue's shared action, which
  cannot run locally and checks fewer kinds of file.
- `CONTRIBUTING.md` and `.claude/rules/documentation.md`: the header and the check.

## [2026-10-30 14:00] - Pin the transit key version (ADR-0004, amended)

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/openbao.rs`: `NOTAIO_OPENBAO_KEY_VERSION` (optional; 1 or more, anything else
  refused at startup), `sign_request` (pure) sends `key_version` when pinned, and `ensure_version`
  refuses a signature from any other version, so nothing is published under a key consumers were
  not given. Four new tests. The startup log names the pinned version.
- `e2e_openbao`: pin v99, which OpenBao lacks (SigningFailed: the pin reaches OpenBao), then the
  real version (Published, signed by it), then unpin; before the step that takes OpenBao down.
- ADR-0004 amended; the rotation guide stages rotations (pin, rotate, distribute, move the pin,
  retire) and its "known limitation" is gone; troubleshooting rows; a Deployment comment; the
  generated environment reference; ROADMAP M2; CHANGELOG.md.

## [2026-10-29 16:00] - ADR-0012: image scanning and VEX

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0012-image-scanning-and-vex.md` (new): Grype on every published image, SARIF to Code
  Scanning, a gate on fixable High and Critical; curated OpenVEX in `.vex/`, attested and attached
  to releases; a statement only on mechanical evidence, re-checked every pull request.
- Grype on the current image: 31 matches, all in Debian packages of the distroless base, none
  fixable, nothing in the 200 Rust crates. `.vex/` (new): 19 statements suppress 25 of them, each
  checked by hand against the advisory text and against the binary: zlib and libstdc++ are not
  linked; 13 libc advisories name entry points the binary does not import (banlieue's symbol map
  where it applied, each re-checked); the two ld.so setuid advisories need an RPATH it does not
  have. Six stay reported with no evidence to suppress them: CVE-2026-8674 (notaio does use the
  resolver), CVE-2026-89092 (nscd), CVE-2019-1010022 to 1010025. banlieue's prose statements for
  the old glibc CVEs were not copied; they called its binary statically linked, which it is not.
- `scripts/check_vex_evidence.py` (new) with eight tests (`make vex-evidence-test`): statements
  and evidence pair up; a newly linked library, imported symbol, RPATH, other architecture or a
  weaker Deployment fails. Holds for the real binary.
- `Makefile`: `grype-install` and `vexctl-install` (pinned version and SHA-256, into `.tools/bin`,
  idempotent), `vex-evidence`, `vex-evidence-test`, `vex-assemble`, `image-scan`, `image-gate`;
  `.vex/` is a build-relevant path. All run end to end on the build host against the main image: 19
  statements, 6 SARIF results, gate passes.
- `build.yaml`: the evidence check after each architecture's build, the checker tests, a `scan`
  job (assemble, Cosign-attest `--type openvex`, scan, SARIF upload, VEX artifact, gate), and the
  VEX document among the release assets. The header's stale notes are gone. actionlint clean.
- Docs: architecture, security page, developer page (verifying the VEX attestation, adding a
  statement), threat-model mapping (the image row moves to implemented), ROADMAP, ADR index and
  nav, CHANGELOG.md.

## [2026-10-27 01:30] - v0.1.0 verification follow-ups: the SBOM and the verify docs

**Author:** Erick Bourgeois

### Changed
- Verifying v0.1.0 found its image SBOM listed 14 Debian packages and no Rust crates. `make
  release-binary` now builds with `cargo auditable` 0.7.7 (screened: MIT OR Apache-2.0, Rust Secure
  Code working group; a build tool, nothing new in the image), installed by `make cargo-auditable`
  in the Build workflow. Proven on the build host: the same image's Syft SBOM goes from 0 to 200 crates.
- `make sbom-check` (new, in the image job): at least 50 Rust crates, including notaio,
  sandboxpolicy-bundle, sandboxpolicy-core, kube, rustls and tokio. It passes on the new SBOM and
  fails on v0.1.0's.
- Docs: Cosign 3 or later (Cosign 2 cannot see the new bundle format), and `DOCKER_CONFIG` for `gh
  attestation verify` past a stale ghcr login, in the install guide and the developer page.
  ADR-0009 amended for the SBOM. `CHANGELOG.md` Unreleased: Fixed.

## [2026-10-26 23:55] - Release prep: v0.1.0

**Author:** Erick Bourgeois

### Changed
- Found while preparing the first release: every internal path dependency pinned
  `version = "0.0.1"`, which Cargo reads as exactly 0.0.1. The release workflow stamps the tag's
  version into the workspace before building, so any release would have failed to resolve. The
  pins are gone (the workspace is `publish = false`, so a path dependency needs no version).
- `make set-version-test` now also stamps a scratch copy of the workspace with a new version and
  runs `cargo metadata` on it; it fails, with that diagnosis, if a pin comes back. Checked against
  the old pins: it fails.
- Workspace version 0.1.0 (`make set-version`), so `main` and the release agree; `CHANGELOG.md`
  gains its `[0.1.0]` section.

## [2026-10-26 23:30] - ADR-0011: leader election and replicas

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0011-leader-election.md` (new): one leader by a Lease `notaio` in the controller's
  namespace; our own loop, no new dependency; 15 s Lease, renew every 5 s, give up at 10 s; losing
  the Lease ends the process; the pod name is the identity; a namespaced Role only; two replicas,
  a PDB, preferred anti-affinity; why an overlap cannot loosen a sandbox (the consumer floor).
- `crates/notaio/src/leader.rs` (new): `decide` (pure: create, renew, take over, wait) with seven
  tests, including that the leader gives up before its Lease can expire; `Elector` (`acquire`,
  `hold`, `release`), every write by `resourceVersion`, a 409 meaning another replica won.
- `main.rs`: every replica runs its caches and the listener; only the Lease holder polls the
  controllers; losing the Lease returns an error, so the process exits; a clean shutdown releases.
  `NOTAIO_POD_NAME` is required; `NOTAIO_NAMESPACE` names the Lease's namespace.
  `reconcile.rs`: no write unless leading, checked again before signing. `metrics.rs`:
  `notaio_leader`.
- `deploy/controller/`: two replicas, anti-affinity, `NOTAIO_NAMESPACE`; the `notaio-leader` Role
  and RoleBinding; `25-poddisruptionbudget.yaml` (new). `check_release_manifest.py` expects them.
- e2e: `e2e_leader` (new, in the matrix and `E2E_SUITES`): one leader agreeing with its metrics,
  the leader's pod deleted, a new leader, the take-over counted, a policy published by it.
  `e2e_rbac`: its own Lease only, nowhere else, no delete or list.
- Docs: architecture, security page, install and troubleshooting guides, a `NotaioNoLeader`
  alert, the regenerated reference (environment, metrics), ROADMAP M2, CHANGELOG.md, CLAUDE.md,
  CONTRIBUTING.md, the ADR index and nav.

## [2026-10-26 21:00] - Governance, licence and release notes

**Author:** Erick Bourgeois

### Changed
- `LICENSE` (new): Apache-2.0, the canonical text from apache.org, verbatim. Confirms what
  `Cargo.toml` already said; the README's "assumption" caveat is gone.
- `GOVERNANCE.md` (new), adapted from banlieue's and foundation neutral: roles, lazy consensus,
  ADRs, the threat model as the source of truth for security posture, votes, maintainership,
  releases and support. `MAINTAINERS.md` (new).
- `CODE_OF_CONDUCT.md` (new): the Contributor Covenant 2.1, checked verbatim against the
  published text except the reporting contact, which is the maintainers.
- `CONTRIBUTING.md` (new): sign-off and signature, ADR first, the rules from `CLAUDE.md` a
  contributor needs before writing code, and the gate (`lint`, `test`, `manifests-check`,
  `docs-reference-check`).
- `CHANGELOG.md` (new): release notes in Keep a Changelog style, with an Unreleased section that
  summarises everything on `main`; no release has been cut.
- Docs: a Governance section (governance, maintainers, contributing, code of conduct) and the
  changelog under Reference, all as snippet stubs. README: Contributing and Licence sections.
- `.claude/rules/documentation.md`: where release notes and governance live.

## [2026-10-26 18:00] - Docs: the generated Reference section

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/reference.rs` (new) renders seven pages from the code: the CRD API (every
  field from the generated schemas), lint rules (`RULES`, `INPUT_RULES`), the knob register
  (`REGISTRY`, Lab-only knobs, grant lifetimes, numeric ceilings), the built-in profiles (the full
  knob by profile matrix), metrics (parsed from what `/metrics` renders for a sample snapshot, so
  labels are real), the command line (clap's help) and the environment variables. Seven tests,
  including one that fails when the code reads a `NOTAIO_*` variable the page does not list, or
  lists one the code no longer reads.
- `crates/notaio/src/bin/docgen.rs` (new); `make docs-reference` writes `docs/src/reference/`,
  `make manifests` now runs it too, and `make docs-reference-check` fails on drift. The Build
  workflow's test job runs the check.
- Doc comments on every CRD field that had none, so the reference and `kubectl explain` describe
  every field. Descriptions only: `make manifests` regenerated `deploy/crds/`; the bundle's
  canonical form is unchanged.
- The controller's environment names and defaults are constants in `notaio::cli`, and the OpenBao
  defaults in `notaio::openbao` are public, so the generated page reads the values the code uses.
  `notaio lint`'s help now names ExposureCeiling files too.
- Docs: the Reference nav; Concepts and Guides link to the generated pages, and the metrics and
  input-code tables in the guides are replaced by links, so each exists once.
- Rules: `CLAUDE.md` (run `docs-reference-check`; never hand edit `docs/src/reference`),
  `.claude/rules/documentation.md` and the `regen-manifests` skill.

## [2026-10-26 14:00] - Docs: the Guides section

**Author:** Erick Bourgeois

### Changed
- `docs/src/guides/` (new), in the site nav before Concepts: install a release (verify it, the
  three site-specific edits, the OpenBao CA, per-namespace bundle RBAC, the admission policy, a
  health check; management cluster only); set up the OpenBao signer; write a policy; grant a
  relaxation; approve an exposure ceiling; lint a policy repository (exit and input codes, the
  Actions job, a layout that keeps the ceiling review separate); consume a bundle (trusted keys,
  `accept` and every refusal); observe notaio (scraping, every metric, starter alerts, Events,
  probes); rotate the signing key; troubleshooting by `Ready` reason, signer error and pod symptom.
- Checked against the code and a running kind cluster: the Event field selector, lint's output for
  a missing ceiling (it names no exposure, so the guides use an empty ceiling to list it), the
  signer's error strings, and the example consumer's output.
- `docs/src/developer/index.md`: the lint and consumer sections now point to their guides.
- `docs/src/index.md`: links to Guides.
- `ROADMAP.md` M2: pinning the transit key version, found while writing the rotation guide. Today
  the controller signs with the latest version, so a rotation cannot be staged at consumers first.

## [2026-10-23 21:00] - Docs: the Concepts section

**Author:** Erick Bourgeois

### Changed
- `docs/src/concepts/` (new), in the site nav after Home: an overview; knobs and steps (the eight
  boundaries, approvers, the toxic-combination legs as `lint.rs` computes them, the numeric
  ceilings per step); one page each for SandboxProfile, SandboxPolicy (every field with the rule
  that checks it, every `Ready` reason), KnobGrant (its rules, phases, and how a relaxation ends
  without revocation) and ExposureCeiling; the bundle (contents, the seven checks
  `verify_bundle` makes, in order, and why the transport is untrusted); and the life of a change,
  with the eight gates between a pull request and enforcement. Claims about consumers are limited
  to what ADR-0002, 0003 and 0008 decide.
- `docs/src/index.md`: links to Concepts; ExposureCeiling in the diagram; "four CRDs". `README.md`:
  "four CRDs".
- `docs/architecture.md`: the observability bullet rewrapped.
- `Makefile` `docs-linkcheck`: skips the site's own absolute URLs, which are canonical tags and
  404 for any page not deployed yet, so the check reports real breakage only. Every relative and
  external link is still checked.

## [2026-10-23 18:00] - ADR-0010: health, metrics and Events

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0010-health-metrics-and-events.md` (new): one listener on 8080 serving `GET /healthz`,
  `/readyz` and `/metrics` only, reading no body; ingress from the monitoring namespace only;
  gauges computed from the caches at scrape time; a fail-open guard before signing; Events on
  transitions; `create`/`patch` on `events.k8s.io` Events. Amends the no-inbound and RBAC rules in
  `CLAUDE.md` and `docs/architecture.md` to match.
- `crates/notaio/src/http.rs`, `metrics.rs`, `guard.rs`, `events.rs` (new), each with tests: exact
  routes and refused methods over a real socket; the must-be-zero series present at 0 from the
  start; relaxations by phase, age and expiry; bundle age; each guard check failing on its own;
  Events only on transitions, notes cut to the API server's 1024 bytes.
- `crates/notaio/src/reconcile.rs`: the guard runs before signing (`Ready=False, FailOpenRefused`,
  nothing published); counters for published bundles, signing failures and reconcile errors;
  Events for policies, grants and profiles. `main.rs`: the listener's own caches of profiles,
  policies and grants (the controllers' stores wake only one readiness waiter, found on kind),
  readiness after their first list, the listener bound before the controllers start.
- `deploy/controller/`: the `http` port and both probes, `NOTAIO_POD_NAME`, the Events rule in the
  ClusterRole, and the NetworkPolicy's one ingress rule.
- e2e: `e2e_install` scrapes the deployed controller through a port-forward and checks both
  must-be-zero series; `e2e_rbac` checks Events are `create`/`patch` only; `e2e_bundle` and
  `e2e_openbao` wait for the `Published`, `NoApprovedCeiling` and `SigningFailed` Events.
- New dependency: `prometheus-client` 0.25.1 (Apache-2.0 OR MIT, the Prometheus project);
  `cargo deny check` passes. Dev only: kube's `ws` feature, for the port-forward.
- Docs: the architecture, the security page, the developer guide, the threat-model mapping (the
  relaxation metric moves to implemented), ROADMAP M2, the ADR index and the site nav.

## [2026-10-23 12:00] - ADR-0009: release images and their supply chain

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0009-release-and-supply-chain.md` (new): the core of banlieue's ADR-0006. One distroless
  image for amd64 and arm64 from native-runner builds; pull requests build and push nothing; `main`
  publishes `sha-`, `main-<date>` and `latest`; a release publishes `v<X.Y.Z>`, `v<X.Y>`; keyless
  Cosign by digest, BuildKit SBOM and provenance, `attest-build-provenance`, an image SBOM; each
  release attaches `notaio-<version>.yaml` pinned by digest, Cosign-signed, with checksums.
- `.github/workflows/build.yaml`: the `release` trigger and commit verification for it; jobs
  `extract-version`, `build`, `docker`, `attest`, `release-manifest`, `upload-release-assets`; the
  test job runs `release-manifest-test` and `set-version-test`. `actionlint` clean.
- `.github/actions/extract-version`, `.github/actions/prepare-docker-binaries` (new), ported.
- `Makefile`: `release-binary`, `release-manifest`, `release-manifest-test`, `set-version`,
  `set-version-test`. `scripts/check_release_manifest.py` (new): the image pinned by digest exactly
  once, every install kind present, the admission policy absent; checked against a wrong digest, a
  surviving tag and an included admission policy, and each is refused.
- `deploy/controller/20-deployment.yaml`: `ghcr.io/firestoned/notaio:latest` (was a placeholder
  tag that never existed); a release pins it by digest in its manifest. `imagePullPolicy:
  IfNotPresent` is explicit, because `latest` defaults to Always, and Always made every kind e2e
  suite try to pull its side-loaded `local-dev` image from ghcr and time out.
- Docs: the developer guide (verifying a release), the security page, the ADR on the site,
  `ROADMAP.md` (M2), `docs/threat-model-mapping.md` (the image's integrity implemented; scanning
  and VEX not yet).

### Why
ROADMAP M2: every image so far was built by hand. notaio signs what the sandboxes enforce, so its
image has to be checkable without trusting the registry.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [x] Config or examples change only
- [ ] Documentation only

## [2026-10-23 00:00] - OpenBao is the default signer; the development seed is opt-in

**Author:** Erick Bourgeois

### Changed
- `deploy/controller/20-deployment.yaml`: signs with OpenBao transit (address, CA from ConfigMap
  `openbao-ca`, projected token, audience `openbao`). The development seed's env, Secret mount and
  creation are gone. `30-networkpolicy.yaml`: one egress rule, to OpenBao on 8200.
- `deploy/signer/development-patch.yaml` (new) replaces `openbao-patch.yaml` and
  `openbao-networkpolicy.yaml`: the seed is now the opt-in, for local experiments.
- `dev/openbao/use-signer.sh`: `ca` (copy OpenBao's CA), `openbao` (the manifest as written),
  `development` (the opt-in patch and its Secret).
- `Makefile`: `kind-deploy` depends on `kind-openbao` and copies the CA; every suite gets
  `NOTAIO_E2E_OPENBAO_PUBLIC_KEY` (`E2E_ENV`); `kind-e2e-openbao` no longer switches signers;
  `cluster-deploy` copies the CA instead of creating a seed.
- `crates/notaio/tests`: `common::openbao_key` and `common::trusted_keys` (OpenBao's public key);
  `e2e_bundle` verifies against it, and its wrong-key check forges OpenBao's key id.
- Docs: ADR-0004 (implemented and the default), architecture, the security page, `SECURITY.md`,
  the developer guide, the e2e workflow's header, `ROADMAP.md` (M2), `docs/threat-model-mapping.md`
  (T8.2 implemented for the default deployment; the "not covered" row is gone).

### Why
ROADMAP M2 and threat model T8.2: the deployment as shipped no longer holds a key that whoever
administers the cluster can read. Every e2e suite now tests that configuration, not a development
one.

### Impact
- [x] Breaking change (a deployment needs OpenBao and ConfigMap `openbao-ca`; the seed is gone)
- [x] Requires cluster rollout
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-22 12:00] - Implement ADR-0004: the OpenBao transit signer

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/dsse.rs`: `signing_input` and `envelope` split signing in two, so
  a signer that works out of band (OpenBao) produces exactly what `sign_bundle` does; `sign_bundle`
  is built on them.
- `crates/notaio/src/openbao.rs` (new, in the library): `choose_signer` (OpenBao, development or
  none; both configured is refused; `https://` and a CA required), `TransitSigner` (TLS 1.3 against
  OpenBao's CA only, Kubernetes auth with the projected token re-read on every login, cached client
  token refreshed at four fifths of its lease, `transit/sign`, one fresh login on a 403, retries
  with backoff on transport errors and 5xx, a timeout per request), `parse_signature` (key id
  `<key>:v<N>`), `parse_login`. No new crate in the lockfile: the HTTP and TLS crates were already
  there through kube.
- `crates/notaio/src/signer.rs`: `BundleSigner` (development or OpenBao) with one async `sign`.
- `crates/notaio/src/reconcile.rs`: a signing failure publishes nothing, sets
  `Ready=False, SigningFailed` with the reason, and keeps the previous bundle's version and digest.
- `deploy/signer/openbao-patch.yaml`, `deploy/signer/openbao-networkpolicy.yaml` (new): run the
  controller with the OpenBao signer. `dev/openbao/use-signer.sh` (new) switches either way.
- `crates/notaio/tests/e2e_openbao.rs` (new): no development seed; a bundle signed by `notaio:v<N>`
  that verifies against OpenBao's public key; with OpenBao gone, `SigningFailed` and no bundle.
- `Makefile`: `kind-cert-manager` (v1.21.2, checksum, webhook readiness), `kind-openbao`,
  `kind-e2e-openbao`, `cluster-deploy`, `cluster-undeploy`, `openbao-e2e`; `openbao` in
  `E2E_SUITES`. `.github/workflows/e2e.yaml`: the OpenBao signer job; `dev/**` triggers the e2e.
- Unit tests: signer choice (six cases), signature and login parsing, split signing. 104 pass.
- Docs: ADR-0004 implemented, architecture, the security page, the developer guide, `ROADMAP.md`
  (M2), `docs/threat-model-mapping.md` (T8.2 implemented with `deploy/signer/`; the default
  deployment's gap stays open; the hard floor covers signing failures).

### Why
ROADMAP M2's first item and threat model T8.2: the signing key must not be held by whoever
administers the cluster.

### Impact
- [ ] Breaking change (the default deployment is unchanged)
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-22 00:00] - tokio 1.54.0 (yanked) to 1.54.1; cargo-deny denies yanked crates

**Author:** Erick Bourgeois

### Changed
- `Cargo.lock`: `tokio` 1.54.0 to 1.54.1, and nothing else.
- `deny.toml`: `yanked = "deny"`, so `make deny` fails on a yanked crate as cargo-audit does.
  Checked both ways: against the old lockfile it fails on tokio, with the fix it passes.

### Why
tokio 1.54.0 was yanked from crates.io on 2026-10-19, and cargo-audit (`--deny warnings`) failed the
Build's security scan on `main`. cargo-deny does not treat a yanked crate as an error, which is
why its job passed in the same run. Checked locally with cargo-audit, cargo-deny, clippy and the
93 tests.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [x] Config or examples change only
- [ ] Documentation only

## [2026-10-21 08:00] - Semgrep: exclude the `args` audit note; document the docker cooldown

**Author:** Erick Bourgeois

### Changed
- `.github/workflows/sast.yaml`: `--exclude-rule=rust.lang.security.args.args`. The rule flags every
  `std::env::args()` because `argv[0]` is untrusted; nothing here reads `argv[0]` (`crdgen` and the
  `verify_and_record` example skip it; `notaio` uses clap). The comment for the existing
  `unsafe-usage` exclusion now says why it holds here: `unsafe_code = "forbid"`.
- `.github/dependabot.yml`: the docker entry's 2-day cooldown is named as the one deliberate
  exception to Semgrep's 7-day `dependabot-missing-cooldown`; its alert is dismissed as won't fix.

### Why
Code scanning alerts #13 and #14 (`args`, INFO, audit) and #11 (cooldown). Checked with the
workflow's pinned Semgrep image and flags: one finding left, the deliberate cooldown.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [x] Config or examples change only
- [ ] Documentation only

## [2026-10-21 06:00] - A test OpenBao for the transit signer (ADR-0004)

**Author:** Erick Bourgeois

### Changed
- `dev/openbao/openbao.yaml` (new): OpenBao 2.7.1 with PostgreSQL 18 as its storage backend
  (persistent volume), TLS 1.3 from a namespaced cert-manager CA (`sslmode=verify-full` to
  PostgreSQL), the audit device declared in config, Kubernetes auth via `system:auth-delegator`,
  NetworkPolicies (only `notaio-system` reaches OpenBao; only OpenBao reaches PostgreSQL).
  Images pinned by digest, restricted Pod Security.
- `dev/openbao/setup.sh` (new): idempotent; random PostgreSQL password in a Secret, init and
  unseal (state outside the repo, mode 600), a non-exportable ed25519 transit key `notaio`,
  policy `notaio-sign` (sign only), role `notaio` for `notaio-system/notaio`, prints the public key.
- `dev/openbao/check.sh` (new), `make openbao-dev-check`: the ADR-0004 properties, checked from
  outside as the signer will use OpenBao. Exits non-zero on any surprise; cleans up after itself.
- `Makefile`: `openbao-dev` and `openbao-dev-check`, with no defaults for the cluster or the state
  directory.
- `.dockerignore`: `dev/`. Developer guide: a section on it.

### Why
ADR-0004's signer needs an OpenBao to develop and test against. Stood up on the k0s test cluster
and verified: data in PostgreSQL and the key unchanged across a restart; `notaio-system/notaio`
can sign and cannot export, rotate, read the key config, use another key, encrypt or list
policies; another ServiceAccount cannot log in; another namespace cannot reach OpenBao; the audit
log records each signature request. Then torn down and rebuilt from nothing with
`make openbao-dev` (25 seconds), `make openbao-dev-check` passing, and the restart cycle (sealed,
check fails, `make openbao-dev` unseals, same key) confirmed. Two early login failures from brand
new pods could not be reproduced in four later fresh runs; the check retries login, as the signer
will have to.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [x] Config or examples change only
- [ ] Documentation only

## [2026-10-21 00:00] - ADR-0008: the consumer's persisted version floor (M1 complete)

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0008-consumer-version-floor.md`: the floor is kept per namespace and name with the
  incarnation's `uid`; same `uid` never goes down; a different `uid` is accepted only if issued
  later, so a recreated policy works and an old-incarnation replay does not; verify, persist,
  then accept.
- `crates/sandboxpolicy-bundle/src/floor.rs` (new): `VersionFloor`, `MemoryFloor`, `FileFloor`
  (one JSON file, temporary file plus sync plus rename, directory synced; a damaged file is an
  error, never an empty floor), `accept`. `BundleError::StaleIncarnation`, `BundleError::Floor`.
  No new dependency, no Kubernetes dependency.
- `crates/sandboxpolicy-bundle/examples/verify_and_record.rs` (new): the consumer loop.
- `crates/sandboxpolicy-bundle/tests/floor.rs` (new): first accept, downgrade, re-delivery, raise,
  new incarnation, stale replay, failed verification leaves the floor alone, restart, missing and
  corrupt files, unwritable floor refuses, atomic write. `e2e_bundle` now runs `accept` with a
  `FileFloor` across a consumer restart. 93 pass.
- Docs: `docs/architecture.md` (contracts table, "who trusts what"), the developer guide (consuming
  a bundle), the ADR on the site, `ROADMAP.md` (M1 complete), `docs/threat-model-mapping.md` (pass
  stamped to ADR-0008).

### Why
ROADMAP M1's last item and threat model T5.4: a consumer that forgets its floor on restart can be
downgraded to an older, looser bundle that is still signed and still valid.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-20 18:00] - ADR-0007: ExposureCeiling, the approved maximum exposure

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0007-exposure-ceiling.md`: a fourth kind, one per policy by name; exposure must be
  covered (audiences, access, token lifetime, egress, tools, lease; grants count); no ceiling, no
  bundle; a `Security` approval required; enforced by `notaio lint` and by the controller; codes
  L014 to L016 and I008.
- `crates/sandboxpolicy-api/src/ceiling.rs` (new): `ExposureCeiling`, `ExposureCeilingSpec`,
  `CeilingAudience`.
- `crates/sandboxpolicy-core`: `lint_exposure`; `EvalInput.exposure_ceiling`; `evaluate` fails
  closed (`NoApprovedCeiling`, `ExposureAboveCeiling`, `CeilingNotApproved`) and still reports
  `maxExposure`; `RULES` gains L014 to L016.
- `crates/notaio`: the controller fetches the ceiling by the policy's name and watches ceilings;
  `notaio lint` reads ceilings, I008 for one without a policy; `crdgen` emits the fourth CRD.
- `deploy/`: the new CRD (regenerated), RBAC read on `exposureceilings`, the GitOps-only admission
  policy now covers them.
- `examples/exposureceiling-agent-default.yaml` (new), covering the example policy exactly.
- Tests: core (L014 audience, token, lease, a widening grant; L015; L016), `notaio lint` (L014,
  L015, I008), fixtures updated; e2e: a ceiling before every published policy, a new "no ceiling,
  no bundle" test, ceilings in the admission and RBAC suites. 81 pass.
- Docs: architecture (the four kinds, evaluation step 7), README, the security page, the developer
  guide, the ADR on the site, `ROADMAP.md` (M1), `docs/threat-model-mapping.md` (pass stamped to
  ADR-0007; the approved-ceiling validation moves from "Not covered" to "Implemented").

### Why
ROADMAP M1 and the threat model's "maximum exposure compared with its approved ceiling": widening
a policy now needs a second, separate approval, and a grant cannot exceed what Security approved.

### Impact
- [x] Breaking change (a policy without an ExposureCeiling publishes no new bundle)
- [x] Requires cluster rollout (apply the new CRD and RBAC, record ceilings before the controller)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-20 12:00] - ADR-0006: `notaio lint`, and `notaio controller`

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0006-notaio-lint-cli.md`: one binary with subcommands; profiles from the files then
  the built-ins; the clock is now, `--now` to pin it; text and SARIF; exit 0, 1, 2; input codes
  I001 to I007.
- `crates/notaio/src/lib.rs`, `cli.rs`, `lint.rs` (new): the CLI definition and the lint engine,
  as a library so they are testable. `lint.rs` reuses `lint_knobs` and `evaluate`.
- `crates/notaio/src/main.rs`: dispatches `controller` and `lint`; the bare `3600` is now
  `DEFAULT_BUNDLE_LIFETIME_SECONDS`.
- `crates/sandboxpolicy-core`: `GrantResult.findings` keeps the structured findings behind a
  rejection; `lint::RULES` is the rule table as data, tested against the documented table.
- `deploy/controller/20-deployment.yaml`: `args: ["controller"]`, parsed by a test.
- `crates/notaio/Cargo.toml`: `clap` 4.6 (MIT OR Apache-2.0), passes `make deny`.
- Tests: `tests/lint.rs` (engine, one test per input code), `tests/cli.rs` (the real binary: exit
  codes, SARIF, usage, the deployment's arguments), two in core. 73 pass.
- `Makefile`: `policy-lint` on `examples/` and `deploy/profiles/`, clock pinned because the
  examples carry fixed dates; run in the Build workflow.
- Docs: `docs/architecture.md`, `README.md`, the developer guide (with a policy-repository
  workflow that uploads SARIF), the ADR on the site, `ROADMAP.md` (M1),
  `docs/threat-model-mapping.md` (pass stamped to ADR-0006).

### Why
ROADMAP M1 and the threat model's "toxic-combination lint on every policy pull request": a policy
the controller would reject now fails review instead of reaching the cluster.

### Impact
- [x] Breaking change (the controller is started with `notaio controller`)
- [x] Requires cluster rollout (the deployment passes `args: ["controller"]`)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-20 00:00] - Implement ADR-0005: RFC 8785 canonical form, schema v2

**Author:** Erick Bourgeois

### Changed
- `crates/sandboxpolicy-bundle/src/jcs.rs` (new), `jcs_tests.rs` (new): RFC 8785 for integer-only
  JSON. Members sorted by UTF-16 code units, minimal escaping, integers within plus or minus
  2^53 - 1, floats refused. No new dependency (`serde_jcs` considered; the bound had to be enforced
  either way, and this crate runs as root in every guest).
- `crates/sandboxpolicy-bundle/src/{content,verify,error,lib}.rs`: `canonical_bytes`, `digest` and
  `BundlePayload::new` return `Result`; `BundleError::NonCanonical`; verification refuses content
  without a canonical form.
- `crates/sandboxpolicy-bundle/src/{content,dsse}.rs`: `SCHEMA` `.../bundle/v2`, payload type
  `...bundle.v2+json`.
- `crates/sandboxpolicy-core/src/evaluate.rs`: such content fails closed, no bundle,
  `Ready=False, NotCanonical`.
- Tests: RFC 8785 sorting and escaping vectors, integer bound and float refusal, a golden digest for
  the fixture computed independently in Python, schema v2, fail closed in `verify_bundle` and
  `evaluate`. 52 pass.
- `docs/adr/0002-bundle-contract.md`: amended; schema v2 frozen, with the golden digest test as the
  guard. `docs/adr/0005-canonical-form-rfc-8785.md`: implemented.
- `docs/threat-model-mapping.md`: first full pass under `rules/threat-modeling.md`, stamped
  2026-10-20 against ADR-0001 to ADR-0005. T5.4, the signed-bundle hard floor, T8.2 (admission,
  key custody with its accepted risk) and distribution updated. No change to `docs/air/`.
- `docs/architecture.md`, `ROADMAP.md` (M1).

### Why
ADR-0005, the last change to the content's byte form before mediatore integrates (M3). Any
consumer can now recompute the digest with any RFC 8785 library. The threat model pass closes the
ADD cycle for ADR-0003 to ADR-0005.

### Impact
- [x] Breaking change (bundle schema v2: every content digest changes; no consumer has accepted v1)
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-16 00:00] - ADR-0003, ADR-0004, ADR-0005: ADR-0002's open decisions

**Author:** Erick Bourgeois

### Changed
- `docs/adr/0003-bundle-distribution.md`: the ConfigMap stays; mediatore reads it through the API
  and relays the envelope unchanged to guests over its mutual-TLS stream; no consumer trusts the
  transport.
- `docs/adr/0004-signing-key-custody.md`: the production key is a non-exportable OpenBao transit
  key; notaio may only request signatures, with Kubernetes auth bound to its ServiceAccount.
  Accepted risk recorded: a cluster admin acting as that ServiceAccount can request signatures
  (audited, key never leaves OpenBao), revisit for a malicious-admin threat model.
- `docs/adr/0005-canonical-form-rfc-8785.md`: content canonicalised with RFC 8785;
  `maxEgressBytes` bounded to 2^53 - 1; `SCHEMA` bumps to v2, which is the schema that freezes.
- `docs/adr/0002-bundle-contract.md`: amended, open decisions 1, 2 and 4 point at the new ADRs.
- `docs/architecture.md`, `docs/src/security/index.md`, `SECURITY.md`, `ROADMAP.md` (M1, M2), the
  docs site (stubs, ADR index, nav), and the rustdoc on `Signer` and `notaio::signer::from_env`.

### Why
ROADMAP M1: decide distribution, key custody and canonicalisation before the bundle schema is
frozen, because mediatore (M3) cannot integrate against a contract that may still change. ADD step
1: decisions recorded before code. The CALM step is deferred (no model yet), noted in each ADR.

### Impact
- [ ] Breaking change (ADR-0005's schema v2 will be, when implemented)
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [x] Documentation only

## [2026-10-15 00:00] - crdgen: Kubernetes formats for unsigned integers

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/src/bin/crdgen.rs`: CRDs are emitted with schemars' `uint8`/`uint16` formats
  rewritten to `int32` and `uint32`/`uint64` to `int64` (`FORMAT_REWRITES`).
- `crates/notaio/tests/manifests.rs`: `crds_use_only_formats_kubernetes_recognises` fails on any
  schema format in `deploy/crds/` the API server does not recognise.
- `deploy/crds/sandbox.firestoned.io.yaml`: regenerated. Ten `format` lines change; nothing else.
- `ROADMAP.md`: the M1 follow-up marked fixed.

### Why
Kubernetes 1.36 warns `unrecognized format` on every apply of the old CRDs (found on the k0s test
cluster). The widths are kept, and schemars' `minimum`/`maximum` are untouched, so validation does
not change. Verified with a server-side dry run on 1.36: the old CRDs warn, the new ones do not.

### Impact
- [ ] Breaking change
- [x] Requires cluster rollout (re-apply `deploy/crds/` to drop the warning; schema behaviour unchanged)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-14 01:00] - First run on a k0s test cluster (ROADMAP M1)

**Author:** Erick Bourgeois

### Changed
- `ROADMAP.md`: M1's first item marked done, with the result and two follow-ups (uint formats in
  the CRDs, a WARN on reconciling a deleted policy).
- `docs/architecture.md`: "Known gaps in v0" now reflects the k0s run.
- `deploy/admission/gitops-only.yaml`: header records where the policy has been tested.

### Why
CLAUDE.md names this as the first useful piece of work: run the controller on a k0s test cluster
and report what breaks before changing anything. The image (`ghcr.io/firestoned/notaio:dev`, pinned
by digest) was built from `main` at 7881316. All four e2e suites passed against it, NetworkPolicy
enforcement was proven with a labelled and an unlabelled listener, and everything was removed from
the cluster afterwards.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [x] Documentation only

## [2026-10-14 00:00] - Replace serde_yaml_ng with serde-saphyr; rustls 0.23.46

**Author:** Erick Bourgeois

### Changed
- `crates/notaio/Cargo.toml`: `serde_yaml_ng` replaced by `serde-saphyr` 2.0.0 (MIT OR
  Apache-2.0, passes `make deny`). Used by `crdgen` and two test files only.
- `crates/notaio/src/bin/crdgen.rs`, `crates/notaio/tests/manifests.rs`,
  `crates/notaio/tests/e2e_install.rs`: `serde_saphyr::to_string` and
  `serde_saphyr::from_multiple`.
- `deploy/crds/sandbox.firestoned.io.yaml`: regenerated. Formatting only (quote style, folded long
  descriptions); parses to the same data as before. `deploy/profiles/builtin.yaml` is byte-identical.
- `Cargo.lock`: minimal change. `serde-saphyr` and `granit-parser` in; `serde_yaml_ng`,
  `unsafe-libyaml`, `ryu` and a duplicate `hashbrown`/`indexmap` out; `rustls` 0.23.45 to 0.23.46.

### Why
RUSTSEC-2024-0449 marks `unsafe-libyaml` unmaintained (a c2rust translation of libyaml, archived,
bugs not fixed upstream), and cargo-deny and cargo-audit failed the Build on `main`. `crdgen` is the
source of truth for the checked-in manifests, so it should not depend on it. RUSTSEC-2026-0346 to
0349 (rustls, fixed in 0.23.46) were published at the same time and failed the same jobs.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout (the CRD schema is unchanged)
- [ ] Config or examples change only
- [ ] Documentation only

## [2026-10-03 00:00] - How the AgentSandbox components relate

**Author:** Erick Bourgeois

### Changed
- `docs/architecture.md`: new "Where notaio sits in AgentSandbox" section. A platform diagram, the
  components and each one's relationship to notaio, the contracts that cross component boundaries
  (who writes, who reads, where defined, state), sequence diagrams for the life of a change and the
  life of a sandbox, and who trusts what. Planned consumer behaviour is marked M3 throughout.
- `README.md`: linked banlieue, mediatore and mediatore-guest; an AgentSandbox section with the
  platform diagram; the name's meaning.
- `docs/src/index.md`: the same links, a short AgentSandbox paragraph and the platform diagram.
- `docs/mkdocs.yml`: no creation date from git-revision-date-localized, which failed strict builds
  at random on uncommitted pages.

### Why
The relationships between the AgentSandbox components were spread across ADRs in three
repositories. The core docs now explain them in one place.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [x] Documentation only

## [2026-10-02 00:00] - Badges, SECURITY.md and a MkDocs site, as in banlieue

**Author:** Erick Bourgeois

### Changed
- `README.md`: workflow badges (Build, E2E, Documentation, CodeQL, SAST), OpenSSF Scorecard, Rust,
  docs site, security policy, status, issues, last commit. The status text now says the controller
  runs end to end on kind.
- `SECURITY.md`: private vulnerability reporting, response times, notaio-specific scope.
- `docs/mkdocs.yml`, `docs/pyproject.toml`, `docs/poetry.lock`, `docs/README.md`, `docs/src/`:
  MkDocs Material site. Canonical docs (architecture, threat model mapping, framework mapping, ADRs,
  ROADMAP, built-in profiles) are pulled in with snippets, never copied. Strict build.
- `.github/workflows/docs.yaml`: builds on PRs, publishes to GitHub Pages on push to `main`.
  No CALM jobs and no release chain yet.
- `.github/requirements/poetry.{in,txt}`, `.github/tools/linkinator/`: hash-pinned Poetry and
  linkinator, from banlieue.
- `.github/dependabot.yml`: pip (`/docs`) and npm (linkinator) ecosystems.
- `Makefile`: `docs`, `docs-serve`, `docs-linkcheck`, `docs-clean`.
- `docs/architecture.md`: the first "Known gaps in v0" item now reflects the kind e2e.
- `ROADMAP.md`: M5 progress. `.claude/rules/documentation.md`: the site and its stub rule.

### Why
Same public face and supply-chain posture as banlieue.

### Impact
- [ ] Breaking change
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [x] Documentation only

## [2026-09-30 00:00] - Rename to notaio; port CI, e2e and Claude rules from banlieue

**Author:** Erick Bourgeois

### Changed
- Whole tree: the project is renamed from sicario to notaio. Crate and binary `notaio`
  (`crates/notaio`), namespace `notaio-system`, env vars `NOTAIO_*`, SSA field manager and
  `app.kubernetes.io/managed-by` label `notaio`, image and repository `firestoned/notaio`.
- `.github/workflows/build.yaml`: replaces `ci.yaml`. Makefile driven, SHA pinned, per-job path
  gating via `make ci-code-changed`, signed-commit verification, cargo-audit and cargo-deny.
- `.github/workflows/e2e.yaml`: new. One kind cluster per suite (`install`, `bundle`, `rbac`,
  `admission`), reusable via `workflow_call`.
- `.github/workflows/{codeql,sast,scorecard,dependabot-auto-merge}.yaml`, `.github/dependabot.yml`,
  `.github/CODEOWNERS`, `.github/codeql/codeql-config.yml`: ported from banlieue. CodeQL also
  analyses Python (`scripts/check_air_mapping.py`).
- `crates/notaio/tests/e2e_*.rs`, `crates/notaio/tests/common/mod.rs`: the e2e suites.
- `Makefile`: `help`, `fmt-check`, `clippy`, `deny`, `ci-code-changed`, the `kind-*` and
  `kind-e2e-*` targets.
- `Dockerfile`, `.dockerignore`: distroless image, pinned by digest, for the e2e.
- `.claude/rules/`: architecture-driven-development, threat-modeling, testing, rust-style,
  documentation, github-workflows, no-real-infrastructure, adapted to notaio.
- `.claude/skills/`: cargo-quality, regen-manifests, tdd-workflow, update-changelog.
- `CLAUDE.md`: ADD section and an index of the rules and skills.

### Why
Bring notaio under the same ADD discipline, CI shape and supply-chain posture as banlieue, and
give ROADMAP M1 ("run the controller end to end") an executable, repeatable form.

### Impact
- [x] Breaking change (namespace, env vars, field manager and label renamed)
- [ ] Requires cluster rollout
- [ ] Config or examples change only
- [ ] Documentation only
