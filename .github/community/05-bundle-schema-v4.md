<!-- Copyright (c) 2026 Erick Bourgeois, notaio -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmap 05: bundle schema v4, one migration, consumers first

- **Status:** Phases 0 to 6 done, 2026-11-28: ADR-0026, `L034`, the dual verifier, the
  conformance kit, the producer's switch; release N (v0.9.0) and N+1 (v0.9.2, v4 the default);
  mediatore v0.5.1 reading v4 with eligibility in shadow; the test cluster on v4, rolled back and
  forward. Phase 7's code done, 2026-11-30, and mediatore v0.5.3 (pinned to v0.9.2) running on
  the test cluster with eligibility in shadow; next: release N+2. Opened 2026-11-26.
- **Milestone:** M4 in [`ROADMAPS.md`](../../ROADMAPS.md)
- **Related:** ADR-0002 (the bundle contract, amended by this), ADR-0005 (canonical form),
  ADR-0008 (the consumer's floor), ADR-0013 (the last schema change, v2 to v3), ADR-0014 (how
  consumers take the crates), ADR-0016 (`sources`), ADR-0019 (`resources`), ADR-0023 decision 7
  (`includes` and `from`), ADR-0024 (`subjects`), ADR-0025 (a shared ceiling, open question 1 of
  ADR-0024), roadmap 04 phase 4. In mediatore: ADR-0026 (verification in shadow, the pinned tag),
  ADR-0054 decision 7 and accepted risk R-54 (eligibility waits on this), ADR-0061 (a running
  claim follows a new bundle), ADR-0066 (eligibility by group, proposed),
  `docs/design/policy-subjects.md`. Threat model K7.2, T5.4.

## 1. Goal

Every bundle notaio signs says who may use it, and every consumer reads that from the signed
bundle alone. Four ADRs add members to the bundle, and each says the same thing: one `bundle/v4`,
built once, taken by consumers before notaio emits it. This roadmap is that one migration.

What it closes:

- **Eligibility by group (K7.2) is enforced nowhere.** `spec.subjects.groups` is linted and then
  dropped at compile, so whoever may create a sandbox in a namespace may name any policy that
  namespace draws from (`docs/threat-model-mapping.md`, "Not covered yet"; mediatore R-54).
  ADR-0024 signs the list; mediatore's ADR-0066 checks it.
- **A composite's bundle cannot say which include a grant came from** (ADR-0023 decision 7), so
  mediatore's `PolicyConformant` and audit line cannot name it (roadmap 04 phase 4).
- **`resources` (ADR-0019) and `sources` (ADR-0016) get their place in the schema** without a
  second migration, even though neither is filled yet.

## 2. What we know from the code

Surveyed 2026-11-26 in notaio, mediatore and banlieue:

- **The verifier checks the schema exactly**, and checks the payload type before it: a v0.8.0
  consumer refuses a v4 envelope as `PayloadType` (`crates/sandboxpolicy-bundle/src/verify.rs`).
  So a lockstep mistake, notaio emitting v4 before its consumers can read it, refuses every
  bundle; under mediatore's `policy.audiences: enforce` every claim loses its audiences.
- **The digest is recomputed from the parsed content.** A field the reader's types do not model is
  dropped on parse and the bundle fails with `DigestMismatch`. So the v3-and-v4 verifier must model
  every v4 member, `from` included, or valid v4 bundles fail.
- **`envelope()` and `signing_input()` hard-code the v3 payload type**
  (`crates/sandboxpolicy-bundle/src/dsse.rs`), and the OpenBao signer uses exactly that pair
  (`crates/notaio/src/signer.rs`). A v4 payload signed through OpenBao would go out under the v3
  type. The development signer would not show it; `e2e_openbao` would.
- **`AudienceGrant`, `EgressRule` and `ToolRef` are also the CRD's spec types**
  (`crates/sandboxpolicy-api/src/policy.rs`). A `from` field on them would appear in the CRD,
  where authors could set it, and would break seven mediatore test sites that build those structs
  field by field.
- **The controller already has what v4 needs.** `compose` returns each named entry's origin and
  the includes, name-sorted; `status.includes` is written from them. `compile_content` re-sorts
  the lists and loses the origins, so it must carry them through the sort.
- **The floor is schema-agnostic** (`floor.rs` reads the policy and `meta` only), and the version
  keeps counting: the v4 digest always differs from v3, so the cutover is one new version for
  every policy (ADR-0024 decision 4).
- **Only mediatore consumes bundles.** Only its broker (`serve`) reads them, through
  `mediatore-policy`, pinned to tag `v0.8.0`. banlieue does not link the crates. mediatore reads
  `policy`, `audiences`, `egress` and `lease`, and ignores `profile`, `knobs`, `tools` and
  `budgets`.
- **The docs promise a release-notes callout for a schema change** (`guides/install.md`,
  `guides/consume-a-bundle.md`), and nothing produces one: the v3 release's notes were GitHub's
  generated list of pull requests.

## 3. Decisions

**D1. One migration ADR.** *Recommended:* ADR-0026, "Bundle schema v4 and its rollout", amending
ADR-0002. It owns what no field ADR does: the field list as a whole, the pairing of payload type
and schema, the dual verifier, how the producer switches, when v3 is dropped, and the release
notes. ADR-0024 is accepted with it, its open question 1 left to ADR-0025 (a ceiling over groups
changes no bundle field). ADR-0016 and ADR-0019 stay Proposed: their fields are in the schema,
filled when each is built. *Alternative:* an ADR-0002 amendment alone; it would hide a rollout
with three releases inside a contract document.

**D2. What v4 carries when notaio first emits it.** *Recommended:*

| Member | Filled | Absent means |
| --- | --- | --- |
| `subjects { groups }` | always, sorted; `[]` means nobody (ADR-0024) | never absent in v4: `Malformed` |
| `includes [{ name, uid, contentDigest }]` | for a composite, sorted by name (ADR-0023) | not a composite |
| `from` on each audience, egress entry and tool | for an entry an include supplied | the composite's own entry |
| `resources { vcpus, memoryMiB, diskGiB }` | once ADR-0019 is built | K2.4 unchecked, as today |
| `sources { policy, ceiling, grants }` | once ADR-0016 is built | no source claimed |

Every optional member is omitted, never `null`, so an absent member does not change the canonical
form. v4 does not wait for the model's K2.4 numbers: ADR-0019's own amendment fixes the shape now
and keeps the numbers as data.

**D3. The verifier in the transition release.** *Recommended:* one `BundlePayload` whose v4
members are optional, so `verify_bundle` and `accept` keep their signatures and a v3 bundle
recomputes the same digest. `verify_bundle` accepts either payload type and then refuses:

- a payload type and a schema that do not pair (v3 with v3, v4 with v4): `Schema`;
- a v3 payload carrying any v4 member or any `from`: `Schema`, so v3 is never read as v4;
- a v4 payload without `subjects`: `Malformed`.

The payload says which it is (`schema_version()`), and `VerifyOptions` gains a switch to refuse
v3, for a consumer that enforces subjects. When v3 is dropped, `subjects` stops being optional.
*Alternative:* a frozen v3 type and an enum of the two; more precise, but it breaks every caller
twice, once to add v4 and again to drop v3.

**D4. Where `from` lives.** *Recommended:* in the bundle crate, not in `sandboxpolicy-types`:
`BundleAudience { #[serde(flatten)] grant: AudienceGrant, from: Option<String> }`, and the same
for egress and tools, with `Deref` to the grant so `content.audiences[i].name` still reads. The
CRD does not change and mediatore's production code compiles unchanged (checked 2026-11-26 against
the built crate); its tests that put a shared type into a bundle's content need `.into()` (ten
sites). *Alternative:* the field on the
shared types with `schemars(skip)`; it hides the field from the conformance JSON Schema too.

**D5. How the producer switches.** *Recommended:* `NOTAIO_BUNDLE_SCHEMA`, `v3` or `v4`. In release
N it exists with default `v3`; in N+1 the default is `v4`; in N+2 it is gone. An operator turns v4
on once every consumer runs release N's verifier, and rolls back by turning it off: versions keep
counting, so a consumer on N accepts the v3 bundle that follows a v4 one, and the floor still
refuses a replay. *Alternative:* the switch is the release itself; then a rollback is a controller
downgrade.

**D6. Running claims at the cutover.** The cutover moves every policy's version once. Under
mediatore's `policy.follow`, a claim recorded before it kept its rendered policy is refused at the
first different version (its ADR-0061). *Recommended:* say so in the release notes of N+1 and in
the install guide, and leave the answer to mediatore's ADR-0066 (for example, cut over while
`follow` is `shadow`, or after such claims drain). notaio cannot see claims.

**D7. The fail-open guard checks the signed list.** *Recommended:* a fifth guard check, beside
`no-ceiling` and the others (ADR-0010): the signed `subjects.groups` equal the effective policy's
groups, sorted. It is the field that decides eligibility, so a bug that dropped or widened it
must be caught by code that is not `evaluate`. One more value in `notaio_fail_open_total`.

**D8. The release notes are written, not generated.** *Recommended:* each of N, N+1 and N+2 has a
hand-written "For consumers" section at the top of the GitHub release, and `guides/install.md`
gains an "Upgrading to bundle v4" box like the v1alpha2 one, so the promise the guides make is
kept.

## 4. Work, in order

Each phase is shippable and leaves the system no looser than before. Phases 1 to 4 make release
N; phase 6 is N+1; phase 7 is N+2.

### Phase 0: design

- [x] ADR-0026 (D1 to D8), amending ADR-0002; ADR-0024 accepted; ADR-0016, ADR-0019 and ADR-0023
      point to it for the schema half. ADR-0024's conformance path corrected
      (`crates/sandboxpolicy-bundle/conformance/vectors.json`). Done 2026-11-26.
- [x] mediatore: ADR-0066 cites notaio ADR-0024 (it says ADR-0022, which is the registry
      audience), and the switch name and P-codes in `docs/design/policy-subjects.md` follow
      ADR-0066. Done 2026-11-26: ADR-0066 corrected on mediatore's main, and the design page
      defers to it in a note at its top.

### Phase 1: `L034`, alone

- [x] `L034` (ADR-0024 decision 3): a group entry that is empty, padded, holds `*?[]{}` or repeats
      another. In the controller and `notaio lint`, on the effective spec; tests first; the
      reference regenerated. It only adds findings and needs no schema. Done 2026-11-26.

### Phase 2: the bundle crate verifies v3 and v4

- [x] The v4 types (D2), the bundle-local wrappers (D4), `SCHEMA_V3`/`SCHEMA_V4` and the two payload
      types, `BundlePayload::new_v3`/`new_v4`.
- [x] The payload type travels with the payload: `SigningInput` carries it and `envelope` takes it,
      so the OpenBao path signs v4 under the v4 type.
- [x] `verify_bundle` with the pairing and absence rules of D3; `schema_version()`; the
      `VerifyOptions` switch to refuse v3.
- [x] Tests first: the v3 golden bytes and digest unchanged; the v0.5.2 fixture still verifies; a
      v4 golden computed independently; each refusal of D3; a v4 payload with a `null` optional
      refused (`DigestMismatch`). `make bundle-deps-check` stays green. Done 2026-11-26 (`tests/v4.rs`).
      The tests found that a digest recomputed from the parsed types reads a `null` member as
      absent; the digest is now taken over the content as signed, and a member the types do not
      model is `Malformed` (ADR-0026, amended).

### Phase 3: the conformance kit

- [x] v4 vectors: accepted; a v3 payload under the v4 type and the reverse (`Schema`); a v3
      payload with a v4 member (`Schema`); a v4 payload without `subjects` (`Malformed`); a `null`
      optional (`DigestMismatch`); a member v4 does not have, digested with it (`Malformed`). The v3
      vectors stay, byte for byte. Done 2026-11-26: 24 vectors.
- [x] `bundle-v3.schema.json` frozen, `bundle-v4.schema.json` generated with `subjects` required;
      the generated conformance reference and `guides/consume-a-bundle.md` name both. Done
      2026-11-26.

### Phase 4: the producer, still emitting v3

- [x] `compile_content` carries each entry's origin through the sort and fills `includes`, `from`
      and `subjects`; with `NOTAIO_BUNDLE_SCHEMA=v3` (the default) every v4 member is left out and
      the bundle is byte for byte what release N-1 signed. Done 2026-11-26 (`EvalInput.bundle_schema`).
- [x] `NOTAIO_BUNDLE_SCHEMA` read at startup, refused when it is neither value, in the environment
      reference and as a comment in `deploy/controller/20-deployment.yaml`. Done 2026-11-26.
- [x] The guard check of D7, with its metric value and tests. Done 2026-11-26 (`subjects-mismatch`,
      the fifth value of `notaio_fail_open_total`).
- [x] e2e with `v4` set, as one suite, `e2e_schema_v4` (`make kind-e2e-schema-v4`, its own CI row):
      a composite's `includes` equal to `status.includes` and `from` on the included entry only;
      a policy's groups signed sorted; the controller switched to v3 and back with the version
      climbing each time and the payload type following. Every kind suite signs with OpenBao
      transit, so this is v4 signed by transit, verified against its key. The reorder digest is a
      unit test (`reordering_includes_keeps_the_v4_digest`). Done 2026-11-26.
- [x] **Release N**, v0.9.0, with the notes of D8. Done 2026-11-28: the workspace at 0.9.0 (#127),
      the consumer guide pinning it and naming its two API changes, the install guide's
      "Upgrading to bundle v4" box, the "For consumers" notes on the GitHub release. rc.1 and the
      release ran on the test cluster with the default v3: every bundle re-signed and admitted by
      mediatore on the previous release's crate, nothing refused.

### Phase 5: consumers take release N

- [x] mediatore: the pin moves to N, its conformance tests pass on both schemas, and its broker
      admits v3 and v4. Nothing enforced yet. Its production code needs no change; ten test sites
      need `.into()` (or `.grant`) where a shared `EgressRule` or `AudienceGrant` goes into a
      bundle's content (`mediatore-api`, `mediatore-claims`, the gateway e2e). Done 2026-11-28
      (mediatore #195): v3 17 of 17 and v4 7 of 7 vectors through the broker's own admission, and a
      kind run with notaio v0.9.0 emitting v4, every bundle admitted, nothing refused.
- [x] mediatore: ADR-0066's eligibility check in shadow against v4 bundles on the test cluster.
      Done 2026-11-28: mediatore v0.5.1 (#195, #199) on the test cluster with
      `policy.eligibility: shadow`, admitting v4. No claim has been judged yet: the first
      eligible or not-eligible line comes with the first claim through the front door.

### Phase 6: notaio emits v4

- [x] On the test cluster: `NOTAIO_BUNDLE_SCHEMA=v4`, every bundle v4 within one lifetime, nothing
      refused by mediatore; then rolled back to `v3` and forward again, nothing refused. Done
      2026-11-28 with v0.9.2 and mediatore v0.5.1: each switch re-signed all five policies one
      version up within half a minute, mediatore admitted every bundle, and the signed groups
      equal each policy's own. The test cluster now runs the default, v4.
- [x] **Release N+1**: the default is `v4`; the notes of D8, including D6. Done 2026-11-28 as
      v0.9.2 (#132; the workspace version and the consumer guide's pin caught up in #133).
- [x] The default is `v4` in code (`DEFAULT_BUNDLE_SCHEMA`), `v3` the rollback; the environment
      reference, the deployment comment and `e2e_schema_v4`, which now runs under the default, with
      every other kind suite. Done 2026-11-28, not released.
- [x] Docs: `concepts/bundle.md`, the glossary, `guides/consume-a-bundle.md`, the install guide's
      upgrade box (with D6, and a box for ADR-0022's registry audience), and `docs/architecture.md`.
      Done 2026-11-28.
- [x] Roadmap 04 phase 4 done (the notaio half); the threat model pass: the groups and the
      include behind each entry are signed ("Implemented here"), mediatore's shadow check is
      "Supported, enforced elsewhere", and enforcement stays "Not covered yet"; `docs/air/` mi-12.
      Done 2026-11-28.

### Phase 7: drop v3

- [x] The code of N+2: `SCHEMA_V3`, `PAYLOAD_TYPE_V3`, `SchemaVersion::V3`, `new_v3`,
      `has_v4_members` and `VerifyOptions::min_schema` removed; `SCHEMA`, `PAYLOAD_TYPE` and
      `BundlePayload::new` are v4; `BundleContent.subjects` required, a payload without it
      `Malformed`; any payload type but v4's is `PayloadType`, and under it the schema is read
      before the payload is parsed (`Schema`). `EvalInput.bundle_schema` removed, every bundle
      signs its groups, includes and `from`; the guard checks the signed groups of every bundle.
      Done 2026-11-30, not released.
- [x] The vectors all v4 (23): the seventeen semantic vectors regenerated under the same names,
      `v4-refused-under-v3-type` and `v4-refused-v3-with-v4-member` dropped, `v3-refused` added
      (`PayloadType`); `bundle-v3.schema.json` deleted, `PAYLOAD_SCHEMA_JSON` the v4 schema. Done
      2026-11-30.
- [x] `NOTAIO_BUNDLE_SCHEMA` removed: unset or `v4` starts (`v4` with a warning to delete it), any
      other value, `v3` included, stops the controller (ADR-0026, amended 2026-11-30). The
      deployment comment is gone and the environment reference documents the removal.
      `e2e_schema_v4` keeps the composite and the sorted groups, asserts the v4 payload type, and
      no longer switches the controller. Done 2026-11-30.
- [x] Docs: ADR-0002 and ADR-0026 amended, `concepts/bundle.md`, `guides/consume-a-bundle.md`
      ("API changes in N+2"), the install guide's upgrade box, the glossary,
      `docs/architecture.md`, and the threat model pass (ADR-0026 implemented in full). Done
      2026-11-30.
- [x] The gate: mediatore runs v0.9.2 (N+1) on the test cluster, so no consumer there still
      relies on reading v3. Met 2026-11-30 (mediatore v0.5.3, every bundle admitted as v4).
- [ ] **Release N+2** and its notes.

## 5. Done when

Every bundle notaio publishes is v4 and carries the policy's groups; mediatore checks a claim's
groups against them from the verified bundle; a composite's bundle names the include behind each
grant; and no v3 code path is left in the verifier.

## 6. Risks

- **A lockstep mistake refuses every bundle.** Emitting v4 before every consumer runs release N
  refuses all of them. Mitigated by D5 (a switch an operator turns on, and back off) and D8 (the
  notes say so in all three releases).
- **The cutover moves every version at once.** Each policy re-signs once, which is load (small at
  today's scale) and, under `follow`, a cut-off for some running claims (D6).
- **A field left unmodelled fails closed, everywhere.** If the dual verifier misses a v4 member,
  every v4 bundle is a `DigestMismatch`. The v4 vectors and a v4 golden built independently of
  the types are the check.
- **`resources` is fixed before the model's numbers.** The shape is ADR-0019's own (amendment of
  2026-11-08); if the model needs a different shape, that is a v5.
- **mediatore's documents disagree with each other** (switch name, P-codes, the notaio ADR cited).
  Phase 0 settles them before code depends on either.
