# ADR-0036: A signed confinement for the command jail, its ceiling on the profile

- **Status:** Proposed
- **Date:** 2026-12-16
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0002](0002-bundle-contract.md) (a third current bundle schema, v6) and
  [ADR-0034](0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md) decision 6 (the
  schema is chosen by the content); extends [ADR-0007](0007-exposure-ceiling.md) (what a reviewer
  sees in `status.maxExposure`) and [ADR-0023](0023-composed-policies.md) (composition);
  [ADR-0005](0005-canonical-form-rfc-8785.md) (canonical form);
  [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md) (the signatures that cover it).
  Knobs `K2.1`, `K2.2` and `K4.5`. In mediatore: ADR-0024 (Landlock inside the jail), ADR-0091 (the
  `landlock` crate), ADR-0104 (the jail reads this confinement).

## Context

A sandbox's workload runs in a command jail whose inner layer is Landlock (mediatore ADR-0024).
What that layer grants is fixed in the consumer today, the same for every sandbox: read and execute
on the whole jail root, read, write and execute on three scratch directories (`/work`, `/tmp` and
the home, `/home/sandbox`), write on `/dev/null`, a TCP connect to the egress proxy and the decoys,
and no `bind()`. A policy cannot change any of it.

Landlock can say much more than that, per path and per right: read without execute, write without
execute, a single file instead of a directory, a bind on one port. The `nono` library mediatore used
to apply the layer exposes the same detail as a capability set. Teams want it in their policies:
a code-review agent that may read `/work` and write nothing, a build agent that may write `/work`
but run nothing it wrote, a test agent that may bind one local port for the server it tests against.

The knobs carry intent but not this detail. `K2.2` (filesystem scope) and `K2.1` (command
execution) are steps from `R0` to `R3`, approved by named roles; a step cannot list paths. The detail
has to be signed in the bundle beside the egress, so the consumer learns it from where only the
policy's author can write, and it needs a ceiling so a team cannot grant itself what the platform
did not offer.

Three facts shape where it goes:

- **The profile is platform-owned and cluster-scoped.** Teams pick one and cannot edit it, and its
  digest is already recorded in every bundle. It is where a ceiling of what any policy on it may
  grant belongs, and the knob steps it sets are where the approvals already are.
- **Landlock only adds access.** A rule cannot remove a path inside a tree another rule granted. So a
  confinement is a list of what is granted, never a list of exceptions, and narrowing means listing
  less.
- **A new member of the content is a schema change** (ADR-0002 decision 2, ADR-0034's reasoning).
  A consumer that ignored it would apply its default, which is wider than most confinements: that
  fails open, so the member cannot be one a consumer may skip.

## Decision

1. **One type, `Confinement`.** `sandboxpolicy-types` gains:

   ```yaml
   confinement:
     paths:
       - path: /usr
         access: readExecute
       - path: /work
         access: readWrite
     bindPorts: [8080]
   ```

   - `paths[].access` is one of `read`, `readExecute`, `readWrite`, `readWriteExecute`. `read` is
     reading files and listing directories; `readWrite` adds creating, writing, renaming, truncating
     and removing; each `...Execute` adds running a file. The consumer maps them to its Landlock
     rights (mediatore ADR-0104); notaio names no Landlock right.
   - `paths[].path` is absolute and normalised: no `.` or `..` component, no empty component, no
     trailing `/` (except `/` itself), no NUL, at most 4096 bytes. A path is either a directory (the
     grant covers everything under it) or a file; notaio does not know which, the consumer checks.
   - `paths` is sorted by `path`, a path appears once, at most 64 entries. `bindPorts` is sorted,
     deduplicated, each in 1 to 65535, at most 16, and serialised only when not empty.
   - `Confinement::validate` checks all of it. The CRDs carry the enum and the limits, so the API
     server refuses a bad object at apply; lint, the controller and the verifier call `validate`.

2. **The profile sets the ceiling, the policy narrows it.** `SandboxProfile.spec.confinement` and
   `SandboxPolicy.spec.confinement`, both optional. The profile's is the most any policy on that
   profile may have, and the default for a policy that sets none. A policy's replaces the profile's
   in its bundle; it can only be equal or narrower.

3. **What "narrower" means.** A policy grant `(p, a)` is covered when the profile has a grant
   `(q, b)` with `q` equal to `p` or an ancestor of it, compared by component (`/work` covers
   `/work/src`, not `/workspace`), and `a` at most `b` in this order: `read` below `readExecute` and
   `readWrite`, both below `readWriteExecute`. `readExecute` and `readWrite` do not cover each other.
   Each bind port must be one of the profile's. New lint rules, each making the policy `Invalid`
   (no bundle):
   - **L043**: a policy grant or bind port the profile's confinement does not cover.
   - **L044**: a policy sets `confinement` and its profile sets none. A profile without one has no
     ceiling to narrow, and its policies get the consumer's default.

4. **The knob steps bound the profile.** New lint rules on the profile (its `Valid` condition):
   - **L045**: a `readWrite` or `readWriteExecute` grant on a path that is not under one of the
     jail's scratch paths (`/work`, `/tmp`, `/home/sandbox`) needs `K2.2` at `R1` or above (the
     register's approver: DataOwner).
   - **L046**: a `readWriteExecute` grant (running what the workload wrote) needs `K2.1` at `R1` or
     above (Security).
   - **L047**: any bind port needs `K4.5` at `R1` or above (Security). Only the Lab profile has it.

   The scratch paths name the consumer's mounts. That is a deliberate coupling, recorded in the knob
   register next to `K2.2`; they are the paths every jail has, and a new consumer with other paths
   changes this list by ADR.

5. **Composition: a confinement is not composed.** An include that sets `confinement` is refused
   (**L048**); the composite's own, or else its profile's, is the effective one. A union would widen
   what the composite's author reviewed, and an intersection of path trees is hard to review. An
   include stays a way to share egress and audiences.

6. **The bundle carries the effective confinement.** `BundleContent` gains
   `confinement: Option<Confinement>`: the policy's, else the profile's, else absent. Absent means
   the consumer's default and leaves the bytes, digest and version of every bundle as they are now.
   The profile's `status.digest` already covers its spec, so a ceiling change shows in every bundle
   on that profile. `status.maxExposure` gains `confinement`, the effective one, so the reviewer of
   a policy sees what its sandboxes may touch.

7. **A bundle with a confinement is published under schema v6.** Schema
   `sandbox.firestoned.io/bundle/v6`, payload type
   `application/vnd.firestoned.sandboxpolicy.bundle.v6+json`. Its content is v5's (so `keyExchange`
   is allowed on an egress entry) plus `confinement`. Chosen by the content, extending ADR-0034
   decision 6: v6 when `confinement` is present, else v5 when an egress entry carries `keyExchange`,
   else v4. The verifier reads all three, and refuses v6 without `confinement` and v4 or v5 with
   it (`Schema`). A confinement that fails `validate` is refused as `Malformed`. An older consumer
   refuses v6 by its payload type. `SchemaVersion` gains `V6`.

8. **No change to `ExposureCeiling`.** Security's ceiling is about what a sandbox may reach and with
   which token; what it may touch inside its own VM is the profile's, approved through the knob
   steps of decision 4. A ceiling field can come later by ADR if Security wants one.

9. **The conformance kit.** Vectors: `v6-accepted-confinement`,
   `v6-accepted-confinement-with-key-exchange`, `v6-refused-without-confinement` (`Schema`),
   `v4-refused-confinement-under-v4` and `v5-refused-confinement-under-v5` (`Schema`),
   `v6-refused-path-relative`, `v6-refused-path-dot-dot`, `v6-refused-paths-unsorted`,
   `v6-refused-path-twice`, `v6-refused-access-unknown`, `v6-refused-bind-port-zero` and
   `v6-refused-empty-bind-ports-written` (all `Malformed`). The kit gains `bundle-v6.schema.json`.
   Lint fixtures for L043 to L048, each with one passing and one failing case.

10. **Rollout.** Nothing changes until a profile sets `confinement`. Before one does, every consumer
    of the policies on that profile must read v6. A consumer that does not refuses the bundle and the
    policy is unavailable there until it upgrades: fail closed, never the default confinement in
    place of a narrower one. Setting, changing or removing a confinement changes the content digest,
    so the version bumps and the floor (ADR-0008) refuses a replay of the older bundle.

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A team grants its sandboxes write or execute the platform did not offer | E | The policy may only narrow its profile's confinement (L043, L044); profiles are cluster-scoped and platform-owned |
| A profile widens the jail without the approvers the knob register names | E | L045 to L047 tie write outside the scratch paths, write-then-execute and bind to `K2.2`, `K2.1` and `K4.5` steps and their roles |
| An include widens a composite's jail | E | Includes may not carry a confinement (L048) |
| A confinement is stripped or widened in transit | T | It is inside the content, under the digest and both signatures (ADR-0030); the schema must match the content (decision 7) |
| A consumer that does not know the member applies its wider default | T/E | v6 has its own payload type, which such a consumer refuses (decisions 7, 10) |
| A path written to escape its grant (`/work/../etc`) | T | Paths are normalised and `validate` refuses `..`, refused at apply, lint, controller and verifier (decision 1); the consumer canonicalises again before it grants |
| An older, wider bundle is replayed after a confinement narrowed | T | The version bumps with the content digest; the floor refuses it (decision 10) |

## Consequences

- `BundleContent` and `SandboxProfileSpec` and `SandboxPolicySpec` gain a field, and
  `SchemaVersion` gains a variant: breaking for a crate user that builds them in struct literals or
  matches exhaustively, marked so in the changelog.
- The builtin profiles (Fortress, Hardened, Standard, Lab) gain no confinement in this change, so no
  bundle moves. Writing one for each is a follow-up, with the approvals their knob steps need.
- Three bundle schemas are current. Each is chosen by the content and the verifier reads all three,
  so the cost is one more row in a table, not a rollout.
- notaio now names the consumer's scratch paths (decision 4). A consumer that renames them changes
  the lint by ADR.
- What a confinement grants is only as good as the consumer's enforcement. notaio signs it; mediatore
  ADR-0104 says how the jail applies it, including what it always grants regardless (its floor).

## Alternatives rejected

- **Knob steps alone.** A step is one of four values; it cannot say which paths. That is the
  granularity this ADR exists to add. The steps stay as the approval gate (decision 4).
- **The confinement on the policy alone, with no ceiling.** A team could grant itself
  `readWriteExecute` on `/`. The profile is where the platform already decides how loose a sandbox
  may be.
- **A field of `ExposureCeiling`.** That kind is per policy and about what a sandbox reaches; a
  ceiling per policy would put the jail's shape in every team's review instead of once per profile.
- **Deny lists (`deny: [/work/.git]`).** Landlock cannot express an exception inside a granted tree;
  a deny list would promise what the consumer cannot enforce.
- **nono's profile format verbatim.** It carries fields for other platforms (macOS Seatbelt) and
  user-space checks, and ties the schema to a library mediatore is removing (its ADR-0091). The
  access names here are Landlock's meaning, which outlives either library.
- **Composing includes' confinements by intersection.** Correct but hard to review as path trees,
  and nobody asked to share a jail shape through an include.
- **The member under v4 or v5, relying on `DigestMismatch`.** An older consumer would refuse by
  accident with the wrong cause (ADR-0022, ADR-0034), and a consumer that modelled the member
  loosely could apply its default.
