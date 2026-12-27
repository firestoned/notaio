# ADR-0052: OpenBao custody keeps no standing root token, and says what the seal gives

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0004](0004-signing-key-custody.md) (decisions 2, 4 and 6, and the
  accepted risks under Consequences). Threat model T8.2, scenario S6.

Implemented with this ADR: `dev/openbao/lib.sh`, `dev/openbao/setup.sh`, `dev/openbao/check.sh`,
the `scripts-secret-argv-check` and `kind-e2e-openbao` targets in the `Makefile`,
`crates/notaio/src/openbao.rs` (`bounded_detail`, `unpinned_key_versions`) and
`crates/notaio/src/signer.rs`. The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

ADR-0004 puts notaio's signing keys in OpenBao transit, non-exportable, and records as an accepted
risk that a cluster administrator who can act as notaio's ServiceAccount can request signatures
but "cannot take the key away". That sentence holds only under conditions the test instance in
`dev/openbao` did not meet, and that the documents did not state:

- **A standing root token.** `setup.sh` wrote the root token OpenBao returns at initialisation to
  `init.json` and never revoked it. A root token passes every policy. Whoever holds it can make a
  transit key exportable (a change that cannot be undone) and export it, or back it up, and the
  keys then exist outside OpenBao and its audit device.
- **Secrets in exec arguments.** `setup.sh` and `check.sh` ran
  `kubectl exec ... -- env BAO_TOKEN=<root token> bao ...`. The arguments of an exec travel as
  query parameters of the request URI, which the API server's audit log, any proxy's access log
  and the operator machine's process table can record. The migration from Shamir passed the
  recovery key the same way.
- **The static seal.** ADR-0004 decision 6 recommends the `static` seal for the test instance: its
  key sits in a Secret beside the PostgreSQL storage it unwraps, and that storage's password is a
  Secret too. Whoever reads Secrets in OpenBao's namespace can bring up a copy of OpenBao and use
  the keys outside the audit device. ADR-0004 recorded this as an accepted risk for a
  single-maintainer test cluster, but the threat model mapping and the signer guide still read as
  though custody held.

Two smaller gaps sit in the same client:

- **What OpenBao answers reaches status verbatim.** An error response body, up to the 64 KiB
  response limit, became the message of `SignError::Status`, and so the `Ready` condition of every
  policy, audience and trap catalogue the failure touched, readable by whoever can read those
  objects. A compromised OpenBao, or anything that can answer in its place, could write arbitrary
  text there.
- **Unpinned key versions are silent.** Since ADR-0004 was amended on 2026-10-30,
  `NOTAIO_OPENBAO_KEY_VERSION` and `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION` pin the version notaio signs
  with. Unset, it signs with the latest, so a rotation in OpenBao starts signing with a key no
  consumer trusts yet, and nothing at startup says the deployment runs that way.

## Decision

1. **No standing root token; later runs read only.** `dev/openbao/setup.sh` holds a root token
   only on the run that configures an instance: the token initialisation returns, or one an
   earlier setup left in `init.json`, used once to bring that instance to this shape. That run
   creates the keys, the auth method, policy `notaio-sign` and role `notaio`, then a periodic
   token, `openbao-dev-audit`, whose policy can read what `setup.sh` and `check.sh` verify and
   write nothing; it revokes the root token when it exits, whatever the outcome. Every later run
   verifies with the audit token and writes nothing: a policy or role that differs from what the
   script writes is an error that names the way out. `init.json` holds the recovery key and the
   audit token. The recovery key, on the operator's machine and never in the cluster or the
   repository, is the break-glass credential: a change to a configured instance needs a root
   token generated from it. OpenBao (from 2.5.3) refuses its unauthenticated generate-root
   endpoints by default, and this ADR keeps that: generating one means turning them on for the
   one operation (`disable_unauthed_generate_root_endpoints = false` on the listener) and off
   again, or recreating the test instance.
2. **No secret in exec arguments.** Every token and the recovery key go to `kubectl exec` on
   stdin, and a shell inside the OpenBao pod reads them (`dev/openbao/lib.sh`).
   `make scripts-secret-argv-check`, run in the Build workflow, fails when a script under `dev/`
   or `scripts/` puts an OpenBao or Vault token in exec arguments, after proving its pattern
   matches a known bad line.
3. **notaio's policy refuses the dangerous paths by name.** Besides granting `update` on the two
   sign paths and `read` on the two keys (ADR-0004 decision 2), policy `notaio-sign` denies
   `transit/keys/+/config`, `transit/keys/+/rotate`, `transit/export/*`, `transit/backup/*` and
   `transit/restore` for every key. A deny in any policy wins, so a policy attached to the role
   later cannot grant them.
4. **Custody is stated for what the seal gives.** "notaio's keys cannot leave OpenBao, even for a
   cluster administrator" holds only when OpenBao's seal key (a `transit` seal against an OpenBao
   outside the cluster, a cloud KMS or an HSM) and its storage are outside the cluster
   administrator's reach, and no root token is kept. With the `static` seal of `dev/openbao`, a
   cluster administrator, or anyone who reads Secrets in namespace `openbao`, can take the keys.
   The threat model mapping (T8.2), the signer guide, the developer guide and `setup.sh` say so.
5. **What OpenBao answers reaches status bounded.** Every text from OpenBao or the connection to
   it is shown in an error message through `bounded_detail`: trimmed, whitespace as spaces, any
   other character that is not printable ASCII as `?`, at most 256 bytes, ending `...` when cut.
   The whole response body of a refusal goes to the controller's log only.
6. **Unpinned key versions are reported.** At startup, when either transit key version is unpinned,
   the controller logs a `warn` naming the unset variables. Pinned is the production setting; the
   deployment comment and the signer guide say so. The shipped default stays unpinned, so a new
   install against a fresh OpenBao still starts.
7. **The harness proves it.** `dev/openbao/check.sh` checks that `init.json` holds no root token,
   that no token carries the root policy (counted with the audit token), that the audit token can
   neither write notaio's policy nor configure a key, and that notaio's token cannot configure
   either key, beside what it already checked. The key type checks run as notaio, not as root.
   `make kind-e2e-openbao` runs it after the suite, so the `openbao` job of the e2e workflow gates
   on it.

## Consequences

- A change to `setup.sh`'s policy or role no longer reaches an existing `dev/openbao` on the next
  run: that run fails and says so, and the operator recreates the instance or applies the change
  with a root token from the recovery key. That is the price of no standing write credential.
  Losing `init.json` means losing the recovery key, the only way to change OpenBao by hand.
- The audit token is a standing credential, but a read-only one: it can list token accessors and
  read the transit keys' public halves, notaio's policy and role, and the mounts.
- An instance set up before this ADR is converted on the next `make openbao-dev` or
  `make kind-openbao`: its kept root token configures it once (the new denies, the audit token)
  and is then revoked and dropped from `init.json`.
- The static seal stays the test instance's seal. It is a test instance, and its documents now
  say what that costs rather than claiming custody it does not give. A production OpenBao needs
  an external seal and storage the cluster administrator cannot read; that is the operator's
  choice, outside this repository.
- An operator debugging a signing failure finds the full OpenBao response in the controller log,
  not in status.
- The unpinned warning appears on every start of the shipped deployment until the operator pins
  both versions. That is deliberate.
- Nothing here changes the bundle, the CRDs, the controller's RBAC or its network paths.
- **CALM step deferred:** `docs/architecture.md` records the change.
