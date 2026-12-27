# ADR-0004: The production signing key lives in OpenBao transit

- **Status:** Accepted
- **Date:** 2026-10-16
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-05 (decision 1: a second transit key, type `mldsa-65`, with the same
  custody, by ADR-0030); 2026-12-21 (decision 2: `read` on the keys' public halves, by ADR-0038); 2026-12-26 (decision 2: that `read` is required, every envelope is verified under the keys before publishing, by ADR-0045); 2026-12-26 (decisions 2, 4 and 6 and the accepted risks: no standing root token, errors bounded, unpinned versions reported, custody stated for what the seal gives, by ADR-0052); 2026-12-27 (the first accepted risk names the permissions that reach notaio's ServiceAccount, by ADR-0057); 2026-12-27 (a token request for notaio is no longer one of them, by ADR-0059)
- **Resolves:** [ADR-0002](0002-bundle-contract.md) open decision 2 (signing key custody)
- **Related:** threat model T8.2 and scenario S6; mediatore's STS key, which uses the same
  OpenBao transit backend (mediatore threat model, asset A-1)

Implemented 2026-10-22: `crates/notaio/src/openbao.rs` (the transit client and the signer choice),
`crates/notaio/src/signer.rs`, `deploy/signer/` (the deployment patch and the egress rule), and the
`e2e_openbao` suite against a real OpenBao (`make kind-e2e-openbao`, `make openbao-e2e`). The
default since 2026-10-23: `deploy/controller/` signs with OpenBao, and every e2e suite runs that
deployment as written, on kind with cert-manager and dev/openbao. The development signer survives
only as the opt-in `deploy/signer/development-patch.yaml`, for local experiments; contrary to
decision 5's "and the e2e", no e2e suite uses it.

## Context

The threat model requires that the policy signing key is not held by whoever administers the
cluster (T8.2). The development signer violates that on purpose: anyone who can read the
`notaio-dev-signing-key` Secret can sign any bundle, forever, from anywhere.

The `Signer` trait (`crates/sandboxpolicy-bundle/src/dsse.rs`) was written so the key can live
outside the process: notaio needs a signature over the DSSE pre-authentication encoding, never the
key itself.

Options considered:

| Option | Key held by | Cluster admin can | Cost |
| --- | --- | --- | --- |
| Secret (development signer) | the cluster | steal the key | none |
| **OpenBao transit** | OpenBao, non-exportable | request signatures while acting as notaio, audited outside the cluster; never steal the key | one outbound path and an auth role |
| Sign in CI, cluster only verifies | the CI system | nothing | compilation moves out of the controller; Sigstore verification is heavy for mediatore-guest |
| Cloud KMS or HSM | the vendor or device | as OpenBao | vendor or device lock-in, at odds with the foundation-friendly rule |

## Decision

1. **The production signer is an OpenBao transit key** of type `ed25519`, created non-exportable.
   A new `Signer` implementation calls `transit/sign/<key>` with the DSSE pre-authentication
   encoding and returns the raw signature. The private key never exists in notaio's memory, on its
   disk, or anywhere in the cluster.

   *Amended 2026-12-05 by [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md):* a second transit key of type
   `mldsa-65` (`NOTAIO_OPENBAO_ML_DSA_KEY`, `notaio-mldsa` in the shipped deployment), also
   non-exportable, with the same custody: the policy allows `update` on `transit/sign/<key>` for
   each key and nothing else. Every envelope carries one signature from each.
2. **notaio authenticates with OpenBao's Kubernetes auth method,** bound to the
   `notaio-system/notaio` ServiceAccount, with short-lived tokens. Its OpenBao policy allows
   `update` on `transit/sign/<key>` and nothing else: no read of the key's private part, no
   export, no rotation, no configuration.

   *Amended 2026-12-21 by [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md):*
   the policy also allows `read` on `transit/keys/<key>` for both keys. That read returns each
   version's public key and the key's settings, never a private part, so custody is unchanged:
   notaio still cannot export, rotate, configure or sign with any other key. The controller uses
   the public keys to check that a published envelope is its own before it continues a version
   series from it. Without the capability it signs as before and continues from status alone.

   *Amended 2026-12-26 by [ADR-0045](0045-a-signed-envelope-is-verified-before-it-is-published.md):*
   the `read` is required. The controller verifies every envelope it signs under these public keys
   before it publishes it, so without the capability nothing is published (`SigningFailed`).

   *Amended 2026-12-26 by [ADR-0052](0052-openbao-custody-keeps-no-standing-root-token.md):* the
   policy also denies, by name and for every key, `transit/keys/+/config`, `transit/keys/+/rotate`,
   `transit/export/*`, `transit/backup/*` and `transit/restore`, so a policy attached to the role
   later cannot grant them. What OpenBao answers reaches a policy's status bounded to 256 bytes of
   printable ASCII; the whole body goes to the controller's log only.
3. **The key id names the key version,** `<key name>:v<N>`, so a rotation is visible in every
   envelope. Consumers are configured with a set of trusted public keys, taken from OpenBao by an
   operator and distributed out of band, which lets the old and new keys overlap during a rotation.
4. **Rotation and audit belong to OpenBao.** Rotation is an operator action outside the cluster.
   OpenBao's audit device records every signature request.

   *Amended 2026-10-30:* notaio signed with the key's latest version, so a rotation started using
   a version before any consumer could trust it. `NOTAIO_OPENBAO_KEY_VERSION` now pins the version
   notaio signs with: it is sent with every sign request, and a signature from any other version
   is refused, so nothing is published under a key consumers were not given. A rotation is then
   staged: rotate, give consumers the new public key, move the pin. Unset, notaio signs with the
   latest, as before.

   *Amended 2026-12-26 by [ADR-0052](0052-openbao-custody-keeps-no-standing-root-token.md):*
   pinned is the production setting. The controller logs a `warn` at startup naming each version
   variable left unset.
5. **The development signer stays for development and the e2e only.** A production deployment does
   not set `NOTAIO_SIGNING_KEY_FILE`. Removing it from the default manifests is ROADMAP M2.
6. *Added 2026-11-01 (roadmap 02):* **OpenBao unseals itself; the Shamir key becomes a recovery
   key.** A Shamir-sealed OpenBao stays sealed after every restart until a person unseals it, and
   once consumers enforce bundles an expired one refuses their claims, so a restart at night is an
   outage by morning. Which seal unwraps OpenBao's root key is a custody decision of its own: it
   decides who, besides OpenBao, can make it sign. Recommended, and what `dev/openbao` does: the
   `static` seal, its key in a Secret in OpenBao's namespace, mounted read-only into the OpenBao pod
   alone. The production shape is the `transit` seal against an OpenBao outside the cluster, or a
   KMS; the [signer guide](../guides/openbao-signer.md#unsealing-after-a-restart) compares them.

   *Amended 2026-12-26 by [ADR-0052](0052-openbao-custody-keeps-no-standing-root-token.md):*
   `dev/openbao` keeps no root token. Only the setup run that configures an instance holds one,
   and revokes it when it exits; later runs verify with a read-only token. The recovery key, on the
   operator's machine, is the break-glass credential. No token or key is ever an argument of
   `kubectl exec`.

## Consequences

- notaio gains one credential (a short-lived OpenBao token, obtained from its ServiceAccount) and
  one outbound path, to OpenBao over TLS. `deploy/controller/30-networkpolicy.yaml` gains one egress
  rule. CLAUDE.md's "no hypervisor credentials" still holds.
- **Accepted risk:** a cluster administrator who can act as notaio's ServiceAccount (mint its
  token, or run a pod as it) can request signatures for arbitrary payloads while that access lasts.
  Every request is in OpenBao's audit log outside the cluster, and the auth role binds the
  ServiceAccount, namespace and token audience. *Amended 2026-12-26 by
  [ADR-0052](0052-openbao-custody-keeps-no-standing-root-token.md):* they cannot take the key away
  with them only where OpenBao's seal key and storage are outside the cluster administrator's reach
  (a `transit` seal against an OpenBao outside the cluster, a KMS or an HSM) and no root token is
  kept. With the `static` seal below, they can. *Amended 2026-12-27 by
  [ADR-0057](0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md):* "a cluster administrator" named the bar by role, and running a pod as
  notaio is no longer one of the ways (ADR-0041). The bar is the list of permissions: a change to
  Deployment `notaio`, `create` on `serviceaccounts/token` for its ServiceAccount, `impersonate`
  on the controller identities the pod guard admits, a replica's projected token (node root,
  `nodes/proxy`, `pods/exec`), a change to the admission policies, or administration of the
  OpenBao role. `cluster-admin` holds each, and so does every identity bound to it, GitOps
  appliers included. *Amended 2026-12-27 by
  [ADR-0059](0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md):*
  `create` on `serviceaccounts/token` is no longer enough: a token for notaio is issued only to a
  node, for a replica it runs, so `impersonate` on that node takes its place in the list. *Revisit
  when* the platform needs protection from a malicious cluster administrator rather than a careless
  or compromised one: that means signing outside the cluster (the CI option above).
- **Accepted risk (decision 6, the `static` seal):** the seal key sits in the cluster's datastore
  beside the storage it unwraps. Whoever can read Secrets in OpenBao's namespace, or holds a backup
  of both the cluster's datastore and OpenBao's storage, can bring OpenBao up and sign as notaio,
  outside its audit device's reach if they run their own copy. On a single-maintainer test cluster
  that person is already cluster-admin. *Revisit when* the cluster has other administrators or
  other users: then the `transit` seal, its key outside the cluster.
- OpenBao becomes a dependency of publishing. If it is unreachable, notaio cannot sign, so no new
  bundle is published and consumers keep the last good one until it expires. That is fail closed,
  and it makes OpenBao availability part of the bundle lifetime budget.
- The HTTP client for OpenBao is a new dependency of the `notaio` crate only. It must pass
  `deny.toml`, and `sandboxpolicy-bundle` stays free of it.
- OpenBao is a Linux Foundation project, so this satisfies "no HashiCorp tooling for new
  decisions". Its MPL-2.0 licence does not reach notaio: notaio calls its API and links none of it.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
