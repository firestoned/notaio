# Set up the OpenBao signer

notaio signs bundles hybrid with two keys in OpenBao's transit engine, an `ed25519` key and an
`mldsa-65` key, neither of which leaves OpenBao. notaio logs in with its
Kubernetes ServiceAccount and may ask for signatures from those two keys, and nothing else. This
guide sets that up in an OpenBao you run.

!!! tip "Just testing?"
    `make openbao-dev` stands up a complete test OpenBao (PostgreSQL storage, TLS, audit, the key,
    the policy and the role) on a test cluster. See
    [Local Development](../developer/index.md#a-test-openbao-for-the-signer). Never use it for
    production: it has one key share and one replica, and its seal key is a Secret beside its
    storage, so it does not keep the keys from a cluster administrator
    ([custody](#custody-who-can-take-the-keys)).

## What notaio needs

| Item | Value |
| --- | --- |
| Transit keys | `notaio`, type `ed25519`, and `notaio-mldsa`, type `mldsa-65` (OpenBao 2.7 or later), both `exportable=false` |
| Policy | `update` on `transit/sign/notaio` and `transit/sign/notaio-mldsa`, `read` on `transit/keys/notaio` and `transit/keys/notaio-mldsa` (public keys only), nothing else |
| Kubernetes auth role | `notaio`, bound to ServiceAccount `notaio` in `notaio-system`, audience `openbao` |
| Token lifetime | short; the test setup uses 15 minutes |
| Audit | a device on, so every signature request is recorded outside notaio |
| TLS | the CA that signed OpenBao's certificate, for ConfigMap `openbao-ca` |

## 1. The key

```sh
bao secrets enable transit          # if it is not already
bao write -f transit/keys/notaio type=ed25519 exportable=false
```

notaio signs hybrid, so it needs a second
key of type `mldsa-65` (OpenBao 2.7 or later), also not exportable:

```sh
bao write -f transit/keys/notaio-mldsa type=mldsa-65 exportable=false
```

The deployment names it with `NOTAIO_OPENBAO_ML_DSA_KEY=notaio-mldsa`. The variable is required: the controller does not start
with an Ed25519 key alone. Every bundle carries both signatures, and nothing is published if
either fails. Give consumers both public keys ([step 4](#4-give-consumers-the-public-keys)):
they require a valid signature from each.

### Pin the key versions

In production, pin the version of each key notaio signs with: `NOTAIO_OPENBAO_KEY_VERSION` and
`NOTAIO_OPENBAO_ML_DSA_KEY_VERSION` on the Deployment. Unpinned, notaio signs with each key's
latest version, so a rotation in OpenBao changes the key it signs with before any consumer has
the new public key, and every consumer refuses the bundles until it does. Pinned, a rotation is
staged: rotate, give consumers the new public key, then move the pin. The controller logs a
`warn` at startup naming each version variable left unset.

## 2. The policy

```sh
bao policy write notaio-sign - <<'HCL'
# notaio may request signatures from its keys and read their public halves, nothing else.
path "transit/sign/notaio" { capabilities = ["update"] }
# The ML-DSA-65 half of the hybrid.
path "transit/sign/notaio-mldsa" { capabilities = ["update"] }
# Public keys only: a read of a transit key never returns its private part.
path "transit/keys/notaio" { capabilities = ["read"] }
path "transit/keys/notaio-mldsa" { capabilities = ["read"] }
# Refused by name for every key, so no policy attached to the role later can grant them: a deny
# in any policy wins. Configuring a key could make it exportable, which cannot be undone.
path "transit/keys/+/config" { capabilities = ["deny"] }
path "transit/keys/+/rotate" { capabilities = ["deny"] }
path "transit/export/*" { capabilities = ["deny"] }
path "transit/backup/*" { capabilities = ["deny"] }
path "transit/restore" { capabilities = ["deny"] }
path "transit/restore/*" { capabilities = ["deny"] }
HCL
```

The `read` is required. Before it publishes anything, the controller verifies every envelope
OpenBao signed, both halves, under these public keys, so a wrong key, a key id that does not
resolve, or an ML-DSA-65 key in another mode never reaches a consumer: the policy reports
`Ready=False, SigningFailed` instead. Without the `read` nothing is published. The same keys let
the controller check that the envelope already published for a policy is one it signed itself
before it continues that policy's version series from it.

## 3. Kubernetes auth

OpenBao validates notaio's projected token with the cluster's TokenReview API. Configure the
`kubernetes` auth method for your cluster (its API address and CA, and a reviewer identity with
`system:auth-delegator`), then bind the role:

```sh
bao write auth/kubernetes/role/notaio \
  bound_service_account_names=notaio \
  bound_service_account_namespaces=notaio-system \
  audience=openbao \
  token_policies=notaio-sign \
  token_ttl=15m token_max_ttl=15m
```

The Deployment mounts a projected token with audience `openbao` at
`/var/run/secrets/openbao/token`, rotated by the kubelet. If your auth mount, role or key are named
differently, set `NOTAIO_OPENBAO_AUTH_PATH`, `NOTAIO_OPENBAO_ROLE` or `NOTAIO_OPENBAO_KEY` on the
Deployment.

## 4. Give consumers the public keys

Consumers verify bundles against both public keys, by key id `notaio:v<N>` and
`notaio-mldsa:v<N>`, where `N` is the key version:

```sh
bao read -format=json transit/keys/notaio \
  | jq -r '.data.keys | to_entries | max_by(.key | tonumber) | "notaio:v\(.key) \(.value.public_key)"'
bao read -format=json transit/keys/notaio-mldsa \
  | jq -r '.data.keys | to_entries | max_by(.key | tonumber) | "notaio-mldsa:v\(.key) \(.value.public_key)"'
```

Distribute both lines through whatever configures mediatore, mediatore-guest and the gateway. They
are public; they do not need to be secret, only authentic. A consumer on a release before v0.13
that still verifies with `SignatureRequirement::Any` moves to the default `Hybrid` once it trusts
both keys: see [Move to hybrid, and back](consume-a-bundle.md#move-to-hybrid-and-back).

## 5. Check it

Once notaio is installed:

```sh
kubectl -n notaio-system logs deploy/notaio | grep 'signing bundles'
# {"message":"signing bundles","signer":"OpenBao transit key \"notaio\", latest version, hybrid with ML-DSA-65 transit key \"notaio-mldsa\", latest version"}
```

The controller also logs the TLS key exchange group OpenBao negotiated. From OpenBao 2.7 it is
the post-quantum hybrid `X25519MLKEM768`:

```sh
kubectl -n notaio-system logs deploy/notaio | grep 'TLS key exchange'
# INFO notaio::tls: TLS key exchange is post-quantum (ADR-0031) server="openbao" group=X25519MLKEM768
```

The controller offers only post-quantum groups by default, so against a server that offers none
the probe and every request fail: upgrade the server (OpenBao 2.7 or later), or set OpenBao's
listener `tls_key_exchange_preferences` to put `X25519MLKEM768` first. Until you can, set
`NOTAIO_TLS_REQUIRE_PQ=false` on the controller's Deployment: it then falls back to a classical
group, and a `warn` line names it.

After the first policy publishes, OpenBao's audit log shows a `transit/sign/notaio` and a
`transit/sign/notaio-mldsa` request from the `notaio` role, and the bundle carries two signatures,
key ids `notaio:v1` and `notaio-mldsa:v1`.

## Custody: who can take the keys

### Who can ask for a signature as notaio

notaio's role may ask for a signature over any payload, so whoever can act as notaio's
ServiceAccount can have any bundle signed while that access lasts. With the release's admission
manifest installed, creating a Pod, a ReplicaSet, a debug container, a token or a token Secret in
notaio's namespace is not enough. What remains, and what to grant to no one but the platform's
administrators:

- changing Deployment `notaio` (`update` or `patch` on `deployments` in its namespace, or
  whatever applies the controller's manifests);
- `impersonate` on a node that runs a replica (users `system:node:*` and group `system:nodes`):
  only a node is issued a token for notaio (`dev/openbao/check.sh` takes its probe's token this
  way, so it needs a deployed notaio and that permission);
- `impersonate` on the ReplicaSet or Deployment controllers' identities;
- reading a running replica's token: root on its node, the kubelet API (`nodes/proxy`), or
  `pods/exec` into it;
- changing or removing the admission policies or their bindings;
- administering notaio's role and policy in OpenBao.

`cluster-admin` holds all of them, and so does any identity bound to it, a GitOps reconciler
that applies the platform's configuration included. The signing record makes a signature notaio
did not ask for visible ([Observe notaio](observability.md#the-signing-record)); it does not
prevent one.

### Who can take the keys

notaio's role can only ask for signatures. Whether anyone else can take the keys out of OpenBao
depends on choices outside notaio, and the keys stay in OpenBao only when all three hold:

- **The seal key is outside the cluster administrator's reach:** a `transit` seal against an
  OpenBao outside the cluster, a cloud KMS, or an HSM. With the `static` seal, whoever reads the
  Secret that holds the seal key and can read OpenBao's storage can bring up a copy of OpenBao and
  use the keys outside its audit device.
- **OpenBao's storage is outside the cluster administrator's reach**, or encrypted under that seal
  and its credentials not readable by them.
- **No root token is kept.** A root token passes every policy, including the denies above: it can
  make a key exportable and export it. Revoke the one initialisation returns once setup is done,
  and generate one from the recovery keys only for a change made by hand, revoking it after.
  OpenBao refuses its unauthenticated generate-root endpoints by default
  (`disable_unauthed_generate_root_endpoints` on the listener); keep it that way outside that
  operation.

Where they do not hold, a cluster administrator can take the keys, not only request signatures.
The test instance (`dev/openbao`) keeps no root token, but its `static` seal key is a Secret beside
its storage, so it meets only the third.

## What happens when OpenBao is down

Nothing new is published. Each affected policy reports `Ready=False, SigningFailed` with the
reason, a `SigningFailed` warning Event is recorded once, and `notaio_signing_failures_total`
rises. Status carries OpenBao's HTTP status and at most 256 printable characters of what it
answered; the controller log has the whole response. Bundles already published stay valid until their `notAfter`, so a short outage is
invisible to consumers. Alert on it (see [Observe notaio](observability.md)).

## Unsealing after a restart

An OpenBao sealed with Shamir keys comes back sealed after every restart, and stays sealed until
someone unseals it: notaio retries and recovers on its own, but a restart at night is an outage
by the time bundles expire. Give OpenBao a seal that unseals it at start. Which one is a custody
decision; the options OpenBao 2.7 carries:

| Seal | The key that unwraps OpenBao lives | Costs |
| --- | --- | --- |
| `static` | in a file or environment variable OpenBao reads at start, typically a Secret beside it | Whoever reads that Secret and holds OpenBao's storage holds the signing key |
| `transit` | in another OpenBao or Vault, outside the cluster | A second instance to run and unseal, and a renewable token |
| `awskms`, `gcpckms`, `azurekeyvault` | in a cloud KMS | A cloud account, its credentials, and a network dependency at every start |

notaio's test instance (`dev/openbao`) uses `static`, its key in Secret `openbao-seal`
(roadmap 02):

```hcl
seal "static" {
  current_key_id = "seal-1"
  current_key    = "file:///seal/seal-1"   # 32 bytes, raw or as 64 hex characters
}
```

- **Moving an instance from Shamir:** add the stanza, restart, then
  `bao operator unseal -migrate <unseal key>`. The transit key and every version of it stay as
  they were; the Shamir key becomes the recovery key, needed for a few operator actions and
  never for a restart. Keep it where the unseal key was kept.
- **A missing key file** stops OpenBao at start (`Error configuring seal "static"`); **a wrong
  key** leaves it sealed, logging `message authentication failed`. Neither signs with anything
  else.
- **Rotating the seal key:** add the new key beside the old, name it in `current_key_id` and
  `current_key`, move the old one to `previous_key_id` and `previous_key`, restart; remove the old
  key once OpenBao has re-wrapped with the new one.
