# Rotate the signing key

notaio signs with two transit keys, `notaio` (Ed25519) and `notaio-mldsa` (ML-DSA-65), and every
bundle carries a signature from each. OpenBao transit keeps
every version of a key. notaio signs with the version you pin, or the latest when none is pinned,
and the key id in each signature names the version (`notaio:v<N>`, `notaio-mldsa:v<N>`), so
consumers can trust old and new versions side by side during a rotation. The two keys rotate
independently, each with its own pin; the steps are the same for both.

## Pin the version first

Set `NOTAIO_OPENBAO_KEY_VERSION` (for `notaio`) or `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION` (for
`notaio-mldsa`) on the controller to the version it signs with now. Unpinned,
notaio signs with the latest version, so a rotation would start signing with a key no consumer
trusts yet. Pinned, it keeps signing with the pinned version, and refuses a signature from any
other.

```sh
kubectl -n notaio-system set env deployment/notaio NOTAIO_OPENBAO_KEY_VERSION=1
kubectl -n notaio-system set env deployment/notaio NOTAIO_OPENBAO_ML_DSA_KEY_VERSION=1
```

Through GitOps, set it in your patch of `deploy/controller/20-deployment.yaml` instead.

## Steps

The commands below rotate `notaio`. For `notaio-mldsa`, use that key's name in each `bao` command,
`notaio-mldsa:v` in the key id, and `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION` for the pin.

1. **Rotate.** OpenBao creates the next version; notaio keeps signing with the pinned one.

    ```sh
    bao write -f transit/keys/notaio/rotate
    ```

2. **Add the new public key to every consumer's trusted keys**, keeping the old one. There is no
   hurry: nothing is signed with the new version yet.

    ```sh
    bao read -format=json transit/keys/notaio \
      | jq -r '.data.keys | to_entries | max_by(.key | tonumber) | "notaio:v\(.key) \(.value.public_key)"'
    ```

3. **Move the pin** once every consumer trusts the new version. Consumers require a valid
   signature from each key, so a new ML-DSA-65 version that a consumer does not trust yet makes it
   refuse the bundle exactly as a new Ed25519 version would:

    ```sh
    kubectl -n notaio-system set env deployment/notaio NOTAIO_OPENBAO_KEY_VERSION=2
    ```

4. **Watch the bundles move.** notaio does not re-sign on a pin change; each bundle moves the next
   time it is signed, when its policy changes or at its half-life refresh. With the default
   15-minute lifetime, every bundle is signed by the new version within about 7.5 minutes. A
   bundle's key id is in its envelope:

    ```sh
    kubectl -n team-docs get configmap docs-agent-bundle \
      -o jsonpath='{.data.bundle\.dsse\.json}' | jq -r '.signatures[].keyid'
    ```

5. **Retire the old version** once one bundle lifetime has passed since the last bundle moved:
   remove it from consumers' trusted keys, and stop OpenBao signing with it.

    ```sh
    bao write transit/keys/notaio/config min_encryption_version=2
    ```

At no point does a consumer see a bundle signed by a key it does not trust.

!!! note "Without a pin"
    An unpinned controller starts signing with the new version as soon as you rotate. Consumers
    that do not trust it yet refuse the new bundles, and keep the old ones only until they expire.
    Pin first.

## If the key is compromised

Rotation does not revoke: a bundle signed by the compromised version stays valid until its
`notAfter`. Rotate, move the pin to the new version, distribute the new key, and remove the
compromised version from consumers' trusted keys **immediately**, accepting that consumers will
refuse bundles until they have the new key. Then find out how the signature was obtained:
OpenBao's audit log records every `transit/sign/notaio` and `transit/sign/notaio-mldsa` request
and the identity behind it.

A forger needs both keys: a consumer on the default `Hybrid` refuses a bundle unless both
signatures verify. Rotate the compromised key all the same. If the ML-DSA-65 key is lost or cannot
be used at all, rotating does not help; see
[Move to hybrid, and back](consume-a-bundle.md#move-to-hybrid-and-back).

## Reset a consumer's version floor

Every consumer keeps, per policy, the highest bundle version it has accepted, and refuses anything
lower. notaio continues each policy's version series from the policy's status, or from the
bundle already published for it when that bundle is one notaio signed itself, checked against
its own public keys. A raised `bundle-version` annotation on the ConfigMap is never taken on its
own: notaio records a `VersionAnnotationIgnored` Warning Event on the policy and counts it in
`notaio_version_annotation_ignored_total`.

When a policy's version series has to start again (its status was lost and the published bundle
no longer verifies, or the cluster's state was restored from a backup), notaio moves the version,
at the next content change, to at least the current time in Unix seconds. Every version notaio
issued before was at most the time it was issued, so the new one passes every consumer's floor
with no reset.

Two situations still leave a consumer's floor above what notaio publishes next:

- the cluster was restored from a backup and the policy's content is the same as in the backup:
  notaio signs that content again at the version the backup recorded, below what consumers
  accepted after the backup was taken, until the content next changes;
- a consumer accepted a version above 9007199254740991 (2^53 - 1) before it was upgraded to a
  verifier that refuses one.

The consumer then refuses every new bundle for that policy as `Downgrade` (watch for those
refusals on your consumers after any restore). The floor is never lowered by notaio. After a
restore, the first situation clears at the policy's next content change; to clear it now, or for
the second situation, reset it in one of two ways:

1. **Recreate the policy** through your GitOps repository: remove it, let the GitOps controller
   prune it (its bundle ConfigMap goes with it), then add it back. The new object has a new `uid`,
   and consumers accept a new incarnation's first bundle whatever the old floor held. This needs
   no access to any consumer. Check the new `uid` before relying on it:

    ```sh
    kubectl -n team-docs get sandboxpolicy docs-agent -o jsonpath='{.metadata.uid}'
    ```

2. **Delete the consumer's floor entry** for that policy, keyed by its namespace and name. How
   depends on the consumer: a consumer built on `FileFloor` keeps it in its floor file; mediatore
   keeps it as a `PolicyFloor` record (see its operator documentation). Do it on every consumer
   that holds the entry, and only for the policy concerned: a missing entry accepts the next
   valid bundle, which is exactly what a replay would need too, so the window should be short.

Recreating is the safer choice: it resets every consumer at once and leaves no floor missing.
