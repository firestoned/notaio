# Install notaio

This installs a release into a cluster: the six CRDs, the controller, its RBAC and
NetworkPolicy, and the built-in profiles. It takes about fifteen minutes once OpenBao is ready.

## Before you start

- **The management cluster.** notaio is part of AgentSandbox's trusted control plane, next to
  banlieue and mediatore. Never install it in a general-purpose cluster that runs other workloads.
- **Kubernetes 1.33 or later.** The controller offers only post-quantum TLS key exchange by
  default, and an API
  server negotiates `X25519MLKEM768` from 1.33. On 1.30 to 1.32 (the GitOps-only admission
  policy is a ValidatingAdmissionPolicy, GA in 1.30), set `NOTAIO_TLS_REQUIRE_PQ=false` on the
  Deployment. notaio is tested on kind (1.36) and k0s (1.36).
- **An OpenBao for the signer**, reachable from the cluster over TLS, set up as in
  [Set up the OpenBao signer](openbao-signer.md). The controller does not start without its CA.
- **A GitOps reconciler** (Flux, Argo CD) that will apply your policy repository. You need its
  username, for example `system:serviceaccount:flux-system:kustomize-controller`.
- **A network plugin that enforces NetworkPolicy**, for the controller's egress and ingress rules
  to mean anything.

## 1. Download and verify the release

Each release attaches three manifests:
`notaio-<version>-crds.yaml`, the six CustomResourceDefinitions, `notaio-<version>.yaml`, the
controller and the built-in profiles with the image pinned by digest, and
`notaio-<version>-admission.yaml`, the admission policies that refuse direct edits (step 5). The
first two are separate because the profiles need the CRDs to exist before `kubectl` can even read
them. Verify all three before you apply them:

```sh
V=0.3.6
gh release download "v$V" --repo firestoned/notaio \
  -p "notaio-$V*.yaml" -p "notaio-$V*.yaml.sigstore.json" -p checksums.sha256
sha256sum -c checksums.sha256 --ignore-missing

ID='^https://github.com/firestoned/notaio/.github/workflows/build.yaml@refs/tags/v.+$'
for f in "notaio-$V-crds.yaml" "notaio-$V.yaml" "notaio-$V-admission.yaml"; do
  cosign verify-blob "$f" --bundle "$f.sigstore.json" \
    --certificate-identity-regexp "$ID" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done

IMAGE=$(grep -o 'ghcr.io/firestoned/notaio@sha256:[0-9a-f]*' "notaio-$V.yaml")
cosign verify "$IMAGE" --certificate-identity-regexp "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --repo firestoned/notaio
```

!!! note "Cosign 3 or later"
    Images are signed by Cosign 3, which stores signatures as OCI referrers in the new bundle
    format. Cosign 2 does not look there and reports `no signatures found`, which reads like an
    unsigned image. Check `cosign version` first.

!!! note "`gh attestation verify` says the token was denied"
    `gh` reads ghcr.io through your Docker credential store. A stale ghcr login there is refused
    even though the image is public. Run it with an empty Docker config, which reads anonymously:
    `DOCKER_CONFIG=$(mktemp -d) gh attestation verify ...`

The manifests hold `deploy/crds/`, then `deploy/controller/` and `deploy/profiles/`, then
`deploy/admission/`, from the tagged commit. The admission manifest admits Flux's
`kustomize-controller`; step 5 says how to name other GitOps identities. One thing is not in them,
because you adapt it per namespace: the bundle Role for each of your policy namespaces, taken from
the same tag in step 5.

## 2. Edit for your cluster

Three things in the manifest are site specific. Change them in your copy, or patch them with
kustomize from your GitOps repository.

| What | Where | Change to |
| --- | --- | --- |
| OpenBao address | Deployment env `NOTAIO_OPENBAO_ADDR` | your OpenBao's `https://` URL |
| API server and OpenBao egress | NetworkPolicy `notaio`, egress rules | your control plane CIDR, and where OpenBao runs |
| Who may scrape metrics | NetworkPolicy `notaio`, the ingress rule's namespace label | the namespace your Prometheus runs in |

The rest of the Deployment environment is described in
[the controller section of the architecture](../architecture.md#the-controller).

## 3. Create the namespace and the OpenBao CA

```sh
kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  name: notaio-system
  labels:
    app.kubernetes.io/name: notaio
    pod-security.kubernetes.io/enforce: restricted
YAML
kubectl -n notaio-system create configmap openbao-ca --from-file=ca.crt=<OpenBao CA certificate>
```

This is the same Namespace the release manifest holds; it is created first only so the ConfigMap
can go in before the controller starts. The CA in `openbao-ca` is the only root the controller
trusts for OpenBao, never the system store.

## 4. Apply the release

The CRDs first, and wait for them; then the rest:

```sh
kubectl apply -f "notaio-$V-crds.yaml"
kubectl wait --for=condition=Established --timeout=60s -f "notaio-$V-crds.yaml"
kubectl apply -f "notaio-$V.yaml"
kubectl -n notaio-system rollout status deployment/notaio
kubectl get sandboxprofiles
```

With Flux, make the CRDs one Kustomization and the rest another that `dependsOn` it.

Two replicas start. One takes the Lease and leads; the other waits, ready to take over:

```sh
kubectl -n notaio-system get lease notaio -o jsonpath='{.spec.holderIdentity}{"\n"}'
```

The four built-in profiles should all show `Valid` `True` within a few seconds.

## 5. Allow bundle writes, and lock down direct edits

**Bundle writes are per namespace.** The controller may read and write ConfigMaps only where a Role
lets it. RBAC cannot narrow that to notaio's own, so keep nothing confidential in a ConfigMap there.
`deploy/policy-namespace/notaio-bundles.yaml` is that Role and its RoleBinding, with no namespace
of its own. Apply it in every namespace that will hold SandboxPolicy objects:

```sh
RAW=https://raw.githubusercontent.com/firestoned/notaio/v$V
curl -fsSLO "$RAW/deploy/policy-namespace/notaio-bundles.yaml"
kubectl create namespace sandboxes                        # each policy namespace, if new
kubectl -n sandboxes apply -f notaio-bundles.yaml
```

With GitOps, put it in each policy namespace's kustomization instead.

**Direct edits are refused.** Apply the release's admission manifest, verified in step 1. Its
first policy has two rules: one names who may change ExposureCeilings, the other who may change
the other five kinds. Both admit `system:serviceaccount:flux-system:kustomize-controller`. If your
GitOps reconciler runs as another identity, or your ceilings are applied by an identity of their
own (as in [Deliver policies as signed OCI artifacts](deliver-signed-policies.md)), replace the
usernames in your copy first, or, from a checkout of the tag, render it:

```sh
make admission-manifest \
  ADMISSION_GITOPS_USERS="<policies username> ..." \
  ADMISSION_CEILINGS_USERS="<ceilings username> ..." > "notaio-$V-admission.yaml"
# ADMISSION_CEILINGS_USERS left out: the same identities as ADMISSION_GITOPS_USERS
kubectl apply -f "notaio-$V-admission.yaml"
```

From then on only those identities can create, change or delete the six kinds, cluster-admin
included. One identity for both rules is the simple shape; it does not keep whoever can deliver a
policy from delivering a ceiling. The same file holds a second policy, `sandbox-status-notaio-only`:
the status of those kinds is notaio's own record, which it reads back to number the next bundle, so
only notaio's ServiceAccount may write it.

It also holds two policies for notaio's own identity. notaio's ServiceAccount is what logs in to
OpenBao, so any Pod running as it could have a bundle signed: `notaio-pods-only-from-its-deployment`
and `notaio-replicasets-only-from-its-deployment` admit a Pod or ReplicaSet as `notaio` only when
Deployment `notaio` created it through the cluster's Deployment and ReplicaSet controllers, and
refuse changing a running notaio Pod's image or adding a debug container to it. A third,
`notaio-tokens-only-for-its-pods`, issues a token for `notaio` only to the kubelet, bound to one of
those Pods, so `kubectl create token notaio` is refused even for cluster-admin, and refuses a
Secret of type `kubernetes.io/service-account-token` for it. Rollouts and restarts are unaffected;
Pods already running when you apply it keep running. A token Secret for `notaio` made before is
not removed: look for one and delete it.

```sh
kubectl -n notaio-system get secrets --field-selector type=kubernetes.io/service-account-token \
  -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.annotations.kubernetes\.io/service-account\.name}{"\n"}{end}'
```

The kubelet must authenticate as `system:node:<node>` in group `system:nodes`, as kind, kubeadm and
k0s do. Where it does not, notaio's Pods wait in `ContainerCreating` with a `FailedMount` event
naming the policy.

If you installed notaio in a namespace other than `notaio-system`, render the file with
`ADMISSION_NOTAIO_NAMESPACE=<namespace>`, which changes the status rule and these three.

The last policy, `sandbox-gitops-appliers-only-impersonated`, is for an applier your reconciler
impersonates, such as the two of
[Deliver policies as signed OCI artifacts](deliver-signed-policies.md): it refuses a Pod running
as one, a token for one and a token Secret for one. Its list is empty as shipped. `make
admission-manifest` fills it with every ServiceAccount in `ADMISSION_GITOPS_USERS` and
`ADMISSION_CEILINGS_USERS` except the reconcilers that act as themselves and run as their own Pods,
`ADMISSION_GITOPS_CONTROLLERS`, which defaults to Flux's `kustomize-controller` and Argo CD's
`argocd-application-controller`. If your applier is another reconciler's own identity, add it
there, or its Pods are refused.

notaio checks that the first two policies are installed and enforcing, at startup and every five minutes,
and reports it as `notaio_admission_installed{policy}` (1 when installed) with a warning in its log
when one is not. It keeps signing either way. Keep the shipped policy and binding names, or the
check reports them missing.

## 6. Check it

```sh
kubectl -n notaio-system port-forward deploy/notaio 8080:8080 &
curl -s localhost:8080/readyz                                  # ready
curl -s localhost:8080/metrics | grep -E 'fail_open|past_expiry'  # all 0
curl -s localhost:8080/metrics | grep admission_installed         # both 1
kill %1
```

Then follow [Write a policy](write-a-policy.md) to publish the first bundle, and
[Observe notaio](observability.md) to wire up the alerts.

## Upgrading

Apply the next release's manifest the same way. The CRDs are alpha; a change to their schema or to
the bundle schema is called out in the release notes.

### The upgrade path

A controller can skip releases, except at the stops below. Each stop is a release that prepares
something the next one requires. Who moves first depends on what changes. When a release signs
something older consumers refuse, the consumers move first. When a consumer's new pin requires
something the controller does not produce yet, the controller moves first.

| Running | Going to | Stop first at | Before the controller moves |
| --- | --- | --- | --- |
| v0.9.1 or earlier | v0.9.2 or later | none | Every consumer runs v0.9.0 or later, which reads bundle schema v4 |
| any, with `NOTAIO_BUNDLE_SCHEMA=v3` set | v0.10.0 or later | v0.9.2, signing v4 | Delete the variable; v0.10.0 refuses to start with it |
| v0.11.1 or earlier | v0.13.0 or later | v0.12.x | On v0.12.x: the ML-DSA-65 transit key exists, `NOTAIO_OPENBAO_ML_DSA_KEY` is set, and every consumer holds the ML-DSA public key |
| v0.12.x, signing with both keys | v0.13.0 or later | none | Every consumer holds the ML-DSA public key before it requires both signatures |
| v0.13.0 or v0.14.0 | v0.15.0 | none | Nothing: no signed byte changes |
| v0.13.0 to v0.15.0 | v0.15.1 | none | Nothing: no CRD, signed byte or API change |
| v0.13.0 to v0.15.1 | v0.16.0 | none | OpenBao policy allows `read` on both transit keys; `notaio lint` from v0.16.0 passes on the policy repository; no grant past its cap from creation; the CRDs from v0.16.0 applied first |
| v0.13.0 to v0.16.0 | v0.17.0 | none | Everything the v0.16.0 row lists; `notaio lint` from v0.17.0 passes (every approval reference an `https://` link); the admission manifest applied after the controller, on kubelets that authenticate as `system:node:<node>` |
| v0.13.0 to v0.17.0 | v0.18.0 | none | Everything the v0.17.0 row lists, unless already done; `notaio lint` from v0.18.0 passes (every ceiling lists its `profiles`) |

The notes for each release, below, say why each stop exists.

From v0.13.0, an upgrade changes no signature and no bundle schema until an author uses a new
field. v0.14.0 changes only the bundle crate, so a controller on v0.13.0 can go straight to
v0.15.0 or any later release up to v0.18.0. Consumers keep their pins and verify the new
controller's bundles unchanged. A consumer moves its pin on its own schedule, with the code changes its release notes
list.

### Upgrade a running controller

The same steps as an install, against a cluster that already has objects. This sequence takes a
two-replica controller from v0.13.0 to v0.15.0 with no failed reconcile and no bundle a consumer
refuses:

1. Download and verify the new release as in [step 1](#1-download-and-verify-the-release): the
   checksums, both manifests' signatures, and the image.
2. Carry your site edits from [step 2](#2-edit-for-your-cluster) into the new manifest. A diff
   between your edited copy of the old release and its original gives you the edits as a patch.
   Then `kubectl diff -f "notaio-$V.yaml"` against the cluster should show the image digest and
   nothing you did not expect.
3. Record every object's published state, so you can compare it afterwards:

    ```sh
    kubectl get sandboxpolicies,sandboxaudiences,sandboxtrapcatalogues -A \
      -o custom-columns='KIND:.kind,NS:.metadata.namespace,NAME:.metadata.name,VERSION:.status.bundleVersion,DIGEST:.status.bundleDigest' \
      > before.txt
    ```

4. Apply the CRDs and wait for them. A CRD that gains an optional field leaves every stored
   object as it was:

    ```sh
    kubectl apply --server-side -f "notaio-$V-crds.yaml"
    kubectl wait --for=condition=Established --timeout=60s -f "notaio-$V-crds.yaml"
    ```

5. Apply the controller and wait for the rollout. One replica at a time is replaced, and the
   Lease moves to a new pod:

    ```sh
    kubectl apply -f "notaio-$V.yaml"
    kubectl -n notaio-system rollout status deployment/notaio
    kubectl -n notaio-system get lease notaio -o jsonpath='{.spec.holderIdentity}{"\n"}'
    ```

6. Check the new pods' startup lines: post-quantum key exchange required, `X25519MLKEM768` to the
   API server and to OpenBao, the bundle schema it emits, and signing with both transit keys.
   There should be no `WARN` or `ERROR` line.
7. Wait one bundle lifetime, then record the state again and compare. Versions and digests
   should be unchanged, because the controller re-signs a bundle without changing its content.
   Every consumer's log should show the re-signed bundles accepted and none refused. On the
   leader, `notaio_signing_failures_total` and `notaio_reconcile_errors_total` stay at 0.

To step back, apply the previous release's controller manifest. The CRDs can stay: a CRD that
only gained optional fields serves the older controller, as long as no object sets a field that
release does not know.

### Notes for each release

!!! warning "Upgrading to v1alpha2"
    v1alpha2 replaces v1alpha1, which is retired rather than converted: serving both would need a
    conversion webhook. Before applying the release, rewrite the policy repository's objects as
    v1alpha2 (`apiVersion`, audience `endpoints` and `rules`, direct `egress` as
    `{ endpoint, rules }`, ceiling audience `endpoints`) and check them with `notaio lint`, which
    refuses a v1alpha1 file with `I009`. Then apply the release's CRDs and let GitOps re-apply the
    objects. Bundle versions never go
backwards across an upgrade: the controller takes the higher of the status and the published
ConfigMap's annotation.

!!! warning "Upgrading to bundle v4"
    From v0.9.2, notaio signs bundle schema v4 by default, which adds who may use a policy
    (`subjects`) and where a composite's entries came from. A consumer older than v0.9.0 refuses
    every v4 bundle, so every consumer (mediatore and anything else that verifies bundles) must run
    v0.9.0 or later, v0.9.2 recommended, before the controller is upgraded. The cutover re-signs
    every policy once at a new version; a consumer that ties a running claim to the version it
    started under (mediatore's `policy.follow`) may refuse that claim at the cutover, so make the
    change while that check is in shadow or once such claims have drained.

    v0.10.0, the release after v0.9.2, removes v3 entirely: notaio no longer signs it, the bundle crate no
    longer reads it, and `NOTAIO_BUNDLE_SCHEMA` is gone. There is no rollback to v3 any more. If
    `NOTAIO_BUNDLE_SCHEMA=v3` (or any value but `v4`) is still set on the controller, it refuses to
    start and says why, so an installation that relied on the rollback never silently gets v4;
    move the consumer forward, then delete the variable. `NOTAIO_BUNDLE_SCHEMA=v4` still starts,
    with a warning to delete it.

!!! warning "Upgrading to required hybrid signatures"
    From v0.13.0, notaio signs every bundle with two keys, Ed25519 and ML-DSA-65,
    and does not start with an Ed25519 key alone: the controller stops at startup and names
    `NOTAIO_OPENBAO_ML_DSA_KEY`. The bundle crate of that release requires both signatures by
    default. Do this on v0.12, in order, before upgrading anything:

    1. Create the `mldsa-65` transit key (OpenBao 2.7 or later), allow `update` on its
       `transit/sign` path in notaio's policy, and set `NOTAIO_OPENBAO_ML_DSA_KEY` on the v0.12
       controller ([Sign with OpenBao](openbao-signer.md)). Bundles then carry both signatures,
       and every consumer still accepts them.
    2. Give every consumer the ML-DSA public key, under its key id, and have it require both
       ([Consume a bundle](consume-a-bundle.md)).
    3. Upgrade the controller, then move the consumers' pin.

    A consumer that moves its pin without the ML-DSA key refuses every bundle
    (`HybridIncomplete`) and keeps the last one it accepted until that expires. To step back, see
    [Move to hybrid, and back](consume-a-bundle.md#move-to-hybrid-and-back): consumers first,
    then notaio.

!!! warning "Upgrading to v0.18.0"
    Coming from v0.17.0, the steps below are what changed. Coming from v0.16.0 or earlier, do
    every step of "Upgrading to v0.17.0" below first, with v0.18.0's manifests and `notaio lint`.
    Do the first step here before the controller moves. No signed byte changes, and nothing
    changes for consumers: the bundle crate is v0.17.0's.

    1. **Every ceiling lists its profiles.** A ceiling with no `profiles` now approves none
       (`L046`): its policy publishes nothing new, and its last bundle runs out within one
       lifetime. v0.16.0 and v0.17.0 let it publish with a warning, so `notaio lint` from either
       names each ceiling still to fix. Add the list, raise the ceiling's serial if it has one,
       and have Security approve it.
    2. **The bundle Role, at any time.** `notaio-bundles` gains `list` and `watch` on ConfigMaps.
       Apply it again in each policy namespace, and a deleted bundle is written back in seconds;
       without it that takes up to a minute, as before, and the controller warns once per
       namespace that it cannot watch. A GitOps applier needs both verbs itself to grant them.

!!! warning "Upgrading to v0.17.0"
    Coming from v0.16.0, the steps below are what changed. Coming from v0.15.x or earlier, do
    every step of "Upgrading to v0.16.0" below first, with v0.17.0's manifests and `notaio lint`.
    No signed byte changes: the bundle schemas, payload types and canonical form are v0.16.0's.

    1. **Approval references.** Run `notaio lint` from v0.17.0 over the policy repository before
       the controller moves. A grant or ceiling whose approval reference is not an `https://`
       link with one spelling, or a ceiling whose Security approval has a blank reference, is
       refused (`L048`): the grant turns `Rejected`, and a policy under such a ceiling publishes
       nothing new. To hold references to your review location, set
       `NOTAIO_APPROVAL_REFERENCE_PREFIXES` on the controller and pass the same prefixes to
       `notaio lint` in the policy repository's CI.
    2. **Bundle versions follow the clock.** The next time a policy's content changes, its
       bundle's version moves to at least the current Unix time in seconds, so a version goes
       from a small number to one like `1798243200` in one step. Versions only move forward, so
       every consumer accepts the change; a dashboard or alert that compares versions as small
       counters needs adjusting. An unchanged policy keeps its version.
    3. **Admission, after the controller.** The admission manifest gains two policies. A token
       for notaio's ServiceAccount is issued only to the kubelet, bound to one of its Pods, so
       `kubectl create token notaio` is refused for everyone, and a token Secret for it is
       refused. Check first that your kubelets authenticate as `system:node:<node>` in group
       `system:nodes` (kind, kubeadm and k0s do), or notaio's Pods wait in `ContainerCreating`.
       A token Secret made earlier is not removed: step 5 above shows how to find one. The
       second policy refuses a Pod, a token or a token Secret for an applier your reconciler
       impersonates; it guards nothing until `make admission-manifest` renders it with your
       appliers (`ADMISSION_GITOPS_USERS`, `ADMISSION_CEILINGS_USERS`). If an applier you name
       is also Flux's decryption or workload-identity ServiceAccount, use another one for that
       first, or Flux is refused on its next reconcile.
    4. **Consumers.** Code that links the bundle crate has changes to make when it moves its pin:
       see
       [Consume a Bundle](consume-a-bundle.md#floor-content-and-api-changes-in-v0170). A floor
       file written by an older release still loads.

!!! warning "Upgrading to v0.16.0"
    No signed byte changes: every bundle keeps its schema, its bytes and its version. Do these
    before the controller moves, in this order, then apply the admission manifest after it:

    1. **OpenBao.** notaio's policy must allow `read` on `transit/keys/<key>` for both transit
       keys (public keys only), as [the OpenBao signer guide](openbao-signer.md) shows. v0.16.0
       verifies every bundle it signs under those keys before publishing it; without the `read`
       it publishes nothing and every object reports `Ready=False, SigningFailed`.
    2. **Your policies.** Run `notaio lint` from v0.16.0 over the policy repository. A policy or
       audience that fails stops publishing until it is fixed, and its last bundle expires within
       one lifetime. The new refusals:
        - a `Read` grant whose rules use a method other than `GET`, `HEAD` or a git fetch, or
          that has no rules resolving to reads (`L044`);
        - a list past its bound (`L043`, and `maxItems` in the CRDs);
        - an endpoint host with an upper-case letter, a trailing dot, whitespace, or a numeric
          last label such as `127.1`, which is an IP literal (`L017`, `L007`).
    3. **Grant lifetimes count from creation.** A `KnobGrant` whose `expiresAt` is further from its
       `creationTimestamp` than its step allows (R1 90 days, R2 30, R3 7) turns `Rejected` (`L012`)
       and its relaxation stops. A grant renewed earlier by moving `expiresAt` out is the usual
       case. Compare the two with
       `kubectl get knobgrants -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,STEP:.spec.step,CREATED:.metadata.creationTimestamp,EXPIRES:.spec.expiresAt`
       and replace any such grant with a new one under a new name.
    4. **The audience namespace.** With any `SandboxAudience` in the cluster and
       `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` unset, the controller refuses to start. Keep it set.
    5. **The CRDs.** Apply `notaio-<version>-crds.yaml` before the controller. They bound every
       list, rule path, unsigned integer and timestamp, and gain `profiles` on `ExposureCeiling`,
       `status.ceilingSerial` and the methods in `status.maxExposure`. The API server refuses an
       update to a stored object past a bound, so step 2 first. Then, still before the
       controller, add `profiles` to the ceiling of every policy on a `LabOnly` profile: v0.16.0
       publishes nothing for such a policy until its ceiling lists the profile, and the field
       needs these CRDs (an older CRD drops it).
    6. **Admission, after.** Apply the release's admission manifest (step 5 above): it now ships
       with every release, and notaio reports whether it is installed
       (`notaio_admission_installed`) and warns while it is not, but keeps signing. The
       ClusterRole in the release manifest gains the `get` that check needs. Once applied, a Pod
       running as notaio's ServiceAccount is admitted only from Deployment `notaio`. Where the
       ceilings have their own GitOps applier, render the manifest with both identities
       (`ADMISSION_CEILINGS_USERS`).

    After the upgrade, add `profiles` to every other ceiling: without it a ceiling keeps working
    for a profile that is not `LabOnly`, with an `L046` warning. An alert or dashboard that reads
    `notaio_signing_failures_total` without aggregating now sees one series per `kind`; the alert
    rules in `deploy/monitoring/notaio-alerts.yaml` are optional (see
    [Observability](observability.md)). A controller run outside the cluster with a kubeconfig
    that sets `insecure-skip-tls-verify` no longer starts. A ceiling may also carry `sandbox.firestoned.io/ceiling-serial`; once notaio has
    accepted one for a policy, it refuses a ceiling with a lower serial or none (see
    [Ceilings](../concepts/ceilings.md)). Code that links the bundle crate has changes to make when
    it moves its pin: see
    [Consume a Bundle](consume-a-bundle.md#envelope-bounds-and-api-changes-in-v0160).

!!! note "Upgrading to v0.15.1"
    A patch release: no CRD, bundle or public API change, so apply the release manifest as usual
    and leave consumer pins where they are. It carries dependency updates (two RustSec advisories
    in `serde_json` cleared) and an image on a newer distroless base. A consumer that moves its
    pin to v0.15.1 has no code to change.

!!! note "Upgrading to v0.15.0"
    Apply the release manifest as usual: it carries the CRDs, which gain an optional `keyExchange`
    on `SandboxAudience` and on each `SandboxPolicy` `egress` entry. No stored object and no
    published bundle changes until an author writes `keyExchange: hybrid-only` (see the warning
    below before anyone does). Code that links the bundle crate has two things to do when it moves
    its pin: add `key_exchange` (for example `Default::default()`) to every `EgressRule` and
    `AudienceDefinition` struct literal, and add a `SchemaVersion::V5` arm to any exhaustive
    `match` on it. To act on the setting, read it as
    [Consume a Bundle](consume-a-bundle.md#bundle-schema-v5-and-audience-bundlev3) describes.

!!! note "Upgrading a consumer to v0.14.0"
    The controller and its manifests are unchanged from v0.13.0. Code that links the bundle crate
    has three things to do when it moves its pin: add an arm for the new
    `conformance::BundleKind::TrapCatalogue` to any exhaustive `match` on it (the hybrid suite now
    carries trap catalogue vectors); replace `sign_bundle`, `sign_audience_bundle` and
    `sign_trap_catalogue_bundle`, which sign with one key and are deprecated, with their `_with`
    forms; and give every conformance key its `algorithm`, which is no longer read as Ed25519 when
    missing.

!!! warning "A post-quantum-only upstream (`keyExchange: hybrid-only`)"
    From v0.15.0 a `SandboxAudience`, or a direct `egress` entry of a `SandboxPolicy`, may say
    `keyExchange: hybrid-only`: the consumer must offer that upstream the post-quantum
    `X25519MLKEM768` alone and refuse a classical handshake. notaio signs such an audience as
    `audience-bundle/v3`, and such a policy as bundle schema v5, under its own payload type. A
    consumer on v0.14.0 or earlier refuses both, so the audience or the policy is unavailable at
    that consumer until it upgrades. Set the field only once every consumer runs v0.15.0 or later
    and can make that connection itself. Without the field nothing changes: every bundle keeps its
    schema, its bytes and its version.

!!! warning "A registry audience"
    From v0.9.1 a `SandboxAudience` may say `role: registry`, which notaio signs as
    `audience-bundle/v2`. A consumer older than v0.9.1 refuses that bundle, so mark an audience
    `registry` only once every consumer runs v0.9.1 or later. An audience without `role` is `api`,
    signed exactly as before.

!!! note "A CA reference pinned by its digest"
    From v0.10.0 a `SandboxAudience` with a `caRef` takes `caSha256`, the SHA-256 of the exact
    bytes of the ConfigMap's `data[key]`
    (`kubectl get configmap <name> -o jsonpath='{.data.<key>}' | sha256sum`). Nothing has to
    happen before the upgrade: every audience is signed exactly as before until its author adds
    the digest, which moves that audience's version once. A `caRef` without it gets an `L038`
    warning and keeps being published, but a consumer that serves CAs (mediatore)
    routes it only once the digest is there. From v0.11.0 the warning is in the audience's
    `Valid` condition message; before that, only `notaio lint` shows it.

!!! note "A registry audience is outside K5.3"
    `L005` does not count a grant of a `role: registry` audience against K5.3 when the registry
    places nothing in the pool VM: no credential (`credential.backend: none`), or a credential
    placed at the gateway. A `hardened` or `standard` policy can then grant its one audience and
    the registry its image comes from: a shared mirror, or a team's private registry with its pull
    secret at the gateway. v0.11.0 left out only a registry with no credential; v0.11.1 to v0.12.1
    left out every registry, a credential placed in the proxy included. From v0.13.0 such a
    registry counts again: before upgrading, move its credential
    to the gateway or give the policy a K5.3 `R2` grant, or the policy gets `L005` and stops
    publishing. Only the count changes, and only where the audience definitions are read
    (`NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` set): no bundle, schema or version moves on the upgrade.
    Pin `notaio lint` in CI to the same release, or it reports a different `L005` from the
    controller's.

!!! note "A tripwire mark on an audience"
    From v0.12.0 a `SandboxAudience` may say `traps: {body: skip}`, and an
    `ExposureCeiling` audience entry may approve it with the same field. Nothing has to happen
    before the upgrade: every audience is signed exactly as before until its author marks it,
    which moves that audience's version once. Update the ceilings of the policies that grant a
    marked audience first, or those policies stop publishing (`L014`). A consumer that predates
    the field still matches the body. The upgrade also fixes a status write: a `caSha256` removed
    from an audience left a stale `status.bundleCaSha256`, which moved its version on every
    reconcile; it is now cleared.
