# Deliver policies as signed OCI artifacts

With plain GitOps, whatever the policy repository's default branch holds reaches the cluster. This
guide replaces that with two signed OCI artifacts that Flux verifies before applying anything:

| Artifact | Holds | Flux requires |
| --- | --- | --- |
| `policies` | the namespaces, notaio's bundle Role, the SandboxPolicies | CI's keyless signature, from the default branch, after `notaio lint` |
| `ceilings` | the ExposureCeilings | Security's signature, with a key only Security holds |

A push credential or a compromised workflow can then ship a policy, but never a ceiling, and notaio
never signs a policy above its ceiling. That holds for what reaches the cluster only when four
things are true, and this guide sets up each of them:

1. each artifact is applied by its own ServiceAccount, and admission admits ExposureCeilings from
   the ceilings' one alone (step 4);
2. the policies' applier can write the policy kinds and nothing else, and CI refuses an artifact
   that holds anything else (steps 1 and 4);
3. the `ceilings` source and its verification cannot be changed from the path policy authors push
   to (steps 3 and 5);
4. notaio's ServiceAccount runs only in notaio's Deployment, and its tokens go only to its Pods
   (the release's admission manifest).

Miss one and whoever can push is bounded by `notaio lint` and the ceilings as applied, not by
Security's signature.

The signatures bind what Flux applies. Admission sees only the identity that applied an object,
never its artifact or signature, so anyone who can act as one of the two applier ServiceAccounts
is admitted without a signature: `impersonate` on it, root on a node where Flux runs, or a change
to the admission policy. Keep each of those to the platform's administrators. A token for either
applier and a Pod that runs as one are refused once step 4 names them; until then they are two more
ways in. kustomize-controller
itself needs `impersonate` on both, which is why its own Deployment belongs to the same reviewed
path as the ceilings (step 4). The API server's audit log shows who acted as an applier
([Observe notaio](observability.md#who-wrote-a-policy-object-and-who-reached-notaios-identity)). notaio's own bundle signature is unchanged: this secures what
reaches the cluster, the bundle signature what consumers enforce
([The Bundle](../concepts/bundle.md#what-the-signature-does-not-cover)).

The examples use GitHub Actions, the GitHub container registry and Flux 2.10. Replace
`example-org/policy-repo` with your repository.

## Before you start

- A policy repository linted on every pull request: [Lint a policy repository](lint-in-ci.md).
- Flux on the cluster, applying that repository today, with the release's admission manifest
  installed ([Install notaio](install.md), step 5). Step 4 renders it again for two identities.
- Cosign 3 and the Flux CLI where Security signs.

## 1. CI publishes both artifacts

Add a job that runs on the default branch after lint. It renders each namespace as Flux would apply
it, splits the output by kind, pushes both artifacts, and signs them keyless by digest. The
`ceilings` artifact is pushed only when its content changes, tagged by a hash of that content, so
Security signs only when there is something new.

```yaml
  publish:
    needs: lint
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write   # push to ghcr.io
      id-token: write   # keyless signatures
    env:
      REPO: ghcr.io/${{ github.repository }}
    steps:
      - uses: actions/checkout@<pinned sha>
      - uses: fluxcd/flux2/action@<pinned sha of the Flux release>
        with: { version: 2.10.0 }
      - uses: sigstore/cosign-installer@<pinned sha>
      - uses: docker/login-action@<pinned sha>
        with: { registry: ghcr.io, username: "${{ github.actor }}", password: "${{ github.token }}" }
      - name: Render and split
        run: |
          mkdir -p stage/policies stage/ceilings
          for dir in namespaces/*/; do
            ns=$(basename "$dir")
            kubectl kustomize "$dir" > "stage/$ns.all.yaml"
            yq 'select(.kind == "ExposureCeiling")' "stage/$ns.all.yaml" > "stage/ceilings/$ns.yaml"
            yq 'select(.kind != "ExposureCeiling")' "stage/$ns.all.yaml" > "stage/policies/$ns.yaml"
          done
      - name: Push and sign policies
        run: |
          out=$(flux push artifact "oci://$REPO/policies:${GITHUB_SHA::12}" --path=stage/policies \
            --source="$(git config --get remote.origin.url)" \
            --revision="${GITHUB_REF_NAME}@sha1:${GITHUB_SHA}" 2>&1)
          digest=$(grep -o 'sha256:[0-9a-f]\{64\}' <<<"$out" | tail -1)
          flux tag artifact "oci://$REPO/policies:${GITHUB_SHA::12}" --tag latest
          cosign sign --yes "$REPO/policies@$digest"
      # ceilings: the same, tagged content-<hash of stage/ceilings>, skipped when that tag exists,
      # and signed keyless as provenance; Security adds the signature Flux requires.
```

`notaio lint` checks the policy kinds and ignores every other object, so lint alone does not say
what else the rendered artifact holds. Check the kinds before anything is pushed, in the lint job
too, so a pull request that adds one fails:

```sh
# Fails on any object in stage/policies outside the allowlist, or outside its own namespace.
# ConfigMaps an audience references (a CA) are allowed, but not under a name notaio publishes to.
allowed='^(Namespace|SandboxPolicy|KnobGrant|SandboxAudience|SandboxProfile|SandboxTrapCatalogue)$'
for f in stage/policies/*.yaml; do
  ns=$(basename "$f" .yaml)
  yq -N '[.kind, .metadata.name, .metadata.namespace // .metadata.name] | @tsv' "$f" |
  while IFS=$'\t' read -r kind name where; do
    case "$kind/$name" in
      Role/notaio-bundles|RoleBinding/notaio-bundles) ;;
      ConfigMap/*-bundle|ConfigMap/*-audience) echo "$f: $kind/$name"; exit 1 ;;
      ConfigMap/*) ;;
      *) [[ $kind =~ $allowed ]] || { echo "$f: $kind/$name is not allowed"; exit 1; } ;;
    esac
    [ "$where" = "$ns" ] || { echo "$f: $kind/$name is outside namespace $ns"; exit 1; }
  done
done
```

A Pod, a Deployment, a Secret or a Flux object in a policy namespace's directory then fails CI
instead of riding the signed artifact.

Sign by digest: Cosign 3 deprecates signing a tag. The packages are private when the repository
is; Flux needs a token to read them (step 3).

## 2. Security signs the ceilings

Once, Security makes its key pair and commits only the public half:

```sh
cosign generate-key-pair --output-key-prefix security    # asks for a password
mkdir -p keys && mv security.pub keys/security.pub         # keep security.key out of the repository
```

Then, for each new `ceilings` digest, a Security member on their own machine checks that CI built
it, reads it, and signs it, with no transparency log entry:

```sh
REF=ghcr.io/example-org/policy-repo/ceilings@sha256:<digest>

cosign verify "$REF" \
  --certificate-identity-regexp '^https://github.com/example-org/policy-repo/.github/workflows/<workflow>.yaml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null
flux pull artifact "oci://$REF" --output ./review && cat ./review/*.yaml

cosign signing-config create --out signing-config.json    # no service: nothing is published
cosign sign --yes --key "$SECURITY_KEY" --signing-config signing-config.json "$REF"
cosign verify "$REF" --key keys/security.pub --insecure-ignore-tlog=true > /dev/null
```

Keep this in a script in the policy repository, so every signature follows the same steps.

!!! warning "Not `COSIGN_KEY`"
    Cosign reads a `COSIGN_KEY` environment variable as `--key` on every command. Set in the same
    shell, it turns the keyless check of CI's signature into a key check, which fails. Name the
    variable something else.

`verify` with `--insecure-ignore-tlog` warns that skipping the transparency log is insecure.
Security's signatures have no log entry by design, so that warning is expected.

## 3. Give every ceiling a serial

A signature says who signed an artifact, not that it is the newest. Flux follows a tag, so whoever
can move the tag in the registry can point it at any ceiling Security ever signed, and Flux applies
it. notaio closes that for ceilings with a serial:

- Each ExposureCeiling carries `sandbox.firestoned.io/ceiling-serial: "<n>"` in its annotations,
  a decimal integer from 1 up. It is part of the artifact, so Security's signature covers it.
- Every change to a ceiling raises its serial. To undo a change, make a new one with a higher
  serial; never go back to a lower one.
- notaio records the highest serial it has accepted in the policy's `status.ceilingSerial` and
  refuses a ceiling below it, or one without a serial once one was recorded:
  `Ready=False, CeilingSerialBelowRecorded`, nothing new published.

In the policy repository, check it on every pull request: a CI step that compares each changed
ceiling's serial with the default branch and fails when a ceiling's content changed without a
higher serial, or a serial went down. Security's signing script checks it again before signing:
every serial in the artifact at least as high as in the ceilings currently at `latest`. The script
signs CI's digest, so it checks the serial; it cannot set it.

Then close what the serial does not cover, in the registry, where nothing in either repository can:

1. Limit write access to both packages to the publishing workflow. Nobody's personal token needs
   to push to them.
2. Make the content tags immutable, so a digest, once tagged, keeps its tag, where the registry
   offers it. Where it does not, read the source commit from the artifact's own revision
   annotation, which the signature covers, never from its tag.
3. On a schedule, compare `latest` with what the default branch published last, and alert when they
   differ: a digest from an older commit, from a commit that is not on the branch, or without CI's
   signature.

The `policies` artifact has no serial: a rollback of it can bring back an older policy or remove a
newer one, but never past the current ceilings. The registry steps above are what protect it.

## 4. Flux verifies the sources

Two Secrets in `flux-system`, created by hand, never in git:

```sh
kubectl -n flux-system create secret docker-registry policy-artifacts \
  --docker-server=ghcr.io --docker-username=<user> --docker-password=<token with read:packages>
kubectl -n flux-system create secret generic cosign-security --from-file=cosign.pub=keys/security.pub
```

Then the sources, in the repository Flux syncs its own configuration from. Whoever can change that
path can remove the `verify` block or point it at another key, so protect it like the ceilings
key: the same reviewers, and the admission policy of step 5.

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata: { name: policies, namespace: flux-system }
spec:
  interval: 5m
  url: oci://ghcr.io/example-org/policy-repo/policies
  ref: { tag: latest }
  secretRef: { name: policy-artifacts }
  verify:
    provider: cosign
    matchOIDCIdentity:
      - issuer: ^https://token\.actions\.githubusercontent\.com$
        subject: ^https://github\.com/example-org/policy-repo/\.github/workflows/<workflow>\.yaml@refs/heads/main$
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata: { name: ceilings, namespace: flux-system }
spec:
  interval: 5m
  url: oci://ghcr.io/example-org/policy-repo/ceilings
  ref: { tag: latest }
  secretRef: { name: policy-artifacts }
  verify:
    provider: cosign
    secretRef: { name: cosign-security }
```

Merge these alone first and check both report `Ready=True` and `SourceVerified=True`. Keyless
verification needs source-controller to reach Sigstore's public trust root, which Flux's default
egress policy allows.

## 5. Move the namespaces over, without a gap

Done in this order, nothing is deleted or recreated and no policy changes version:

1. Add a Kustomization per source (`path: ./`, `prune: true`; the ceilings one `dependsOn` the
   policies one, whose artifact holds the namespace), and set `prune: false` on the Kustomization
   that applies the namespaces from git. Both now apply the same objects; the new ones take them
   over under the same `kustomize-controller` identity.
2. Check the objects carry the new Kustomizations' `kustomize.toolkit.fluxcd.io/name` labels, and
   every policy is still `Ready=True, Published` at the same version.
3. Remove the git-based Kustomization. Its prune is off, so deleting it deletes nothing.

Then give each Kustomization its own identity. Two ServiceAccounts in `flux-system`, each bound to
what its artifact holds and nothing more:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: { name: flux-policies, namespace: flux-system }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: flux-ceilings, namespace: flux-system }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: flux-policies-applier }
rules:
  - apiGroups: [""]
    resources: ["namespaces"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  # notaio's bundle Role grants ConfigMap verbs, and RBAC grants only what the granter holds.
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "rolebindings"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: ["sandbox.firestoned.io"]
    resources: ["sandboxpolicies", "knobgrants", "sandboxaudiences", "sandboxprofiles", "sandboxtrapcatalogues"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: flux-ceilings-applier }
rules:
  - apiGroups: ["sandbox.firestoned.io"]
    resources: ["exposureceilings"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: [""]
    resources: ["namespaces"]
    verbs: ["get", "list", "watch"]
```

Bind each ClusterRole to its ServiceAccount, and set `spec.serviceAccountName: flux-policies` on the
policies Kustomization and `flux-ceilings` on the ceilings one. Then render the admission manifest
so each identity is admitted for its own kinds only, and apply it:

```sh
make admission-manifest \
  ADMISSION_GITOPS_USERS="system:serviceaccount:flux-system:flux-policies" \
  ADMISSION_CEILINGS_USERS="system:serviceaccount:flux-system:flux-ceilings" \
  > admission.yaml
```

The same render fills `sandbox-gitops-appliers-only-impersonated` with both ServiceAccounts: no
Pod may run as `flux-policies` or `flux-ceilings`, and no one, cluster-admin included, is issued a
token or a token Secret for either. Flux needs none of that: it acts as them by impersonation
only. Name another ServiceAccount for anything that uses Flux's workload identity (SOPS
decryption, a kubeconfig provider, a source's cloud provider), never an applier.

Impersonation itself is RBAC's, and admission cannot tell anyone else's from Flux's. Only
kustomize-controller may hold `impersonate` on these two ServiceAccounts. The `edit` and `admin`
ClusterRoles include `impersonate` on ServiceAccounts in the namespace they are bound in, so bind
neither to anyone in `flux-system`. Check who can:

```sh
kubectl auth can-i impersonate serviceaccount/flux-ceilings -n flux-system --as <user>
```

Only the ceilings' Kustomization may name `flux-ceilings`: a Kustomization from any other source
running as it would apply ceilings no one signed. Step 5 enforces that.

The git source stays if Flux's own configuration and the admission policy still come from git.
Whoever can change that path can change everything above, so it needs the same review as the
ceilings: a CODEOWNERS entry for the security approvers, and a hosting plan that enforces it, or
that path delivered as an artifact Security signs too.

## 5. Refuse a ceilings source without Security's key

An admission policy in your platform configuration keeps the verification itself from being
removed by an ordinary change. Adapt the names to yours:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: ceilings-source-verified }
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: ["source.toolkit.fluxcd.io"]
        apiVersions: ["*"]
        operations: ["CREATE", "UPDATE"]
        resources: ["ocirepositories"]
      - apiGroups: ["kustomize.toolkit.fluxcd.io"]
        apiVersions: ["*"]
        operations: ["CREATE", "UPDATE"]
        resources: ["kustomizations"]
  validations:
    - expression: >-
        request.resource.resource != 'ocirepositories' ||
        !(request.namespace == 'flux-system' && object.metadata.name == 'ceilings') ||
        (has(object.spec.verify) && object.spec.verify.provider == 'cosign' &&
         has(object.spec.verify.secretRef) && object.spec.verify.secretRef.name == 'cosign-security')
      message: "the ceilings source verifies with cosign against Security's key Secret."
    - expression: >-
        request.resource.resource != 'kustomizations' ||
        !has(object.spec.serviceAccountName) || object.spec.serviceAccountName != 'flux-ceilings' ||
        (request.namespace == 'flux-system' && object.metadata.name == 'oci-ceilings' &&
         object.spec.sourceRef.kind == 'OCIRepository' && object.spec.sourceRef.name == 'ceilings' &&
         (!has(object.spec.sourceRef.namespace) || object.spec.sourceRef.namespace == 'flux-system'))
      message: "only the ceilings Kustomization, from the ceilings source, runs as flux-ceilings."
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: { name: ceilings-source-verified }
spec:
  policyName: ceilings-source-verified
  validationActions: ["Deny"]
```

Like everything Flux applies from git, this policy is only as protected as the path it comes from;
it turns a quiet edit of the source into one that must also change the policy, in the same
reviewed path.

## Check it

| Try | Expect |
| --- | --- |
| A policy change merged | CI signs `policies`; Flux applies it; notaio publishes the next version |
| A ceiling change merged, not yet signed by Security | the `ceilings` source `SourceVerified=False`, `no matching signatures were found`; the previous ceiling stays applied |
| Security signs it | applied at the next interval |
| An artifact pushed to `policies:latest` without CI | `SourceVerified=False`, `no signatures found`; the last signed one stays applied |
| `ceilings:latest` moved back to an older signed digest | Flux applies it; every policy whose ceiling went below its recorded serial is `Ready=False, CeilingSerialBelowRecorded` and publishes nothing new until `latest` points at the newest artifact again |

A refused source leaves the cluster as it was: Flux keeps the last verified artifact and applies
nothing new. Restore a tag that was moved to an unsigned digest with `flux tag artifact
oci://<artifact>:<signed tag> --tag latest`, or let CI's next run move it.
