# ADR-0041: Each delivery identity is admitted for its own kinds, and notaio's identity runs only from its Deployment

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-27 by [ADR-0059](0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md)
  (decisions 5 and 7 and the Consequences: a token for notaio only to its Pods, the appliers
  guarded, the custody check takes notaio's token as the kubelet does)
- **Amends:** [ADR-0015](0015-signed-policy-delivery.md) decisions 3 and 6 and its Consequences
  (the guarantee for ceilings is stated with its preconditions); [ADR-0040](0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md)
  decision 1 (the release asset holds two files and names two identities and a namespace)
- **Related:** [ADR-0004](0004-signing-key-custody.md) (notaio's ServiceAccount is its credential
  to OpenBao); [ADR-0007](0007-exposure-ceiling.md) (the ceiling Security approves);
  [ADR-0021](0021-status-written-only-by-notaio.md) (status written only by notaio); threat model
  T8.2, scenario S6

## Context

ADR-0015 delivers a policy repository as two signed artifacts: `policies`, signed by CI, and
`ceilings`, signed by Security with a key only Security holds. Its decision 3 concluded that "a push
credential, or a compromised workflow, can therefore produce a valid `policies` artifact but never
a valid ceiling". That holds for the artifacts. It does not follow for the cluster, because what
reaches notaio is not an artifact but the objects some identity applied:

- `deploy/admission/gitops-only.yaml` admitted every policy kind, ExposureCeiling included, from one
  GitOps identity. Where both artifacts, and the git source that defines them, are applied under
  that identity, anything the CI-signed `policies` artifact carries that is an ExposureCeiling, or
  anything applied from git, is admitted exactly like a ceiling Security signed. notaio reads a
  ceiling by name, not by who applied it.
- The `ceilings` source's verification is itself configuration. Whoever can change the source
  (drop `verify`, name another key) changes what "Security-signed" means.
- notaio's ServiceAccount is its credential to OpenBao: a projected token of audience `openbao`
  logs in, and the role may request signatures with both keys over any payload (ADR-0004). Any Pod
  that runs as that ServiceAccount in notaio's namespace can therefore have any bundle signed,
  without a ceiling at all. Who may create such a Pod was left to RBAC.
- `notaio lint` checks the policy kinds and ignores every other object (`crates/notaio/src/lint.rs`),
  so a lint-clean, CI-signed `policies` artifact can carry other kinds. What else it holds is
  bounded by the applier's RBAC, not by lint.

So the ceiling's signature binds only under preconditions ADR-0015 did not state: the ceilings are
applied by an identity of their own that nothing else can act as, the source that verifies them is
not changeable from the policy authors' path, and the applier of the `policies` artifact cannot
create workloads or delivery objects. Two of these are admission decisions notaio can ship; the
others are the delivery's.

## Decision

1. **ExposureCeiling is admitted from its own identities.** `sandbox-policy-gitops-only` keeps its
   name, its match and its binding, and holds two validations: the first admits a change to an
   ExposureCeiling only from the ceilings' identities, the second a change to the other five kinds
   only from the policies' identities. Each is one CEL expression naming a list of usernames.
2. **Both lists are parameters, and one identity stays possible.** `make admission-manifest` takes
   `ADMISSION_GITOPS_USERS` (the policies' identities, as before) and `ADMISSION_CEILINGS_USERS`
   (the ceilings'). Left unset, the ceilings' list follows the policies' list: an installation
   with one GitOps identity renders the same admission it had, with the rule split but the same
   username on both sides. The shipped file and the release asset default both to Flux's
   `kustomize-controller`, so upgrading does not refuse an installation's own applier. Signed
   delivery (ADR-0015) names two identities; its guide says the split is what makes Security's
   signature bind, and a single identity separates nothing.
3. **A workload runs as notaio only from notaio's Deployment.** `deploy/admission/notaio-service-account.yaml`
   ships two more ValidatingAdmissionPolicies, each bound with `Deny`, matching notaio's namespace
   by its `kubernetes.io/metadata.name` label:
   - `notaio-pods-only-from-its-deployment`: a Pod whose `serviceAccountName` is `notaio` is
     created only by the ReplicaSet controller (`system:serviceaccount:kube-system:replicaset-controller`,
     or `system:kube-controller-manager` where the controller manager does not use per-controller
     credentials), with a controller ownerReference to an `apps/v1` ReplicaSet named `notaio-*`;
     and an update to such a Pod, including its `ephemeralcontainers` subresource, may not change
     its spec (no image swapped in place, no ephemeral container that could mount its token).
   - `notaio-replicasets-only-from-its-deployment`: a ReplicaSet whose Pod template runs as
     `notaio` is created, or has its template changed, only by the Deployment controller
     (`deployment-controller`, or `system:kube-controller-manager`), with a controller
     ownerReference to the Deployment named `notaio`. An update that leaves the template unchanged
     (a scale, a finalizer) is not checked.

   A CEL admission policy sees the request's user and the object, not other objects, so the chain
   is checked link by link: every Pod as notaio comes from a ReplicaSet named `notaio-*` the
   ReplicaSet controller manages, and every such ReplicaSet as notaio from Deployment `notaio`.
   Rollouts, restarts and replaced Pods go through both controllers and are admitted.
4. **notaio's namespace is a parameter.** `ADMISSION_NOTAIO_NAMESPACE` (default `notaio-system`)
   renders the namespace into both service account policies and into the status rule's username
   (ADR-0021), checked against the DNS label form before it reaches the file.
5. **They ship with the release.** `notaio-<version>-admission.yaml` is both files, in order, under
   one header that names the identities and how to render other ones. `scripts/check_release_manifest.py`
   requires the four policies and four bindings, the ceilings rule before the policies rule, and
   the service account policies matching Pods (create, update, `ephemeralcontainers`) and
   ReplicaSets (create, update); `make release-manifest-test` proves an asset without the service
   account policies, or with ExposureCeiling under the policies' rule, is refused.
6. **The startup check is unchanged.** notaio still reads and reports `sandbox-policy-gitops-only`
   and `sandbox-status-notaio-only` (ADR-0040), under the same two-name `get`. It does not read
   the service account policies: reporting them would widen its ClusterRole by two names and
   teach `admission::assess` the core and `apps` groups. Left for a later decision.
7. **The custody check stops running a Pod as notaio.** `dev/openbao/check.sh` proves notaio's
   OpenBao role with a token from the TokenRequest API, mounted into a probe Pod that runs as
   another ServiceAccount, so it works where these policies are installed.
8. **The e2e suite covers each rule.** `make kind-deploy` installs the policies before the
   Deployment, so every suite starts from a rollout they admitted, and renders them with one
   policies-only and one ceilings-only test identity beside the GitOps one. `e2e_admission`
   asserts an ExposureCeiling from the policies' identity is refused and from the ceilings' is
   admitted (and the reverse for a SandboxPolicy), a Pod or ReplicaSet as notaio created by a
   cluster administrator is refused, a running notaio Pod's image cannot be changed, and a deleted
   notaio Pod is replaced by its Deployment.

## Consequences

- With distinct identities, a ceiling is admitted only from the ceilings' applier, so a ceiling in
  the CI-signed artifact, or applied from git, is refused at the API server. What this proves is
  only as strong as who can act as that identity: the ceilings' Kustomization, and any other
  object that names its ServiceAccount, belongs to the delivery and must be as protected as the
  ceilings key. ADR-0015, as amended, lists the preconditions.
- An installation that keeps one identity keeps today's behaviour, and the header, the install
  guide and the signed-delivery guide say that this separates nothing.
- A Pod as notaio outside its Deployment is refused even for a cluster administrator. It does not
  stop someone who can change Deployment `notaio` itself, mint a token for the ServiceAccount
  (`serviceaccounts/token`), or read a running replica's token from its node: those remain RBAC
  and node custody (threat model mapping, T8.2 signing key row). The policies close the path
  where creating a workload in notaio's namespace was enough.
- The pod policy refuses any change to a notaio Pod's spec, so an in-place resize through the main
  resource would be refused; resize goes through its own subresource, which is not matched. Debug
  containers in notaio's Pods are refused.
- `failurePolicy: Fail`: if the API server cannot evaluate a policy, a notaio Pod is not created.
  ValidatingAdmissionPolicy runs in the API server, so there is no webhook to be down.
- The pod policy names the controller-manager's identities. A cluster whose ReplicaSet or
  Deployment controller acts under another username refuses notaio's rollout, visibly (the
  ReplicaSet reports `FailedCreate`); the file's header says what to change.
- What a signed `policies` artifact may hold beyond the policy kinds is the delivery's to bound:
  RBAC for its applier and a CI check that the rendered artifact holds only the expected kinds.
  The signed-delivery guide shows both. notaio does not add a strict mode to `notaio lint` here.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
