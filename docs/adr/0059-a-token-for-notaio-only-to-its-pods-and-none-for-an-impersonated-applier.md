# ADR-0059: A token for notaio is issued only to its Pods, and none for an impersonated applier

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** Erick Bourgeois
- **Amends:** [ADR-0041](0041-each-delivery-identity-admitted-for-its-own-kinds-and-notaios-identity-only-from-its-deployment.md)
  decisions 5 and 7 and its Consequences (the release asset holds three files and six policies;
  the custody check no longer mints notaio's token through the TokenRequest API as an
  administrator; the list of permissions that still act as notaio is shorter);
  [ADR-0057](0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md)
  decisions 1, 2 and 4 (the token request leaves both lists)
- **Related:** [ADR-0004](0004-signing-key-custody.md) (notaio's ServiceAccount is its credential
  to OpenBao); [ADR-0015](0015-signed-policy-delivery.md) (signed delivery and its two appliers);
  [ADR-0021](0021-status-written-only-by-notaio.md) (status written only by notaio);
  [ADR-0040](0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md);
  threat model T8.2, scenario S6

## Context

ADR-0041 made a Pod or ReplicaSet as ServiceAccount `notaio` admissible only from Deployment
`notaio`, and made ExposureCeiling admissible only from the ceilings' applier. Both rest on who can
act as an identity, and a ServiceAccount can be acted as without running a Pod as it:

- **The TokenRequest API.** `create` on `serviceaccounts/token` returns a token for the named
  ServiceAccount, with the audiences the requester asks for. A token of audience `openbao` for
  `notaio` logs in to OpenBao as the controller. A token for an applier acts on the API server as
  the applier: for the ceilings' applier, that is writing ExposureCeilings. ADR-0041 left this to
  RBAC, and `dev/openbao/check.sh` used it to prove the custody path.
- **A legacy token Secret.** A Secret of type `kubernetes.io/service-account-token` annotated with
  a ServiceAccount's name is still filled with a non-expiring token by the controller manager. It
  carries no audience, so OpenBao's role for notaio (audience `openbao`) refuses it, but the API
  server accepts it: as notaio, it could write the status ADR-0021 admits only from notaio; as an
  applier, it is the applier.
- **A Pod as an applier.** Under signed delivery, `flux-policies` and `flux-ceilings` are
  ServiceAccounts Flux's kustomize-controller impersonates. Nothing stopped a Pod in their
  namespace from running as one, and its token is the applier.

What a ValidatingAdmissionPolicy sees for each was checked against the API, not assumed:

- For `serviceaccounts/token`, `request.resource.resource` is `serviceaccounts`,
  `request.subResource` is `token`, `request.name` is the ServiceAccount and `object` is the
  `authentication.k8s.io/v1` TokenRequest, whose `spec.boundObjectRef` names the object the token
  is bound to. A kubelet requests the projected tokens of a Pod as `system:node:<node>` in group
  `system:nodes`, with `boundObjectRef` the Pod (kind `Pod`, its name and uid). The Node authorizer
  lets a node request a token only for a ServiceAccount a Pod on that node uses, and the
  NodeRestriction admission plugin only bound to such a Pod, by uid. A policy cannot read the Pod,
  so it cannot check the Pod's owner; NodeRestriction and ADR-0041's Pod policy together do.
- Flux's behaviour, from its source (fluxcd/pkg `runtime/client/impersonator.go` and
  `auth/kubernetes/jwt.go`, read on 2026-12-27): a Kustomization's `spec.serviceAccountName` sets
  `rest.ImpersonationConfig{UserName: "system:serviceaccount:<ns>:<name>"}` on the controller's
  own client. No token is requested and no Pod runs as that ServiceAccount. Flux does request
  tokens for a ServiceAccount an object names for workload identity (`spec.decryption.serviceAccountName`,
  a kubeconfig provider, a source's `spec.serviceAccountName` with a cloud provider; always on
  from Flux 2.10), and refuses to request one with the cluster's own audience: those tokens are
  for KMS, registries and clouds, never the API server. An applier needs neither.

## Decision

1. **A token for notaio is issued only to the kubelet, for a Pod of its Deployment.**
   `deploy/admission/notaio-service-account.yaml` ships a third policy,
   `notaio-tokens-only-for-its-pods`, bound with `Deny`, matching notaio's namespace like the
   other two. It refuses `create` on `serviceaccounts/token` for ServiceAccount `notaio` unless
   the requester is a node (`system:node:*` in group `system:nodes`) and the token is bound to a
   Pod named `notaio-*`. NodeRestriction makes that Pod one on the requesting node, running as
   notaio, and ADR-0041's Pod policy makes every such Pod one of Deployment `notaio`. It also
   refuses creating a Secret of type `kubernetes.io/service-account-token` for `notaio`, and an
   update that turns an existing token Secret into one for `notaio`.
2. **No Pod runs as an impersonated applier, and no token is issued for one.**
   `deploy/admission/gitops-appliers.yaml` ships `sandbox-gitops-appliers-only-impersonated`,
   bound with `Deny`, cluster-wide. For each ServiceAccount in its list it refuses creating a Pod
   that runs as it, any `create` on `serviceaccounts/token` for it, and a token Secret for it,
   from every requester. No exception is needed for Flux: it only impersonates an applier. A
   ServiceAccount named for Flux's workload identity must be another one, not an applier.
3. **The list is derived from the appliers, less the reconcilers.** `make admission-manifest`
   renders the list from `ADMISSION_GITOPS_USERS` and `ADMISSION_CEILINGS_USERS`: every
   `system:serviceaccount:<ns>:<name>` among them, less those in `ADMISSION_GITOPS_CONTROLLERS`, the
   identities that are a reconciler's own and run as its Pod. Its default names Flux's
   `kustomize-controller` and Argo CD's `argocd-application-controller`, so the one-identity
   default renders an empty list and the shipped file, and the release asset, guard nothing until
   distinct appliers are named. Signed delivery's two appliers are guarded with no further input.
4. **The custody check takes notaio's token as the kubelet does.** `dev/openbao/check.sh` finds a
   running notaio Pod and requests the token impersonating that Pod's node, bound to that Pod: the
   one request the policy admits, under the Node authorizer and NodeRestriction like the kubelet's.
   Reading the projected token with `kubectl exec` is not possible (the image is distroless, with
   no shell or `cat`), an ephemeral container is refused by ADR-0041, and reading the kubelet's
   directory on the node depends on the distribution. Impersonating a node is a cluster-admin-level
   permission, and the token is bound to the replica, so it stops working when that Pod goes. Where
   no notaio Pod runs (OpenBao checked before notaio is installed), it falls back to the
   TokenRequest API and says so if the policy refuses it. Where the policy is installed, the check
   also proves an administrator's own TokenRequest for notaio is refused.
5. **They ship with the release.** `notaio-<version>-admission.yaml` is the three files:
   `gitops-only.yaml`, `notaio-service-account.yaml`, `gitops-appliers.yaml`. `scripts/check_release_manifest.py`
   requires six policies and six bindings, the token policy matching `serviceaccounts/token`
   (create) and `secrets` (create, update), and the appliers policy matching `pods`,
   `serviceaccounts/token` and `secrets` (create); `make release-manifest-test` proves an asset
   without either is refused. notaio's startup check still reads only the first two (ADR-0040).
6. **The e2e suite covers each rule.** `make kind-deploy` renders one policies-only and one
   ceilings-only test ServiceAccount into the applier lists. `e2e_admission` asserts that
   cluster-admin's TokenRequest and token Secret for notaio are refused, that a node's request
   bound to a running notaio Pod is admitted, that a deleted notaio Pod is replaced and becomes
   ready (the kubelet's token requests for it admitted), and that a Pod, a TokenRequest or a token
   Secret as either applier is refused while another ServiceAccount in the same namespace is not.
   `e2e_leader` deletes the leading Pod and waits for two ready replicas under the same policy.

## Consequences

- Acting as notaio now needs one of: changing Deployment `notaio`, impersonating a node
  (`impersonate` on users `system:node:*` and group `system:nodes`), a node's own credential,
  reading a replica's token on its node, or one of the other permissions ADR-0057 lists (the pod
  guard's controller identities, `nodes/proxy`, `pods/exec`, the admission policies themselves,
  OpenBao's administration). Each is a cluster-admin-level or node-level permission;
  holding `serviceaccounts/token` or `secrets` in notaio's namespace no longer is enough. The
  threat model mapping's T8.2 signing-key row carries the list.
- Acting as an applier now needs impersonating it, which is how Flux acts as it. Admission sees
  an impersonated request as the impersonated user and cannot tell it from Flux's, so
  `impersonate` on the appliers' ServiceAccounts must be Flux's alone. The `edit` and `admin`
  ClusterRoles include `impersonate` on ServiceAccounts in the namespace they are bound in: nobody
  but the reconciler may hold them in the appliers' namespace. The signed-delivery guide says so.
- A kubelet on a node whose name and groups differ from `system:node:<node>` and `system:nodes`
  (a non-standard authenticator) would be refused notaio's projected tokens: the Pod stays in
  `ContainerCreating` with a `FailedMount` event naming the policy. kind, kubeadm and k0s use the
  standard identity.
- A token Secret for notaio or an applier created before the policy is not removed by it. The
  install guide says to delete any.
- An installation that names an applier as Flux's decryption or workload identity ServiceAccount
  is refused, visibly, on its next reconcile. It names another ServiceAccount there.
- A reconciler that acts as itself, rather than impersonating, must be in
  `ADMISSION_GITOPS_CONTROLLERS`, or its own Pods are refused. The defaults cover Flux and Argo
  CD; the install guide says to add another.
- `failurePolicy: Fail` on a cluster-wide policy matching Pods: every expression guards each field
  with `has`, so no Pod outside the list can make it fail. ValidatingAdmissionPolicy runs in the
  API server, so there is no webhook to be down.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
