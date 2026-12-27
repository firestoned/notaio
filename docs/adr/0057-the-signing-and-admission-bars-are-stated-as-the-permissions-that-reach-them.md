# ADR-0057: The signing and admission bars are stated as the permissions that reach them

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-27 by [ADR-0059](0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md)
  (decisions 1, 2 and 4: a token request no longer reaches notaio, nor a token request or a Pod a
  listed applier; `impersonate` on a node that runs a replica takes the token request's place)
- **Amends:** [ADR-0004](0004-signing-key-custody.md) Consequences (the accepted risk names the
  permissions, not a role); [ADR-0015](0015-signed-policy-delivery.md) Consequences (what admission
  proves about a delivered object)
- **Related:** [ADR-0040](0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md)
  (every signature logged); [ADR-0041](0041-each-delivery-identity-admitted-for-its-own-kinds-and-notaios-identity-only-from-its-deployment.md)
  (the pod guard and the split identities); [ADR-0052](0052-openbao-custody-keeps-no-standing-root-token.md)
  (what the seal gives); threat model T8.2, scenario S6

Implemented with this ADR: `docs/threat-model-mapping.md` (the T8.2 signing key row, the T8.2
silent edit row), `SECURITY.md`, `docs/src/security/index.md`, `docs/src/guides/openbao-signer.md`,
`docs/src/guides/deliver-signed-policies.md`, the header of `deploy/admission/gitops-only.yaml`.
No code changes. The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

Two of notaio's claims rest on an identity, and both were stated by role rather than by what
reaches the identity.

**Who can have a bundle signed.** notaio's ServiceAccount logs in to OpenBao and its role may
request a signature over any payload with both keys (ADR-0004). ADR-0004 named the accepted risk
"a cluster administrator who can act as notaio's ServiceAccount (mint its token, or run a pod as
it)". ADR-0041 then closed the pod path: a Pod or ReplicaSet as notaio is admitted only from
Deployment `notaio` through its two controllers, and a running notaio Pod's spec cannot change. The
threat model mapping was updated with ADR-0041, but ADR-0004, `SECURITY.md` and the security page
still read as though only a cluster administrator could, and as though running a pod as notaio
were one of the ways. "Cluster administrator" is also too narrow a word for whoever holds the
permissions that remain: a GitOps applier of the platform's configuration is commonly bound to
`cluster-admin`, and root on a node is not a Kubernetes role at all.

**What GitOps-only admission proves.** `sandbox-policy-gitops-only` admits a change to the six
kinds by `request.userInfo.username` alone (ADR-0041 split it into a ceilings rule and a policies
rule). A ValidatingAdmissionPolicy sees the request's user and the object, never the artifact the
object came from, its signature, or its digest. Signed delivery (ADR-0015) makes Flux verify an
artifact before it applies it, which constrains what Flux applies, not what the identity Flux
applies as may be used for. Anyone who can act as an admitted identity is admitted exactly like
Flux. The objects Flux applies carry `kustomize.toolkit.fluxcd.io/*` labels, but the same identity
can write them, and Flux prunes from its Kustomization's inventory, not from labels, so a label
neither proves nor disproves where an object came from.

## Decision

1. **The signing bar is the list of permissions that reach notaio's ServiceAccount, in every
   document that states it.** With the release's admission manifest installed, a signature over an
   arbitrary payload needs one of:
   - a change to Deployment `notaio` in notaio's namespace (`update` or `patch` on
     `deployments`, or whatever applies `deploy/controller/`): the pod guard admits whatever spec
     the Deployment carries;
   - `create` on `serviceaccounts/token` for `notaio` in its namespace (the TokenRequest API),
     which no admission policy here refuses: `dev/openbao/check.sh` uses it by design
     (ADR-0041 decision 7). *Amended 2026-12-27 (ADR-0059):* refused, except from a node for a
     replica it runs, so this item is now `impersonate` on that node (users `system:node:*` and
     group `system:nodes`), which is what `dev/openbao/check.sh` uses;
   - `impersonate` on the identities the pod guard admits (the ReplicaSet and Deployment
     controllers' ServiceAccounts in `kube-system`, or `system:kube-controller-manager`);
   - a running replica's projected token: root on a node that runs one, the kubelet API
     (`nodes/proxy`), or `pods/exec` into a replica, which admission does not match (the shipped
     image has no shell, but `exec` is still the permission to withhold);
   - a change to or removal of the admission policies or their bindings (cluster-scoped
     `validatingadmissionpolicies` and `validatingadmissionpolicybindings`);
   - a change to notaio's OpenBao role or policy, which is OpenBao's administration, not the
     cluster's.

   Creating a Pod, a ReplicaSet or an ephemeral container in notaio's namespace is not on the list.
   Every item is held by `cluster-admin`, and so by every identity bound to it, GitOps appliers
   included. Taking the keys away, as opposed to requesting signatures, further needs the seal and
   storage within reach (ADR-0052).
2. **The admission bar is stated the same way.** GitOps-only admission proves which identity
   applied a change, not what was applied or where it came from. A change is admitted from anyone
   who can act as an admitted identity: `impersonate` on it (Flux's kustomize-controller itself
   impersonates a Kustomization's `serviceAccountName`), `create` on `serviceaccounts/token` for
   it, a Pod that runs as it in its namespace, root on a node where it runs, or a change to the
   admission policy. Provenance is the delivery's: Flux's verification of a signed artifact
   (ADR-0015) is the only check that ties an applied object to a signature, and it holds for what
   Flux applies. The guides and the mapping say so, and the signed-delivery guide lists the
   permissions to keep from everyone but the platform's administrators for each applier identity.
   *Amended 2026-12-27 (ADR-0059):* the token and the Pod are refused for each applier
   `deploy/admission/gitops-appliers.yaml` lists.
3. **notaio adds no label or provenance signal.** A metric or Event over objects without Flux's
   labels would be read as provenance it is not: the labels are written by the identity admission
   admits. The evidence that does separate an applier from someone acting as it is in the API
   server's audit log, which records the authenticated user and, under impersonation, the
   impersonated one, for every write; notaio's signing log (ADR-0040) ties each signature to the
   object's uid and content digest, so the two can be joined. The observability guide's audit
   section names the writes to record. Neither is enforced by notaio.
4. **No new enforcement here.** What remains on the two lists is RBAC, node custody and the
   delivery's configuration. A guard that refused TokenRequest for `notaio` would need another
   way for the custody check to prove notaio's OpenBao role, and a guard for the appliers'
   ServiceAccounts depends on how each Flux installation acts as them; neither is decided here. *Amended 2026-12-27:* ADR-0059 decides both.

## Consequences

- Every document that states who can have a bundle signed, or what admission proves, names the
  same permissions. A reader auditing an installation checks RBAC for those verbs, not for a
  role name.
- The accepted risk does not change in substance: ADR-0041 already narrowed it, and the signing
  log (ADR-0040) already makes a signature notaio did not ask for detectable when OpenBao's audit
  records the input. This ADR corrects the wording that overstated the bar.
- An unlabelled policy object is not reported. An operator who wants that signal has it from the
  audit log, where it means something.
- Revisit when a TokenRequest guard for notaio can keep the custody check working, or when Flux
  documents a way to act as an applier ServiceAccount that a guard can bound. *Both met
  2026-12-27 by ADR-0059.*
