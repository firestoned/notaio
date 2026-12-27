# ADR-0015: Policies delivered as signed OCI artifacts

- **Status:** Accepted
- **Date:** 2026-11-02
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-26 (decisions 3 and 6 and Consequences, by ADR-0041: the guarantee for
  ceilings stated with its preconditions, and a separate applier per artifact)
- **Amended:** 2026-12-26 (decision 5: a signature says who, not how new; ceilings carry a serial
  notaio holds to, by ADR-0043)
- **Amended:** 2026-12-27 (Consequences: admission proves the applying identity, not provenance,
  by ADR-0057; an impersonated applier gets no token and no Pod, by ADR-0059)
- **Related:** roadmap 03; ADR-0007 (the ExposureCeiling and Security's approval); ADR-0002 (the
  bundle and its signature); ADR-0009 (how notaio's own releases are signed); threat model T8.2

Implemented outside this repository, in a policy repository and its cluster: a CI job that renders
the repository into two OCI artifacts and signs them, a script for Security's signature, and two
Flux `OCIRepository` objects that verify them. The [guide](../guides/deliver-signed-policies.md)
has all three. Proven on a test cluster: a tightening reached a new bundle version through it, and
a ceiling signed only by CI, and a policy pushed with no signature at all, were refused with the
reason on the source and the cluster left as it was.

## Context

A policy repository delivered by GitOps (roadmap 01) puts on the cluster whatever its default
branch holds. Review shows on pull requests, but whether it can block a merge depends on the hosting
plan: on GitHub's free plan, branch protection is not available for private repositories, and
anyone who can push can change what is applied. notaio's own checks still hold (a policy above its
approved ceiling is never signed, ADR-0007), but the ceiling, the line Security approves, arrives by
the same path as everything else. Its approval is a field in the object, which anyone who can push
can write.

notaio signs bundles, and that signature cannot move earlier. A bundle is computed in the cluster
from the policy, its profile, the grants active at that moment and its ceiling, re-signed as grants
expire and as its lifetime runs out, and verified by every consumer, which trusts no Kubernetes API
it reads it from. A signature over what someone wrote is checked once, when it is pulled, and says
nothing about what notaio derived from it. So the question is not who signs the bundle but who
signs what reaches the cluster.

## Decision

1. **The policy repository is delivered as two OCI artifacts,** each pulled by its own Flux
   `OCIRepository` that accepts only its own signer, and applied by its own Kustomization:
   `policies` (the namespaces, notaio's bundle Role, the SandboxPolicies) and `ceilings` (the
   ExposureCeilings). CI renders each namespace with kustomize and splits it by kind, so the
   repository's layout does not change.
2. **CI signs both, keyless, from the default branch, after `notaio lint`.** For `policies` that is
   the signature Flux requires, matched on the workflow's OIDC issuer and subject. It proves "built
   from the default branch after lint", not "reviewed"; that is enough because a policy can never
   exceed its ceiling.
3. **Security signs `ceilings` by hand, with a key only Security holds, and Flux requires that
   signature.** CI's signature on `ceilings` is provenance: Security's script refuses a digest CI
   did not sign, shows the content and the commit, and signs by digest. An `OCIRepository`
   verifies one method, a key or a keyless identity, so Flux enforces Security's and the script
   enforces CI's. A push credential, or a compromised workflow, can therefore produce a valid
   `policies` artifact but never a valid `ceilings` artifact.

   *Amended 2026-12-26 (ADR-0041).* That is a statement about artifacts. What notaio reads is the
   ExposureCeiling objects in the cluster, so Security's signature bounds them only when all of
   these hold:

   1. **Each artifact has its own applier.** The `ceilings` Kustomization runs as a ServiceAccount
      of its own (`spec.serviceAccountName`), the `policies` one as another, and the admission
      policy admits ExposureCeiling from the ceilings' identity alone and the other kinds from the
      policies' identity alone (`make admission-manifest ADMISSION_GITOPS_USERS=...
      ADMISSION_CEILINGS_USERS=...`). Nothing else names the ceilings' ServiceAccount.
   2. **The policies' applier is bounded.** Its RBAC writes the policy kinds other than
      ExposureCeiling, the policy namespaces and notaio's bundle Role and RoleBinding, and nothing
      else: no workloads, no Flux objects, no RBAC beyond what it holds. CI fails when the rendered
      `policies` artifact holds a kind outside that list.
   3. **The verification is not changeable from the authors' path.** The `ceilings` source, its
      `verify` block, the Secret that holds Security's public key, and the Kustomization that
      applies it are changed only through Security's review: an admission policy refuses a
      `ceilings` source without `verify.provider: cosign` and Security's Secret, and whatever
      applies Flux's own configuration (often a git source) is protected like the ceilings key.
   4. **notaio's ServiceAccount runs only in notaio's Deployment** (ADR-0041, decision 3), so a
      workload placed in its namespace cannot request signatures with its credential.

   Where one of these does not hold, the policy authors' path can still change a ceiling, and
   whoever can push is bounded by notaio's lint and the ceiling as applied, not by Security's
   signature.
4. **Security's signature has no transparency log entry.** A keyless signature names its signer in
   a public log: for a person, their email beside the digest of an artifact from a private
   repository. A key, signed with a Cosign signing config that names no service, publishes
   nothing. CI's keyless signatures are in the public log; they name the repository and its
   workflow, not the content.
5. **Signatures are over digests; Flux follows a tag and verifies the digest it resolves to.** A
   tag moved to an unsigned or wrongly signed digest is refused and the last verified content stays
   applied. `ceilings` is pushed only when its content changes, so Security signs only when there
   is something new to approve.

   *Amended 2026-12-26 by [ADR-0043](0043-a-ceiling-serial-never-goes-backwards.md):* a tag moved
   to an **older, validly signed** digest is applied: the signature says who signed, not that
   nothing newer exists. Each ceiling therefore carries a serial, raised on every change and
   checked by the policy repository's CI and Security's script, and notaio refuses a ceiling below
   the serial it recorded for the policy. The `policies` artifact has no serial; a rollback of it
   stays inside the current ceilings. The registry settings that make a rollback harder (package
   write limited to the publishing workflow, immutable content tags, an alert when `latest` moves
   without a publish run) are the policy repository owner's, listed in the guide.
6. **GitOps-only admission stays** (`deploy/admission/gitops-only.yaml`): it is what stops an edit
   made after Flux applied. notaio's bundle signature stays, unchanged. *Amended 2026-12-26
   (ADR-0041):* it names the ceilings' applier and the policies' applier separately.
7. **Git delivery stays the documented simple path.** Signed delivery is the recommended one when
   the policy repository's hosting cannot enforce review, or when the ceilings need a signer of
   their own.

## Consequences

- A ceiling reaches the cluster only with Security's signature, whoever can push, under the four
  preconditions of decision 3 (amended 2026-12-26). This closes the hosting-plan review gap where
  it matters; for policies it is bounded by the ceilings, as before.
- **Accepted risk:** a `policies` artifact signed by CI proves a build, not a review. Anyone who can
  push to the default branch, or who compromises the workflow, can ship a policy, though never one
  above its Security-signed ceiling while decision 3's preconditions hold. *Revisit when* push access is wider than Security, or a policy
  can do harm inside its ceiling that review should have caught: then Security signs `policies`
  too, or the hosting enforces review (a protected environment with required reviewers can then
  gate CI's own signature).
- *Added 2026-12-27 by [ADR-0057](0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md):* the signature binds what Flux applies. Admission
  sees only the identity that applied an object, so anyone who can act as an applier identity
  (`impersonate` on it, `serviceaccounts/token` for it, a Pod as it, root on its node, or a change
  to the admission policy) is admitted without a signature. Keeping those permissions for each
  applier to the platform's administrators is part of decision 3's preconditions; the API
  server's audit log, not notaio, shows who acted as the applier. *Amended 2026-12-27 by
  [ADR-0059](0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md):*
  the token and the Pod are refused for each applier `deploy/admission/gitops-appliers.yaml` lists.
- Security keeps a signing key: lost, nothing new ships until a new key is trusted; leaked, whoever
  holds it can sign ceilings. Its public key is in the policy repository and, as a Secret, in the
  cluster; a new key is a reviewed change to both.
- The registry joins the delivery path. If it is down, Flux keeps the last applied artifacts and
  nothing new ships. Flux pulls with a read-only token, which replaces a git deploy key only if
  nothing else is delivered from git.
- Two Cosign 3 details the procedure depends on: Cosign reads a `COSIGN_KEY` environment variable
  as `--key` on every command, which breaks a keyless check run in the same shell; and signing
  with no transparency log uses a signing config that names no service, the replacement for the
  deprecated `--tlog-upload=false`. Verifying such a signature always warns that the log was
  skipped, which here is the design.
- **CALM step deferred:** notaio has no CALM model yet.
