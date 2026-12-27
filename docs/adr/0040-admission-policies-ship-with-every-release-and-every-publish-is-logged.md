# ADR-0040: Admission policies ship with every release and their absence is reported; every publish is logged

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-26 (decision 1, by ADR-0041: the asset holds `gitops-only.yaml` and
  `notaio-service-account.yaml`, and names the ceilings' identity, the policies' identity and
  notaio's namespace as parameters)
- **Amends:** [ADR-0010](0010-health-metrics-and-events.md) decision 6 (the ClusterRole gains a
  named `get` on two admission objects) and decision 4 (one more gauge);
  [ADR-0021](0021-status-written-only-by-notaio.md) decision 3 (the manifest is a release asset,
  and every kind e2e suite runs under it); [ADR-0009](0009-release-and-supply-chain.md) (a third
  signed release manifest)
- **Related:** [ADR-0004](0004-signing-key-custody.md) (the OpenBao transit key whose audit log the
  record is matched against); [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md)
  (both halves sign the same bytes); [ADR-0033](0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md)
  (the sixth kind); threat model T8.2, scenario S6

## Context

Two controls protect what notaio reads, and neither was visible from notaio.

**The admission policies.** `deploy/admission/gitops-only.yaml` holds two ValidatingAdmissionPolicies:
`sandbox-policy-gitops-only`, which admits changes to the six policy kinds from the GitOps identity
alone, and `sandbox-status-notaio-only` (ADR-0021), which admits status writes from notaio alone.
The release attached the CRDs and the controller manifest, signed, but not this file: an operator
took it from the repository at the tag, edited the username and applied it, or did not. A copy
taken from an older tag does not match a kind added since. notaio never looked, so an installation without the policies, or with a stale copy, ran exactly like one with
them. The e2e suites had the same blind spot: `make kind-e2e-admission` applied the policies for
its own run and deleted them afterwards, so every other suite ran without them.

**What was signed.** Signing goes through a non-exportable OpenBao transit key (ADR-0004), and
OpenBao's audit device records every `transit/sign` request. That record is only useful against a
list of what notaio meant to sign, and notaio kept none: a policy or audience publish logged
nothing, `error_policy` did not name the object it failed on, and the fail-open and name-taken
warnings named the object without its namespace. A signature requested with notaio's credentials
by anything other than notaio could not be told from notaio's own.

## Decision

1. **The admission policies are a release asset.** `make release-manifest` writes a third file,
   `notaio-<version>-admission.yaml`, which is `deploy/admission/gitops-only.yaml` with a header.
   `make release-manifest-sign` signs it keylessly with the other two, the checksum file lists it,
   and the install guide verifies and applies it. The GitOps identity stays a parameter: the asset
   admits Flux's `kustomize-controller`, its header says to replace the username, and
   `make admission-manifest ADMISSION_GITOPS_USERS="<username> ..."` renders the same file for one
   or more other identities (usernames checked against `[A-Za-z0-9:._@-]`, so nothing else reaches
   the CEL expression). *Amended 2026-12-26 (ADR-0041):* the asset is both files of
   `deploy/admission/`; `ADMISSION_CEILINGS_USERS` names the ceilings' identity (defaulting to
   `ADMISSION_GITOPS_USERS`) and `ADMISSION_NOTAIO_NAMESPACE` notaio's namespace.
2. **A release without it fails.** `scripts/check_release_manifest.py` (run by
   `make release-manifest-test` on every pull request) now requires the admission file, both
   policies and both bindings, each binding with `Deny`, the default identity, and that the
   GitOps-only policy matches `CREATE`, `UPDATE` and `DELETE` of every kind in the CRD manifest and
   the status policy `UPDATE` of every status subresource. The release upload job runs
   `make release-assets-check` over what it is about to publish: each of the three manifests and
   each binary, with its `.sigstore.json`, or nothing is uploaded.
3. **notaio reports whether the policies are installed.** At startup, and every five minutes
   (`admission::RECHECK_INTERVAL`), every replica reads the two policies and their bindings by
   name and judges them with a pure function (`admission::assess`): installed means the policy and
   its binding exist, the binding binds that policy, its `validationActions` include `Deny`, it
   selects no subset of namespaces or objects, the policy has no match conditions, and its rules
   match (and do not exclude) every resource and operation it must, for every object name. The
   result is `notaio_admission_installed{policy}`, 1 or 0, present at 0 from the start, and a
   warning naming each finding while it is 0. A policy notaio cannot read counts as 0.
4. **It is a report, not a gate.** notaio keeps signing when the policies are missing. They
   protect the objects notaio reads; refusing to sign would turn a missing policy into an outage
   for every consumer, and a cluster administrator who removed the binding (the break glass of
   ADR-0021, decision 5) would take signing down with it. The gauge and the warning are what an
   operator alerts on (`docs/src/guides/observability.md`).
5. **The RBAC for it is one named read.** The ClusterRole gains `get` on
   `validatingadmissionpolicies` and `validatingadmissionpolicybindings` in
   `admissionregistration.k8s.io`, restricted by `resourceNames` to the two shipped names. No
   `list` or `watch`, no write, no other admission object. It is the first cluster-scoped read
   outside the policy group; it reveals only whether two objects notaio ships exist and what they
   say. The controller still cannot create, edit or delete a policy object, and the `e2e_rbac`
   suite asserts the new read and that nothing wider came with it.
6. **Every kind suite runs under the policies.** `make kind-deploy` installs them before the
   controller starts, rendered to admit the GitOps identity and the identity the suites run as
   (`kubectl auth whoami`), so the suites can still set up their fixtures. `e2e_admission` makes
   its direct edits as a third identity, a cluster administrator by the `system:masters` group,
   and expects them refused; it now covers `SandboxTrapCatalogue` too. `e2e_install` asserts both
   gauges reach 1.
7. **Every signature is recorded.** The signer (`BundleSigner::sign`, `sign_audience`,
   `sign_trap_catalogue`) takes the object it signs for and, once both halves of the hybrid have
   returned and before the bundle is written, logs one `info` line, `bundle signed for
   publishing`, with the object's kind, namespace, name and uid, the bundle version, its
   `contentDigest`, its `notAfter`, the envelope's key ids, and `signed_sha256`: the SHA-256 of the
   DSSE pre-authentication encoding, the exact bytes both transit requests carry. Logged at the
   signer, the record cannot be forgotten by a new bundle kind, and a write that fails afterwards
   still leaves the line for a signature that was made. With `input` listed in the transit mount's
   `audit_non_hmac_request_keys` (it is the payload notaio publishes, not a secret), every
   `transit/sign` request in OpenBao's audit log has a record line with the same digest; one
   without is a signature notaio did not ask for.
8. **Every failure names its object.** A signing failure logs a warning with the subject;
   `error_policy` logs `reconcile failed, retrying` with the object's kind, namespace and name; the
   fail-open, name-taken and Event-recording lines carry the namespace; the OpenBao retry warning
   names the transit key and is logged inside a `sign` span that names the object.
   `ReconcilerFailed` from the controller stream stays at `debug`, since `error_policy` has already
   logged the same failure with its object.

## Consequences

- An installation that never applied the admission policies, or applied a copy missing a kind,
  shows it on a gauge and in the log within five minutes of startup, instead of not at all.
- The check looks for the shipped names. An installation that renamed the policies, or split the
  GitOps-only rule into per-team policies and bindings, is reported as not installed. Keeping the
  shipped names is the supported shape; the guides say so.
- The judgement is about shape, not effect: notaio does not evaluate the CEL expression, so a
  policy that admits everyone still counts as installed. The release check pins the expression's
  default identity; the expression an operator edits is theirs to review.
- The gauge is a point-in-time read every five minutes, not a watch: a binding deleted and
  restored between two checks is not seen. A watch would need `list` and `watch` on every
  admission policy in the cluster; the named `get` was preferred.
- Log volume grows by one line per signature, which happens on a change or a refresh at half the
  bundle lifetime, so a few lines per policy per hour.
- The record is only as durable as the log pipeline: notaio writes it to standard output and
  keeps nothing itself. The observability guide says to ship the JSON log somewhere kept.
- An installation that keeps its own copy of the admission policies should take the release asset
  instead, or diff its copy against it in CI.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
