# Security

--8<-- "snippets/status-consumers.md"

notaio sits on the trust path of every AgentSandbox VM: mediatore and mediatore-guest enforce what
its bundles say. Its security posture is therefore part of the platform's, and it is defined by the
**AgentSandbox Threat Model and Security Roadmap**, not by this repository.
[Threat Model Mapping](threat-model-mapping.md) states which items notaio implements, which it
supports for another component to enforce, and which it does not cover.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately through
[GitHub private vulnerability reporting](https://github.com/firestoned/notaio/security/advisories/new).
The full policy, including response times and scope, is in
[SECURITY.md](https://github.com/firestoned/notaio/blob/main/SECURITY.md).

## The guarantees, and what checks them

| Guarantee | Enforced by | Checked by |
| --- | --- | --- |
| No unsigned bundle is ever published | the controller has no unsigned publish path; with no key it reports `Ready=False, NoSigner` | unit tests; `e2e_bundle` verifies every published bundle |
| A consumer refuses a forged, expired or downgraded bundle (T5.4) | `verify_bundle`, failing closed on every check | `sandboxpolicy-bundle` tests; `e2e_bundle` (wrong key, version floor) |
| The controller cannot create, edit or delete a policy object (T8.2) | `deploy/controller/10-rbac.yaml`: read plus status writes, `create`/`patch` on Events, and its own Lease in its own namespace | `e2e_rbac`, through SubjectAccessReview against the deployed role |
| No direct edits, only reviewed GitOps changes (T8.2, S6) | `deploy/admission/gitops-only.yaml` | `e2e_admission`: denied for cluster-admin, admitted for the GitOps identity |
| A ceiling only from the identity that applies the ceilings, the other kinds only from the one that applies the policies (T8.2) | `deploy/admission/gitops-only.yaml`, two rules, two identity lists | `e2e_admission`: a ceiling from the policies' identity denied, from the ceilings' admitted |
| notaio's ServiceAccount, its signing credential, runs only in notaio's Deployment (T8.2) | `deploy/admission/notaio-service-account.yaml` | `e2e_admission`: a Pod or ReplicaSet as notaio from cluster-admin denied, a running notaio Pod's image unchangeable, a deleted one replaced |
| A token for notaio's ServiceAccount goes only to its Pods' kubelets, never as a token Secret (T8.2) | `deploy/admission/notaio-service-account.yaml` | `e2e_admission`: cluster-admin's TokenRequest and token Secret for notaio denied, a node's request bound to a running notaio Pod issued, a replaced Pod ready |
| An applier the reconciler impersonates runs no Pod and is issued no token (T8.2) | `deploy/admission/gitops-appliers.yaml` | `e2e_admission`: a Pod, a TokenRequest and a token Secret as either test applier denied, another ServiceAccount admitted |
| With signed delivery, a ceiling reaches the cluster only with Security's signature (T8.2) | Flux `OCIRepository` verification of two signed artifacts, outside notaio | shown on a test cluster: a ceiling signed only by CI, and an unsigned policy, refused ([the guide](../guides/deliver-signed-policies.md#check-it)) |
| The controller reads no Secrets through the API, and writes bundles only where allowed | per-namespace Role, no Secret verbs | `e2e_rbac` |
| Known vulnerabilities in the image are found, fixed or accounted for | Grype on every published image, failing on fixable High and Critical; VEX statements in `.vex/` only with evidence about the binary | `make vex-evidence` on every pull request, for both architectures; findings in Code Scanning |
| No inbound connection that can influence signing; egress to DNS, the API server and OpenBao only | `deploy/controller/30-networkpolicy.yaml`: ingress only to the health and metrics port, from the monitoring namespace; the listener serves three fixed `GET` paths and reads no body | applied in every e2e run; `crates/notaio/src/http_tests.rs` |
| A bundle the evaluator should never have produced is not signed | the fail-open guard (`crates/notaio/src/guard.rs`), counted in `notaio_fail_open_total`, which must be 0 | unit tests; `e2e_install` reads the deployed counters |
| Toxic combinations, wildcard audiences, multi-step grants are refused | lint rules L001 to L013 | `sandboxpolicy-core` tests |
| Every approval on a grant or a ceiling cites a link to its review, under the allowed prefixes when set | lint rule L048, and L016 for the ceiling's Security approval | `sandboxpolicy-core` tests; `notaio` CLI tests |
| Every endpoint is an exact name, reachable one way only, and no direct-IP egress | lint rules L007, L017, L018 | `sandboxpolicy-core` tests |
| Every consumer refuses what notaio's verifier refuses | the conformance vectors (`crates/sandboxpolicy-bundle/conformance/`) | `tests/conformance.rs` runs each through `accept`; `make conformance-check` in CI |
| No policy publishes past its approved exposure, and none publishes without one | ExposureCeiling and lint rules L014 to L016, checked by `notaio lint` and by the controller | `sandboxpolicy-core` tests; `e2e_bundle` (no ceiling, no bundle) |

## Supply chain

- Every GitHub Action is pinned by commit SHA; container images by digest.
- `cargo-deny` (licences, advisories, sources) and `cargo-audit` on every change.
- CodeQL (Rust, Python, Actions) and Semgrep on every pull request and push.
- OpenSSF Scorecard, weekly and on every push to `main`.
- Dependabot with a 7 day cooldown; updates merge only after the e2e passes.
- Every commit is signed and verified in CI.

- Every published image, `ghcr.io/firestoned/notaio`, is built by this repository's CI for
  amd64 and arm64, Cosign-signed by digest (keyless), and carries a CycloneDX SBOM and build
  provenance. A release attaches its install
  manifest with the image pinned to that digest, signed the same way. How to check it yourself:
  the developer guide's "Verifying a release".

## Known gaps

The default deployment signs with non-exportable OpenBao transit keys, one Ed25519 and one
ML-DSA-65: notaio may ask for
signatures and can never take either key. Whether anyone else can take them depends on how
OpenBao is sealed and where its storage lives: see the custody section of the
[OpenBao signer guide](../guides/openbao-signer.md#custody-who-can-take-the-keys). The test
OpenBao in `dev/openbao` does not keep them from a cluster administrator.

Who can have a bundle signed, as opposed to taking the keys, is whoever can act as notaio's
ServiceAccount. Creating a Pod or a token in notaio's namespace is not enough. These are: changing
Deployment `notaio`; impersonating a node that runs a replica, or the ReplicaSet or Deployment
controllers; reading a running replica's token (root on its node, the
kubelet API through `nodes/proxy`, or `pods/exec` into it); changing or removing the admission
policies; or administering notaio's OpenBao role. `cluster-admin` holds all of them, and so does
any identity bound to it, a GitOps reconciler of the platform's configuration included. Grant them
to no one else. Every signature notaio asks for is logged, so one it did not ask for shows in
OpenBao's audit log ([Observe notaio](../guides/observability.md#the-signing-record)).

In the same way, GitOps-only admission proves which identity made a change, not where the change
came from: anyone who can act as the GitOps identity (impersonation, root on its node, and a token
for its ServiceAccount or a Pod as it unless the appliers policy lists it) is admitted like it. Signed delivery's verification
is what ties an object to a signature, and the API server's audit log shows who acted as the
identity ([Observe notaio](../guides/observability.md#who-wrote-a-policy-object-and-who-reached-notaios-identity)).

The
development seed, which anyone who can read its Secret could use, survives only as an opt-in
patch for local experiments (`deploy/signer/development-patch.yaml`). The other open items
are listed under "Known gaps in v0" in the [Architecture](../architecture.md#known-gaps-in-v0).
