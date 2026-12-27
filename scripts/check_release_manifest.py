# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Check the rendered release manifests (ADR-0009, amended): the CRDs alone in their own file,
and in the other the image pinned by digest exactly once, no tag reference surviving, every kind
the install needs, and nothing scoped to a namespace the operator has to choose. The admission
policies ship in a third file (ADR-0040): the four policies and their bindings, the bindings
denying, the GitOps-only policy matching every kind in the CRDs with ExposureCeiling under its own
rule (ADR-0041), the status policy every status subresource, the three service account policies
the Pods, ReplicaSets, TokenRequests and token Secrets of notaio's namespace, and the appliers
policy the Pods, TokenRequests and token Secrets of an impersonated applier (ADR-0059). A release
without that file fails here.

    check_release_manifest.py <manifest> <crds manifest> <pinned image reference> <admission manifest>
"""

import os
import sys

import yaml

# notaio-<version>.yaml: deploy/controller and deploy/profiles. The admission policies are their own
# asset (ADR-0040), and the bundle Role is per policy namespace (deploy/policy-namespace), so
# neither is in it.
EXPECTED = {
    "Namespace": 1,
    "ServiceAccount": 1,
    "ClusterRole": 1,
    "ClusterRoleBinding": 1,
    "Role": 1,
    "RoleBinding": 1,
    "Deployment": 1,
    "PodDisruptionBudget": 1,
    "NetworkPolicy": 1,
    "SandboxProfile": 4,
}
FORBIDDEN = {
    "CustomResourceDefinition",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
}
# notaio-<version>-crds.yaml: the six CRDs (SandboxTrapCatalogue since ADR-0033) and nothing else.
EXPECTED_CRDS = {"CustomResourceDefinition": 6}
CONTROLLER_NAMESPACE = "notaio-system"
# notaio-<version>-admission.yaml: deploy/admission/gitops-only.yaml,
# deploy/admission/notaio-service-account.yaml and deploy/admission/gitops-appliers.yaml
# (ADR-0021, ADR-0040, ADR-0041, ADR-0059).
EXPECTED_ADMISSION = {"ValidatingAdmissionPolicy": 6, "ValidatingAdmissionPolicyBinding": 6}
GITOPS_ONLY = "sandbox-policy-gitops-only"
STATUS_NOTAIO_ONLY = "sandbox-status-notaio-only"
PODS_ONLY = "notaio-pods-only-from-its-deployment"
REPLICASETS_ONLY = "notaio-replicasets-only-from-its-deployment"
TOKENS_ONLY = "notaio-tokens-only-for-its-pods"
APPLIERS_ONLY = "sandbox-gitops-appliers-only-impersonated"
# The service account policies: (group, resource) to the operations each must match.
SERVICE_ACCOUNT_RULES = {
    PODS_ONLY: {("", "pods"): {"CREATE", "UPDATE"}, ("", "pods/ephemeralcontainers"): {"UPDATE"}},
    REPLICASETS_ONLY: {("apps", "replicasets"): {"CREATE", "UPDATE"}},
    TOKENS_ONLY: {("", "serviceaccounts/token"): {"CREATE"}, ("", "secrets"): {"CREATE", "UPDATE"}},
    APPLIERS_ONLY: {
        ("", "pods"): {"CREATE"},
        ("", "serviceaccounts/token"): {"CREATE"},
        ("", "secrets"): {"CREATE", "UPDATE"},
    },
}
# gitops-only.yaml's two rules, ceilings first (ADR-0041): each names its own identities.
CEILINGS_RULE = "request.resource.resource != 'exposureceilings' || request.userInfo.username in ["
POLICIES_RULE = "request.resource.resource == 'exposureceilings' || request.userInfo.username in ["
GITOPS_OPERATIONS = {"CREATE", "UPDATE", "DELETE"}
STATUS_OPERATIONS = {"UPDATE"}
DEFAULT_GITOPS_USER = "system:serviceaccount:flux-system:kustomize-controller"


def fail(msg: str) -> None:
    print(f"check_release_manifest: {msg}", file=sys.stderr)
    sys.exit(1)


def load(path: str) -> tuple[str, list[dict], dict[str, int]]:
    text = open(path, encoding="utf-8").read()
    docs = [d for d in yaml.safe_load_all(text) if d]
    kinds: dict[str, int] = {}
    for d in docs:
        kinds[d["kind"]] = kinds.get(d["kind"], 0) + 1
    return text, docs, kinds


def main() -> None:
    if len(sys.argv) != 5:
        fail("usage: check_release_manifest.py <manifest> <crds manifest> <pinned image> <admission manifest>")
    path, crds_path, pinned, admission_path = sys.argv[1:5]

    _, crd_docs, crd_kinds = load(crds_path)
    if crd_kinds != EXPECTED_CRDS:
        fail(f"the CRDs manifest must hold exactly {EXPECTED_CRDS}, found {crd_kinds}")
    check_admission(admission_path, crd_docs)

    text, docs, kinds = load(path)
    for kind, n in EXPECTED.items():
        if kinds.get(kind, 0) != n:
            fail(f"expected {n} {kind}, found {kinds.get(kind, 0)}")
    for kind in FORBIDDEN & kinds.keys():
        fail(f"{kind} must not be in the install manifest")
    for d in docs:
        ns = d.get("metadata", {}).get("namespace")
        if d["kind"] in ("Role", "RoleBinding") and ns != CONTROLLER_NAMESPACE:
            fail(f"{d['kind']} {d['metadata']['name']} is scoped to {ns!r}, a namespace the operator chooses")
    images = [
        c["image"]
        for d in docs
        if d["kind"] == "Deployment"
        for c in d["spec"]["template"]["spec"]["containers"]
    ]
    if images != [pinned]:
        fail(f"expected the image pinned to {pinned}, found {images}")
    if text.count("ghcr.io/firestoned/notaio") != 1:
        fail("the image is named more than once, or a tag reference survived")


def matched(policy: dict, group: str) -> dict[str, set[str]]:
    """Resource name to the operations the policy's rules match it on, for `group`."""
    out: dict[str, set[str]] = {}
    for rule in policy["spec"]["matchConstraints"]["resourceRules"]:
        if group not in rule.get("apiGroups", []) or rule.get("resourceNames"):
            continue
        for resource in rule.get("resources", []):
            out.setdefault(resource, set()).update(rule.get("operations", []))
    return out


def check_admission(path: str, crd_docs: list[dict]) -> None:
    if not os.path.isfile(path):
        fail(f"the admission policies are missing: no {path} (ADR-0040)")
    text, docs, kinds = load(path)
    if kinds != EXPECTED_ADMISSION:
        fail(f"the admission manifest must hold exactly {EXPECTED_ADMISSION}, found {kinds}")
    policies = {d["metadata"]["name"]: d for d in docs if d["kind"] == "ValidatingAdmissionPolicy"}
    bindings = {d["metadata"]["name"]: d for d in docs if d["kind"] == "ValidatingAdmissionPolicyBinding"}
    for name in (GITOPS_ONLY, STATUS_NOTAIO_ONLY, PODS_ONLY, REPLICASETS_ONLY, TOKENS_ONLY, APPLIERS_ONLY):
        if name not in policies or name not in bindings:
            fail(f"the admission manifest must hold the policy and the binding {name}")
        spec = bindings[name]["spec"]
        if spec.get("policyName") != name or "Deny" not in spec.get("validationActions", []):
            fail(f"binding {name} must bind {name} with validationActions Deny")
    if DEFAULT_GITOPS_USER not in text:
        fail(f"the released admission policy must admit the default identity {DEFAULT_GITOPS_USER}")
    rules = [v.get("expression", "") for v in policies[GITOPS_ONLY]["spec"].get("validations", [])]
    if len(rules) != 2 or not rules[0].startswith(CEILINGS_RULE) or not rules[1].startswith(POLICIES_RULE):
        fail(f"{GITOPS_ONLY} must hold the ceilings rule and then the policies rule, each with its own identities")
    for name, wanted in SERVICE_ACCOUNT_RULES.items():
        for (grp, resource), operations in wanted.items():
            if not operations <= matched(policies[name], grp).get(resource, set()):
                fail(f"{name} does not match {sorted(operations)} of {resource}")

    group = crd_docs[0]["spec"]["group"]
    plurals = {c["spec"]["names"]["plural"] for c in crd_docs}
    with_status = {
        f'{c["spec"]["names"]["plural"]}/status'
        for c in crd_docs
        if any("status" in (v.get("subresources") or {}) for v in c["spec"]["versions"])
    }
    for name, resources, operations in (
        (GITOPS_ONLY, plurals, GITOPS_OPERATIONS),
        (STATUS_NOTAIO_ONLY, with_status, STATUS_OPERATIONS),
    ):
        got = matched(policies[name], group)
        for resource in sorted(resources):
            if not operations <= got.get(resource, set()):
                fail(f"{name} does not match {sorted(operations)} of {resource}, a kind in the CRDs")


if __name__ == "__main__":
    main()
