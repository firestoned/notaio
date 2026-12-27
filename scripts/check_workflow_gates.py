# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Check that nothing in the Build workflow publishes before its gates (ADR-0046).

    check_workflow_gates.py <workflow.yaml>

Three rules, each over the `needs:` graph taken transitively:

    gated     a job that can write anywhere (a `write` permission: packages, contents, id-token,
              attestations) needs every job in GATES, so nothing is pushed, signed or attested
              from a commit that failed lint, tests, the audit or cargo-deny
    scanned   a job that signs the image, tags it for people to pull, or creates a release needs
              SCAN, so no tag and no signature ever names an image the scan refused
    no early  a job that does not need SCAN sets no `latest` or semver image tag, and runs no
    tags      `cosign sign` on the image

Prints each problem and exits 1, or prints a summary and exits 0.
"""

import sys

import yaml

# The jobs every publishing job must need. verify-commits is an ancestor of the others, and is
# listed so a change that drops it from them still fails here.
GATES = ("verify-commits", "lint", "test", "security", "cargo-deny")
SCAN = "scan"

# What marks a job as one that signs, tags or releases: a substring of a `run:`, or the start of a
# `uses:`.
FINAL_RUN_MARKERS = ("make image-sign", "make image-tag", "cosign sign --", "cosign sign \"")
FINAL_USES_MARKERS = ("softprops/action-gh-release",)
# Image tags people pull; a metadata-action `tags:` input naming one is a final step.
PULLED_TAG_MARKERS = ("value=latest", "type=semver")


def needs_of(job: dict) -> list[str]:
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def ancestors(jobs: dict, name: str) -> set[str]:
    """Every job `name` needs, directly or through another job."""
    seen: set[str] = set()
    stack = list(needs_of(jobs.get(name) or {}))
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(needs_of(jobs.get(n) or {}))
    return seen


def writes(job: dict) -> bool:
    perms = job.get("permissions") or {}
    if isinstance(perms, str):
        return perms == "write-all"
    return any(v == "write" and k != "security-events" for k, v in perms.items())


def steps_of(job: dict) -> list[dict]:
    return [s for s in job.get("steps") or [] if isinstance(s, dict)]


def is_final(job: dict) -> bool:
    """Signs the image, moves a pulled tag, or creates a release."""
    perms = job.get("permissions") or {}
    if isinstance(perms, dict) and perms.get("contents") == "write":
        return True
    for step in steps_of(job):
        run = str(step.get("run") or "")
        if any(m in run for m in FINAL_RUN_MARKERS):
            return True
        if str(step.get("uses") or "").startswith(FINAL_USES_MARKERS):
            return True
    return False


def early_tags(job: dict) -> list[str]:
    """Steps that set a pulled tag or sign the image, for a job that does not need the scan."""
    out = []
    for step in steps_of(job):
        name = step.get("name") or step.get("uses") or step.get("run") or "?"
        tags = str((step.get("with") or {}).get("tags") or "")
        if any(m in tags for m in PULLED_TAG_MARKERS):
            out.append(f"step '{name}' sets a pulled image tag")
        run = str(step.get("run") or "")
        if any(m in run for m in FINAL_RUN_MARKERS):
            out.append(f"step '{name}' signs or tags the image")
    return out


def check(workflow: dict) -> list[str]:
    jobs = workflow.get("jobs") or {}
    problems = []
    for gate in (*GATES, SCAN):
        if gate not in jobs:
            problems.append(f"no job named {gate}: the checker cannot tell what gates publishing")
    if problems:
        return problems
    for name, job in sorted(jobs.items()):
        if name in GATES:
            continue
        up = ancestors(jobs, name)
        if writes(job):
            missing = [g for g in GATES if g not in up]
            if missing:
                problems.append(f"{name}: can write but does not need {', '.join(missing)}")
        final = is_final(job)
        if final and SCAN not in up:
            problems.append(f"{name}: signs, tags or releases but does not need {SCAN}")
        if name != SCAN and SCAN not in up:
            problems += [f"{name}: {p} before {SCAN}" for p in early_tags(job)]
    return problems


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    problems = check(workflow)
    for p in problems:
        print(f"workflow-gates: {p}")
    if problems:
        return 1
    jobs = workflow.get("jobs") or {}
    gated = sorted(n for n, j in jobs.items() if writes(j))
    final = sorted(n for n, j in jobs.items() if is_final(j))
    print(f"workflow-gates: {len(gated)} publishing jobs need {', '.join(GATES)}; "
          f"{', '.join(final)} also need {SCAN}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
