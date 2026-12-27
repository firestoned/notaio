# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Decide whether a Dependabot pull request may merge itself (dependabot-auto-merge.yaml).

    dependabot_classify.py

Reads the fetch-metadata outputs and the review from the environment (UPDATE_TYPE, NEW_VERSION,
DIRECTORY, REVIEW_STATE, REVIEWER, REVIEWER_PERMISSION, UPDATED_DEPENDENCIES_JSON) and writes
`auto-merge` and `hold-reason` to $GITHUB_OUTPUT, or to stdout when it is unset.

Some updates are held whatever their semver says (ADR-0046): one that touches a crate the
signatures, digests, randomness or TLS rest on (SENSITIVE_CRATES), and a 0.x minor (or 0.0.x
patch) update, which Cargo treats as breaking although Dependabot calls it minor. A grouped pull
request is held when any one of its dependencies is. UPDATED_DEPENDENCIES_JSON is
fetch-metadata's per-dependency list; when it is missing or unreadable, NEW_VERSION is all
there is to go on.

An approval releases a held update only when the reviewer can write to the repository. A
pull_request_review event fires for a review from any GitHub account, so on a public repository
the approval alone says nothing about who reviewed. REVIEWER_PERMISSION is the reviewer's
permission as the collaborators API reports it; an empty value (no review, or a lookup that
failed) never counts as a writer.
"""

import json
import os
import sys

# Permissions the collaborators API reports that include pushing to the repository.
WRITER_PERMISSIONS = frozenset({"admin", "maintain", "write"})

MAJOR = "version-update:semver-major"
MINOR = "version-update:semver-minor"
PATCH = "version-update:semver-patch"

# Crates the bundle signatures (Ed25519 + ML-DSA-65), digests, key generation and TLS rest on.
# An update to one is read by a maintainer before it merges, whatever its semver says: hybrid
# signing limits what one bad release can do, it does not make one welcome.
SENSITIVE_CRATES = frozenset({
    "ml-dsa", "module-lattice", "hybrid-array",
    "ed25519", "ed25519-dalek", "curve25519-dalek", "curve25519-dalek-derive", "signature",
    "sha2", "sha3", "keccak", "digest", "block-buffer", "crypto-common", "subtle",
    "rand_core", "getrandom",
    "ring", "openssl", "openssl-sys", "native-tls",
})
# Families held by prefix: rustls and its verifiers, and the aws-lc provider.
SENSITIVE_PREFIXES = ("rustls", "tokio-rustls", "hyper-rustls", "aws-lc")
POETRY_DIRECTORY = "/.github/requirements"

MAJOR_REASON = "this is a **major** version update"
POETRY_REASON = (
    "it changes the hash-locked Poetry, which e2e never installs: check the "
    "**Build Documentation** job, and that the lock still targets Python 3.11"
)
SENSITIVE_REASON = "it updates {names}, which signing, digests or TLS rest on"
PRE_1_0_REASON = "it is a breaking 0.x update of {names}, which Dependabot reports as {kind}"
OUTSIDER_REASON = (
    "the approval came from {reviewer}, who cannot write to this repository, so it does not "
    "release the hold"
)


def is_writer(permission):
    """True only for a permission that includes pushing; empty or unknown is not a writer."""
    return permission in WRITER_PERMISSIONS


def is_sensitive(name):
    return name in SENSITIVE_CRATES or name.startswith(SENSITIVE_PREFIXES)


def version_parts(version):
    """(major, minor) of a version string, or None when it is not one (a SHA, empty)."""
    parts = str(version or "").lstrip("v").split(".")
    if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    return int(parts[0]), int(parts[1])


def is_breaking_pre_1_0(update_type, version):
    """A 0.x minor, or a 0.0.x patch: breaking under Cargo's semver, minor or patch to Dependabot."""
    parts = version_parts(version)
    if parts is None or parts[0] != 0:
        return False
    if update_type == MINOR:
        return True
    return update_type == PATCH and parts[1] == 0


def held_reason(dependencies, update_type="", new_version=""):
    """Why these dependencies are held whatever their semver says, or "" when they are not.

    `dependencies` is fetch-metadata's updated-dependencies list (dicts with dependencyName,
    updateType, prevVersion, newVersion). The previous version decides whether an update is
    pre-1.0; with no list, `update_type` and `new_version` stand in.
    """
    deps = dependencies or []
    sensitive = sorted({d.get("dependencyName", "") for d in deps if is_sensitive(d.get("dependencyName", ""))})
    if sensitive:
        return SENSITIVE_REASON.format(names=", ".join(f"`{n}`" for n in sensitive))
    breaking = sorted({
        d.get("dependencyName", "")
        for d in deps
        if is_breaking_pre_1_0(d.get("updateType", ""), d.get("prevVersion") or d.get("newVersion"))
    })
    if breaking:
        return PRE_1_0_REASON.format(names=", ".join(f"`{n}`" for n in breaking), kind="minor or patch")
    if not deps and is_breaking_pre_1_0(update_type, new_version):
        return PRE_1_0_REASON.format(names="a dependency", kind=update_type.rsplit("-", 1)[-1])
    return ""


def parse_dependencies(raw):
    """fetch-metadata's updated-dependencies-json, or [] when it is absent or unreadable."""
    try:
        deps = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        return []
    return [d for d in deps if isinstance(d, dict)] if isinstance(deps, list) else []


def classify(update_type, new_version, directory, review_state, reviewer="", permission="", dependencies=None):
    """Return (auto_merge, hold_reason).

    patch / minor: merge. An approval from a writer: merge, it is the review a hold waits for.
    A sensitive crate, or a breaking 0.x update: hold. A SHA-only bump (no dot in the new
    version): merge, fetch-metadata reports the missing semver delta as major. The Poetry lock:
    hold unless a writer approved. Anything else: hold. An approval from anyone who cannot write
    is ignored, and the reason says so.
    """
    approved = review_state == "approved"
    if approved and is_writer(permission):
        return True, MAJOR_REASON
    held = held_reason(dependencies, update_type, new_version)
    if held:
        reason = held
        auto = False
    elif directory == POETRY_DIRECTORY:
        reason = POETRY_REASON
        auto = False
    elif update_type != MAJOR:
        return True, MAJOR_REASON
    elif new_version and "." not in new_version:
        return True, MAJOR_REASON
    else:
        reason = MAJOR_REASON
        auto = False
    if approved:
        reason = f"{reason}; {OUTSIDER_REASON.format(reviewer=reviewer or 'an unknown account')}"
    return auto, reason


def main():
    env = os.environ.get
    auto, reason = classify(
        env("UPDATE_TYPE", ""),
        env("NEW_VERSION", ""),
        env("DIRECTORY", ""),
        env("REVIEW_STATE", ""),
        env("REVIEWER", ""),
        env("REVIEWER_PERMISSION", ""),
        parse_dependencies(env("UPDATED_DEPENDENCIES_JSON", "")),
    )
    lines = [f"auto-merge={'true' if auto else 'false'}", f"hold-reason={reason}"]
    out = env("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))
    print(
        f"update-type={env('UPDATE_TYPE', '')} directory={env('DIRECTORY', '')} "
        f"new-version={env('NEW_VERSION', '')} review={env('REVIEW_STATE', '') or 'none'} "
        f"reviewer-permission={env('REVIEWER_PERMISSION', '') or 'none'} -> auto-merge={auto}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
