# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Decide whether a Dependabot pull request may merge itself (dependabot-auto-merge.yaml).

    dependabot_classify.py

Reads the fetch-metadata outputs and the review from the environment (UPDATE_TYPE, NEW_VERSION,
DIRECTORY, REVIEW_STATE, REVIEWER, REVIEWER_PERMISSION) and writes `auto-merge` and
`hold-reason` to $GITHUB_OUTPUT, or to stdout when it is unset.

An approval releases a held update only when the reviewer can write to the repository. A
pull_request_review event fires for a review from any GitHub account, so on a public repository
the approval alone says nothing about who reviewed. REVIEWER_PERMISSION is the reviewer's
permission as the collaborators API reports it; an empty value (no review, or a lookup that
failed) never counts as a writer.
"""

import os
import sys

# Permissions the collaborators API reports that include pushing to the repository.
WRITER_PERMISSIONS = frozenset({"admin", "maintain", "write"})

MAJOR = "version-update:semver-major"
POETRY_DIRECTORY = "/.github/requirements"

MAJOR_REASON = "this is a **major** version update"
POETRY_REASON = (
    "it changes the hash-locked Poetry, which e2e never installs: check the "
    "**Build Documentation** job, and that the lock still targets Python 3.11"
)
OUTSIDER_REASON = (
    "the approval came from {reviewer}, who cannot write to this repository, so it does not "
    "release the hold"
)


def is_writer(permission):
    """True only for a permission that includes pushing; empty or unknown is not a writer."""
    return permission in WRITER_PERMISSIONS


def classify(update_type, new_version, directory, review_state, reviewer="", permission=""):
    """Return (auto_merge, hold_reason).

    patch / minor: merge. An approval from a writer: merge, it is the review a hold waits for.
    A SHA-only bump (no dot in the new version): merge, fetch-metadata reports the missing
    semver delta as major. The Poetry lock: hold unless a writer approved. Anything else: hold.
    An approval from anyone who cannot write is ignored, and the reason says so.
    """
    approved = review_state == "approved"
    if approved and is_writer(permission):
        return True, MAJOR_REASON
    if directory == POETRY_DIRECTORY:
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
