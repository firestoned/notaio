# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for dependabot_classify.py: only an approval from a writer releases a held update."""

import os
import subprocess
import sys
import tempfile
import unittest

import dependabot_classify as c

MAJOR = c.MAJOR
MINOR = "version-update:semver-minor"


class Classify(unittest.TestCase):
    def test_a_minor_update_merges_itself(self):
        self.assertTrue(c.classify(MINOR, "1.2.0", "/", "")[0])

    def test_a_major_update_is_held(self):
        auto, reason = c.classify(MAJOR, "2.0.0", "/", "")
        self.assertFalse(auto)
        self.assertIn("major", reason)

    def test_a_sha_only_bump_merges_itself(self):
        self.assertTrue(c.classify(MAJOR, "25dd0e34f4fe", "/.github/workflows", "")[0])

    def test_the_poetry_lock_is_held_even_as_a_minor(self):
        auto, reason = c.classify(MINOR, "1.2.0", c.POETRY_DIRECTORY, "")
        self.assertFalse(auto)
        self.assertIn("Poetry", reason)

    def test_a_maintainer_approval_releases_it(self):
        for permission in ("admin", "maintain", "write"):
            with self.subTest(permission=permission):
                self.assertTrue(c.classify(MAJOR, "2.0.0", "/", "approved", "m", permission)[0])

    def test_a_maintainer_approval_releases_the_poetry_hold(self):
        self.assertTrue(c.classify(MINOR, "1.2.0", c.POETRY_DIRECTORY, "approved", "m", "write")[0])

    def test_an_approval_from_a_non_collaborator_keeps_the_hold(self):
        for permission in ("read", "triage", "none", ""):
            with self.subTest(permission=permission):
                auto, reason = c.classify(MAJOR, "2.0.0", "/", "approved", "outsider", permission)
                self.assertFalse(auto)
                self.assertIn("outsider", reason)
                self.assertIn("cannot write", reason)

    def test_an_outsider_approval_keeps_the_poetry_hold(self):
        auto, reason = c.classify(MINOR, "1.2.0", c.POETRY_DIRECTORY, "approved", "outsider", "read")
        self.assertFalse(auto)
        self.assertIn("Poetry", reason)

    def test_an_unknown_permission_is_not_a_writer(self):
        self.assertFalse(c.is_writer("WRITE"))
        self.assertFalse(c.is_writer("push"))

    def test_a_non_approving_review_changes_nothing(self):
        self.assertFalse(c.classify(MAJOR, "2.0.0", "/", "commented", "m", "admin")[0])


class Main(unittest.TestCase):
    def run_script(self, **env):
        with tempfile.NamedTemporaryFile("r", suffix=".out") as out:
            full = {"PATH": os.environ.get("PATH", ""), "GITHUB_OUTPUT": out.name, **env}
            subprocess.run(
                [sys.executable, "dependabot_classify.py"], env=full, check=True, capture_output=True
            )
            return dict(line.split("=", 1) for line in out.read().splitlines())

    def test_outputs_are_written_for_the_workflow(self):
        got = self.run_script(UPDATE_TYPE=MAJOR, NEW_VERSION="2.0.0", DIRECTORY="/",
                              REVIEW_STATE="approved", REVIEWER="outsider",
                              REVIEWER_PERMISSION="read")
        self.assertEqual(got["auto-merge"], "false")
        self.assertIn("outsider", got["hold-reason"])

    def test_a_missing_permission_fails_closed(self):
        got = self.run_script(UPDATE_TYPE=MAJOR, NEW_VERSION="2.0.0", DIRECTORY="/",
                              REVIEW_STATE="approved", REVIEWER="someone")
        self.assertEqual(got["auto-merge"], "false")


if __name__ == "__main__":
    unittest.main()
