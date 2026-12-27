# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for dependabot_classify.py: only an approval from a writer releases a held update."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import dependabot_classify as c

MAJOR = c.MAJOR
MINOR = c.MINOR
PATCH = c.PATCH


def dep(name, update_type, prev, new):
    return {"dependencyName": name, "updateType": update_type, "prevVersion": prev, "newVersion": new}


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


class HeldWhateverTheSemver(unittest.TestCase):
    def test_a_pre_1_0_minor_of_a_crypto_crate_is_held(self):
        auto, reason = c.classify(MINOR, "0.2.0", "/", "", dependencies=[dep("ml-dsa", MINOR, "0.1.2", "0.2.0")])
        self.assertFalse(auto)
        self.assertIn("`ml-dsa`", reason)

    def test_a_patch_of_a_crypto_crate_is_held(self):
        for name in ("ed25519-dalek", "curve25519-dalek", "sha2", "aws-lc-rs", "aws-lc-sys", "rustls",
                     "rustls-webpki", "tokio-rustls", "getrandom"):
            with self.subTest(name=name):
                deps = [dep(name, PATCH, "1.2.3", "1.2.4")]
                self.assertFalse(c.classify(PATCH, "1.2.4", "/", "", dependencies=deps)[0])

    def test_a_group_with_one_crypto_crate_is_held(self):
        deps = [dep("serde", PATCH, "1.0.1", "1.0.2"), dep("sha2", PATCH, "0.11.3", "0.11.4")]
        auto, reason = c.classify(PATCH, "1.0.2", "/", "", dependencies=deps)
        self.assertFalse(auto)
        self.assertIn("`sha2`", reason)
        self.assertNotIn("serde", reason)

    def test_a_pre_1_0_minor_of_any_crate_is_held(self):
        auto, reason = c.classify(MINOR, "0.24.0", "/", "", dependencies=[dep("base64", MINOR, "0.23.1", "0.24.0")])
        self.assertFalse(auto)
        self.assertIn("0.x", reason)

    def test_a_0_0_x_patch_is_held(self):
        self.assertFalse(c.classify(PATCH, "0.0.5", "/", "", dependencies=[dep("tiny", PATCH, "0.0.4", "0.0.5")])[0])

    def test_a_pre_1_0_patch_merges_itself(self):
        self.assertTrue(c.classify(PATCH, "0.23.2", "/", "", dependencies=[dep("base64", PATCH, "0.23.1", "0.23.2")])[0])

    def test_a_1_x_minor_of_an_ordinary_crate_still_merges_itself(self):
        self.assertTrue(c.classify(MINOR, "1.3.0", "/", "", dependencies=[dep("serde", MINOR, "1.2.0", "1.3.0")])[0])

    def test_without_the_list_the_new_version_decides_a_pre_1_0_minor(self):
        self.assertFalse(c.classify(MINOR, "0.2.0", "/", "")[0])

    def test_a_writer_approval_releases_a_crypto_hold(self):
        deps = [dep("ml-dsa", MINOR, "0.1.2", "0.2.0")]
        self.assertTrue(c.classify(MINOR, "0.2.0", "/", "approved", "m", "write", deps)[0])

    def test_an_outsider_approval_keeps_a_crypto_hold(self):
        deps = [dep("ml-dsa", MINOR, "0.1.2", "0.2.0")]
        auto, reason = c.classify(MINOR, "0.2.0", "/", "approved", "outsider", "read", deps)
        self.assertFalse(auto)
        self.assertIn("ml-dsa", reason)
        self.assertIn("cannot write", reason)

    def test_an_unreadable_list_is_empty_not_an_error(self):
        self.assertEqual(c.parse_dependencies("not json"), [])
        self.assertEqual(c.parse_dependencies('{"a": 1}'), [])
        self.assertEqual(c.parse_dependencies(""), [])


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

    def test_the_dependency_list_reaches_the_classifier(self):
        got = self.run_script(UPDATE_TYPE=PATCH, NEW_VERSION="3.0.1", DIRECTORY="/",
                              UPDATED_DEPENDENCIES_JSON=json.dumps([dep("ed25519-dalek", PATCH, "3.0.0", "3.0.1")]))
        self.assertEqual(got["auto-merge"], "false")
        self.assertIn("ed25519-dalek", got["hold-reason"])

    def test_a_missing_permission_fails_closed(self):
        got = self.run_script(UPDATE_TYPE=MAJOR, NEW_VERSION="2.0.0", DIRECTORY="/",
                              REVIEW_STATE="approved", REVIEWER="someone")
        self.assertEqual(got["auto-merge"], "false")


if __name__ == "__main__":
    unittest.main()
