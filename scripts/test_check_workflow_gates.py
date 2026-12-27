# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for check_workflow_gates.py: a publishing job that skips a gate, or tags before the scan, fails."""

import copy
import unittest

import check_workflow_gates as c


def gated_workflow():
    """The shape of build.yaml: gates, an image pushed by digest, scanned, then signed and tagged."""
    return {
        "jobs": {
            "verify-commits": {},
            "lint": {"needs": ["verify-commits"]},
            "test": {"needs": ["verify-commits"]},
            "security": {"needs": ["verify-commits"]},
            "cargo-deny": {"needs": ["verify-commits"]},
            "build": {"needs": ["lint"]},
            "docker": {
                "needs": ["build", "lint", "test", "security", "cargo-deny"],
                "permissions": {"packages": "write", "id-token": "write"},
                "steps": [{"name": "meta", "with": {"tags": "type=raw,value=sha-abc"}}],
            },
            "scan": {"needs": ["docker"], "permissions": {"packages": "write", "security-events": "write"}},
            "publish": {
                "needs": ["docker", "scan"],
                "permissions": {"packages": "write", "id-token": "write"},
                "steps": [
                    {"name": "sign", "run": 'make image-sign IMAGE="$IMAGE"'},
                    {"name": "meta", "with": {"tags": "type=raw,value=latest\ntype=semver,pattern={{version}}"}},
                    {"name": "tag", "run": 'make image-tag IMAGE="$IMAGE" TAGS="$TAGS"'},
                ],
            },
            "release": {
                "needs": ["publish", "scan"],
                "permissions": {"contents": "write"},
                "steps": [{"uses": "softprops/action-gh-release@0123 # v3"}],
            },
        }
    }


class Gates(unittest.TestCase):
    def test_the_gated_shape_passes(self):
        self.assertEqual(c.check(gated_workflow()), [])

    def test_an_image_pushed_without_cargo_deny_fails(self):
        w = gated_workflow()
        w["jobs"]["docker"]["needs"].remove("cargo-deny")
        problems = c.check(w)
        self.assertIn("docker: can write but does not need cargo-deny", problems)
        # Everything downstream of the image loses the gate with it.
        self.assertIn("publish: can write but does not need cargo-deny", problems)

    def test_a_gate_reached_through_another_job_counts(self):
        w = gated_workflow()
        w["jobs"]["build"]["needs"] = ["lint", "test", "security", "cargo-deny"]
        w["jobs"]["docker"]["needs"] = ["build"]
        self.assertEqual(c.check(w), [])

    def test_a_signing_job_that_does_not_need_the_scan_fails(self):
        w = gated_workflow()
        w["jobs"]["publish"]["needs"] = ["docker"]
        self.assertIn("publish: signs, tags or releases but does not need scan", c.check(w))

    def test_a_release_upload_that_does_not_need_the_scan_fails(self):
        w = gated_workflow()
        w["jobs"]["release"]["needs"] = ["docker"]
        self.assertIn("release: signs, tags or releases but does not need scan", c.check(w))

    def test_latest_set_where_the_image_is_pushed_fails(self):
        w = gated_workflow()
        w["jobs"]["docker"]["steps"][0]["with"]["tags"] += "\ntype=raw,value=latest"
        self.assertEqual(c.check(w), ["docker: step 'meta' sets a pulled image tag before scan"])

    def test_cosign_sign_where_the_image_is_pushed_fails(self):
        w = gated_workflow()
        w["jobs"]["docker"]["steps"].append({"name": "sign", "run": 'cosign sign --yes "$IMAGE"'})
        problems = c.check(w)
        self.assertIn("docker: step 'sign' signs or tags the image before scan", problems)
        self.assertIn("docker: signs, tags or releases but does not need scan", problems)

    def test_a_job_with_only_security_events_write_is_not_publishing(self):
        w = gated_workflow()
        w["jobs"]["report"] = {"needs": [], "permissions": {"security-events": "write"}}
        self.assertEqual(c.check(w), [])

    def test_a_write_all_job_without_gates_fails(self):
        w = gated_workflow()
        w["jobs"]["extra"] = {"needs": "verify-commits", "permissions": "write-all"}
        self.assertEqual(c.check(w), ["extra: can write but does not need lint, test, security, cargo-deny"])

    def test_a_renamed_gate_is_reported_not_silently_passed(self):
        w = copy.deepcopy(gated_workflow())
        w["jobs"]["clippy"] = w["jobs"].pop("lint")
        self.assertEqual(c.check(w), ["no job named lint: the checker cannot tell what gates publishing"])


if __name__ == "__main__":
    unittest.main()
