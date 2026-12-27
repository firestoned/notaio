# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for check_toolchain_pin.py: a moving channel, or a workflow on another version, fails."""

import unittest

import check_toolchain_pin as c

PIN = {"toolchain": {"channel": "1.101.0"}}


def workflow(*toolchains):
    steps = [{"name": "checkout", "uses": "actions/checkout@0123"}]
    for t in toolchains:
        step = {"name": "Install Rust toolchain", "uses": "dtolnay/rust-toolchain@0123 # stable branch"}
        if t is not None:
            step["with"] = {"toolchain": t}
        steps.append(step)
    return {"jobs": {"lint": {"steps": steps}}}


class ToolchainPin(unittest.TestCase):
    def test_an_exact_pin_every_workflow_installs_passes(self):
        self.assertEqual(c.check(PIN, {"build.yaml": workflow("1.101.0", "1.101.0")}), [])

    def test_stable_is_not_a_pin(self):
        self.assertEqual(
            c.check({"toolchain": {"channel": "stable"}}, {}),
            ["rust-toolchain.toml channel is 'stable', not an exact X.Y.Z release"],
        )

    def test_a_minor_without_a_patch_is_not_a_pin(self):
        self.assertEqual(len(c.check({"toolchain": {"channel": "1.101"}}, {})), 1)

    def test_no_channel_is_not_a_pin(self):
        self.assertEqual(len(c.check({}, {})), 1)

    def test_a_step_with_no_toolchain_input_installs_stable_and_fails(self):
        self.assertEqual(
            c.check(PIN, {"e2e.yaml": workflow(None)}),
            ["e2e.yaml: job lint, step 'Install Rust toolchain' installs 'stable', not 1.101.0"],
        )

    def test_a_step_on_another_version_fails(self):
        self.assertEqual(len(c.check(PIN, {"build.yaml": workflow("1.101.0", "1.100.0")})), 1)

    def test_a_workflow_without_rust_is_fine(self):
        self.assertEqual(c.check(PIN, {"docs.yaml": workflow()}), [])


if __name__ == "__main__":
    unittest.main()
