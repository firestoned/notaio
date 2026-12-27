# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for check_sarif_gate.py: an error-level result fails, a warning or a suppressed one does not."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

import check_sarif_gate as c


def sarif(*results, rules=()):
    return {
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep", "rules": list(rules)}},
                "results": list(results),
            }
        ]
    }


def result(rule, level=None, suppressed=False, uri="crates/x/src/lib.rs", line=7):
    r = {
        "ruleId": rule,
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
    }
    if level:
        r["level"] = level
    if suppressed:
        r["suppressions"] = [{"kind": "inSource"}]
    return r


def rule(rule_id, level):
    return {"id": rule_id, "defaultConfiguration": {"level": level}}


def run_gate(doc, *args):
    with tempfile.NamedTemporaryFile("w", suffix=".sarif", delete=False) as f:
        json.dump(doc, f)
    try:
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        here = os.path.dirname(os.path.abspath(__file__))
        return subprocess.run(
            [sys.executable, os.path.join(here, "check_sarif_gate.py"), f.name, *args],
            capture_output=True, text=True, env=env, check=False,
        )
    finally:
        os.unlink(f.name)


class Levels(unittest.TestCase):
    def test_the_result_level_wins_over_the_rule_default(self):
        found = c.results(sarif(result("a", "error"), rules=[rule("a", "note")]))
        self.assertEqual(found[0][0], "error")

    def test_the_rule_default_applies_when_the_result_has_none(self):
        found = c.results(sarif(result("a"), rules=[rule("a", "error")]))
        self.assertEqual(found, [("error", "a", "crates/x/src/lib.rs:7")])

    def test_warning_is_the_sarif_default(self):
        self.assertEqual(c.results(sarif(result("a")))[0][0], "warning")

    def test_a_suppressed_result_does_not_count(self):
        self.assertEqual(c.results(sarif(result("a", "error", suppressed=True))), [])

    def test_error_fails_at_error_warning_does_not(self):
        found = c.results(sarif(result("a", "error"), result("b", "warning")))
        self.assertEqual([f[1] for f in c.failing(found, "error")], ["a"])

    def test_a_lower_fail_level_takes_warnings_too(self):
        found = c.results(sarif(result("a", "error"), result("b", "warning"), result("n", "note")))
        self.assertEqual([f[1] for f in c.failing(found, "warning")], ["a", "b"])


class Exit(unittest.TestCase):
    def test_an_error_level_finding_fails_the_run(self):
        self.assertEqual(run_gate(sarif(result("a", "error"))).returncode, 1)

    def test_only_warnings_pass(self):
        p = run_gate(sarif(result("a", "warning")))
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_a_file_without_runs_fails(self):
        self.assertEqual(run_gate({"runs": []}).returncode, 1)

    def test_an_unknown_fail_level_is_a_usage_error(self):
        self.assertEqual(run_gate(sarif(), "--fail-level", "severe").returncode, 2)


if __name__ == "__main__":
    unittest.main()
