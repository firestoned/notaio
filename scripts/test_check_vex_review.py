# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for check_vex_review.py: a statement nothing matches, and one that hides a fix, are named."""

import unittest

import check_vex_review as c


def match(cve, state="not-fixed", name="libc6", version="2.41-12", fixed=None, related=()):
    return {
        "vulnerability": {"id": cve, "fix": {"state": state, "versions": list(fixed or [])}},
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {"name": name, "version": version},
    }


def scan(*matches, db="valid"):
    return {"matches": list(matches), "descriptor": {"db": {"status": {"valid": db == "valid"}}}}


class Review(unittest.TestCase):
    def test_a_statement_every_scan_still_matches_is_quiet(self):
        r = c.review({"CVE-1"}, scan(match("CVE-1")))
        self.assertEqual((r.stale, r.fixable, r.errors), ([], [], []))

    def test_a_statement_no_finding_matches_is_stale(self):
        r = c.review({"CVE-1", "CVE-2"}, scan(match("CVE-1")))
        self.assertEqual(r.stale, ["CVE-2"])

    def test_a_statement_matched_only_through_a_related_id_is_not_stale(self):
        r = c.review({"CVE-1"}, scan(match("DSA-9", related=["CVE-1"])))
        self.assertEqual(r.stale, [])

    def test_a_statement_covering_a_finding_with_a_fix_is_named_with_the_fix(self):
        found = match("CVE-1", "fixed", "libssl3t64", "3.5.9", ["3.5.10"])
        r = c.review({"CVE-1"}, scan(found))
        self.assertEqual(r.fixable, [("CVE-1", "libssl3t64 3.5.9, fixed in 3.5.10")])

    def test_a_fix_reached_through_a_related_id_is_named_under_the_statement(self):
        found = match("DSA-9", "fixed", "zlib1g", "1.3", ["1.4"], related=["CVE-1"])
        r = c.review({"CVE-1"}, scan(found))
        self.assertEqual(r.fixable, [("CVE-1", "zlib1g 1.3, fixed in 1.4")])

    def test_a_finding_with_a_fix_and_no_statement_is_the_gate_s_business(self):
        r = c.review({"CVE-1"}, scan(match("CVE-1"), match("CVE-2", "fixed", fixed=["9"])))
        self.assertEqual(r.fixable, [])

    def test_wont_fix_and_not_fixed_are_not_fixes(self):
        r = c.review({"CVE-1", "CVE-2"}, scan(match("CVE-1", "wont-fix"), match("CVE-2", "not-fixed")))
        self.assertEqual(r.fixable, [])

    def test_every_package_with_the_fix_is_listed_once(self):
        a = match("CVE-1", "fixed", "libgcc-s1", "14.2", ["14.3"])
        b = match("CVE-1", "fixed", "libstdc++6", "14.2", ["14.3"])
        r = c.review({"CVE-1"}, scan(a, b, a))
        self.assertEqual(r.fixable, [("CVE-1", "libgcc-s1 14.2, fixed in 14.3; libstdc++6 14.2, fixed in 14.3")])

    def test_a_scan_that_found_nothing_is_an_error_not_a_list_of_stale_statements(self):
        r = c.review({"CVE-1"}, scan())
        self.assertEqual(r.stale, [])
        self.assertEqual(len(r.errors), 1)

    def test_a_scan_with_an_invalid_database_is_an_error(self):
        r = c.review({"CVE-1"}, scan(match("CVE-2"), db="invalid"))
        self.assertEqual(r.stale, [])
        self.assertEqual(len(r.errors), 1)

    def test_no_statements_and_no_findings_is_fine(self):
        r = c.review(set(), scan())
        self.assertEqual((r.stale, r.fixable, r.errors), ([], [], []))


class ExitCode(unittest.TestCase):
    def test_findings_do_not_fail_unless_strict(self):
        r = c.review({"CVE-1", "CVE-2"}, scan(match("CVE-1", "fixed", fixed=["2"])))
        self.assertEqual(c.exit_code(r, strict=c.STRICT_OFF), 0)
        self.assertEqual(c.exit_code(r, strict=c.STRICT_ALL), 1)

    def test_a_clean_review_passes_strict(self):
        r = c.review({"CVE-1"}, scan(match("CVE-1")))
        self.assertEqual(c.exit_code(r, strict=c.STRICT_ALL), 0)

    def test_an_unusable_scan_always_fails(self):
        r = c.review({"CVE-1"}, scan())
        self.assertEqual(c.exit_code(r, strict=c.STRICT_OFF), 1)

    def test_strict_stale_fails_on_a_stale_statement(self):
        r = c.review({"CVE-1", "CVE-2"}, scan(match("CVE-1")))
        self.assertEqual(c.exit_code(r, strict=c.STRICT_STALE), 1)

    def test_strict_stale_lets_a_statement_wait_on_a_rebuilt_base(self):
        r = c.review({"CVE-1"}, scan(match("CVE-1", "fixed", fixed=["2"])))
        self.assertEqual(c.exit_code(r, strict=c.STRICT_STALE), 0)

    def test_strict_stale_still_fails_an_unusable_scan(self):
        r = c.review({"CVE-1"}, scan(db="invalid"))
        self.assertEqual(c.exit_code(r, strict=c.STRICT_STALE), 1)


class Flags(unittest.TestCase):
    def test_no_flag_is_not_strict(self):
        self.assertEqual(c.strict_mode(["scan.json"]), c.STRICT_OFF)

    def test_strict_fails_on_both(self):
        self.assertEqual(c.strict_mode(["scan.json", "--strict"]), c.STRICT_ALL)

    def test_strict_stale_fails_on_stale_only(self):
        self.assertEqual(c.strict_mode(["--strict=stale", "scan.json"]), c.STRICT_STALE)

    def test_an_unknown_flag_is_refused_not_ignored(self):
        self.assertIsNone(c.strict_mode(["scan.json", "--strict=fixable"]))


class Lines(unittest.TestCase):
    def test_under_github_actions_each_finding_is_a_warning_annotation(self):
        r = c.review({"CVE-1", "CVE-2"}, scan(match("CVE-1", "fixed", "p", "1", ["2"])))
        out = c.lines(r, annotate=True)
        self.assertTrue(any(l.startswith("::warning title=Stale VEX statement::CVE-2") for l in out))
        self.assertTrue(any(l.startswith("::warning title=VEX statement hides a fix::CVE-1") for l in out))

    def test_elsewhere_they_are_plain_lines(self):
        r = c.review({"CVE-2"}, scan(match("CVE-1")))
        out = c.lines(r, annotate=False)
        self.assertTrue(all(not l.startswith("::") for l in out))
        self.assertTrue(any("CVE-2" in l for l in out))


if __name__ == "__main__":
    unittest.main()
