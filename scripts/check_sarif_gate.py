# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Fail on a SARIF result at or above a level (the SAST gate, ADR-0046).

    check_sarif_gate.py <file.sarif> [--fail-level error|warning|note]

A result's level is its own `level`, else its rule's `defaultConfiguration.level`, else
`warning` (the SARIF 2.1.0 default). A result with a `suppressions` entry (a `nosemgrep`
comment) does not count. Every result is printed; the ones at or above the level fail the run.
A file with no `runs` fails too: a scan that produced nothing proves nothing.
"""

import json
import os
import sys

# SARIF 2.1.0 levels, lowest first; `none` never fails.
LEVELS = ("none", "note", "warning", "error")
DEFAULT_LEVEL = "warning"
DEFAULT_FAIL_LEVEL = "error"


def results(sarif: dict) -> list[tuple[str, str, str]]:
    """(level, rule id, location) of every unsuppressed result."""
    out = []
    for run in sarif.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = {r.get("id"): r for r in driver.get("rules") or []}
        for r in run.get("results") or []:
            if r.get("suppressions"):
                continue
            rule = rules.get(r.get("ruleId")) or {}
            level = r.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or DEFAULT_LEVEL
            loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri", "?")
            line = (loc.get("region") or {}).get("startLine", "?")
            out.append((level, r.get("ruleId", "?"), f"{uri}:{line}"))
    return out


def failing(found: list[tuple[str, str, str]], fail_level: str) -> list[tuple[str, str, str]]:
    floor = LEVELS.index(fail_level)
    return [f for f in found if f[0] in LEVELS and LEVELS.index(f[0]) >= floor and f[0] != "none"]


def main() -> int:
    args = sys.argv[1:]
    fail_level = DEFAULT_FAIL_LEVEL
    if "--fail-level" in args:
        i = args.index("--fail-level")
        fail_level = args[i + 1] if i + 1 < len(args) else ""
        del args[i : i + 2]
    if len(args) != 1 or fail_level not in LEVELS[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    with open(args[0], encoding="utf-8") as f:
        sarif = json.load(f)
    if not sarif.get("runs"):
        print(f"sast-gate: {args[0]} has no runs: the scan produced nothing")
        return 1
    found = results(sarif)
    bad = failing(found, fail_level)
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    for level, rule, where in found:
        blocking = (level, rule, where) in bad
        if annotate:
            kind = "error" if blocking else "warning"
            print(f"::{kind} title=Semgrep {rule}::{where} ({level})")
        else:
            print(f"sast-gate: {'FAIL' if blocking else 'note'}: {level} {rule} at {where}")
    print(f"sast-gate: {len(found)} results, {len(bad)} at or above {fail_level}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
