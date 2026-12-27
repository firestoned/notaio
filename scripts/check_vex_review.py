# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Compare the VEX statements with a scan of the image that applied no VEX (ADR-0012).

`check_vex_evidence.py` proves each statement is still true of the binary. This says whether each
is still needed, and whether the finding it covers can now be fixed (`.claude/rules/vex-review.md`):

    stale    no finding in the image matches the statement: remove it and its evidence entry
    fixable  the statement covers a finding that has a fix: bump the base image once a published
             base carries it; the statement must not stand in for the bump

    check_vex_review.py <grype scan, JSON, no VEX applied> [<vex dir>] [--strict | --strict=stale]

Both are reported, as warning annotations under GitHub Actions. Neither fails the run unless
`--strict` is given: a statement that waits on a rebuilt base is allowed to wait. `--strict=stale`
fails on a stale statement only, which is what a release runs (ADR-0046): removing a stale
statement never waits on anyone, while a fixable one may be waiting on a base that has not been
rebuilt. A scan that cannot be trusted (no findings at all, or an invalid database) always fails,
since every statement would look stale against it.
"""

import dataclasses
import json
import os
import pathlib
import sys

FIXED = "fixed"


@dataclasses.dataclass
class Review:
    """What a scan says about the statements. `fixable` pairs a CVE with where its fix is."""

    statements: int = 0
    stale: list[str] = dataclasses.field(default_factory=list)
    fixable: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    errors: list[str] = dataclasses.field(default_factory=list)


def ids_of(match: dict) -> set[str]:
    """Every identifier a finding answers to: its own and the related ones (a DSA names its CVEs)."""
    out = {match.get("vulnerability", {}).get("id", "")}
    out.update(r.get("id", "") for r in match.get("relatedVulnerabilities") or [])
    out.discard("")
    return out


def where_fixed(match: dict) -> str:
    artifact = match.get("artifact", {})
    versions = match.get("vulnerability", {}).get("fix", {}).get("versions") or []
    fix = ", ".join(versions) if versions else "a later version"
    return f"{artifact.get('name', '?')} {artifact.get('version', '?')}, fixed in {fix}"


def database_valid(scan: dict) -> bool:
    """False only when the scan says its database was not valid; an absent field is not a verdict."""
    status = scan.get("descriptor", {}).get("db", {}).get("status", {})
    return status.get("valid", True) is not False


def review(statements: set[str], scan: dict) -> Review:
    """Sort the statements against the scan's findings."""
    out = Review(statements=len(statements))
    matches = scan.get("matches") or []
    if not database_valid(scan):
        out.errors.append("the scan's vulnerability database was not valid: run `grype db update` and scan again")
        return out
    if statements and not matches:
        out.errors.append("the scan found nothing at all, so no statement can be judged against it")
        return out
    found: set[str] = set()
    fixes: dict[str, list[str]] = {}
    for m in matches:
        ids = ids_of(m)
        found |= ids
        if m.get("vulnerability", {}).get("fix", {}).get("state") != FIXED:
            continue
        for cve in ids & statements:
            place = where_fixed(m)
            if place not in fixes.setdefault(cve, []):
                fixes[cve].append(place)
    out.stale = sorted(statements - found)
    out.fixable = [(cve, "; ".join(sorted(fixes[cve]))) for cve in sorted(fixes)]
    return out


# What `--strict` fails on: nothing (no flag), stale statements, or both kinds.
STRICT_OFF = ""
STRICT_STALE = "stale"
STRICT_ALL = "all"


def exit_code(r: Review, strict: str) -> int:
    if r.errors:
        return 1
    if strict == STRICT_ALL and (r.stale or r.fixable):
        return 1
    if strict == STRICT_STALE and r.stale:
        return 1
    return 0


def strict_mode(argv: list[str]) -> str | None:
    """The strict mode the flags ask for, or None for a flag this does not know."""
    mode = STRICT_OFF
    for a in argv:
        if a == "--strict":
            mode = STRICT_ALL
        elif a == "--strict=stale":
            mode = STRICT_STALE
        elif a.startswith("--"):
            return None
    return mode


def lines(r: Review, annotate: bool) -> list[str]:
    """The report. With `annotate`, each finding is a GitHub Actions warning annotation."""
    stale = "::warning title=Stale VEX statement::" if annotate else "vex-review: stale: "
    fix = "::warning title=VEX statement hides a fix::" if annotate else "vex-review: fixable: "
    err = "::error title=VEX review::" if annotate else "vex-review: error: "
    out = [f"{err}{e}" for e in r.errors]
    out += [
        f"{stale}{cve}: no finding in the image matches it. Remove .vex/{cve}.json and its entry in .vex/.evidence.json."
        for cve in r.stale
    ]
    out += [
        f"{fix}{cve}: {place}. Bump the base image once a published base carries the fix, then remove the statement."
        for cve, place in r.fixable
    ]
    if not r.errors:
        out.append(
            f"vex-review: {r.statements} statements, {len(r.stale)} stale, "
            f"{len(r.fixable)} covering a finding that has a fix"
        )
    return out


def statements_in(vex_dir: pathlib.Path) -> set[str]:
    out = set()
    for f in sorted(vex_dir.glob("*.json")):
        doc = json.loads(f.read_text(encoding="utf-8"))
        for s in doc.get("statements", []):
            out.add(s["vulnerability"]["name"])
    return out


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    strict = strict_mode(sys.argv[1:])
    if not args or strict is None:
        print(__doc__, file=sys.stderr)
        return 2
    scan = json.loads(pathlib.Path(args[0]).read_text(encoding="utf-8"))
    vex_dir = pathlib.Path(args[1] if len(args) > 1 else ".vex")
    r = review(statements_in(vex_dir), scan)
    for line in lines(r, annotate=os.environ.get("GITHUB_ACTIONS") == "true"):
        print(line)
    return exit_code(r, strict)


if __name__ == "__main__":
    sys.exit(main())
