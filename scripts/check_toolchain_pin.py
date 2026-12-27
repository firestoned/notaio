# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Check that the Rust toolchain is one exact version everywhere (ADR-0046).

    check_toolchain_pin.py <rust-toolchain.toml> <workflows dir>

rust-toolchain.toml's `channel` must be an exact `X.Y.Z` release, never `stable`, `beta`, a date
or `X.Y`. Every `dtolnay/rust-toolchain` step in a workflow must pass `toolchain:` with that same
version, so a job installs what local builds use instead of whatever `stable` is that day.

Prints each problem and exits 1, or prints the version and exits 0.
"""

import pathlib
import re
import sys
import tomllib

import yaml

EXACT = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
ACTION = "dtolnay/rust-toolchain@"


def channel_problem(toolchain: dict) -> tuple[str, str | None]:
    """The pinned channel, and a problem if it is not one exact release."""
    channel = str((toolchain.get("toolchain") or {}).get("channel") or "")
    if not EXACT.match(channel):
        return channel, f"rust-toolchain.toml channel is {channel!r}, not an exact X.Y.Z release"
    return channel, None


def step_problems(path: str, workflow: dict, channel: str) -> list[str]:
    out = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        for step in (job or {}).get("steps") or []:
            if not isinstance(step, dict) or not str(step.get("uses") or "").startswith(ACTION):
                continue
            got = str((step.get("with") or {}).get("toolchain") or "")
            if got != channel:
                name = step.get("name") or ACTION
                out.append(f"{path}: job {job_name}, step '{name}' installs {got or 'stable'!r}, not {channel}")
    return out


def check(toolchain: dict, workflows: dict[str, dict]) -> list[str]:
    channel, problem = channel_problem(toolchain)
    if problem:
        return [problem]
    out = []
    for path, wf in sorted(workflows.items()):
        out += step_problems(path, wf or {}, channel)
    return out


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    toolchain = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    workflows = {
        str(p): yaml.safe_load(p.read_text(encoding="utf-8"))
        for p in sorted(pathlib.Path(sys.argv[2]).glob("*.y*ml"))
    }
    problems = check(toolchain, workflows)
    for p in problems:
        print(f"toolchain-pinned: {p}")
    if problems:
        return 1
    print(f"toolchain-pinned: {channel_problem(toolchain)[0]} in rust-toolchain.toml and every workflow")
    return 0


if __name__ == "__main__":
    sys.exit(main())
