#!/usr/bin/env python3
"""run_gate.py - the canonical Python quality gate, on every platform.

This owns the ordered list of checks. `test-python-full.sh` is a thin wrapper
around it so the documented bash entrypoint and the pre-commit hook keep
working, and CI calls it directly so Windows and macOS runners execute the same
steps a Linux developer does.

Usage:

    python tools/testing/run_gate.py
    python tools/testing/run_gate.py -- -m "unit or contract"

On Linux, import smoke and pytest run headlessly so cmd2 cannot block on
a desktop clipboard. Import smoke fails after 120 seconds.

Everything after a lone `--` is forwarded to pytest, which is how the
cross-platform matrix narrows to the markers a runner without hardware or Redis
can honestly execute.

Exit codes:
  0 - all checks passed
  1 - at least one check failed (the first failure stops the run)

Test paths, import mode and markers live in the root pyproject; this script
deliberately does not duplicate that configuration.

Output is deliberately ASCII-only. A Windows console on a non-UTF-8 code
page (GBK on a Chinese install, for one) raises UnicodeEncodeError on box
drawing and emoji, which would fail the gate for the way it prints rather
than for anything it checked.

`test-wheel-installs.py` is not part of this gate. It builds ten wheels and
creates a virtualenv per package, which is minutes of work and needs the
network, so it stays a CI-only step.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


REPO_ROOT = Path(__file__).resolve().parents[2]
IMPORT_TIMEOUT = 120
TESTING_DIR = Path(__file__).resolve().parent


def _split_pytest_args(argv: list[str]) -> list[str]:
    """Everything after a lone `--` belongs to pytest."""
    if "--" not in argv:
        return []
    return argv[argv.index("--") + 1 :]


def _steps(pytest_args: list[str]) -> tuple[tuple[str, list[str]], ...]:
    python = sys.executable
    return (
        ("ruff check", [python, "-m", "ruff", "check", "."]),
        # Before pytest: a module that will not import on this platform is a
        # collection error, which pytest reports far less clearly than this.
        ("import smoke", [python, str(TESTING_DIR / "import-all-packages.py")]),
        ("portability literals", [python, str(TESTING_DIR / "check-portability-literals.py")]),
        ("pytest", [python, "-m", "pytest", *pytest_args]),
    )


def _run_step(name: str, command: list[str]) -> int:
    env = os.environ.copy()
    if sys.platform == "linux" and name in ("import smoke", "pytest"):
        # cmd2 probes the desktop clipboard at import time, including in collection.
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)

    if name != "import smoke":
        return subprocess.run(command, cwd=REPO_ROOT, env=env).returncode

    with TemporaryDirectory() as directory:
        progress = Path(directory) / "module"
        env["IOTSPLOIT_IMPORT_PROGRESS"] = str(progress)
        try:
            return subprocess.run(command, cwd=REPO_ROOT, env=env, timeout=IMPORT_TIMEOUT).returncode
        except subprocess.TimeoutExpired:
            last = progress.read_text(encoding="utf-8") if progress.exists() else "unknown"
            print(f"Import timed out after {IMPORT_TIMEOUT}s. Last module attempted: {last}", flush=True)
            return 1


def main() -> int:
    pytest_args = _split_pytest_args(sys.argv[1:])

    for name, command in _steps(pytest_args):
        print(f"-- {name} ".ljust(66, "-"), flush=True)
        returncode = _run_step(name, command)
        if returncode != 0:
            print(f"\nFAILED: {name} (exit {returncode}).", flush=True)
            return 1
        print(flush=True)

    print("All checks passed.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
