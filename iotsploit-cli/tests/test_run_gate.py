"""The Python gate must never wait for cmd2 to read the desktop clipboard."""

import os
import sys

import pytest

from tools.testing import run_gate

pytestmark = pytest.mark.unit


@pytest.mark.skipif(sys.platform != "linux", reason="Linux clipboard backends")
@pytest.mark.parametrize("step", ["import smoke", "pytest"])
def test_cmd2_import_does_not_launch_xsel(step, monkeypatch, tmp_path):
    called = tmp_path / "called"
    xsel = tmp_path / "xsel"
    xsel.write_text('#!/bin/sh\n: > "$PROBE_FILE"\n', encoding="utf-8")
    xsel.chmod(0o755)
    monkeypatch.setenv("PROBE_FILE", str(called))
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("DISPLAY", ":10")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")

    check = "import cmd2, os; assert 'DISPLAY' not in os.environ and 'WAYLAND_DISPLAY' not in os.environ"
    assert run_gate._run_step(step, [sys.executable, "-c", check]) == 0
    assert not called.exists()
    assert os.environ["DISPLAY"] == ":10"
    assert os.environ["WAYLAND_DISPLAY"] == "wayland-0"


def test_import_timeout_reports_last_module(monkeypatch, capsys, tmp_path):
    (tmp_path / "iotsploit_core.py").write_text("import time; time.sleep(30)", encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.setattr(run_gate, "IMPORT_TIMEOUT", 2)
    smoke = dict(run_gate._steps([]))["import smoke"]
    monkeypatch.setattr(run_gate, "_steps", lambda args: [("import smoke", smoke)])

    assert run_gate.main() == 1
    assert "Last module attempted: iotsploit_core" in capsys.readouterr().out
