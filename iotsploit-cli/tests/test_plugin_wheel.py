"""Demo wheel inspection and install preflight use metadata before running pip."""

import sys
from io import StringIO
from types import SimpleNamespace
from zipfile import ZipFile

import cmd2
import pytest

from iotsploit_django.adapters import plugin_wheel
from iotsploit_cli.commands import plugin_commands
from iotsploit_cli.commands.plugin_commands import PluginCommands
from iotsploit_cli.commands.resource_commands import ResourceCommands
from iotsploit_core.core.exploit_spec import ExploitResult

pytestmark = pytest.mark.unit

GREETING_SCRIPT = "[console_scripts]\niotsploit-demo = iotsploit_demo_plugin:main\n"
DEMO_SCRIPT = GREETING_SCRIPT + "[iotsploit.demo]\niotsploit-demo = iotsploit_demo_plugin:run_demo\n"
SUMMARY_ENTRY = "[iotsploit.demo]\nsample-summary = iotsploit_sample_summary:run\n"
CORE = "iotsploit-core (>=0.0.11,<0.1)"


@pytest.fixture
def make_wheel(tmp_path):
    def build(*, script=DEMO_SCRIPT, python=">=3.10", requirements=(CORE,), name="iotsploit-demo-plugin"):
        stem = f"{name.replace('-', '_')}-0.2.0"
        path = tmp_path / f"{stem}-py3-none-any.whl"
        info = f"{stem}.dist-info"
        headers = [
            "Metadata-Version: 2.1",
            f"Name: {name}",
            "Version: 0.2.0",
            f"Requires-Python: {python}",
            *(f"Requires-Dist: {requirement}" for requirement in requirements),
        ]
        with ZipFile(path, "w") as wheel:
            wheel.writestr(f"{info}/METADATA", "\n".join(headers) + "\n")
            wheel.writestr(f"{info}/entry_points.txt", script)
            wheel.writestr("iotsploit_demo_plugin/__init__.py", "raise RuntimeError('imported!')")
        return path

    return build


def test_inspection_reads_metadata_without_import(make_wheel):
    wheel = plugin_wheel.inspect_wheel(make_wheel())

    assert wheel.name == "iotsploit-demo-plugin"
    assert wheel.version == "0.2.0"
    assert wheel.requires_python == ">=3.10"
    assert wheel.requires_dist == [CORE]
    assert wheel.entry_points == {
        "console_scripts": {"iotsploit-demo": "iotsploit_demo_plugin:main"},
        "iotsploit.demo": {"iotsploit-demo": "iotsploit_demo_plugin:run_demo"},
    }


@pytest.fixture
def pip_calls(monkeypatch):
    calls = []

    def installed_version(name):
        if name == "iotsploit-core":
            return "0.0.11"
        raise plugin_wheel.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(plugin_wheel.metadata, "version", installed_version)
    monkeypatch.setattr(plugin_wheel.metadata, "entry_points", lambda **kwargs: ())
    monkeypatch.setattr(plugin_wheel.subprocess, "run", lambda argv, *, check: calls.append((argv, check)))
    return calls


@pytest.mark.parametrize(("options", "reason"), [
    ({"script": ""}, "Expected one iotsploit.demo"),
    ({"script": DEMO_SCRIPT + "[unexpected_group]\nother = example:main\n"}, "Expected one iotsploit.demo"),
    ({"script": SUMMARY_ENTRY + "[unexpected_group]\nother = example:main\n", "name": "local-summary"},
     "Expected one iotsploit.demo"),
    ({"python": ">=90"}, "Wheel requires Python >=90"),
    ({"requirements": ("iotsploit-core (>=90)",)}, "Unsatisfied dependency iotsploit-core"),
    ({"requirements": (CORE, "unavailable-demo-dependency")}, "Missing dependency unavailable-demo-dependency"),
    ({"requirements": ()}, "must declare an iotsploit-core version requirement"),
])
def test_install_refuses_invalid_demo_metadata(make_wheel, pip_calls, options, reason):
    with pytest.raises(ValueError, match=reason):
        plugin_wheel.install_local_wheel(make_wheel(**options))

    assert pip_calls == []


def test_install_refuses_existing_entry_point(make_wheel, pip_calls, monkeypatch):
    monkeypatch.setattr(plugin_wheel.metadata, "entry_points", lambda **kwargs: ("occupied",))

    with pytest.raises(ValueError, match="iotsploit-demo is already installed"):
        plugin_wheel.install_local_wheel(make_wheel())

    assert pip_calls == []


@pytest.mark.parametrize(("name", "script"), [
    ("iotsploit-demo-plugin", GREETING_SCRIPT),
    ("iotsploit-demo-plugin", DEMO_SCRIPT),
    ("iotsploit-sample-summary", SUMMARY_ENTRY),
])
def test_install_uses_current_python_without_dependencies(make_wheel, pip_calls, name, script):
    path = make_wheel(name=name, script=script, requirements=(CORE, "unused-dependency; python_version >= '90'"))

    plugin_wheel.install_local_wheel(path)

    assert pip_calls == [
        ([plugin_wheel.sys.executable, "-m", "pip", "install", "--no-deps", str(path)], True)
    ]


def test_install_refuses_name_used_by_existing_plugin(make_wheel, pip_calls):
    path = make_wheel(name="iotsploit-sample-summary", script=SUMMARY_ENTRY)

    with pytest.raises(ValueError, match="Plugin name sample-summary is already in use"):
        plugin_wheel.install_local_wheel(path, ["sample-summary"])

    assert pip_calls == []


def add_distribution(tmp_path, name, script):
    dist_info = tmp_path / f"{name.replace('-', '_')}-0.2.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(f"Name: {name}\nVersion: 0.2.0\n", encoding="utf-8")
    (dist_info / "entry_points.txt").write_text(script, encoding="utf-8")


def test_uninstall_accepts_local_distribution_and_refuses_other_package(monkeypatch, tmp_path, pip_calls):
    monkeypatch.syspath_prepend(str(tmp_path))
    add_distribution(tmp_path, "iotsploit-sample-summary", SUMMARY_ENTRY)
    add_distribution(tmp_path, "other-distribution", "[unexpected_group]\nother = example:main\n")

    with pytest.raises(ValueError, match="other-distribution does not provide a local plugin"):
        plugin_wheel.uninstall_local_wheel("other-distribution")
    assert pip_calls == []

    plugin_wheel.uninstall_local_wheel("iotsploit-sample-summary")
    assert pip_calls == [
        ([plugin_wheel.sys.executable, "-m", "pip", "uninstall", "--yes", "iotsploit-sample-summary"], True)
    ]


def test_plugin_commands_discover_and_run_installed_local_plugins(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(tmp_path))
    add_distribution(tmp_path, "iotsploit-demo-plugin", DEMO_SCRIPT)
    add_distribution(tmp_path, "iotsploit-sample-summary", SUMMARY_ENTRY)
    calls = []

    def record(plugin_id):
        def run(ask):
            calls.append((plugin_id, ask))
            return ExploitResult(True, "Sample summary", {"record_count": 3})

        return run

    monkeypatch.setitem(sys.modules, "iotsploit_demo_plugin", SimpleNamespace(run_demo=record("iotsploit-demo")))
    monkeypatch.setitem(sys.modules, "iotsploit_sample_summary", SimpleNamespace(run=record("sample-summary")))
    interaction = object()
    monkeypatch.setattr(plugin_commands, "current_interaction", lambda: interaction)

    class Shell(cmd2.Cmd, ResourceCommands, PluginCommands):
        plugin_manager = SimpleNamespace(list_plugins=lambda: [])

    output = StringIO()
    shell = Shell(stdout=output)
    shell.onecmd_plus_hooks("plugin list")
    assert "Interactive Wheel Demo" in output.getvalue()
    assert "sample-summary" in output.getvalue()
    assert calls == []

    shell.onecmd_plus_hooks('plugin run "Interactive Wheel Demo"')
    shell.onecmd_plus_hooks("plugin run sample-summary")
    assert calls == [("iotsploit-demo", interaction), ("sample-summary", interaction)], output.getvalue()
    assert "Sample summary" in output.getvalue()
