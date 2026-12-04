"""Demo wheel inspection and install preflight use metadata before running pip."""

from importlib import metadata
from io import StringIO
from types import SimpleNamespace
from zipfile import ZipFile

import cmd2
import pytest

from iotsploit_cli import plugin_wheel
from iotsploit_cli.commands.plugin_commands import PluginCommands
from iotsploit_cli.commands.resource_commands import ResourceCommands
from iotsploit_core.core.exploit_spec import ExploitResult
from iotsploit_core.core.interaction_binding import bind_interaction

pytestmark = pytest.mark.unit

GREETING_SCRIPT = "[console_scripts]\niotsploit-demo = iotsploit_demo_plugin:main\n"
DEMO_SCRIPT = GREETING_SCRIPT + "[iotsploit.demo]\niotsploit-demo = iotsploit_demo_plugin:run_demo\n"
CORE = "iotsploit-core (>=0.0.11,<0.1)"


@pytest.fixture
def make_wheel(tmp_path):
    def build(*, script=DEMO_SCRIPT, python=">=3.10", requirements=(CORE,)):
        path = tmp_path / "iotsploit_demo_plugin-0.2.0-py3-none-any.whl"
        info = "iotsploit_demo_plugin-0.2.0.dist-info"
        headers = [
            "Metadata-Version: 2.1",
            "Name: iotsploit-demo-plugin",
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
    ({"script": ""}, "Expected the iotsploit-demo-plugin wheel"),
    ({"script": DEMO_SCRIPT + "[unexpected_group]\nother = example:main\n"}, "Expected the iotsploit-demo-plugin wheel"),
    ({"python": ">=90"}, "Wheel requires Python >=90"),
    ({"requirements": ("iotsploit-core (>=90)",)}, "Unsatisfied dependency iotsploit-core"),
    ({"requirements": (CORE, "unavailable-demo-dependency")}, "Missing dependency unavailable-demo-dependency"),
    ({"requirements": ()}, "must declare an iotsploit-core version requirement"),
])
def test_install_refuses_invalid_demo_metadata(make_wheel, pip_calls, options, reason):
    with pytest.raises(ValueError, match=reason):
        plugin_wheel.install_demo_wheel(make_wheel(**options))

    assert pip_calls == []


def test_install_refuses_existing_entry_point(make_wheel, pip_calls, monkeypatch):
    monkeypatch.setattr(plugin_wheel.metadata, "entry_points", lambda **kwargs: ("occupied",))

    with pytest.raises(ValueError, match="iotsploit-demo is already installed"):
        plugin_wheel.install_demo_wheel(make_wheel())

    assert pip_calls == []


@pytest.mark.parametrize("script", [GREETING_SCRIPT, DEMO_SCRIPT])
def test_install_uses_current_python_without_dependencies(make_wheel, pip_calls, script):
    path = make_wheel(script=script, requirements=(CORE, "unused-dependency; python_version >= '90'"))

    plugin_wheel.install_demo_wheel(path)

    assert pip_calls == [
        ([plugin_wheel.sys.executable, "-m", "pip", "install", "--no-deps", str(path)], True)
    ]


def test_uninstall_refuses_other_distribution(pip_calls):
    with pytest.raises(ValueError, match="Only iotsploit-demo-plugin"):
        plugin_wheel.uninstall_demo_wheel("other-distribution")

    assert pip_calls == []


def test_plugin_commands_discover_and_run_the_installed_demo(monkeypatch, tmp_path):
    dist_info = tmp_path / "iotsploit_demo_plugin-0.2.0.dist-info"
    dist_info.mkdir()
    (dist_info / "entry_points.txt").write_text(DEMO_SCRIPT, encoding="utf-8")
    original_distribution = metadata.distribution
    calls = []

    def distribution(name):
        if name == "iotsploit-demo-plugin":
            return metadata.PathDistribution(dist_info)
        return original_distribution(name)

    def load(entry):
        assert entry.value == "iotsploit_demo_plugin:run_demo"

        def run(ask):
            calls.append(ask)
            return ExploitResult(True, "Sample summary", {"record_count": 3})

        return run

    monkeypatch.setattr(metadata, "distribution", distribution)
    monkeypatch.setattr(metadata.EntryPoint, "load", load)

    class Shell(cmd2.Cmd, ResourceCommands, PluginCommands):
        plugin_manager = SimpleNamespace(list_plugins=lambda: [])

    output = StringIO()
    shell = Shell(stdout=output)
    shell.onecmd_plus_hooks("plugin list")
    assert "Interactive Wheel Demo" in output.getvalue()
    assert calls == []

    interaction = object()
    with bind_interaction(interaction):
        shell.onecmd_plus_hooks('plugin run "Interactive Wheel Demo"')
    assert calls == [interaction]
    assert "Sample summary" in output.getvalue()
