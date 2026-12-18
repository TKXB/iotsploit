"""User plugin wheel inspection, validation, discovery, and install preflight."""

import sys
from io import StringIO
from types import SimpleNamespace
from zipfile import ZipFile

import cmd2
import pytest

from iotsploit_cli.commands.plugin_commands import PluginCommands
from iotsploit_cli.commands.resource_commands import ResourceCommands
from iotsploit_core.core.exploit_spec import ExploitResult
from iotsploit_django.adapters import plugin_wheel

pytestmark = pytest.mark.unit

DEMO_ENTRY = "[iotsploit.demo]\nchecksum-tool = custom_checksum:run\n"
CUSTOM_ENTRY = "[iotsploit.custom]\nmy-custom-tool = custom_tool:run\n"
EXPLOIT_ENTRY = "[iotsploit.exploit_plugins]\ncustom_probe = custom_probe_pkg:ProbePlugin\n"
DRIVER_ENTRY = "[iotsploit.device_drivers]\ndrv_buspirate = custom_buspirate:BusPirateDriver\n"
CORE = "iotsploit-core (>=0.0.11,<0.1)"


@pytest.fixture
def make_wheel(tmp_path):
    def build(
        *,
        script=DEMO_ENTRY,
        python=">=3.10",
        requirements=(CORE,),
        name="custom-checksum",
        version="0.1.0",
        summary="Offline checksum utility",
        author="Ada Lovelace",
    ):
        stem = f"{name.replace('-', '_')}-{version}"
        path = tmp_path / f"{stem}-py3-none-any.whl"
        info = f"{stem}.dist-info"
        headers = [
            "Metadata-Version: 2.1",
            f"Name: {name}",
            f"Version: {version}",
            f"Summary: {summary}",
            f"Author: {author}",
            f"Requires-Python: {python}",
            *(f"Requires-Dist: {requirement}" for requirement in requirements),
        ]
        with ZipFile(path, "w") as wheel:
            wheel.writestr(f"{info}/METADATA", "\n".join(headers) + "\n")
            wheel.writestr(f"{info}/entry_points.txt", script)
            wheel.writestr("custom_checksum/__init__.py", "raise RuntimeError('imported!')")
        return path

    return build


def test_inspection_reads_metadata_without_import(make_wheel):
    wheel = plugin_wheel.inspect_wheel(make_wheel())

    assert wheel.name == "custom-checksum"
    assert wheel.version == "0.1.0"
    assert wheel.summary == "Offline checksum utility"
    assert wheel.author == "Ada Lovelace"
    assert wheel.requires_python == ">=3.10"
    assert wheel.requires_dist == [CORE]
    assert wheel.entry_points == {
        "iotsploit.demo": {"checksum-tool": "custom_checksum:run"},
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
    ({"script": ""}, "Expected at least one iotsploit\\.\\*"),
    ({"script": "[console_scripts]\nonly-cli = example:main\n"}, "Expected at least one"),
    ({"script": "[iotsploit.monitors]\nmy_mon = my_pkg:Mon\n"}, "Expected at least one"),
    ({"script": DEMO_ENTRY + "[unexpected_group]\nother = example:main\n"}, "Expected at least one"),
    ({"name": "iotsploit-exploits", "script": EXPLOIT_ENTRY}, "Cannot install over built-in package"),
    ({"name": "iotsploit-drivers", "script": DRIVER_ENTRY}, "Cannot install over built-in package"),
    ({"python": ">=90"}, "Wheel requires Python >=90"),
    ({"requirements": ("iotsploit-core (>=90)",)}, "Unsatisfied dependency iotsploit-core"),
    ({"requirements": (CORE, "unavailable-dependency")}, "Missing dependency unavailable-dependency"),
    ({"requirements": ()}, "must declare an iotsploit-core version requirement"),
])
def test_install_refuses_invalid_wheel_metadata(make_wheel, pip_calls, options, reason):
    with pytest.raises(ValueError, match=reason):
        plugin_wheel.install_local_wheel(make_wheel(**options))

    assert pip_calls == []


def test_install_refuses_existing_entry_point(make_wheel, pip_calls, monkeypatch):
    monkeypatch.setattr(plugin_wheel.metadata, "entry_points", lambda **kwargs: ("occupied",))

    with pytest.raises(ValueError, match="checksum-tool is already installed"):
        plugin_wheel.install_local_wheel(make_wheel())

    assert pip_calls == []


@pytest.mark.parametrize(("name", "script"), [
    ("custom-checksum", DEMO_ENTRY),
    ("custom-checksum", "[console_scripts]\ncustom-cli = custom_checksum:main\n" + DEMO_ENTRY),
    ("custom-tool-pkg", CUSTOM_ENTRY),
    ("custom-probe", EXPLOIT_ENTRY),
    ("custom-buspirate", DRIVER_ENTRY),
    ("custom-bundle", EXPLOIT_ENTRY + DRIVER_ENTRY),
])
def test_install_uses_current_python_without_dependencies(make_wheel, pip_calls, name, script):
    path = make_wheel(
        name=name,
        script=script,
        requirements=(CORE, "unused-dependency; python_version >= '90'"),
    )

    plugin_wheel.install_local_wheel(path)

    assert pip_calls == [
        ([plugin_wheel.sys.executable, "-m", "pip", "install", "--no-deps", str(path)], True)
    ]


def test_install_refuses_name_used_by_existing_plugin_or_driver(make_wheel, pip_calls):
    plugin_path = make_wheel(name="custom-checksum", script=DEMO_ENTRY)
    with pytest.raises(ValueError, match="Plugin name checksum-tool is already in use"):
        plugin_wheel.install_local_wheel(plugin_path, ["checksum-tool"])

    driver_path = make_wheel(name="custom-buspirate", script=DRIVER_ENTRY)
    with pytest.raises(ValueError, match="Driver name drv_buspirate is already in use"):
        plugin_wheel.install_local_wheel(driver_path, (), ["drv_buspirate"])

    assert pip_calls == []


def test_driver_wheel_metadata_and_local_plugin_isolation(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(tmp_path))
    add_distribution(tmp_path, "custom-buspirate", DRIVER_ENTRY, summary="Bus Pirate driver")
    add_distribution(tmp_path, "custom-bundle", EXPLOIT_ENTRY + DRIVER_ENTRY, summary="Combined suite")

    all_pkgs = {pkg["distribution"]: pkg for pkg in plugin_wheel.installed_plugin_packages()}
    assert all_pkgs["custom-buspirate"]["name"] == "drv_buspirate"
    assert all_pkgs["custom-buspirate"]["drivers"] == ["drv_buspirate"]
    assert all_pkgs["custom-buspirate"]["plugins"] == []
    assert all_pkgs["custom-buspirate"]["kinds"] == ["driver"]

    assert all_pkgs["custom-bundle"]["name"] == "custom-bundle"
    assert all_pkgs["custom-bundle"]["drivers"] == ["drv_buspirate"]
    assert all_pkgs["custom-bundle"]["plugins"] == ["custom_probe"]
    assert all_pkgs["custom-bundle"]["kinds"] == ["plugin", "driver"]

    drivers_only = {pkg["distribution"] for pkg in plugin_wheel.installed_plugin_packages(kind="driver")}
    assert {"custom-buspirate", "custom-bundle"} <= drivers_only

    plugins_only = {pkg["distribution"] for pkg in plugin_wheel.installed_plugin_packages(kind="plugin")}
    assert "custom-buspirate" not in plugins_only
    assert "custom-bundle" in plugins_only

    assert "drv_buspirate" not in plugin_wheel.installed_local_plugins()
    assert plugin_wheel.distribution_driver_entry_points("custom-buspirate") == ["drv_buspirate"]


def add_distribution(tmp_path, name, script, *, version="0.1.0", summary="Offline utility"):
    dist_info = tmp_path / f"{name.replace('-', '_')}-{version}.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        f"Name: {name}\nVersion: {version}\nSummary: {summary}\nRequires-Python: >=3.10\n",
        encoding="utf-8",
    )
    (dist_info / "entry_points.txt").write_text(script, encoding="utf-8")


def test_uninstall_accepts_user_wheel_and_refuses_other_or_builtin(monkeypatch, tmp_path, pip_calls):
    monkeypatch.syspath_prepend(str(tmp_path))
    add_distribution(tmp_path, "custom-checksum", DEMO_ENTRY)
    add_distribution(tmp_path, "custom-probe", EXPLOIT_ENTRY)
    add_distribution(tmp_path, "custom-buspirate", DRIVER_ENTRY)
    add_distribution(tmp_path, "other-distribution", "[unexpected_group]\nother = example:main\n")

    with pytest.raises(ValueError, match="Cannot uninstall built-in package iotsploit-exploits"):
        plugin_wheel.uninstall_local_wheel("iotsploit-exploits")
    with pytest.raises(ValueError, match="Cannot uninstall built-in package iotsploit-drivers"):
        plugin_wheel.uninstall_local_wheel("iotsploit-drivers")
    with pytest.raises(ValueError, match="other-distribution does not provide an IoTSploit plugin"):
        plugin_wheel.uninstall_local_wheel("other-distribution")
    assert pip_calls == []

    plugin_wheel.uninstall_local_wheel("custom-checksum")
    plugin_wheel.uninstall_local_wheel("custom-probe")
    plugin_wheel.uninstall_local_wheel("custom-buspirate")
    assert pip_calls == [
        ([plugin_wheel.sys.executable, "-m", "pip", "uninstall", "--yes", "custom-checksum"], True),
        ([plugin_wheel.sys.executable, "-m", "pip", "uninstall", "--yes", "custom-probe"], True),
        ([plugin_wheel.sys.executable, "-m", "pip", "uninstall", "--yes", "custom-buspirate"], True),
    ]


def test_plugin_commands_discover_and_run_installed_user_wheels(monkeypatch, tmp_path):
    from iotsploit_core.core.exploit_manager import ExploitPluginManager
    from iotsploit_core.core.interaction_binding import bind_interaction
    from iotsploit_core.domain.plugin import PluginMeta

    monkeypatch.syspath_prepend(str(tmp_path))
    add_distribution(tmp_path, "custom-checksum", DEMO_ENTRY)
    calls = []

    def run(ask):
        calls.append(ask)
        return ExploitResult(True, "Checksum OK", {"checked": 2})

    monkeypatch.setitem(sys.modules, "custom_checksum", SimpleNamespace(run=run))

    class _Repo:
        def __init__(self):
            self.items = {}

        def upsert(self, meta: PluginMeta):
            self.items[meta.name] = meta

        def list_enabled(self):
            return [m for m in self.items.values() if m.enabled]

        def disable_missing(self, discovered):
            return 0

    class _GroupRepo:
        def list_enabled_groups(self):
            return []

    mgr = ExploitPluginManager(
        plugin_repo=_Repo(),
        group_repo=_GroupRepo(),
        task_runner=None,
        plugins_dir=None,
    )
    interaction = object()

    class Shell(cmd2.Cmd, ResourceCommands, PluginCommands):
        plugin_manager = mgr
        target_manager = SimpleNamespace(get_current_target=lambda: None)

    output = StringIO()
    shell = Shell(stdout=output)
    shell.onecmd_plus_hooks("plugin list")
    assert "checksum-tool" in output.getvalue()
    assert "Offline utility" in output.getvalue()
    assert calls == []

    with bind_interaction(interaction):
        shell.onecmd_plus_hooks("plugin run checksum-tool")
    assert calls == [interaction], output.getvalue()
    assert "Checksum OK" in output.getvalue()
