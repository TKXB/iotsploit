"""Demo wheel inspection and install preflight use metadata before running pip."""

from zipfile import ZipFile

import pytest

from iotsploit_cli import plugin_wheel

pytestmark = pytest.mark.unit

DEMO_SCRIPT = "[console_scripts]\niotsploit-demo = iotsploit_demo_plugin:main\n"
CORE = "iotsploit-core (>=0.0.11,<0.1)"


@pytest.fixture
def make_wheel(tmp_path):
    def build(*, script=DEMO_SCRIPT, python=">=3.10", requirements=(CORE,)):
        path = tmp_path / "iotsploit_demo_plugin-0.1.0-py3-none-any.whl"
        info = "iotsploit_demo_plugin-0.1.0.dist-info"
        headers = [
            "Metadata-Version: 2.1",
            "Name: iotsploit-demo-plugin",
            "Version: 0.1.0",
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
    assert wheel.version == "0.1.0"
    assert wheel.requires_python == ">=3.10"
    assert wheel.requires_dist == [CORE]
    assert wheel.entry_points == {"console_scripts": {"iotsploit-demo": "iotsploit_demo_plugin:main"}}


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


def test_install_uses_current_python_without_dependencies(make_wheel, pip_calls):
    path = make_wheel(requirements=(CORE, "unused-dependency; python_version >= '90'"))

    plugin_wheel.install_demo_wheel(path)

    assert pip_calls == [
        ([plugin_wheel.sys.executable, "-m", "pip", "install", "--no-deps", str(path)], True)
    ]


def test_uninstall_refuses_other_distribution(pip_calls):
    with pytest.raises(ValueError, match="Only iotsploit-demo-plugin"):
        plugin_wheel.uninstall_demo_wheel("other-distribution")

    assert pip_calls == []
