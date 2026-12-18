"""Package management API contracts for user-authored plugin wheels."""

import os
from io import BytesIO
from types import SimpleNamespace
from zipfile import ZipFile

import django
import pytest
from django.apps import apps
from django.core.files.uploadedfile import SimpleUploadedFile

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from django.test import Client  # noqa: E402

from iotsploit_django.view_handlers import plugin_package_views as packages  # noqa: E402

pytestmark = pytest.mark.contract

_ROOT = "/api/plugin_packages/"


def _build_wheel_bytes(
    *,
    name="acme-offline-audit",
    version="0.1.0",
    summary="Offline audit utility",
    author="Ada Lovelace",
    python=">=3.10",
    requirements=("iotsploit-core (>=0.0.11,<0.1)",),
    entry_points="[iotsploit.demo]\noffline-audit = acme_offline_audit:run\n",
):
    stem = f"{name.replace('-', '_')}-{version}"
    filename = f"{stem}-py3-none-any.whl"
    info = f"{stem}.dist-info"
    headers = [
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
        f"Summary: {summary}",
        f"Author: {author}",
        f"Requires-Python: {python}",
        *(f"Requires-Dist: {req}" for req in requirements),
    ]
    buf = BytesIO()
    with ZipFile(buf, "w") as wheel:
        wheel.writestr(f"{info}/METADATA", "\n".join(headers) + "\n")
        wheel.writestr(f"{info}/entry_points.txt", entry_points)
        wheel.writestr("acme_offline_audit/__init__.py", "raise RuntimeError('must not import')")
    return filename, buf.getvalue()


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(packages, "_lease", packages.FileResourceLease(tmp_path / "locks"))
    return Client(enforce_csrf_checks=True)


def test_list_returns_installed_user_wheels_from_metadata(client, monkeypatch):
    sample = [
        {
            "distribution": "acme-offline-audit",
            "name": "offline-audit",
            "version": "0.1.0",
            "summary": "Offline audit utility",
            "author": "Ada Lovelace",
            "license": "",
            "requires_python": ">=3.10",
            "requires_dist": ["iotsploit-core (>=0.0.11,<0.1)"],
            "plugins": ["offline-audit"],
            "entry_points": [
                {
                    "group": "iotsploit.demo",
                    "name": "offline-audit",
                    "target": "acme_offline_audit:run",
                }
            ],
            "state": "installed",
        }
    ]
    monkeypatch.setattr(
        packages.plugin_wheel,
        "installed_plugin_packages",
        lambda **kwargs: sample,
    )

    response = client.get(_ROOT)
    assert response.status_code == 200
    assert response.json()["packages"] == sample

    detail = client.get(_ROOT + "acme-offline-audit/")
    assert detail.status_code == 200
    assert detail.json()["summary"] == "Offline audit utility"

    missing = client.get(_ROOT + "not-installed/")
    assert missing.status_code == 404


def test_review_reports_metadata_and_compatibility_without_importing(client, monkeypatch):
    monkeypatch.setattr(packages, "_existing_plugin_names", lambda: set())
    filename, raw = _build_wheel_bytes()
    upload = SimpleUploadedFile(filename, raw, content_type="application/octet-stream")

    response = client.post(_ROOT + "review/", {"wheel": upload})
    assert response.status_code == 200
    body = response.json()
    assert body["distribution"] == "acme-offline-audit"
    assert body["name"] == "offline-audit"
    assert body["version"] == "0.1.0"
    assert body["summary"] == "Offline audit utility"
    assert body["compatible"] is True
    assert body["reason"] is None

    bad_filename, bad_raw = _build_wheel_bytes(python=">=90")
    bad_upload = SimpleUploadedFile(bad_filename, bad_raw, content_type="application/octet-stream")
    bad_resp = client.post(_ROOT + "review/", {"wheel": bad_upload})
    assert bad_resp.status_code == 200
    assert bad_resp.json()["compatible"] is False
    assert "Python >=90" in bad_resp.json()["reason"]


@pytest.mark.parametrize("secure", [True, False], ids=["https", "remote-http"])
def test_install_and_uninstall_reload_plugin_manager(client, monkeypatch, secure):
    extra = {} if secure else {"HTTP_HOST": "10.8.0.10:8888", "REMOTE_ADDR": "192.0.2.2"}
    reloaded = []
    installed_state = []

    def fake_install(path, existing=()):
        wheel = packages.plugin_wheel.inspect_wheel(path)
        packages.plugin_wheel.validate_local_wheel(wheel, existing)
        installed_state.append(
            packages.plugin_wheel.describe_wheel_metadata(wheel) | {"state": "installed"}
        )
        return wheel

    def fake_uninstall(dist):
        installed_state.clear()
        return dist

    monkeypatch.setattr(packages, "_existing_plugin_names", lambda: set())
    monkeypatch.setattr(packages, "_reload_plugins", lambda: reloaded.append(True))
    monkeypatch.setattr(packages.plugin_wheel, "install_local_wheel", fake_install)
    monkeypatch.setattr(packages.plugin_wheel, "uninstall_local_wheel", fake_uninstall)
    monkeypatch.setattr(
        packages.plugin_wheel,
        "installed_plugin_packages",
        lambda **kwargs: list(installed_state),
    )

    filename, raw = _build_wheel_bytes()
    upload = SimpleUploadedFile(filename, raw, content_type="application/octet-stream")
    install_resp = client.post(_ROOT + "install/", {"wheel": upload}, secure=secure, **extra)
    assert install_resp.status_code == 200
    assert install_resp.json()["distribution"] == "acme-offline-audit"
    assert install_resp.json()["state"] == "installed"
    assert len(reloaded) == 1

    uninstall_resp = client.post(
        _ROOT + "acme-offline-audit/uninstall/", secure=secure, **extra
    )
    assert uninstall_resp.status_code == 200
    assert uninstall_resp.json() == {
        "distribution": "acme-offline-audit",
        "state": "uninstalled",
    }
    assert len(reloaded) == 2


def test_uninstall_refuses_builtin_distribution(client, monkeypatch):
    def never_reload():
        pytest.fail("reload should not run when uninstall is refused")

    monkeypatch.setattr(packages, "_reload_plugins", never_reload)
    for dist in ("iotsploit-exploits", "iotsploit-drivers"):
        response = client.post(_ROOT + f"{dist}/uninstall/")
        assert response.status_code == 409
        assert "built-in" in response.json()["message"]


def test_driver_wheel_review_install_filter_and_uninstall_reload_device_manager(client, monkeypatch):
    reloaded_plugins = []
    reloaded_drivers = []
    unloaded_drivers = []
    installed_state = []

    def fake_install(path, existing_plugins=(), existing_drivers=()):
        wheel = packages.plugin_wheel.inspect_wheel(path)
        packages.plugin_wheel.validate_local_wheel(wheel, existing_plugins, existing_drivers)
        installed_state.append(
            packages.plugin_wheel.describe_wheel_metadata(wheel) | {"state": "installed"}
        )
        return wheel

    def fake_uninstall(dist):
        installed_state.clear()
        return dist

    monkeypatch.setattr(packages, "_existing_plugin_names", lambda: set())
    monkeypatch.setattr(packages, "_existing_driver_names", lambda: {"drv_socketcan"})
    monkeypatch.setattr(packages, "_reload_plugins", lambda: reloaded_plugins.append(True))
    monkeypatch.setattr(packages, "_reload_drivers", lambda: reloaded_drivers.append(True))
    monkeypatch.setattr(packages, "_unload_drivers", lambda names: unloaded_drivers.extend(names))
    monkeypatch.setattr(packages.plugin_wheel, "install_local_wheel", fake_install)
    monkeypatch.setattr(packages.plugin_wheel, "uninstall_local_wheel", fake_uninstall)
    monkeypatch.setattr(
        packages.plugin_wheel,
        "distribution_driver_entry_points",
        lambda dist: ["drv_buspirate"] if dist == "acme-buspirate-driver" else [],
    )
    monkeypatch.setattr(
        packages.plugin_wheel,
        "installed_plugin_packages",
        lambda *, plugin_name_map=None, kind=None: [
            pkg for pkg in installed_state if not kind or kind in pkg.get("kinds", [])
        ],
    )

    # Collision with an existing driver is caught at review time.
    colliding_name, colliding_raw = _build_wheel_bytes(
        name="acme-socketcan-dup",
        entry_points="[iotsploit.device_drivers]\ndrv_socketcan = acme_dup:DupDriver\n",
    )
    review_dup = client.post(
        _ROOT + "review/",
        {"wheel": SimpleUploadedFile(colliding_name, colliding_raw, content_type="application/octet-stream")},
    )
    assert review_dup.status_code == 200
    assert review_dup.json()["compatible"] is False
    assert "drv_socketcan" in review_dup.json()["reason"]

    # Valid driver wheel reviews, installs, lists under ?kind=driver, and unloads before uninstall.
    filename, raw = _build_wheel_bytes(
        name="acme-buspirate-driver",
        summary="Bus Pirate SPI/I2C driver",
        entry_points="[iotsploit.device_drivers]\ndrv_buspirate = acme_buspirate:BusPirateDriver\n",
    )
    review = client.post(
        _ROOT + "review/",
        {"wheel": SimpleUploadedFile(filename, raw, content_type="application/octet-stream")},
    )
    assert review.status_code == 200
    assert review.json()["compatible"] is True
    assert review.json()["drivers"] == ["drv_buspirate"]
    assert review.json()["kinds"] == ["driver"]

    install_resp = client.post(
        _ROOT + "install/",
        {"wheel": SimpleUploadedFile(filename, raw, content_type="application/octet-stream")},
    )
    assert install_resp.status_code == 200
    assert install_resp.json()["distribution"] == "acme-buspirate-driver"
    assert install_resp.json()["drivers"] == ["drv_buspirate"]
    assert reloaded_drivers == [True]
    assert reloaded_plugins == []

    assert len(client.get(_ROOT + "?kind=driver").json()["packages"]) == 1
    assert len(client.get(_ROOT + "?kind=plugin").json()["packages"]) == 0
    assert client.get(_ROOT + "?kind=bogus").status_code == 400

    uninstall_resp = client.post(_ROOT + "acme-buspirate-driver/uninstall/")
    assert uninstall_resp.status_code == 200
    assert unloaded_drivers == ["drv_buspirate"]
    assert len(reloaded_drivers) == 2


@pytest.mark.django
def test_plugin_inventory_drops_previously_registered_monitor_entries(db, monkeypatch, tmp_path):
    from importlib import metadata

    from iotsploit_core.core.exploit_manager import ExploitPluginManager
    from iotsploit_core.core.monitoring.kind import MonitorContext, load_monitor_kinds
    from iotsploit_django.adapters.django.plugins.models import Plugin
    from iotsploit_django.adapters.django.plugins.repos import DjangoPluginMetaRepository, DjangoPluginGroupRepository
    from iotsploit_django.view_handlers import plugin_views

    monitor_targets = {
        "mcu_core": "iotsploit_django.iot_fuzzer.monitor_kinds:McuCore",
        "usb_status": "iotsploit_django.iot_fuzzer.monitor_kinds:UsbStatus",
    }
    monitor_entries = [
        metadata.EntryPoint(name, target, "iotsploit.monitors")
        for name, target in monitor_targets.items()
    ]
    entries = metadata.EntryPoints([
        *monitor_entries,
        metadata.EntryPoint("offline-audit", "acme_offline_audit:run", "iotsploit.custom"),
    ])
    monkeypatch.setattr(metadata, "entry_points", lambda **filters: entries.select(**filters))
    for entry in monitor_entries:
        Plugin.objects.create(name=entry.name, module_path=f"ep://{entry.group}::{entry.name}", enabled=True)

    manager = ExploitPluginManager(
        plugin_repo=DjangoPluginMetaRepository(),
        group_repo=DjangoPluginGroupRepository(),
        task_runner=None,
        plugins_dir=tmp_path,
    )
    monkeypatch.setattr(plugin_views, "get_exploit_plugin_manager", lambda: manager)
    response = Client().get("/api/list_plugin_info/")
    monitor_kinds = load_monitor_kinds(MonitorContext(driver_classes=dict))

    assert response.status_code == 200
    assert {row["name"] for row in response.json()["plugins"]} == {"offline-audit"}
    assert set(Plugin.objects.filter(enabled=False).values_list("name", flat=True)) >= monitor_targets.keys()
    assert {kind.KIND for kind in monitor_kinds} == monitor_targets.keys()


def test_exploit_manager_discovers_and_runs_demo_entry_point(monkeypatch):
    from iotsploit_core.core.exploit_manager import ExploitPluginManager
    from iotsploit_core.core.exploit_spec import ExploitResult
    from iotsploit_core.domain.plugin import PluginMeta

    class _Repo:
        def __init__(self):
            self.items = {}

        def upsert(self, meta: PluginMeta):
            self.items[meta.name] = meta

        def list_enabled(self):
            return [m for m in self.items.values() if m.enabled]

        def disable_missing(self, discovered):
            disabled = 0
            for name, meta in list(self.items.items()):
                if name not in discovered and meta.enabled:
                    self.items[name] = PluginMeta(
                        name=meta.name, module_path=meta.module_path, enabled=False
                    )
                    disabled += 1
            return disabled

    class _GroupRepo:
        def list_enabled_groups(self):
            return []

    called_with = []

    class _FakeEntryPoint:
        name = "offline-audit"
        group = "iotsploit.demo"
        value = "acme_offline_audit:run"
        dist = SimpleNamespace(
            version="0.1.0",
            metadata={
                "Name": "acme-offline-audit",
                "Summary": "Offline audit utility",
                "Author": "Ada Lovelace",
            },
        )

        def load(self):
            def _run(ask):
                called_with.append(ask)
                return ExploitResult(True, "Audited 4 records.", {"checked": 4})

            return _run

    ep = _FakeEntryPoint()
    monkeypatch.setattr(
        ExploitPluginManager,
        "_iter_entry_points",
        staticmethod(lambda group: [ep] if group == "iotsploit.demo" else []),
    )

    mgr = ExploitPluginManager(
        plugin_repo=_Repo(),
        group_repo=_GroupRepo(),
        task_runner=None,
        plugins_dir=None,
    )
    info = mgr.list_plugin_info()
    assert "offline-audit" in info
    assert info["offline-audit"]["Version"] == "0.1.0"
    assert info["offline-audit"]["Description"] == "Offline audit utility"
    assert info["offline-audit"]["Package"] == "acme-offline-audit"
    assert info["offline-audit"]["Interactive"] is True
    assert called_with == []  # discovery never imports or executes the wheel

    fake_interaction = object()
    result = mgr.execute_plugin("offline-audit", interaction=fake_interaction)
    assert called_with == [fake_interaction]
    assert result == {"success": True, "message": "Audited 4 records.", "data": {"checked": 4}}


def test_exploit_manager_discovers_custom_group_for_callable_and_base_plugin(monkeypatch):
    from iotsploit_core.core.base_plugin import BasePlugin
    from iotsploit_core.core.exploit_manager import ExploitPluginManager
    from iotsploit_core.core.exploit_spec import ExploitResult
    from iotsploit_core.domain.plugin import PluginMeta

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

    class _CustomClassPlugin(BasePlugin):
        def __init__(self):
            super().__init__({"Name": "custom-class-tool"})

        def execute(self, target=None, parameters=None):
            return ExploitResult(True, "Class plugin ran.", {"kind": "class"})

    class _CustomEntryPoint:
        def __init__(self, name, loader):
            self.name = name
            self.group = "iotsploit.custom"
            self.value = f"custom_pkg:{name}"
            self.dist = SimpleNamespace(
                version="0.2.0",
                metadata={"Name": "custom-pkg", "Summary": f"Summary for {name}"},
            )
            self._loader = loader

        def load(self):
            return self._loader()

    eps = [
        _CustomEntryPoint(
            "custom-fn-tool",
            lambda: lambda ask: ExploitResult(True, "Fn plugin ran.", {"kind": "fn"}),
        ),
        _CustomEntryPoint("custom-class-tool", lambda: _CustomClassPlugin),
    ]
    monkeypatch.setattr(
        ExploitPluginManager,
        "_custom_plugin_groups",
        staticmethod(lambda: ["iotsploit.custom"]),
    )
    monkeypatch.setattr(
        ExploitPluginManager,
        "_iter_entry_points",
        staticmethod(lambda group: eps if group == "iotsploit.custom" else []),
    )

    mgr = ExploitPluginManager(
        plugin_repo=_Repo(),
        group_repo=_GroupRepo(),
        task_runner=None,
        plugins_dir=None,
    )
    info = mgr.list_plugin_info()
    assert "custom-fn-tool" in info
    assert "custom-class-tool" in info

    fake_interaction = object()
    assert mgr.execute_plugin("custom-fn-tool", interaction=fake_interaction) == {
        "success": True,
        "message": "Fn plugin ran.",
        "data": {"kind": "fn"},
    }
    assert mgr.execute_plugin("custom-class-tool", interaction=fake_interaction) == {
        "success": True,
        "message": "Class plugin ran.",
        "data": {"kind": "class"},
    }
