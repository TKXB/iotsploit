"""End-to-end Django HTTP & contract tests for Tools Status and System Health."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import django
import pytest
from django.test import Client

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
django.setup()

from iotsploit_core.core import tool_manager as tm_mod  # noqa: E402
from iotsploit_core.core.tool_manager import ToolManager  # noqa: E402
from iotsploit_django.composition_root import wiring  # noqa: E402
from iotsploit_django.view_handlers import tool_views  # noqa: E402

pytestmark = pytest.mark.contract


def _make_fake_binary(directory: Path, name: str, version: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / name
    binary.write_text(f"#!/bin/sh\necho '{name} version {version}'\n", encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return binary


def _wire_fake_managers(
    monkeypatch,
    tmp_path,
    *,
    plugins,
    drivers,
    plugin_metadata=None,
    driver_metadata=None,
):
    """Wire a hermetic ToolManager + fake plugin/driver managers with no JSON files."""
    plugin_metadata = plugin_metadata or {}
    driver_metadata = driver_metadata or {}
    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))
    fake_exploit_mgr = SimpleNamespace(
        plugin_registry={
            name: {
                "requirements": tuple(reqs),
                **(
                    {"tool_metadata": plugin_metadata[name]}
                    if name in plugin_metadata
                    else {}
                ),
            }
            for name, reqs in plugins.items()
        }
    )
    fake_device_mgr = SimpleNamespace(
        driver_requirements={name: tuple(reqs) for name, reqs in drivers.items()},
        driver_tool_metadata={name: meta for name, meta in driver_metadata.items()},
    )

    monkeypatch.setattr(tool_views, "get_tool_manager", lambda: mgr)
    monkeypatch.setattr(wiring, "get_tool_manager", lambda: mgr)
    monkeypatch.setattr(wiring, "get_exploit_plugin_manager", lambda: fake_exploit_mgr)
    monkeypatch.setattr(wiring, "get_device_driver_manager", lambda: fake_device_mgr)
    return mgr, fake_exploit_mgr, fake_device_mgr


def test_tools_status_and_system_health_start_without_json(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bin_dir = tmp_path / "bin"
    _make_fake_binary(bin_dir, "nmap", "7.94")
    monkeypatch.setenv("PATH", str(bin_dir))

    _wire_fake_managers(
        monkeypatch,
        tmp_path,
        plugins={
            "nmap_scan": ("binary:nmap",),
            "nmap_lan_scan": ("binary:nmap",),
            "optional_missing_plugin": ("binary:definitely_missing_optional_bin",),
        },
        drivers={
            "drv_eth_vlan": ("platform:linux", "binary:nmcli", "privileged-helper"),
        },
    )

    client = Client()
    status_resp = client.get("/api/tools_status/")
    assert status_resp.status_code == 200
    body = status_resp.json()

    assert body["status"] == "success"
    # Missing optional dependencies (hydra, firmware tools, etc.) leave the system operable.
    assert body["system_health"]["can_operate"] is True
    assert body["system_health"]["missing_critical_tools"] == 0
    assert body["system_health"]["status"] == "degraded"

    tools_by_name = {t["name"]: t for t in body["tools"]["all"]}
    assert "nmap" in tools_by_name
    assert tools_by_name["nmap"]["available"] is True
    assert tools_by_name["nmap"]["required"] is False
    assert tools_by_name["nmap"]["used_by"] == ["nmap_lan_scan", "nmap_scan"]
    assert tools_by_name["nmap"]["source"] == "plugin_requires"
    assert tools_by_name["nmap"]["description"] != "No description available"
    assert "masscan" not in tools_by_name
    assert "curl" not in tools_by_name

    # System health endpoint contract check (used by iotsploit-mcp).
    health_resp = client.get("/api/system_health/")
    assert health_resp.status_code == 200
    health_body = health_resp.json()
    assert health_body["status"] == "success"
    report = health_body["health_report"]
    assert report["can_operate"] is True
    assert report["system_health"] == "degraded"
    assert report["summary"]["required_missing"] == 0
    assert "nmap" in report["tools"]["available"]
    assert "definitely_missing_optional_bin" in report["tools"]["missing"]
    assert "queue_status" in report


def test_shared_owner_removal_and_last_owner_pruning_over_http(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    _make_fake_binary(bin_dir, "nmap", "7.94")
    monkeypatch.setenv("PATH", str(bin_dir))

    _, fake_exploit_mgr, _ = _wire_fake_managers(
        monkeypatch,
        tmp_path,
        plugins={
            "nmap_scan": ("binary:nmap",),
            "nmap_lan_scan": ("binary:nmap",),
        },
        drivers={},
    )

    client = Client()

    # Both owners present.
    detail_1 = client.get("/api/tools/nmap/").json()
    assert detail_1["tool"]["used_by"] == ["nmap_lan_scan", "nmap_scan"]

    # Drop one owner: shared row stays with remaining owner.
    fake_exploit_mgr.plugin_registry.pop("nmap_scan")
    detail_2 = client.get("/api/tools/nmap/").json()
    assert detail_2["tool"]["used_by"] == ["nmap_lan_scan"]

    # Drop second (last) owner: row disappears from list and detail returns 404.
    fake_exploit_mgr.plugin_registry.pop("nmap_lan_scan")
    status_after = client.get("/api/tools_status/").json()
    assert "nmap" not in {t["name"] for t in status_after["tools"]["all"]}
    assert client.get("/api/tools/nmap/").status_code == 404


def test_move_binary_and_refresh_updates_both_list_and_detail(tmp_path, monkeypatch):
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    bin_a = _make_fake_binary(dir_a, "moved_tool", "1.2.3")
    monkeypatch.setenv("PATH", f"{dir_a}{os.pathsep}{dir_b}")

    _wire_fake_managers(
        monkeypatch,
        tmp_path,
        plugins={"moved_plugin": ("binary:moved_tool",)},
        drivers={},
    )

    client = Client()
    initial_list = client.get("/api/tools_status/").json()
    initial_row = next(t for t in initial_list["tools"]["all"] if t["name"] == "moved_tool")
    assert initial_row["path"] == str(bin_a)
    assert initial_row["version"] == "1.2.3"

    # Move binary to dir_b with a new version.
    bin_a.unlink()
    bin_b = _make_fake_binary(dir_b, "moved_tool", "3.0.1")

    refresh_resp = client.post("/api/tools/refresh/")
    assert refresh_resp.status_code == 200
    assert refresh_resp.json()["discovery_results"]["moved_tool"] == "available"

    updated_list = client.get("/api/tools_status/").json()
    updated_row = next(t for t in updated_list["tools"]["all"] if t["name"] == "moved_tool")
    assert updated_row["available"] is True
    assert updated_row["path"] == str(bin_b)
    assert updated_row["version"] == "3.0.1"

    updated_detail = client.get("/api/tools/moved_tool/").json()
    assert updated_detail["status"] == "success"
    assert updated_detail["tool"]["available"] is True
    assert updated_detail["tool"]["path"] == str(bin_b)
    assert updated_detail["tool"]["version"] == "3.0.1"


def test_linux_only_tool_excluded_from_missing_counts_on_macos(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    _make_fake_binary(bin_dir, "nmap", "7.94")
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setattr(tm_mod.platform, "system", lambda: "Darwin")

    _wire_fake_managers(
        monkeypatch,
        tmp_path,
        plugins={"nmap_scan": ("binary:nmap",)},
        drivers={"drv_eth_vlan": ("platform:linux", "binary:nmcli", "privileged-helper")},
    )
    # Exclude firmware tools to isolate the linux-only driver check cleanly.
    monkeypatch.setattr(wiring, "FIRMWARE_TOOL_DECLARATIONS", {})

    client = Client()
    body = client.get("/api/tools_status/").json()
    names = [t["name"] for t in body["tools"]["all"]]
    assert names == ["nmap"]
    assert "nmcli" not in body["tools"]["missing"]
    assert body["system_health"]["status"] == "healthy"
    assert body["system_health"]["missing_tools"] == 0
    assert body["system_health"]["can_operate"] is True


def test_owner_declared_metadata_and_bad_plugin_isolation_over_http(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    _make_fake_binary(bin_dir, "frida-ps", "16.5.2")
    monkeypatch.setenv("PATH", str(bin_dir))

    _wire_fake_managers(
        monkeypatch,
        tmp_path,
        plugins={
            "frida_ps": ("binary:frida-ps",),
            "broken_wheel": ("binary:broken_bin",),
        },
        drivers={},
        plugin_metadata={
            "frida_ps": {
                "frida-ps": {
                    "description": "Frida process listing CLI",
                    "install_hint": "pip install frida-tools",
                    "min_version": "16.0",
                }
            },
            "broken_wheel": ["not-a-mapping"],
        },
    )
    monkeypatch.setattr(wiring, "FIRMWARE_TOOL_DECLARATIONS", {})

    client = Client()
    status_body = client.get("/api/tools_status/").json()
    tools_by_name = {t["name"]: t for t in status_body["tools"]["all"]}
    assert tools_by_name["frida-ps"]["available"] is True
    assert tools_by_name["frida-ps"]["description"] == "Frida process listing CLI"
    assert tools_by_name["frida-ps"]["install_hint"] == "pip install frida-tools"
    assert tools_by_name["broken_bin"]["description"] == "External binary 'broken_bin' used by broken_wheel"

    detail_body = client.get("/api/tools/frida-ps/").json()
    assert detail_body["status"] == "success"
    assert detail_body["tool"]["min_version"] == "16.0"
    assert detail_body["tool"]["install_hint"] == "pip install frida-tools"
