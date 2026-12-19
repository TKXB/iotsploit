"""Unit tests for the code-derived ToolManager (no conf/tools.json)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from iotsploit_core.core import tool_manager as tm_mod
from iotsploit_core.core.tool_manager import SystemHealth, ToolManager, ToolStatus
from iotsploit_core.core.tool_service import FIRMWARE_TOOL_DECLARATIONS, NetworkToolService

pytestmark = pytest.mark.unit


def _make_fake_binary(directory: Path, name: str, version: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / name
    binary.write_text(f"#!/bin/sh\necho '{name} version {version}'\n", encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return binary


def test_starts_without_tools_json_and_derives_from_requirements(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bin_dir = tmp_path / "bin"
    fake_nmap = _make_fake_binary(bin_dir, "nmap", "7.94")
    monkeypatch.setenv("PATH", str(bin_dir))

    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))
    assert mgr.registry.list_tools() == []

    mgr.sync_from_requirements(
        plugin_requirements={
            "nmap_scan": ("binary:nmap",),
            "adb_check": ("binary:adb",),
        },
        driver_requirements={
            "drv_eth_vlan": ("platform:linux", "binary:nmcli", "privileged-helper"),
        },
        firmware_tools=FIRMWARE_TOOL_DECLARATIONS,
    )

    assert not (tmp_path / "conf" / "tools.json").exists()
    nmap = mgr.registry.get_tool("nmap")
    assert nmap is not None
    assert nmap.status == ToolStatus.AVAILABLE
    assert nmap.path == str(fake_nmap)
    assert nmap.version == "7.94"
    assert nmap.used_by == ["nmap_scan"]
    assert nmap.source == "plugin_requires"
    assert nmap.required is False
    assert nmap.description and nmap.description != "No description available"

    nmcli = mgr.registry.get_tool("nmcli")
    assert nmcli is not None
    assert nmcli.platforms == ["linux"]
    assert nmcli.used_by == ["drv_eth_vlan"]
    assert nmcli.source == "driver_requires"


def test_missing_optional_dependency_leaves_system_operable(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty_bin"))
    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))

    mgr.sync_from_requirements(
        plugin_requirements={"optional_plugin": ("binary:definitely_missing_optional_bin",)},
    )

    status = mgr.get_system_status()
    assert status.can_operate is True
    assert status.health == SystemHealth.DEGRADED
    assert status.missing_tools == 1
    assert status.required_missing == 0

    # A system-wide required tool marks the system critical when missing.
    mgr.add_tool("critical_sys_bin", required=True)
    critical_status = mgr.get_system_status()
    assert critical_status.can_operate is False
    assert critical_status.health == SystemHealth.CRITICAL
    assert critical_status.required_missing == 1


def test_platform_restricted_tools_excluded_from_missing_on_other_hosts(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    _make_fake_binary(bin_dir, "nmap", "7.95")
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setattr(tm_mod.platform, "system", lambda: "Darwin")

    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))
    mgr.sync_from_requirements(
        plugin_requirements={"nmap_scan": ("binary:nmap",)},
        driver_requirements={
            "drv_eth_vlan": ("platform:linux", "binary:nmcli", "privileged-helper"),
        },
    )

    assert mgr.is_applicable("nmap") is True
    assert mgr.is_applicable("nmcli") is False
    assert mgr.get_missing_tools() == []
    assert mgr.get_available_tools() == ["nmap"]
    assert mgr.get_category_info().tools == ["nmap"]

    health = mgr.get_system_status()
    assert health.total_tools == 1
    assert health.available_tools == 1
    assert health.missing_tools == 0
    assert health.health == SystemHealth.HEALTHY
    assert health.can_operate is True


def test_shared_owner_lifecycle_retains_row_until_last_owner_removed(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty_bin"))
    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))

    mgr.sync_from_requirements(
        plugin_requirements={
            "nmap_scan": ("binary:nmap",),
            "nmap_lan_scan": ("binary:nmap",),
        }
    )
    nmap = mgr.registry.get_tool("nmap")
    assert nmap is not None
    assert nmap.used_by == ["nmap_lan_scan", "nmap_scan"]

    # Remove one of two owners via re-sync: row must stay with the remaining owner.
    mgr.sync_from_requirements(
        plugin_requirements={
            "nmap_lan_scan": ("binary:nmap",),
        }
    )
    nmap_after_one = mgr.registry.get_tool("nmap")
    assert nmap_after_one is not None
    assert nmap_after_one.used_by == ["nmap_lan_scan"]

    # Remove the last owner: derived row is pruned cleanly.
    removed = mgr.unregister_owner("nmap_lan_scan")
    assert removed == ["nmap"]
    assert mgr.registry.get_tool("nmap") is None


def test_refresh_clears_stale_path_and_version_when_binary_moves(tmp_path, monkeypatch):
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    bin_a = _make_fake_binary(dir_a, "custom_probe", "1.0.0")
    monkeypatch.setenv("PATH", f"{dir_a}{os.pathsep}{dir_b}")

    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))
    mgr.sync_from_requirements(
        plugin_requirements={"probe_plugin": ("binary:custom_probe",)}
    )

    tool = mgr.registry.get_tool("custom_probe")
    assert tool is not None
    assert tool.status == ToolStatus.AVAILABLE
    assert tool.path == str(bin_a)
    assert tool.version == "1.0.0"

    # Move binary from dir_a to dir_b with a newer version.
    bin_a.unlink()
    bin_b = _make_fake_binary(dir_b, "custom_probe", "2.4.0")

    results = mgr.discover_tools(force_refresh=True)
    assert results["custom_probe"] == ToolStatus.AVAILABLE

    refreshed = mgr.registry.get_tool("custom_probe")
    assert refreshed is not None
    assert refreshed.path == str(bin_b)
    assert refreshed.version == "2.4.0"


def test_network_tool_service_drops_unused_preregistrations(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty_bin"))
    fresh_mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))
    monkeypatch.setattr(tm_mod, "get_tool_manager", lambda: fresh_mgr)
    monkeypatch.setattr("iotsploit_core.core.tool_service.get_tool_manager", lambda: fresh_mgr)

    NetworkToolService()

    names = set(fresh_mgr.registry.tools.keys())
    assert {"nmap", "hydra"} <= names
    assert not ({"masscan", "curl", "wget", "ping"} & names)


def test_stats_and_hints_work_without_tool_config_manager(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty_bin"))
    mgr = ToolManager(cache_path=str(tmp_path / ".tools_cache.json"))
    mgr.sync_from_requirements(
        plugin_requirements={"unknown_plugin": ("binary:my_custom_bin",)},
    )

    hints = mgr.get_install_hints()
    assert "my_custom_bin" in hints
    assert "my_custom_bin" in hints["my_custom_bin"]

    stats = mgr.get_config_stats()
    assert stats["total_tools"] == 1
    assert stats["optional_tools"] == 1
    assert stats["required_tools"] == 0
    assert stats["tools_by_source"] == {"plugin_requires": 1}
