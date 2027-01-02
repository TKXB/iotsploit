"""Inspection mode must refuse active scanning, probing, and writes at the MCP boundary.

Protects the `IOTSPLOIT_MCP_READONLY=1` invariant:
- No active discovery (`scan_devices`, `list_devices`), no write tools, and no
  remote-session tools may register in read-only mode (with or without
  `IOTSPLOIT_REMOTE_TOKEN`).
- Every Phase 1 passive tool registered in read-only mode must execute without
  calling scanning routes, monitor attach/check routes, live CAN channel
  probes, or observation-write routes.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from mcp.server.fastmcp import FastMCP

from iotsploit_mcp.tools.read_only import register_read_only_tools

pytestmark = pytest.mark.contract

_REQUIRED_PASSIVE_TOOLS = {
    "system_status",
    "system_health",
    "get_priv_status",
    "get_console_logs",
    "list_urls",
    "list_plugins",
    "describe_plugin",
    "get_plugin_execution",
    "list_groups",
    "list_plugin_packages",
    "list_device_drivers",
    "describe_driver",
    "list_recovery_drivers",
    "list_known_devices",
    "device_info",
    "get_driver_states",
    "get_device_state",
    "list_targets",
    "get_target",
    "get_current_target",
    "get_target_types",
    "get_component_types",
    "get_facet_schemas",
    "get_current_observations",
    "inspect_can_log",
    "identify_can_bus_log",
    "firmware_list",
    "firmware_info",
    "fuzzer_list_campaigns",
    "fuzzer_campaign_status",
    "fuzzer_campaign_statistics",
    "fuzzer_results_summary",
    "fuzzer_artifacts",
    "fuzzer_logs",
    "fuzzer_files_tree",
    "get_tools_status",
    "get_tool_details",
    "list_files",
}

_FORBIDDEN_IN_READONLY = {
    "scan_devices",
    "list_devices",
    "connect_device",
    "disconnect_device",
    "execute_device_command",
    "set_driver_enabled",
    "create_target",
    "edit_target",
    "select_target",
    "execute_plugin",
    "cancel_plugin_execution",
    "answer_plugin_input",
    "record_observations",
    "remote_sessions",
    "remote_login",
    "remote_list",
    "remote_read",
    "remote_open",
    "remote_close",
    "remote_write",
    "remote_pull",
    "remote_push",
    "remote_exec",
    "list_monitors",
    "describe_monitor",
    "check_monitor",
}


class SentinelReadOnlyClient:
    """Fake HTTP client that fails loudly on any scan, attach, live CAN, or write call."""

    FORBIDDEN_PREFIXES = (
        "/api/scan_all_devices/",
        "/api/scan_device/",
        "/api/list_devices/",
        "/api/iot-fuzzer/monitors/",
        "/api/record_observations/",
        "/api/execute_plugin/",
        "/api/execute_device_command/",
        "/api/remote/",
    )

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def _assert_passive(self, path: str, payload: dict[str, Any] | None = None) -> None:
        for prefix in self.FORBIDDEN_PREFIXES:
            if path.startswith(prefix):
                raise AssertionError(f"Forbidden active/mutating route called in read-only mode: {path}")
        if path == "/api/identify_can_bus/" and isinstance(payload, dict) and payload.get("channel"):
            raise AssertionError("Live CAN channel probe attempted from read-only tool")

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._assert_passive(path)
        self.calls.append(("GET", path, dict(params or {})))
        return {"status": "success"}

    def post(self, path: str, *, json: dict[str, Any] | None = None) -> dict[str, Any]:
        self._assert_passive(path, json)
        self.calls.append(("POST", path, dict(json or {})))
        return {"status": "success"}


def _decode(result: Any) -> dict[str, Any]:
    content = result[0] if isinstance(result, tuple) else result
    return json.loads(content[0].text)


@pytest.mark.parametrize("remote_token", [None, "a" * 31, "a" * 32])
def test_inspection_mode_excludes_active_discovery_writes_and_remote_tools(
    monkeypatch, remote_token: str | None
):
    if remote_token is None:
        monkeypatch.delenv("IOTSPLOIT_REMOTE_TOKEN", raising=False)
    else:
        monkeypatch.setenv("IOTSPLOIT_REMOTE_TOKEN", remote_token)

    async def scenario():
        server = FastMCP("inspection-test")
        register_read_only_tools(server, read_only=True)

        tools = {tool.name for tool in await server.list_tools()}

        assert _REQUIRED_PASSIVE_TOOLS == tools
        assert tools.isdisjoint(_FORBIDDEN_IN_READONLY)
        for blocked in (
            "scan_devices",
            "list_devices",
            "remote_sessions",
            "remote_list",
            "remote_read",
            "cancel_plugin_execution",
        ):
            with pytest.raises(Exception, match="Unknown tool"):
                await server.call_tool(blocked, {})

    asyncio.run(scenario())


@pytest.mark.parametrize("remote_token", [None, "a" * 31, "a" * 32])
def test_read_write_mode_registers_discovery_and_remote_read_tools(
    monkeypatch, remote_token: str | None
):
    if remote_token is None:
        monkeypatch.delenv("IOTSPLOIT_REMOTE_TOKEN", raising=False)
    else:
        monkeypatch.setenv("IOTSPLOIT_REMOTE_TOKEN", remote_token)

    async def scenario():
        server = FastMCP("rw-test")
        register_read_only_tools(server, read_only=False)

        tools = {tool.name for tool in await server.list_tools()}

        expected = _REQUIRED_PASSIVE_TOOLS | {
            "scan_devices",
            "list_devices",
            "remote_sessions",
            "remote_list",
            "remote_read",
        }
        assert tools == expected

    asyncio.run(scenario())


def test_every_phase1_readonly_tool_passes_sentinel_without_scan_attach_live_or_write(monkeypatch):
    monkeypatch.delenv("IOTSPLOIT_REMOTE_TOKEN", raising=False)
    client = SentinelReadOnlyClient()

    async def scenario():
        server = FastMCP("sentinel-test")
        register_read_only_tools(server, client_factory=lambda: client, read_only=True)

        invocations = [
            ("system_status", {}),
            ("get_priv_status", {}),
            ("get_console_logs", {"lines": 25}),
            ("list_known_devices", {}),
            ("device_info", {}),
            ("list_recovery_drivers", {}),
            ("list_plugin_packages", {}),
            ("get_target_types", {}),
            ("get_component_types", {}),
            ("get_facet_schemas", {}),
            ("get_current_observations", {"target_id": "t1", "include_samples": True}),
            ("inspect_can_log", {"path": "capture.log"}),
            ("identify_can_bus_log", {"target_id": "t1", "path": "capture.log", "log_channel": "can0"}),
            ("fuzzer_list_campaigns", {}),
            ("fuzzer_logs", {"db_campaign_id": "1"}),
            ("fuzzer_files_tree", {}),
        ]
        for tool_name, kwargs in invocations:
            body = _decode(await server.call_tool(tool_name, kwargs))
            assert body["status"] == "success", f"{tool_name} failed: {body}"

    asyncio.run(scenario())
    assert len(client.calls) >= 16
