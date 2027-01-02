"""The read-only tool that reads back observations.

Covers the one piece of logic in it: MCP has no way to express "argument
absent", so empty strings stand in for it, and an empty string reaching Django
as `?source=` would filter for a source named "" and always return nothing.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from mcp.server.fastmcp import FastMCP

from iotsploit_mcp.adapters.django_http_client import DjangoHttpError
from iotsploit_mcp.tools import read_only as read_only_mod
from iotsploit_mcp.tools.read_only import register_read_only_tools

pytestmark = pytest.mark.contract


class FakeClient:
    """Records gets and returns configured or default results."""

    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.posts: list[str] = []
        self.responses = responses or {}

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((path, params or {}))
        if path in self.responses:
            value = self.responses[path]
            if isinstance(value, list):
                value = value.pop(0) if len(value) > 1 else value[0]
            if isinstance(value, Exception):
                raise value
            return value
        return {"status": "success", "observations": []}

    def post(self, path: str, *, json: dict[str, Any] | None = None) -> dict[str, Any]:
        self.posts.append(path)
        if not hasattr(self, "post_payloads"):
            self.post_payloads = []
        self.post_payloads.append((path, json))
        if path in self.responses:
            value = self.responses[path]
            if isinstance(value, Exception):
                raise value
            return value
        return {"status": "success"}


def _payload(result: Any) -> dict[str, Any]:
    content = result[0] if isinstance(result, tuple) else result
    return json.loads(content[0].text)


def call(client: FakeClient, tool: str, **kwargs) -> Any:
    mcp = FastMCP("test")
    register_read_only_tools(mcp, client_factory=lambda: client)
    return asyncio.run(mcp.call_tool(tool, kwargs))


def test_observations_are_readable_over_mcp():
    """Writing facts an agent cannot read back would be half a capability."""
    client = FakeClient()

    call(client, "get_current_observations", target_id="zxd")

    assert client.calls[0] == ("/api/get_current_observations/", {"target_id": "zxd"})


def test_an_unset_filter_is_omitted_rather_than_sent_empty():
    client = FakeClient()

    call(client, "get_current_observations", target_id="zxd", source="", protocol="can")

    _, params = client.calls[0]
    assert params == {"target_id": "zxd", "protocol": "can"}


def test_every_filter_travels_when_given():
    client = FakeClient()

    call(
        client,
        "get_current_observations",
        target_id="zxd",
        component_id="c_gateway",
        source="agent:claude",
        protocol="tcp",
        subject_kind="port",
    )

    _, params = client.calls[0]
    assert params["component_id"] == "c_gateway"
    assert params["source"] == "agent:claude"
    assert params["subject_kind"] == "port"


@pytest.mark.parametrize(
    ("tool", "arguments", "path"),
    [
        ("scan_devices", {"driver_name": "all"}, "/api/scan_all_devices/"),
        ("scan_devices", {"driver_name": "can driver"}, "/api/scan_device/can%20driver/"),
        ("list_devices", {}, "/api/list_devices/"),
    ],
)
def test_device_discovery_uses_authenticated_post_routes(tool: str, arguments: dict[str, str], path: str):
    client = FakeClient()

    call(client, tool, **arguments)

    assert client.posts == [path]


def test_get_plugin_execution_returns_execution_state():
    task_id = "11111111-2222-3333-4444-555555555555"
    expected = {
        "execution_id": task_id,
        "plugin_name": "Nmap LAN & Cross-Subnet Discovery",
        "status": "completed",
        "result": {"hosts": ["192.168.1.1"]},
        "error": None,
    }
    client = FakeClient({f"/api/plugin-executions/{task_id}/": expected})

    body = _payload(call(client, "get_plugin_execution", task_id=task_id))

    assert client.calls == [(f"/api/plugin-executions/{task_id}/", {})]
    assert body == expected


def test_get_plugin_execution_rejects_blank_task_id():
    client = FakeClient()

    body = _payload(call(client, "get_plugin_execution", task_id="   "))

    assert client.calls == []
    assert body == {
        "status": "error",
        "message": "task_id is required",
        "error": {"code": "PluginFailed", "message": "task_id is required"},
    }


def test_get_plugin_execution_surfaces_404_and_backend_errors():
    task_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    not_found_client = FakeClient(
        {
            f"/api/plugin-executions/{task_id}/": DjangoHttpError(
                f"GET /api/plugin-executions/{task_id}/ failed: HTTP 404",
                status_code=404,
                response_text='{"status": "not_found"}',
            )
        }
    )

    body_404 = _payload(call(not_found_client, "get_plugin_execution", task_id=task_id))
    assert body_404["status"] == "error"
    assert body_404["status_code"] == 404
    assert body_404["error"]["code"] == "PluginFailed"
    assert body_404["error"]["message"] == body_404["message"]
    assert "not_found" in body_404["response_text"]

    down_client = FakeClient(
        {f"/api/plugin-executions/{task_id}/": DjangoHttpError("Django API not reachable")}
    )
    body_err = _payload(call(down_client, "get_plugin_execution", task_id=task_id))
    assert body_err["status"] == "error"
    assert body_err["error"] == {
        "code": "BackendUnreachable",
        "message": "Django API not reachable",
    }
    assert "not reachable" in body_err["message"]


@pytest.mark.parametrize(
    ("exc", "expected_code"),
    [
        (DjangoHttpError("timed out after 5.0s (GET /api/system_health/)", code="BackendTimeout"), "BackendTimeout"),
        (DjangoHttpError("POST /api/x failed: HTTP 409: Already running", status_code=409), "PluginBlocked"),
    ],
)
def test_mcp_tool_error_payload_preserves_error_code_and_message(exc, expected_code):
    client = FakeClient({"/api/system_health/": exc})

    body = _payload(call(client, "system_health"))

    assert body["status"] == "error"
    assert body["error"] == {"code": expected_code, "message": str(exc)}


def test_system_status_reports_plugin_executions_and_renames_tool_queue():
    client = FakeClient(
        {
            "/api/system_health/": {
                "status": "success",
                "health_report": {
                    "system_health": "healthy",
                    "queue_status": {"total_tasks": 0, "running_tasks": 0},
                },
            },
            "/api/plugin-executions/active/": {
                "status": "success",
                "active_count": 1,
                "active": [
                    {
                        "execution_id": "11111111-2222-3333-4444-555555555555",
                        "plugin_name": "Nmap LAN & Cross-Subnet Discovery",
                        "status": "running",
                        "created_at": "2026-12-17T05:00:00Z",
                        "started_at": "2026-12-17T05:00:01Z",
                    }
                ],
            },
            "/api/plugin-executions/pending/": {
                "status": "success",
                "pending": [],
            },
        }
    )

    body = _payload(call(client, "system_status"))

    assert body["status"] == "success"
    report = body["django"]["health_report"]
    assert "queue_status" not in report
    assert report["tool_queue"] == {"total_tasks": 0, "running_tasks": 0}
    assert body["plugin_executions"] == {
        "active_count": 1,
        "active": [
            {
                "execution_id": "11111111-2222-3333-4444-555555555555",
                "plugin_name": "Nmap LAN & Cross-Subnet Discovery",
                "status": "running",
                "created_at": "2026-12-17T05:00:00Z",
                "started_at": "2026-12-17T05:00:01Z",
            }
        ],
        "pending_inputs": [],
        "pending_input_count": 0,
    }


def test_system_status_falls_back_when_active_endpoint_is_unavailable():
    client = FakeClient(
        {
            "/api/system_health/": {"status": "success", "health_report": {}},
            "/api/plugin-executions/active/": DjangoHttpError("HTTP 404", status_code=404),
            "/api/plugin-executions/pending/": {
                "status": "success",
                "pending": [{"execution_id": "e1", "request_id": "r1"}],
            },
        }
    )

    body = _payload(call(client, "system_status"))

    assert body["status"] == "success"
    assert body["plugin_executions"] == {
        "active_count": None,
        "active": [],
        "pending_inputs": [{"execution_id": "e1", "request_id": "r1"}],
        "pending_input_count": 1,
    }


def test_get_plugin_execution_wait_zero_returns_immediately(monkeypatch):
    task_id = "11111111-2222-3333-4444-555555555555"
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr(read_only_mod.asyncio, "sleep", fake_sleep)
    client = FakeClient({f"/api/plugin-executions/{task_id}/": {"execution_id": task_id, "status": "running"}})

    body = _payload(call(client, "get_plugin_execution", task_id=task_id, wait_s=0))

    assert body["status"] == "running"
    assert len(client.calls) == 1
    assert sleeps == []


@pytest.mark.parametrize("terminal_status", ["completed", "failed", "waiting_input"])
def test_get_plugin_execution_waits_until_stop_status(monkeypatch, terminal_status):
    task_id = "11111111-2222-3333-4444-555555555555"
    now = [100.0]
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        now[0] += delay

    monkeypatch.setattr(read_only_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(read_only_mod.asyncio, "sleep", fake_sleep)

    final_payload: dict[str, Any] = {"execution_id": task_id, "status": terminal_status}
    if terminal_status == "waiting_input":
        final_payload["pending_request"] = {"request_id": "req-1", "title": "Choose"}

    client = FakeClient(
        {
            f"/api/plugin-executions/{task_id}/": [
                {"execution_id": task_id, "status": "queued"},
                {"execution_id": task_id, "status": "running"},
                final_payload,
            ]
        }
    )

    body = _payload(call(client, "get_plugin_execution", task_id=task_id, wait_s=10))

    assert body["status"] == terminal_status
    assert len(client.calls) == 3
    assert sleeps == [1.0, 1.0]


def test_get_plugin_execution_keeps_waiting_when_waiting_input_has_no_pending_request(monkeypatch):
    task_id = "11111111-2222-3333-4444-555555555555"
    now = [100.0]
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        now[0] += delay

    monkeypatch.setattr(read_only_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(read_only_mod.asyncio, "sleep", fake_sleep)

    client = FakeClient(
        {
            f"/api/plugin-executions/{task_id}/": [
                {"execution_id": task_id, "status": "waiting_input", "pending_request": None},
                {"execution_id": task_id, "status": "completed", "pending_request": None, "result": {"ok": True}},
            ]
        }
    )

    body = _payload(call(client, "get_plugin_execution", task_id=task_id, wait_s=10))

    assert body["status"] == "completed"
    assert len(client.calls) == 2
    assert sleeps == [1.0]


def test_get_plugin_execution_stops_at_wait_deadline_and_clamps_max(monkeypatch):
    task_id = "11111111-2222-3333-4444-555555555555"
    now = [0.0]
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        now[0] += delay

    monkeypatch.setattr(read_only_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(read_only_mod.asyncio, "sleep", fake_sleep)

    client = FakeClient({f"/api/plugin-executions/{task_id}/": {"execution_id": task_id, "status": "running"}})

    body = _payload(call(client, "get_plugin_execution", task_id=task_id, wait_s=999))

    assert body["status"] == "running"
    assert sum(sleeps) == pytest.approx(60.0)
    assert len(client.calls) == 61


def test_get_plugin_execution_docstring_guides_waiting_input_answer():
    mcp = FastMCP("test")
    register_read_only_tools(mcp, client_factory=lambda: FakeClient({}))
    tool_map = {t.name: t for t in asyncio.run(mcp.list_tools())}
    doc = tool_map["get_plugin_execution"].description or ""
    assert "waiting_input" in doc
    assert "answer_plugin_input" in doc
    assert "never pick" in doc.lower()


def test_get_device_state_queries_encoded_route():
    expected = {
        "status": "success",
        "driver": "drv_esp32",
        "device_id": "esp32s3_001",
        "state": "connected",
        "driver_enabled": True,
        "known": True,
    }
    client = FakeClient({"/api/devices/drv_esp32/esp32s3_001/state/": expected})

    body = _payload(call(client, "get_device_state", driver_name="drv_esp32", device_id="esp32s3_001"))

    assert client.calls == [("/api/devices/drv_esp32/esp32s3_001/state/", {})]
    assert body == expected


@pytest.mark.parametrize(
    ("driver_name", "device_id", "expected_msg"),
    [
        ("  ", "esp32s3_001", "driver_name is required"),
        ("drv_esp32", "  ", "device_id is required"),
    ],
)
def test_get_device_state_rejects_blank_identifiers(driver_name: str, device_id: str, expected_msg: str):
    client = FakeClient()

    body = _payload(call(client, "get_device_state", driver_name=driver_name, device_id=device_id))

    assert client.calls == []
    assert body["status"] == "error"
    assert body["message"] == expected_msg


@pytest.mark.parametrize(
    ("tool_name", "expected_path"),
    [
        ("get_target_types", "/api/get_target_types/"),
        ("get_component_types", "/api/get_component_types/"),
        ("get_facet_schemas", "/api/get_facet_schemas/"),
        ("get_priv_status", "/api/priv_status/"),
        ("list_known_devices", "/api/devices/known/"),
        ("list_recovery_drivers", "/api/recovery/drivers/"),
        ("fuzzer_files_tree", "/api/iot-fuzzer/results/files/tree/"),
    ],
)
def test_phase1_parameterless_get_tools_hit_expected_routes(tool_name: str, expected_path: str):
    client = FakeClient({expected_path: {"status": "success", "marker": tool_name}})

    body = _payload(call(client, tool_name))

    assert client.calls == [(expected_path, {})]
    assert body == {"status": "success", "marker": tool_name}


def test_get_console_logs_clamps_lines_and_omits_blank_filters():
    client = FakeClient({"/api/console_logs/": {"status": "success", "logs": []}})

    call(client, "get_console_logs", lines=9999, level="  ", since="")
    call(client, "get_console_logs", lines=0, level="ERROR", since="2027-01-01T00:00:00Z")

    assert client.calls == [
        ("/api/console_logs/", {"lines": 500}),
        ("/api/console_logs/", {"lines": 1, "level": "ERROR", "since": "2027-01-01T00:00:00Z"}),
    ]


def test_get_current_observations_forwards_include_samples_only_when_true():
    client = FakeClient()

    call(client, "get_current_observations", target_id="zxd", include_samples=False)
    call(client, "get_current_observations", target_id="zxd", include_samples=True)

    assert client.calls == [
        ("/api/get_current_observations/", {"target_id": "zxd"}),
        ("/api/get_current_observations/", {"target_id": "zxd", "include_samples": "true"}),
    ]


def test_system_status_folds_in_backend_health_and_tolerates_failure():
    ok_client = FakeClient(
        {
            "/api/system_health/": {"status": "success", "health_report": {}},
            "/api/plugin-executions/active/": {"status": "success", "active_count": 0, "active": []},
            "/api/plugin-executions/pending/": {"status": "success", "pending": []},
            "/api/health/": {"version": "0.0.11", "api_version": 1, "runtime": "local", "checks": {"database": "ok"}},
        }
    )
    body = _payload(call(ok_client, "system_status"))
    assert body["backend_health"] == {
        "version": "0.0.11",
        "api_version": 1,
        "runtime": "local",
        "checks": {"database": "ok"},
    }

    fail_client = FakeClient(
        {
            "/api/system_health/": {"status": "success", "health_report": {}},
            "/api/plugin-executions/active/": {"status": "success", "active_count": 0, "active": []},
            "/api/plugin-executions/pending/": {"status": "success", "pending": []},
            "/api/health/": DjangoHttpError("HTTP 503", status_code=503),
        }
    )
    fallback_body = _payload(call(fail_client, "system_status"))
    assert fallback_body["status"] == "success"
    assert fallback_body["backend_health"] is None


def test_list_plugin_packages_forwards_kind_only_when_set():
    client = FakeClient({"/api/plugin_packages/": {"packages": []}})

    call(client, "list_plugin_packages")
    call(client, "list_plugin_packages", kind="driver")

    assert client.calls == [
        ("/api/plugin_packages/", {}),
        ("/api/plugin_packages/", {"kind": "driver"}),
    ]


def test_inspect_can_log_validates_path_and_posts_payload():
    client = FakeClient({"/api/inspect_can_log/": {"status": "success", "format": "candump", "frames": 5}})

    blank = _payload(call(client, "inspect_can_log", path="   "))
    assert blank["status"] == "error"
    assert blank["message"] == "path is required"
    assert client.posts == []

    ok = _payload(call(client, "inspect_can_log", path="can/capture.log"))
    assert ok["format"] == "candump"
    assert client.post_payloads == [("/api/inspect_can_log/", {"path": "can/capture.log"})]


def test_identify_can_bus_log_is_strictly_log_only_and_validates_inputs():
    client = FakeClient({"/api/identify_can_bus/": {"status": "success", "outcome": "winner"}})

    assert _payload(call(client, "identify_can_bus_log", target_id=" ", path="a.log"))["message"] == "target_id is required"
    assert _payload(call(client, "identify_can_bus_log", target_id="t1", path=" "))["message"] == "path is required"
    assert client.posts == []

    call(client, "identify_can_bus_log", target_id="bench", path="capture.log")
    call(client, "identify_can_bus_log", target_id="bench", path="capture.log", log_channel="can1")

    assert client.post_payloads == [
        ("/api/identify_can_bus/", {"target_id": "bench", "path": "capture.log"}),
        ("/api/identify_can_bus/", {"target_id": "bench", "path": "capture.log", "log_channel": "can1"}),
    ]
    assert all("channel" not in payload for _, payload in client.post_payloads)


def test_fuzzer_list_campaigns_and_logs_clamp_and_forward_params():
    client = FakeClient(
        {
            "/api/iot-fuzzer/testing/campaigns/": {
                "status": "success",
                "campaigns": [{"db_campaign_id": 7, "campaign_uuid": "uuid-7"}],
            },
            "/api/iot-fuzzer/results/logs/list/": {"status": "success", "logs": []},
            "/api/iot-fuzzer/results/artifacts/": {"status": "success", "artifacts": []},
            "/api/iot-fuzzer/results/analysis/summary/": {"status": "success", "summary": {}},
        }
    )

    discovered = _payload(call(client, "fuzzer_list_campaigns", status="running", limit=500))
    db_id = discovered["campaigns"][0]["db_campaign_id"]
    assert db_id == 7

    call(client, "fuzzer_logs", db_campaign_id=db_id, category="error", page=0, page_size=999)
    call(client, "fuzzer_logs", db_campaign_id="42")
    call(client, "fuzzer_logs")
    call(client, "fuzzer_artifacts", campaign_id=db_id)
    call(client, "fuzzer_results_summary", campaign_id=db_id)

    assert client.calls == [
        ("/api/iot-fuzzer/testing/campaigns/", {"limit": 200, "status": "running"}),
        ("/api/iot-fuzzer/results/logs/list/", {"page": 1, "page_size": 200, "campaign_id": "7", "category": "error"}),
        ("/api/iot-fuzzer/results/logs/list/", {"page": 1, "page_size": 50, "campaign_id": "42"}),
        ("/api/iot-fuzzer/results/logs/list/", {"page": 1, "page_size": 50}),
        ("/api/iot-fuzzer/results/artifacts/", {"campaign_id": "7"}),
        ("/api/iot-fuzzer/results/analysis/summary/", {"campaign_id": "7"}),
    ]
