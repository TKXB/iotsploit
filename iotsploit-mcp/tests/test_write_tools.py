"""The MCP tools that change a target.

These check the shape of what reaches Django, not Django itself: the HTTP
client is a stand-in that records the call. What matters here is that the
whole model goes over the wire -- buses and edges included -- and that a
refusal comes back as a payload rather than an exception, because a tool that
raises tells the agent nothing it can act on.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from mcp.server.fastmcp import FastMCP

from iotsploit_mcp.adapters.django_http_client import DjangoHttpError
from iotsploit_mcp.tools.write import register_write_tools

pytestmark = pytest.mark.contract


class FakeClient:
    """Records posts. Raises whatever it was told to, like the real one does."""

    def __init__(self, error: Exception | None = None, response: dict[str, Any] | None = None):
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.timeouts: list[float | None] = []
        self.error = error
        self.response = response

    def post(
        self,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        self.calls.append((path, json or {}))
        self.timeouts.append(timeout_s)
        if self.error is not None:
            raise self.error
        return self.response if self.response is not None else {"status": "success"}


def _payload(result: Any) -> dict[str, Any]:
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        return result[1]
    if isinstance(result, list) and result:
        first = result[0]
        text = getattr(first, "text", None)
        if isinstance(text, str):
            return json.loads(text)
    raise AssertionError(f"Unexpected MCP call_tool result: {result!r}")


def tools(client: FakeClient) -> dict[str, Any]:
    mcp = FastMCP("test")
    register_write_tools(mcp, client_factory=lambda: client)
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def call(client: FakeClient, tool: str, **kwargs) -> Any:
    """`tool` rather than `name`, which is an argument of the tool itself."""
    mcp = FastMCP("test")
    register_write_tools(mcp, client_factory=lambda: client)
    return asyncio.run(mcp.call_tool(tool, kwargs))


def test_the_write_surface_is_exactly_these_eleven():
    """Deletion is absent on purpose. It is the one that is not recoverable."""
    assert set(tools(FakeClient())) == {
        "create_target",
        "edit_target",
        "select_target",
        "execute_plugin",
        "cancel_plugin_execution",
        "answer_plugin_input",
        "connect_device",
        "disconnect_device",
        "execute_device_command",
        "set_driver_enabled",
        "record_observations",
        "remote_login",
        "remote_open",
        "remote_close",
        "remote_write",
        "remote_exec",
        "remote_pull",
        "remote_push",
    }


def test_create_sends_the_topology(monkeypatch):
    client = FakeClient()

    call(
        client,
        "create_target",
        target_id="t1",
        name="Bench",
        type="router",
        components=[{"component_id": "c1", "name": "SoC", "type": "generic"}],
        buses=[{"bus_id": "b1", "name": "LAN", "type": "ethernet"}],
        edges=[{"source": "c1", "target": "b1", "relation": "bus_member"}],
    )

    path, payload = client.calls[0]
    assert path == "/api/create_target/"
    assert payload["buses"][0]["bus_id"] == "b1"
    assert payload["edges"][0]["relation"] == "bus_member"


def test_create_defaults_topology_to_empty_rather_than_omitting_it(monkeypatch):
    """Django reads these keys; leaving them out would rely on its defaults."""
    client = FakeClient()

    call(client, "create_target", target_id="t1", name="Bench")

    _, payload = client.calls[0]
    assert payload["buses"] == [] and payload["edges"] == []
    assert payload["components"] == [] and payload["properties"] == {}


def test_edit_passes_updates_through_untouched(monkeypatch):
    client = FakeClient()
    updates = {"buses": [{"bus_id": "b2", "name": "WAN", "type": "ethernet"}]}

    call(client, "edit_target", target_id="t1", updates=updates)

    path, payload = client.calls[0]
    assert path == "/api/edit_target/"
    assert payload == {"target_id": "t1", "updates": updates}


def test_select_posts_the_id(monkeypatch):
    client = FakeClient()

    call(client, "select_target", target_id="t1")

    assert client.calls[0] == ("/api/select_target/", {"target_id": "t1"})


def test_execute_plugin_posts_name_and_parameters(monkeypatch):
    client = FakeClient()
    parameters = {"interface": "can0", "duration": 10}

    call(client, "execute_plugin", plugin_name="can_sniff", parameters=parameters)

    assert client.calls[0] == (
        "/api/execute_plugin/",
        {"plugin_name": "can_sniff", "parameters": parameters},
    )


def test_execute_plugin_forwards_an_explicit_target(monkeypatch):
    """No new tool: the same one gains an argument, so an agent can avoid the
    global select_target mutation without the tool count changing."""
    client = FakeClient()

    call(
        client,
        "execute_plugin",
        plugin_name="CAN Frame Composer",
        parameters={"request": {"schema_version": 1}},
        target_id="bench_vehicle",
    )

    assert client.calls[0] == (
        "/api/execute_plugin/",
        {
            "plugin_name": "CAN Frame Composer",
            "parameters": {"request": {"schema_version": 1}},
            "target_id": "bench_vehicle",
        },
    )


def test_execute_plugin_omits_the_target_key_when_not_given(monkeypatch):
    """Existing callers must post exactly what they posted before, so the
    server's legacy current-target path still applies to them."""
    client = FakeClient()

    call(client, "execute_plugin", plugin_name="ip_scan", parameters={})

    assert "target_id" not in client.calls[0][1]


def test_execute_plugin_defaults_parameters_to_empty(monkeypatch):
    client = FakeClient()

    call(client, "execute_plugin", plugin_name="ip_scan")

    assert client.calls[0] == (
        "/api/execute_plugin/",
        {"plugin_name": "ip_scan", "parameters": {}},
    )


PORT_22 = {
    "protocol": "tcp",
    "subject_kind": "port",
    "subject_id": "22",
    "observed_property": "open",
    "value": {"banner": "OpenSSH 8.9"},
}


def test_record_observations_sends_the_scan_as_one_call(monkeypatch):
    client = FakeClient()

    call(
        client,
        "record_observations",
        target_id="zxd",
        agent="claude",
        scope_key="tcp:22,80,443",
        component_id="c_gateway",
        facts=[PORT_22],
    )

    path, payload = client.calls[0]
    assert path == "/api/record_observations/"
    assert payload["scope_key"] == "tcp:22,80,443"
    assert payload["component_id"] == "c_gateway"
    assert payload["facts"] == [PORT_22]


def test_record_observations_never_sends_a_source(monkeypatch):
    """The backend assigns it. A source here would come back as a 400 anyway."""
    client = FakeClient()

    call(client, "record_observations", target_id="zxd", agent="claude",
         scope_key="tcp:22", facts=[PORT_22])

    assert "source" not in client.calls[0][1]


def test_record_observations_claims_completeness_only_when_asked(monkeypatch):
    """A snapshot defines current state, so the flag has to travel explicitly."""
    client = FakeClient()

    call(client, "record_observations", target_id="zxd", agent="claude",
         scope_key="tcp:1-65535", facts=[PORT_22], is_complete=False)
    call(client, "record_observations", target_id="zxd", agent="claude",
         scope_key="tcp:22", facts=[PORT_22])

    assert client.calls[0][1]["is_complete"] is False
    assert client.calls[1][1]["is_complete"] is True


def test_record_observations_passes_an_empty_result_through(monkeypatch):
    """Finding nothing is a fact about the target, not a call to skip."""
    client = FakeClient()

    call(client, "record_observations", target_id="zxd", agent="claude",
         scope_key="tcp:1-1024", facts=[])

    assert client.calls[0][1]["facts"] == []


def test_execute_device_command_names_the_device_it_acts_on(monkeypatch):
    """Without device_id the backend cannot find the device and refuses."""
    client = FakeClient()

    call(client, "execute_device_command", driver_name="drv_esp32",
         device_id="esp32_0", command="get_version", args={"verbose": True})

    assert client.calls[0] == (
        "/api/execute_device_command/drv_esp32/",
        {"command": "get_version", "device_id": "esp32_0", "args": {"verbose": True}},
    )


def test_execute_device_command_defaults_args_to_empty(monkeypatch):
    client = FakeClient()

    call(client, "execute_device_command", driver_name="drv_esp32",
         device_id="esp32_0", command="reset")

    assert client.calls[0][1]["args"] == {}


def test_connect_device_posts_options_with_exec_timeout(monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_DJANGO_API_EXEC_TIMEOUT_S", "80.0")
    client = FakeClient()

    call(
        client,
        "connect_device",
        driver_name="drv_jlink",
        device_id="jlink_123",
        options={"target_device": "STM32F407VG", "interface": "swd"},
    )

    assert client.calls == [
        (
            "/api/devices/drv_jlink/jlink_123/connect/",
            {"options": {"target_device": "STM32F407VG", "interface": "swd"}},
        )
    ]
    assert client.timeouts == [80.0]


def test_connect_device_omits_unset_options_and_disconnect_posts_empty_body():
    client = FakeClient()

    call(client, "connect_device", driver_name="drv_esp32", device_id="esp32s3_001")
    call(client, "disconnect_device", driver_name="drv_esp32", device_id="esp32s3_001")

    assert client.calls == [
        ("/api/devices/drv_esp32/esp32s3_001/connect/", {}),
        ("/api/devices/drv_esp32/esp32s3_001/disconnect/", {}),
    ]


@pytest.mark.parametrize("tool_name", ["connect_device", "disconnect_device"])
def test_device_lifecycle_tools_reject_blank_identifiers(tool_name: str):
    client = FakeClient()

    res_driver = call(client, tool_name, driver_name=" ", device_id="esp32s3_001")
    res_device = call(client, tool_name, driver_name="drv_esp32", device_id=" ")

    assert client.calls == []
    assert "driver_name is required" in str(res_driver)
    assert "device_id is required" in str(res_device)


@pytest.mark.parametrize(("enabled", "path"), [
    (True, "/api/enable_driver/"),
    (False, "/api/disable_driver/"),
])
def test_set_driver_enabled_posts_to_the_matching_route(monkeypatch, enabled, path):
    client = FakeClient()

    call(client, "set_driver_enabled", driver_name="drv_esp32", enabled=enabled,
         description="bench test")

    assert client.calls[0] == (path, {"driver_name": "drv_esp32", "description": "bench test"})


def test_set_driver_enabled_omits_an_unset_description(monkeypatch):
    client = FakeClient()

    call(client, "set_driver_enabled", driver_name="drv_esp32", enabled=True)

    assert client.calls[0][1] == {"driver_name": "drv_esp32"}


def test_a_refusal_comes_back_as_a_payload_the_agent_can_read(monkeypatch):
    """A raising tool tells the agent nothing. The 400 and its reason do."""
    client = FakeClient(
        error=DjangoHttpError("HTTP 400", status_code=400,
                              response_text='{"error": "Invalid target: edge ... unknown source"}')
    )

    result = call(client, "create_target", target_id="t1", name="Bench")

    text = str(result)
    assert "400" in text
    assert "unknown source" in text


def test_execute_plugin_and_device_command_use_exec_timeout(monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_DJANGO_API_EXEC_TIMEOUT_S", "95.0")
    client = FakeClient()

    call(client, "execute_plugin", plugin_name="ip_scan", parameters={})
    call(client, "execute_device_command", driver_name="drv_esp32",
         device_id="esp32_0", command="reset")

    assert client.timeouts == [95.0, 95.0]


def test_execute_plugin_background_sets_async_without_mutating_caller(monkeypatch):
    client = FakeClient()
    params = {"interface": "wlan1"}

    call(client, "execute_plugin", plugin_name="Nmap LAN & Cross-Subnet Discovery",
         parameters=params, background=True)

    assert params == {"interface": "wlan1"}
    assert client.calls[0] == (
        "/api/execute_plugin/",
        {
            "plugin_name": "Nmap LAN & Cross-Subnet Discovery",
            "parameters": {"interface": "wlan1", "async": True},
        },
    )


def test_execute_plugin_docstring_guides_async_polling():
    doc = tools(FakeClient())["execute_plugin"].description or ""
    assert "get_plugin_execution" in doc
    assert "cancel_plugin_execution" in doc
    assert "answer_plugin_input" in doc
    assert "waiting_input" in doc
    assert "completed" in doc


def test_cancel_plugin_execution_posts_to_cancel_route():
    client = FakeClient()
    task_id = "11111111-2222-3333-4444-555555555555"

    call(client, "cancel_plugin_execution", task_id=task_id)
    call(client, "cancel_plugin_execution", task_id=task_id, reason="operator_stop")

    assert client.calls == [
        (f"/api/plugin-executions/{task_id}/cancel/", {}),
        (f"/api/plugin-executions/{task_id}/cancel/", {"reason": "operator_stop"}),
    ]


def test_cancel_plugin_execution_rejects_blank_task_id():
    client = FakeClient()

    result = call(client, "cancel_plugin_execution", task_id=" ")

    assert client.calls == []
    assert "task_id is required" in str(result)


@pytest.mark.parametrize("status_code", [404, 409])
def test_cancel_plugin_execution_returns_error_payload_on_404_or_409(status_code):
    client = FakeClient(
        error=DjangoHttpError(
            f"POST /api/plugin-executions/id/cancel/ failed: HTTP {status_code}",
            status_code=status_code,
            response_text='{"status": "conflict"}' if status_code == 409 else '{"status": "not_found"}',
        )
    )

    result = call(client, "cancel_plugin_execution", task_id="11111111-2222-3333-4444-555555555555")

    text = str(result)
    assert str(status_code) in text
    assert "error" in text


def test_cancel_plugin_execution_returns_error_payload_on_backend_error():
    client = FakeClient(error=DjangoHttpError("Django API not reachable"))

    result = call(client, "cancel_plugin_execution", task_id="11111111-2222-3333-4444-555555555555")

    assert "not reachable" in str(result)


def test_answer_plugin_input_docstring_requires_user_choice():
    doc = tools(FakeClient())["answer_plugin_input"].description or ""
    assert "waiting_input" in doc
    assert "never pick" in doc.lower()
    assert "get_plugin_execution" in doc


@pytest.mark.parametrize("value", ["default", True, 42])
def test_answer_plugin_input_posts_value_and_returns_accepted(value):
    client = FakeClient(response={"status": "accepted"})
    task_id = "11111111-2222-3333-4444-555555555555"
    request_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    body = _payload(
        call(
            client,
            "answer_plugin_input",
            task_id=task_id,
            request_id=request_id,
            value=value,
        )
    )

    assert body == {"status": "accepted"}
    assert client.calls == [
        (f"/api/plugin-executions/{task_id}/inputs/{request_id}/answer/", {"value": value}),
    ]


def test_answer_plugin_input_returns_invalid_on_400():
    client = FakeClient(
        error=DjangoHttpError(
            "POST /api/plugin-executions/e1/inputs/r1/answer/ failed: HTTP 400",
            status_code=400,
            response_text='{"status": "invalid", "errors": "Choice \'bogus\' is not one of the allowed options."}',
        )
    )

    body = _payload(
        call(client, "answer_plugin_input", task_id="e1", request_id="r1", value="bogus")
    )

    assert body == {
        "status": "invalid",
        "errors": "Choice 'bogus' is not one of the allowed options.",
    }


def test_answer_plugin_input_returns_not_found_on_404():
    client = FakeClient(
        error=DjangoHttpError(
            "POST /api/plugin-executions/missing/inputs/r1/answer/ failed: HTTP 404",
            status_code=404,
            response_text='{"status": "not_found"}',
        )
    )

    body = _payload(
        call(client, "answer_plugin_input", task_id="missing", request_id="r1", value="default")
    )

    assert body == {"status": "not_found"}


@pytest.mark.parametrize("reason", ["already_answered", "expired"])
def test_answer_plugin_input_returns_conflict_on_409(reason):
    client = FakeClient(
        error=DjangoHttpError(
            "POST /api/plugin-executions/e1/inputs/r1/answer/ failed: HTTP 409",
            status_code=409,
            response_text=json.dumps({"status": "conflict", "reason": reason}),
        )
    )

    body = _payload(
        call(client, "answer_plugin_input", task_id="e1", request_id="r1", value="default")
    )

    assert body == {"status": "conflict", "reason": reason}


@pytest.mark.parametrize(
    ("task_id", "request_id", "expected_msg"),
    [
        (" ", "r1", "task_id is required"),
        ("e1", " ", "request_id is required"),
    ],
)
def test_answer_plugin_input_rejects_blank_ids(task_id, request_id, expected_msg):
    client = FakeClient()

    body = _payload(
        call(client, "answer_plugin_input", task_id=task_id, request_id=request_id, value="default")
    )

    assert client.calls == []
    assert body == {"status": "invalid", "errors": expected_msg}


@pytest.mark.parametrize(
    ("exc", "expected_code"),
    [
        (DjangoHttpError("Django API not reachable"), "BackendUnreachable"),
        (
            DjangoHttpError(
                "POST /api/plugin-executions/e1/inputs/r1/answer/ failed: HTTP 500",
                status_code=500,
                response_text="Internal Server Error",
            ),
            "PluginFailed",
        ),
    ],
)
def test_answer_plugin_input_returns_error_payload_on_backend_error_or_500(exc, expected_code):
    client = FakeClient(error=exc)

    body = _payload(
        call(client, "answer_plugin_input", task_id="e1", request_id="r1", value="default")
    )

    assert body["status"] == "error"
    assert body["error"]["code"] == expected_code


def test_remote_tools_hide_login_credentials():
    registered = tools(FakeClient())
    assert {name for name in registered if name.startswith("remote_")} == {
        "remote_login", "remote_open", "remote_write", "remote_close", "remote_exec", "remote_pull", "remote_push"
    }
    assert set(registered["remote_open"].inputSchema["properties"]) == {"ticket"}


def test_remote_pull_and_push_forward_payloads():
    class RemoteClient(FakeClient):
        def __init__(self):
            super().__init__()
            self.remote_calls: list[tuple[str, dict[str, Any]]] = []

        def remote(self, action: str, **payload: Any) -> dict[str, Any]:
            self.remote_calls.append((action, payload))
            return {"status": "ok", "direction": action, "size_bytes": 4, "sha256": "abcd"}

    rc = RemoteClient()
    pull_res = _payload(call(rc, "remote_pull", sid="s1", remote_path="/tmp/a.bin", local_path="/tmp/out.bin"))
    push_res = _payload(call(rc, "remote_push", sid="s1", remote_path="/data/local/tmp/b.bin", file_path="remote_transfers/x.bin"))
    assert pull_res["status"] == "ok"
    assert push_res["status"] == "ok"
    assert rc.remote_calls == [
        ("pull", {"sid": "s1", "remote_path": "/tmp/a.bin", "local_path": "/tmp/out.bin"}),
        ("push", {"sid": "s1", "remote_path": "/data/local/tmp/b.bin", "file_path": "remote_transfers/x.bin"}),
    ]


def test_remote_login_opens_ssh_and_adb_sessions(tmp_path):
    class RemoteClient(FakeClient):
        def __init__(self):
            super().__init__()
            self.remote_calls: list[tuple[str, dict[str, Any]]] = []

        def remote(self, action: str, **payload: Any) -> dict[str, Any]:
            self.remote_calls.append((action, payload))
            if action == "login":
                return {"status": "ok", "ticket": "tkt-1"}
            return {"status": "ok", "session_id": "sid-1", "caps": {"files": True, "exec": True}, "commands": ["pwd"]}

    key_file = tmp_path / "id_test"
    key_file.write_text("PRIVATE-KEY-DATA", encoding="utf-8")

    ssh_client = RemoteClient()
    res = _payload(
        call(
            ssh_client,
            "remote_login",
            transport="ssh",
            host="10.8.0.3",
            user="tkxb",
            port=2222,
            key_path=str(key_file),
        )
    )
    assert res["session_id"] == "sid-1"
    assert ssh_client.remote_calls == [
        ("login", {"transport": "ssh", "host": "10.8.0.3", "user": "tkxb", "port": 2222, "key": "PRIVATE-KEY-DATA", "passphrase": None}),
        ("open", {"ticket": "tkt-1"}),
    ]

    adb_client = RemoteClient()
    res = _payload(call(adb_client, "remote_login", transport="adb", serial="USB01"))
    assert res["session_id"] == "sid-1"
    assert adb_client.remote_calls == [
        ("login", {"transport": "adb", "serial": "USB01"}),
        ("open", {"ticket": "tkt-1"}),
    ]

    remote_adb_client = RemoteClient()
    res = _payload(
        call(
            remote_adb_client,
            "remote_login",
            transport="adb",
            serial="58434cd2",
            host="192.168.1.1",
            port=5555,
        )
    )
    assert res["session_id"] == "sid-1"
    assert remote_adb_client.remote_calls == [
        ("login", {"transport": "adb", "serial": "58434cd2", "host": "192.168.1.1", "port": 5555}),
        ("open", {"ticket": "tkt-1"}),
    ]

    usb_client = RemoteClient()
    res = _payload(
        call(
            usb_client,
            "remote_login",
            transport="iotsploit-usb",
            host="10.8.0.5",
            port=5025,
        )
    )
    assert res["session_id"] == "sid-1"
    assert usb_client.remote_calls == [
        ("login", {"transport": "iotsploit-usb", "host": "10.8.0.5", "port": 5025}),
        ("open", {"ticket": "tkt-1"}),
    ]
