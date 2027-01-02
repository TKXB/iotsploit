"""Contract tests for MCP Phase 1 passive Django endpoints.

Protects the invariants introduced in Option 1 (Phase 1 [1A]-[1E]):
- `GET /api/device_info/` works without calling missing `Pi_Mgr.Instance().pi_info()`
  and never returns Wi-Fi passwords or credential fields.
- `GET /api/devices/known/` reads driver caches without calling `scan_devices()`
  or `driver.scan()`.
- `GET /api/console_logs/` bounds returned line counts and redacts bearer tokens
  and credential key-value pairs.
- `GET /api/iot-fuzzer/testing/campaigns/` maps both numeric `db_campaign_id`
  and runtime `campaign_uuid`.
"""

from __future__ import annotations

import json
import os
from collections import deque
from types import SimpleNamespace

import django
import pytest
from django.apps import apps

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from django.test import Client, RequestFactory  # noqa: E402

from iotsploit_core.core.device_spec import DeviceState  # noqa: E402
from iotsploit_core.domain.device import Device, DeviceType  # noqa: E402
import iotsploit_django.view_handlers.console_logs_views as console_views  # noqa: E402
import iotsploit_django.view_handlers.device_views as device_views  # noqa: E402
from iotsploit_django.iot_fuzzer import views_campaign  # noqa: E402

pytestmark = [pytest.mark.django, pytest.mark.contract]


def test_device_info_succeeds_and_omits_credentials(monkeypatch):
    dummy_wifi_password = "super-secret-wifi-pw"

    class FakePiMonitor:
        def get_system_info(self):
            return {
                "uname": SimpleNamespace(system="Linux", release="6.6.0", machine="x86_64"),
                "hostname": "test-rig",
                "ip_addresses": {"lo": "127.0.0.1"},
                "admin_wifi": {"SSID": "bench-ap", "PASSWD": dummy_wifi_password},
            }

        def pi_info(self):
            return {"admin_wifi": {"SSID": "bench-ap", "PASSWD": dummy_wifi_password}}

        def get_cpu_temperature(self):
            return "42.0°C"

        def get_battery_status(self):
            return {"status": "No battery detected"}

    monkeypatch.setattr(device_views, "Pi_Mgr", FakePiMonitor)

    response = Client().get("/api/device_info/")
    payload = response.json()

    assert response.status_code == 200
    assert payload["status"] == "success"
    assert payload["hostname"] == "test-rig"
    assert payload["cpu_temperature"] == "42.0°C"
    serialized = json.dumps(payload, ensure_ascii=False).lower()
    assert dummy_wifi_password not in serialized
    assert "passwd" not in serialized
    assert "password" not in serialized
    assert "wifi密码" not in serialized
    assert Client().post("/api/device_info/").status_code == 405


def test_list_known_devices_returns_cached_devices_without_scanning(monkeypatch):
    cached_device = Device(
        device_id="esp32_001",
        name="ESP32 Bench",
        device_type=DeviceType.USB,
    )

    class SentinelDriver:
        def __init__(self):
            self._devices = {"esp32_001": cached_device}

        def scan(self):
            raise AssertionError("driver.scan() must never be called by list_known_devices")

    class SentinelManager:
        def list_drivers(self):
            return ["drv_esp32"]

        def scan_devices(self, driver_name):
            raise AssertionError("scan_devices() must never be called by list_known_devices")

        def get_driver_instance(self, driver_name):
            return SentinelDriver() if driver_name == "drv_esp32" else None

        def is_driver_enabled(self, driver_name):
            return True

        def get_device_state(self, driver_name, device_id):
            return DeviceState.DISCOVERED

    monkeypatch.setattr(device_views, "get_device_driver_manager", lambda: SentinelManager())

    response = Client().get("/api/devices/known/")
    payload = response.json()

    assert response.status_code == 200
    assert payload["status"] == "success"
    assert len(payload["devices"]) == 1
    assert payload["devices"][0]["device_id"] == "esp32_001"
    assert payload["devices"][0]["driver"] == "drv_esp32"
    assert payload["devices"][0]["state"] == "discovered"
    assert payload["devices"][0]["source"] == "cached"
    assert Client().post("/api/devices/known/").status_code == 405


def test_console_logs_bounds_lines_and_redacts_secrets(monkeypatch):
    escaped_json_line = "2027-01-01 00:01:05 | INFO | json | " + json.dumps(
        {
            "password": 'json-pw"ESCAPED_DOUBLE_TAIL\\end',
            "Authorization": 'Bearer tok"BEARER_ESCAPED_TAIL',
            "user": "alice",
        }
    )
    escaped_single_line = (
        "2027-01-01 00:01:06 | INFO | dict | "
        "{'token': 'single\\'ESCAPED_SINGLE_TAIL', 'secret': 'trailing-bs\\\\', 'keep': 'ok'}"
    )
    fake_buf = deque(
        [
            f"2027-01-01 00:00:00 | INFO | test | line {i}"
            for i in range(600)
        ]
        + [
            "2027-01-01 00:01:00 | INFO | auth | Authorization: Bearer supersecrettoken12345",
            "2027-01-01 00:01:01 | INFO | auth | Authorization: Bearer abc",
            "2027-01-01 00:01:02 | WARNING | remote | IOTSPLOIT_REMOTE_TOKEN=deadbeef0123456789 password=mysecret",
            '2027-01-01 00:01:03 | INFO | json | {"password": "json-pw-val", "Authorization": "Bearer s1"}',
            "2027-01-01 00:01:04 | INFO | dict | {'token': 'dict-tok-val', 'api_key': 'k-secret'}",
            escaped_json_line,
            escaped_single_line,
        ]
    )
    monkeypatch.setattr(console_views, "console_log_buffer", fake_buf)

    response = Client().get("/api/console_logs/", {"lines": "9999"})
    payload = response.json()

    assert response.status_code == 200
    assert payload["returned"] == console_views.MAX_CONSOLE_LOG_LINES
    joined = "\n".join(payload["logs"])
    for secret in (
        "supersecrettoken12345",
        "Bearer abc",
        "deadbeef0123456789",
        "mysecret",
        "json-pw-val",
        "Bearer s1",
        "dict-tok-val",
        "k-secret",
        "json-pw",
        "ESCAPED_DOUBLE_TAIL",
        "BEARER_ESCAPED_TAIL",
        "ESCAPED_SINGLE_TAIL",
        "trailing-bs",
    ):
        assert secret not in joined
    assert "Bearer [REDACTED]" in joined
    assert "IOTSPLOIT_REMOTE_TOKEN=[REDACTED]" in joined
    assert "password=[REDACTED]" in joined
    assert '"password": [REDACTED]' in joined
    assert "'token': [REDACTED]" in joined
    assert '"user": "alice"' in joined
    assert "'keep': 'ok'" in joined

    bad = Client().get("/api/console_logs/", {"lines": "abc"})
    assert bad.status_code == 400


def test_fuzzer_files_tree_does_not_create_missing_root_and_skips_symlinks(tmp_path):
    from iotsploit_django.tools.iot_fuzzer_service import IoTFuzzerService

    service = IoTFuzzerService.get_instance()

    missing_root = tmp_path / "does_not_exist"
    empty_tree = service.get_files_tree(str(missing_root))
    assert not missing_root.exists()
    assert empty_tree["tree"] == []
    assert empty_tree["total_files"] == 0
    assert empty_tree["total_size"] == 0

    results_root = tmp_path / "fuzzer_results"
    results_root.mkdir()
    (results_root / "crash.bin").write_bytes(b"1234")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("leaked-secret", encoding="utf-8")
    (results_root / "linked_dir").symlink_to(outside_dir)
    (results_root / "linked_file.txt").symlink_to(outside_dir / "secret.txt")

    tree = service.get_files_tree(str(results_root))
    names = [item["name"] for item in tree["tree"]]
    assert names == ["crash.bin"]
    assert tree["total_files"] == 1
    assert tree["total_size"] == 4


def test_fuzzer_files_tree_rejects_symlinked_root_before_traversal(monkeypatch, tmp_path):
    from iotsploit_core.utils import helpers as core_helpers
    from iotsploit_django.tools.iot_fuzzer_service import IoTFuzzerService

    outside_dir = tmp_path / "outside_target"
    outside_dir.mkdir()
    (outside_dir / "outside_secret.txt").write_text("top-secret", encoding="utf-8")

    linked_root = tmp_path / "fuzzer_results"
    linked_root.symlink_to(outside_dir)

    monkeypatch.setattr(core_helpers, "runtime_dir", lambda: tmp_path)
    monkeypatch.setattr(
        os,
        "scandir",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("os.scandir must not be called for a symlinked fuzzer_results root")
        ),
    )

    service = IoTFuzzerService.get_instance()
    with pytest.raises(ValueError, match="symlink"):
        service.get_files_tree(str(linked_root))
    with pytest.raises(ValueError, match="symlink"):
        service.get_files_tree(f"{linked_root}/")

    response = Client().get("/api/iot-fuzzer/results/files/tree/")
    payload = response.json()
    assert response.status_code == 400
    assert payload["status"] == "error"
    assert "outside_secret.txt" not in json.dumps(payload)


def test_fuzzer_list_campaigns_returns_db_id_and_uuid_mapping(db):
    from iotsploit_django.adapters.django.iot_fuzzer.models import FuzzingCampaign

    c1 = FuzzingCampaign.objects.create(
        name="UART Sweep",
        status="completed",
        protocol_type="uart",
        campaign_uuid="11111111-2222-3333-4444-555555555555",
        total_cases=10,
        passed_cases=9,
        failed_cases=1,
    )
    FuzzingCampaign.objects.create(
        name="CAN Sweep",
        status="running",
        protocol_type="can",
        campaign_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    )

    response = Client().get("/api/iot-fuzzer/testing/campaigns/", {"status": "completed"})
    payload = response.json()

    assert response.status_code == 200
    assert payload["status"] == "success"
    assert payload["total_count"] == 1
    assert payload["campaigns"][0]["db_campaign_id"] == c1.id
    assert payload["campaigns"][0]["campaign_uuid"] == "11111111-2222-3333-4444-555555555555"
    assert payload["campaigns"][0]["name"] == "UART Sweep"

    assert views_campaign.list_campaigns(RequestFactory().post("/")).status_code == 405
    assert Client().get("/api/iot-fuzzer/testing/campaigns/", {"limit": "nope"}).status_code == 400


def test_mcp_readonly_tools_against_django_views_never_scan_attach_open_live_or_write(
    monkeypatch, tmp_path, django_test_database
):
    """End-to-end sentinel: real MCP read_only=True tools -> real Django HTTP views."""
    import asyncio
    from mcp.server.fastmcp import FastMCP

    from iotsploit_core.utils import helpers as core_helpers
    from iotsploit_django.adapters.django.iot_fuzzer.models import FuzzingCampaign
    from iotsploit_django.adapters.django.observation_repository import ObservationRepository
    from iotsploit_django.composition_root import wiring
    import iotsploit_django.view_handlers.can_views as can_views
    import iotsploit_django.view_handlers.recovery_views as recovery_views
    from iotsploit_mcp.tools.read_only import register_read_only_tools
    from iotsploit_protocols.canbus.logfile import LogReadStats

    # Missing fuzzer results root must remain absent (no mkdir on read).
    missing_runtime = tmp_path / "missing_runtime"
    monkeypatch.setattr(core_helpers, "runtime_dir", lambda: missing_runtime)

    campaign = FuzzingCampaign.objects.create(
        name="Bench Campaign",
        status="completed",
        protocol_type="uart",
        campaign_uuid="22222222-3333-4444-5555-666666666666",
    )

    # Prepare an uploaded CAN log confined to UPLOAD_DIR.
    monkeypatch.setattr(can_views, "UPLOAD_DIR", str(tmp_path))
    log_file = tmp_path / "bench.log"
    log_file.write_text("(0.0) can0 100#01\n", encoding="utf-8")
    monkeypatch.setattr(
        can_views,
        "scan_log",
        lambda path, channel=None, max_frames=None: LogReadStats(
            format="candump", frames=2, channels_present={"can0"}
        ),
    )
    monkeypatch.setattr(can_views, "identities_from_log", lambda path, channel: {(0x100, False)})

    # Sentinels that fail loudly on any forbidden active/mutating operation.
    monkeypatch.setattr(
        can_views,
        "observe_identities",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("live SocketCAN opened")),
    )
    monkeypatch.setattr(
        ObservationRepository,
        "start_scan",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("observation write attempted")),
    )
    monkeypatch.setattr(
        ObservationRepository,
        "complete_scan",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("observation write attempted")),
    )
    monkeypatch.setattr(
        wiring,
        "get_monitor_service",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("monitor probe attach attempted")),
    )

    cached_device = Device(device_id="dev_1", name="Cached Dev", device_type=DeviceType.USB)

    class SentinelDriver:
        def __init__(self):
            self._devices = {"dev_1": cached_device}

        def scan(self):
            raise AssertionError("driver.scan() called")

        def get_supported_recovery_operations(self):
            return ["load_sram"]

    class SentinelManager:
        def list_drivers(self):
            return ["drv_stub"]

        def scan_devices(self, driver_name):
            raise AssertionError("scan_devices() called")

        def get_driver_instance(self, driver_name):
            return SentinelDriver() if driver_name == "drv_stub" else None

        def is_driver_enabled(self, driver_name):
            return True

        def get_device_state(self, driver_name, device_id):
            return DeviceState.DISCOVERED

    sentinel_mgr = SentinelManager()
    monkeypatch.setattr(device_views, "get_device_driver_manager", lambda: sentinel_mgr)
    monkeypatch.setattr(recovery_views, "get_device_driver_manager", lambda: sentinel_mgr)
    monkeypatch.setattr(
        can_views.TargetManager,
        "get_instance",
        staticmethod(
            lambda: SimpleNamespace(
                get_target=lambda tid: {
                    "target_id": "bench",
                    "name": "Bench",
                    "type": "vehicle",
                    "buses": [
                        {
                            "bus_id": "body",
                            "name": "Body CAN",
                            "type": "can",
                            "properties": {"messages": [{"frame_id": 0x100, "name": "A", "dlc": 1}]},
                        }
                    ],
                    "components": [],
                }
                if tid == "bench"
                else None
            )
        ),
    )

    monkeypatch.setenv("DJANGO_ALLOW_ASYNC_UNSAFE", "true")
    django_client = Client()

    class DjangoTestHttpBridge:
        def get(self, path, *, params=None):
            resp = django_client.get(path, data=params or {})
            assert resp.status_code == 200, f"GET {path} -> {resp.status_code}: {resp.content}"
            return resp.json()

        def post(self, path, *, json=None):
            import json as _json

            resp = django_client.post(path, data=_json.dumps(json or {}), content_type="application/json")
            assert resp.status_code == 200, f"POST {path} -> {resp.status_code}: {resp.content}"
            return resp.json()

    async def scenario():
        server = FastMCP("e2e-readonly")
        register_read_only_tools(server, client_factory=DjangoTestHttpBridge, read_only=True)

        for name, args in [
            ("get_target_types", {}),
            ("get_component_types", {}),
            ("get_facet_schemas", {}),
            ("get_priv_status", {}),
            ("get_console_logs", {"lines": 10}),
            ("list_known_devices", {}),
            ("device_info", {}),
            ("list_recovery_drivers", {}),
            ("list_plugin_packages", {}),
            ("inspect_can_log", {"path": "bench.log"}),
            ("identify_can_bus_log", {"target_id": "bench", "path": "bench.log"}),
            ("fuzzer_list_campaigns", {}),
            ("fuzzer_files_tree", {}),
        ]:
            raw = await server.call_tool(name, args)
            content = raw[0] if isinstance(raw, tuple) else raw
            parsed = json.loads(content[0].text)
            assert parsed.get("status") != "error", f"{name} returned error: {parsed}"

        # Direct int db_campaign_id reuse from fuzzer_list_campaigns -> fuzzer_logs & fuzzer_artifacts
        campaigns_raw = await server.call_tool("fuzzer_list_campaigns", {})
        campaigns_body = json.loads((campaigns_raw[0] if isinstance(campaigns_raw, tuple) else campaigns_raw)[0].text)
        discovered_db_id = campaigns_body["campaigns"][0]["db_campaign_id"]
        assert isinstance(discovered_db_id, int)
        assert discovered_db_id == campaign.id

        for tool_name, tool_args in [
            ("fuzzer_logs", {"db_campaign_id": discovered_db_id}),
            ("fuzzer_artifacts", {"campaign_id": discovered_db_id}),
        ]:
            raw = await server.call_tool(tool_name, tool_args)
            body = json.loads((raw[0] if isinstance(raw, tuple) else raw)[0].text)
            assert body.get("status") == "success", f"{tool_name} failed: {body}"

    try:
        asyncio.run(scenario())
    finally:
        campaign.delete()
    assert not (missing_runtime / "fuzzer_results").exists()
