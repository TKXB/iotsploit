from __future__ import annotations

from typing import Any

import pytest
import requests

from iotsploit_mcp.adapters.django_http_client import (
    ERROR_BACKEND_TIMEOUT,
    ERROR_BACKEND_UNREACHABLE,
    ERROR_PLUGIN_BLOCKED,
    ERROR_PLUGIN_FAILED,
    DjangoHttpClient,
    DjangoHttpError,
)

pytestmark = pytest.mark.contract


class _FakeResponse:
    def __init__(self, status_code: int = 200, payload: dict[str, Any] | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {"status": "success"}
        self.text = str(self._payload)

    def json(self) -> dict[str, Any]:
        return self._payload


class _FakeSession:
    def __init__(self, exc: Exception | None = None, response: _FakeResponse | None = None):
        self.exc = exc
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def request(self, **kwargs: Any) -> _FakeResponse:
        self.calls.append(kwargs)
        if self.exc is not None:
            raise self.exc
        return self.response or _FakeResponse()


def test_read_timeout_reports_timeout_not_unreachable():
    session = _FakeSession(exc=requests.ReadTimeout("Read timed out. (read timeout=5.0)"))
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", timeout_s=5.0, session=session)

    with pytest.raises(DjangoHttpError) as exc_info:
        client.post("/api/execute_plugin/", json={"plugin_name": "nmap"})

    msg = str(exc_info.value)
    assert exc_info.value.code == ERROR_BACKEND_TIMEOUT
    assert "timed out after 5.0s" in msg
    assert "POST /api/execute_plugin/" in msg
    assert "not reachable" not in msg


def test_connection_error_still_reports_not_reachable():
    session = _FakeSession(exc=requests.ConnectionError("Connection refused"))
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", timeout_s=5.0, session=session)

    with pytest.raises(DjangoHttpError) as exc_info:
        client.get("/api/list_plugins/")

    assert exc_info.value.code == ERROR_BACKEND_UNREACHABLE
    assert "Django API not reachable at http://127.0.0.1:8888" in str(exc_info.value)


@pytest.mark.parametrize("status_code", [400, 404, 500, 502])
def test_http_4xx_5xx_maps_to_plugin_failed_with_backend_message(status_code):
    session = _FakeSession(
        response=_FakeResponse(
            status_code=status_code,
            payload={"status": "error", "message": "Plugin 'nmap' crashed on wlan1"},
        )
    )
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", session=session)

    with pytest.raises(DjangoHttpError) as exc_info:
        client.post("/api/execute_plugin/", json={"plugin_name": "nmap"})

    assert exc_info.value.code == ERROR_PLUGIN_FAILED
    assert exc_info.value.status_code == status_code
    assert "Plugin 'nmap' crashed on wlan1" in str(exc_info.value)


@pytest.mark.parametrize("status_code", [403, 409, 423, 429])
def test_http_blocked_statuses_map_to_plugin_blocked_with_backend_message(status_code):
    session = _FakeSession(
        response=_FakeResponse(
            status_code=status_code,
            payload={"status": "error", "message": "Driver is disabled"},
        )
    )
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", session=session)

    with pytest.raises(DjangoHttpError) as exc_info:
        client.post("/api/execute_plugin/", json={"plugin_name": "nmap"})

    assert exc_info.value.code == ERROR_PLUGIN_BLOCKED
    assert exc_info.value.status_code == status_code
    assert "Driver is disabled" in str(exc_info.value)


def test_per_call_timeout_override_is_forwarded():
    session = _FakeSession()
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", timeout_s=5.0, session=session)

    client.post("/api/execute_plugin/", json={"plugin_name": "nmap"}, timeout_s=120.0)
    client.get("/api/list_plugins/")

    assert session.calls[0]["timeout"] == 120.0
    assert session.calls[1]["timeout"] == 5.0


def test_from_env_reads_exec_timeout(monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_DJANGO_API_BASE_URL", "http://127.0.0.1:8888")
    monkeypatch.setenv("IOTSPLOIT_DJANGO_API_TIMEOUT_S", "7.5")
    monkeypatch.setenv("IOTSPLOIT_DJANGO_API_EXEC_TIMEOUT_S", "180.0")

    client = DjangoHttpClient.from_env()

    assert client.config.timeout_s == 7.5
    assert client.config.exec_timeout_s == 180.0
