from __future__ import annotations

from typing import Any

import pytest
import requests

from iotsploit_mcp.adapters.django_http_client import DjangoHttpClient, DjangoHttpError

pytestmark = pytest.mark.contract


class _FakeResponse:
    def __init__(self, status_code: int = 200, payload: dict[str, Any] | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {"status": "success"}
        self.text = str(self._payload)

    def json(self) -> dict[str, Any]:
        return self._payload


class _FakeSession:
    def __init__(self, exc: Exception | None = None):
        self.exc = exc
        self.calls: list[dict[str, Any]] = []

    def request(self, **kwargs: Any) -> _FakeResponse:
        self.calls.append(kwargs)
        if self.exc is not None:
            raise self.exc
        return _FakeResponse()


def test_read_timeout_reports_timeout_not_unreachable():
    session = _FakeSession(exc=requests.ReadTimeout("Read timed out. (read timeout=5.0)"))
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", timeout_s=5.0, session=session)

    with pytest.raises(DjangoHttpError) as exc_info:
        client.post("/api/execute_plugin/", json={"plugin_name": "nmap"})

    msg = str(exc_info.value)
    assert "timed out after 5.0s" in msg
    assert "POST /api/execute_plugin/" in msg
    assert "not reachable" not in msg


def test_connection_error_still_reports_not_reachable():
    session = _FakeSession(exc=requests.ConnectionError("Connection refused"))
    client = DjangoHttpClient(base_url="http://127.0.0.1:8888", timeout_s=5.0, session=session)

    with pytest.raises(DjangoHttpError) as exc_info:
        client.get("/api/list_plugins/")

    assert "Django API not reachable at http://127.0.0.1:8888" in str(exc_info.value)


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
