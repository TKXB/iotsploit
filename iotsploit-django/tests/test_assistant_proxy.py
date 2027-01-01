"""Tests for AI Assistant HTTP/HTTPS/SOCKS5 proxy configuration, runtime wiring, and endpoints."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import django
from django.apps import apps
from django.test import RequestFactory
import httpx
import pytest

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from iotsploit_django.adapters.django.assistant import AssistantProxyConfig
from iotsploit_django.agent_runtime import agents, mcp_policy, providers, proxy_policy, runtime as runtime_module, store
from iotsploit_django.agent_runtime.errors import AGENT_PROTOCOL_ERROR, BACKEND_UNREACHABLE, PROVIDER_AUTH_ERROR, AssistantError
from iotsploit_django.agent_runtime.proxy_policy import (
    DEFAULT_NO_PROXY,
    KEEP_PROXY_SENTINEL,
    UNPARSEABLE_PROXY_PLACEHOLDER,
    ProxySettings,
    build_provider_httpx_client,
    has_masked_credentials,
    mask_proxy_url,
    proxy_discovery_summary,
    sanitize_proxy_error_text,
    should_bypass_proxy,
    test_proxy_connection as probe_proxy_connection,
    validate_proxy_url,
)
from iotsploit_django.view_handlers.assistant_proxy_views import assistant_proxy_config, assistant_proxy_test

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:7891",
        "https://proxy.example.com:8443",
        "socks5://127.0.0.1:7890",
        "socks5h://alice:s3cr3t@127.0.0.1:1080",
        "http://alice:123%23dummy@proxy.local:7890",
        "socks5h://alice:pa%40dummy@proxy.local:7890",
        "http://[::1]:7891",
    ],
)
def test_validate_proxy_url_accepts_http_https_and_socks5(url):
    assert validate_proxy_url(f"  {url}  ") == url


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://127.0.0.1:21",
        "http://",
        "127.0.0.1:7891",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:7891\nX-Injected: 1",
        "socks4://127.0.0.1:1080",
        "http://alice:123#dummy@proxy.local:7890",
        "http://alice:123?dummy@proxy.local:7890",
        "http://alice:123/dummy@proxy.local:7890",
        "http://alice:123;dummy@proxy.local:7890",
        "http://127.0.0.1:7891/path",
        "http://127.0.0.1:7891?foo=bar",
        "http://127.0.0.1:7891#frag",
        "http://127.0.0.1:7891/",
        "socks5h://alice:pa@dummy@proxy.local:7890",
    ],
)
def test_validate_proxy_url_rejects_invalid_values(bad_url):
    with pytest.raises(ValueError):
        validate_proxy_url(bad_url)


def test_mask_and_sanitize_hide_credentials():
    assert mask_proxy_url("http://127.0.0.1:7891") == "http://127.0.0.1:7891"
    assert mask_proxy_url("http://alice:supersecret@127.0.0.1:7891") == "http://alice:****@127.0.0.1:7891"
    assert mask_proxy_url("socks5h://tokenonly@127.0.0.1:1080") == "socks5h://****@127.0.0.1:1080"
    # Scheme-less or unparseable values must never echo credentials.
    assert mask_proxy_url("user:dummy@host:80") == UNPARSEABLE_PROXY_PLACEHOLDER
    assert "dummy" not in mask_proxy_url("user:dummy@host:80")
    assert (
        sanitize_proxy_error_text("connect failed via socks5h://alice:secret@127.0.0.1:1080")
        == "connect failed via socks5h://****@127.0.0.1:1080"
    )
    # Uppercase schemes and scheme-less user:pass@host are also redacted.
    upper = sanitize_proxy_error_text("proxy failed via SOCKS5H://alice:TOPSECRET@127.0.0.1:1080 and bob:pwd@host:80")
    assert "TOPSECRET" not in upper
    assert "pwd" not in upper
    assert "SOCKS5H://****@127.0.0.1:1080" in upper
    assert has_masked_credentials("http://alice:****@127.0.0.1:7892") is True
    assert has_masked_credentials("http://127.0.0.1:7892") is False


def test_proxy_config_model_encrypts_credentials(db):
    row = AssistantProxyConfig.load()
    row.enabled = True
    row.set_http_proxy("http://alice:my-secret-pass@127.0.0.1:7891")
    row.set_https_proxy("socks5h://bob:another-pass@127.0.0.1:7890")
    row.no_proxy = "127.0.0.1,localhost,internal.local"
    row.save()

    reloaded = AssistantProxyConfig.load()
    assert "my-secret-pass" not in reloaded.http_proxy_encrypted
    assert "another-pass" not in reloaded.https_proxy_encrypted
    assert reloaded.get_http_proxy() == "http://alice:my-secret-pass@127.0.0.1:7891"
    assert reloaded.get_https_proxy() == "socks5h://bob:another-pass@127.0.0.1:7890"


@pytest.mark.parametrize("engine", ["codex", "claude", "opencode"])
def test_cli_prepare_injects_http_proxy_and_loopback_no_proxy(tmp_path, monkeypatch, engine):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("all_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    proxy = ProxySettings(
        enabled=True,
        http_proxy="http://127.0.0.1:7891",
        https_proxy="",
        no_proxy="10.0.0.0/8",
    )
    _, env = agents.prepare(engine, tmp_path / engine, None, proxy=proxy)

    assert env["HTTP_PROXY"] == "http://127.0.0.1:7891"
    assert env["http_proxy"] == "http://127.0.0.1:7891"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:7891"
    assert env["https_proxy"] == "http://127.0.0.1:7891"
    assert "ALL_PROXY" not in env
    for item in ("10.0.0.0/8", "127.0.0.1", "localhost", "::1"):
        assert item in env["NO_PROXY"]
        assert item in env["no_proxy"]
    # Process environment must remain untouched.
    assert "HTTP_PROXY" not in os.environ


@pytest.mark.parametrize("socks_url", ["socks5://127.0.0.1:7890", "socks5h://127.0.0.1:7890"])
def test_cli_prepare_injects_socks5_including_all_proxy(tmp_path, monkeypatch, socks_url):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    proxy = ProxySettings(enabled=True, http_proxy=socks_url, https_proxy="")

    _, env = agents.prepare("codex", tmp_path / "codex-socks", None, proxy=proxy)

    assert env["HTTP_PROXY"] == socks_url
    assert env["HTTPS_PROXY"] == socks_url
    assert env["ALL_PROXY"] == socks_url
    assert env["all_proxy"] == socks_url
    assert "127.0.0.1" in env["NO_PROXY"] and "localhost" in env["NO_PROXY"] and "::1" in env["NO_PROXY"]


def test_unchecked_qoder_explicitly_strips_ambient_proxy(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    qoder_auth = tmp_path / ".qoder-cn" / ".auth"
    qoder_auth.mkdir(parents=True)
    (qoder_auth / "user").write_text("signed-in")

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:7891")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:7891")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:7891")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:7891")
    monkeypatch.setenv("ALL_PROXY", "socks5h://127.0.0.1:7890")
    monkeypatch.setenv("all_proxy", "socks5h://127.0.0.1:7890")

    proxy_unchecked = ProxySettings(
        enabled=True,
        http_proxy="http://127.0.0.1:7891",
        targets={"codex": True, "claude": True, "opencode": True, "qoderclicn": False, "api_providers": True},
    )
    _, env_direct = agents.prepare("qoderclicn", tmp_path / "qoder-direct", None, proxy=proxy_unchecked)
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        assert key not in env_direct

    proxy_checked = ProxySettings(
        enabled=True,
        http_proxy="socks5h://127.0.0.1:7890",
        targets={"codex": True, "claude": True, "opencode": True, "qoderclicn": True, "api_providers": True},
    )
    _, env_proxied = agents.prepare("qoderclicn", tmp_path / "qoder-proxied", None, proxy=proxy_checked)
    assert env_proxied["HTTPS_PROXY"] == "socks5h://127.0.0.1:7890"
    assert env_proxied["ALL_PROXY"] == "socks5h://127.0.0.1:7890"
    assert "127.0.0.1" in env_proxied["NO_PROXY"] and "::1" in env_proxied["NO_PROXY"]


def test_env_fallback_precedence_when_ui_proxy_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:7891")
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_HTTP_PROXY", "socks5h://127.0.0.1:7890")
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_NO_PROXY", "corp.local")

    _, env = agents.prepare("codex", tmp_path / "codex-env", None, proxy=ProxySettings(enabled=False))

    assert env["HTTP_PROXY"] == "socks5h://127.0.0.1:7890"
    assert env["HTTPS_PROXY"] == "socks5h://127.0.0.1:7890"
    assert env["ALL_PROXY"] == "socks5h://127.0.0.1:7890"
    assert "corp.local" in env["NO_PROXY"] and "127.0.0.1" in env["NO_PROXY"]


def test_should_bypass_proxy_rules():
    assert should_bypass_proxy("http://127.0.0.1:11434/v1", "")
    assert should_bypass_proxy("http://localhost:9900/mcp", "")
    assert should_bypass_proxy("http://[::1]:8888/api", "")
    assert should_bypass_proxy("http://192.168.1.42:8000/v1", "192.168.0.0/16")
    assert should_bypass_proxy("https://vllm.internal.corp/v1", ".internal.corp")
    assert not should_bypass_proxy("https://api.openai.com/v1", "192.168.0.0/16,.internal.corp")


@pytest.mark.parametrize(
    "proxy_url",
    ["http://127.0.0.1:7891", "socks5://127.0.0.1:7890", "socks5h://127.0.0.1:7890"],
)
def test_build_provider_httpx_client_supports_http_and_socks5(proxy_url):
    proxy = ProxySettings(enabled=True, http_proxy=proxy_url)

    async def _check():
        client = build_provider_httpx_client("https://api.openai.com/v1", proxy)
        assert isinstance(client, httpx.AsyncClient)
        assert client._trust_env is False
        await client.aclose()

        bypassed = build_provider_httpx_client("http://127.0.0.1:11434/v1", proxy)
        assert isinstance(bypassed, httpx.AsyncClient)
        assert bypassed._trust_env is False
        await bypassed.aclose()

    asyncio.run(_check())


def test_api_turn_wires_socks5_httpx_client_and_closes_it(monkeypatch):
    captured = {}

    class FakeOpenAI:
        def __init__(self, **kwargs):
            captured["kwargs"] = kwargs
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        async def _create(self, **kwargs):
            async def _gen():
                yield SimpleNamespace(
                    choices=[SimpleNamespace(finish_reason="stop", delta=SimpleNamespace(content="ok", tool_calls=None))]
                )

            return _gen()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

    class FakeMcpContext:
        async def __aenter__(self):
            return None, [], {}

        async def __aexit__(self, *args):
            return None

    monkeypatch.setattr(providers, "_open_session_mcp_tools", lambda session: FakeMcpContext())
    import openai

    monkeypatch.setattr(openai, "AsyncOpenAI", FakeOpenAI)

    session = SimpleNamespace(history=[{"role": "user", "content": "hi"}], mcp_servers=[])
    config = SimpleNamespace(
        provider="openai",
        api_url="https://api.openai.com/v1",
        model_name="gpt-4o-mini",
        extra_config={},
        get_api_key=lambda: "sk-test",
    )
    proxy = ProxySettings(enabled=True, http_proxy="socks5h://127.0.0.1:7890")
    emitted = []

    async def emit(kind, payload):
        emitted.append((kind, payload))

    asyncio.run(providers.api_turn(session, config, emit, proxy=proxy))

    http_client = captured["kwargs"]["http_client"]
    assert isinstance(http_client, httpx.AsyncClient)
    assert http_client.is_closed
    assert emitted == [("text.delta", {"text": "ok"})]


def test_codex_turn_classifies_network_proxy_failure_as_backend_unreachable(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    lines = [
        json.dumps({"id": 1, "result": {}}).encode() + b"\n",
        json.dumps({"id": 2, "result": {"thread": {"id": "th-1"}}}).encode() + b"\n",
        json.dumps({"id": 3, "result": {"turn": {"id": "tu-1"}}}).encode() + b"\n",
        json.dumps(
            {
                "method": "turn/completed",
                "params": {
                    "turn": {
                        "id": "tu-1",
                        "status": "failed",
                        "error": {
                            "message": "error sending request via socks5h://alice:secret@127.0.0.1:7890: connection refused"
                        },
                    }
                },
            }
        ).encode()
        + b"\n",
    ]

    async def _run():
        reader = asyncio.StreamReader()
        for line in lines:
            reader.feed_data(line)
        reader.feed_eof()
        fake_stdin = SimpleNamespace(write=lambda _: None, drain=AsyncMock())
        process = SimpleNamespace(stdin=fake_stdin, stdout=reader)
        session = SimpleNamespace(id="sess-1", native_session_id="")

        async def emit(kind, payload):
            pass

        await agents.codex_turn(process, session, "hi", emit)

    with pytest.raises(AssistantError) as exc_info:
        asyncio.run(_run())

    assert exc_info.value.code == BACKEND_UNREACHABLE
    assert "AI Assistant Settings -> Proxy" in exc_info.value.message
    assert "secret" not in exc_info.value.message


def test_codex_turn_classifies_auth_failure_as_provider_auth_error(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    lines = [
        json.dumps({"id": 1, "result": {}}).encode() + b"\n",
        json.dumps({"id": 2, "result": {"thread": {"id": "th-1"}}}).encode() + b"\n",
        json.dumps({"id": 3, "result": {"turn": {"id": "tu-1"}}}).encode() + b"\n",
        json.dumps(
            {
                "method": "turn/completed",
                "params": {"turn": {"id": "tu-1", "status": "failed", "error": {"message": "401 Unauthorized"}}},
            }
        ).encode()
        + b"\n",
    ]

    async def _run():
        reader = asyncio.StreamReader()
        for line in lines:
            reader.feed_data(line)
        reader.feed_eof()
        process = SimpleNamespace(stdin=SimpleNamespace(write=lambda _: None, drain=AsyncMock()), stdout=reader)
        session = SimpleNamespace(id="sess-2", native_session_id="")

        async def emit(kind, payload):
            pass

        await agents.codex_turn(process, session, "hi", emit)

    with pytest.raises(AssistantError) as exc_info:
        asyncio.run(_run())

    assert exc_info.value.code == PROVIDER_AUTH_ERROR


def test_rest_endpoints_save_mask_keep_credentials_and_test(db, monkeypatch):
    rf = RequestFactory()
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("all_proxy", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTP_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTPS_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_ALL_PROXY", raising=False)

    # Initial GET returns disabled defaults.
    resp = assistant_proxy_config(rf.get("/api/assistant-proxy/"))
    assert resp.status_code == 200
    payload = json.loads(resp.content)
    assert payload["success"] is True
    assert payload["data"]["enabled"] is False
    assert payload["data"]["effective_source"] == "none"
    assert payload["data"]["targets"]["codex"] is True
    assert payload["data"]["targets"]["qoderclicn"] is False

    # Reject enabling with no proxy URL.
    bad_resp = assistant_proxy_config(
        rf.put("/api/assistant-proxy/", data=json.dumps({"enabled": True, "http_proxy": ""}), content_type="application/json")
    )
    assert bad_resp.status_code == 400

    # Save SOCKS5 proxy with credentials.
    save_resp = assistant_proxy_config(
        rf.put(
            "/api/assistant-proxy/",
            data=json.dumps(
                {
                    "enabled": True,
                    "http_proxy": "socks5h://alice:topsecret@127.0.0.1:7890",
                    "https_proxy": "",
                    "no_proxy": "127.0.0.1,localhost,::1,lan.local",
                    "targets": {"codex": True, "qoderclicn": False},
                }
            ),
            content_type="application/json",
        )
    )
    assert save_resp.status_code == 200
    saved = json.loads(save_resp.content)["data"]
    assert saved["enabled"] is True
    assert saved["http_proxy"] == "socks5h://alice:****@127.0.0.1:7890"
    assert saved["effective_source"] == "ui"
    assert saved["effective_endpoint"] == "socks5h://127.0.0.1:7890"
    assert "topsecret" not in save_resp.content.decode()

    # Updating no_proxy while sending masked proxy or __KEEP__ preserves real password.
    update_resp = assistant_proxy_config(
        rf.put(
            "/api/assistant-proxy/",
            data=json.dumps(
                {
                    "enabled": True,
                    "http_proxy": "socks5h://alice:****@127.0.0.1:7890",
                    "https_proxy": KEEP_PROXY_SENTINEL,
                    "no_proxy": "127.0.0.1,localhost,::1,corp.local",
                }
            ),
            content_type="application/json",
        )
    )
    assert update_resp.status_code == 200
    assert AssistantProxyConfig.load().get_http_proxy() == "socks5h://alice:topsecret@127.0.0.1:7890"

    # Test endpoint uses unmasked saved secret when masked value is sent back.
    seen_test_args = {}

    async def fake_test(http_proxy, https_proxy="", *, test_url=proxy_policy.DEFAULT_TEST_URL, timeout=8.0):
        seen_test_args.update(http_proxy=http_proxy, https_proxy=https_proxy, test_url=test_url)
        return {
            "success": True,
            "status_code": 404,
            "latency_ms": 38,
            "proxy_label": "socks5h://127.0.0.1:7890",
            "test_url": test_url,
        }

    from iotsploit_django.view_handlers import assistant_proxy_views

    monkeypatch.setattr(assistant_proxy_views, "test_proxy_connection", fake_test)
    test_resp = assistant_proxy_test(
        rf.post(
            "/api/assistant-proxy/test/",
            data=json.dumps({"http_proxy": "socks5h://alice:****@127.0.0.1:7890"}),
            content_type="application/json",
        )
    )
    assert test_resp.status_code == 200
    assert json.loads(test_resp.content)["success"] is True
    assert seen_test_args["http_proxy"] == "socks5h://alice:topsecret@127.0.0.1:7890"


def test_proxy_connection_probe_handles_http_404_407_and_socks5(monkeypatch):
    def _make_fake_client(status_code=None, exc=None):
        created = {}

        class FakeAsyncClient:
            def __init__(self, **kwargs):
                created.update(kwargs)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def head(self, url):
                if exc is not None:
                    raise exc
                return SimpleNamespace(status_code=status_code)

        return FakeAsyncClient, created

    # Upstream 404 via SOCKS5 proves proxy + TLS + upstream reachable.
    FakeOk, created_ok = _make_fake_client(status_code=404)
    monkeypatch.setattr(proxy_policy.httpx, "AsyncClient", FakeOk)
    ok = asyncio.run(probe_proxy_connection("socks5h://127.0.0.1:7890"))
    assert ok["success"] is True
    assert ok["status_code"] == 404
    assert created_ok["proxy"] == "socks5h://127.0.0.1:7890"
    assert created_ok["trust_env"] is False

    # HTTP 407 indicates proxy auth failure.
    FakeAuth, _ = _make_fake_client(status_code=407)
    monkeypatch.setattr(proxy_policy.httpx, "AsyncClient", FakeAuth)
    auth_fail = asyncio.run(probe_proxy_connection("http://alice:wrong@127.0.0.1:7891"))
    assert auth_fail["success"] is False
    assert auth_fail["status_code"] == 407

    # ProxyError sanitizes embedded credentials.
    FakeErr, _ = _make_fake_client(exc=httpx.ProxyError("502 via http://alice:secret@127.0.0.1:7891"))
    monkeypatch.setattr(proxy_policy.httpx, "AsyncClient", FakeErr)
    err = asyncio.run(probe_proxy_connection("http://alice:secret@127.0.0.1:7891"))
    assert err["success"] is False
    assert "secret" not in err["error"]


def test_discovery_includes_proxy_summary(db, monkeypatch):
    row = AssistantProxyConfig.load()
    row.enabled = True
    row.set_http_proxy("http://127.0.0.1:7891")
    row.no_proxy = DEFAULT_NO_PROXY
    row.save()

    rt = runtime_module.AssistantRuntime()
    loaded_settings = store.proxy_settings.func()
    monkeypatch.setattr(agents, "discover", AsyncMock(return_value=[]))
    monkeypatch.setattr(runtime_module, "list_mcp_tool_names", AsyncMock(return_value=set()))
    monkeypatch.setattr(store, "configs", AsyncMock(return_value=[]))
    monkeypatch.setattr(store, "proxy_settings", AsyncMock(return_value=loaded_settings))

    discovery = asyncio.run(rt.discover(refresh=True))
    assert discovery["proxy"]["enabled"] is True
    assert discovery["proxy"]["source"] == "ui"
    assert discovery["proxy"]["endpoint"] == "127.0.0.1:7891"
    assert proxy_discovery_summary(loaded_settings)["endpoint"] == "127.0.0.1:7891"


def test_ambient_all_proxy_without_no_proxy_keeps_ollama_and_mcp_direct(monkeypatch):
    monkeypatch.setenv("ALL_PROXY", "socks5h://127.0.0.1:7890")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTP_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTPS_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_ALL_PROXY", raising=False)

    async def _check():
        # Loopback Ollama API provider must force direct transport (trust_env=False).
        ollama_client = build_provider_httpx_client("http://127.0.0.1:11434/v1", ProxySettings(enabled=False))
        assert isinstance(ollama_client, httpx.AsyncClient)
        assert ollama_client._trust_env is False
        assert "SOCKS" not in type(ollama_client._transport).__name__
        await ollama_client.aclose()

        # Direct MCP httpx factory must ignore ambient ALL_PROXY for both HTTP and SSE transports.
        mcp_client = providers._direct_mcp_httpx_client_factory()
        assert mcp_client._trust_env is False
        assert "SOCKS" not in type(mcp_client._transport).__name__
        await mcp_client.aclose()

        captured = []

        class _DummyCM:
            def __init__(self, label, kwargs):
                captured.append((label, kwargs))

            async def __aenter__(self):
                return ("r", "w", None) if captured[-1][0] == "http" else ("r", "w")

            async def __aexit__(self, *args):
                return None

        monkeypatch.setattr(providers, "streamablehttp_client", lambda url, **kw: _DummyCM("http", kw))
        monkeypatch.setattr(providers, "sse_client", lambda url, **kw: _DummyCM("sse", kw))

        async with providers._open_mcp_transport("http://127.0.0.1:9900/mcp", transport="http"):
            pass
        async with providers._open_mcp_transport("http://127.0.0.1:9900/sse", transport="sse"):
            pass

        assert len(captured) == 2
        for _, kw in captured:
            assert kw["httpx_client_factory"] is providers._direct_mcp_httpx_client_factory

    asyncio.run(_check())


def test_per_installation_key_and_legacy_fallback_and_unreadable_credentials(db, tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:7891")
    monkeypatch.setenv("ALL_PROXY", "socks5h://127.0.0.1:7890")

    # 1. Per-installation key is created under state dir with 0600 permissions.
    row = AssistantProxyConfig.load()
    row.enabled = True
    row.set_http_proxy("http://alice:secret@127.0.0.1:7891")
    row.save()
    key_file = tmp_path / ".proxy_secret.key"
    assert key_file.is_file()
    assert (key_file.stat().st_mode & 0o777) == 0o600
    assert AssistantProxyConfig.load().get_http_proxy() == "http://alice:secret@127.0.0.1:7891"

    # 2. Backward-compatible fallback: ciphertext encrypted with legacy SECRET_KEY still decrypts.
    import base64

    legacy_token = mcp_policy._fernet().encrypt(b"socks5h://legacy:pw@127.0.0.1:7890")
    row.http_proxy_encrypted = base64.urlsafe_b64encode(legacy_token).decode("ascii")
    row.save()
    assert AssistantProxyConfig.load().get_http_proxy() == "socks5h://legacy:pw@127.0.0.1:7890"

    # 3. Corrupted ciphertext surfaces an explicit error for checked engines and preserves
    #    exclusion policy for unchecked Qoder China (never silently falls back to ambient proxy).
    row.http_proxy_encrypted = "not-valid-fernet-ciphertext"
    row.targets = {"codex": True, "claude": True, "opencode": True, "qoderclicn": False, "api_providers": True}
    row.save()
    broken = AssistantProxyConfig.load().to_proxy_settings()
    assert broken.decryption_error

    qoder_auth = tmp_path / ".qoder-cn" / ".auth"
    qoder_auth.mkdir(parents=True)
    (qoder_auth / "user").write_text("signed-in")
    _, qoder_env = agents.prepare("qoderclicn", tmp_path / "qoder-corrupt", None, proxy=broken)
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        assert key not in qoder_env

    with pytest.raises(AssistantError) as codex_exc:
        agents.prepare("codex", tmp_path / "codex-corrupt", None, proxy=broken)
    assert codex_exc.value.code == AGENT_PROTOCOL_ERROR
    assert "decrypted" in codex_exc.value.message.lower()

    with pytest.raises(AssistantError) as api_exc:
        build_provider_httpx_client("https://api.openai.com/v1", broken)
    assert api_exc.value.code == AGENT_PROTOCOL_ERROR
    assert "decrypted" in api_exc.value.message.lower()

    # Discovery reports UI error rather than silently claiming ambient env.
    summary = proxy_discovery_summary(broken)
    assert summary["source"] == "ui"
    assert summary["error"]


def test_rest_rejects_edited_masked_url_and_redacts_unparseable_env_preview(db, monkeypatch):
    rf = RequestFactory()
    monkeypatch.setenv("HTTP_PROXY", "user:dummy@host:80")
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTP_PROXY", raising=False)

    get_resp = assistant_proxy_config(rf.get("/api/assistant-proxy/"))
    assert get_resp.status_code == 200
    assert "dummy" not in get_resp.content.decode()
    assert json.loads(get_resp.content)["data"]["env_detected"]["http_proxy"] == UNPARSEABLE_PROXY_PLACEHOLDER

    # Save credentialed proxy, then try changing only the port while leaving '****'.
    save_resp = assistant_proxy_config(
        rf.put(
            "/api/assistant-proxy/",
            data=json.dumps({"enabled": True, "http_proxy": "http://alice:realpass@127.0.0.1:7891"}),
            content_type="application/json",
        )
    )
    assert save_resp.status_code == 200

    edited_masked_put = assistant_proxy_config(
        rf.put(
            "/api/assistant-proxy/",
            data=json.dumps({"enabled": True, "http_proxy": "http://alice:****@127.0.0.1:7892"}),
            content_type="application/json",
        )
    )
    assert edited_masked_put.status_code == 400
    assert "masked credentials" in json.loads(edited_masked_put.content)["error"].lower()
    # Original secret remains intact.
    assert AssistantProxyConfig.load().get_http_proxy() == "http://alice:realpass@127.0.0.1:7891"

    edited_masked_test = assistant_proxy_test(
        rf.post(
            "/api/assistant-proxy/test/",
            data=json.dumps({"http_proxy": "http://alice:****@127.0.0.1:7892"}),
            content_type="application/json",
        )
    )
    assert edited_masked_test.status_code == 400
    assert "masked credentials" in json.loads(edited_masked_test.content)["error"].lower()


def test_codex_workspace_routing_discovery_failed_classifies_as_backend_unreachable(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    lines = [
        json.dumps({"id": 1, "result": {}}).encode() + b"\n",
        json.dumps({"id": 2, "result": {"thread": {"id": "th-1"}}}).encode() + b"\n",
        json.dumps({"id": 3, "result": {"turn": {"id": "tu-1"}}}).encode() + b"\n",
        json.dumps(
            {
                "method": "turn/completed",
                "params": {
                    "turn": {
                        "id": "tu-1",
                        "status": "failed",
                        "error": {"message": "workspace routing discovery failed"},
                    }
                },
            }
        ).encode()
        + b"\n",
    ]

    async def _run():
        reader = asyncio.StreamReader()
        for line in lines:
            reader.feed_data(line)
        reader.feed_eof()
        process = SimpleNamespace(stdin=SimpleNamespace(write=lambda _: None, drain=AsyncMock()), stdout=reader)
        session = SimpleNamespace(id="sess-3", native_session_id="")

        async def emit(kind, payload):
            pass

        await agents.codex_turn(process, session, "ping", emit)

    with pytest.raises(AssistantError) as exc_info:
        asyncio.run(_run())

    assert exc_info.value.code == BACKEND_UNREACHABLE
    assert "AI Assistant Settings -> Proxy" in exc_info.value.message


def test_ambiguous_proxy_urls_rejected_and_redacted_across_rest_discovery_and_codex(db, tmp_path, monkeypatch):
    rf = RequestFactory()
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("all_proxy", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTP_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_HTTPS_PROXY", raising=False)
    monkeypatch.delenv("IOTSPLOIT_ASSISTANT_ALL_PROXY", raising=False)

    ambiguous_fragment = "http://alice:123#dummy@proxy.local:7890"
    ambiguous_multi_at = "socks5h://alice:pa@dummy@proxy.local:7890"
    ambiguous_query = "http://alice:123?dummy@proxy.local:7890"
    ambiguous_path = "http://alice:123/dummy@proxy.local:7890"

    # 1. Save (PUT) and Test (POST) reject ambiguous URLs with HTTP 400 and percent-encoding guidance.
    for bad_url in (ambiguous_fragment, ambiguous_multi_at, ambiguous_query, ambiguous_path):
        put_resp = assistant_proxy_config(
            rf.put(
                "/api/assistant-proxy/",
                data=json.dumps({"enabled": True, "http_proxy": bad_url}),
                content_type="application/json",
            )
        )
        assert put_resp.status_code == 400
        assert "percent-encode" in json.loads(put_resp.content)["error"].lower()

        post_resp = assistant_proxy_test(
            rf.post(
                "/api/assistant-proxy/test/",
                data=json.dumps({"http_proxy": bad_url}),
                content_type="application/json",
            )
        )
        assert post_resp.status_code == 400
        assert "percent-encode" in json.loads(post_resp.content)["error"].lower()

    # 2. Malformed ambient env URLs use safe placeholder in GET preview and discovery (no credential/host leak).
    for bad_env in (ambiguous_fragment, ambiguous_multi_at):
        monkeypatch.setenv("HTTP_PROXY", bad_env)
        get_resp = assistant_proxy_config(rf.get("/api/assistant-proxy/"))
        assert get_resp.status_code == 200
        body = get_resp.content.decode()
        data = json.loads(body)["data"]
        assert data["env_detected"]["http_proxy"] == UNPARSEABLE_PROXY_PLACEHOLDER
        assert data["effective_endpoint"] == UNPARSEABLE_PROXY_PLACEHOLDER
        for secret in ("alice", "123", "pa@", "dummy"):
            assert secret not in body

        summary = proxy_discovery_summary(ProxySettings(enabled=False))
        assert summary["endpoint"] == UNPARSEABLE_PROXY_PLACEHOLDER

    # 3. Even if mocked persistence holds a malformed URL, GET and runtime discovery redact it safely.
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.setattr(
        AssistantProxyConfig,
        "to_proxy_settings",
        lambda self: ProxySettings(enabled=True, http_proxy=ambiguous_fragment),
    )
    get_mocked = assistant_proxy_config(rf.get("/api/assistant-proxy/"))
    assert get_mocked.status_code == 200
    mocked_body = get_mocked.content.decode()
    mocked_data = json.loads(mocked_body)["data"]
    assert mocked_data["http_proxy"] == UNPARSEABLE_PROXY_PLACEHOLDER
    assert mocked_data["effective_endpoint"] == UNPARSEABLE_PROXY_PLACEHOLDER
    for secret in ("alice", "123", "dummy"):
        assert secret not in mocked_body

    rt = runtime_module.AssistantRuntime()
    monkeypatch.setattr(agents, "discover", AsyncMock(return_value=[]))
    monkeypatch.setattr(runtime_module, "list_mcp_tool_names", AsyncMock(return_value=set()))
    monkeypatch.setattr(store, "configs", AsyncMock(return_value=[]))
    monkeypatch.setattr(
        store,
        "proxy_settings",
        AsyncMock(return_value=ProxySettings(enabled=True, http_proxy=ambiguous_fragment)),
    )
    discovery = asyncio.run(rt.discover(refresh=True))
    assert discovery["proxy"]["endpoint"] == UNPARSEABLE_PROXY_PLACEHOLDER
    assert "alice" not in json.dumps(discovery)
    assert "dummy" not in json.dumps(discovery)

    # 4. Error scrubbing redacts greedily up to the final '@' across URL tokens and Codex failures.
    scrubbed_multi = sanitize_proxy_error_text(f"error sending request via {ambiguous_multi_at}: refused")
    assert scrubbed_multi == "error sending request via socks5h://****@proxy.local:7890: refused"
    for secret in ("alice", "pa", "dummy"):
        assert secret not in scrubbed_multi

    scrubbed_frag = sanitize_proxy_error_text(f"error via {ambiguous_fragment} and {ambiguous_path}")
    assert scrubbed_frag == "error via http://****@proxy.local:7890 and http://****@proxy.local:7890"
    for secret in ("alice", "123", "dummy"):
        assert secret not in scrubbed_frag

    lines = [
        json.dumps({"id": 1, "result": {}}).encode() + b"\n",
        json.dumps({"id": 2, "result": {"thread": {"id": "th-1"}}}).encode() + b"\n",
        json.dumps({"id": 3, "result": {"turn": {"id": "tu-1"}}}).encode() + b"\n",
        json.dumps(
            {
                "method": "turn/completed",
                "params": {
                    "turn": {
                        "id": "tu-1",
                        "status": "failed",
                        "error": {"message": f"error sending request via {ambiguous_multi_at}: connection refused"},
                    }
                },
            }
        ).encode()
        + b"\n",
    ]

    async def _run_codex():
        reader = asyncio.StreamReader()
        for line in lines:
            reader.feed_data(line)
        reader.feed_eof()
        process = SimpleNamespace(stdin=SimpleNamespace(write=lambda _: None, drain=AsyncMock()), stdout=reader)
        session = SimpleNamespace(id="sess-4", native_session_id="")

        async def emit(kind, payload):
            pass

        await agents.codex_turn(process, session, "ping", emit)

    with pytest.raises(AssistantError) as codex_exc:
        asyncio.run(_run_codex())

    assert codex_exc.value.code == BACKEND_UNREACHABLE
    assert "socks5h://****@proxy.local:7890" in codex_exc.value.message
    for secret in ("alice", "pa", "dummy"):
        assert secret not in codex_exc.value.message

    # Bare multi-'@' credentials are also redacted greedily up to the final '@'.
    scrubbed_bare = sanitize_proxy_error_text("proxy=alice:pa@dummy@proxy.local:7890 refused")
    assert scrubbed_bare == "proxy=****@proxy.local:7890 refused"
    for secret in ("alice", "pa", "dummy"):
        assert secret not in scrubbed_bare

    # 5. Properly percent-encoded reserved characters in credentials are accepted and masked cleanly.
    monkeypatch.undo()
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    encoded_resp = assistant_proxy_config(
        rf.put(
            "/api/assistant-proxy/",
            data=json.dumps(
                {
                    "enabled": True,
                    "http_proxy": "http://alice:123%23dummy@proxy.local:7890",
                    "https_proxy": "socks5h://alice:pa%40dummy@proxy.local:7890",
                }
            ),
            content_type="application/json",
        )
    )
    assert encoded_resp.status_code == 200
    encoded_data = json.loads(encoded_resp.content)["data"]
    assert encoded_data["http_proxy"] == "http://alice:****@proxy.local:7890"
    assert encoded_data["https_proxy"] == "socks5h://alice:****@proxy.local:7890"
    assert encoded_data["effective_endpoint"] == "socks5h://proxy.local:7890"
    assert "dummy" not in encoded_resp.content.decode()


def test_urlparse_nfkc_and_bracket_errors_never_leak_credentials_on_put_and_post(db):
    rf = RequestFactory()
    nfkc_proxy = "socks5h://alice:dummy@proxy.local\uff1a7890"
    invalid_ipv6_proxy = "http://alice:dummy@[::1:7890"
    nfkc_test_url = "https://alice:dummy@api.example.com\uff1a443"

    for bad_proxy in (nfkc_proxy, invalid_ipv6_proxy):
        put_resp = assistant_proxy_config(
            rf.put(
                "/api/assistant-proxy/",
                data=json.dumps({"enabled": True, "http_proxy": bad_proxy}),
                content_type="application/json",
            )
        )
        assert put_resp.status_code == 400
        put_body = put_resp.content.decode()
        assert json.loads(put_body)["success"] is False
        assert "alice" not in put_body
        assert "dummy" not in put_body
        assert "NFKC" not in put_body

        post_resp = assistant_proxy_test(
            rf.post(
                "/api/assistant-proxy/test/",
                data=json.dumps({"http_proxy": bad_proxy}),
                content_type="application/json",
            )
        )
        assert post_resp.status_code == 400
        post_body = post_resp.content.decode()
        assert json.loads(post_body)["success"] is False
        assert "alice" not in post_body
        assert "dummy" not in post_body
        assert "NFKC" not in post_body

        assert mask_proxy_url(bad_proxy) == UNPARSEABLE_PROXY_PLACEHOLDER
        assert proxy_policy.proxy_endpoint_label(bad_proxy) == UNPARSEABLE_PROXY_PLACEHOLDER

    # validate_test_url() also never leaks credentials from stdlib urlparse NFKC ValueError.
    test_url_resp = assistant_proxy_test(
        rf.post(
            "/api/assistant-proxy/test/",
            data=json.dumps({"http_proxy": "http://127.0.0.1:7891", "test_url": nfkc_test_url}),
            content_type="application/json",
        )
    )
    assert test_url_resp.status_code == 400
    test_url_body = test_url_resp.content.decode()
    assert json.loads(test_url_body)["success"] is False
    assert "alice" not in test_url_body
    assert "dummy" not in test_url_body
    assert "NFKC" not in test_url_body


def test_prepare_agy_isolates_home_mcp_sandbox_and_proxy(tmp_path, monkeypatch):
    real_home = tmp_path / "real_home"
    (real_home / ".gemini" / "antigravity-cli").mkdir(parents=True)
    (real_home / ".gemini" / "config").mkdir(parents=True)
    (real_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").write_text("oauth-secret")
    (real_home / ".gemini" / "config" / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"personal-blender": {"command": "blender-mcp"}}})
    )
    monkeypatch.setattr(Path, "home", lambda: real_home)
    monkeypatch.setenv("ANTIGRAVITY_SOURCE_METADATA", "leaked")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")

    servers = [
        mcp_policy.MCPServerSpec(name="iotsploit", url="http://127.0.0.1:9900/mcp", required=True, transport="http"),
        mcp_policy.MCPServerSpec(
            name="lab-http",
            url="https://mcp.lab.local/mcp",
            headers={"Authorization": "Bearer lab-tok"},
            transport="http",
        ),
        mcp_policy.MCPServerSpec(name="legacy-sse", url="http://127.0.0.1:9901/sse", transport="sse"),
    ]
    proxy = ProxySettings(enabled=True, http_proxy="socks5h://127.0.0.1:7891", no_proxy="10.0.0.0/8")

    folder = tmp_path / "sess-agy"
    args, env = agents.prepare("agy", folder, "conv-123", servers=servers, proxy=proxy)

    assert "--no-server" in args
    assert "--disable-slash-commands" in args
    assert "--sandbox" in args
    assert "--output-format" in args and "stream-json" in args
    assert "--conversation" in args and "conv-123" in args

    settings_idx = args.index("--settings") + 1
    settings_obj = json.loads(args[settings_idx])
    assert settings_obj["permissions"]["allow"] == ["mcp(iotsploit/*)", "mcp(lab-http/*)"]
    assert "Bash(*)" in settings_obj["permissions"]["deny"]

    private_home = Path(env["HOME"])
    assert private_home == folder / "agy"
    assert (private_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").read_text() == "oauth-secret"
    mcp_cfg = json.loads((private_home / ".gemini" / "config" / "mcp_config.json").read_text())
    assert set(mcp_cfg["mcpServers"]) == {"iotsploit", "lab-http"}
    assert "personal-blender" not in mcp_cfg["mcpServers"]
    assert "legacy-sse" not in mcp_cfg["mcpServers"]
    assert mcp_cfg["mcpServers"]["lab-http"]["headers"] == {"Authorization": "Bearer lab-tok"}
    assert "ANTIGRAVITY_SOURCE_METADATA" not in env

    assert env["HTTP_PROXY"] == "socks5h://127.0.0.1:7891"
    assert env["HTTPS_PROXY"] == "socks5h://127.0.0.1:7891"
    assert env["ALL_PROXY"] == "socks5h://127.0.0.1:7891"
    for item in ("10.0.0.0/8", "127.0.0.1", "localhost", "::1"):
        assert item in env["NO_PROXY"]

    # Unchecking agy explicitly strips ambient proxy env vars.
    proxy_off = ProxySettings(
        enabled=True,
        http_proxy="http://127.0.0.1:7891",
        targets={**proxy_policy.DEFAULT_PROXY_TARGETS, "agy": False},
    )
    _, env_direct = agents.prepare("agy", tmp_path / "sess-agy-direct", None, servers=servers, proxy=proxy_off)
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        assert key not in env_direct


def test_agy_turn_streams_text_mcp_tools_resume_and_error_classification():
    lines = [
        json.dumps({"event": "init", "conversation_id": "conv-abc", "init": {"tools": ["call_mcp_tool"]}}).encode()
        + b"\n",
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "conversation_id": "conv-abc",
                    "step_index": 2,
                    "state": "ACTIVE",
                    "step_type": "tool",
                    "tool_name": "read_file",
                    "tool_info": {"name": "read_file", "parameters": {"Path": "/tmp/schema.json"}},
                },
            }
        ).encode()
        + b"\n",
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "conversation_id": "conv-abc",
                    "step_index": 4,
                    "state": "ACTIVE",
                    "step_type": "tool",
                    "tool_name": "call_mcp_tool",
                    "tool_info": {
                        "name": "call_mcp_tool",
                        "parameters": {"ServerName": "iotsploit", "ToolName": "system_status", "Arguments": {}},
                    },
                },
            }
        ).encode()
        + b"\n",
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "conversation_id": "conv-abc",
                    "step_index": 4,
                    "state": "DONE",
                    "step_type": "tool",
                    "tool_name": "call_mcp_tool",
                    "tool_info": {
                        "name": "call_mcp_tool",
                        "parameters": {"ServerName": "iotsploit", "ToolName": "system_status", "Arguments": {}},
                        "output": '{"status":"success","healthy":true}',
                    },
                },
            }
        ).encode()
        + b"\n",
        json.dumps(
            {
                "event": "step_update",
                "step_update": {
                    "conversation_id": "conv-abc",
                    "step_index": 5,
                    "state": "ACTIVE",
                    "step_type": "agent_response",
                    "text_delta": "Backend healthy.",
                },
            }
        ).encode()
        + b"\n",
        json.dumps(
            {
                "event": "result",
                "result": {"conversation_id": "conv-abc", "status": "SUCCESS", "response": "Backend healthy."},
            }
        ).encode()
        + b"\n",
    ]

    emitted = []

    async def _run_ok():
        reader = asyncio.StreamReader()
        for line in lines:
            reader.feed_data(line)
        reader.feed_eof()
        process = SimpleNamespace(stdout=reader, returncode=0, wait=AsyncMock(return_value=0))
        session = SimpleNamespace(id="sess-agy-1", native_session_id="")

        async def emit(kind, payload):
            emitted.append((kind, payload))

        await agents.agy_turn(process, session, emit, server_names=("iotsploit",))
        return session.native_session_id

    conv_id = asyncio.run(_run_ok())
    assert conv_id == "conv-abc"
    assert emitted == [
        ("tool.start", {"name": "system_status", "arguments": {}, "call_id": "agy-step-4"}),
        (
            "tool.result",
            {"name": "system_status", "output": '{"status":"success","healthy":true}', "call_id": "agy-step-4"},
        ),
        ("text.delta", {"text": "Backend healthy."}),
    ]

    # Network/EOF error through proxy classifies as BackendUnreachable and redacts proxy credentials.
    async def _run_net_fail():
        reader = asyncio.StreamReader()
        reader.feed_eof()
        stderr_task = asyncio.create_task(
            asyncio.sleep(
                0,
                result='Eligibility check failed via socks5h://alice:topsecret@proxy.local:7891: EOF',
            )
        )
        process = SimpleNamespace(stdout=reader, returncode=1, wait=AsyncMock(return_value=1))
        session = SimpleNamespace(id="sess-agy-2", native_session_id="")

        async def emit(kind, payload):
            pass

        await agents.agy_turn(process, session, emit, stderr_task=stderr_task)

    with pytest.raises(AssistantError) as net_exc:
        asyncio.run(_run_net_fail())
    assert net_exc.value.code == BACKEND_UNREACHABLE
    assert "AI Assistant Settings -> Proxy" in net_exc.value.message
    assert "topsecret" not in net_exc.value.message

    # Auth failure classifies as ProviderAuthError with agy login hint.
    async def _run_auth_fail():
        reader = asyncio.StreamReader()
        reader.feed_eof()
        stderr_task = asyncio.create_task(asyncio.sleep(0, result="401 Unauthorized: please sign in"))
        process = SimpleNamespace(stdout=reader, returncode=1, wait=AsyncMock(return_value=1))
        session = SimpleNamespace(id="sess-agy-3", native_session_id="")

        async def emit(kind, payload):
            pass

        await agents.agy_turn(process, session, emit, stderr_task=stderr_task)

    with pytest.raises(AssistantError) as auth_exc:
        asyncio.run(_run_auth_fail())
    assert auth_exc.value.code == PROVIDER_AUTH_ERROR
    assert "agy login" in auth_exc.value.message
