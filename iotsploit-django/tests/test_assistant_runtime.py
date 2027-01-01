"""Assistant turns keep text context and never replay execution."""

import asyncio
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import uuid

import django
from django.apps import apps
import pytest

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from iotsploit_django.agent_runtime import agents, providers, runtime as runtime_module, store
from iotsploit_django.adapters.django.assistant import AssistantEvent, AssistantSession

pytestmark = pytest.mark.unit


def test_private_conversations_have_ordered_unique_events(db):
    first = AssistantSession.objects.create(client_key="first")
    second = AssistantSession.objects.create(client_key="second")
    turn = uuid.uuid4()

    event = store.append.func(first.id, turn, "user.message", {"text": "List devices"})
    store.append.func(first.id, turn, "text.delta", {"text": "Two devices"})

    assert event["seq"] == 1
    assert list(first.events.values_list("seq", flat=True)) == [1, 2]
    assert not second.events.exists()
    assert store.sessions.func("second")[0]["id"] == str(second.id)
    with pytest.raises(AssistantSession.DoesNotExist):
        store.load.func("second", first.id)
    AssistantEvent.objects.filter(session=first).delete()


@pytest.mark.parametrize("engine", ["claude", "codex", "opencode"])
def test_cli_configuration_enables_iotsploit_mcp_and_excludes_shell_tools(tmp_path, monkeypatch, engine):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "user-codex"))
    monkeypatch.setenv("OPENCODE_CONFIG", "untrusted-project.json")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "user-data"))
    monkeypatch.setenv("IOTSPLOIT_MCP_URL", "http://127.0.0.1:9900/mcp")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:7897")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    folder = tmp_path / "conversation"

    args, env = agents.prepare(engine, folder, "session-123")

    assert "127.0.0.1" in env["NO_PROXY"] and "localhost" in env["NO_PROXY"]
    if engine == "claude":
        assert args[args.index("--tools") + 1] == ""
        assert "--restricted" in args and "--strict-mcp-config" in args and "--bare" in args
        assert args[args.index("--permission-mode") + 1] == "dontAsk"
        assert args[args.index("--allowed-tools") + 1] == "mcp__iotsploit__*"
        assert args[args.index("--resume") + 1] == "session-123"
        assert json.loads((folder / "mcp.json").read_text()) == {
            "mcpServers": {"iotsploit": {"type": "http", "url": "http://127.0.0.1:9900/mcp"}}
        }
    elif engine == "codex":
        config = (folder / "codex" / "config.toml").read_text()
        assert 'sandbox_mode = "read-only"' in config
        assert "shell_tool = false" in config and "apps = false" in config
        assert "[mcp_servers.iotsploit]" in config
        assert 'url = "http://127.0.0.1:9900/mcp"' in config
        assert "required = true" in config
        assert env["CODEX_HOME"] != str(tmp_path / "user-codex")
    else:
        config = json.loads((folder / "opencode.json").read_text())
        assert config == {
            "permission": {"*": "deny", "iotsploit_*": "allow"},
            "mcp": {"iotsploit": {"type": "remote", "url": "http://127.0.0.1:9900/mcp", "enabled": True}},
        }
        assert env["OPENCODE_CONFIG"] != "untrusted-project.json"
        assert env["XDG_CONFIG_HOME"].startswith(str(folder))
        assert "--session" in args


def test_discovery_lists_shadowed_binaries_in_version_order(tmp_path, monkeypatch):
    dirs = [tmp_path / "old", tmp_path / "new"]
    for folder in dirs:
        folder.mkdir()
        (folder / "codex").touch(mode=0o755)
    monkeypatch.setattr(os, "get_exec_path", lambda: [str(p) for p in dirs])

    async def spawn(path, *args, **kwargs):
        assert args == ("--version",)
        version = b"codex-cli 0.76.0" if Path(path).parent == dirs[0] else b"codex-cli 0.160.0"
        return SimpleNamespace(communicate=AsyncMock(return_value=(version, b"")), returncode=0)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)

    result = asyncio.run(agents.discover())

    codex = [r for r in result if r["engine"] == "codex"]
    assert [r["state"] for r in codex] == ["ready", "unsupported_version"]
    assert len({r["path"] for r in codex}) == 2


@pytest.mark.parametrize(
    "tools,mcp_servers,plugins,chunks,expected_text,expected_error,expected_code",
    [
        pytest.param(
            ["mcp_call", "mcp_get", "mcp_list"],
            [{"name": "iotsploit", "status": "connected"}],
            [],
            ["Hello"],
            "Hello",
            None,
            None,
            id="normal-text",
        ),
        pytest.param(
            ["mcp_call", "Bash"],
            [{"name": "iotsploit", "status": "connected"}],
            [],
            ["Hello"],
            "",
            "Qoder China started with unexpected tools or plugins enabled.",
            "AgentProtocolError",
            id="unexpected-tool-enabled",
        ),
        pytest.param(
            ["mcp_call"],
            [{"name": "iotsploit", "status": "connected"}, {"name": "other", "status": "connected"}],
            [],
            ["Hello"],
            "",
            "Qoder China started with unexpected tools or plugins enabled.",
            "AgentProtocolError",
            id="unexpected-mcp-server",
        ),
        pytest.param(
            ["mcp_call"],
            [{"name": "iotsploit", "status": "connected"}],
            ["some-plugin"],
            ["Hello"],
            "",
            "Qoder China started with unexpected tools or plugins enabled.",
            "AgentProtocolError",
            id="unexpected-plugin",
        ),
        pytest.param(
            ["mcp_call", "mcp_get", "mcp_list"],
            [{"name": "iotsploit", "status": "disconnected"}],
            [],
            ["Hello"],
            "",
            "IoTSploit MCP server is unreachable. Start iotsploit-mcp and try again.",
            "BackendUnreachable",
            id="mcp-offline",
        ),
        pytest.param(
            ["mcp_call", "mcp_get", "mcp_list"],
            [{"name": "iotsploit", "status": "connected"}],
            [],
            ["I need more context.\n<｜DSML｜ calls>", "Internal call payload"],
            "I need more context.\n",
            "Qoder China attempted a tool call. No command was run.",
            "AgentProtocolError",
            id="tool-marker",
        ),
        pytest.param(
            ["mcp_call", "mcp_get", "mcp_list"],
            [{"name": "iotsploit", "status": "connected"}],
            [],
            ["I need more context.\n<", "｜DS", "ML｜ call", "s>Internal call payload"],
            "I need more context.\n",
            "Qoder China attempted a tool call. No command was run.",
            "AgentProtocolError",
            id="split-tool-marker",
        ),
        pytest.param(
            ["mcp_call", "mcp_get", "mcp_list"],
            [{"name": "iotsploit", "status": "connected"}],
            [],
            ["Try `ls -la` when x <", " 3. A literal <", "｜DSML"],
            "Try `ls -la` when x < 3. A literal <｜DSML",
            None,
            None,
            id="command-example-and-incomplete-prefix",
        ),
    ],
)
def test_qoder_runtime_transcript(tmp_path, monkeypatch, tools, mcp_servers, plugins, chunks, expected_text, expected_error, expected_code):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))
    monkeypatch.setenv("QODER_CONFIG_DIR", str(tmp_path / "untrusted"))
    monkeypatch.setenv("IOTSPLOIT_MCP_URL", "http://127.0.0.1:9900/mcp")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    auth = tmp_path / ".qoder-cn" / ".auth"
    auth.mkdir(parents=True)
    (auth / "user").write_text("test credential")
    (auth.parent / "settings.json").write_text('{"hooks":{"Stop":[]}}')
    events = [
        {
            "type": "system",
            "subtype": "init",
            "tools": tools,
            "mcp_servers": mcp_servers,
            "plugins": plugins,
            "session_id": "qoder-1",
        },
        *({"type": "stream_event", "event": {"delta": {"type": "text_delta", "text": text}}} for text in chunks),
        {"type": "result", "is_error": False},
    ]

    async def stream():
        for event in events:
            yield json.dumps(event).encode()

    process = SimpleNamespace(
        stdin=Mock(drain=AsyncMock()),
        stdout=stream(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=0,
    )
    spawn = AsyncMock(return_value=process)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    session = SimpleNamespace(
        id="chat", mode="local", title="New conversation", history=[],
        engine="qoderclicn", binary_path="/bin/qoderclicn", native_session_id="qoder-1",
    )
    monkeypatch.setattr(store, "has_turn", AsyncMock(return_value=False))
    monkeypatch.setattr(store, "save_context", AsyncMock())
    append = AsyncMock()
    monkeypatch.setattr(store, "append", append)

    async def run():
        runtime = runtime_module.AssistantRuntime()
        await runtime.start(session, {"type": "turn.send", "text": "Hi", "turn_id": str(uuid.uuid4())})
        await runtime.active[session.id]

    asyncio.run(run())

    output = [call.args[2:] for call in append.await_args_list]
    assert "".join(payload["text"] for kind, payload in output if kind == "text.delta") == expected_text
    terminal = [(kind, payload) for kind, payload in output if kind.startswith("turn.") and kind != "turn.started"]
    assert terminal == (
        [("turn.error", {"code": expected_code, "message": expected_error})]
        if expected_error
        else [("turn.done", {})]
    )
    args, env = spawn.await_args.args, spawn.await_args.kwargs["env"]
    assert args[args.index("--resume") + 1] == "qoder-1"
    assert args[args.index("--disallowed-tools") + 1] == "ImageUnderstand"
    assert args[args.index("--allowed-tools") + 1] == "mcp_list,mcp_get,mcp__iotsploit__*"
    assert "iotsploit MCP server" in args[args.index("--append-system-prompt") + 1]
    assert json.loads((tmp_path / "sessions" / "chat" / "mcp.json").read_text()) == {
        "mcpServers": {"iotsploit": {"type": "http", "url": "http://127.0.0.1:9900/mcp"}}
    }
    assert "QODER_CONFIG_DIR" not in env
    private_profile = Path(env["HOME"]) / ".qoder-cn"
    assert (private_profile / ".auth" / "user").read_text() == "test credential"
    assert not (private_profile / "settings.json").exists()


@pytest.mark.parametrize(
    "terminal, expected_error",
    [
        (b'{"type":"result","is_error":false}', None),
        (
            b'{"type":"result","result":"unfinished',
            "Qoder sent an incomplete or invalid response. Check the last result before retrying.",
        ),
        (
            b'{"type":"error","error":"Repeated tool call requires confirmation, but no interactive prompt is available."}',
            "Qoder stopped because a repeated call needed confirmation.",
        ),
    ],
)
def test_qoder_forwards_mcp_tool_events(tmp_path, monkeypatch, terminal, expected_error):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    auth = tmp_path / ".qoder-cn" / ".auth"
    auth.mkdir(parents=True)
    (auth / "user").write_text("test credential")
    events = [
        {
            "type": "system",
            "subtype": "init",
            "tools": ["mcp_call", "mcp_get", "mcp_list"],
            "mcp_servers": [{"name": "iotsploit", "status": "connected"}],
            "plugins": [],
            "session_id": "qoder-2",
        },
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "tool_use", "id": "get-1", "name": "mcp_get", "input": {"toolName": "mcp__iotsploit__list_device_drivers"}},
                ]
            },
        },
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "call-1",
                        "name": "mcp_call",
                        "input": {"toolName": "mcp__iotsploit__list_device_drivers", "arguments": {}},
                    },
                ]
            },
        },
        {
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": "call-1", "is_error": False, "content": '{"status":"success","drivers":["drv_esp32"]}'},
                ]
            },
        },
        {"type": "stream_event", "event": {"delta": {"type": "text_delta", "text": "Found drv_esp32"}}},
    ]

    async def stream():
        for event in events:
            yield json.dumps(event).encode()
        yield terminal

    process = SimpleNamespace(
        stdin=Mock(drain=AsyncMock()),
        stdout=stream(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=0,
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    session = SimpleNamespace(
        id="chat-tools", mode="local", title="New conversation", history=[],
        engine="qoderclicn", binary_path="/bin/qoderclicn", native_session_id="",
    )
    emit = AsyncMock()

    turn = agents.cli_turn(session, "Which drivers?", emit)
    if expected_error:
        with pytest.raises(ValueError) as exc:
            asyncio.run(turn)
        assert str(exc.value) == expected_error
    else:
        asyncio.run(turn)

    emitted = [call.args for call in emit.await_args_list]
    assert emitted == [
        ("tool.start", {"name": "list_device_drivers", "arguments": {}, "call_id": "call-1"}),
        ("tool.result", {"name": "list_device_drivers", "output": '{"status":"success","drivers":["drv_esp32"]}', "call_id": "call-1"}),
        ("text.delta", {"text": "Found drv_esp32"}),
    ]


def _fake_mcp_session(tools=None, call_results=None):
    from contextlib import asynccontextmanager

    tools = tools or []
    call_results = call_results or {}

    class FakeMCP:
        async def list_tools(self):
            return SimpleNamespace(tools=tools)

        async def call_tool(self, name, arguments):
            return call_results[name](arguments)

    @asynccontextmanager
    async def open_session(url):
        yield FakeMCP()

    return open_session


@pytest.mark.parametrize("finish_reason", ["stop", "length", None])
def test_openai_streams_text_with_mcp_tools(monkeypatch, finish_reason):
    mcp_tool = SimpleNamespace(
        name="list_device_drivers",
        description="List available device drivers.",
        inputSchema={"type": "object", "properties": {}},
    )
    monkeypatch.setattr(providers, "_open_mcp_session", _fake_mcp_session(tools=[mcp_tool]))

    async def chunks():
        for text, reason in [("Hello", None), (None, finish_reason)]:
            yield SimpleNamespace(
                choices=[SimpleNamespace(finish_reason=reason, delta=SimpleNamespace(content=text, tool_calls=None))]
            )

    class Client:
        chat = SimpleNamespace(completions=SimpleNamespace(create=AsyncMock(side_effect=lambda **kw: chunks())))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(AsyncOpenAI=lambda **kwargs: Client(), AsyncAzureOpenAI=lambda **kwargs: Client()),
    )
    history = [
        {"role": "user", "content": "Earlier question"},
        {"role": "assistant", "content": None, "tool_calls": [{}]},
        {"role": "tool", "tool_call_id": "call-1", "content": "Earlier result"},
        {"role": "user", "content": "Follow up"},
    ]
    session = SimpleNamespace(history=history)
    config = SimpleNamespace(
        provider="openai", model_name="model", api_url="https://example.test/v1", extra_config={},
        get_api_key=lambda: "test-key",
    )
    emit = AsyncMock()

    if finish_reason == "stop":
        asyncio.run(providers.api_turn(session, config, emit))
        assert session.history == [history[0], history[-1], {"role": "assistant", "content": "Hello"}]
    else:
        message = "output limit reached" if finish_reason == "length" else "stream ended"
        with pytest.raises(ValueError, match=message):
            asyncio.run(providers.api_turn(session, config, emit))
        assert session.history is history
    request = Client.chat.completions.create.await_args.kwargs
    assert request["tools"][0]["function"]["name"] == "list_device_drivers"
    assert request["messages"][1:] == [history[0], history[-1]]
    emit.assert_awaited_once_with("text.delta", {"text": "Hello"})


def test_openai_executes_mcp_tool_loop(monkeypatch):
    mcp_tool = SimpleNamespace(
        name="list_device_drivers",
        description="List drivers",
        inputSchema={"type": "object", "properties": {}},
    )
    monkeypatch.setattr(
        providers,
        "_open_mcp_session",
        _fake_mcp_session(
            tools=[mcp_tool],
            call_results={
                "list_device_drivers": lambda args: SimpleNamespace(
                    isError=False,
                    content=[SimpleNamespace(text='{"status":"success","drivers":["drv_esp32"]}')],
                )
            },
        ),
    )

    round_num = 0

    async def chunks():
        nonlocal round_num
        round_num += 1
        if round_num == 1:
            yield SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        finish_reason=None,
                        delta=SimpleNamespace(
                            content=None,
                            tool_calls=[
                                SimpleNamespace(
                                    index=0,
                                    id="call-42",
                                    function=SimpleNamespace(name="list_device_drivers", arguments="{}"),
                                )
                            ],
                        ),
                    )
                ]
            )
            yield SimpleNamespace(
                choices=[SimpleNamespace(finish_reason="tool_calls", delta=SimpleNamespace(content=None, tool_calls=None))]
            )
        else:
            yield SimpleNamespace(
                choices=[SimpleNamespace(finish_reason=None, delta=SimpleNamespace(content="Found drv_esp32", tool_calls=None))]
            )
            yield SimpleNamespace(
                choices=[SimpleNamespace(finish_reason="stop", delta=SimpleNamespace(content=None, tool_calls=None))]
            )

    class Client:
        chat = SimpleNamespace(completions=SimpleNamespace(create=AsyncMock(side_effect=lambda **kw: chunks())))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(
        sys.modules,
        "openai",
        SimpleNamespace(AsyncOpenAI=lambda **kwargs: Client(), AsyncAzureOpenAI=lambda **kwargs: Client()),
    )
    session = SimpleNamespace(history=[{"role": "user", "content": "Which drivers?"}])
    config = SimpleNamespace(
        provider="openai", model_name="model", api_url="https://example.test/v1", extra_config={},
        get_api_key=lambda: "test-key",
    )
    emit = AsyncMock()

    asyncio.run(providers.api_turn(session, config, emit))

    assert [call.args for call in emit.await_args_list] == [
        ("tool.start", {"name": "list_device_drivers", "arguments": {}, "call_id": "call-42"}),
        ("tool.result", {"name": "list_device_drivers", "output": '{"status":"success","drivers":["drv_esp32"]}', "call_id": "call-42"}),
        ("text.delta", {"text": "Found drv_esp32"}),
    ]
    assert session.history[-1] == {"role": "assistant", "content": "Found drv_esp32"}


def test_claude_and_opencode_forward_mcp_tool_events(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    claude_events = [
        {
            "type": "system",
            "subtype": "init",
            "tools": ["mcp__iotsploit__list_device_drivers"],
            "mcp_servers": [{"name": "iotsploit", "status": "connected"}],
            "plugins": [],
            "session_id": "claude-1",
        },
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "tool_use", "id": "tu-1", "name": "mcp__iotsploit__list_device_drivers", "input": {}},
                ]
            },
        },
        {
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": "tu-1", "is_error": False, "content": '{"status":"success","drivers":["drv_esp32"]}'},
                ]
            },
        },
        {"type": "stream_event", "event": {"delta": {"type": "text_delta", "text": "1 driver"}}},
        {"type": "result", "is_error": False},
    ]

    async def claude_stream():
        for event in claude_events:
            yield json.dumps(event).encode()

    process = SimpleNamespace(
        stdin=Mock(drain=AsyncMock()),
        stdout=claude_stream(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=0,
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    session = SimpleNamespace(
        id="claude-chat", mode="local", title="New conversation", history=[],
        engine="claude", binary_path="/bin/claude", native_session_id="",
    )
    emit = AsyncMock()
    asyncio.run(agents.cli_turn(session, "Which drivers?", emit))
    assert [call.args for call in emit.await_args_list] == [
        ("tool.start", {"name": "list_device_drivers", "arguments": {}, "call_id": "tu-1"}),
        ("tool.result", {"name": "list_device_drivers", "output": '{"status":"success","drivers":["drv_esp32"]}', "call_id": "tu-1"}),
        ("text.delta", {"text": "1 driver"}),
    ]

    opencode_events = [
        {
            "type": "tool_use",
            "part": {
                "callID": "oc-1",
                "tool": "iotsploit_list_device_drivers",
                "state": {"status": "completed", "input": {}, "output": '{"status":"success","drivers":["drv_esp32"]}'},
            },
        },
        {"type": "text", "part": {"text": "1 driver"}},
        {"type": "step_finish", "part": {"reason": "stop"}},
    ]

    async def opencode_stream():
        for event in opencode_events:
            yield json.dumps(event).encode()

    oc_process = SimpleNamespace(
        stdin=Mock(drain=AsyncMock()),
        stdout=opencode_stream(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=0,
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=oc_process))
    oc_session = SimpleNamespace(
        id="oc-chat", mode="local", title="New conversation", history=[],
        engine="opencode", binary_path="/bin/opencode", native_session_id="",
    )
    oc_emit = AsyncMock()
    asyncio.run(agents.cli_turn(oc_session, "Which drivers?", oc_emit))
    assert [call.args for call in oc_emit.await_args_list] == [
        ("tool.start", {"name": "list_device_drivers", "arguments": {}, "call_id": "oc-1"}),
        ("tool.result", {"name": "list_device_drivers", "output": '{"status":"success","drivers":["drv_esp32"]}', "call_id": "oc-1"}),
        ("text.delta", {"text": "1 driver"}),
    ]


def test_runtime_cancels_and_replayed_turn_ids_do_not_execute(monkeypatch):
    async def scenario():
        events = []
        started = asyncio.Event()
        runtime = runtime_module.AssistantRuntime()
        session = SimpleNamespace(id=uuid.uuid4(), mode="api", history=[], title="New conversation", config_id=None)

        async def append(session_id, turn_id, kind, payload):
            event = {"session_id": session_id, "turn_id": turn_id, "type": kind, "seq": len(events) + 1, **payload}
            events.append(event)
            return event

        async def execute(*args):
            started.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(store, "append", append)
        monkeypatch.setattr(
            store, "has_turn", AsyncMock(side_effect=lambda sid, tid: any(e["turn_id"] == tid for e in events))
        )
        monkeypatch.setattr(store, "save_context", AsyncMock())
        monkeypatch.setattr(store, "config", AsyncMock())
        monkeypatch.setattr(runtime_module, "api_turn", execute)
        command = {"type": "turn.send", "turn_id": str(uuid.uuid4()), "text": "List devices"}

        await runtime.start(session, command)
        await started.wait()
        with pytest.raises(ValueError, match="already running"):
            await runtime.start(session, {**command, "turn_id": str(uuid.uuid4())})
        await runtime.cancel(session.id)
        assert events[-1]["type"] == "turn.cancelled"
        assert not runtime.active
        await runtime.start(session, command)
        assert not runtime.active

    asyncio.run(scenario())


def test_scan_requires_explicit_confirmation(monkeypatch):
    monkeypatch.setattr(store, "has_turn", AsyncMock(return_value=False))
    runtime = runtime_module.AssistantRuntime()
    session = SimpleNamespace(id=uuid.uuid4())
    with pytest.raises(ValueError, match="Confirm device scanning"):
        asyncio.run(
            runtime.start(session, {"type": "quick_action.run", "action": "scan_devices", "turn_id": str(uuid.uuid4())})
        )


def test_discover_advertises_and_filters_quick_actions(monkeypatch):
    monkeypatch.setattr(agents, "discover", AsyncMock(return_value=[]))
    monkeypatch.setattr(store, "configs", AsyncMock(return_value=[]))
    runtime = runtime_module.AssistantRuntime()

    monkeypatch.setattr(
        runtime_module,
        "list_mcp_tool_names",
        AsyncMock(return_value={"list_devices", "system_health", "scan_devices"}),
    )
    filtered = asyncio.run(runtime.discover())
    assert [item["id"] for item in filtered["quick_actions"]] == [
        "list_devices",
        "system_health",
        "scan_devices",
    ]

    monkeypatch.setattr(runtime_module, "list_mcp_tool_names", AsyncMock(return_value=None))
    fallback = asyncio.run(runtime.discover())
    assert [item["id"] for item in fallback["quick_actions"]] == [
        item["id"] for item in runtime_module.QUICK_ACTIONS
    ]


def test_read_only_quick_action_runs_without_confirmation(monkeypatch):
    events = []
    saved = []

    async def fake_append(session_id, turn_id, kind, payload):
        event = {"session_id": str(session_id), "turn_id": turn_id, "type": kind, **payload}
        events.append(event)
        return event

    async def fake_run_quick_action(name, url, emit, call_id):
        assert name == "list_devices"
        await emit("tool.start", {"name": name, "arguments": {}, "call_id": call_id})
        await emit("tool.result", {"name": name, "output": '{"devices": []}', "call_id": call_id})
        return '{"devices": []}'

    monkeypatch.setattr(store, "has_turn", AsyncMock(return_value=False))
    monkeypatch.setattr(store, "append", fake_append)
    monkeypatch.setattr(store, "save_context", AsyncMock(side_effect=lambda s: saved.append(list(s.history))))
    monkeypatch.setattr(runtime_module, "run_quick_action", fake_run_quick_action)

    async def scenario():
        runtime = runtime_module.AssistantRuntime()
        session = SimpleNamespace(id=uuid.uuid4(), title="New conversation", history=[], mode="api")
        await runtime.start(
            session,
            {"type": "quick_action.run", "action": "list_devices", "turn_id": str(uuid.uuid4())},
        )
        task = runtime.active[str(session.id)]
        await task
        assert any(e["type"] == "tool.result" and e["name"] == "list_devices" for e in events)
        text_events = [e for e in events if e["type"] == "text.delta"]
        assert text_events and "No devices found" in text_events[0]["text"]
        assert events[-1]["type"] == "turn.done"
        assert saved and "Direct IoTSploit action list_devices returned:" in saved[-1][-1]["content"]

    asyncio.run(scenario())


@pytest.mark.parametrize("status", ["completed", "failed"])
def test_codex_protocol_resumes_and_never_grants_permissions(status):
    async def scenario():
        requests = []
        messages = [
            {"id": 1, "result": {}},
            {"id": 2, "result": {"thread": {"id": "native-thread"}}},
            {"id": 99, "method": "item/commandExecution/requestApproval", "params": {}},
            {"id": 3, "result": {}},
            {
                "method": "item/started",
                "params": {"item": {"id": "mcp-1", "type": "mcpToolCall", "tool": "list_device_drivers", "arguments": {}}},
            },
            {
                "method": "item/completed",
                "params": {
                    "item": {
                        "id": "mcp-1",
                        "type": "mcpToolCall",
                        "tool": "list_device_drivers",
                        "status": "completed",
                        "result": {"content": [{"type": "text", "text": '{"status":"success","drivers":["drv_esp32"]}'}]},
                    }
                },
            },
            {"method": "item/agentMessage/delta", "params": {"delta": "Found ESP32"}},
            {"method": "turn/completed", "params": {"turn": {"status": status}}},
        ]
        process = SimpleNamespace(
            stdin=SimpleNamespace(write=lambda data: requests.append(json.loads(data)), drain=AsyncMock()),
            stdout=SimpleNamespace(readline=AsyncMock(side_effect=[(json.dumps(m) + "\n").encode() for m in messages])),
        )
        session = SimpleNamespace(id=uuid.uuid4(), native_session_id="native-thread")
        emit = AsyncMock()

        if status == "failed":
            with pytest.raises(ValueError, match="failed or was interrupted"):
                await agents.codex_turn(process, session, "List devices", emit)
        else:
            await agents.codex_turn(process, session, "List devices", emit)

        resume = next(r for r in requests if r.get("method") == "thread/resume")
        assert resume["params"]["sandbox"] == "read-only"
        assert resume["params"]["approvalPolicy"] == "never"
        assert next(r for r in requests if r.get("id") == 99)["error"]["code"] == -32601
        assert [call.args for call in emit.await_args_list] == [
            ("tool.start", {"name": "list_device_drivers", "arguments": {}, "call_id": "mcp-1"}),
            ("tool.result", {"name": "list_device_drivers", "output": '{"status":"success","drivers":["drv_esp32"]}', "call_id": "mcp-1"}),
            ("text.delta", {"text": "Found ESP32"}),
        ]

    asyncio.run(scenario())


def test_anthropic_streams_text_with_mcp_tools(monkeypatch):
    mcp_tool = SimpleNamespace(
        name="list_device_drivers",
        description="List available device drivers.",
        inputSchema={"type": "object", "properties": {}},
    )
    monkeypatch.setattr(providers, "_open_mcp_session", _fake_mcp_session(tools=[mcp_tool]))

    class Stream:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        @property
        async def text_stream(self):
            yield "Follow-up answer"

        async def get_final_message(self):
            return SimpleNamespace(stop_reason="end_turn")

    class Client:
        messages = SimpleNamespace(stream=Mock(return_value=Stream()))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(AsyncAnthropic=lambda **kwargs: Client()))
    session = SimpleNamespace(history=[
        {"role": "user", "content": "Earlier question"},
        {"role": "assistant", "content": [{"type": "text", "text": "Earlier answer"}, {"type": "tool_use"}]},
        {"role": "user", "content": [{"type": "tool_result", "content": "Earlier result"}]},
        {"role": "user", "content": "Follow up"},
    ])
    config = SimpleNamespace(
        provider="anthropic", model_name="model", api_url="https://example.test", extra_config={},
        get_api_key=lambda: "test-key",
    )
    emit = AsyncMock()

    asyncio.run(providers.api_turn(session, config, emit))

    request = Client.messages.stream.call_args.kwargs
    assert request["tools"][0]["name"] == "list_device_drivers"
    assert request["messages"] == [
        {"role": "user", "content": "Earlier question"},
        {"role": "assistant", "content": "Earlier answer"},
        {"role": "user", "content": "Follow up"},
    ]
    assert session.history[-1] == {"role": "assistant", "content": "Follow-up answer"}
    emit.assert_awaited_once_with("text.delta", {"text": "Follow-up answer"})


def test_anthropic_executes_mcp_tool_loop(monkeypatch):
    mcp_tool = SimpleNamespace(
        name="list_device_drivers",
        description="List drivers",
        inputSchema={"type": "object", "properties": {}},
    )
    monkeypatch.setattr(
        providers,
        "_open_mcp_session",
        _fake_mcp_session(
            tools=[mcp_tool],
            call_results={
                "list_device_drivers": lambda args: SimpleNamespace(
                    isError=False,
                    content=[SimpleNamespace(text='{"status":"success","drivers":["drv_esp32"]}')],
                )
            },
        ),
    )

    round_num = 0

    class Stream:
        def __init__(self, current):
            self.current = current

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        @property
        async def text_stream(self):
            if self.current == 2:
                yield "Found drv_esp32"

        async def get_final_message(self):
            if self.current == 1:
                return SimpleNamespace(
                    stop_reason="tool_use",
                    content=[SimpleNamespace(type="tool_use", id="tu-9", name="list_device_drivers", input={})],
                )
            return SimpleNamespace(stop_reason="end_turn", content=[])

    def open_stream(**kwargs):
        nonlocal round_num
        round_num += 1
        return Stream(round_num)

    class Client:
        messages = SimpleNamespace(stream=Mock(side_effect=open_stream))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(AsyncAnthropic=lambda **kwargs: Client()))
    session = SimpleNamespace(history=[{"role": "user", "content": "Which drivers?"}])
    config = SimpleNamespace(
        provider="anthropic", model_name="model", api_url="https://example.test", extra_config={},
        get_api_key=lambda: "test-key",
    )
    emit = AsyncMock()

    asyncio.run(providers.api_turn(session, config, emit))

    assert [call.args for call in emit.await_args_list] == [
        ("tool.start", {"name": "list_device_drivers", "arguments": {}, "call_id": "tu-9"}),
        ("tool.result", {"name": "list_device_drivers", "output": '{"status":"success","drivers":["drv_esp32"]}', "call_id": "tu-9"}),
        ("text.delta", {"text": "Found drv_esp32"}),
    ]
    assert session.history[-1] == {"role": "assistant", "content": "Found drv_esp32"}


def test_cancelling_a_queued_turn_releases_the_session(monkeypatch):
    async def scenario():
        runtime = runtime_module.AssistantRuntime()
        session = SimpleNamespace(id=uuid.uuid4())
        monkeypatch.setattr(store, "has_turn", AsyncMock(return_value=False))
        append = AsyncMock(return_value={})
        monkeypatch.setattr(store, "append", append)
        command = {"type": "turn.send", "turn_id": str(uuid.uuid4()), "text": "List devices"}

        await runtime.start(session, command)
        await runtime.cancel(session.id)

        assert not runtime.active
        assert append.await_args.args[2] == "turn.cancelled"

    asyncio.run(scenario())


def test_deleting_a_conversation_removes_it_with_its_events(db):
    first = AssistantSession.objects.create(client_key="first")
    second = AssistantSession.objects.create(client_key="second")
    store.append.func(first.id, uuid.uuid4(), "user.message", {"text": "List devices"})
    first_id = first.id

    store.delete.func(first)

    assert not AssistantSession.objects.filter(id=first_id).exists()
    assert not AssistantEvent.objects.filter(session_id=first_id).exists()
    assert AssistantSession.objects.filter(id=second.id).exists()


def test_api_conversations_pin_the_default_configuration(monkeypatch):
    monkeypatch.setattr(store, "config", AsyncMock(return_value=SimpleNamespace(id=7, provider="openai")))
    create = AsyncMock(return_value={"id": "conversation"})
    monkeypatch.setattr(store, "create", create)

    asyncio.run(runtime_module.AssistantRuntime().create("private-client", {"mode": "api"}))

    create.assert_awaited_once_with("private-client", mode="api", config_id=7)


def test_api_conversation_can_be_created_for_tools_without_a_model_key(monkeypatch):
    monkeypatch.setattr(store, "config", AsyncMock(return_value=None))
    create = AsyncMock(return_value={"id": "conversation"})
    monkeypatch.setattr(store, "create", create)

    asyncio.run(runtime_module.AssistantRuntime().create("private-client", {"mode": "api"}))

    create.assert_awaited_once_with("private-client", mode="api")


def test_qoder_stream_tolerates_null_nested_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "state"))
    auth = tmp_path / ".qoder-cn" / ".auth"
    auth.mkdir(parents=True)
    (auth / "user").write_text("ok")

    lines = [
        json.dumps({"type": "system", "subtype": "init", "session_id": "s1",
                    "tools": ["mcp_call"], "mcp_servers": [{"name": "iotsploit", "status": "connected"}], "plugins": []}),
        json.dumps({"type": "stream_event", "event": None}),
        json.dumps({"type": "stream_event", "event": {"delta": None}}),
        json.dumps({"type": "stream_event", "event": {"delta": {"type": "text_delta", "text": "ok"}}}),
        json.dumps({"type": "assistant", "message": None}),
        json.dumps({"type": "assistant", "message": {"content": None}}),
        json.dumps({"type": "user", "message": {"content": None}}),
        json.dumps({"type": "result", "is_error": False}),
    ]
    payload = ("\n".join(lines) + "\n").encode()

    async def spawn(*args, **kwargs):
        reader = asyncio.StreamReader()
        reader.feed_data(payload)
        reader.feed_eof()
        err_reader = asyncio.StreamReader()
        err_reader.feed_eof()
        stdin = SimpleNamespace(write=Mock(), drain=AsyncMock(), close=Mock())
        return SimpleNamespace(
            stdout=reader, stderr=err_reader, stdin=stdin,
            returncode=0, wait=AsyncMock(return_value=0),
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    session = SimpleNamespace(id=uuid.uuid4(), engine="qoderclicn", binary_path="qoderclicn", native_session_id="")
    emitted = []

    async def emit(kind, data):
        emitted.append((kind, data))

    asyncio.run(agents.cli_turn(session, "hi", emit))
    assert emitted == [("text.delta", {"text": "ok"})]


def test_store_append_retries_transient_sqlite_lock(db, monkeypatch):
    from django.db import OperationalError

    session = AssistantSession.objects.create(client_key="lock-test")
    orig_create = AssistantEvent.objects.create
    attempts = {"n": 0}

    def flaky_create(*args, **kwargs):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise OperationalError("database is locked")
        return orig_create(*args, **kwargs)

    monkeypatch.setattr(AssistantEvent.objects, "create", flaky_create)
    monkeypatch.setattr(store.time, "sleep", lambda _s: None)

    event = store.append.func(session.id, uuid.uuid4(), "tool.result", {"name": "execute_plugin", "output": "{}"})

    assert attempts["n"] == 3
    assert event["seq"] == 1
    assert event["type"] == "tool.result"


def test_runtime_logs_unhandled_exception_before_emitting_turn_error(monkeypatch, caplog):
    runtime = runtime_module.AssistantRuntime()
    session = SimpleNamespace(
        id=uuid.uuid4(), mode="local", engine="qoderclicn",
        binary_path="qoderclicn", title="t", history=[], native_session_id="", config_id=None,
    )
    monkeypatch.setattr(store, "save_context", AsyncMock())
    monkeypatch.setattr(store, "append", AsyncMock(side_effect=lambda sid, tid, kind, payload: {"type": kind, **payload}))
    monkeypatch.setattr(agents, "cli_turn", AsyncMock(side_effect=RuntimeError("boom-sqlite-lock")))

    with caplog.at_level("ERROR", logger=runtime_module.__name__):
        asyncio.run(runtime._run(session, str(uuid.uuid4()), "scan", None))

    assert any("Assistant turn failed" in rec.message and "boom-sqlite-lock" in (rec.exc_text or "") for rec in caplog.records)


def test_runtime_emits_typed_error_codes_for_all_paths(monkeypatch, caplog):
    from iotsploit_django.agent_runtime import errors

    def _run_with_side_effect(*, mode="local", action=None, side_effect=None):
        runtime = runtime_module.AssistantRuntime()
        session = SimpleNamespace(
            id=uuid.uuid4(),
            mode=mode,
            engine="qoderclicn",
            binary_path="qoderclicn",
            title="t",
            history=[],
            native_session_id="",
            config_id=1 if mode == "api" else None,
        )
        emitted = []
        monkeypatch.setattr(store, "save_context", AsyncMock())

        async def record(sid, tid, kind, payload):
            emitted.append((kind, payload))
            return {"type": kind, **payload}

        monkeypatch.setattr(store, "append", AsyncMock(side_effect=record))
        if action:
            monkeypatch.setattr(runtime_module, "run_quick_action", AsyncMock(side_effect=side_effect))
        elif mode == "api":
            fake_config = SimpleNamespace(id=1, provider="openai", model_name="gpt-4o", api_url="http://x", extra_config={})
            monkeypatch.setattr(store, "config", AsyncMock(return_value=fake_config))
            monkeypatch.setattr(runtime_module, "api_turn", AsyncMock(side_effect=side_effect))
        else:
            monkeypatch.setattr(agents, "cli_turn", AsyncMock(side_effect=side_effect))

        with caplog.at_level("ERROR", logger=runtime_module.__name__):
            asyncio.run(runtime._run(session, str(uuid.uuid4()), "scan", action))
        return [payload for kind, payload in emitted if kind == "turn.error"][-1]

    # BackendUnreachable
    err = _run_with_side_effect(side_effect=errors.AssistantError(errors.BACKEND_UNREACHABLE, "MCP server offline"))
    assert err == {"code": "BackendUnreachable", "message": "MCP server offline"}

    # BackendTimeout (idle watchdog)
    err = _run_with_side_effect(side_effect=runtime_module._TurnIdleTimeoutError(300.0))
    assert err == {"code": "BackendTimeout", "message": "Turn timed out after 5 minutes without activity."}

    # BackendTimeout (raw asyncio.TimeoutError from an inner call)
    err = _run_with_side_effect(side_effect=asyncio.TimeoutError())
    assert err == {"code": "BackendTimeout", "message": "Turn timed out."}

    # PluginFailed (quick action failure)
    err = _run_with_side_effect(action="list_plugins", side_effect=RuntimeError("plugin crashed"))
    assert err["code"] == "PluginFailed"
    assert "plugin crashed" in err["message"]

    # PluginBlocked
    err = _run_with_side_effect(side_effect=agents.classify_qoder_error("Repeated tool call requires confirmation"))
    assert err["code"] == "PluginBlocked"
    assert "confirmation" in err["message"]

    # AgentProtocolError (unhandled runtime bug no longer shows "Check provider sign-in")
    err = _run_with_side_effect(side_effect=RuntimeError("unexpected parser crash"))
    assert err["code"] == "AgentProtocolError"
    assert "unexpected parser crash" in err["message"]
    assert "Check provider sign-in" not in err["message"]

    # ProviderAuthError (bad API key)
    class AuthenticationError(Exception):
        status_code = 401

    err = _run_with_side_effect(
        mode="api",
        side_effect=errors.classify_provider_error(AuthenticationError("Invalid API key provided")),
    )
    assert err["code"] == "ProviderAuthError"
    assert "Invalid API key" in err["message"]


def test_malformed_cli_json_is_classified_as_agent_protocol_error(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))

    async def broken_stream():
        yield b"{not-valid-json\n"

    process = SimpleNamespace(
        stdin=Mock(drain=AsyncMock()),
        stdout=broken_stream(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=0,
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    session = SimpleNamespace(
        id="chat-bad-json",
        mode="local",
        engine="claude",
        binary_path="/bin/claude",
        native_session_id="",
    )

    from iotsploit_django.agent_runtime.errors import AGENT_PROTOCOL_ERROR, AssistantError

    with pytest.raises(AssistantError) as exc_info:
        asyncio.run(agents.cli_turn(session, "Hi", AsyncMock()))

    assert exc_info.value.code == AGENT_PROTOCOL_ERROR


def test_missing_qoder_auth_is_classified_as_provider_auth_error(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    from iotsploit_django.agent_runtime.errors import PROVIDER_AUTH_ERROR, AssistantError

    with pytest.raises(AssistantError) as exc_info:
        agents.prepare_qoder(tmp_path / "session", "")

    assert exc_info.value.code == PROVIDER_AUTH_ERROR
    assert "qoderclicn login" in exc_info.value.message


def test_quick_action_response_formats_typed_mcp_error():
    output = json.dumps({
        "status": "error",
        "message": "POST /api/execute_plugin/ timed out after 5.0s",
        "error": {
            "code": "BackendTimeout",
            "message": "POST /api/execute_plugin/ timed out after 5.0s",
        },
    })
    formatted = runtime_module._format_quick_action_response("list_plugins", output)
    assert "`BackendTimeout`" in formatted
    assert "timed out after 5.0s" in formatted


def test_idle_timeout_env_parsing(monkeypatch):
    monkeypatch.delenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, raising=False)
    assert runtime_module.idle_timeout_seconds() == runtime_module.DEFAULT_IDLE_TIMEOUT_S

    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "120")
    assert runtime_module.idle_timeout_seconds() == 120.0

    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "0")
    assert runtime_module.idle_timeout_seconds() is None

    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "-5")
    assert runtime_module.idle_timeout_seconds() is None

    for bad in ("abc", "nan", "inf"):
        monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, bad)
        assert runtime_module.idle_timeout_seconds() == runtime_module.DEFAULT_IDLE_TIMEOUT_S


def test_idle_timeout_allows_long_active_turn(monkeypatch):
    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "0.08")
    runtime = runtime_module.AssistantRuntime()
    session = SimpleNamespace(
        id=uuid.uuid4(),
        mode="api",
        engine="",
        binary_path="",
        title="New conversation",
        history=[],
        native_session_id="",
        config_id=1,
    )
    emitted = []

    async def record(sid, tid, kind, payload):
        emitted.append((kind, payload))
        return {"type": kind, **payload}

    async def slow_active_api_turn(sess, cfg, emit):
        for i in range(5):
            await asyncio.sleep(0.03)
            await emit("text.delta", {"text": f"part-{i} "})

    monkeypatch.setattr(store, "append", AsyncMock(side_effect=record))
    monkeypatch.setattr(store, "save_context", AsyncMock())
    monkeypatch.setattr(store, "record_usage", AsyncMock())
    monkeypatch.setattr(
        store,
        "config",
        AsyncMock(return_value=SimpleNamespace(id=1, provider="openai", model_name="gpt-4o", api_url="http://x", extra_config={})),
    )
    monkeypatch.setattr(runtime_module, "api_turn", slow_active_api_turn)

    asyncio.run(runtime._run(session, str(uuid.uuid4()), "long stream", None))

    kinds = [kind for kind, _ in emitted]
    assert kinds[-1] == "turn.done"
    assert "turn.error" not in kinds
    assert sum(1 for k in kinds if k == "text.delta") == 5
    assert not runtime.active


def test_idle_timeout_allows_cli_turn_with_non_text_stdout_activity(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))
    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "0.08")
    runtime = runtime_module.AssistantRuntime()
    session = SimpleNamespace(
        id=uuid.uuid4(),
        mode="local",
        engine="claude",
        binary_path="/bin/claude",
        title="New conversation",
        history=[],
        native_session_id="",
        config_id=None,
    )
    emitted = []

    async def record(sid, tid, kind, payload):
        emitted.append((kind, payload))
        return {"type": kind, **payload}

    async def active_stdout():
        yield json.dumps({"type": "system", "subtype": "init", "mcp_servers": [{"name": "iotsploit", "status": "connected"}], "tools": [], "plugins": []}).encode() + b"\n"
        for _ in range(5):
            await asyncio.sleep(0.03)
            yield json.dumps({"type": "stream_event", "event": {"type": "ping"}}).encode() + b"\n"
        yield json.dumps({"type": "stream_event", "event": {"delta": {"type": "text_delta", "text": "Finished."}}}).encode() + b"\n"
        yield json.dumps({"type": "result", "is_error": False}).encode() + b"\n"

    process = SimpleNamespace(
        stdin=Mock(write=Mock(), drain=AsyncMock(), close=Mock()),
        stdout=active_stdout(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=0,
    )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    monkeypatch.setattr(store, "append", AsyncMock(side_effect=record))
    monkeypatch.setattr(store, "save_context", AsyncMock())

    asyncio.run(runtime._run(session, str(uuid.uuid4()), "inspect target", None))

    kinds = [kind for kind, _ in emitted]
    assert kinds[-1] == "turn.done"
    assert ("text.delta", {"text": "Finished."}) in emitted


def test_idle_timeout_cancels_stalled_cli_turn_and_terminates_process(tmp_path, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))
    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "0.05")
    runtime = runtime_module.AssistantRuntime()
    session = SimpleNamespace(
        id=uuid.uuid4(),
        mode="local",
        engine="claude",
        binary_path="/bin/claude",
        title="New conversation",
        history=[],
        native_session_id="",
        config_id=None,
    )
    emitted = []
    terminated = []

    async def record(sid, tid, kind, payload):
        emitted.append((kind, payload))
        return {"type": kind, **payload}

    async def stalled_stdout():
        await asyncio.Event().wait()
        yield b""

    async def fake_terminate(proc):
        terminated.append(proc)

    process = SimpleNamespace(
        stdin=Mock(write=Mock(), drain=AsyncMock(), close=Mock()),
        stdout=stalled_stdout(),
        stderr=SimpleNamespace(read=AsyncMock(return_value=b"")),
        wait=AsyncMock(),
        returncode=None,
    )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    monkeypatch.setattr(agents, "terminate", fake_terminate)
    monkeypatch.setattr(store, "append", AsyncMock(side_effect=record))
    monkeypatch.setattr(store, "save_context", AsyncMock())

    asyncio.run(runtime._run(session, str(uuid.uuid4()), "hang forever", None))

    errors_emitted = [payload for kind, payload in emitted if kind == "turn.error"]
    assert len(errors_emitted) == 1
    assert errors_emitted[0]["code"] == "BackendTimeout"
    assert "without activity" in errors_emitted[0]["message"]
    assert terminated == [process]
    assert not runtime.active


def test_idle_timeout_disabled_allows_silent_wait(monkeypatch):
    monkeypatch.setenv(runtime_module.IDLE_TIMEOUT_ENV_VAR, "0")
    runtime = runtime_module.AssistantRuntime()
    session = SimpleNamespace(
        id=uuid.uuid4(),
        mode="api",
        engine="",
        binary_path="",
        title="New conversation",
        history=[],
        native_session_id="",
        config_id=1,
    )
    emitted = []

    async def record(sid, tid, kind, payload):
        emitted.append((kind, payload))
        return {"type": kind, **payload}

    async def quiet_api_turn(sess, cfg, emit):
        await asyncio.sleep(0.05)
        await emit("text.delta", {"text": "done"})

    monkeypatch.setattr(store, "append", AsyncMock(side_effect=record))
    monkeypatch.setattr(store, "save_context", AsyncMock())
    monkeypatch.setattr(store, "record_usage", AsyncMock())
    monkeypatch.setattr(
        store,
        "config",
        AsyncMock(return_value=SimpleNamespace(id=1, provider="openai", model_name="gpt-4o", api_url="http://x", extra_config={})),
    )
    monkeypatch.setattr(runtime_module, "api_turn", quiet_api_turn)

    asyncio.run(runtime._run(session, str(uuid.uuid4()), "quiet turn", None))

    assert [kind for kind, _ in emitted][-1] == "turn.done"


def test_anthropic_stream_aiter_touches_activity_on_non_text_events(monkeypatch):
    monkeypatch.setattr(providers, "_open_mcp_session", _fake_mcp_session(tools=[]))

    class IterableStream:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def __aiter__(self):
            yield SimpleNamespace(type="message_start")
            yield SimpleNamespace(type="content_block_delta", delta=SimpleNamespace(type="input_json_delta", partial_json="{}"))
            yield SimpleNamespace(type="content_block_delta", delta=SimpleNamespace(type="text_delta", text="Hello"))

        async def get_final_message(self):
            return SimpleNamespace(stop_reason="end_turn", content=[])

    class Client:
        messages = SimpleNamespace(stream=Mock(return_value=IterableStream()))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(AsyncAnthropic=lambda **kwargs: Client()))
    session = SimpleNamespace(history=[{"role": "user", "content": "Hi"}])
    config = SimpleNamespace(
        provider="anthropic",
        model_name="claude",
        api_url="https://example.test",
        extra_config={},
        get_api_key=lambda: "key",
    )
    emit = AsyncMock()
    touches = []

    asyncio.run(providers.api_turn(session, config, emit, on_activity=lambda: touches.append(1)))

    assert len(touches) == 3
    emit.assert_awaited_once_with("text.delta", {"text": "Hello"})


def test_mcp_policy_validation_naming_and_tool_parsing():
    from iotsploit_django.agent_runtime import mcp_policy

    assert mcp_policy.validate_server_name("r2-mcp") == "r2-mcp"
    for bad in ("", "iotsploit", "bad_name", "Upper", "has space", "a" * 49):
        with pytest.raises(ValueError):
            mcp_policy.validate_server_name(bad)

    assert mcp_policy.validate_server_url("http://127.0.0.1:9910/mcp") == "http://127.0.0.1:9910/mcp"
    for bad_url in ("", "ftp://example.com", "/relative/path"):
        with pytest.raises(ValueError):
            mcp_policy.validate_server_url(bad_url)

    servers = ("iotsploit", "r2mcp", "docs-api")
    assert mcp_policy.parse_mcp_tool("mcp__r2mcp__disassemble_fn", servers) == ("r2mcp", "disassemble_fn")
    assert mcp_policy.parse_mcp_tool("docs-api_search_docs", servers) == ("docs-api", "search_docs")
    assert mcp_policy.parse_mcp_tool("iotsploit_list_devices", servers) == ("iotsploit", "list_devices")

    assert mcp_policy.api_tool_name("iotsploit", "list_devices") == "list_devices"
    assert mcp_policy.api_tool_name("r2mcp", "disassemble_fn") == "r2mcp__disassemble_fn"
    long_name = mcp_policy.api_tool_name("r2mcp", "x" * 80)
    assert len(long_name) <= 64 and long_name.startswith("r2mcp__")


def test_session_creation_snapshots_full_mcp_config_across_edits(db):
    from iotsploit_django.adapters.django.assistant import MCPServer
    from iotsploit_django.agent_runtime import mcp_policy

    r2 = MCPServer(name="r2mcp", url="http://127.0.0.1:9910/mcp", enabled=True)
    r2.set_headers({"Authorization": "Bearer secret-token-12345"})
    r2.save()
    MCPServer.objects.create(name="disabled-srv", url="http://127.0.0.1:9920/mcp", enabled=False)

    created = store.create.func("client-snap", mode="api")
    session = AssistantSession.objects.get(id=created["id"])

    # Mutate and delete the DB server after session creation; snapshot must stay intact.
    r2.url = "http://127.0.0.1:9999/mcp"
    r2.save()
    r2.delete()

    resolved = mcp_policy.deserialize_server_snapshot(session.mcp_servers)
    assert [(s.name, s.url, s.required) for s in resolved] == [
        ("iotsploit", mcp_policy.mcp_url(), True),
        ("r2mcp", "http://127.0.0.1:9910/mcp", False),
    ]
    assert resolved[1].headers == {"Authorization": "Bearer secret-token-12345"}
    # Headers must not be stored in plaintext inside the session JSON.
    assert "secret-token-12345" not in json.dumps(session.mcp_servers)


def test_mcp_server_rest_crud_masking_and_test_endpoints(db, monkeypatch):
    from django.test import Client
    from iotsploit_django.agent_runtime import providers as providers_mod

    client = Client()

    # Initial list always includes built-in iotsploit.
    res = client.get("/api/mcp-servers/")
    assert res.status_code == 200
    payload = res.json()
    assert payload["success"] is True
    assert payload["data"][0]["name"] == "iotsploit"
    assert payload["data"][0]["builtin"] is True

    # Invalid / reserved names rejected.
    bad = client.post(
        "/api/mcp-servers/create/",
        data=json.dumps({"name": "bad_underscore", "url": "http://127.0.0.1:9910/mcp"}),
        content_type="application/json",
    )
    assert bad.status_code == 400

    # Create valid external server with encrypted headers.
    created = client.post(
        "/api/mcp-servers/create/",
        data=json.dumps({
            "name": "r2mcp",
            "url": "http://127.0.0.1:9910/mcp",
            "headers": {"Authorization": "Bearer super-secret-value"},
            "enabled": True,
        }),
        content_type="application/json",
    )
    assert created.status_code == 201
    srv = created.json()["data"]
    assert srv["name"] == "r2mcp"
    assert "super-secret-value" not in srv["headers_masked"]["Authorization"]

    # Update enabled flag without clobbering stored headers.
    upd = client.put(
        f"/api/mcp-servers/{srv['id']}/update/",
        data=json.dumps({"enabled": False}),
        content_type="application/json",
    )
    assert upd.status_code == 200
    assert upd.json()["data"]["enabled"] is False
    assert "Authorization" in upd.json()["data"]["headers_masked"]

    # Test endpoint calls test_mcp_server with decrypted headers.
    seen = {}

    async def fake_probe(url, headers=None, *, transport="http", server_name=None, timeout=5.0):
        seen["url"] = url
        seen["headers"] = headers
        seen["transport"] = transport
        seen["server_name"] = server_name
        return {"success": True, "latency_ms": 12, "tool_count": 1, "tools": [{"name": "disasm", "description": ""}]}

    monkeypatch.setattr("iotsploit_django.view_handlers.mcp_server_views.test_mcp_server", fake_probe)
    test_res = client.post(f"/api/mcp-servers/{srv['id']}/test/")
    assert test_res.status_code == 200
    assert test_res.json()["tool_count"] == 1
    assert seen == {
        "url": "http://127.0.0.1:9910/mcp",
        "headers": {"Authorization": "Bearer super-secret-value"},
        "transport": "http",
        "server_name": "r2mcp",
    }

    # Built-in test endpoint works too.
    builtin_res = client.post("/api/mcp-servers/builtin/test/")
    assert builtin_res.status_code == 200
    assert builtin_res.json()["success"] is True

    # Delete removes DB row.
    deleted = client.delete(f"/api/mcp-servers/{srv['id']}/delete/")
    assert deleted.status_code == 200
    assert len(client.get("/api/mcp-servers/").json()["data"]) == 1
    assert providers_mod is providers


@pytest.mark.parametrize("engine", ["claude", "codex", "opencode", "qoderclicn"])
def test_prepare_writes_multi_server_configs_with_private_permissions(tmp_path, monkeypatch, engine):
    from iotsploit_django.agent_runtime.mcp_policy import MCPServerSpec

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    if engine == "qoderclicn":
        qauth = tmp_path / ".qoder-cn" / ".auth"
        qauth.mkdir(parents=True)
        (qauth / "user").write_text("u")
        (qauth / "machine_id").write_text("m")

    servers = [
        MCPServerSpec(name="iotsploit", url="http://127.0.0.1:9900/mcp", required=True),
        MCPServerSpec(
            name="r2mcp",
            url="http://127.0.0.1:9910/mcp",
            headers={"Authorization": "Bearer top-secret"},
            required=False,
        ),
    ]
    folder = tmp_path / f"conv-{engine}"
    args, env = agents.prepare(engine, folder, None, servers=servers)

    if engine == "claude":
        cfg_path = folder / "mcp.json"
        assert (cfg_path.stat().st_mode & 0o777) == 0o600
        assert json.loads(cfg_path.read_text())["mcpServers"]["r2mcp"]["headers"] == {"Authorization": "Bearer top-secret"}
        assert args[args.index("--allowed-tools") + 1] == "mcp__iotsploit__*,mcp__r2mcp__*"
    elif engine == "codex":
        cfg_path = folder / "codex" / "config.toml"
        assert (cfg_path.stat().st_mode & 0o777) == 0o600
        toml_text = cfg_path.read_text()
        assert "[mcp_servers.iotsploit]" in toml_text and "required = true" in toml_text
        assert "[mcp_servers.r2mcp]" in toml_text and "required = false" in toml_text
        assert "top-secret" not in toml_text
        assert "env_http_headers" in toml_text
        assert env["IOTSPLOIT_MCP_HDR_1_0"] == "Bearer top-secret"
    elif engine == "opencode":
        cfg_path = folder / "opencode.json"
        assert (cfg_path.stat().st_mode & 0o777) == 0o600
        cfg = json.loads(cfg_path.read_text())
        assert cfg["permission"] == {"*": "deny", "iotsploit_*": "allow", "r2mcp_*": "allow"}
        assert cfg["mcp"]["r2mcp"]["headers"] == {"Authorization": "Bearer top-secret"}
    else:
        cfg_path = folder / "mcp.json"
        assert (cfg_path.stat().st_mode & 0o777) == 0o600
        assert args[args.index("--allowed-tools") + 1] == "mcp_list,mcp_get,mcp__iotsploit__*,mcp__r2mcp__*"


def test_validate_init_event_allows_disconnected_optional_server_but_requires_iotsploit():
    from iotsploit_django.agent_runtime.errors import AssistantError

    # Optional server failed/disconnected -> allowed (warning only).
    agents._validate_init_event(
        "claude",
        {
            "plugins": [],
            "mcp_servers": [
                {"name": "iotsploit", "status": "connected"},
                {"name": "r2mcp", "status": "failed"},
            ],
            "tools": ["mcp__iotsploit__list_devices"],
        },
        allowed_servers=("iotsploit", "r2mcp"),
    )

    # Required iotsploit failed -> still raises BACKEND_UNREACHABLE.
    with pytest.raises(AssistantError) as exc_info:
        agents._validate_init_event(
            "claude",
            {
                "plugins": [],
                "mcp_servers": [
                    {"name": "iotsploit", "status": "failed"},
                    {"name": "r2mcp", "status": "connected"},
                ],
                "tools": ["mcp__r2mcp__disasm"],
            },
            allowed_servers=("iotsploit", "r2mcp"),
        )
    assert exc_info.value.code == "BackendUnreachable"


def test_api_turn_routes_external_mcp_tools_and_skips_unreachable_optionals(monkeypatch):
    from contextlib import asynccontextmanager

    iot_tool = SimpleNamespace(name="list_devices", description="List", inputSchema={"type": "object", "properties": {}})
    r2_tool = SimpleNamespace(name="disasm", description="Disasm", inputSchema={"type": "object", "properties": {}})
    seen_tools = []

    @asynccontextmanager
    async def fake_open(url, headers=None):
        if "9920" in url:
            raise ConnectionError("offline optional server")
        if "9910" in url:
            assert headers == {"X-Token": "abc"}
            yield SimpleNamespace(
                list_tools=AsyncMock(return_value=SimpleNamespace(tools=[r2_tool])),
                call_tool=AsyncMock(
                    return_value=SimpleNamespace(content=[SimpleNamespace(text='{"asm":"nop"}')], isError=False)
                ),
            )
        else:
            yield SimpleNamespace(
                list_tools=AsyncMock(return_value=SimpleNamespace(tools=[iot_tool])),
                call_tool=AsyncMock(
                    return_value=SimpleNamespace(content=[SimpleNamespace(text='{"devices":[]}')], isError=False)
                ),
            )

    monkeypatch.setattr(providers, "_open_mcp_session", fake_open)

    rounds = [
        [
            SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        finish_reason="tool_calls",
                        delta=SimpleNamespace(
                            content=None,
                            tool_calls=[
                                SimpleNamespace(
                                    index=0,
                                    id="c1",
                                    function=SimpleNamespace(name="r2mcp__disasm", arguments='{"addr":"0x0"}'),
                                )
                            ],
                        ),
                    )
                ]
            )
        ],
        [
            SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        finish_reason="stop",
                        delta=SimpleNamespace(content="Decoded nop", tool_calls=None),
                    )
                ]
            )
        ],
    ]

    async def fake_create(**kwargs):
        seen_tools.append([t["function"]["name"] for t in kwargs.get("tools", [])])
        items = rounds.pop(0)

        async def gen():
            for item in items:
                yield item

        return gen()

    class FakeClient:
        chat = SimpleNamespace(completions=SimpleNamespace(create=fake_create))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(AsyncOpenAI=lambda **kwargs: FakeClient(), AsyncAzureOpenAI=None))

    session = SimpleNamespace(
        history=[{"role": "user", "content": "Disassemble"}],
        mcp_servers=[
            {"name": "iotsploit", "url": "http://127.0.0.1:9900/mcp", "required": True},
            {"name": "r2mcp", "url": "http://127.0.0.1:9910/mcp", "headers": {"X-Token": "abc"}, "required": False},
            {"name": "dead-srv", "url": "http://127.0.0.1:9920/mcp", "required": False},
        ],
    )
    config = SimpleNamespace(
        provider="openai",
        model_name="gpt-4o",
        api_url="https://api.example.test/v1",
        extra_config={},
        get_api_key=lambda: "sk-test",
    )
    emit = AsyncMock()

    asyncio.run(providers.api_turn(session, config, emit))

    assert seen_tools[0] == ["list_devices", "r2mcp__disasm"]
    assert [call.args for call in emit.await_args_list] == [
        ("tool.start", {"name": "disasm", "arguments": {"addr": "0x0"}, "call_id": "c1", "server": "r2mcp"}),
        ("tool.result", {"name": "disasm", "output": '{"asm":"nop"}', "call_id": "c1", "server": "r2mcp"}),
        ("text.delta", {"text": "Decoded nop"}),
    ]


def test_optional_server_call_tool_failure_emits_tool_error_without_killing_turn(monkeypatch):
    from contextlib import asynccontextmanager

    iot_tool = SimpleNamespace(name="list_devices", description="List", inputSchema={"type": "object", "properties": {}})
    r2_tool = SimpleNamespace(name="disasm", description="Disasm", inputSchema={"type": "object", "properties": {}})
    captured_tool_messages = []

    @asynccontextmanager
    async def fake_open(url, headers=None):
        if "9910" in url:
            yield SimpleNamespace(
                list_tools=AsyncMock(return_value=SimpleNamespace(tools=[r2_tool])),
                call_tool=AsyncMock(side_effect=RuntimeError("r2 crashed mid-call")),
            )
        else:
            yield SimpleNamespace(
                list_tools=AsyncMock(return_value=SimpleNamespace(tools=[iot_tool])),
                call_tool=AsyncMock(
                    return_value=SimpleNamespace(content=[SimpleNamespace(text='{"devices":[]}')], isError=False)
                ),
            )

    monkeypatch.setattr(providers, "_open_mcp_session", fake_open)
    rounds = [
        [
            SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        finish_reason="tool_calls",
                        delta=SimpleNamespace(
                            content=None,
                            tool_calls=[
                                SimpleNamespace(
                                    index=0,
                                    id="c1",
                                    function=SimpleNamespace(name="r2mcp__disasm", arguments="{}"),
                                )
                            ],
                        ),
                    )
                ]
            )
        ],
        [
            SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        finish_reason="stop",
                        delta=SimpleNamespace(content="r2 failed, continuing cleanly", tool_calls=None),
                    )
                ]
            )
        ],
    ]

    async def fake_create(**kwargs):
        captured_tool_messages.append(list(kwargs["messages"]))
        items = rounds.pop(0)

        async def gen():
            for item in items:
                yield item

        return gen()

    class FakeClient:
        chat = SimpleNamespace(completions=SimpleNamespace(create=fake_create))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(AsyncOpenAI=lambda **kwargs: FakeClient(), AsyncAzureOpenAI=None))

    session = SimpleNamespace(
        history=[{"role": "user", "content": "Disassemble"}],
        mcp_servers=[
            {"name": "iotsploit", "url": "http://127.0.0.1:9900/mcp", "required": True},
            {"name": "r2mcp", "url": "http://127.0.0.1:9910/mcp", "required": False},
        ],
    )
    config = SimpleNamespace(
        provider="openai",
        model_name="gpt-4o",
        api_url="https://api.example.test/v1",
        extra_config={},
        get_api_key=lambda: "sk-test",
    )
    emit = AsyncMock()

    asyncio.run(providers.api_turn(session, config, emit))

    emitted = [call.args for call in emit.await_args_list]
    assert emitted[0] == ("tool.start", {"name": "disasm", "arguments": {}, "call_id": "c1", "server": "r2mcp"})
    assert emitted[1][0] == "tool.error"
    assert emitted[1][1]["server"] == "r2mcp"
    assert "r2 crashed mid-call" in emitted[1][1]["output"]
    assert "iotsploit-mcp" not in emitted[1][1]["output"]
    assert emitted[2] == ("text.delta", {"text": "r2 failed, continuing cleanly"})
    assert any(m.get("role") == "tool" and "r2 crashed mid-call" in m.get("content", "") for m in captured_tool_messages[1])


def test_optional_server_connect_timeout_does_not_block_turn(monkeypatch):
    from contextlib import asynccontextmanager
    import time

    iot_tool = SimpleNamespace(name="list_devices", description="List", inputSchema={"type": "object", "properties": {}})

    @asynccontextmanager
    async def fake_open(url, headers=None):
        if "9999" in url:
            await asyncio.sleep(5)
        yield SimpleNamespace(
            list_tools=AsyncMock(return_value=SimpleNamespace(tools=[iot_tool])),
            call_tool=AsyncMock(),
        )

    monkeypatch.setattr(providers, "_open_mcp_session", fake_open)
    monkeypatch.setattr(providers, "OPTIONAL_MCP_CONNECT_TIMEOUT_S", 0.05)

    async def _run():
        session = SimpleNamespace(
            mcp_servers=[
                {"name": "iotsploit", "url": "http://127.0.0.1:9900/mcp", "required": True},
                {"name": "slow-a", "url": "http://127.0.0.1:9999/mcp", "required": False},
                {"name": "slow-b", "url": "http://127.0.0.1:9999/mcp", "required": False},
            ]
        )
        t0 = time.monotonic()
        async with providers._open_session_mcp_tools(session) as (primary, exposed, _):
            elapsed = time.monotonic() - t0
            return primary, [name for name, _ in exposed], elapsed

    primary, tool_names, elapsed = asyncio.run(_run())
    assert primary is not None
    assert tool_names == ["list_devices"]
    assert elapsed < 0.5


def test_test_mcp_server_reports_external_error_without_blaming_iotsploit(monkeypatch):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def failing_client(url, **kwargs):
        raise ConnectionRefusedError("Connection refused on 9910")
        yield  # pragma: no cover

    monkeypatch.setattr(providers, "streamablehttp_client", failing_client)

    ext_res = asyncio.run(providers.test_mcp_server("http://127.0.0.1:9910/mcp", server_name="r2mcp"))
    assert ext_res["success"] is False
    assert "r2mcp" in ext_res["error"]
    assert "Connection refused on 9910" in ext_res["error"]
    assert "iotsploit-mcp" not in ext_res["error"]

    builtin_res = asyncio.run(providers.test_mcp_server("http://127.0.0.1:9900/mcp", server_name="iotsploit"))
    assert builtin_res["success"] is False
    assert "iotsploit-mcp" in builtin_res["error"]


def test_codex_and_qoder_preserve_tool_names_when_server_matches_prefix(tmp_path, monkeypatch):
    # Codex: server="iotsploit", tool="remote_login" while external server "remote" exists
    # must NOT strip "remote_" into "login".
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    session = SimpleNamespace(
        id="codex-prefix-test",
        engine="codex",
        binary_path="/usr/bin/codex",
        native_session_id="",
        mcp_servers=[
            {"name": "iotsploit", "url": "http://127.0.0.1:9900/mcp", "required": True},
            {"name": "remote", "url": "http://127.0.0.1:9910/mcp", "required": False},
        ],
    )
    script = [
        {"id": 1, "result": {}},
        {"id": 2, "result": {"thread": {"id": "th-1"}}},
        {"id": 3, "result": {"turn": {"id": "tu-1"}}},
        {
            "method": "item/started",
            "params": {"item": {"type": "mcpToolCall", "id": "m1", "server": "iotsploit", "tool": "remote_login", "arguments": {}}},
        },
        {
            "method": "item/completed",
            "params": {
                "item": {
                    "type": "mcpToolCall",
                    "id": "m1",
                    "server": "iotsploit",
                    "tool": "remote_login",
                    "result": {"content": [{"text": "ok"}]},
                }
            },
        },
        {"method": "item/agentMessage/delta", "params": {"delta": "Done"}},
        {"method": "turn/completed", "params": {"turn": {"status": "completed"}}},
    ]

    class FakeStdin:
        def write(self, data):
            pass

        async def drain(self):
            pass

    class FakeStdout:
        def __init__(self, lines):
            self._lines = [f"{json.dumps(item)}\n".encode() for item in lines]

        async def readline(self):
            return self._lines.pop(0) if self._lines else b""

    proc = SimpleNamespace(stdin=FakeStdin(), stdout=FakeStdout(script))
    emit = AsyncMock()
    asyncio.run(agents.codex_turn(proc, session, "hi", emit, server_names=("iotsploit", "remote")))

    assert [call.args for call in emit.await_args_list] == [
        ("tool.start", {"name": "remote_login", "arguments": {}, "call_id": "m1"}),
        ("tool.result", {"name": "remote_login", "output": "ok", "call_id": "m1"}),
        ("text.delta", {"text": "Done"}),
    ]


def test_mcp_sse_transport_validation_snapshot_and_cli_config():
    from iotsploit_django.agent_runtime import mcp_policy

    assert mcp_policy.validate_server_transport(None) == "http"
    assert mcp_policy.validate_server_transport("") == "http"
    assert mcp_policy.validate_server_transport("HTTP") == "http"
    assert mcp_policy.validate_server_transport("sse") == "sse"
    with pytest.raises(ValueError, match="http"):
        mcp_policy.validate_server_transport("stdio")

    specs = [
        mcp_policy.builtin_mcp_server("http://127.0.0.1:9900/mcp"),
        mcp_policy.MCPServerSpec(name="frida", url="http://192.168.1.12:8765/sse", transport="sse"),
    ]
    snap = mcp_policy.serialize_server_snapshot(specs)
    assert snap[0]["transport"] == "http"
    assert snap[1]["transport"] == "sse"

    restored = mcp_policy.deserialize_server_snapshot(snap)
    assert restored[0].transport == "http"
    assert restored[1].transport == "sse"

    # Legacy snapshots without transport default to http.
    legacy = mcp_policy.deserialize_server_snapshot(
        [{"name": "r2mcp", "url": "http://127.0.0.1:9910/mcp", "required": False}]
    )
    assert [s.transport for s in legacy] == ["http", "http"]

    cli_cfg = mcp_policy.mcp_http_config(restored)
    assert cli_cfg["mcpServers"]["iotsploit"]["type"] == "http"
    assert cli_cfg["mcpServers"]["frida"]["type"] == "sse"
    assert cli_cfg["mcpServers"]["frida"]["url"] == "http://192.168.1.12:8765/sse"


def test_mcp_sse_transport_client_routing(monkeypatch):
    from contextlib import asynccontextmanager

    calls = []

    @asynccontextmanager
    async def fake_sse(url, **kwargs):
        calls.append(("sse", url, kwargs))
        yield object(), object()

    @asynccontextmanager
    async def fake_http(url, **kwargs):
        calls.append(("http", url, kwargs))
        yield object(), object(), None

    class FakeClientSession:
        def __init__(self, read, write):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def initialize(self):
            pass

        async def list_tools(self):
            return SimpleNamespace(tools=[SimpleNamespace(name="frida_ls_devices", description="List devices")])

    monkeypatch.setattr(providers, "sse_client", fake_sse)
    monkeypatch.setattr(providers, "streamablehttp_client", fake_http)
    monkeypatch.setattr(providers, "ClientSession", FakeClientSession)

    res = asyncio.run(
        providers.test_mcp_server(
            "http://192.168.1.12:8765/sse",
            headers={"Authorization": "Bearer tok"},
            transport="sse",
            server_name="frida",
        )
    )
    assert res["success"] is True
    assert res["tool_count"] == 1
    assert res["tools"][0]["name"] == "frida_ls_devices"
    assert calls == [
        (
            "sse",
            "http://192.168.1.12:8765/sse",
            {
                "headers": {"Authorization": "Bearer tok"},
                "httpx_client_factory": providers._direct_mcp_httpx_client_factory,
            },
        )
    ]


def test_mcp_server_crud_persists_sse_transport(db, monkeypatch):
    from django.test import Client
    from iotsploit_django.adapters.django.assistant import MCPServer

    MCPServer.objects.all().delete()
    client = Client()
    resp = client.post(
        "/api/mcp-servers/create/",
        data=json.dumps({"name": "frida", "url": "http://192.168.1.12:8765/sse", "transport": "sse"}),
        content_type="application/json",
    )
    assert resp.status_code == 201
    created = resp.json()["data"]
    assert created["transport"] == "sse"
    server_id = created["id"]

    listed = client.get("/api/mcp-servers/").json()["data"]
    by_name = {item["name"]: item for item in listed}
    assert by_name["iotsploit"]["transport"] == "http"
    assert by_name["frida"]["transport"] == "sse"

    seen = {}

    async def fake_test(url, headers=None, *, transport="http", server_name=None, timeout=5.0):
        seen.update(url=url, transport=transport, server_name=server_name)
        return {"success": True, "latency_ms": 12, "tool_count": 1, "tools": [{"name": "frida_ls_devices", "description": ""}]}

    from iotsploit_django.view_handlers import mcp_server_views

    monkeypatch.setattr(mcp_server_views, "test_mcp_server", fake_test)
    test_resp = client.post(f"/api/mcp-servers/{server_id}/test/")
    assert test_resp.status_code == 200
    assert seen == {"url": "http://192.168.1.12:8765/sse", "transport": "sse", "server_name": "frida"}

    upd = client.put(
        f"/api/mcp-servers/{server_id}/update/",
        data=json.dumps({"transport": "http"}),
        content_type="application/json",
    )
    assert upd.status_code == 200
    assert upd.json()["data"]["transport"] == "http"





