"""Assistant turns keep text context and never replay execution."""

import asyncio
import json
import os
from pathlib import Path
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
def test_cli_configuration_excludes_shell_and_inherited_tools(tmp_path, monkeypatch, engine):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "user-codex"))
    monkeypatch.setenv("OPENCODE_CONFIG", "untrusted-project.json")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "user-data"))
    folder = tmp_path / "conversation"

    args, env = agents.prepare(engine, folder, "session-123")

    if engine == "claude":
        assert args[args.index("--tools") + 1] == ""
        assert "--restricted" in args and "--strict-mcp-config" in args and "--bare" in args
        assert args[args.index("--resume") + 1] == "session-123"
        assert json.loads((folder / "mcp.json").read_text()) == {"mcpServers": {}}
    elif engine == "codex":
        config = (folder / "codex" / "config.toml").read_text()
        assert 'sandbox_mode = "read-only"' in config
        assert "shell_tool = false" in config and "apps = false" in config
        assert "mcp_servers" not in config
        assert env["CODEX_HOME"] != str(tmp_path / "user-codex")
    else:
        config = json.loads((folder / "opencode.json").read_text())
        assert config == {"permission": {"*": "deny"}, "mcp": {}}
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
    "tools,chunks,expected_text,expected_error",
    [
        pytest.param([], ["Hello"], "Hello", None, id="normal-text"),
        pytest.param(
            ["mcp_call"], ["Hello"], "", "Qoder China did not start with tools and plugins disabled.",
            id="tools-enabled",
        ),
        pytest.param(
            [], ["I need more context.\n<｜DSML｜ calls>", "Internal call payload"],
            "I need more context.\n", "Qoder China attempted a tool call. No command was run.",
            id="tool-marker",
        ),
        pytest.param(
            [], ["I need more context.\n<", "｜DS", "ML｜ call", "s>Internal call payload"],
            "I need more context.\n", "Qoder China attempted a tool call. No command was run.",
            id="split-tool-marker",
        ),
        pytest.param(
            [], ["Try `ls -la` when x <", " 3. A literal <", "｜DSML"],
            "Try `ls -la` when x < 3. A literal <｜DSML", None,
            id="command-example-and-incomplete-prefix",
        ),
    ],
)
def test_qoder_runtime_transcript(tmp_path, monkeypatch, tools, chunks, expected_text, expected_error):
    monkeypatch.setenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(tmp_path / "sessions"))
    monkeypatch.setenv("QODER_CONFIG_DIR", str(tmp_path / "untrusted"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    auth = tmp_path / ".qoder-cn" / ".auth"
    auth.mkdir(parents=True)
    (auth / "user").write_text("test credential")
    (auth.parent / "settings.json").write_text('{"hooks":{"Stop":[]}}')
    events = [
        {"type": "system", "subtype": "init", "tools": tools, "mcp_servers": [], "plugins": [], "session_id": "qoder-1"},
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
    assert terminal == ([("turn.error", {"message": expected_error})] if expected_error else [("turn.done", {})])
    args, env = spawn.await_args.args, spawn.await_args.kwargs["env"]
    assert args[args.index("--resume") + 1] == "qoder-1"
    assert args[args.index("--disallowed-tools") + 1] == "mcp_call,mcp_get,mcp_list,ImageUnderstand"
    assert "text-only chat" in args[args.index("--append-system-prompt") + 1]
    assert "QODER_CONFIG_DIR" not in env
    private_profile = Path(env["HOME"]) / ".qoder-cn"
    assert (private_profile / ".auth" / "user").read_text() == "test credential"
    assert not (private_profile / "settings.json").exists()


@pytest.mark.parametrize("finish_reason", ["stop", "length", None])
def test_openai_streams_text_without_mcp(monkeypatch, finish_reason):
    import openai

    async def chunks():
        for text, reason in [("Hello", None), (None, finish_reason)]:
            yield SimpleNamespace(
                choices=[SimpleNamespace(finish_reason=reason, delta=SimpleNamespace(content=text))]
            )

    class Client:
        chat = SimpleNamespace(completions=SimpleNamespace(create=AsyncMock(side_effect=lambda **kw: chunks())))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setattr(openai, "AsyncOpenAI", lambda **kwargs: Client())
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
    assert "tools" not in request
    assert request["messages"][1:] == [history[0], history[-1]]
    emit.assert_awaited_once_with("text.delta", {"text": "Hello"})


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


@pytest.mark.parametrize("status", ["completed", "failed"])
def test_codex_protocol_resumes_and_never_grants_permissions(status):
    async def scenario():
        requests = []
        messages = [
            {"id": 1, "result": {}},
            {"id": 2, "result": {"thread": {"id": "native-thread"}}},
            {"id": 99, "method": "item/commandExecution/requestApproval", "params": {}},
            {"id": 3, "result": {}},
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
        emit.assert_awaited_with("text.delta", {"text": "Found ESP32"})

    asyncio.run(scenario())


def test_anthropic_streams_text_with_legacy_conversation(monkeypatch):
    import anthropic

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

    monkeypatch.setattr(anthropic, "AsyncAnthropic", lambda **kwargs: Client())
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
    assert "tools" not in request
    assert request["messages"] == [
        {"role": "user", "content": "Earlier question"},
        {"role": "assistant", "content": "Earlier answer"},
        {"role": "user", "content": "Follow up"},
    ]
    assert session.history[-1] == {"role": "assistant", "content": "Follow-up answer"}
    emit.assert_awaited_once_with("text.delta", {"text": "Follow-up answer"})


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
