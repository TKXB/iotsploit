"""Known CLI discovery and structured, owned subprocess adapters."""

import asyncio
import json
import logging
import os
from pathlib import Path
import re
import shutil
import signal

from .errors import (
    AGENT_PROTOCOL_ERROR,
    BACKEND_UNREACHABLE,
    PLUGIN_BLOCKED,
    PROVIDER_AUTH_ERROR,
    AssistantError,
)
from .mcp_policy import (
    MCP_OFFLINE_ERROR,
    MCP_SERVER_NAME,
    MCP_TRANSPORT_HTTP,
    QODER_MCP_BRIDGE_TOOLS,
    builtin_mcp_server,
    deserialize_server_snapshot,
    format_tool_output,
    is_tool_error,
    mcp_http_config,
    parse_mcp_tool,
    validate_server_transport,
)
from .proxy_policy import apply_cli_proxy_env, sanitize_proxy_error_text


MINIMUM = {
    "agy": (1, 6, 0),
    "claude": (2, 1, 248),
    "codex": (0, 160, 0),
    "opencode": (1, 17, 18),
    "qoderclicn": (1, 1, 106),
}
QODER_CALL_MARKER = "<｜DSML｜ calls>"


def agent_error(details):
    if any(
        word in str(details).lower()
        for word in ("login", "log in", "sign in", "unauthorized", "authentication", "oauth")
    ):
        return "needs_login: Sign in using the agent's CLI on the runtime host, then start a new chat."
    return "Agent failed. Check its model access, then start a new chat."


def classify_agent_error(details):
    message = agent_error(details)
    if message.startswith("needs_login:"):
        return AssistantError(PROVIDER_AUTH_ERROR, message)
    return AssistantError(AGENT_PROTOCOL_ERROR, message)


def qoder_error(details):
    text = str(details).lower()
    if "repeated tool call requires confirmation" in text:
        return "Qoder stopped because a repeated call needed confirmation."
    if any(word in text for word in ("quota", "rate limit", "usage limit", "credits", "429", "额度")):
        return "Qoder China reached its usage limit. Check your Qoder plan or try again later."
    if agent_error(text).startswith("needs_login:") or "登录" in text:
        return "needs_login: Run qoderclicn login on the runtime host, then start a new chat."
    return "Qoder China failed. Check that the CLI can reply on the runtime host."


def classify_qoder_error(details):
    text = str(details).lower()
    message = qoder_error(details)
    if "repeated tool call requires confirmation" in text:
        return AssistantError(PLUGIN_BLOCKED, message)
    if (
        any(word in text for word in ("quota", "rate limit", "usage limit", "credits", "429", "额度"))
        or message.startswith("needs_login:")
    ):
        return AssistantError(PROVIDER_AUTH_ERROR, message)
    return AssistantError(AGENT_PROTOCOL_ERROR, message)


def _decode_qoder_event(line):
    message = "Qoder sent an incomplete or invalid response. Check the last result before retrying."
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AssistantError(AGENT_PROTOCOL_ERROR, message) from exc
    if not isinstance(event, dict) or not event.get("type"):
        raise AssistantError(AGENT_PROTOCOL_ERROR, message)
    return event


def _decode_cli_event(engine, line):
    message = f"{engine} sent an incomplete or invalid JSON event."
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AssistantError(AGENT_PROTOCOL_ERROR, message) from exc
    if not isinstance(event, dict):
        raise AssistantError(AGENT_PROTOCOL_ERROR, message)
    return event


def version_tuple(text):
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    return tuple(map(int, match.groups())) if match else (0, 0, 0)


async def terminate(process):
    if process.returncode is None:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()
            await asyncio.wait_for(process.wait(), 3)
        except asyncio.TimeoutError:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            await process.wait()
        except ProcessLookupError:
            await process.wait()


async def discover(manual=None):
    results = []
    for engine, minimum in MINIMUM.items():
        paths = {
            str(Path(p, engine).absolute())
            for p in os.get_exec_path()
            if Path(p, engine).is_file() and os.access(Path(p, engine), os.X_OK)
        }
        if manual and manual.get("engine") == engine:
            paths.add(str(Path(manual["path"]).expanduser().absolute()))
        found = []
        for path in sorted(paths):
            process = None
            try:
                process = await asyncio.create_subprocess_exec(
                    path,
                    "--version",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=os.name == "posix",
                    limit=65536,
                )
                stdout, _ = await asyncio.wait_for(process.communicate(), 5)
                version = stdout.decode(errors="replace").strip()[:200]
                state = (
                    "ready" if process.returncode == 0 and version_tuple(version) >= minimum else "unsupported_version"
                )
            except (OSError, asyncio.TimeoutError, ValueError):
                version, state = "", "probe_error"
            finally:
                if process:
                    await terminate(process)
            found.append({"engine": engine, "path": path, "version": version, "state": state})
        found.sort(key=lambda item: version_tuple(item["version"]), reverse=True)
        results.extend(found or [{"engine": engine, "path": "", "version": "", "state": "missing"}])
    return results


def _write_private(path, text):
    path.write_text(text)
    path.chmod(0o600)


def _tool_event_payload(base, server_name):
    if server_name and server_name != MCP_SERVER_NAME:
        return {**base, "server": server_name}
    return base


def prepare(engine, folder, native_id, servers=None, proxy=None):
    """Only credentials are reused. User/project hooks and external MCP configs are not."""
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = list(servers) if servers else [builtin_mcp_server()]
    if engine == "qoderclicn":
        return prepare_qoder(folder, native_id, servers=resolved, proxy=proxy)
    if engine == "agy":
        return prepare_agy(folder, native_id, servers=resolved, proxy=proxy)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("CODEX_", "CLAUDE_", "OPENCODE_", "ANTIGRAVITY_", "AGY_")):
            env.pop(key)
    apply_cli_proxy_env(env, engine, proxy, servers=resolved)
    if engine == "claude":
        config = folder / "mcp.json"
        _write_private(config, json.dumps(mcp_http_config(resolved)))
        allowed_tools = ",".join(f"mcp__{server.name}__*" for server in resolved)
        args = [
            "--bare",
            "--restricted",
            "-p",
            "--output-format",
            "stream-json",
            "--input-format",
            "stream-json",
            "--verbose",
            "--include-partial-messages",
            "--tools",
            "",
            "--permission-mode",
            "dontAsk",
            "--allowed-tools",
            allowed_tools,
            "--strict-mcp-config",
            "--mcp-config",
            str(config),
            "--setting-sources",
            "",
        ]
        if native_id:
            args += ["--resume", native_id]
        return args, env
    if engine == "opencode":
        # Isolate merged user and project configuration, but preserve provider
        # sign-in by copying only the credential file into the private data dir.
        env.update(
            XDG_CONFIG_HOME=str(folder / "config"),
            XDG_DATA_HOME=str(folder / "data"),
            OPENCODE_DISABLE_PROJECT_CONFIG="true",
        )
        auth = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "opencode" / "auth.json"
        destination = folder / "data" / "opencode" / "auth.json"
        if auth.is_file() and not destination.exists():
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(auth, destination)
            destination.chmod(0o600)
        config = folder / "opencode.json"
        permissions = {"*": "deny"}
        mcp_map = {}
        for server in resolved:
            permissions[f"{server.name}_*"] = "allow"
            entry = {
                "type": "remote",
                "url": server.url,
                "enabled": True,
            }
            if server.headers:
                entry["headers"] = dict(server.headers)
            mcp_map[server.name] = entry
        _write_private(config, json.dumps({"permission": permissions, "mcp": mcp_map}))
        env["OPENCODE_CONFIG"] = str(config)
        return ["run", "--format", "json", *(["--session", native_id] if native_id else [])], env
    home = folder / "codex"
    home.mkdir(exist_ok=True, mode=0o700)
    auth = Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex"))) / "auth.json"
    if auth.is_file() and not (home / "auth.json").exists():
        shutil.copyfile(auth, home / "auth.json")
        (home / "auth.json").chmod(0o600)
    # An isolated CODEX_HOME plus a private cwd prevents inherited MCP servers,
    # plugins, hooks and project configuration from expanding the tool surface.
    toml_parts = [
        'approval_policy = "never"\nsandbox_mode = "read-only"\nweb_search = "disabled"\n'
        "[features]\nshell_tool = false\nunified_exec = false\napps = false\nplugins = false\n"
        "multi_agent = false\ncode_mode = false\nbrowser_use = false\ncomputer_use = false\n"
        "image_generation = false\n"
    ]
    for s_idx, server in enumerate(resolved):
        block = [
            f"\n[mcp_servers.{server.name}]",
            f"url = {json.dumps(server.url)}",
            f"required = {'true' if server.required else 'false'}",
        ]
        if server.headers:
            hdr_entries = []
            for h_idx, (h_key, h_val) in enumerate(sorted(server.headers.items())):
                env_var = f"IOTSPLOIT_MCP_HDR_{s_idx}_{h_idx}"
                env[env_var] = h_val
                hdr_entries.append(f"{json.dumps(h_key)} = {json.dumps(env_var)}")
            block.append("env_http_headers = { " + ", ".join(hdr_entries) + " }")
        toml_parts.append("\n".join(block) + "\n")
    _write_private(home / "config.toml", "".join(toml_parts))
    env["CODEX_HOME"] = str(home)
    return ["app-server", "--strict-config"], env


def prepare_qoder(folder, native_id, servers=None, proxy=None):
    home = folder / "qoder"
    profile = home / ".qoder-cn"
    auth = profile / ".auth"
    auth.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ("user", "machine_id"):
        source = Path.home() / ".qoder-cn" / ".auth" / name
        destination = auth / name
        if source.is_file() and not destination.exists():
            shutil.copyfile(source, destination)
            destination.chmod(0o600)
    if not (auth / "user").is_file():
        raise classify_qoder_error("sign in")

    resolved = list(servers) if servers else [builtin_mcp_server()]
    env = {
        key: value
        for key, value in os.environ.items()
        if key in ("PATH", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE")
        or key.startswith("LC_")
        or key.lower() in ("http_proxy", "https_proxy", "no_proxy", "all_proxy")
    }
    env.update(HOME=str(home), USERPROFILE=str(home))
    for kind in ("CONFIG", "DATA", "STATE", "CACHE"):
        env[f"XDG_{kind}_HOME"] = str(home / kind.lower())
    apply_cli_proxy_env(env, "qoderclicn", proxy, servers=resolved)

    config = folder / "mcp.json"
    _write_private(config, json.dumps(mcp_http_config(resolved)))
    allowed_tools = ",".join(["mcp_list", "mcp_get", *(f"mcp__{server.name}__*" for server in resolved)])
    args = [
        "--config-dir", str(profile),
        "--print",
        "--input-format", "stream-json",
        "--output-format", "stream-json",
        "--include-partial-messages",
        "--tools", "",
        "--disallowed-tools", "ImageUnderstand",
        "--allowed-tools", allowed_tools,
        "--permission-mode", "dont_ask",
        "--strict-mcp-config",
        "--mcp-config", str(config),
        "--setting-sources", "",
        "--settings", '{"disableAllHooks":true}',
        "--append-system-prompt",
        f"Use the {MCP_SERVER_NAME} MCP server tools when answering IoTSploit questions or operating IoTSploit "
        "devices and plugins. Do not attempt shell commands, filesystem access, or hooks; explain that local "
        "shell and file access are disabled in this chat. "
        "After an operation times out, call system_status at most once for that timeout. "
        "It only reports backend health. Use an operation-specific status check if available. "
        "If you cannot verify progress, say so and stop polling.",
        "--max-model-request-retries", "0",
    ]
    if native_id:
        args += ["--resume", native_id]
    return args, env


_AGY_AUTH_REL_PATHS = (
    (".gemini", "antigravity-cli", "antigravity-oauth-token"),
    (".gemini", "antigravity-cli", "installation_id"),
    (".gemini", "oauth_creds.json"),
    (".gemini", "google_accounts.json"),
    (".gemini", "user_id"),
)


def prepare_agy(folder, native_id, servers=None, proxy=None):
    """Prepare an isolated Antigravity CLI (agy) HOME with auth-only reuse and sandboxed MCP access."""
    home = folder / "agy"
    cli_dir = home / ".gemini" / "antigravity-cli"
    config_dir = home / ".gemini" / "config"
    cli_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    real_home = Path.home()
    for parts in _AGY_AUTH_REL_PATHS:
        source = real_home.joinpath(*parts)
        destination = home.joinpath(*parts)
        if source.is_file() and not destination.exists():
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(source, destination)
            destination.chmod(0o600)

    resolved = list(servers) if servers else [builtin_mcp_server()]
    mcp_servers = {}
    for server in resolved:
        transport = validate_server_transport(getattr(server, "transport", MCP_TRANSPORT_HTTP))
        if transport != MCP_TRANSPORT_HTTP:
            logging.getLogger(__name__).warning(
                "Skipping MCP server '%s' for agy: transport '%s' is not supported by agy (requires Streamable HTTP)",
                server.name,
                transport,
            )
            continue
        entry = {"url": server.url}
        if server.headers:
            entry["headers"] = dict(server.headers)
        mcp_servers[server.name] = entry

    _write_private(config_dir / "mcp_config.json", json.dumps({"mcpServers": mcp_servers}))
    _write_private(
        folder / "GEMINI.md",
        f"Use the {MCP_SERVER_NAME} MCP server tools when answering IoTSploit questions or operating IoTSploit "
        "devices and plugins. Do not run local shell commands or modify local files; local shell and file edits "
        "are disabled in this chat.\n",
    )

    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("CODEX_", "CLAUDE_", "OPENCODE_", "ANTIGRAVITY_", "AGY_")):
            env.pop(key)
    env.update(HOME=str(home), USERPROFILE=str(home))
    for kind in ("CONFIG", "DATA", "STATE", "CACHE"):
        env[f"XDG_{kind}_HOME"] = str(home / ".xdg" / kind.lower())
    apply_cli_proxy_env(env, "agy", proxy, servers=resolved)

    settings_payload = {
        "permissions": {
            "allow": [f"mcp({name}/*)" for name in mcp_servers],
            "deny": ["Bash(*)", "Edit(*)", "Write(*)"],
        }
    }
    args = [
        "--no-server",
        "--disable-slash-commands",
        "--sandbox",
        "--settings",
        json.dumps(settings_payload, separators=(",", ":")),
        "--output-format",
        "stream-json",
    ]
    if native_id:
        args += ["--conversation", native_id]
    return args, env


def _validate_init_event(engine, event, allowed_servers=None):
    plugins = event.get("plugins") or []
    mcp_servers = event.get("mcp_servers") or []
    tools = event.get("tools") or []
    allowed = set(allowed_servers) if allowed_servers else {MCP_SERVER_NAME}
    allowed.add(MCP_SERVER_NAME)
    allowed_prefixes = tuple(f"mcp__{name}__" for name in allowed)

    unexpected_tools = [
        tool
        for tool in tools
        if not (
            isinstance(tool, str)
            and (
                tool.startswith(allowed_prefixes)
                or (engine == "qoderclicn" and tool in QODER_MCP_BRIDGE_TOOLS)
            )
        )
    ]
    unexpected_servers = []
    seen_servers = {}
    for server in mcp_servers:
        name = server.get("name") if isinstance(server, dict) else server
        if name in allowed:
            seen_servers[name] = server
        else:
            unexpected_servers.append(server)

    unexpected = {}
    if plugins:
        unexpected["plugins"] = plugins
    if unexpected_tools:
        unexpected["tools"] = unexpected_tools
    if unexpected_servers:
        unexpected["mcp_servers"] = unexpected_servers
    if unexpected:
        logging.getLogger(__name__).warning(
            "%s started with unexpected capabilities enabled: %s", engine, unexpected
        )
        if engine == "qoderclicn":
            raise AssistantError(AGENT_PROTOCOL_ERROR, "Qoder China started with unexpected tools or plugins enabled.")
        raise AssistantError(AGENT_PROTOCOL_ERROR, "Agent started with unexpected tools or plugins enabled.")

    iotsploit_server = seen_servers.get(MCP_SERVER_NAME)
    if iotsploit_server is None or (
        isinstance(iotsploit_server, dict) and iotsploit_server.get("status") != "connected"
    ):
        raise AssistantError(BACKEND_UNREACHABLE, MCP_OFFLINE_ERROR)

    for opt_name in sorted(allowed - {MCP_SERVER_NAME}):
        opt_server = seen_servers.get(opt_name)
        status = opt_server.get("status") if isinstance(opt_server, dict) else ("connected" if opt_server else "missing")
        if opt_server is None or status != "connected":
            logging.getLogger(__name__).warning(
                "%s optional MCP server '%s' is unavailable (status=%s); continuing without its tools",
                engine,
                opt_name,
                status,
            )


def _activity_hook(emit, on_activity=None):
    if on_activity is not None:
        return on_activity
    try:
        return vars(emit).get("touch")
    except TypeError:
        return None


async def cli_turn(session, prompt, emit, *, on_activity=None, proxy=None):
    touch = _activity_hook(emit, on_activity)
    root = Path(
        os.getenv("IOTSPLOIT_ASSISTANT_STATE_DIR", str(Path.home() / ".local" / "state" / "iotsploit" / "assistant"))
    )
    folder = root / str(session.id)
    servers = deserialize_server_snapshot(getattr(session, "mcp_servers", None))
    server_names = tuple(server.name for server in servers)
    args, env = prepare(session.engine, folder, session.native_session_id, servers=servers, proxy=proxy)
    exec_args = [*args, f"--print={prompt}"] if session.engine == "agy" else list(args)
    process = await asyncio.create_subprocess_exec(
        session.binary_path,
        *exec_args,
        cwd=folder,
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=os.name == "posix",
        limit=4 * 1024 * 1024,
    )

    # Drain stderr concurrently so a verbose CLI cannot block on a full pipe.
    async def drain():
        tail = b""
        while chunk := await process.stderr.read(4096):
            if touch:
                touch()
            tail = (tail + chunk)[-8192:]
        return tail.decode(errors="replace")

    stderr = asyncio.create_task(drain())
    try:
        if session.engine == "codex":
            await codex_turn(
                process,
                session,
                prompt,
                emit,
                on_activity=touch,
                server_names=server_names,
                stderr_task=stderr,
            )
        elif session.engine == "agy":
            if process.stdin is not None:
                process.stdin.close()
            await agy_turn(
                process,
                session,
                emit,
                on_activity=touch,
                server_names=server_names,
                stderr_task=stderr,
            )
        else:
            qoder = session.engine == "qoderclicn"
            classify_error = classify_qoder_error if qoder else classify_agent_error
            if session.engine in {"claude", "qoderclicn"}:
                message = json.dumps({"type": "user", "message": {"role": "user", "content": prompt}})
                process.stdin.write((message + "\n").encode())
            else:
                process.stdin.write(prompt.encode())
            await process.stdin.drain()
            process.stdin.close()
            completed = False
            qoder_ready = False
            pending_text = ""
            pending_tools = {}
            mcp_prefixes = tuple(f"mcp__{name}__" for name in server_names)

            async def emit_text(text):
                nonlocal pending_text
                if not qoder:
                    await emit("text.delta", {"text": text})
                    return

                visible, marker, _ = (pending_text + text).partition(QODER_CALL_MARKER)
                pending_text = ""
                if not marker:
                    # Retain only a possible opening marker across chunks.
                    start = visible.rfind("<")
                    if start != -1 and QODER_CALL_MARKER.startswith(visible[start:]):
                        visible, pending_text = visible[:start], visible[start:]
                if visible:
                    await emit("text.delta", {"text": visible})
                if marker:
                    raise AssistantError(
                        AGENT_PROTOCOL_ERROR,
                        "Qoder China attempted a tool call. No command was run.",
                    )

            async for line in process.stdout:
                if touch:
                    touch()
                event = _decode_qoder_event(line) if qoder else _decode_cli_event(session.engine, line)
                native = event.get("session_id") or event.get("sessionID")
                if native:
                    session.native_session_id = native
                kind = event.get("type")
                if session.engine in {"qoderclicn", "claude"} and kind == "system" and event.get("subtype") == "init":
                    _validate_init_event(session.engine, event, allowed_servers=server_names)
                    if qoder:
                        qoder_ready = True
                if kind == "stream_event":
                    stream_ev = event.get("event")
                    delta = stream_ev.get("delta") if isinstance(stream_ev, dict) else None
                    if isinstance(delta, dict) and delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                        await emit_text(delta["text"])
                elif kind == "assistant" and session.engine in {"qoderclicn", "claude"}:
                    msg = event.get("message")
                    blocks = msg.get("content") if isinstance(msg, dict) else None
                    for block in blocks if isinstance(blocks, list) else ():
                        if not isinstance(block, dict) or block.get("type") != "tool_use":
                            continue
                        call_id = str(block.get("id") or "")
                        raw_name = str(block.get("name") or "")
                        raw_input = block.get("input") if isinstance(block.get("input"), dict) else {}
                        server_name = MCP_SERVER_NAME
                        target = None
                        arguments = {}
                        if raw_name == "mcp_call":
                            raw_tool = str(raw_input.get("toolName") or raw_input.get("name") or raw_name)
                            raw_server = str(raw_input.get("serverName") or raw_input.get("server") or "").strip()
                            if raw_server and raw_server in server_names:
                                prefix = f"mcp__{raw_server}__"
                                server_name = raw_server
                                target = raw_tool[len(prefix):] if raw_tool.startswith(prefix) else raw_tool
                            else:
                                server_name, target = parse_mcp_tool(raw_tool, server_names)
                            arguments = raw_input.get("arguments") if isinstance(raw_input.get("arguments"), dict) else {}
                        elif raw_name.startswith(mcp_prefixes):
                            server_name, target = parse_mcp_tool(raw_name, server_names)
                            arguments = raw_input
                        if target and call_id and call_id not in pending_tools:
                            pending_tools[call_id] = (server_name, target)
                            await emit(
                                "tool.start",
                                _tool_event_payload(
                                    {"name": target, "arguments": arguments, "call_id": call_id},
                                    server_name,
                                ),
                            )
                elif kind == "user" and session.engine in {"qoderclicn", "claude"}:
                    msg = event.get("message")
                    blocks = msg.get("content") if isinstance(msg, dict) else None
                    for block in blocks if isinstance(blocks, list) else ():
                        if not isinstance(block, dict) or block.get("type") != "tool_result":
                            continue
                        call_id = str(block.get("tool_use_id") or "")
                        if call_id in pending_tools:
                            server_name, target = pending_tools.pop(call_id)
                            output = format_tool_output(block.get("content"))
                            error = is_tool_error(output, block.get("is_error"))
                            await emit(
                                "tool.error" if error else "tool.result",
                                _tool_event_payload(
                                    {"name": target, "output": output, "call_id": call_id},
                                    server_name,
                                ),
                            )
                elif kind == "tool_use" and session.engine == "opencode":
                    part = event.get("part") if isinstance(event.get("part"), dict) else {}
                    state = part.get("state") if isinstance(part.get("state"), dict) else {}
                    call_id = str(part.get("callID") or part.get("id") or "")
                    server_name, target = parse_mcp_tool(part.get("tool") or "", server_names)
                    status = state.get("status")
                    arguments = state.get("input") if isinstance(state.get("input"), dict) else {}
                    if target and call_id:
                        if status in {"pending", "running"} and call_id not in pending_tools:
                            pending_tools[call_id] = (server_name, target)
                            await emit(
                                "tool.start",
                                _tool_event_payload(
                                    {"name": target, "arguments": arguments, "call_id": call_id},
                                    server_name,
                                ),
                            )
                        elif status in {"completed", "error"}:
                            if call_id not in pending_tools:
                                await emit(
                                    "tool.start",
                                    _tool_event_payload(
                                        {"name": target, "arguments": arguments, "call_id": call_id},
                                        server_name,
                                    ),
                                )
                            else:
                                pending_tools.pop(call_id, None)
                            output = format_tool_output(
                                state.get("error") if status == "error" else state.get("output")
                            )
                            error = is_tool_error(output, status == "error")
                            await emit(
                                "tool.error" if error else "tool.result",
                                _tool_event_payload(
                                    {"name": target, "output": output, "call_id": call_id},
                                    server_name,
                                ),
                            )
                elif kind == "text":
                    part = event.get("part")
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        await emit_text(part["text"])
                elif kind == "result":
                    if event.get("is_error"):
                        details = event.get("result", event.get("errors", event.get("error", "")))
                        raise classify_error(details)
                    completed = True
                elif kind == "step_finish":
                    part = event.get("part")
                    completed = isinstance(part, dict) and part.get("reason") == "stop"
                elif kind == "error":
                    raise classify_error(event.get("error", ""))
            await process.wait()
            if pending_text:
                await emit("text.delta", {"text": pending_text})
            if not completed or process.returncode or (qoder and not qoder_ready):
                error = await stderr
                raise classify_error(error)
    finally:
        await terminate(process)
        await stderr


_CODEX_NETWORK_KEYWORDS = (
    "connection",
    "proxy",
    "socks",
    "timed out",
    "timeout",
    "dns",
    "tls",
    "ssl",
    "network",
    "eof",
    "refused",
    "unreachable",
    "reset by peer",
    "error sending request",
    "failed to connect",
    "routing discovery",
    "workspace routing",
    "discovery failed",
    "407",
    "502",
    "503",
)


def _short_codex_detail(text: str, limit: int = 200) -> str:
    cleaned = " ".join(sanitize_proxy_error_text(text).split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def _classify_codex_failure(detail: str, *, fallback_message: str) -> AssistantError:
    cleaned = _short_codex_detail(detail)
    if not cleaned:
        return AssistantError(AGENT_PROTOCOL_ERROR, fallback_message)
    lower = cleaned.lower()
    if agent_error(lower).startswith("needs_login:"):
        return AssistantError(PROVIDER_AUTH_ERROR, agent_error(lower))
    if any(word in lower for word in _CODEX_NETWORK_KEYWORDS):
        return AssistantError(
            BACKEND_UNREACHABLE,
            f"Codex could not reach the model endpoint ({cleaned}). "
            "Check HTTP/SOCKS5 proxy settings in AI Assistant Settings -> Proxy.",
        )
    return AssistantError(
        AGENT_PROTOCOL_ERROR,
        f"Codex turn failed ({cleaned}). Check sign-in, model access, and proxy settings.",
    )


async def codex_turn(process, session, prompt, emit, *, on_activity=None, server_names=None, stderr_task=None):
    touch = _activity_hook(emit, on_activity)
    allowed_names = tuple(server_names) if server_names else (MCP_SERVER_NAME,)
    sequence = 0
    completed_status = None
    completed_error = ""
    last_error_detail = ""
    pending_tools = {}

    def _resolve_codex_tool(item):
        raw_tool = str(item.get("tool") or item.get("name") or "")
        raw_server = str(item.get("server") or "").strip()
        if raw_server and raw_server in allowed_names:
            prefix = f"mcp__{raw_server}__"
            target = raw_tool[len(prefix):] if raw_tool.startswith(prefix) else raw_tool
            return raw_server, target
        return parse_mcp_tool(raw_tool, allowed_names)

    async def send(message):
        process.stdin.write((json.dumps(message) + "\n").encode())
        await process.stdin.drain()

    async def notification(event):
        nonlocal completed_status, completed_error, last_error_detail
        method, params = event.get("method"), event.get("params", {})
        if "id" in event and "method" in event:
            # Never approve a shell, file, or MCP elicitation request.
            await send({"id": event["id"], "error": {"code": -32601, "message": "Interactive actions unavailable"}})
        elif method == "item/agentMessage/delta":
            await emit("text.delta", {"text": params.get("delta", "")})
        elif method == "item/started":
            item = params.get("item") if isinstance(params.get("item"), dict) else {}
            if item.get("type") == "mcpToolCall":
                call_id = str(item.get("id") or "")
                server_name, target = _resolve_codex_tool(item)
                arguments = item.get("arguments") if isinstance(item.get("arguments"), dict) else {}
                if target and call_id and call_id not in pending_tools:
                    pending_tools[call_id] = (server_name, target)
                    await emit(
                        "tool.start",
                        _tool_event_payload(
                            {"name": target, "arguments": arguments, "call_id": call_id},
                            server_name,
                        ),
                    )
        elif method == "item/completed":
            item = params.get("item") if isinstance(params.get("item"), dict) else {}
            if item.get("type") == "mcpToolCall":
                call_id = str(item.get("id") or "")
                fallback = _resolve_codex_tool(item)
                server_name, target = pending_tools.pop(call_id, fallback)
                if target and call_id:
                    err_obj = item.get("error")
                    res_obj = item.get("result")
                    raw_output = (
                        err_obj.get("message")
                        if isinstance(err_obj, dict) and "message" in err_obj
                        else (
                            err_obj
                            if err_obj is not None
                            else (res_obj.get("content") if isinstance(res_obj, dict) else res_obj)
                        )
                    )
                    output = format_tool_output(raw_output)
                    error = is_tool_error(output, bool(err_obj) or item.get("status") == "failed")
                    await emit(
                        "tool.error" if error else "tool.result",
                        _tool_event_payload(
                            {"name": target, "output": output, "call_id": call_id},
                            server_name,
                        ),
                    )
        elif method == "error":
            err_obj = params.get("error") if isinstance(params, dict) else None
            if isinstance(err_obj, dict):
                detail = str(err_obj.get("message") or err_obj.get("additionalDetails") or "").strip()
            else:
                detail = str((params.get("message") if isinstance(params, dict) else "") or err_obj or "").strip()
            if detail:
                last_error_detail = detail
        elif method == "turn/completed":
            turn = params.get("turn") if isinstance(params, dict) and isinstance(params.get("turn"), dict) else {}
            completed_status = turn.get("status")
            err_obj = turn.get("error")
            if isinstance(err_obj, dict):
                completed_error = str(err_obj.get("message") or err_obj.get("additionalDetails") or "").strip()
            elif err_obj:
                completed_error = str(err_obj).strip()

    async def rpc(method, params):
        nonlocal sequence
        sequence += 1
        request_id = sequence
        await send({"id": request_id, "method": method, "params": params})
        while line := await process.stdout.readline():
            if touch:
                touch()
            event = _decode_cli_event("codex", line)
            if event.get("id") == request_id and "method" not in event:
                if "error" in event:
                    message = str(event["error"].get("message", ""))
                    if any(word in message.lower() for word in ("mcp", MCP_SERVER_NAME, "connection refused")):
                        raise AssistantError(BACKEND_UNREACHABLE, MCP_OFFLINE_ERROR)
                    raise classify_agent_error(message)
                return event.get("result", {})
            await notification(event)
        raise AssistantError(AGENT_PROTOCOL_ERROR, "Codex disconnected before completing the request.")

    await rpc("initialize", {"clientInfo": {"name": "iotsploit", "version": "1.0.0"}})
    await send({"method": "initialized"})
    params = {"approvalPolicy": "never", "sandbox": "read-only"}
    # Keep cwd private; never let a thread load project configuration from a repo.
    params["cwd"] = str(
        Path(
            os.getenv(
                "IOTSPLOIT_ASSISTANT_STATE_DIR", str(Path.home() / ".local" / "state" / "iotsploit" / "assistant")
            )
        )
        / str(session.id)
    )
    if session.native_session_id:
        params["threadId"] = session.native_session_id
    thread = await rpc("thread/resume" if session.native_session_id else "thread/start", params)
    session.native_session_id = thread["thread"]["id"]
    started = await rpc(
        "turn/start", {"threadId": session.native_session_id, "input": [{"type": "text", "text": prompt}]}
    )
    try:
        while completed_status is None and (line := await process.stdout.readline()):
            if touch:
                touch()
            event = _decode_cli_event("codex", line)
            await notification(event)
    except asyncio.CancelledError:
        turn_id = started.get("turn", {}).get("id")
        if turn_id:
            try:
                await asyncio.wait_for(
                    rpc("turn/interrupt", {"threadId": session.native_session_id, "turnId": turn_id}), 2
                )
            except (asyncio.TimeoutError, ValueError, OSError):
                pass
        raise
    if completed_status == "completed":
        return
    detail = completed_error or last_error_detail
    if not detail and stderr_task is not None and stderr_task.done() and not stderr_task.cancelled():
        try:
            detail = str(stderr_task.result() or "").strip()
        except Exception:
            detail = ""
    if completed_status:
        raise _classify_codex_failure(
            detail,
            fallback_message="Codex turn failed or was interrupted. Check sign-in and model access.",
        )
    raise _classify_codex_failure(
        detail,
        fallback_message="Codex exited without completing the turn.",
    )


def _classify_agy_failure(detail: str, *, fallback_message: str) -> AssistantError:
    cleaned = _short_codex_detail(detail)
    if not cleaned:
        return AssistantError(AGENT_PROTOCOL_ERROR, fallback_message)
    lower = cleaned.lower()
    if any(word in lower for word in ("login", "log in", "sign in", "unauthorized", "authentication", "oauth", "not logged in")):
        return AssistantError(
            PROVIDER_AUTH_ERROR,
            "needs_login: Run agy login on the runtime host, then start a new chat.",
        )
    if any(word in lower for word in _CODEX_NETWORK_KEYWORDS):
        return AssistantError(
            BACKEND_UNREACHABLE,
            f"Antigravity could not reach the model endpoint ({cleaned}). "
            "Check HTTP/SOCKS5 proxy settings in AI Assistant Settings -> Proxy.",
        )
    return AssistantError(
        AGENT_PROTOCOL_ERROR,
        f"Antigravity turn failed ({cleaned}). Check sign-in, model access, and proxy settings.",
    )


async def agy_turn(process, session, emit, *, on_activity=None, server_names=None, stderr_task=None):
    touch = _activity_hook(emit, on_activity)
    allowed_names = set(server_names) if server_names else {MCP_SERVER_NAME}
    completed = False
    emitted_text = False
    result_error = ""
    pending_tools = {}

    async for raw_line in process.stdout:
        if touch:
            touch()
        if not raw_line.strip():
            continue
        event = _decode_cli_event("agy", raw_line)
        conv_id = event.get("conversation_id")
        if not conv_id and isinstance(event.get("step_update"), dict):
            conv_id = event["step_update"].get("conversation_id")
        if not conv_id and isinstance(event.get("result"), dict):
            conv_id = event["result"].get("conversation_id")
        if conv_id:
            session.native_session_id = str(conv_id)

        kind = event.get("event")
        if kind == "step_update":
            step = event.get("step_update") if isinstance(event.get("step_update"), dict) else {}
            step_type = step.get("step_type")
            if step_type == "agent_response":
                delta = step.get("text_delta")
                if isinstance(delta, str) and delta:
                    emitted_text = True
                    await emit("text.delta", {"text": delta})
            elif step_type == "tool" and step.get("tool_name") == "call_mcp_tool":
                tool_info = step.get("tool_info") if isinstance(step.get("tool_info"), dict) else {}
                params = tool_info.get("parameters") if isinstance(tool_info.get("parameters"), dict) else {}
                server_name = str(params.get("ServerName") or MCP_SERVER_NAME).strip()
                target = str(params.get("ToolName") or "").strip()
                arguments = params.get("Arguments") if isinstance(params.get("Arguments"), dict) else {}
                step_index = step.get("step_index")
                call_id = f"agy-step-{step_index}" if step_index is not None else f"agy-{server_name}-{target}"
                state = str(step.get("state") or "").upper()
                if server_name in allowed_names and target:
                    if state == "ACTIVE" and call_id not in pending_tools:
                        pending_tools[call_id] = (server_name, target)
                        await emit(
                            "tool.start",
                            _tool_event_payload(
                                {"name": target, "arguments": arguments, "call_id": call_id},
                                server_name,
                            ),
                        )
                    elif state in {"DONE", "ERROR"}:
                        if call_id not in pending_tools:
                            await emit(
                                "tool.start",
                                _tool_event_payload(
                                    {"name": target, "arguments": arguments, "call_id": call_id},
                                    server_name,
                                ),
                            )
                        else:
                            pending_tools.pop(call_id, None)
                        err_obj = tool_info.get("error")
                        raw_output = (
                            err_obj.get("message")
                            if isinstance(err_obj, dict) and "message" in err_obj
                            else (err_obj if err_obj is not None else tool_info.get("output"))
                        )
                        output = format_tool_output(raw_output)
                        error = is_tool_error(output, state == "ERROR" or bool(err_obj))
                        await emit(
                            "tool.error" if error else "tool.result",
                            _tool_event_payload(
                                {"name": target, "output": output, "call_id": call_id},
                                server_name,
                            ),
                        )
        elif kind == "result":
            res = event.get("result") if isinstance(event.get("result"), dict) else {}
            status = str(res.get("status") or "").upper()
            if status == "SUCCESS":
                fallback_text = res.get("response")
                if not emitted_text and isinstance(fallback_text, str) and fallback_text:
                    emitted_text = True
                    await emit("text.delta", {"text": fallback_text})
                if not emitted_text and res.get("denied_actions"):
                    result_error = "Action denied in headless sandbox mode."
                else:
                    completed = True
            else:
                err_val = res.get("error")
                if isinstance(err_val, dict):
                    result_error = str(err_val.get("message") or err_val)
                else:
                    result_error = str(err_val or res.get("message") or status).strip()

    await process.wait()
    if completed and process.returncode == 0:
        return
    stderr_text = ""
    if stderr_task is not None:
        try:
            stderr_text = str(await stderr_task or "").strip()
        except Exception:
            stderr_text = ""
    detail = result_error or stderr_text
    raise _classify_agy_failure(
        detail,
        fallback_message="Antigravity exited without completing the turn. Check sign-in and proxy settings.",
    )
