"""Provider streaming through the existing encrypted AIModelConfig."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import json
import logging
import time

import httpx
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamablehttp_client

from .errors import (
    AGENT_PROTOCOL_ERROR,
    BACKEND_UNREACHABLE,
    PLUGIN_FAILED,
    AssistantError,
    classify_provider_error,
)
from .mcp_policy import (
    MCP_OFFLINE_ERROR,
    MCP_SERVER_NAME,
    MCP_TRANSPORT_HTTP,
    MCP_TRANSPORT_SSE,
    api_tool_name,
    deserialize_server_snapshot,
    format_tool_output,
    is_tool_error,
    mcp_url,
    validate_server_transport,
)
from .proxy_policy import build_provider_httpx_client

logger = logging.getLogger(__name__)


SYSTEM = (
    "You are the IoTSploit assistant. Use the available IoTSploit MCP tools when needed to inspect or "
    "operate devices, drivers, targets, and plugins. Answer using the conversation context and tool outputs. "
    "Never invent device or tool results."
)
MAX_TOOL_ROUNDS = 8
OPTIONAL_MCP_CONNECT_TIMEOUT_S = 4.0


def _system_prompt():
    """Build the API-mode system prompt, including active remote sessions when present."""
    try:
        from iotsploit_django.view_handlers.remote_session_views import list_active_sessions

        active = list_active_sessions()
    except Exception:
        return SYSTEM
    if not active:
        return SYSTEM
    lines = [
        SYSTEM,
        "",
        "Active remote login sessions (reuse an existing sid with remote_exec/remote_list/remote_read/"
        "remote_write/remote_pull/remote_push instead of calling remote_login again for the same target, "
        "unless the user explicitly asks for a new session):",
    ]
    for item in active:
        lines.append(
            f"- sid={item['sid']} transport={item['transport']} target={item['target']} "
            f"default_dir={item['default_dir']} caps={item['caps']}"
        )
    return "\n".join(lines)


def _unwrap_exception_message(exc):
    sub = getattr(exc, "exceptions", None)
    if sub:
        parts = [_unwrap_exception_message(child) for child in sub]
        return "; ".join(part for part in parts if part) or str(exc)
    if isinstance(exc, AssistantError):
        return exc.message
    return str(exc).strip() or type(exc).__name__


def _direct_mcp_httpx_client_factory(
    headers=None,
    timeout=None,
    auth=None,
) -> httpx.AsyncClient:
    """Create an MCP httpx client that never inherits ambient HTTP/SOCKS proxies."""
    kwargs = {
        "follow_redirects": True,
        "trust_env": False,
        "timeout": httpx.Timeout(30.0) if timeout is None else timeout,
    }
    if headers is not None:
        kwargs["headers"] = headers
    if auth is not None:
        kwargs["auth"] = auth
    return httpx.AsyncClient(**kwargs)


@asynccontextmanager
async def _open_mcp_transport(url, headers=None, *, transport=MCP_TRANSPORT_HTTP):
    resolved_transport = validate_server_transport(transport)
    kwargs = {"httpx_client_factory": _direct_mcp_httpx_client_factory}
    if headers:
        kwargs["headers"] = headers
    if resolved_transport == MCP_TRANSPORT_SSE:
        async with sse_client(url, **kwargs) as (read, write):
            yield read, write
    else:
        async with streamablehttp_client(url, **kwargs) as (read, write, _):
            yield read, write


@asynccontextmanager
async def _open_mcp_session(url, headers=None, *, transport=MCP_TRANSPORT_HTTP, server_name=MCP_SERVER_NAME):
    async with AsyncExitStack() as stack:
        try:
            read, write = await stack.enter_async_context(
                _open_mcp_transport(url, headers=headers, transport=transport)
            )
            mcp_session = await stack.enter_async_context(ClientSession(read, write))
            await mcp_session.initialize()
        except ValueError:
            raise
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                raise
            logger.exception("MCP session connection failed for %s (%s)", server_name, url)
            if server_name == MCP_SERVER_NAME:
                raise AssistantError(BACKEND_UNREACHABLE, MCP_OFFLINE_ERROR) from exc
            detail = _unwrap_exception_message(exc)
            raise AssistantError(
                BACKEND_UNREACHABLE,
                f"MCP server '{server_name}' is unreachable: {detail}",
            ) from exc
        yield mcp_session


async def _call_mcp_tool(mcp_session, name, arguments, call_id, emit, *, server=MCP_SERVER_NAME, required=True):
    args = arguments if isinstance(arguments, dict) else {}
    start_payload = {"name": name, "arguments": args, "call_id": call_id}
    if server and server != MCP_SERVER_NAME:
        start_payload["server"] = server
    await emit("tool.start", start_payload)
    try:
        result = await mcp_session.call_tool(name, args)
    except Exception as exc:
        if required:
            raise
        logger.warning("Optional MCP server '%s' tool '%s' failed: %s", server, name, exc)
        output = f"Optional MCP server '{server}' tool '{name}' failed: {_unwrap_exception_message(exc)}"
        done_payload = {"name": name, "output": output, "call_id": call_id}
        if server and server != MCP_SERVER_NAME:
            done_payload["server"] = server
        await emit("tool.error", done_payload)
        return output, True
    output = format_tool_output(result.content)
    error = is_tool_error(output, result.isError)
    done_payload = {"name": name, "output": output, "call_id": call_id}
    if server and server != MCP_SERVER_NAME:
        done_payload["server"] = server
    await emit("tool.error" if error else "tool.result", done_payload)
    return output, error


async def list_mcp_tool_names(url=None, *, timeout=2.0):
    """Return available MCP tool names, or None if the MCP server is unreachable."""
    target = url or mcp_url()
    try:
        async def _fetch():
            async with _open_mcp_session(target) as session:
                return {tool.name for tool in (await session.list_tools()).tools}

        return await asyncio.wait_for(_fetch(), timeout=timeout)
    except Exception:
        logger.exception("Failed to list MCP tool names from %s", target)
        return None


async def test_mcp_server(url, headers=None, *, transport=MCP_TRANSPORT_HTTP, server_name=None, timeout=5.0):
    """Connect to one HTTP/SSE MCP server, list its tools, and return a status dict."""
    started = time.monotonic()
    label = server_name or MCP_SERVER_NAME
    try:
        async def _probe():
            async with _open_mcp_transport(url, headers=headers, transport=transport) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                return [
                    {
                        "name": tool.name,
                        "description": (tool.description or "").strip()[:200],
                    }
                    for tool in tools
                ]

        tools = await asyncio.wait_for(_probe(), timeout=timeout)
        latency_ms = int((time.monotonic() - started) * 1000)
        return {
            "success": True,
            "latency_ms": latency_ms,
            "tool_count": len(tools),
            "tools": tools,
        }
    except asyncio.TimeoutError:
        latency_ms = int((time.monotonic() - started) * 1000)
        return {
            "success": False,
            "latency_ms": latency_ms,
            "error": f"Connection timed out after {timeout:g}s.",
        }
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
            raise
        latency_ms = int((time.monotonic() - started) * 1000)
        detail = _unwrap_exception_message(exc)
        error_msg = MCP_OFFLINE_ERROR if label == MCP_SERVER_NAME else f"MCP server '{label}' is unreachable: {detail}"
        return {
            "success": False,
            "latency_ms": latency_ms,
            "error": error_msg,
        }


async def run_quick_action(name, url, emit, call_id):
    async with _open_mcp_session(url) as session:
        if not any(tool.name == name for tool in (await session.list_tools()).tools):
            raise AssistantError(PLUGIN_FAILED, f"Unknown or unavailable tool: {name}")
        output, _ = await _call_mcp_tool(session, name, {}, call_id, emit)
    return output


def _activity_hook(emit, on_activity=None):
    if on_activity is not None:
        return on_activity
    try:
        return vars(emit).get("touch")
    except TypeError:
        return None


@asynccontextmanager
async def _open_session_mcp_tools(session):
    """Open one MCP ClientSession per server in session.mcp_servers in parallel.

    Each server's context manager is entered and exited in its own task so anyio
    cancel scopes stay task-local. Required servers (iotsploit) propagate errors;
    optional external servers use a short connect timeout and are skipped on failure.
    """
    servers = deserialize_server_snapshot(getattr(session, "mcp_servers", None))
    loop = asyncio.get_running_loop()
    close_event = asyncio.Event()
    holders = []

    async def _hold_server(server, ready_future):
        try:
            open_kwargs = {}
            if server.headers:
                open_kwargs["headers"] = server.headers
            if getattr(server, "transport", MCP_TRANSPORT_HTTP) != MCP_TRANSPORT_HTTP:
                open_kwargs["transport"] = server.transport
            cm = _open_mcp_session(server.url, **open_kwargs)
            async with cm as mcp_session:
                tools = (await mcp_session.list_tools()).tools
                if not ready_future.done():
                    ready_future.set_result((mcp_session, tools))
                await close_event.wait()
        except BaseException as exc:
            if not ready_future.done():
                ready_future.set_exception(exc)
            elif not server.required and not isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                logger.warning("Optional MCP server '%s' exited with error: %s", server.name, exc)

    for server in servers:
        ready = loop.create_future()
        task = asyncio.create_task(_hold_server(server, ready))
        holders.append((server, ready, task))

    try:
        async def _await_server(server, ready, task):
            try:
                if server.required:
                    return server, await ready
                return server, await asyncio.wait_for(asyncio.shield(ready), timeout=OPTIONAL_MCP_CONNECT_TIMEOUT_S)
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                    raise
                if server.required:
                    raise
                task.cancel()
                logger.warning(
                    "Skipping unreachable optional MCP server '%s' (%s): %s",
                    server.name,
                    server.url,
                    _unwrap_exception_message(exc),
                )
                return server, None

        results = await asyncio.gather(*(_await_server(s, r, t) for s, r, t in holders))

        primary_session = None
        exposed_tools = []
        tool_routes = {}
        for server, connected in results:
            if connected is None:
                continue
            mcp_session, tools = connected
            if server.name == MCP_SERVER_NAME and primary_session is None:
                primary_session = mcp_session
            for tool in tools:
                exposed_name = api_tool_name(server.name, tool.name)
                if exposed_name in tool_routes:
                    logger.warning(
                        "Skipping duplicate MCP tool '%s' from server '%s' (already registered by '%s')",
                        exposed_name,
                        server.name,
                        tool_routes[exposed_name][1],
                    )
                    continue
                tool_routes[exposed_name] = (mcp_session, server.name, tool.name, server.required)
                exposed_tools.append((exposed_name, tool))
        yield primary_session, exposed_tools, tool_routes
    finally:
        close_event.set()
        for _, _, task in holders:
            if not task.done():
                try:
                    await asyncio.wait_for(task, timeout=2.0)
                except BaseException:
                    task.cancel()
        await asyncio.gather(*(task for _, _, task in holders), return_exceptions=True)


async def api_turn(session, config, emit, *, on_activity=None, proxy=None):
    """Persist dialogue after a successful turn, including text from older histories."""
    touch = _activity_hook(emit, on_activity)
    history = []
    for message in session.history:
        if message["role"] not in {"user", "assistant"}:
            continue
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(block["text"] for block in content if block.get("type") == "text")
        if content:
            history.append({"role": message["role"], "content": content})

    provider = config.provider
    options = config.extra_config or {}
    max_tokens = options.get("max_tokens", 4096)
    content = ""
    limit_reached = False

    if provider not in {"anthropic", "openai", "custom", "azure_openai", "ollama"}:
        raise ValueError(f"{provider} does not support Assistant chat yet. Choose OpenAI-compatible or Anthropic.")

    async with _open_session_mcp_tools(session) as (primary_session, exposed_tools, tool_routes):
        async def _dispatch_tool(exposed_name, args, call_id):
            route = tool_routes.get(exposed_name)
            if route is not None:
                target_session, server_name, raw_name, is_required = route
            elif primary_session is not None:
                target_session, server_name, raw_name, is_required = primary_session, MCP_SERVER_NAME, exposed_name, True
            else:
                raise AssistantError(PLUGIN_FAILED, f"Unknown or unavailable tool: {exposed_name}")
            return await _call_mcp_tool(
                target_session,
                raw_name,
                args,
                call_id,
                emit,
                server=server_name,
                required=is_required,
            )

        if provider == "anthropic":
            from anthropic import AsyncAnthropic

            anthropic_tools = [
                {
                    "name": exposed_name,
                    "description": tool.description or "",
                    "input_schema": tool.inputSchema or {"type": "object", "properties": {}},
                }
                for exposed_name, tool in exposed_tools
            ]
            messages = list(history)
            base_url = config.api_url.rstrip("/")
            custom_http = build_provider_httpx_client(base_url, proxy)
            client_kwargs = {"api_key": config.get_api_key(), "base_url": base_url}
            if custom_http is not None:
                client_kwargs["http_client"] = custom_http
            try:
                async with AsyncAnthropic(**client_kwargs) as client:
                    for _ in range(MAX_TOOL_ROUNDS):
                        kwargs = {
                            "model": config.model_name,
                            "max_tokens": max_tokens,
                            "system": _system_prompt(),
                            "messages": messages,
                        }
                        if anthropic_tools:
                            kwargs["tools"] = anthropic_tools
                        async with client.messages.stream(**kwargs) as stream:
                            if hasattr(stream, "__aiter__"):
                                async for event in stream:
                                    if touch:
                                        touch()
                                    if (
                                        getattr(event, "type", None) == "content_block_delta"
                                        and getattr(getattr(event, "delta", None), "type", None) == "text_delta"
                                    ):
                                        text = getattr(event.delta, "text", None)
                                        if text:
                                            content += text
                                            await emit("text.delta", {"text": text})
                            else:
                                async for text in stream.text_stream:
                                    if touch:
                                        touch()
                                    content += text
                                    await emit("text.delta", {"text": text})
                            response = await stream.get_final_message()
                        if response.stop_reason == "tool_use":
                            blocks = list(getattr(response, "content", []) or [])
                            tool_uses = [b for b in blocks if getattr(b, "type", None) == "tool_use"]
                            if not tool_uses:
                                break
                            assistant_blocks = []
                            for b in blocks:
                                btype = getattr(b, "type", None)
                                if btype == "text":
                                    assistant_blocks.append({"type": "text", "text": getattr(b, "text", "")})
                                elif btype == "tool_use":
                                    assistant_blocks.append(
                                        {"type": "tool_use", "id": b.id, "name": b.name, "input": b.input or {}}
                                    )
                            messages.append({"role": "assistant", "content": assistant_blocks})
                            results = []
                            for tool_use in tool_uses:
                                output, error = await _dispatch_tool(
                                    tool_use.name, tool_use.input or {}, tool_use.id
                                )
                                results.append(
                                    {
                                        "type": "tool_result",
                                        "tool_use_id": tool_use.id,
                                        "content": output,
                                        "is_error": error,
                                    }
                                )
                            messages.append({"role": "user", "content": results})
                            continue
                        limit_reached = response.stop_reason == "max_tokens"
                        break
            except AssistantError:
                raise
            except Exception as exc:
                logger.exception("Anthropic provider call failed (model=%s)", config.model_name)
                raise classify_provider_error(exc) from exc
            finally:
                if custom_http is not None:
                    await custom_http.aclose()
        else:
            from openai import AsyncAzureOpenAI, AsyncOpenAI

            openai_tools = [
                {
                    "type": "function",
                    "function": {
                        "name": exposed_name,
                        "description": tool.description or "",
                        "parameters": tool.inputSchema or {"type": "object", "properties": {}},
                    },
                }
                for exposed_name, tool in exposed_tools
            ]
            url = config.api_url.rstrip("/")
            if provider == "ollama" and url.endswith("/api"):
                url = url[:-4] + "/v1"
            custom_http = build_provider_httpx_client(url, proxy)
            if provider == "azure_openai":
                client_kwargs = {
                    "api_key": config.get_api_key(),
                    "azure_endpoint": url.split("/openai/")[0],
                    "api_version": options.get("api_version", "2024-10-21"),
                }
                if custom_http is not None:
                    client_kwargs["http_client"] = custom_http
                client = AsyncAzureOpenAI(**client_kwargs)
            else:
                client_kwargs = {"api_key": config.get_api_key() or "ollama", "base_url": url}
                if custom_http is not None:
                    client_kwargs["http_client"] = custom_http
                client = AsyncOpenAI(**client_kwargs)
            messages = [{"role": "system", "content": _system_prompt()}, *history]
            try:
                async with client:
                    for _ in range(MAX_TOOL_ROUNDS):
                        kwargs = {
                            "model": options.get("deployment_name", config.model_name),
                            "messages": messages,
                            "max_tokens": max_tokens,
                            "stream": True,
                        }
                        if openai_tools:
                            kwargs["tools"] = openai_tools
                        stream = await client.chat.completions.create(**kwargs)
                        finish = None
                        round_text = ""
                        tool_calls_by_index = {}
                        async for chunk in stream:
                            if touch:
                                touch()
                            if not chunk.choices:
                                continue
                            choice = chunk.choices[0]
                            finish = choice.finish_reason or finish
                            delta = choice.delta
                            if getattr(delta, "content", None):
                                round_text += delta.content
                                content += delta.content
                                await emit("text.delta", {"text": delta.content})
                            for tc in getattr(delta, "tool_calls", None) or []:
                                idx = getattr(tc, "index", 0)
                                entry = tool_calls_by_index.setdefault(
                                    idx, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
                                )
                                if getattr(tc, "id", None):
                                    entry["id"] = tc.id
                                fn = getattr(tc, "function", None)
                                if fn:
                                    if getattr(fn, "name", None):
                                        entry["function"]["name"] += fn.name
                                    if getattr(fn, "arguments", None):
                                        entry["function"]["arguments"] += fn.arguments
                        if finish is None:
                            raise AssistantError(
                                AGENT_PROTOCOL_ERROR,
                                "Provider stream ended before completing the response.",
                            )
                        if finish == "tool_calls" and tool_calls_by_index:
                            ordered_calls = [tool_calls_by_index[i] for i in sorted(tool_calls_by_index)]
                            messages.append({"role": "assistant", "content": round_text or None, "tool_calls": ordered_calls})
                            for tc in ordered_calls:
                                call_id = tc["id"] or f"call_{tc['function']['name']}"
                                raw_args = tc["function"]["arguments"]
                                try:
                                    parsed_args = json.loads(raw_args) if raw_args else {}
                                except ValueError:
                                    parsed_args = {}
                                output, _ = await _dispatch_tool(
                                    tc["function"]["name"], parsed_args, call_id
                                )
                                messages.append({"role": "tool", "tool_call_id": call_id, "content": output})
                            continue
                        limit_reached = finish == "length"
                        break
            except AssistantError:
                raise
            except Exception as exc:
                logger.exception("OpenAI-compatible provider call failed (provider=%s model=%s)", provider, config.model_name)
                raise classify_provider_error(exc) from exc
            finally:
                if custom_http is not None:
                    await custom_http.aclose()

    if limit_reached:
        raise AssistantError(
            AGENT_PROTOCOL_ERROR,
            "Model output limit reached. Start a new chat or increase max_tokens.",
        )
    if not content:
        raise AssistantError(AGENT_PROTOCOL_ERROR, "Model completed the response without text.")
    session.history = [*history, {"role": "assistant", "content": content}]
