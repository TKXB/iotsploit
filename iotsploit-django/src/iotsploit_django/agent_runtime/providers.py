"""Provider streaming through the existing encrypted AIModelConfig."""

import asyncio
from contextlib import asynccontextmanager
import json
import logging

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from .errors import (
    AGENT_PROTOCOL_ERROR,
    BACKEND_UNREACHABLE,
    PLUGIN_FAILED,
    AssistantError,
    classify_provider_error,
)
from .mcp_policy import MCP_OFFLINE_ERROR, format_tool_output, is_tool_error, mcp_url

logger = logging.getLogger(__name__)


SYSTEM = (
    "You are the IoTSploit assistant. Use the available IoTSploit MCP tools when needed to inspect or "
    "operate devices, drivers, targets, and plugins. Answer using the conversation context and tool outputs. "
    "Never invent device or tool results."
)
MAX_TOOL_ROUNDS = 8


@asynccontextmanager
async def _open_mcp_session(url):
    try:
        async with streamablehttp_client(url) as (read, write, _), ClientSession(read, write) as mcp_session:
            await mcp_session.initialize()
            yield mcp_session
    except ValueError:
        raise
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        logger.exception("MCP session connection failed for %s", url)
        raise AssistantError(BACKEND_UNREACHABLE, MCP_OFFLINE_ERROR) from exc


async def _call_mcp_tool(mcp_session, name, arguments, call_id, emit):
    args = arguments if isinstance(arguments, dict) else {}
    await emit("tool.start", {"name": name, "arguments": args, "call_id": call_id})
    result = await mcp_session.call_tool(name, args)
    output = format_tool_output(result.content)
    error = is_tool_error(output, result.isError)
    await emit(
        "tool.error" if error else "tool.result",
        {"name": name, "output": output, "call_id": call_id},
    )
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


async def api_turn(session, config, emit, *, on_activity=None):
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

    async with _open_mcp_session(mcp_url()) as mcp_session:
        mcp_tools = (await mcp_session.list_tools()).tools

        if provider == "anthropic":
            from anthropic import AsyncAnthropic

            anthropic_tools = [
                {
                    "name": tool.name,
                    "description": tool.description or "",
                    "input_schema": tool.inputSchema or {"type": "object", "properties": {}},
                }
                for tool in mcp_tools
            ]
            messages = list(history)
            try:
                async with AsyncAnthropic(api_key=config.get_api_key(), base_url=config.api_url.rstrip("/")) as client:
                    for _ in range(MAX_TOOL_ROUNDS):
                        kwargs = {
                            "model": config.model_name,
                            "max_tokens": max_tokens,
                            "system": SYSTEM,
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
                                output, error = await _call_mcp_tool(
                                    mcp_session, tool_use.name, tool_use.input or {}, tool_use.id, emit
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
        else:
            from openai import AsyncAzureOpenAI, AsyncOpenAI

            openai_tools = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description or "",
                        "parameters": tool.inputSchema or {"type": "object", "properties": {}},
                    },
                }
                for tool in mcp_tools
            ]
            url = config.api_url.rstrip("/")
            if provider == "ollama" and url.endswith("/api"):
                url = url[:-4] + "/v1"
            if provider == "azure_openai":
                client = AsyncAzureOpenAI(
                    api_key=config.get_api_key(),
                    azure_endpoint=url.split("/openai/")[0],
                    api_version=options.get("api_version", "2024-10-21"),
                )
            else:
                client = AsyncOpenAI(api_key=config.get_api_key() or "ollama", base_url=url)
            messages = [{"role": "system", "content": SYSTEM}, *history]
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
                                output, _ = await _call_mcp_tool(
                                    mcp_session, tc["function"]["name"], parsed_args, call_id, emit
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

    if limit_reached:
        raise AssistantError(
            AGENT_PROTOCOL_ERROR,
            "Model output limit reached. Start a new chat or increase max_tokens.",
        )
    if not content:
        raise AssistantError(AGENT_PROTOCOL_ERROR, "Model completed the response without text.")
    session.history = [*history, {"role": "assistant", "content": content}]
