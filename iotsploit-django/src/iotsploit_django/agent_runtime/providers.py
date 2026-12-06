"""Provider streaming through the existing encrypted AIModelConfig."""

import json

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


SYSTEM = "You are the IoTSploit assistant. Answer using the conversation context. Never invent device or tool results."


async def scan_devices(url, emit, call_id):
    name = "scan_devices"
    async with streamablehttp_client(url) as (read, write, _), ClientSession(read, write) as session:
        await session.initialize()
        if not any(tool.name == name for tool in (await session.list_tools()).tools):
            raise ValueError(f"Unknown or unavailable tool: {name}")
        await emit("tool.start", {"name": name, "arguments": {}, "call_id": call_id})
        result = await session.call_tool(name, {})
    output = "\n".join(getattr(item, "text", str(item)) for item in result.content)
    error = bool(result.isError)
    for item in result.content:
        try:
            payload = json.loads(getattr(item, "text", ""))
        except (ValueError, TypeError):
            continue
        if isinstance(payload, dict):
            error |= payload.get("status") == "error" or payload.get("success") is False
    await emit(
        "tool.error" if error else "tool.result",
        {"name": name, "output": output, "call_id": call_id},
    )
    return output


async def api_turn(session, config, emit):
    """Persist dialogue after a successful turn, including text from older histories."""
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
    if provider == "anthropic":
        from anthropic import AsyncAnthropic

        async with AsyncAnthropic(api_key=config.get_api_key(), base_url=config.api_url.rstrip("/")) as client:
            async with client.messages.stream(
                model=config.model_name, max_tokens=max_tokens, system=SYSTEM, messages=history,
            ) as stream:
                async for text in stream.text_stream:
                    content += text
                    await emit("text.delta", {"text": text})
                response = await stream.get_final_message()
        limit_reached = response.stop_reason == "max_tokens"
    elif provider in {"openai", "custom", "azure_openai", "ollama"}:
        from openai import AsyncAzureOpenAI, AsyncOpenAI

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
        async with client:
            stream = await client.chat.completions.create(
                model=options.get("deployment_name", config.model_name),
                messages=[{"role": "system", "content": SYSTEM}, *history],
                max_tokens=max_tokens,
                stream=True,
            )
            finish = None
            async for chunk in stream:
                if not chunk.choices:
                    continue
                choice = chunk.choices[0]
                finish = choice.finish_reason or finish
                if choice.delta.content:
                    content += choice.delta.content
                    await emit("text.delta", {"text": choice.delta.content})
            if finish is None:
                raise ValueError("Provider stream ended before completing the response.")
        limit_reached = finish == "length"
    else:
        raise ValueError(f"{provider} does not support Assistant chat yet. Choose OpenAI-compatible or Anthropic.")
    if limit_reached:
        raise ValueError("Model output limit reached. Start a new chat or increase max_tokens.")
    if not content:
        raise ValueError("Model completed the response without text.")
    session.history = [*history, {"role": "assistant", "content": content}]
