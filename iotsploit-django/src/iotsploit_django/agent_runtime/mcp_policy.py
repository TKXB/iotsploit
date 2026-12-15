"""Shared IoTSploit MCP server configuration and tool-event helpers."""

import json
import os
from urllib.parse import urlparse


MCP_SERVER_NAME = "iotsploit"
DEFAULT_MCP_URL = "http://127.0.0.1:9900/mcp"
QODER_MCP_BRIDGE_TOOLS = frozenset({"mcp_call", "mcp_get", "mcp_list"})
MCP_OFFLINE_ERROR = "IoTSploit MCP server is unreachable. Start iotsploit-mcp and try again."


def mcp_url():
    return os.getenv("IOTSPLOIT_MCP_URL", DEFAULT_MCP_URL).strip() or DEFAULT_MCP_URL


def mcp_http_config(url=None):
    return {"mcpServers": {MCP_SERVER_NAME: {"type": "http", "url": url or mcp_url()}}}


def ensure_loopback_no_proxy(env, url=None):
    target = url or mcp_url()
    host = (urlparse(target).hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        return env
    has_proxy = any(
        env.get(key)
        for key in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    )
    if not has_proxy:
        return env
    existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
    items = [item.strip() for item in existing.split(",") if item.strip()]
    for loopback in ("127.0.0.1", "localhost"):
        if loopback not in items:
            items.append(loopback)
    value = ",".join(items)
    env["NO_PROXY"] = value
    env["no_proxy"] = value
    return env


def strip_mcp_prefix(name):
    text = str(name or "")
    prefix = f"mcp__{MCP_SERVER_NAME}__"
    if text.startswith(prefix):
        return text[len(prefix):]
    alt = f"{MCP_SERVER_NAME}_"
    if text.startswith(alt):
        return text[len(alt):]
    return text


def format_tool_output(content):
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and "text" in item:
                parts.append(str(item["text"]))
            elif hasattr(item, "text"):
                parts.append(str(item.text))
            elif isinstance(item, str):
                parts.append(item)
            else:
                parts.append(json.dumps(item, ensure_ascii=False))
        return "\n".join(parts)
    if isinstance(content, dict):
        return json.dumps(content, ensure_ascii=False)
    return str(content)


def is_tool_error(output, is_error=False):
    if bool(is_error):
        return True
    if not isinstance(output, str):
        return False
    try:
        payload = json.loads(output)
    except (ValueError, TypeError):
        return False
    if isinstance(payload, dict):
        return payload.get("status") == "error" or payload.get("success") is False
    return False
