"""Shared IoTSploit MCP server configuration, encryption, and tool-event helpers."""

import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
import re
from urllib.parse import urlparse

from cryptography.fernet import Fernet
from django.conf import settings


MCP_SERVER_NAME = "iotsploit"
MCP_TRANSPORT_HTTP = "http"
MCP_TRANSPORT_SSE = "sse"
MCP_TRANSPORTS = frozenset({MCP_TRANSPORT_HTTP, MCP_TRANSPORT_SSE})
DEFAULT_MCP_URL = "http://127.0.0.1:9900/mcp"
QODER_MCP_BRIDGE_TOOLS = frozenset({"mcp_call", "mcp_get", "mcp_list"})
MCP_OFFLINE_ERROR = "IoTSploit MCP server is unreachable. Start iotsploit-mcp and try again."
MCP_SERVER_NAME_RE = re.compile(r"^[a-z0-9-]+$")
MAX_SERVER_NAME_LEN = 48
MAX_API_TOOL_NAME_LEN = 64


@dataclass(frozen=True)
class MCPServerSpec:
    name: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    required: bool = False
    transport: str = MCP_TRANSPORT_HTTP


def validate_server_transport(transport):
    if transport is None or transport == "":
        return MCP_TRANSPORT_HTTP
    if not isinstance(transport, str):
        raise ValueError("Transport must be 'http' or 'sse'.")
    cleaned = transport.strip().lower()
    if not cleaned:
        return MCP_TRANSPORT_HTTP
    if cleaned not in MCP_TRANSPORTS:
        raise ValueError("Transport must be 'http' or 'sse'.")
    return cleaned


def mcp_url():
    return os.getenv("IOTSPLOIT_MCP_URL", DEFAULT_MCP_URL).strip() or DEFAULT_MCP_URL


def builtin_mcp_server(url=None):
    return MCPServerSpec(name=MCP_SERVER_NAME, url=url or mcp_url(), headers={}, required=True)


def validate_server_name(name):
    if not isinstance(name, str):
        raise ValueError("Server name must be a string.")
    cleaned = name.strip()
    if not cleaned:
        raise ValueError("Server name is required.")
    if len(cleaned) > MAX_SERVER_NAME_LEN:
        raise ValueError(f"Server name must be at most {MAX_SERVER_NAME_LEN} characters.")
    if cleaned == MCP_SERVER_NAME:
        raise ValueError(f"Server name '{MCP_SERVER_NAME}' is reserved for the built-in server.")
    if not MCP_SERVER_NAME_RE.match(cleaned):
        raise ValueError("Server name may only contain lowercase letters, digits, and hyphens (^[a-z0-9-]+$).")
    return cleaned


def validate_server_url(url):
    if not isinstance(url, str):
        raise ValueError("Server URL must be a string.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Server URL is required.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Server URL must be a valid http:// or https:// URL.")
    return cleaned


def validate_headers(headers):
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ValueError("Headers must be a JSON object of string key-value pairs.")
    cleaned = {}
    for raw_key, raw_value in headers.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            raise ValueError("Header names and values must be strings.")
        key = raw_key.strip()
        value = raw_value.strip()
        if not key:
            raise ValueError("Header name cannot be empty.")
        if any(ch in key or ch in value for ch in ("\r", "\n")):
            raise ValueError("Header names and values cannot contain newline characters.")
        cleaned[key] = value
    return cleaned


def _fernet():
    if hasattr(settings, "AI_MODEL_ENCRYPTION_KEY") and settings.AI_MODEL_ENCRYPTION_KEY:
        raw_key = settings.AI_MODEL_ENCRYPTION_KEY
        key = raw_key.encode() if isinstance(raw_key, str) else raw_key
    else:
        key_material = settings.SECRET_KEY[:32].ljust(32, "0")
        key = base64.urlsafe_b64encode(key_material.encode())
    return Fernet(key)


def encrypt_headers(headers):
    cleaned = validate_headers(headers)
    if not cleaned:
        return ""
    token = _fernet().encrypt(json.dumps(cleaned, sort_keys=True).encode("utf-8"))
    return base64.urlsafe_b64encode(token).decode("ascii")


def decrypt_headers(encrypted):
    if not encrypted:
        return {}
    try:
        token = base64.urlsafe_b64decode(encrypted.encode("ascii"))
        raw = _fernet().decrypt(token).decode("utf-8")
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def mask_secret_value(value):
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= 8:
        return "*" * len(text)
    return text[:4] + "*" * (len(text) - 8) + text[-4:]


def mask_headers(headers):
    if not isinstance(headers, dict):
        return {}
    return {str(key): mask_secret_value(val) for key, val in headers.items()}


def resolve_servers(db_servers=(), *, builtin_url=None):
    """Build the canonical resolved MCP server list: required built-in + enabled DB rows."""
    resolved = [builtin_mcp_server(builtin_url)]
    seen = {MCP_SERVER_NAME}
    for row in db_servers or ():
        if isinstance(row, MCPServerSpec):
            spec = row
        else:
            if not getattr(row, "enabled", True):
                continue
            headers = row.get_headers() if hasattr(row, "get_headers") else {}
            transport = validate_server_transport(getattr(row, "transport", MCP_TRANSPORT_HTTP))
            spec = MCPServerSpec(
                name=str(row.name),
                url=str(row.url),
                headers=dict(headers),
                required=False,
                transport=transport,
            )
        if spec.name in seen:
            continue
        seen.add(spec.name)
        resolved.append(spec)
    return resolved


def serialize_server_snapshot(servers):
    """Serialize resolved servers for AssistantSession storage with encrypted headers."""
    snapshot = []
    for server in servers:
        entry = {
            "name": server.name,
            "url": server.url,
            "transport": validate_server_transport(getattr(server, "transport", MCP_TRANSPORT_HTTP)),
            "required": bool(server.required),
        }
        if server.headers:
            entry["headers_encrypted"] = encrypt_headers(server.headers)
        snapshot.append(entry)
    return snapshot


def deserialize_server_snapshot(raw, *, fallback_url=None):
    """Hydrate AssistantSession.mcp_servers into MCPServerSpec list, guaranteeing built-in iotsploit."""
    if not raw:
        return [builtin_mcp_server(fallback_url)]
    specs = []
    seen = set()
    has_builtin = False
    for item in raw:
        if isinstance(item, MCPServerSpec):
            spec = item
        elif isinstance(item, dict) and item.get("name") and item.get("url"):
            name = str(item["name"])
            if item.get("headers_encrypted"):
                headers = decrypt_headers(item["headers_encrypted"])
            elif isinstance(item.get("headers"), dict):
                headers = {str(k): str(v) for k, v in item["headers"].items()}
            else:
                headers = {}
            is_builtin = name == MCP_SERVER_NAME
            raw_transport = item.get("transport")
            try:
                transport = MCP_TRANSPORT_HTTP if is_builtin else validate_server_transport(raw_transport)
            except ValueError:
                transport = MCP_TRANSPORT_HTTP
            spec = MCPServerSpec(
                name=name,
                url=str(item["url"]),
                headers=headers,
                required=True if is_builtin else bool(item.get("required", False)),
                transport=transport,
            )
        else:
            continue
        if spec.name in seen:
            continue
        seen.add(spec.name)
        if spec.name == MCP_SERVER_NAME:
            has_builtin = True
            spec = MCPServerSpec(
                name=spec.name,
                url=spec.url,
                headers=spec.headers,
                required=True,
                transport=MCP_TRANSPORT_HTTP,
            )
        specs.append(spec)
    if not has_builtin:
        specs.insert(0, builtin_mcp_server(fallback_url))
    return specs


def mcp_http_config(target=None):
    if target is None or isinstance(target, str):
        return {"mcpServers": {MCP_SERVER_NAME: {"type": MCP_TRANSPORT_HTTP, "url": target or mcp_url()}}}
    servers = {}
    for server in target:
        transport = validate_server_transport(getattr(server, "transport", MCP_TRANSPORT_HTTP))
        entry = {"type": transport, "url": server.url}
        if server.headers:
            entry["headers"] = dict(server.headers)
        servers[server.name] = entry
    return {"mcpServers": servers}


def ensure_loopback_no_proxy(env, url=None):
    if url is None:
        targets = [mcp_url()]
    elif isinstance(url, str):
        targets = [url]
    else:
        targets = [item.url if isinstance(item, MCPServerSpec) else str(item) for item in url]
    has_loopback = any((urlparse(target).hostname or "").lower() in {"127.0.0.1", "localhost", "::1"} for target in targets)
    if not has_loopback:
        return env
    has_proxy = any(
        env.get(key)
        for key in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    )
    if not has_proxy:
        return env
    existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
    items = [item.strip() for item in existing.split(",") if item.strip()]
    for loopback in ("127.0.0.1", "localhost", "::1"):
        if loopback not in items:
            items.append(loopback)
    value = ",".join(items)
    env["NO_PROXY"] = value
    env["no_proxy"] = value
    return env


def parse_mcp_tool(raw_name, server_names=None):
    """Split a CLI tool name into (server, tool) against known server names."""
    text = str(raw_name or "")
    allowed = tuple(dict.fromkeys(server_names)) if server_names else (MCP_SERVER_NAME,)
    ordered = sorted((str(name) for name in allowed if name), key=len, reverse=True)
    for server in ordered:
        prefix = f"mcp__{server}__"
        if text.startswith(prefix):
            return server, text[len(prefix):]
    for server in ordered:
        alt = f"{server}_"
        if text.startswith(alt):
            return server, text[len(alt):]
    return MCP_SERVER_NAME, text


def strip_mcp_prefix(name, server_names=None):
    return parse_mcp_tool(name, server_names)[1]


def api_tool_name(server_name, tool_name):
    """Expose built-in tools bare; prefix external tools as '<server>__<tool>' within 64 chars."""
    raw = str(tool_name or "")
    if server_name == MCP_SERVER_NAME:
        return raw
    prefix = f"{server_name}__"
    full = f"{prefix}{raw}"
    if len(full) <= MAX_API_TOOL_NAME_LEN:
        return full
    digest = hashlib.sha256(full.encode("utf-8")).hexdigest()[:6]
    room = max(1, MAX_API_TOOL_NAME_LEN - len(prefix) - 7)
    return f"{prefix}{raw[:room]}_{digest}"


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
