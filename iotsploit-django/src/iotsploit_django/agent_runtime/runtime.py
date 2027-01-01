"""Single-ASGI-process execution owner; no dependency on Channels consumers."""

import asyncio
import json
import logging
import math
import os
from pathlib import Path
import socket
import uuid

from . import agents, store
from .errors import (
    AGENT_PROTOCOL_ERROR,
    BACKEND_TIMEOUT,
    PLUGIN_FAILED,
    AssistantError,
)
from .mcp_policy import mcp_url
from .providers import api_turn, list_mcp_tool_names, run_quick_action
from .proxy_policy import proxy_discovery_summary

logger = logging.getLogger(__name__)

DEFAULT_IDLE_TIMEOUT_S = 300.0
IDLE_TIMEOUT_ENV_VAR = "IOTSPLOIT_ASSISTANT_IDLE_TIMEOUT_S"


def idle_timeout_seconds():
    """Return sliding turn-inactivity timeout in seconds, or None when disabled."""
    raw = os.getenv(IDLE_TIMEOUT_ENV_VAR)
    if raw is None or not raw.strip():
        return DEFAULT_IDLE_TIMEOUT_S
    try:
        value = float(raw.strip())
    except ValueError:
        logger.warning(
            "Invalid %s=%r; falling back to default %.0fs",
            IDLE_TIMEOUT_ENV_VAR,
            raw,
            DEFAULT_IDLE_TIMEOUT_S,
        )
        return DEFAULT_IDLE_TIMEOUT_S
    if math.isnan(value) or math.isinf(value):
        logger.warning(
            "Non-finite %s=%r; falling back to default %.0fs",
            IDLE_TIMEOUT_ENV_VAR,
            raw,
            DEFAULT_IDLE_TIMEOUT_S,
        )
        return DEFAULT_IDLE_TIMEOUT_S
    return value if value > 0 else None


def _format_idle_duration(seconds):
    if seconds >= 60 and seconds % 60 == 0:
        minutes = int(seconds // 60)
        return "1 minute" if minutes == 1 else f"{minutes} minutes"
    if seconds == int(seconds):
        secs = int(seconds)
        return "1 second" if secs == 1 else f"{secs} seconds"
    return f"{seconds:g} seconds"


class _TurnIdleTimeoutError(asyncio.TimeoutError):
    """Raised when a turn produces no activity for the configured idle window."""

    def __init__(self, timeout_s):
        super().__init__(f"Turn timed out after {_format_idle_duration(timeout_s)} without activity.")
        self.timeout_s = timeout_s


async def _run_with_idle_timeout(coro, *, idle_timeout_s, get_last_activity):
    if idle_timeout_s is None or idle_timeout_s <= 0:
        return await coro
    loop = asyncio.get_running_loop()
    exec_task = asyncio.create_task(coro)

    async def _watch():
        while True:
            remaining = idle_timeout_s - (loop.time() - get_last_activity())
            if remaining <= 0:
                return
            await asyncio.sleep(remaining)

    watch_task = asyncio.create_task(_watch())
    try:
        done, _ = await asyncio.wait(
            {exec_task, watch_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if exec_task in done:
            return exec_task.result()
        exec_task.cancel()
        await asyncio.gather(exec_task, return_exceptions=True)
        raise _TurnIdleTimeoutError(idle_timeout_s)
    except asyncio.CancelledError:
        exec_task.cancel()
        await asyncio.gather(exec_task, return_exceptions=True)
        raise
    finally:
        watch_task.cancel()
        await asyncio.gather(watch_task, return_exceptions=True)

QUICK_ACTIONS = (
    {
        "id": "list_devices",
        "label": "List devices",
        "hint": "Registered devices",
        "icon": "devices",
        "confirm": False,
    },
    {
        "id": "get_current_target",
        "label": "Current target",
        "hint": "Selected target",
        "icon": "target",
        "confirm": False,
    },
    {
        "id": "list_plugins",
        "label": "List plugins",
        "hint": "Exploits and tools",
        "icon": "plugins",
        "confirm": False,
    },
    {
        "id": "system_health",
        "label": "System health",
        "hint": "Runtime status",
        "icon": "health",
        "confirm": False,
    },
    {
        "id": "scan_devices",
        "label": "Scan devices",
        "hint": "Active probe",
        "icon": "radar",
        "confirm": True,
        "confirm_title": "Scan devices?",
        "confirm_message": "This actively probes devices on the runtime host.",
        "confirm_label": "Scan",
    },
)
_QUICK_ACTIONS_BY_ID = {item["id"]: item for item in QUICK_ACTIONS}


def _format_quick_action_response(action, output):
    """Turn a quick-action tool output into a readable Markdown reply bubble."""
    text = (output or "").strip()
    if not text:
        return f"`{action}` completed with no output."
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return text
    if not isinstance(data, dict):
        return f"```json\n{json.dumps(data, indent=2, ensure_ascii=False)}\n```"
    if data.get("status") == "error" or data.get("success") is False:
        err = data.get("error")
        if isinstance(err, dict):
            code = err.get("code")
            message = err.get("message") or data.get("message") or text
            if code:
                return f"**{action} failed (`{code}`):** {message}"
            return f"**{action} failed:** {message}"
        message = data.get("message") or err or text
        return f"**{action} failed:** {message}"

    if action == "system_health" and isinstance(data.get("health_report"), dict):
        report = data["health_report"]
        summary = report.get("summary") or {}
        tools = report.get("tools") or {}
        lines = [
            f"**System health:** `{report.get('system_health', 'unknown')}` "
            f"(can operate: `{report.get('can_operate', False)}`)",
        ]
        if summary:
            lines.append(
                f"- Tools: **{summary.get('available_tools', 0)} / {summary.get('total_tools', 0)}** available "
                f"({summary.get('missing_tools', 0)} missing, {summary.get('required_missing', 0)} required missing)"
            )
        missing = tools.get("missing") or []
        if missing:
            lines.append(f"- Missing: {', '.join(f'`{m}`' for m in missing[:10])}")
        return "\n".join(lines)

    if action in {"list_devices", "scan_devices"} and isinstance(data.get("devices"), list):
        devices = data["devices"]
        title = "Device scan" if action == "scan_devices" else "Devices"
        if not devices:
            return f"**{title}:** No devices found."
        lines = [f"**{title} ({len(devices)}):**"]
        for dev in devices[:20]:
            if isinstance(dev, dict):
                name = dev.get("name") or dev.get("device_id") or "Unknown"
                dev_id = dev.get("device_id") or ""
                dev_type = dev.get("device_type") or ""
                driver = dev.get("driver") or ""
                meta = " · ".join(part for part in (dev_type, driver) if part)
                id_part = f" (`{dev_id}`)" if dev_id and dev_id != name else ""
                lines.append(f"- **{name}**{id_part}{f' — {meta}' if meta else ''}")
            else:
                lines.append(f"- {dev}")
        if len(devices) > 20:
            lines.append(f"- *…and {len(devices) - 20} more (expand `{action}` above for full output).*")
        return "\n".join(lines)

    if action == "get_current_target":
        target = data.get("target")
        if not isinstance(target, dict) or not target:
            return "**Current target:** None selected."
        name = target.get("name") or target.get("target_id") or "Unnamed"
        tid = target.get("target_id") or ""
        parts = [
            f"type: `{target['type']}`" if target.get("type") else "",
            f"status: `{target['status']}`" if target.get("status") else "",
            f"IP: `{target['ip_address']}`" if target.get("ip_address") else "",
        ]
        detail = ", ".join(p for p in parts if p)
        id_part = f" (`{tid}`)" if tid and tid != name else ""
        return f"**Current target:** **{name}**{id_part}{f' — {detail}' if detail else ''}"

    if action == "list_plugins" and isinstance(data.get("plugins"), list):
        plugins = data["plugins"]
        if not plugins:
            return "**Plugins:** No plugins loaded."
        lines = [f"**Plugins ({len(plugins)}):**"]
        for plugin in plugins[:25]:
            if isinstance(plugin, dict):
                name = plugin.get("name") or "Unknown"
                desc = (plugin.get("description") or "").strip().splitlines()[0] if plugin.get("description") else ""
                lines.append(f"- `{name}`{f' — {desc}' if desc else ''}")
            else:
                lines.append(f"- `{plugin}`")
        if len(plugins) > 25:
            lines.append(f"- *…and {len(plugins) - 25} more (expand `list_plugins` above for full output).*")
        return "\n".join(lines)

    return f"```json\n{json.dumps(data, indent=2, ensure_ascii=False)}\n```"


class AssistantRuntime:
    def __init__(self):
        self.active = {}
        self.listeners = {}
        self.discovery = []

    @property
    def local_enabled(self):
        return not (Path("/.dockerenv").exists() or os.getenv("IOTSPLOIT_ASSISTANT_LOCAL_AGENTS", "1") == "0")

    async def discover(self, manual=None, *, refresh=False):
        if not self.discovery or refresh:
            self.discovery = await agents.discover(manual) if self.local_enabled else []
        available_tools = await list_mcp_tool_names(mcp_url())
        quick_actions = [
            dict(item)
            for item in QUICK_ACTIONS
            if available_tools is None or item["id"] in available_tools
        ]
        return {
            "type": "discovery",
            "host": socket.gethostname(),
            "local_enabled": self.local_enabled,
            "agents": self.discovery,
            "configs": await store.configs(),
            "quick_actions": quick_actions,
            "proxy": proxy_discovery_summary(await store.proxy_settings()),
        }

    async def create(self, client_key, data):
        mode = data.get("mode", "api")
        if mode not in {"api", "local"}:
            raise ValueError("Unknown assistant mode")
        fields = {"mode": mode}
        if mode == "local":
            if not self.local_enabled:
                raise ValueError("Local agents are unavailable in Docker. Use API mode.")
            candidate = next(
                (
                    a
                    for a in self.discovery
                    if a["path"] == data.get("binary_path")
                    and a["engine"] == data.get("engine")
                    and a["state"] == "ready"
                ),
                None,
            )
            if candidate is None:
                raise ValueError("Select a detected, supported agent. Refresh detection if it moved.")
            fields.update(engine=candidate["engine"], binary_path=candidate["path"])
        else:
            config = await store.config(data.get("config_id"), required=bool(data.get("config_id")))
            if config:
                if data.get("config_id") and config.provider not in {
                    "openai",
                    "custom",
                    "azure_openai",
                    "ollama",
                    "anthropic",
                }:
                    raise ValueError("This provider does not support Assistant chat yet.")
                fields["config_id"] = config.id
        return await store.create(client_key, **fields)

    async def emit(self, session_id, turn_id, kind, payload):
        event = await store.append(session_id, turn_id, kind, payload)
        for listener in tuple(self.listeners.get(str(session_id), set())):
            try:
                await listener(event)
            except (OSError, RuntimeError):
                self.listeners.get(str(session_id), set()).discard(listener)

    async def start(self, session, data):
        session_id = str(session.id)
        turn_id = str(uuid.UUID(str(data["turn_id"])))
        if await store.has_turn(session.id, turn_id):
            return
        if session_id in self.active:
            raise ValueError("A turn is already running in this conversation.")
        action = data.get("action") if data["type"] == "quick_action.run" else None
        text = data.get("text", "")
        if not isinstance(text, str):
            raise ValueError("Message text must be a string")
        prompt = text.strip()
        if data["type"] == "quick_action.run":
            spec = _QUICK_ACTIONS_BY_ID.get(action)
            if spec is None:
                raise ValueError("Unknown quick action")
            if spec.get("confirm") and data.get("confirmed") is not True:
                raise ValueError("Confirm device scanning before running it.")
        elif not prompt or len(prompt) > 32000:
            raise ValueError("Enter a message of 1–32000 characters.")
        task = asyncio.create_task(self._run(session, turn_id, prompt, action), name=turn_id)
        self.active[session_id] = task

    async def _run(self, session, turn_id, prompt, action):
        session_id = str(session.id)
        loop = asyncio.get_running_loop()
        run_task = asyncio.current_task()
        last_activity = loop.time()

        def touch():
            nonlocal last_activity
            last_activity = loop.time()

        async def emit(kind, payload):
            touch()
            if kind in {"turn.done", "turn.cancelled", "turn.error"}:
                self.release(session_id, run_task)
            await self.emit(session_id, turn_id, kind, payload)

        emit.touch = touch

        async def execute():
            await emit("turn.started", {})
            await emit("user.message", {"text": action or prompt})
            if session.title == "New conversation":
                session.title = (action or prompt)[:120]
            if action:
                output = await run_quick_action(action, mcp_url(), emit, turn_id)
                await emit("text.delta", {"text": _format_quick_action_response(action, output)})
                session.history.append(
                    {"role": "user", "content": f"Direct IoTSploit action {action} returned:\n{output}"}
                )
            elif session.mode == "api":
                session.history.append({"role": "user", "content": prompt})
                config = await store.config(session.config_id)
                session.config_id = config.id
                proxy = await store.proxy_settings()
                if proxy.enabled and proxy.has_proxy:
                    await api_turn(session, config, emit, proxy=proxy)
                else:
                    await api_turn(session, config, emit)
                await store.record_usage(config.id)
            else:
                context = "\n".join(m["content"] for m in session.history[-4:])
                proxy = await store.proxy_settings()
                prompt_text = f"{context}\n\n{prompt}" if context else prompt
                if proxy.enabled and proxy.has_proxy:
                    await agents.cli_turn(session, prompt_text, emit, proxy=proxy)
                else:
                    await agents.cli_turn(session, prompt_text, emit)
                session.history = []

        try:
            await _run_with_idle_timeout(
                execute(),
                idle_timeout_s=idle_timeout_seconds(),
                get_last_activity=lambda: last_activity,
            )
            await store.save_context(session)
            await emit("turn.done", {})
        except asyncio.CancelledError:
            await store.save_context(session)
            await emit("turn.cancelled", {})
        except Exception as exc:
            await store.save_context(session)
            if isinstance(exc, AssistantError):
                logger.exception(
                    "Assistant turn failed with %s (session=%s turn=%s)",
                    exc.code,
                    session_id,
                    turn_id,
                )
                code, message = exc.code, exc.message
            elif isinstance(exc, ValueError):
                logger.exception(
                    "Assistant turn failed with ValueError (session=%s turn=%s)",
                    session_id,
                    turn_id,
                )
                code = PLUGIN_FAILED if action else AGENT_PROTOCOL_ERROR
                message = str(exc)
            elif isinstance(exc, _TurnIdleTimeoutError):
                logger.exception(
                    "Assistant turn timed out due to inactivity after %.2fs (session=%s turn=%s)",
                    exc.timeout_s,
                    session_id,
                    turn_id,
                )
                code = BACKEND_TIMEOUT
                message = f"Turn timed out after {_format_idle_duration(exc.timeout_s)} without activity."
            elif isinstance(exc, asyncio.TimeoutError):
                logger.exception("Assistant turn timed out (session=%s turn=%s)", session_id, turn_id)
                code = BACKEND_TIMEOUT
                detail = str(exc).strip()
                message = f"Turn timed out: {detail}" if detail else "Turn timed out."
            elif action:
                logger.exception(
                    "Assistant quick action failed (session=%s turn=%s action=%s)",
                    session_id,
                    turn_id,
                    action,
                )
                code = PLUGIN_FAILED
                detail = str(exc).strip()
                message = (
                    f"Quick action `{action}` failed ({type(exc).__name__}): {detail}"
                    if detail
                    else f"Quick action `{action}` failed ({type(exc).__name__})."
                )
            else:
                logger.exception("Assistant turn failed (session=%s turn=%s)", session_id, turn_id)
                code = AGENT_PROTOCOL_ERROR
                detail = str(exc).strip()
                message = (
                    f"Runtime error ({type(exc).__name__}): {detail}"
                    if detail
                    else f"Runtime error ({type(exc).__name__})."
                )
            await emit("turn.error", {"code": code, "message": message})
        finally:
            self.release(session_id, run_task)

    def release(self, session_id, task):
        if self.active.get(str(session_id)) is task:
            self.active.pop(str(session_id), None)

    async def cancel(self, session_id):
        task = self.active.get(str(session_id))
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self.release(session_id, task)
            if task.cancelled():
                await self.emit(session_id, task.get_name(), "turn.cancelled", {})

    async def delete(self, session):
        session_id = str(session.id)
        await self.cancel(session_id)
        self.listeners.pop(session_id, None)
        await store.delete(session)

    async def close(self):
        tasks = tuple(self.active.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


runtime = AssistantRuntime()
