"""Single-ASGI-process execution owner; no dependency on Channels consumers."""

import asyncio
import os
from pathlib import Path
import socket
import uuid

from . import agents, store
from .mcp_policy import mcp_url
from .providers import api_turn, list_mcp_tool_names, run_quick_action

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

        async def emit(kind, payload):
            if kind in {"turn.done", "turn.cancelled", "turn.error"}:
                self.release(session_id, asyncio.current_task())
            await self.emit(session_id, turn_id, kind, payload)

        async def execute():
            await emit("turn.started", {})
            await emit("user.message", {"text": action or prompt})
            if session.title == "New conversation":
                session.title = (action or prompt)[:120]
            if action:
                output = await run_quick_action(action, mcp_url(), emit, turn_id)
                session.history.append(
                    {"role": "user", "content": f"Direct IoTSploit action {action} returned:\n{output}"}
                )
            elif session.mode == "api":
                session.history.append({"role": "user", "content": prompt})
                config = await store.config(session.config_id)
                session.config_id = config.id
                await api_turn(session, config, emit)
                await store.record_usage(config.id)
            else:
                context = "\n".join(m["content"] for m in session.history[-4:])
                await agents.cli_turn(session, f"{context}\n\n{prompt}" if context else prompt, emit)
                session.history = []

        try:
            await asyncio.wait_for(execute(), 300)
            await store.save_context(session)
            await emit("turn.done", {})
        except asyncio.CancelledError:
            await store.save_context(session)
            await emit("turn.cancelled", {})
        except Exception as exc:
            await store.save_context(session)
            if isinstance(exc, ValueError):
                message = str(exc)
            elif isinstance(exc, asyncio.TimeoutError):
                message = "Turn timed out after 5 minutes."
            elif action:
                message = "Quick action failed. Check the MCP connection."
            else:
                message = "Execution failed. Check provider sign-in and model access."
            await emit("turn.error", {"message": message})
        finally:
            self.release(session_id, asyncio.current_task())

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
