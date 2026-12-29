"""Thin assistant socket adapter. Execution outlives individual connections."""

import asyncio
import uuid
import json

from channels.generic.websocket import AsyncJsonWebsocketConsumer
from django.core.exceptions import ObjectDoesNotExist

from iotsploit_django.agent_runtime import store
from iotsploit_django.agent_runtime.agents import MINIMUM
from iotsploit_django.agent_runtime.errors import BACKEND_UNREACHABLE, AssistantError
from iotsploit_django.agent_runtime.runtime import runtime
from iotsploit_django.view_handlers.remote_session_views import (
    add_sessions_listener,
    execute_remote_action,
    list_active_sessions,
    remove_sessions_listener,
)


class AIAssistantConsumer(AsyncJsonWebsocketConsumer):
    async def connect(self):
        value = self.scope["url_route"]["kwargs"]["session_id"]
        try:
            self.client_key = uuid.UUID(value).hex
        except ValueError:
            await self.close(code=4400)
            return
        self.selected = None
        self._loop = asyncio.get_running_loop()
        self._remote_sessions_cb = self._schedule_remote_sessions
        add_sessions_listener(self._remote_sessions_cb)
        await self.accept()
        await self.send_json(await runtime.discover())
        await self.send_sessions()
        await self.send_remote_sessions()

    async def disconnect(self, close_code):
        cb = getattr(self, "_remote_sessions_cb", None)
        if cb is not None:
            remove_sessions_listener(cb)
            self._remote_sessions_cb = None
        self.unsubscribe()

    def _schedule_remote_sessions(self, snapshot):
        loop = getattr(self, "_loop", None)
        if loop is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(
                lambda: asyncio.create_task(self._push_remote_sessions(snapshot))
            )
        except RuntimeError:
            pass

    async def _push_remote_sessions(self, snapshot):
        try:
            await self.send_json({"type": "remote.sessions", "sessions": snapshot})
        except Exception:
            cb = getattr(self, "_remote_sessions_cb", None)
            if cb is not None:
                remove_sessions_listener(cb)
                self._remote_sessions_cb = None

    def unsubscribe(self):
        if getattr(self, "selected", None):
            runtime.listeners.get(self.selected, set()).discard(self._on_runtime_event)

    async def send_sessions(self):
        await self.send_json({"type": "sessions", "sessions": await store.sessions(self.client_key)})

    async def send_remote_sessions(self):
        await self.send_json({"type": "remote.sessions", "sessions": list_active_sessions()})

    async def _on_runtime_event(self, event):
        await self.send_json(event)
        kind = event.get("type")
        if kind == "turn.done" or (
            kind in {"tool.result", "tool.error"}
            and event.get("name") in {"remote_login", "remote_open", "remote_close", "remote_pull", "remote_push"}
        ):
            await self.send_remote_sessions()

    async def select(self, session_id, after=0):
        session = await store.load(self.client_key, session_id)
        self.unsubscribe()
        self.selected = str(session.id)
        runtime.listeners.setdefault(self.selected, set()).add(self._on_runtime_event)
        last = await store.last_event(session.id)
        if (
            last
            and self.selected not in runtime.active
            and last["type"] not in {"turn.done", "turn.error", "turn.cancelled"}
        ):
            await runtime.emit(
                session.id,
                last["turn_id"],
                "turn.error",
                {
                    "code": BACKEND_UNREACHABLE,
                    "message": "The server stopped during this turn. It was not rerun. Send a new message to continue.",
                },
            )
        events = await store.events(session.id, after)
        await self.send_json(
            {
                "type": "session.loaded",
                "session": store.summary(session),
                "events": events,
                "running": self.selected in runtime.active,
            }
        )
        return session

    async def receive(self, text_data=None, bytes_data=None, **kwargs):
        try:
            data = json.loads(text_data)
        except (ValueError, TypeError, RecursionError):
            await self.send_json({"type": "error", "message": "Invalid JSON assistant command"})
            return
        await self.receive_json(data)

    async def receive_json(self, data, **kwargs):
        try:
            if not isinstance(data, dict):
                raise ValueError("Expected an assistant command object")
            kind = data.get("type")
            if kind == "discovery.refresh":
                manual = data.get("manual")
                if manual is not None and (
                    not isinstance(manual, dict)
                    or not isinstance(manual.get("engine"), str)
                    or manual["engine"] not in MINIMUM
                    or not isinstance(manual.get("path"), str)
                ):
                    raise ValueError("Specify an agent engine and executable path")
                await self.send_json(await runtime.discover(manual, refresh=True))
            elif kind == "session.list":
                await self.send_sessions()
            elif kind == "session.create":
                session = await runtime.create(self.client_key, data)
                await self.send_sessions()
                await self.select(session["id"])
            elif kind == "session.load":
                await self.select(data["session_id"], max(0, int(data.get("after", 0))))
            elif kind == "session.delete":
                session = await store.load(self.client_key, data["session_id"])
                await runtime.delete(session)
                if self.selected == str(session.id):
                    self.selected = None
                await self.send_sessions()
            elif kind in {"turn.send", "quick_action.run", "turn.cancel"}:
                session = await store.load(self.client_key, data["session_id"])
                if kind == "turn.cancel":
                    await runtime.cancel(session.id)
                else:
                    await runtime.start(session, data)
            elif kind == "remote.sessions":
                await self.send_remote_sessions()
            elif kind == "remote.list":
                sid = data.get("sid")
                path = data.get("path", ".")
                request_id = data.get("request_id")
                result = await asyncio.to_thread(
                    execute_remote_action,
                    "list",
                    {"sid": sid, "path": path, "detail": True},
                )
                await self.send_json(
                    {
                        "type": "remote.list.result",
                        "request_id": request_id,
                        "sid": sid,
                        "path": path,
                        **result,
                    }
                )
                if result.get("error") in {"invalid_session", "disconnected"}:
                    await self.send_remote_sessions()
            elif kind == "remote.pull":
                sid = data.get("sid")
                remote_path = data.get("remote_path")
                request_id = data.get("request_id")
                result = await asyncio.to_thread(
                    execute_remote_action,
                    "pull",
                    {"sid": sid, "remote_path": remote_path},
                )
                await self.send_json(
                    {
                        "type": "remote.transfer.result",
                        "request_id": request_id,
                        "sid": sid,
                        "direction": "pull",
                        "remote_path": remote_path,
                        **result,
                    }
                )
                await self.send_remote_sessions()
            elif kind == "remote.push":
                sid = data.get("sid")
                remote_path = data.get("remote_path")
                file_path = data.get("file_path")
                filename = data.get("filename")
                request_id = data.get("request_id")
                payload = {"sid": sid, "remote_path": remote_path, "file_path": file_path}
                if filename:
                    payload["filename"] = filename
                result = await asyncio.to_thread(execute_remote_action, "push", payload)
                await self.send_json(
                    {
                        "type": "remote.transfer.result",
                        "request_id": request_id,
                        "sid": sid,
                        "direction": "push",
                        "remote_path": remote_path,
                        **result,
                    }
                )
                await self.send_remote_sessions()
            elif kind == "remote.close":
                sid = data.get("sid")
                request_id = data.get("request_id")
                result = await asyncio.to_thread(execute_remote_action, "close", {"sid": sid})
                if request_id is not None:
                    await self.send_json(
                        {
                            "type": "remote.close.result",
                            "request_id": request_id,
                            "sid": sid,
                            **result,
                        }
                    )
                await self.send_remote_sessions()
            else:
                raise ValueError("Unknown assistant command")
        except (ValueError, TypeError, KeyError, ObjectDoesNotExist) as exc:
            message = "Conversation not found" if isinstance(exc, ObjectDoesNotExist) else str(exc)
            payload = {"type": "error", "message": message, "running": self.selected in runtime.active}
            if isinstance(exc, AssistantError):
                payload["code"] = exc.code
            await self.send_json(payload)
