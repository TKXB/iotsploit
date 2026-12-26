"""Thin assistant socket adapter. Execution outlives individual connections."""

import asyncio
import json
import logging
import uuid

from channels.generic.websocket import AsyncJsonWebsocketConsumer
from django.core.exceptions import ObjectDoesNotExist

from iotsploit_django.agent_runtime import store
from iotsploit_django.agent_runtime.agents import MINIMUM
from iotsploit_django.agent_runtime.errors import BACKEND_UNREACHABLE, AssistantError
from iotsploit_django.agent_runtime.runtime import runtime
from iotsploit_django.view_handlers.remote_session_views import execute_remote_action, list_active_sessions

logger = logging.getLogger(__name__)


class AIAssistantConsumer(AsyncJsonWebsocketConsumer):
    async def connect(self):
        value = self.scope["url_route"]["kwargs"]["session_id"]
        try:
            self.client_key = uuid.UUID(value).hex
        except ValueError:
            await self.close(code=4400)
            return
        self.selected = None
        self._remote_tasks = set()
        await self.accept()
        await self.send_json(await runtime.discover())
        await self.send_sessions()
        await self.send_remote_sessions()

    async def disconnect(self, close_code):
        self.unsubscribe()
        for task in tuple(getattr(self, "_remote_tasks", ())):
            task.cancel()

    def _spawn_remote_task(self, coro):
        tasks = getattr(self, "_remote_tasks", None)
        if tasks is None:
            tasks = set()
            self._remote_tasks = tasks
        task = asyncio.create_task(coro)
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return task

    async def _send_safe(self, payload):
        try:
            await self.send_json(payload)
        except (OSError, RuntimeError):
            return False
        return True

    async def _run_remote_list(self, data):
        sid = data.get("sid")
        path = data.get("path", ".")
        request_id = data.get("request_id")
        try:
            result = await asyncio.to_thread(
                execute_remote_action,
                "list",
                {"sid": sid, "path": path, "detail": True},
            )
            if not isinstance(result, dict):
                result = {"status": "error", "error": "transport_error"}
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("remote.list failed (sid=%s path=%s)", sid, path)
            result = {"status": "error", "error": "transport_error"}
        if not await self._send_safe(
            {
                "type": "remote.list.result",
                "request_id": request_id,
                "sid": sid,
                "path": path,
                **result,
            }
        ):
            return
        if result.get("error") in {"invalid_session", "disconnected"}:
            await self._send_safe({"type": "remote.sessions", "sessions": list_active_sessions()})

    async def _run_remote_transfer(self, direction, data):
        sid = data.get("sid")
        remote_path = data.get("remote_path")
        request_id = data.get("request_id")
        payload = {"sid": sid, "remote_path": remote_path}
        if direction == "push":
            payload["file_path"] = data.get("file_path")
            filename = data.get("filename")
            if filename:
                payload["filename"] = filename
        try:
            result = await asyncio.to_thread(execute_remote_action, direction, payload)
            if not isinstance(result, dict):
                result = {"status": "error", "error": "transport_error"}
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("remote.%s failed (sid=%s remote_path=%s)", direction, sid, remote_path)
            result = {"status": "error", "error": "transport_error"}
        if not await self._send_safe(
            {
                "type": "remote.transfer.result",
                "request_id": request_id,
                "sid": sid,
                "direction": direction,
                "remote_path": remote_path,
                **result,
            }
        ):
            return
        await self._send_safe({"type": "remote.sessions", "sessions": list_active_sessions()})

    async def _run_remote_close(self, data):
        sid = data.get("sid")
        try:
            await asyncio.to_thread(execute_remote_action, "close", {"sid": sid})
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("remote.close failed (sid=%s)", sid)
        await self._send_safe({"type": "remote.sessions", "sessions": list_active_sessions()})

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
                self._spawn_remote_task(self._run_remote_list(data))
            elif kind == "remote.pull":
                self._spawn_remote_task(self._run_remote_transfer("pull", data))
            elif kind == "remote.push":
                self._spawn_remote_task(self._run_remote_transfer("push", data))
            elif kind == "remote.close":
                self._spawn_remote_task(self._run_remote_close(data))
            else:
                raise ValueError("Unknown assistant command")
        except (ValueError, TypeError, KeyError, ObjectDoesNotExist) as exc:
            message = "Conversation not found" if isinstance(exc, ObjectDoesNotExist) else str(exc)
            payload = {"type": "error", "message": message, "running": self.selected in runtime.active}
            if isinstance(exc, AssistantError):
                payload["code"] = exc.code
            await self.send_json(payload)
