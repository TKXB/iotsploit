"""Loopback-only connection sessions. A single Django worker owns live handles."""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import subprocess
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_variables

logger = logging.getLogger(__name__)
LIMIT = 256 * 1024
IDLE = 900


@dataclass
class Session:
    transport: object
    pending: bool = True
    timer: threading.Timer | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    expires: float = field(default_factory=lambda: time.monotonic() + 60)


_sessions = {}
_guard = threading.Lock()
_login_lock = threading.Lock()


def _expire(sid, session):
    with _guard:
        if _sessions.get(sid) is not session:
            return
        delay = session.expires - time.monotonic()
        if delay <= 0 and not session.lock.locked():
            del _sessions[sid]
        else:
            timer = threading.Timer(max(1, delay), _expire, (sid, session))
            timer.daemon = True
            session.timer = timer
            timer.start()
            return
    session.transport.close()


def _login(body):
    from iotsploit_django.tools.adb_mgr import SessionADB
    from iotsploit_django.tools.ssh_mgr import SessionSSH

    kind = body.pop("transport")
    with _login_lock:
        with _guard:
            if len(_sessions) >= 16:
                return {"error": "session_limit"}
        if kind == "ssh":
            remote = SessionSSH(**body)
        elif kind == "adb":
            remote = SessionADB(**body)
        else:
            raise ValueError
        ticket = secrets.token_urlsafe(32)
        session = Session(remote)
        with _guard:
            _sessions[ticket] = session
        _expire(ticket, session)
        return {"ticket": ticket}


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _read(remote, path):
    data = remote.read(path, LIMIT)
    if len(data) > LIMIT:
        raise OverflowError
    if b"\0" in data:
        raise ValueError
    data.decode("utf-8")
    return data


def _version(remote, path):
    try:
        return _digest(_read(remote, path))
    except FileNotFoundError:
        return None


def _save(remote, path, text, base_sha=None):
    if not isinstance(text, str) or "\0" in text or not path.lower().endswith((".txt", ".json", ".csv", ".md", ".log")):
        raise ValueError
    data = text.encode()
    if len(data) > LIMIT:
        raise OverflowError
    version = _version(remote, path)
    if base_sha is not None and version != base_sha:
        return {"error": "conflict"}
    existing = version is not None
    stage = path.rpartition("/")[0]
    stage = (stage + "/" if stage else "") + "stage_" + secrets.token_hex(16)
    try:
        remote.write(path, data, stage, existing)
        if _read(remote, stage) != data:
            return {"error": "staging_failed"}
        if _version(remote, path) != version:
            return {"error": "conflict"}
        remote.commit(stage, path, existing)
        if _read(remote, path) != data:
            return {"error": "verify_failed"}
        return {"sha256": _digest(data)}
    finally:
        with suppress(Exception):
            remote.discard(stage)


def _act(remote, action, body):
    remote.check()
    if action == "exec":
        cmd = body["cmd"]
        timeout = body.get("timeout", 30)
        if (
            not remote.caps.get("exec")
            or cmd not in remote.commands
            or type(timeout) is not int
            or not 1 <= timeout <= 30
        ):
            raise PermissionError
        stdout, stderr, code = remote.execute(cmd, timeout)
        return {"stdout": stdout, "stderr": stderr, "exit_code": code}
    path = body.get("path", ".")
    if not isinstance(path, str):
        raise ValueError
    if not (action == "list" and path == ".") and (
        len(path) > 1024 or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", p) for p in path.split("/"))
    ):
        raise ValueError
    if action == "list":
        return {"entries": remote.list(path)}
    if action == "read":
        data = _read(remote, path)
        return {"text": data.decode(), "sha256": _digest(data)}
    if action == "write":
        return _save(remote, path, body["text"], body.get("base_sha"))
    raise ValueError


def _dispatch(action, body):
    if action == "login":
        return _login(body)
    if action not in {"open", "close", "read", "write", "list", "exec"}:
        raise ValueError
    sid = body["ticket" if action == "open" else "sid"]
    with _guard:
        session = _sessions.get(sid)
        if not session or session.pending != (action == "open") or session.expires <= time.monotonic():
            return {"error": "invalid_session"}
        if not session.lock.acquire(False):
            return {"error": "busy"}
        if action == "open":
            session.timer.cancel()
            del _sessions[sid]
            sid = secrets.token_urlsafe(32)
            _sessions[sid] = session
            session.pending = False
    remote = session.transport
    close = action == "close"
    try:
        if close:
            return {"closed": True}
        if action == "open":
            _expire(sid, session)
            return {
                "session_id": sid,
                "caps": remote.caps,
                "commands": sorted(remote.commands) if remote.caps.get("exec") else [],
            }
        return _act(remote, action, body)
    except (ValueError, TypeError, KeyError, OverflowError, PermissionError, FileNotFoundError):
        raise
    except Exception:
        close = True
        raise
    finally:
        with _guard:
            if close:
                if session.timer:
                    session.timer.cancel()
                _sessions.pop(sid, None)
            else:
                session.expires = time.monotonic() + IDLE
            session.lock.release()
        if close:
            remote.close()


@csrf_exempt
@sensitive_variables()
def remote_session(request, action):
    secret = os.environ.get("IOTSPLOIT_REMOTE_TOKEN", "")
    if (
        len(secret) < 32
        or request.method != "POST"
        or request.content_type != "application/json"
        or request.META.get("REMOTE_ADDR") not in {"127.0.0.1", "::1"}
        or request.headers.get("Origin")
        or request.headers.get("X-Forwarded-For")
        or not hmac.compare_digest(request.headers.get("Authorization", "").encode(), ("Bearer " + secret).encode())
    ):
        return JsonResponse({"error": "forbidden"}, status=403)
    try:
        body = json.loads(request.body)
        if not isinstance(body, dict):
            raise ValueError
        result = _dispatch(action, body)
    except (TypeError, KeyError, ValueError):
        result = {"error": "invalid_input"}
    except (TimeoutError, subprocess.TimeoutExpired):
        result = {"error": "timeout"}
    except FileNotFoundError:
        result = {"error": "missing"}
    except PermissionError:
        result = {"error": "denied"}
    except OverflowError:
        result = {"error": "size_limit"}
    except ConnectionError:
        result = {"error": "disconnected"}
    except Exception:
        # Never pass library exceptions (which can include input) to logs or MCP.
        result = {"error": "login_failed" if action == "login" else "transport_error"}
    logger.info("Remote operation %s outcome=%s", action, result.get("error", "ok"))
    return JsonResponse(
        {"status": "error" if "error" in result else "ok", **result}, headers={"Cache-Control": "no-store"}
    )
