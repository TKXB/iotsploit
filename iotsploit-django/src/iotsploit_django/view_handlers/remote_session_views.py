"""Loopback-only connection sessions. A single Django worker owns live handles."""

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_variables

logger = logging.getLogger(__name__)
LIMIT = 256 * 1024
DEFAULT_TRANSFER_LIMIT = 50 * 1024 * 1024
IDLE = 900
_FORBIDDEN_TRANSFER_CHARS = set(';|&$`<>\'"\\\0\r\n')


def _transfer_limit():
    raw = os.environ.get("IOTSPLOIT_REMOTE_TRANSFER_MAX_BYTES", "")
    try:
        val = int(raw)
        if val > 0:
            return val
    except ValueError:
        pass
    return DEFAULT_TRANSFER_LIMIT


@dataclass
class Session:
    transport: object
    pending: bool = True
    timer: threading.Timer | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    expires: float = field(default_factory=lambda: time.monotonic() + 60)
    transport_type: str = ""
    target_label: str = ""
    endpoint_key: tuple[str, int] | None = None
    created_at: float = field(default_factory=time.time)


_sessions = {}
_reserved_endpoints = {}
_guard = threading.Lock()
_inflight_logins = 0
_session_listeners = set()


def _release_endpoint_locked(endpoint_key, owner):
    if endpoint_key is not None and _reserved_endpoints.get(endpoint_key) is owner:
        del _reserved_endpoints[endpoint_key]


def _has_cap(remote, cap, fallback="files"):
    caps = getattr(remote, "caps", None)
    if not isinstance(caps, dict):
        return bool(caps)
    if cap in caps:
        return bool(caps.get(cap))
    return bool(caps.get(fallback))


def add_sessions_listener(callback):
    with _guard:
        _session_listeners.add(callback)


def remove_sessions_listener(callback):
    with _guard:
        _session_listeners.discard(callback)


def _notify_sessions_changed():
    with _guard:
        listeners = tuple(_session_listeners)
    if not listeners:
        return
    snapshot = list_active_sessions()
    for callback in listeners:
        with suppress(Exception):
            callback(snapshot)


def close_all_sessions():
    """Close and clear every live remote session (used on server shutdown)."""
    with _guard:
        entries = list(_sessions.values())
        _sessions.clear()
        _reserved_endpoints.clear()
        for session in entries:
            if session.timer:
                session.timer.cancel()
    for session in entries:
        with suppress(Exception):
            session.transport.close()
    if entries:
        _notify_sessions_changed()


def _expire(sid, session):
    was_active = False
    with _guard:
        if _sessions.get(sid) is not session:
            return
        delay = session.expires - time.monotonic()
        if delay <= 0 and not session.lock.locked():
            del _sessions[sid]
            _release_endpoint_locked(session.endpoint_key, session)
            was_active = not session.pending
        else:
            timer = threading.Timer(max(1, delay), _expire, (sid, session))
            timer.daemon = True
            session.timer = timer
            timer.start()
            return
    with suppress(Exception):
        session.transport.close()
    if was_active:
        _notify_sessions_changed()


def _login(body):
    global _inflight_logins
    from iotsploit_django.tools.adb_mgr import SessionADB
    from iotsploit_django.tools.iotsploit_usb_mgr import (
        RemoteBusyError,
        SessionIotsploitUsb,
        resolve_iotsploit_usb_endpoint,
    )
    from iotsploit_django.tools.ssh_mgr import SessionSSH

    kind = body.pop("transport")
    endpoint_key = None
    reservation = object()
    if kind == "iotsploit-usb":
        extra_keys = set(body.keys()) - {"host", "port"}
        if extra_keys or "host" not in body:
            raise ValueError
        resolved_ip, resolved_port, _, _ = resolve_iotsploit_usb_endpoint(
            body["host"], body.get("port")
        )
        endpoint_key = (resolved_ip, resolved_port)

    with _guard:
        if len(_sessions) + _inflight_logins >= 16:
            return {"error": "session_limit"}
        if endpoint_key is not None:
            if endpoint_key in _reserved_endpoints:
                return {"error": "busy"}
            _reserved_endpoints[endpoint_key] = reservation
        _inflight_logins += 1
    committed = False
    try:
        if kind == "ssh":
            remote = SessionSSH(**body)
        elif kind == "adb":
            remote = SessionADB(**body)
        elif kind == "iotsploit-usb":
            remote = SessionIotsploitUsb(
                host=body["host"],
                port=body.get("port"),
                resolved_ip=endpoint_key[0],
            )
        else:
            raise ValueError
        ticket = secrets.token_urlsafe(32)
        session = Session(
            remote,
            transport_type=kind,
            target_label=getattr(remote, "target_label", ""),
            endpoint_key=endpoint_key,
        )
        with _guard:
            _sessions[ticket] = session
            if endpoint_key is not None:
                _reserved_endpoints[endpoint_key] = session
        committed = True
    except RemoteBusyError:
        return {"error": "busy"}
    finally:
        with _guard:
            if not committed:
                _release_endpoint_locked(endpoint_key, reservation)
            _inflight_logins = max(0, _inflight_logins - 1)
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
    raw_prefix = getattr(remote, "stage_prefix", "stage_")
    raw_hex_bytes = getattr(remote, "stage_hex_bytes", 16)
    stage_prefix = raw_prefix if isinstance(raw_prefix, str) and raw_prefix else "stage_"
    stage_hex_bytes = raw_hex_bytes if type(raw_hex_bytes) is int and 4 <= raw_hex_bytes <= 16 else 16
    stage = path.rpartition("/")[0]
    stage = (stage + "/" if stage else "") + stage_prefix + secrets.token_hex(stage_hex_bytes)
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


def _validate_transfer_path(path, *, allow_dot=False):
    if not isinstance(path, str) or not path or len(path) > 1024:
        raise ValueError
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in _FORBIDDEN_TRANSFER_CHARS for ch in path):
        raise ValueError
    if allow_dot and path in {".", "/"}:
        return path
    if "//" in path or path.endswith("/"):
        raise ValueError
    parts = path[1:].split("/") if path.startswith("/") else path.split("/")
    if not parts or any(not part or part in {".", ".."} or len(part) > 255 for part in parts):
        raise ValueError
    return path


def list_active_sessions():
    now = time.monotonic()
    result = []
    with _guard:
        for sid, session in list(_sessions.items()):
            if session.pending or session.expires <= now:
                continue
            remote = session.transport
            entry = {
                "sid": sid,
                "transport": session.transport_type or ("adb" if hasattr(remote, "serial") else "ssh"),
                "target": session.target_label or getattr(remote, "target_label", ""),
                "default_dir": getattr(remote, "default_dir", "."),
                "caps": dict(getattr(remote, "caps", {})),
                "expires_in_s": max(0, int(session.expires - now)),
                "created_at": session.created_at,
                "busy": session.lock.locked(),
            }
            idn = getattr(remote, "idn", "")
            if isinstance(idn, str) and idn:
                entry["idn"] = idn
            result.append(entry)
    return result


def _pull(session, remote, body):
    from .file_views import file_manager

    if not _has_cap(remote, "pull"):
        raise PermissionError
    remote_path = _validate_transfer_path(body["remote_path"])
    local_path_raw = body.get("local_path")
    local_dest = None
    if local_path_raw is not None:
        if not isinstance(local_path_raw, str) or not local_path_raw.strip() or "\0" in local_path_raw:
            raise ValueError
        local_dest = Path(local_path_raw).expanduser().resolve()
        if not local_dest.parent.is_dir():
            raise FileNotFoundError
    limit = _transfer_limit()
    filename = os.path.basename(remote_path)
    fd, tmp_path = tempfile.mkstemp(prefix="iotsploit_pull_")
    os.close(fd)
    try:
        size_bytes, sha256 = remote.pull(remote_path, tmp_path, limit)
        with open(tmp_path, "rb") as fh:
            data = fh.read()
        saved = file_manager.save_file(
            file_data=data,
            category="remote_transfers",
            original_filename=filename,
        )
        if not saved.get("success"):
            raise OSError("Failed to persist pulled file")
        host_path = saved["full_path"]
        if local_dest is not None:
            shutil.copyfile(tmp_path, local_dest)
            host_path = str(local_dest)
        return {
            "direction": "pull",
            "transport": session.transport_type or ("adb" if hasattr(remote, "serial") else "ssh"),
            "target": session.target_label or getattr(remote, "target_label", ""),
            "remote_path": remote_path,
            "filename": filename,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "host_path": host_path,
            "file_path": saved["path"],
            "download_url": f"/api/download_file/{saved['path']}",
        }
    finally:
        with suppress(OSError):
            os.unlink(tmp_path)


def _push(session, remote, body):
    from .file_views import file_manager

    if not _has_cap(remote, "push"):
        raise PermissionError
    remote_path = _validate_transfer_path(body["remote_path"])
    file_path = body.get("file_path")
    local_path = body.get("local_path")
    if bool(file_path) == bool(local_path):
        raise ValueError
    if file_path is not None:
        if not isinstance(file_path, str) or not file_path.strip() or "\0" in file_path:
            raise ValueError
        info = file_manager.get_file_info(file_path)
        if not info:
            raise FileNotFoundError
        src_path = info["full_path"]
        filename = body.get("filename") if isinstance(body.get("filename"), str) and body.get("filename") else os.path.basename(remote_path)
    else:
        if not isinstance(local_path, str) or not local_path.strip() or "\0" in local_path:
            raise ValueError
        resolved = Path(local_path).expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError
        src_path = str(resolved)
        filename = resolved.name
    limit = _transfer_limit()
    size_bytes, sha256 = remote.push(src_path, remote_path, limit)
    return {
        "direction": "push",
        "transport": session.transport_type or ("adb" if hasattr(remote, "serial") else "ssh"),
        "target": session.target_label or getattr(remote, "target_label", ""),
        "remote_path": remote_path,
        "filename": filename,
        "size_bytes": size_bytes,
        "sha256": sha256,
    }


def _act(remote, action, body, session=None):
    remote.check()
    if action == "exec":
        cmd = body["cmd"]
        timeout = body.get("timeout", 30)
        if not isinstance(cmd, str) or not cmd.strip():
            raise ValueError
        if (
            not remote.caps.get("exec")
            or type(timeout) is not int
            or not 1 <= timeout <= 30
        ):
            raise PermissionError
        stdout, stderr, code = remote.execute(cmd, timeout)
        return {"stdout": stdout, "stderr": stderr, "exit_code": code}
    if action == "pull":
        return _pull(session, remote, body)
    if action == "push":
        return _push(session, remote, body)
    path = body.get("path", ".")
    if not isinstance(path, str):
        raise ValueError
    if action == "list":
        if not _has_cap(remote, "list"):
            raise PermissionError
        if path.startswith("/") or body.get("detail"):
            path = _validate_transfer_path(path, allow_dot=True)
        elif path != "." and (
            len(path) > 1024 or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", p) for p in path.split("/"))
        ):
            raise ValueError
        if body.get("detail") and hasattr(remote, "list_detailed"):
            items = remote.list_detailed(path)
            return {"entries": [item["name"] for item in items], "items": items}
        return {"entries": remote.list(path)}
    if len(path) > 1024 or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", p) for p in path.split("/")):
        raise ValueError
    if action == "read":
        if not _has_cap(remote, "read"):
            raise PermissionError
        data = _read(remote, path)
        return {"text": data.decode(), "sha256": _digest(data)}
    if action == "write":
        if not _has_cap(remote, "write"):
            raise PermissionError
        return _save(remote, path, body["text"], body.get("base_sha"))
    raise ValueError


def _dispatch(action, body):
    if action == "login":
        return _login(body)
    if action == "sessions":
        return {"sessions": list_active_sessions()}
    if action not in {"open", "close", "read", "write", "list", "exec", "pull", "push"}:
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
            payload = {
                "session_id": sid,
                "caps": remote.caps,
            }
            idn = getattr(remote, "idn", "")
            if isinstance(idn, str) and idn:
                payload["idn"] = idn
            return payload
        return _act(remote, action, body, session=session)
    except (ValueError, TypeError, KeyError, OverflowError, PermissionError, FileNotFoundError, NotADirectoryError):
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
                _release_endpoint_locked(session.endpoint_key, session)
            else:
                session.expires = time.monotonic() + IDLE
            session.lock.release()
        if close:
            with suppress(Exception):
                remote.close()
        if close or action == "open":
            _notify_sessions_changed()


def execute_remote_action(action, body):
    """Run one remote session action in-process with identical error mapping."""
    try:
        if not isinstance(body, dict):
            raise ValueError
        result = _dispatch(action, dict(body))
    except (TypeError, KeyError, ValueError):
        result = {"error": "invalid_input"}
    except (TimeoutError, subprocess.TimeoutExpired):
        result = {"error": "timeout"}
    except FileNotFoundError:
        result = {"error": "missing"}
    except NotADirectoryError:
        result = {"error": "invalid_input"}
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
    return {"status": "error" if "error" in result else "ok", **result}


@csrf_exempt
@sensitive_variables()
def remote_session(request, action):
    if (
        request.method != "POST"
        or request.content_type != "application/json"
        or request.META.get("REMOTE_ADDR") not in {"127.0.0.1", "::1"}
        or request.headers.get("Origin")
        or request.headers.get("X-Forwarded-For")
    ):
        return JsonResponse({"error": "forbidden"}, status=403)
    try:
        body = json.loads(request.body)
    except (TypeError, ValueError):
        body = None
    payload = execute_remote_action(action, body)
    return JsonResponse(payload, headers={"Cache-Control": "no-store"})
