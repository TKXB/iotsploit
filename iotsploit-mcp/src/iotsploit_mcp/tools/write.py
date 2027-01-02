"""The tools that change or act on a target, and record what was seen on it.

Kept apart from ``read_only`` on purpose. That module's read-only-ness is a
property worth being able to point at, not an accident of what happened to be
written first, and separating the two makes "what can an agent change?" a
question answered by an import rather than by reading two hundred lines.

Deletion is deliberately absent. Creating and editing a target is recoverable
-- the previous values are in the payload the agent already read -- and
deleting one is not. Add it here when something needs it, with whatever
confirmation that need implies.

``record_observations`` is a different kind of write from the others. Those
change configuration, which is a human's claim about what a device is; that one
records evidence, which is a claim that something was actually seen. The backend
keeps the two kinds of claim apart by assigning the source itself, so an agent's
finding is durable without being able to pass for a plugin's measurement.
"""

import json
import os
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote

from mcp.server.fastmcp import FastMCP

from iotsploit_mcp.adapters.django_http_client import (
    ERROR_PLUGIN_FAILED,
    DjangoHttpClient,
    DjangoHttpError,
)
from iotsploit_mcp.tools.read_only import _call


_ANSWER_DOMAIN_STATUSES = frozenset({"invalid", "not_found", "conflict"})


def _parse_answer_error_response(exc: DjangoHttpError) -> dict[str, Any] | None:
    if exc.status_code not in (400, 404, 409) or not exc.response_text:
        return None
    try:
        parsed = json.loads(exc.response_text)
    except (ValueError, TypeError):
        return None
    if isinstance(parsed, dict) and parsed.get("status") in _ANSWER_DOMAIN_STATUSES:
        return parsed
    return None


def _exec_timeout_s(http_client: Any) -> float:
    config = getattr(http_client, "config", None)
    configured = getattr(config, "exec_timeout_s", None)
    if configured is not None:
        return float(configured)
    return float(os.getenv("IOTSPLOIT_DJANGO_API_EXEC_TIMEOUT_S", "120.0"))

def register_write_tools(
    mcp: FastMCP,
    client_factory: Callable[[], DjangoHttpClient] = DjangoHttpClient.from_env,
) -> None:
    """Register the tools that mutate or act on a target."""

    def client() -> DjangoHttpClient:
        return client_factory()

    @mcp.tool()
    def create_target(
        target_id: str,
        name: str,
        type: str = "generic",
        status: str = "active",
        ip_address: Optional[str] = None,
        location: Optional[str] = None,
        properties: Optional[dict[str, Any]] = None,
        components: Optional[list[dict[str, Any]]] = None,
        buses: Optional[list[dict[str, Any]]] = None,
        edges: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Create a target, including its topology.

        `type` is one of the keys from get_target_types (vehicle, ecu, iot,
        phone, router, camera, generic). A component may carry `facets`, keyed
        by the facet names get_facet_schemas publishes; a key no plugin defines
        is stored verbatim rather than rejected.

        buses and edges are the topology. An edge's `source` and `target` must
        each name a component_id, a bus_id, or the target_id itself -- the
        backend refuses the write with a 400 naming the endpoint it could not
        resolve, so put components and buses in the same call as the edges
        that reference them.

        Fails with 400 if the target_id is taken.
        """

        def run() -> dict[str, Any]:
            return client().post(
                "/api/create_target/",
                json={
                    "target_id": target_id,
                    "name": name,
                    "type": type,
                    "status": status,
                    "ip_address": ip_address,
                    "location": location,
                    "properties": properties or {},
                    "components": components or [],
                    "buses": buses or [],
                    "edges": edges or [],
                },
            )

        return _call("create_target", run)

    @mcp.tool()
    def edit_target(target_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        """Replace fields on an existing target.

        `updates` accepts name, type, status, ip_address, location, properties,
        components, buses and edges. Anything else is ignored. Each field is
        replaced wholesale, not merged: sending `components` omits every
        component not in the list, and an edge naming one of those is then
        unresolvable and the whole write is refused with a 400.

        Read the target with get_target first and send it back modified.
        """

        def run() -> dict[str, Any]:
            return client().post(
                "/api/edit_target/",
                json={"target_id": target_id, "updates": updates},
            )

        return _call("edit_target", run)

    @mcp.tool()
    def select_target(target_id: str) -> dict[str, Any]:
        """Make a target the current one, which is what plugins execute against."""

        def run() -> dict[str, Any]:
            return client().post(
                "/api/select_target/", json={"target_id": target_id}
            )

        return _call("select_target", run)

    @mcp.tool()
    def execute_plugin(
        plugin_name: str,
        parameters: Optional[dict[str, Any]] = None,
        target_id: Optional[str] = None,
        background: bool = False,
    ) -> dict[str, Any]:
        """Execute an enabled exploit plugin against a target.

        Pass `target_id` to run against that exact target. Prefer it: it needs
        no select_target beforehand, and unlike select_target it does not change
        which target every other client sees. Omit it to use the current target,
        which is the older behaviour and is kept for existing callers.

        Pass `background=True` to submit a synchronous plugin to the background
        task runner immediately and return a `task_id` without blocking.

        If the response has `execution_type` `"async"` (or `"interactive"`),
        follow progress by calling `get_plugin_execution(task_id, wait_s=30)`
        (waits server-side up to 60 seconds) until `status` reaches a terminal
        state (`completed`, `failed`, `cancelled`, or `expired`) or
        `waiting_input`. If `status` is `"waiting_input"`, show the user
        `pending_request`'s `title` and choices, ask them for a reply (never
        pick an answer yourself), call `answer_plugin_input(task_id,
        request_id, value)` with the value they give, then call
        `get_plugin_execution(task_id, wait_s=30)` again. Call
        `get_plugin_execution` at most 3 times for the same `task_id` in one
        turn; if still running after waiting, report the `task_id` and current
        status to the user and stop polling. Use
        `cancel_plugin_execution(task_id)` to stop an in-flight run.

        Plugin parameters come from describe_plugin. Execution may interact with
        attached hardware or the target and may return either a synchronous
        result or an asynchronous task identifier.
        """

        def run() -> dict[str, Any]:
            params = dict(parameters or {})
            if background:
                params["async"] = True
            payload: dict[str, Any] = {
                "plugin_name": plugin_name,
                "parameters": params,
            }
            if target_id:
                payload["target_id"] = target_id
            http_client = client()
            return http_client.post(
                "/api/execute_plugin/",
                json=payload,
                timeout_s=_exec_timeout_s(http_client),
            )

        return _call("execute_plugin", run)

    @mcp.tool()
    def cancel_plugin_execution(task_id: str, reason: str = "") -> dict[str, Any]:
        """Request cancellation of a queued, running, or waiting plugin execution.

        Pass the `task_id` (or `execution_id`) returned by `execute_plugin`.
        Returns `{"status": "cancelling"}` on success, or an error payload with
        `status_code: 404` (unknown id) or `status_code: 409` (already finished).
        """

        def run() -> dict[str, Any]:
            clean_id = (task_id or "").strip()
            if not clean_id:
                return {
                    "status": "error",
                    "message": "task_id is required",
                    "error": {"code": ERROR_PLUGIN_FAILED, "message": "task_id is required"},
                }
            payload: dict[str, Any] = {}
            if reason:
                payload["reason"] = reason
            return client().post(
                f"/api/plugin-executions/{quote(clean_id, safe='')}/cancel/",
                json=payload,
            )

        return _call("cancel_plugin_execution", run)

    @mcp.tool()
    def answer_plugin_input(
        task_id: str,
        request_id: str,
        value: object,  # `Any` is not a class on Python 3.10 and breaks FastMCP's issubclass check
    ) -> dict[str, Any]:
        """Submit the user's answer to a pending interactive plugin prompt.

        Use ONLY when `get_plugin_execution` reports `status == "waiting_input"`
        with a `pending_request`. First show the user the prompt's `title`,
        `description`, `validation` choices, and `default` (if any), and ask
        them what to choose. Submit ONLY the value the user explicitly
        provides; never pick or guess an answer on your own.

        Pass `task_id` (the execution id), `request_id` (from
        `pending_request.request_id`), and `value` (the user's chosen value).

        Returns:
        - `{"status": "accepted"}` — answer recorded; call
          `get_plugin_execution(task_id, wait_s=30)` again to follow the run.
        - `{"status": "not_found"}` — unknown `task_id` or `request_id`.
        - `{"status": "invalid", "errors": ...}` — value failed validation
          (for example, invalid choice); show the error and ask the user again.
        - `{"status": "conflict", "reason": ...}` — prompt is already closed
          (`already_answered`, `expired`, `cancelled`, or `closed`).
        """

        def run() -> dict[str, Any]:
            clean_task_id = (task_id or "").strip()
            if not clean_task_id:
                return {"status": "invalid", "errors": "task_id is required"}
            clean_request_id = (request_id or "").strip()
            if not clean_request_id:
                return {"status": "invalid", "errors": "request_id is required"}
            try:
                return client().post(
                    f"/api/plugin-executions/{quote(clean_task_id, safe='')}"
                    f"/inputs/{quote(clean_request_id, safe='')}/answer/",
                    json={"value": value},
                )
            except DjangoHttpError as exc:
                parsed = _parse_answer_error_response(exc)
                if parsed is not None:
                    return parsed
                raise

        return _call("answer_plugin_input", run)

    @mcp.tool()
    def connect_device(
        driver_name: str,
        device_id: str,
        options: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Initialize (if needed) and connect one scanned device under its driver lease.

        Call after `scan_devices` or `list_devices` for stateful drivers whose
        commands require an open session (for example `drv_esp32`, `drv_jlink`,
        `drv_ft2232`, `drv_logic`, or `drv_socketcan` `send`). Pass driver-specific
        attributes in `options` when required (such as `{"target_device": "...", "interface": "swd"}`
        for `drv_jlink`, or `{"bitrate": 500000}` for `drv_socketcan`). Call
        `disconnect_device` when done so other clients and monitors can use the hardware.
        """

        def run() -> dict[str, Any]:
            clean_driver = (driver_name or "").strip()
            clean_device = (device_id or "").strip()
            if not clean_driver:
                return {
                    "status": "error",
                    "message": "driver_name is required",
                    "error": {"code": ERROR_PLUGIN_FAILED, "message": "driver_name is required"},
                }
            if not clean_device:
                return {
                    "status": "error",
                    "message": "device_id is required",
                    "error": {"code": ERROR_PLUGIN_FAILED, "message": "device_id is required"},
                }
            payload: dict[str, Any] = {"options": options} if options else {}
            http_client = client()
            return http_client.post(
                f"/api/devices/{quote(clean_driver, safe='')}/{quote(clean_device, safe='')}/connect/",
                json=payload,
                timeout_s=_exec_timeout_s(http_client),
            )

        return _call("connect_device", run)

    @mcp.tool()
    def disconnect_device(driver_name: str, device_id: str) -> dict[str, Any]:
        """Close one device session and release its hardware lease."""

        def run() -> dict[str, Any]:
            clean_driver = (driver_name or "").strip()
            clean_device = (device_id or "").strip()
            if not clean_driver:
                return {
                    "status": "error",
                    "message": "driver_name is required",
                    "error": {"code": ERROR_PLUGIN_FAILED, "message": "driver_name is required"},
                }
            if not clean_device:
                return {
                    "status": "error",
                    "message": "device_id is required",
                    "error": {"code": ERROR_PLUGIN_FAILED, "message": "device_id is required"},
                }
            return client().post(
                f"/api/devices/{quote(clean_driver, safe='')}/{quote(clean_device, safe='')}/disconnect/",
                json={},
            )

        return _call("disconnect_device", run)

    @mcp.tool()
    def execute_device_command(
        driver_name: str,
        device_id: str,
        command: str,
        args: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Run one command a device driver publishes, on one device.

        Get `command` and its `args` schema from describe_driver, and
        `device_id` from scan_devices or list_devices. The device must have
        been scanned and its driver must be enabled (`get_driver_states`,
        `set_driver_enabled`). Stateless drivers run immediately after scan;
        stateful drivers (such as `drv_esp32`, `drv_jlink`, `drv_ft2232`,
        `drv_logic`, and `drv_socketcan` `send`) require `connect_device` first
        and `disconnect_device` when finished. Commands act on real hardware
        and some are irreversible (`flash_firmware`, `erase_flash`), so state
        what a command will do before running it.
        """

        def run() -> dict[str, Any]:
            http_client = client()
            return http_client.post(
                f"/api/execute_device_command/{quote(driver_name, safe='')}/",
                json={"command": command, "device_id": device_id, "args": args or {}},
                timeout_s=_exec_timeout_s(http_client),
            )

        return _call("execute_device_command", run)

    @mcp.tool()
    def set_driver_enabled(
        driver_name: str,
        enabled: bool,
        description: Optional[str] = None,
    ) -> dict[str, Any]:
        """Enable or disable a device driver.

        A disabled driver refuses scans and commands. The setting persists and
        applies to every client, the UI included, so give a `description` of
        why you changed it.
        """

        def run() -> dict[str, Any]:
            payload: dict[str, Any] = {"driver_name": driver_name}
            if description is not None:
                payload["description"] = description
            endpoint = "/api/enable_driver/" if enabled else "/api/disable_driver/"
            return client().post(endpoint, json=payload)

        return _call("set_driver_enabled", run)

    @mcp.tool()
    def record_observations(
        target_id: str,
        agent: str,
        scope_key: str,
        facts: list[dict[str, Any]],
        component_id: Optional[str] = None,
        is_complete: bool = True,
    ) -> dict[str, Any]:
        """Record what you observed on a target, as one scan.

        For findings you produced yourself -- a port you probed, a response you
        read -- rather than by running a plugin. Configuration goes through
        edit_target; this is for evidence.

        Each fact is `{"protocol": ..., "subject_kind": ..., "subject_id": ...,
        "observed_property": ..., "value": ...}`. `subject_kind` is the sort of
        thing observed ("port", "did", "message", "interface") and `subject_id`
        identifies which one, in the canonical form for that protocol -- a CAN
        frame id is uppercase hex zero-padded to 3 digits (8 if extended), so
        "1A0", never "0x1a0", or it silently matches nothing later. Use
        `subject_kind: "self"` with no `subject_id` for a fact about the target
        or component itself. `value` is any JSON.

        `scope_key` names what you actually examined, because `is_complete`
        claims these facts are all of it -- and a later complete scan of the
        same scope records anything now missing as gone. "tcp:22,80,443" is
        honest; "tcp" claims you swept 65535 ports. Pass `is_complete=False`
        if you were interrupted or only spot-checked, which keeps the facts as
        history without letting them define current state.

        An empty `facts` list is a real result, not a no-op: it records that a
        scope was examined and nothing was there.

        You cannot choose your source. It is stored as `agent:<agent>`, so your
        findings never pass for a plugin's; sending a `source` is refused with a
        400 rather than quietly overridden.
        """

        def run() -> dict[str, Any]:
            return client().post(
                "/api/record_observations/",
                json={
                    "target_id": target_id,
                    "agent": agent,
                    "scope_key": scope_key,
                    "component_id": component_id,
                    "is_complete": is_complete,
                    "facts": facts,
                },
            )

        return _call("record_observations", run)

    @mcp.tool()
    def remote_login(
        transport: str,
        host: Optional[str] = None,
        user: Optional[str] = None,
        port: Optional[int] = None,
        password: Optional[str] = None,
        key_path: Optional[str] = None,
        passphrase: Optional[str] = None,
        serial: Optional[str] = None,
    ) -> dict[str, Any]:
        """Log in to an SSH, ADB, or iotsploit-usb target and open a session directly.

        For SSH: pass host, user, optional port (default 22), and either key_path
        (a private key file on the rig, preferred) or password.
        For ADB: pass serial (authorized local USB serial, direct TCP/IP serial
        like 192.168.78.166:5555, or a serial on a remote ADB server).
        Optionally pass host and/or port for a remote ADB server (adb -H/-P).
        For iotsploit-usb: pass host and optional port (default 5025) for a
        POSIX SCPI-over-TCP daemon (such as usbscpi_linux_pi5 or usbscpi_daemon).
        Returns {session_id, caps} on success.
        """

        def run() -> dict[str, Any]:
            http = client()
            payload: dict[str, Any] = {"transport": transport}
            if transport == "ssh":
                if not host or not user:
                    return {"status": "error", "error": "invalid_input"}
                payload["host"] = host
                payload["user"] = user
                payload["port"] = 22 if port is None else port
                if key_path:
                    try:
                        payload["key"] = Path(key_path).expanduser().read_text(encoding="utf-8")
                    except OSError:
                        return {"status": "error", "error": "missing"}
                    payload["passphrase"] = passphrase or None
                elif password is not None:
                    payload["password"] = password
                else:
                    return {"status": "error", "error": "invalid_input"}
            elif transport == "adb":
                if not serial:
                    return {"status": "error", "error": "invalid_input"}
                payload["serial"] = serial
                if host is not None:
                    payload["host"] = host
                if port is not None:
                    payload["port"] = port
            elif transport == "iotsploit-usb":
                if not host:
                    return {"status": "error", "error": "invalid_input"}
                payload["host"] = host
                if port is not None:
                    payload["port"] = port
            else:
                return {"status": "error", "error": "invalid_input"}

            login_result = http.remote("login", **payload)
            if "ticket" not in login_result:
                return login_result
            return http.remote("open", ticket=login_result["ticket"])

        return _call("remote_login", run)

    @mcp.tool()
    def remote_open(ticket: str) -> dict[str, Any]:
        """Exchange a single-use ticket from the rig for a session. Never send SSH credentials here."""
        return _call("remote_open", lambda: client().remote("open", ticket=ticket))

    @mcp.tool()
    def remote_close(sid: str) -> dict[str, Any]:
        """Close one connection session."""
        return _call("remote_close", lambda: client().remote("close", sid=sid))

    @mcp.tool()
    def remote_write(sid: str, path: str, text: str, base_sha: Optional[str] = None) -> dict[str, Any]:
        """Save UTF-8 data (.txt, .json, .md, .csv, .log). Pass the read sha256 to detect changes."""
        return _call("remote_write", lambda: client().remote("write", sid=sid, path=path, text=text, base_sha=base_sha))

    @mcp.tool()
    def remote_exec(sid: str, cmd: str, timeout: int = 30) -> dict[str, Any]:
        """Run a shell command on the connected target. Timeout is 1–30 seconds."""
        return _call("remote_exec", lambda: client().remote("exec", sid=sid, cmd=cmd, timeout=timeout))

    @mcp.tool()
    def remote_pull(
        sid: str,
        remote_path: str,
        local_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Pull an arbitrary or binary file from an active remote session to the local host.

        Saves the file to Django's managed uploads/remote_transfers/ area (returning
        host_path, file_path, download_url, size_bytes, and sha256) and optionally
        copies it to local_path on the rig.
        """
        payload: dict[str, Any] = {"sid": sid, "remote_path": remote_path}
        if local_path is not None:
            payload["local_path"] = local_path
        return _call("remote_pull", lambda: client().remote("pull", **payload))

    @mcp.tool()
    def remote_push(
        sid: str,
        remote_path: str,
        local_path: Optional[str] = None,
        file_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Push an arbitrary or binary file from the host to an active remote session.

        Supply either local_path (a file path on the rig) or file_path (a relative
        path from Django's managed uploads area). Returns size_bytes and sha256.
        """
        payload: dict[str, Any] = {"sid": sid, "remote_path": remote_path}
        if local_path is not None:
            payload["local_path"] = local_path
        if file_path is not None:
            payload["file_path"] = file_path
        return _call("remote_push", lambda: client().remote("push", **payload))
