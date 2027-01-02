"""POSIX TCP transport for iotsploit-usb SCPI daemons in AI remote login."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shlex
import socket
import stat
import time
import zlib
from contextlib import suppress

DEFAULT_PORT = 5025
DEFAULT_MAX_LINE = 127
HOST_MAX_LINE = 511
DEFAULT_MAX_ARG = 223
HOST_MAX_ARG = 447
SYS_EXEC_BUF_CAP = 4000
FILE_READ_CAP = 4000
MAX_WRITE_CHUNK = 65536
HANDSHAKE_TIMEOUT_S = 5.0

_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]+$")
_ERR_LINE_RE = re.compile(rb'^(-?\d+),\s*"(.*)"$')


class RemoteBusyError(Exception):
    """Raised when the target daemon already has an unowned active operation."""


def resolve_iotsploit_usb_endpoint(host: str, port: int | None = None) -> tuple[str, int, str, int]:
    """Validate and resolve a TCP endpoint before reserving or connecting.

    Returns ``(resolved_ip, resolved_port, normalized_host, resolved_port)``.
    """
    if not isinstance(host, str) or not host or host.startswith("-") or not _HOST_RE.fullmatch(host):
        raise ValueError("Invalid iotsploit-usb host")
    resolved_port = DEFAULT_PORT if port is None else port
    if type(resolved_port) is not int or not 1 <= resolved_port <= 65535:
        raise ValueError("Invalid iotsploit-usb port")
    try:
        infos = socket.getaddrinfo(host, resolved_port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConnectionError("Could not resolve iotsploit-usb host") from exc
    if not infos:
        raise ConnectionError("Could not resolve iotsploit-usb host")
    resolved_ip = infos[0][4][0]
    return resolved_ip, resolved_port, host, resolved_port


def _normalize_header(raw: str) -> str:
    """Normalize an SCPI command header into canonical uppercase long-form tokens."""
    token = raw.strip().lstrip(":").upper()
    return token


def _header_matches(headers: set[str], *candidates: str) -> bool:
    for cand in candidates:
        if cand.upper() in headers:
            return True
    return False


class SessionIotsploitUsb:
    """Single-client POSIX TCP SCPI session for iotsploit-usb daemons."""

    stage_prefix = "st_"
    stage_hex_bytes = 4

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        connector=socket.create_connection,
        handshake_timeout: float = HANDSHAKE_TIMEOUT_S,
    ):
        resolved_ip, resolved_port, norm_host, _ = resolve_iotsploit_usb_endpoint(host, port)
        self.host = norm_host
        self.port = resolved_port
        self.endpoint_key = (resolved_ip, resolved_port)
        self.target_label = f"{norm_host}:{resolved_port}"
        self.default_dir = "."
        self.idn = ""
        self.mtu = 4096
        self.max_block = 0
        self.max_line = DEFAULT_MAX_LINE
        self.max_arg = DEFAULT_MAX_ARG
        self.headers: set[str] = set()
        self._has_rename = False
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._connector = connector
        self.caps: dict[str, bool] = {
            "files": False,
            "list": False,
            "pull": False,
            "push": False,
            "read": False,
            "write": False,
            "exec": False,
        }

        deadline = time.monotonic() + max(0.5, float(handshake_timeout))
        try:
            remaining = self._remaining(deadline)
            sock = self._connector((norm_host, resolved_port), timeout=remaining)
            with suppress(OSError):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self._sock = sock
            self._handshake(deadline)
        except Exception:
            self.close()
            raise

    @staticmethod
    def _remaining(deadline: float) -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("iotsploit-usb handshake timed out")
        return left

    def close(self):
        sock = self._sock
        self._sock = None
        self._buf.clear()
        if sock is not None:
            with suppress(OSError):
                sock.close()

    # ---------- low-level SCPI TCP framing ----------

    def _fill(self, deadline: float):
        if self._sock is None:
            raise ConnectionError("iotsploit-usb socket closed")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("iotsploit-usb read timed out")
        self._sock.settimeout(remaining)
        try:
            chunk = self._sock.recv(65536)
        except socket.timeout as exc:
            raise TimeoutError("iotsploit-usb read timed out") from exc
        except OSError as exc:
            raise ConnectionError("iotsploit-usb socket error") from exc
        if not chunk:
            raise ConnectionError("iotsploit-usb peer closed connection")
        self._buf.extend(chunk)

    def _read_item(self, deadline: float) -> tuple[str, bytes]:
        while not self._buf:
            self._fill(deadline)
        if self._buf[0:1] == b"#":
            while len(self._buf) < 2:
                self._fill(deadline)
            digit_ch = self._buf[1:2]
            if not (b"1" <= digit_ch <= b"9"):
                raise ConnectionError("Malformed IEEE 488.2 block header")
            ndigits = int(digit_ch)
            while len(self._buf) < 2 + ndigits:
                self._fill(deadline)
            try:
                payload_len = int(bytes(self._buf[2 : 2 + ndigits]).decode("ascii"))
            except ValueError as exc:
                raise ConnectionError("Malformed IEEE 488.2 block length") from exc
            header_len = 2 + ndigits
            while len(self._buf) < header_len + payload_len:
                self._fill(deadline)
            payload = bytes(self._buf[header_len : header_len + payload_len])
            del self._buf[: header_len + payload_len]
            # Consume trailing CR/LF block terminator emitted by libscpi.
            while not self._buf:
                self._fill(deadline)
            if self._buf.startswith(b"\r\n"):
                del self._buf[:2]
            elif self._buf.startswith(b"\n"):
                del self._buf[:1]
            return "block", payload
        while b"\n" not in self._buf:
            self._fill(deadline)
        nl = self._buf.index(b"\n")
        line = bytes(self._buf[:nl]).rstrip(b"\r")
        del self._buf[: nl + 1]
        return "line", line

    def _sendall(self, data: bytes, deadline: float):
        if self._sock is None:
            raise ConnectionError("iotsploit-usb socket closed")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("iotsploit-usb write timed out")
        self._sock.settimeout(remaining)
        try:
            self._sock.sendall(data)
        except socket.timeout as exc:
            raise TimeoutError("iotsploit-usb write timed out") from exc
        except OSError as exc:
            raise ConnectionError("iotsploit-usb write failed") from exc

    def _preflight_line(self, cmd: str) -> bytes:
        if not isinstance(cmd, str) or not cmd or "\n" in cmd or "\r" in cmd or "\0" in cmd:
            raise ValueError("Invalid SCPI line")
        encoded = cmd.encode("utf-8") + b"\n"
        if len(encoded) > self.max_line:
            raise ValueError(f"SCPI command length {len(encoded)} exceeds maxline {self.max_line}")
        return encoded

    def _escape_arg(self, value: str) -> str:
        if not isinstance(value, str) or not value or "\n" in value or "\r" in value or "\0" in value:
            raise ValueError("Invalid SCPI string argument")
        escaped = value.replace('"', '""')
        if len(escaped.encode("utf-8")) > self.max_arg:
            raise ValueError(f"SCPI argument exceeds target buffer limit ({self.max_arg} bytes)")
        return f'"{escaped}"'

    def _drain_errors(self, deadline: float) -> list[tuple[int, str]]:
        more: list[tuple[int, str]] = []
        for _ in range(16):
            self._sendall(b"SYSTem:ERRor?\n", deadline)
            kind, raw = self._read_item(deadline)
            if kind != "line":
                raise ConnectionError("Unexpected block reply for SYSTem:ERRor?")
            match = _ERR_LINE_RE.match(raw)
            if not match:
                raise ConnectionError("Malformed SYSTem:ERRor? reply")
            code = int(match.group(1))
            msg = match.group(2).decode("utf-8", errors="replace")
            if code == 0:
                break
            more.append((code, msg))
        return more

    def _send_checked(
        self,
        cmd: str,
        *,
        deadline: float | None = None,
        timeout: float = 5.0,
        clear_before: bool = True,
        multiline: bool = False,
    ) -> tuple[list[tuple[str, bytes]], list[tuple[int, str]]]:
        wire_cmd = self._preflight_line(cmd)
        dl = deadline if deadline is not None else (time.monotonic() + timeout)
        prefix = b"*CLS\n" if clear_before else b""
        self._sendall(prefix + wire_cmd + b"SYSTem:ERRor?\n", dl)

        body: list[tuple[str, bytes]] = []
        if multiline:
            for _ in range(4096):
                kind, raw = self._read_item(dl)
                if kind == "line" and raw == b"":
                    break
                if kind == "line":
                    err_match = _ERR_LINE_RE.match(raw)
                    if err_match and not body:
                        code = int(err_match.group(1))
                        msg = err_match.group(2).decode("utf-8", errors="replace")
                        errors = [(code, msg)] + self._drain_errors(dl) if code != 0 else []
                        return body, errors
                body.append((kind, raw))
            else:
                raise ConnectionError("Multi-line SCPI response did not terminate")
            # Now read the trailing SYSTem:ERRor? line.
            kind, raw = self._read_item(dl)
            if kind != "line":
                raise ConnectionError("Expected error queue line after multi-line response")
            match = _ERR_LINE_RE.match(raw)
            if not match:
                raise ConnectionError("Malformed error queue reply")
            code = int(match.group(1))
            msg = match.group(2).decode("utf-8", errors="replace")
            errors = [(code, msg)] + self._drain_errors(dl) if code != 0 else []
            return body, errors

        for _ in range(64):
            kind, raw = self._read_item(dl)
            if kind == "line":
                match = _ERR_LINE_RE.match(raw)
                if match:
                    code = int(match.group(1))
                    msg = match.group(2).decode("utf-8", errors="replace")
                    errors = [(code, msg)] + self._drain_errors(dl) if code != 0 else []
                    return body, errors
            body.append((kind, raw))
        raise ConnectionError("SCPI error queue reply not received")

    def _send_data_write(self, payload: bytes, deadline: float):
        len_bytes = str(len(payload)).encode("ascii")
        header = b"DATA:WRITE #" + str(len(len_bytes)).encode("ascii") + len_bytes
        self._sendall(header + payload + b"SYSTem:ERRor?\n", deadline)
        kind, raw = self._read_item(deadline)
        if kind != "line":
            raise ConnectionError("Unexpected block reply after DATA:WRITE")
        match = _ERR_LINE_RE.match(raw)
        if not match:
            raise ConnectionError("Malformed error reply after DATA:WRITE")
        code = int(match.group(1))
        if code != 0:
            self._drain_errors(deadline)
            raise OSError(f"DATA:WRITE failed with SCPI error {code}")

    # ---------- handshake & capability discovery ----------

    def _parse_capabilities(self, raw: str):
        for part in raw.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            key, _, val = part.partition("=")
            key = key.strip().lower()
            val = val.strip()
            try:
                num = int(val)
            except ValueError:
                continue
            if key == "mtu" and num > 0:
                self.mtu = num
            elif key == "maxblock" and num >= 0:
                self.max_block = num
            elif key == "maxline" and num >= 16:
                self.max_line = num
        self.max_arg = HOST_MAX_ARG if self.max_line >= HOST_MAX_LINE else DEFAULT_MAX_ARG

    def _query_headers(self, deadline: float) -> set[str]:
        body, errors = self._send_checked("SYSTem:HELP:HEADers?", deadline=deadline, multiline=True)
        if errors:
            # Fallback to paged header queries when full header list exceeds MTU.
            collected: set[str] = set()
            offset = 0
            page = 16
            while offset < 256:
                p_body, p_err = self._send_checked(
                    f"SYSTem:HELP:HEADers? {offset},{page}", deadline=deadline, multiline=True
                )
                if p_err or not p_body:
                    break
                for _, line in p_body:
                    text = line.decode("utf-8", errors="replace").strip()
                    if text:
                        collected.add(_normalize_header(text))
                if len(p_body) < page:
                    break
                offset += page
            return collected
        headers: set[str] = set()
        for _, line in body:
            text = line.decode("utf-8", errors="replace").strip()
            if text:
                headers.add(_normalize_header(text))
        return headers

    def _handshake(self, deadline: float):
        # 1. Identity
        body, errors = self._send_checked("*IDN?", deadline=deadline)
        if errors or not body:
            raise ConnectionError("Target did not answer *IDN?")
        self.idn = body[0][1].decode("utf-8", errors="replace").strip()

        # 2. Capabilities (proto, mtu, maxblock, optional maxline)
        cap_body, cap_errors = self._send_checked("SYSTem:CAPabilities?", deadline=deadline)
        if not cap_errors and cap_body:
            self._parse_capabilities(cap_body[0][1].decode("utf-8", errors="replace").strip())

        # 3. Advertised command headers
        self.headers = self._query_headers(deadline)

        # 4. Probe ONLY advertised state queries BEFORE running any POSIX check.
        # Never close or stop an unowned active handle/job on reconnect; return busy instead.
        if _header_matches(self.headers, "FILE:STATE?", "FILE:STAT?"):
            st_body, st_err = self._send_checked("FILE:STATe?", deadline=deadline)
            if st_err or not st_body:
                raise ConnectionError("FILE:STATe? probe failed")
            state = st_body[0][1].decode("utf-8", errors="replace").strip().upper()
            if state != "IDLE":
                raise RemoteBusyError("Target has an active unowned FILE handle")

        if _header_matches(self.headers, "SYSTEM:EXEC:STATE?", "SYST:EXEC:STAT?"):
            ex_body, ex_err = self._send_checked("SYSTem:EXEC:STATe?", deadline=deadline)
            if ex_err or not ex_body:
                raise ConnectionError("SYSTem:EXEC:STATe? probe failed")
            state = ex_body[0][1].decode("utf-8", errors="replace").strip().upper()
            if state != "IDLE":
                raise RemoteBusyError("Target has an active unowned EXEC job")

        # 5. Derive granular capabilities
        has_exec_cmds = all(
            _header_matches(self.headers, *cands)
            for cands in (
                ("SYSTEM:EXEC:START", "SYST:EXEC:STAR"),
                ("SYSTEM:EXEC:STOP", "SYST:EXEC:STOP"),
                ("SYSTEM:EXEC:STATE?", "SYST:EXEC:STAT?"),
                ("SYSTEM:EXEC:CODE?", "SYST:EXEC:CODE?"),
                ("SYSTEM:EXEC:OUTPUT?", "SYST:EXEC:OUTP?"),
                ("SYSTEM:EXEC:CLEAR", "SYST:EXEC:CLE"),
            )
        )
        has_pull_cmds = all(
            _header_matches(self.headers, *cands)
            for cands in (
                ("FILE:OPEN",),
                ("FILE:CLOSE", "FILE:CLOS"),
                ("FILE:SIZE?",),
                ("FILE:READ?",),
                ("FILE:CRC32?",),
            )
        )
        has_delete = _header_matches(self.headers, "FILE:DELETE", "FILE:DEL")
        has_data_free = _header_matches(self.headers, "DATA:FREE?")
        self._has_rename = _header_matches(self.headers, "FILE:RENAME", "FILE:REN")

        is_posix = False
        if has_exec_cmds:
            # Verify POSIX shell and discover default working directory.
            out_bytes, exit_code = self._run_exec_owned("uname -s && pwd", deadline=deadline)
            if exit_code != 0:
                raise ValueError("Non-POSIX iotsploit-usb target is not supported in v1")
            lines = [ln.strip() for ln in out_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
            if len(lines) < 2 or not lines[1].startswith("/") or "windows" in lines[0].lower() or "mingw" in lines[0].lower():
                raise ValueError("Non-POSIX iotsploit-usb target is not supported in v1")
            is_posix = True
            self.default_dir = lines[1]

        can_exec = has_exec_cmds and is_posix
        can_pull = has_pull_cmds
        can_read = has_pull_cmds
        # Note: DATA:FREE? returns 0 until a writable file is opened; max_block > 0
        # confirms block writes are wired up at login time.
        can_push = has_pull_cmds and has_delete and has_data_free and self.max_block > 0 and (self._has_rename or can_exec)
        can_list = can_exec
        # Text remote_write requires verified parent-directory accessibility & existence checks.
        can_write = can_push and can_read and can_exec
        self.caps = {
            "files": bool(can_list or can_pull or can_push),
            "list": can_list,
            "pull": can_pull,
            "push": can_push,
            "read": can_read,
            "write": can_write,
            "exec": can_exec,
        }

    # ---------- liveness & shell execution ----------

    def check(self):
        body, errors = self._send_checked("*IDN?", timeout=5.0)
        if errors or not body:
            raise ConnectionError("iotsploit-usb target failed health check")

    def _run_exec_owned(self, cmd: str, *, deadline: float) -> tuple[bytes, int]:
        escaped = self._escape_arg(cmd)
        start_cmd = f"SYST:EXEC:STARt {escaped}"
        _, start_err = self._send_checked(start_cmd, deadline=deadline)
        if start_err:
            if any(code == -224 for code, _ in start_err):
                raise ValueError("Invalid command argument")
            raise PermissionError("Target rejected SYST:EXEC:STARt")

        finished = False
        try:
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError("iotsploit-usb command timed out")
                # Do not clear errors before STATe?, and accept the latched -200 on FAILED.
                st_body, _ = self._send_checked("SYST:EXEC:STATe?", deadline=deadline, clear_before=False)
                if not st_body:
                    raise ConnectionError("Missing SYST:EXEC:STATe? reply")
                state = st_body[0][1].decode("utf-8", errors="replace").strip().upper()
                if state in ("DONE", "FAILED"):
                    finished = True
                    break
                if state != "RUNNING":
                    raise ConnectionError(f"Unexpected SYST:EXEC:STATe? value: {state}")
                time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))

            # Preserve CODE? and OUTPut? BEFORE calling CLEar.
            code_body, code_err = self._send_checked("SYST:EXEC:CODE?", deadline=deadline)
            if code_err or not code_body:
                raise ConnectionError("Failed to read SYST:EXEC:CODE?")
            exit_code = int(code_body[0][1].decode("utf-8", errors="replace").strip())

            out_body, out_err = self._send_checked("SYST:EXEC:OUTPut?", deadline=deadline)
            if out_err or not out_body or out_body[0][0] != "block":
                raise ConnectionError("Failed to read SYST:EXEC:OUTPut?")
            return out_body[0][1], exit_code
        finally:
            cleanup_dl = time.monotonic() + 3.0
            with suppress(Exception):
                if not finished:
                    self._send_checked("SYST:EXEC:STOP", deadline=cleanup_dl)
                self._send_checked("SYST:EXEC:CLEar", deadline=cleanup_dl)

    def execute(self, cmd: str, timeout: int = 30) -> tuple[str, str, int]:
        if not self.caps.get("exec"):
            raise PermissionError("Exec not supported on target")
        out_bytes, exit_code = self._run_exec_owned(cmd, deadline=time.monotonic() + float(timeout))
        return out_bytes.decode("utf-8", errors="replace"), "", exit_code

    # ---------- path helpers & POSIX inspection ----------

    def _resolve_path(self, path: str) -> str:
        if path == ".":
            return self.default_dir
        if path.startswith("/"):
            return path
        if self.default_dir in ("", "."):
            return path
        return f"{self.default_dir.rstrip('/')}/{path}"

    def _parent_dir(self, resolved: str) -> str:
        parent, sep, _ = resolved.rpartition("/")
        if not sep:
            return self.default_dir or "."
        return parent or "/"

    def _check_parent_accessible(self, parent: str, *, need_write: bool = False):
        qp = shlex.quote(parent)
        cmd = f'd={qp};[ -d "$d" -a ! -L "$d" -a -r "$d" -a -x "$d" ]'
        _, code = self._run_exec_owned(cmd, deadline=time.monotonic() + 5.0)
        if code != 0:
            # Distinguish non-directory from permission/missing error cleanly.
            chk_cmd = f'[ -e {qp} -a ! -d {qp} ]'
            _, not_dir = self._run_exec_owned(chk_cmd, deadline=time.monotonic() + 5.0)
            if not_dir == 0:
                raise NotADirectoryError
            raise PermissionError("Parent directory is not accessible")
        if need_write:
            w_cmd = f'd={qp};[ -w "$d" ]'
            _, w_code = self._run_exec_owned(w_cmd, deadline=time.monotonic() + 5.0)
            if w_code != 0:
                raise PermissionError("Parent directory is not writable")

    def _classify_target_in_parent(self, resolved: str, *, need_write_parent: bool = False) -> str:
        """Verify parent accessibility and classify target path reliably.

        Returns ``"regular"`` or ``"absent"``; raises ``PermissionError`` /
        ``NotADirectoryError`` on symlinks, non-regular files, or inaccessible parents.
        """
        parent = self._parent_dir(resolved)
        self._check_parent_accessible(parent, need_write=need_write_parent)
        qt = shlex.quote(resolved)
        cmd = f't={qt};[ -L "$t" ]&&exit 2;[ -f "$t" ]&&exit 0;[ -e "$t" ]&&exit 3;exit 4'
        _, code = self._run_exec_owned(cmd, deadline=time.monotonic() + 5.0)
        if code == 0:
            return "regular"
        if code == 4:
            return "absent"
        raise PermissionError("Target is a symlink or non-regular file")

    def _preflight_commit(self, stage: str, dest: str, existing: bool) -> tuple[str, str]:
        """Validate and build the commit command before opening the stage file.

        Returns ``(mode, wire_or_shell_cmd)`` where mode is ``"rename"`` or ``"mv"``.
        """
        if self._has_rename:
            q_stage = self._escape_arg(stage)
            q_dest = self._escape_arg(dest)
            cmd = f"FILE:REName {q_stage},{q_dest}"
            self._preflight_line(cmd)
            return "rename", cmd
        if not self.caps.get("exec"):
            raise PermissionError("No safe commit method available")
        flag = "-f" if existing else "-n"
        shell_cmd = f"mv {flag} {shlex.quote(stage)} {shlex.quote(dest)}"
        escaped = self._escape_arg(shell_cmd)
        self._preflight_line(f"SYST:EXEC:STARt {escaped}")
        return "mv", shell_cmd

    def _run_commit(self, mode: str, cmd: str, *, deadline: float):
        if mode == "rename":
            _, err = self._send_checked(cmd, deadline=deadline)
            if err:
                raise PermissionError("FILE:REName failed")
        else:
            _, code = self._run_exec_owned(cmd, deadline=deadline)
            if code != 0:
                raise PermissionError("Commit move failed")

    # ---------- directory listing ----------

    def _list_raw(self, path: str) -> list[str]:
        if not self.caps.get("list"):
            raise PermissionError("Directory listing not supported")
        resolved = self._resolve_path(path)
        cmd = f"ls -1p {shlex.quote(resolved)}"
        out_bytes, exit_code = self._run_exec_owned(cmd, deadline=time.monotonic() + 15.0)
        if len(out_bytes) >= SYS_EXEC_BUF_CAP:
            # Never present capped shell output as a complete directory listing.
            raise OverflowError("Directory listing exceeded daemon output buffer")
        text = out_bytes.decode("utf-8", errors="replace")
        if exit_code != 0:
            lower = text.lower()
            if "no such file" in lower:
                raise FileNotFoundError
            if "not a directory" in lower:
                raise NotADirectoryError
            raise PermissionError
        return [line for line in text.splitlines() if line]

    def list(self, path: str) -> list[str]:
        return [entry.rstrip("/") for entry in self._list_raw(path)[:100]]

    def list_detailed(self, path: str) -> list[dict]:
        items = [
            {"name": entry.rstrip("/"), "is_dir": entry.endswith("/"), "size": None}
            for entry in self._list_raw(path)[:100]
        ]
        items.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
        return items

    # ---------- native SCPI binary pull / push ----------

    def _read_file_bytes(self, resolved: str, limit: int, *, dest_fh=None) -> tuple[bytes | None, int, str, int]:
        q_path = self._escape_arg(resolved)
        size_cmd = f"FILE:SIZE? {q_path}"
        open_cmd = f"FILE:OPEN {q_path},READ"
        crc_cmd = f"FILE:CRC32? {q_path}"
        self._preflight_line(size_cmd)
        self._preflight_line(open_cmd)
        self._preflight_line(crc_cmd)

        dl = time.monotonic() + 120.0
        size_body, size_err = self._send_checked(size_cmd, deadline=dl)
        if size_err or not size_body:
            if self.caps.get("exec"):
                kind = self._classify_target_in_parent(resolved)
                if kind == "absent":
                    raise FileNotFoundError
                raise PermissionError
            raise FileNotFoundError
        remote_size = int(size_body[0][1].decode("utf-8", errors="replace").strip())
        if remote_size > limit:
            raise OverflowError("Remote file exceeds size limit")

        _, open_err = self._send_checked(open_cmd, deadline=dl)
        if open_err:
            raise PermissionError("Could not open remote file for reading")

        chunk_cap = min(FILE_READ_CAP, max(64, self.mtu - 16))
        buf = bytearray() if dest_fh is None else None
        hasher = hashlib.sha256()
        crc = 0
        total = 0
        try:
            while total < remote_size:
                want = min(chunk_cap, remote_size - total)
                rd_body, rd_err = self._send_checked(f"FILE:READ? {want}", deadline=dl)
                if rd_err or not rd_body or rd_body[0][0] != "block":
                    raise OSError("FILE:READ? failed")
                chunk = rd_body[0][1]
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise OverflowError("Remote file grew past size limit")
                hasher.update(chunk)
                crc = zlib.crc32(chunk, crc)
                if dest_fh is not None:
                    dest_fh.write(chunk)
                else:
                    buf.extend(chunk)
        finally:
            with suppress(Exception):
                self._send_checked("FILE:CLOSe", deadline=time.monotonic() + 5.0)

        if total != remote_size:
            raise OSError("Short read during FILE:READ?")

        crc_body, crc_err = self._send_checked(crc_cmd, deadline=dl)
        if crc_err or not crc_body:
            raise OSError("FILE:CRC32? verification failed")
        remote_crc = int(crc_body[0][1].decode("utf-8", errors="replace").strip())
        if (crc & 0xFFFFFFFF) != remote_crc:
            raise OSError("CRC-32 mismatch after download")

        return (bytes(buf) if buf is not None else None), total, hasher.hexdigest(), remote_crc

    def pull(self, remote_path: str, dest_path: str, limit: int) -> tuple[int, str]:
        if not self.caps.get("pull"):
            raise PermissionError("Pull not supported on target")
        resolved = self._resolve_path(remote_path)
        try:
            with open(dest_path, "wb") as fh:
                _, total, sha_hex, _ = self._read_file_bytes(resolved, limit, dest_fh=fh)
            return total, sha_hex
        except Exception:
            with suppress(OSError):
                os.unlink(dest_path)
            raise

    def _write_staged_file(self, stage: str, src_iter, expected_size: int, limit: int) -> tuple[int, str]:
        q_stage = self._escape_arg(stage)
        open_cmd = f"FILE:OPEN {q_stage},WRITE"
        size_cmd = f"FILE:SIZE? {q_stage}"
        crc_cmd = f"FILE:CRC32? {q_stage}"
        del_cmd = f"FILE:DELete {q_stage}"
        self._preflight_line(open_cmd)
        self._preflight_line(size_cmd)
        self._preflight_line(crc_cmd)
        self._preflight_line(del_cmd)

        dl = time.monotonic() + 120.0
        _, open_err = self._send_checked(open_cmd, deadline=dl)
        if open_err:
            raise PermissionError("Could not open remote stage file for writing")

        opened = True
        hasher = hashlib.sha256()
        crc = 0
        total = 0
        try:
            # Query DATA:FREE? only AFTER opening a writable handle (returns 0 while IDLE).
            free_body, free_err = self._send_checked("DATA:FREE?", deadline=dl)
            if free_err or not free_body:
                raise OSError("DATA:FREE? query failed")
            free_bytes = int(free_body[0][1].decode("utf-8", errors="replace").strip())
            chunk_cap = min(free_bytes, self.max_block or free_bytes, MAX_WRITE_CHUNK)
            if chunk_cap <= 0:
                raise OSError("Target reported zero DATA:FREE? capacity")

            pending = bytearray()
            for part in src_iter:
                if not part:
                    continue
                total += len(part)
                if total > limit:
                    raise OverflowError("Upload exceeds size limit")
                hasher.update(part)
                crc = zlib.crc32(part, crc)
                pending.extend(part)
                while len(pending) >= chunk_cap:
                    block = bytes(pending[:chunk_cap])
                    del pending[:chunk_cap]
                    self._send_data_write(block, dl)
            if pending:
                self._send_data_write(bytes(pending), dl)
                pending.clear()

            _, close_err = self._send_checked("FILE:CLOSe", deadline=dl)
            opened = False
            if close_err:
                raise OSError("FILE:CLOSe failed after write")
        finally:
            if opened:
                with suppress(Exception):
                    self._send_checked("FILE:CLOSe", deadline=time.monotonic() + 5.0)

        if total != expected_size:
            raise OSError("Uploaded byte count mismatch")

        sz_body, sz_err = self._send_checked(size_cmd, deadline=dl)
        if sz_err or not sz_body or int(sz_body[0][1].decode("utf-8", errors="replace").strip()) != total:
            raise OSError("Staged file size verification failed")

        crc_body, crc_err = self._send_checked(crc_cmd, deadline=dl)
        if crc_err or not crc_body or int(crc_body[0][1].decode("utf-8", errors="replace").strip()) != (crc & 0xFFFFFFFF):
            raise OSError("Staged file CRC-32 verification failed")

        return total, hasher.hexdigest()

    def push(self, src_path: str, remote_path: str, limit: int) -> tuple[int, str]:
        if not self.caps.get("push"):
            raise PermissionError("Push not supported on target")
        src_stat = os.stat(src_path)
        if not stat.S_ISREG(src_stat.st_mode):
            raise ValueError("Source must be a regular file")
        if src_stat.st_size > limit:
            raise OverflowError("Source file exceeds size limit")

        resolved = self._resolve_path(remote_path)
        parent = self._parent_dir(resolved)
        stage_prefix = f"{parent.rstrip('/')}/" if parent not in ("", ".") else ""
        stage = f"{stage_prefix}{self.stage_prefix}{secrets.token_hex(self.stage_hex_bytes)}"

        # Preflight BOTH staging and final commit lines BEFORE opening the stage file.
        commit_mode, commit_cmd = self._preflight_commit(stage, resolved, existing=True)
        q_stage = self._escape_arg(stage)
        self._preflight_line(f"FILE:OPEN {q_stage},WRITE")
        self._preflight_line(f"FILE:SIZE? {q_stage}")
        self._preflight_line(f"FILE:CRC32? {q_stage}")
        self._preflight_line(f"FILE:DELete {q_stage}")

        if self.caps.get("exec"):
            # Verify parent accessibility & ensure destination is not a symlink or directory.
            self._classify_target_in_parent(resolved, need_write_parent=True)

        committed = False
        try:
            def _chunks():
                with open(src_path, "rb") as fh:
                    while True:
                        chunk = fh.read(MAX_WRITE_CHUNK)
                        if not chunk:
                            break
                        yield chunk

            total, sha_hex = self._write_staged_file(stage, _chunks(), src_stat.st_size, limit)
            self._run_commit(commit_mode, commit_cmd, deadline=time.monotonic() + 30.0)
            committed = True
            return total, sha_hex
        finally:
            if not committed:
                with suppress(Exception):
                    self.discard(stage)

    # ---------- text read / write / commit / discard (remote_session_views._save) ----------

    def read(self, path: str, limit: int) -> bytes:
        if not self.caps.get("read"):
            raise PermissionError("Read not supported on target")
        resolved = self._resolve_path(path)
        if self.caps.get("exec"):
            state = self._classify_target_in_parent(resolved, need_write_parent=False)
            if state == "absent":
                raise FileNotFoundError
        data, _, _, _ = self._read_file_bytes(resolved, limit, dest_fh=None)
        return data or b""

    def write(self, path: str, data: bytes, stage: str, existing: bool):
        if not self.caps.get("write"):
            raise PermissionError("Write not supported on target")
        resolved = self._resolve_path(path)
        resolved_stage = self._resolve_path(stage)

        # Preflight all stage & commit wire lines BEFORE touching target state.
        self._preflight_commit(resolved_stage, resolved, existing=existing)
        q_stage = self._escape_arg(resolved_stage)
        self._preflight_line(f"FILE:OPEN {q_stage},WRITE")
        self._preflight_line(f"FILE:SIZE? {q_stage}")
        self._preflight_line(f"FILE:CRC32? {q_stage}")
        self._preflight_line(f"FILE:DELete {q_stage}")

        # Verify parent accessibility & target status (no symlinks; non-executable existing file).
        target_state = self._classify_target_in_parent(resolved, need_write_parent=True)
        if existing and target_state != "regular":
            raise PermissionError("Target is not a regular file")
        if existing:
            _, ex_code = self._run_exec_owned(f"[ ! -x {shlex.quote(resolved)} ]", deadline=time.monotonic() + 5.0)
            if ex_code != 0:
                raise PermissionError("Refusing to overwrite executable file")

        self._write_staged_file(resolved_stage, [data], len(data), len(data) + 1)

    def commit(self, stage: str, path: str, existing: bool):
        resolved = self._resolve_path(path)
        resolved_stage = self._resolve_path(stage)
        mode, cmd = self._preflight_commit(resolved_stage, resolved, existing=existing)
        self._run_commit(mode, cmd, deadline=time.monotonic() + 30.0)

    def discard(self, stage: str):
        resolved_stage = self._resolve_path(stage)
        q_stage = self._escape_arg(resolved_stage)
        cmd = f"FILE:DELete {q_stage}"
        self._preflight_line(cmd)
        self._send_checked(cmd, timeout=5.0)
