"""SSH manager using Paramiko.

Replaces the former pwntools-based SSH manager.  The old code was internally
inconsistent — ``open_ssh()`` returned a pwntools ``process`` tube while
``close_ssh()`` and ``ssh_cmd()`` expected a pwntools ``ssh`` tube object.
This rewrite uses a proper ``paramiko.SSHClient`` throughout.

Legacy SSH_Mgr accepts unknown host keys. SessionSSH separately loads
known hosts and persists first-use keys on the rig.
"""

import hashlib
import io
import logging
import os
import secrets
import stat
import threading
import time
from contextlib import suppress
from itertools import islice
from pathlib import Path
from typing import Any

import paramiko

from iotsploit_django.tools.sat_utils import *

logger = logging.getLogger(__name__)


class SSH_Mgr:
    """SSH connection manager backed by Paramiko."""

    __ssh_connect_timeout_S = 10
    __ssh_cmd_timeout_S = 30

    @staticmethod
    def Instance():
        return _instance

    def __init__(self):
        self.__ssh_dict = {}

    def open_ssh(self, ip: str, user: str, passwd: str):
        """Open an SSH connection.

        Args:
            ip: Target host IP address.
            user: SSH username.
            passwd: SSH password.

        Returns:
            ``paramiko.SSHClient`` on success, ``None`` on failure.
        """
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=ip,
                username=user,
                password=passwd,
                timeout=self.__ssh_connect_timeout_S,
                banner_timeout=self.__ssh_connect_timeout_S,
                auth_timeout=self.__ssh_connect_timeout_S,
            )
            logger.info(f"SSH Connect {ip} Success.")
            return client
        except Exception:
            logger.exception(f"SSH Connect {ip} Fail!")
            try:
                client.close()
            except Exception:
                pass
            return None

    def close_ssh(self, ssh_context: Any):
        """Close an SSH connection.

        Safe for ``None`` and idempotent on repeated calls.
        """
        if ssh_context is None:
            return
        try:
            ssh_context.close()
        except Exception:
            pass
        return

    def ssh_cmd(self, ssh_context: Any, ssh_cmd: str):
        """Execute a command over SSH.

        Args:
            ssh_context: ``paramiko.SSHClient`` from ``open_ssh()``.
            ssh_cmd: Command string to execute remotely.

        Returns:
            Decoded stdout on success (exit status 0), ``None`` on failure.
        """
        if ssh_context is None:
            logger.error("SSH Context Invalid!")
            return None

        try:
            stdin, stdout, stderr = ssh_context.exec_command(ssh_cmd, timeout=self.__ssh_cmd_timeout_S)
            exit_status = stdout.channel.recv_exit_status()
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")

            if exit_status != 0:
                logger.error(f"SSH Command failed (exit={exit_status}). CMD: {ssh_cmd}\nstderr: {err}")
                return None

            logger.info(f"SSH Run CMD Success. CMD: {ssh_cmd}\nResult:\n{out}")
            return out
        except Exception:
            logger.exception(f"SSH Run CMD Fail! CMD: {ssh_cmd}")
            return None


_instance = SSH_Mgr()


class SessionSSH:
    """One local operator login. Legacy SSH_Mgr policy is never used here."""

    def __init__(self, host, user, port=22, password=None, key=None, passphrase=None):
        if not host or not user or bool(password) == bool(key) or not 1 <= port <= 65535:
            raise ValueError("Invalid login")
        pkey = None
        if key:
            for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
                try:
                    pkey = cls.from_private_key(io.StringIO(key), password=passphrase)
                    break
                except (ValueError, paramiko.SSHException):
                    continue
            if pkey is None:
                raise ValueError("Invalid key")

        known = Path.home() / ".config" / "iotsploit" / "known_hosts"
        known.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        known.touch(mode=0o600, exist_ok=True)
        self.client = paramiko.SSHClient()
        self.sftp = None
        self.target_label = f"{user}@{host}:{port}"
        self.default_dir = "."
        try:
            self.client.load_system_host_keys()
            self.client.load_host_keys(str(known))
            # Persist the first host key locally. SSHClient rejects a mismatch.
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                host,
                port=port,
                username=user,
                password=password,
                pkey=pkey,
                look_for_keys=False,
                allow_agent=False,
                timeout=10,
                auth_timeout=10,
                banner_timeout=10,
                channel_timeout=10,
            )
            transport = self.client.get_transport()
            if transport is not None:
                transport.set_keepalive(30)
            try:
                self.sftp = self.client.open_sftp()
                self.sftp.get_channel().settimeout(10)
                self.sftp.chdir(".")
                self.default_dir = self.sftp.getcwd() or "."
            except (OSError, paramiko.SSHException):
                if self.sftp:
                    self.sftp.close()
                self.sftp = None
            has_sftp = self.sftp is not None
            self.caps = {
                "files": has_sftp,
                "list": has_sftp,
                "pull": has_sftp,
                "push": has_sftp,
                "read": has_sftp,
                "write": has_sftp,
                "exec": None,
            }
            # A login may allow only the SFTP subsystem. Probe without a write.
            try:
                _, _, code = self.execute("pwd", 5)
                self.caps["exec"] = code == 0
            except (PermissionError, paramiko.SSHException, TimeoutError):
                self.caps["exec"] = False
        except Exception:
            self.close()
            raise

    def close(self):
        self.client.close()

    def check(self):
        transport = self.client.get_transport()
        if not transport or not transport.is_authenticated():
            raise ConnectionError

    def _stat(self, path):
        if not self.sftp:
            raise PermissionError
        if path == ".":
            return self.sftp.stat(".")
        parts = path.split("/")
        for i in range(len(parts)):
            info = self.sftp.lstat("/".join(parts[: i + 1]))
            if stat.S_ISLNK(info.st_mode):
                raise PermissionError
        return info

    def _stat_dir(self, path):
        if not self.sftp:
            raise PermissionError
        if path.startswith("/"):
            return self.sftp.stat(path)
        return self._stat(path)

    def list(self, path):
        if not stat.S_ISDIR(self._stat_dir(path).st_mode):
            raise NotADirectoryError
        # Use a short-lived channel so unread directory responses cannot
        # interfere with later SFTP calls when we stop at 100 entries.
        with self.client.open_sftp() as listing:
            listing.get_channel().settimeout(10)
            listing.chdir(self.sftp.getcwd())
            return [entry.filename for entry in islice(listing.listdir_iter(path, read_aheads=1), 100)]

    def list_detailed(self, path):
        if not stat.S_ISDIR(self._stat_dir(path).st_mode):
            raise NotADirectoryError
        with self.client.open_sftp() as listing:
            listing.get_channel().settimeout(10)
            listing.chdir(self.sftp.getcwd())
            items = [
                {
                    "name": entry.filename,
                    "is_dir": stat.S_ISDIR(entry.st_mode or 0),
                    "size": entry.st_size,
                }
                for entry in islice(listing.listdir_iter(path, read_aheads=1), 100)
            ]
        items.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
        return items

    def pull(self, remote_path, dest_path, limit):
        if not self.sftp:
            raise PermissionError
        info = self.sftp.lstat(remote_path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise PermissionError
        if info.st_size is not None and info.st_size > limit:
            raise OverflowError
        hasher = hashlib.sha256()
        total = 0
        try:
            with self.sftp.open(remote_path, "rb") as src, open(dest_path, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise OverflowError
                    hasher.update(chunk)
                    dst.write(chunk)
        except Exception:
            with suppress(OSError):
                os.unlink(dest_path)
            raise
        return total, hasher.hexdigest()

    def push(self, src_path, remote_path, limit):
        if not self.sftp:
            raise PermissionError
        src_stat = os.stat(src_path)
        if not stat.S_ISREG(src_stat.st_mode):
            raise ValueError
        if src_stat.st_size > limit:
            raise OverflowError
        parent, sep, _ = remote_path.rpartition("/")
        parent_dir = (parent or "/") if sep else "."
        if not stat.S_ISDIR(self._stat_dir(parent_dir).st_mode):
            raise NotADirectoryError
        existing = False
        mode = 0o644
        try:
            existing_info = self.sftp.lstat(remote_path)
        except FileNotFoundError:
            existing_info = None
        if existing_info is not None:
            if stat.S_ISLNK(existing_info.st_mode) or not stat.S_ISREG(existing_info.st_mode):
                raise PermissionError
            existing = True
            mode = (existing_info.st_mode & 0o777) or 0o644
        stage_prefix = f"{parent_dir.rstrip('/')}/" if sep else ""
        stage = f"{stage_prefix}stage_{secrets.token_hex(16)}"
        hasher = hashlib.sha256()
        total = 0
        try:
            with open(src_path, "rb") as src, self.sftp.open(stage, "wx") as dst:
                self.sftp.chmod(stage, 0o600)
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise OverflowError
                    hasher.update(chunk)
                    dst.write(chunk)
            self.sftp.chmod(stage, mode)
            self.commit(stage, remote_path, existing)
            return total, hasher.hexdigest()
        finally:
            with suppress(Exception):
                self.discard(stage)

    def read(self, path, limit):
        if not stat.S_ISREG(self._stat(path).st_mode):
            raise PermissionError
        with self.sftp.open(path, "rb") as src:
            return src.read(limit + 1)

    def write(self, path, data, stage, existing):
        parent = path.rpartition("/")[0] or "."
        if not stat.S_ISDIR(self._stat(parent).st_mode):
            raise NotADirectoryError
        mode = self._stat(path).st_mode & 0o777 if existing else 0o600
        if mode & 0o111:
            raise PermissionError
        with self.sftp.open(stage, "wx") as dest:
            self.sftp.chmod(stage, 0o600)
            dest.write(data)
        self.sftp.chmod(stage, mode)

    def commit(self, stage, path, existing):
        if existing:
            self.sftp.posix_rename(stage, path)
        else:
            self.sftp.rename(stage, path)

    def discard(self, stage):
        self.sftp.remove(stage)

    def execute(self, cmd, timeout):
        deadline = time.monotonic() + timeout
        out, err = bytearray(), bytearray()
        with self.client.get_transport().open_session(timeout=timeout) as channel:
            # Paramiko's exec request itself may block before the first byte.
            timer = threading.Timer(max(0, deadline - time.monotonic()), channel.close)
            timer.daemon = True
            timer.start()
            try:
                channel.exec_command(cmd)
                self.caps["exec"] = True
                channel.shutdown_write()
                while time.monotonic() < deadline:
                    if channel.recv_ready():
                        out.extend(channel.recv(8192))
                    if channel.recv_stderr_ready():
                        err.extend(channel.recv_stderr(8192))
                    if len(out) + len(err) > 65536:
                        raise OverflowError
                    if (
                        (channel.eof_received or channel.closed)
                        and channel.exit_status_ready()
                        and not channel.recv_ready()
                        and not channel.recv_stderr_ready()
                    ):
                        code = channel.recv_exit_status()
                        if code < 0:
                            raise ConnectionError
                        return out.decode(errors="replace"), err.decode(errors="replace"), code
                    time.sleep(0.01)
                raise TimeoutError
            except paramiko.SSHException:
                if time.monotonic() >= deadline:
                    raise TimeoutError from None
                raise PermissionError from None
            finally:
                timer.cancel()
