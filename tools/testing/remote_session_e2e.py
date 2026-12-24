"""Linux loopback acceptance check for the six remote tools.

Run directly in the project environment. Starts private HTTP and SSH listeners,
uses OpenSSH's SFTP subsystem in a temporary directory, and substitutes a USB
device simulator for the adb executable. Never uses operator logins or hardware.
"""

import asyncio
import contextlib
import io
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch
from wsgiref.simple_server import make_server

import paramiko
import uvicorn
from django.core.wsgi import get_wsgi_application
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

if __name__ != "__main__":
    raise RuntimeError("Run as a standalone acceptance check")

os.environ.update(
    IOTSPLOIT_MCP_READONLY="0",
    DJANGO_SETTINGS_MODULE="iotsploit_django.settings.dev",
)
wsgi = get_wsgi_application()
from iotsploit_django.tools.adb_mgr import ADB_Mgr
from iotsploit_mcp import remote_login
from iotsploit_mcp.sat_fastmcp import mcp


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    s.settimeout(0.3)
    return s


key = paramiko.RSAKey.generate(2048)
hostkey = paramiko.RSAKey.generate(2048)
pwd = secrets.token_hex(12)


class Server(paramiko.ServerInterface):
    def check_auth_password(self, user, password):
        return paramiko.AUTH_SUCCESSFUL if user == "demo" and password == pwd else paramiko.AUTH_FAILED

    def check_auth_publickey(self, user, signer):
        return paramiko.AUTH_SUCCESSFUL if user == "demo" and signer == key else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, ch, cmd):
        def respond():
            time.sleep(0.04)
            if cmd == b"pwd":
                ch.sendall(b".")
                ch.send_exit_status(0)
            elif cmd == b"uname -r":
                ch.sendall(subprocess.check_output(["uname", "-r"]))
                ch.send_exit_status(0)
            else:
                ch.send_stderr(b"test failure")
                ch.send_exit_status(7)
            ch.close()

        threading.Thread(target=respond, daemon=True).start()
        return True


class Sftp(paramiko.SubsystemHandler):
    def start_subsystem(self, name, transport, ch):
        with subprocess.Popen(
            ["/usr/lib/openssh/sftp-server"], cwd=base, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
        ) as proc:

            def output():
                while data := proc.stdout.read(32768):
                    ch.sendall(data)

            t = threading.Thread(target=output, daemon=True)
            t.start()
            while data := ch.recv(32768):
                proc.stdin.write(data)
            proc.stdin.close()
            t.join(3)


def ssh_loop():
    while not stop.is_set():
        try:
            conn, _ = ss.accept()
        except socket.timeout:
            continue
        tr = paramiko.Transport(conn)
        tr.add_server_key(hostkey)
        tr.set_subsystem_handler("sftp", Sftp)
        tr.start_server(server=Server())
        channels = []
        while tr.is_active() and not stop.is_set():
            c = tr.accept(0.2)
            if c:
                channels.append(c)
        tr.close()


def login(args):
    with (
        patch.object(sys, "argv", ["remote_login", *args]),
        patch.object(remote_login, "getpass", return_value=pwd),
        contextlib.redirect_stdout(io.StringIO()) as out,
    ):
        remote_login.main()
        return out.getvalue().split()[-1]


async def scenario():
    global hostkey
    async with streamablehttp_client(f"http://127.0.0.1:{port}/mcp") as (r, w, _), ClientSession(r, w) as client:
        await client.initialize()
        tools = {t.name for t in (await client.list_tools()).tools if t.name.startswith("remote_")}
        assert len(tools) == 10, tools

        async def call(name, err=None, **args):
            res = await client.call_tool("remote_" + name, args)
            val = json.loads(res.content[0].text)
            assert val.get("error") == err, (name, val.get("error"), err)
            return val

        ssh = ["ssh", "127.0.0.1", "demo", "--port", str(ss.getsockname()[1])]
        for kind, args in [
            ("password", ssh),
            ("key", ssh + ["--key", str(keyfile)]),
            ("ADB USB simulator", ["adb", "USB01"]),
            ("ADB TCP/IP simulator", ["adb", "192.168.78.166:5555"]),
        ]:
            ticket = login(args)
            opened = await call("open", ticket=ticket)
            assert opened["caps"] == {"files": True, "exec": True}
            sid = opened["session_id"]
            sessions = await call("sessions")
            assert any(s["sid"] == sid for s in sessions["sessions"])
            await call("open", "invalid_session", ticket=ticket)
            path = "note.txt"
            assert "note.txt" in (await call("list", sid=sid))["entries"]
            before = await call("read", sid=sid, path=path)
            await call("read", "invalid_input", sid=sid, path="../note.txt")
            if kind == "password":
                await call("write", "missing", sid=sid, path="absent/note.txt", text="test")
                assert not (base / "absent").exists()
                await call("read", "denied", sid=sid, path="link.txt")
                await call("pull", "denied", sid=sid, remote_path="link.txt")
            await call("write", "conflict", sid=sid, path=path, text="bad", base_sha="stale")
            val = await call("write", sid=sid, path=path, text="中文 " + kind, base_sha=before["sha256"])
            after = await call("read", sid=sid, path=path)
            assert after["text"] == "中文 " + kind and after["sha256"] == val["sha256"]
            await call("write", sid=sid, path=kind.split()[0] + ".txt", text="created")
            # Binary pull & push round-trip
            pulled_copy = base / f"pulled_{kind.split()[0]}.bin"
            pulled = await call("pull", sid=sid, remote_path="blob.bin", local_path=str(pulled_copy))
            assert pulled_copy.read_bytes() == binary_payload
            assert pulled["size_bytes"] == len(binary_payload)
            assert pulled["download_url"].startswith("/api/download_file/")
            pushed = await call("push", sid=sid, remote_path="pushed.bin", local_path=str(pulled_copy))
            assert pushed["size_bytes"] == len(binary_payload)
            assert pushed["sha256"] == pulled["sha256"]
            assert (base / "pushed.bin").read_bytes() == binary_payload
            result = await call("exec", sid=sid, cmd="uname -r")
            assert result["stdout"].strip() and result["exit_code"] == 0
            if kind == "ADB USB simulator":
                (base / "disconnect").touch()
                await call("list", "disconnected", sid=sid)
            else:
                if kind == "password":
                    result = await call("exec", sid=sid, cmd="uptime")
                    assert result["exit_code"] == 7 and result["stderr"] == "test failure"
                await call("close", sid=sid)
            await call("read", "invalid_session", sid=sid, path=path)
            print("PASS", kind, flush=True)
        hostkey = paramiko.RSAKey.generate(2048)
        try:
            login(ssh)
        except SystemExit as exc:
            assert "login_failed" in str(exc)
        else:
            raise AssertionError("Changed key accepted")
        print("PASS changed host key", flush=True)
        assert not list(base.glob("stage_*"))


with tempfile.TemporaryDirectory() as td:
    base = Path(td)
    os.environ["HOME"] = td
    keyfile = base / ".private"
    key.write_private_key_file(str(keyfile), password=pwd)
    binary_payload = bytes(range(256)) * 16
    (base / "note.txt").write_text("input")
    (base / "blob.bin").write_bytes(binary_payload)
    (base / "link.txt").symlink_to("note.txt")
    fake = base / "adb"
    fake.write_text("""#!/usr/bin/env python3
import sys,pathlib,subprocess,shutil
p=pathlib.Path(__file__).parent
a=sys.argv[1:]
if a==['devices','-l']:
    print('List of devices attached')
    print('USB02 device usb:1-4 transport_id:5')
    print('192.168.78.166:5555 device product:vw_b model:vw_b device:vw_b transport_id:9')
    if not (p/'disconnect').exists(): print('USB01 device usb:1-3 transport_id:4')
    sys.exit(0)
assert a[0]=='-s' and a[1] in ('USB01', '192.168.78.166:5555')
if a[2]=='push':
    shutil.copy(a[3], p/pathlib.Path(a[4]).name)
elif a[2]=='pull':
    src = p/pathlib.Path(a[3]).name
    if not src.exists():
        sys.stderr.write(f"adb: error: remote object '{a[3]}' does not exist\\n")
        sys.exit(1)
    shutil.copy(src, a[4])
else:
    assert a[2:4]==['shell','-T'] and 'id -u' in a[4]
    cmd=a[4].split('; ',1)[1].replace('/sdcard/Download/',str(p)+'/').split()
    assert cmd[0] in ('ls','true','head','mv','rm','uname')
    sys.exit(subprocess.run(cmd,cwd=p).returncode)
""")
    fake.chmod(0o700)
    manager = object.__new__(ADB_Mgr)
    manager._adb_path = str(fake)
    ADB_Mgr.Instance = staticmethod(lambda: manager)
    ss = listener()
    stop = threading.Event()
    sthread = threading.Thread(target=ssh_loop, daemon=True)
    sthread.start()
    django = make_server("127.0.0.1", 0, wsgi)
    os.environ["IOTSPLOIT_DJANGO_API_BASE_URL"] = f"http://127.0.0.1:{django.server_port}"
    threading.Thread(target=django.serve_forever, daemon=True).start()
    sock = listener()
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(mcp.streamable_http_app(), log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        for i in range(100):
            if server.started:
                break
            time.sleep(0.05)
        asyncio.run(scenario())
    finally:
        server.should_exit = True
        thread.join(3)
        django.shutdown()
        django.server_close()
        stop.set()
        sthread.join(2)
        ss.close()
