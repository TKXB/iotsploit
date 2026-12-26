"""Remote sessions must stay local, single-owner and bound to the selected device."""

import os
import subprocess
from unittest.mock import Mock

import django
import pytest
from django.apps import apps
from django.test import Client

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from iotsploit_django.tools.adb_mgr import SessionADB, _ADBDevice
from iotsploit_django.view_handlers import remote_session_views as views

pytestmark = pytest.mark.contract


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setattr(views, "_sessions", {})
    client = Client()

    def send(action, **body):
        return client.post(f"/api/remote/{action}/", body, content_type="application/json").json()

    return send


def test_ticket_exchanged_once_and_idle_session_rejected(api, monkeypatch):
    remote = Mock(caps={"files": True})
    monkeypatch.setattr("iotsploit_django.tools.ssh_mgr.SessionSSH", lambda: remote)
    monkeypatch.setattr(views.threading, "Timer", Mock())
    ticket = api("login", transport="ssh")["ticket"]
    sid = api("open", ticket=ticket)["session_id"]
    assert sid != ticket
    assert api("open", ticket=ticket)["error"] == "invalid_session"
    session = views._sessions[sid]
    session.expires = 0
    assert api("read", sid=sid, path="note.txt")["error"] == "invalid_session"
    views._expire(sid, session)
    remote.close.assert_called_once()


@pytest.mark.parametrize(
    "headers",
    [
        {"REMOTE_ADDR": "192.0.2.1"},
        {"HTTP_ORIGIN": "https://example.org"},
        {"HTTP_X_FORWARDED_FOR": "192.0.2.2"},
    ],
)
def test_local_auth_required(api, headers):
    assert Client().post("/api/remote/open/", {}, content_type="application/json", **headers).status_code == 403


@pytest.mark.parametrize("path", ["../x", "/x", "a//b", ".ssh/key", "x;pwd", "", None])
def test_bad_path_never_reaches_transport(api, path):
    remote = Mock()
    views._sessions["sid"] = views.Session(remote, pending=False)
    assert api("read", sid="sid", path=path)["error"] == "invalid_input"
    remote.read.assert_not_called()


def test_write_rechecks_version_after_staging(api):
    remote = Mock()
    remote.read.side_effect = [b"old", b"new", b"changed"]
    views._sessions["sid"] = views.Session(remote, pending=False)
    assert api("write", sid="sid", path="note.txt", text="new")["error"] == "conflict"
    remote.commit.assert_not_called()
    remote.discard.assert_called_once()


def test_exec_allows_arbitrary_commands_and_rejects_empty(api):
    remote = Mock(caps={"exec": True})
    remote.execute.return_value = ("eth0: 10.8.0.3\n", "", 0)
    views._sessions["sid"] = views.Session(remote, pending=False)
    assert api("exec", sid="sid", cmd="   ")["error"] == "invalid_input"
    res = api("exec", sid="sid", cmd="ifconfig")
    assert res["status"] == "ok"
    assert res["stdout"] == "eth0: 10.8.0.3\n"
    remote.execute.assert_called_once_with("ifconfig", 30)


def test_diagnostic_timeout_invalidates_connection(api):
    remote = Mock(caps={"exec": True})
    remote.execute.side_effect = subprocess.TimeoutExpired("pwd", 1)
    views._sessions["sid"] = views.Session(remote, pending=False)
    assert api("exec", sid="sid", cmd="pwd", timeout=31)["error"] == "denied"
    assert api("exec", sid="sid", cmd="pwd", timeout=1)["error"] == "timeout"
    assert api("exec", sid="sid", cmd="pwd")["error"] == "invalid_session"
    remote.close.assert_called_once()


def test_adb_rejects_reconnected_transport(monkeypatch):
    manager = Mock()
    manager.list_devices.side_effect = [[_ADBDevice("test", "device", str(i), "usb")] for i in (1, 1, 2)]
    monkeypatch.setattr("iotsploit_django.tools.adb_mgr.ADB_Mgr.Instance", lambda: manager)
    monkeypatch.setattr(SessionADB, "_run", Mock(return_value=subprocess.CompletedProcess([], 0, b"", b"")))
    session = SessionADB("test")
    with pytest.raises(ConnectionError):
        session.check()


def test_adb_refuses_root_shell(monkeypatch):
    manager = Mock()
    manager.list_devices.return_value = [_ADBDevice("test", "device", "1", "usb")]
    monkeypatch.setattr("iotsploit_django.tools.adb_mgr.ADB_Mgr.Instance", lambda: manager)
    monkeypatch.setattr(SessionADB, "_run", Mock(return_value=subprocess.CompletedProcess([], 125, b"", b"")))
    with pytest.raises(ConnectionError):
        SessionADB("test")
    manager.connect_dev.assert_not_called()


def test_adb_allows_tcpip_transport_without_usb_field(monkeypatch):
    manager = Mock()
    manager.list_devices.side_effect = [
        [_ADBDevice("192.168.78.166:5555", "device", "1", "")],
        [_ADBDevice("192.168.78.166:5555", "device", "1", "")],
        [_ADBDevice("192.168.78.166:5555", "device", "2", "")],
    ]
    monkeypatch.setattr("iotsploit_django.tools.adb_mgr.ADB_Mgr.Instance", lambda: manager)
    monkeypatch.setattr(SessionADB, "_run", Mock(return_value=subprocess.CompletedProcess([], 0, b"", b"")))
    session = SessionADB("192.168.78.166:5555")
    assert session.target_label == "192.168.78.166:5555"
    with pytest.raises(ConnectionError):
        session.check()


def test_adb_remote_server_isolation_and_no_fallback(api, monkeypatch):
    """Remote ADB server sessions pass -H/-P everywhere and never fall back to another server."""
    server_devices = {
        (None, None): [_ADBDevice("58434cd2", "device", "1", "usb-local")],
        ("192.168.1.1", 5555): [_ADBDevice("58434cd2", "device", "2", "usb-remote")],
    }
    manager = Mock(_adb_path="/usr/bin/adb")
    manager.list_devices.side_effect = lambda *, host=None, port=None: list(server_devices.get((host, port), []))
    monkeypatch.setattr("iotsploit_django.tools.adb_mgr.ADB_Mgr.Instance", lambda: manager)
    monkeypatch.setattr(views.threading, "Timer", Mock())

    cmds = []

    def fake_subprocess_run(cmd, **kwargs):
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

    monkeypatch.setattr("iotsploit_django.tools.adb_mgr.subprocess.run", fake_subprocess_run)

    login_res = api("login", transport="adb", serial="58434cd2", host="192.168.1.1", port=5555)
    assert login_res["status"] == "ok"
    sid = api("open", ticket=login_res["ticket"])["session_id"]

    sessions_res = api("sessions")
    assert any(s["target"] == "58434cd2@192.168.1.1:5555" for s in sessions_res["sessions"])

    exec_res = api("exec", sid=sid, cmd="id")
    assert exec_res["status"] == "ok"
    assert cmds[0][:6] == ["/usr/bin/adb", "-H", "192.168.1.1", "-P", "5555", "-s"]
    assert cmds[0][6] == "58434cd2"

    # Drop the remote server while the local server still has the same serial:
    # the session must fail with disconnected, never falling back to local.
    server_devices[("192.168.1.1", 5555)] = []
    assert api("exec", sid=sid, cmd="id")["error"] == "disconnected"
    assert api("exec", sid=sid, cmd="id")["error"] == "invalid_session"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"serial": "-s"},
        {"serial": "58434cd2", "host": ""},
        {"serial": "58434cd2", "host": "-bad"},
        {"serial": "58434cd2", "host": "192.168.1.1;id"},
        {"serial": "58434cd2", "port": 0},
        {"serial": "58434cd2", "port": 70000},
        {"serial": "58434cd2", "port": "5555"},
    ],
)
def test_adb_rejects_invalid_server_params(api, kwargs):
    assert api("login", transport="adb", **kwargs)["error"] == "invalid_input"


@pytest.mark.parametrize("path", ["../x", "a//b", "a/./b", "x;pwd", "bad\nname", "", "dir/", None])
def test_pull_push_rejects_bad_remote_paths(api, path):
    remote = Mock(caps={"files": True})
    views._sessions["sid"] = views.Session(remote, pending=False, transport_type="ssh", target_label="u@h:22")
    assert api("pull", sid="sid", remote_path=path)["error"] == "invalid_input"
    assert api("push", sid="sid", remote_path=path, local_path="/tmp/x")["error"] == "invalid_input"
    remote.pull.assert_not_called()
    remote.push.assert_not_called()


def test_pull_and_push_binary_and_sessions_list(api, tmp_path, monkeypatch):
    from iotsploit_django.tools.file_obfuscator_service import FileManager
    from iotsploit_django.view_handlers import file_views

    fm = FileManager(str(tmp_path / "uploads"))
    monkeypatch.setattr(file_views, "file_manager", fm)

    payload = b"\x00\x01\xfe\xffbinary-blob"

    def fake_pull(remote_path, dest_path, limit):
        with open(dest_path, "wb") as fh:
            fh.write(payload)
        return len(payload), views._digest(payload)

    def fake_push(src_path, remote_path, limit):
        data = open(src_path, "rb").read()
        return len(data), views._digest(data)

    remote = Mock(caps={"files": True, "exec": True}, default_dir="/sdcard/Download")
    remote.pull.side_effect = fake_pull
    remote.push.side_effect = fake_push
    views._sessions["sid1"] = views.Session(
        remote,
        pending=False,
        transport_type="adb",
        target_label="192.168.78.166:5555",
    )

    sessions = api("sessions")
    assert sessions["status"] == "ok"
    assert len(sessions["sessions"]) == 1
    assert sessions["sessions"][0]["sid"] == "sid1"
    assert sessions["sessions"][0]["transport"] == "adb"
    assert sessions["sessions"][0]["target"] == "192.168.78.166:5555"

    out_copy = tmp_path / "copied.bin"
    pulled = api("pull", sid="sid1", remote_path="/data/local/tmp/dump.bin", local_path=str(out_copy))
    assert pulled["status"] == "ok"
    assert pulled["direction"] == "pull"
    assert pulled["filename"] == "dump.bin"
    assert pulled["size_bytes"] == len(payload)
    assert pulled["sha256"] == views._digest(payload)
    assert pulled["download_url"].startswith("/api/download_file/remote_transfers/")
    assert out_copy.read_bytes() == payload

    pushed_from_upload = api("push", sid="sid1", remote_path="/data/local/tmp/reup.bin", file_path=pulled["file_path"])
    assert pushed_from_upload["status"] == "ok"
    assert pushed_from_upload["direction"] == "push"
    assert pushed_from_upload["size_bytes"] == len(payload)
    assert pushed_from_upload["sha256"] == views._digest(payload)

    pushed_from_local = api("push", sid="sid1", remote_path="/sdcard/Download/local.bin", local_path=str(out_copy))
    assert pushed_from_local["status"] == "ok"
    assert pushed_from_local["sha256"] == views._digest(payload)

    # Reject providing neither or both source fields
    assert api("push", sid="sid1", remote_path="/tmp/x.bin")["error"] == "invalid_input"
    assert api("push", sid="sid1", remote_path="/tmp/x.bin", local_path=str(out_copy), file_path=pulled["file_path"])["error"] == "invalid_input"


def test_pull_enforces_size_limit(api, monkeypatch):
    remote = Mock(caps={"files": True})
    remote.pull.side_effect = OverflowError
    views._sessions["sid1"] = views.Session(remote, pending=False, transport_type="ssh", target_label="u@h:22")
    assert api("pull", sid="sid1", remote_path="/tmp/huge.bin")["error"] == "size_limit"


def test_assistant_ws_consumer_handles_remote_list_pull_push_close(tmp_path, monkeypatch):
    import asyncio

    from iotsploit_django.tools.file_obfuscator_service import FileManager
    from iotsploit_django.view_handlers import file_views
    from iotsploit_django.websocket.ai_assistant_consumer_impl import AIAssistantConsumer

    monkeypatch.setattr(views, "_sessions", {})
    fm = FileManager(str(tmp_path / "uploads"))
    monkeypatch.setattr(file_views, "file_manager", fm)

    payload = b"\x7fELFbinary"

    def fake_pull(remote_path, dest_path, limit):
        with open(dest_path, "wb") as fh:
            fh.write(payload)
        return len(payload), views._digest(payload)

    def fake_push(src_path, remote_path, limit):
        data = open(src_path, "rb").read()
        return len(data), views._digest(data)

    remote = Mock(caps={"files": True, "exec": True}, default_dir="/sdcard/Download")
    remote.list_detailed.return_value = [{"name": "app.bin", "is_dir": False, "size": len(payload)}]
    remote.pull.side_effect = fake_pull
    remote.push.side_effect = fake_push
    views._sessions["sid-ws"] = views.Session(
        remote,
        pending=False,
        transport_type="adb",
        target_label="192.168.78.166:5555",
    )

    sent = []

    class FakeConsumer(AIAssistantConsumer):
        def __init__(self):
            self.client_key = "testclient"
            self.selected = None

        async def send_json(self, content, close=False):
            sent.append(content)

    async def run():
        consumer = FakeConsumer()
        await consumer.receive_json({"type": "remote.sessions"})
        await consumer.receive_json({"type": "remote.list", "request_id": "r-list", "sid": "sid-ws", "path": "."})
        await asyncio.gather(*tuple(consumer._remote_tasks))
        await consumer.receive_json(
            {"type": "remote.pull", "request_id": "r-pull", "sid": "sid-ws", "remote_path": "/sdcard/Download/app.bin"}
        )
        await asyncio.gather(*tuple(consumer._remote_tasks))
        pulled = next(m for m in sent if m.get("request_id") == "r-pull")
        await consumer.receive_json(
            {
                "type": "remote.push",
                "request_id": "r-push",
                "sid": "sid-ws",
                "remote_path": "/data/local/tmp/app.bin",
                "file_path": pulled["file_path"],
                "filename": "app.bin",
            }
        )
        await asyncio.gather(*tuple(consumer._remote_tasks))
        await consumer.receive_json({"type": "remote.close", "sid": "sid-ws"})
        await asyncio.gather(*tuple(consumer._remote_tasks))

    asyncio.run(run())

    assert sent[0]["type"] == "remote.sessions"
    assert sent[0]["sessions"][0]["sid"] == "sid-ws"
    list_msg = next(m for m in sent if m.get("request_id") == "r-list")
    assert list_msg["status"] == "ok" and list_msg["items"][0]["name"] == "app.bin"
    pull_msg = next(m for m in sent if m.get("request_id") == "r-pull")
    assert pull_msg["status"] == "ok" and pull_msg["download_url"].startswith("/api/download_file/")
    push_msg = next(m for m in sent if m.get("request_id") == "r-push")
    assert push_msg["status"] == "ok" and push_msg["sha256"] == views._digest(payload)
    assert sent[-1] == {"type": "remote.sessions", "sessions": []}
    remote.close.assert_called_once()


def test_websocket_remote_pull_does_not_block_turn_cancel(monkeypatch):
    import asyncio
    import threading
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from iotsploit_django.websocket import ai_assistant_consumer_impl as consumer_mod

    started = threading.Event()
    release = threading.Event()

    def slow_action(action, payload):
        started.set()
        release.wait(timeout=5)
        return {"status": "ok", "filename": "fw.bin"}

    cancel_mock = AsyncMock()
    monkeypatch.setattr(consumer_mod, "execute_remote_action", slow_action)
    monkeypatch.setattr(consumer_mod, "list_active_sessions", lambda: [])
    monkeypatch.setattr(consumer_mod.store, "load", AsyncMock(return_value=SimpleNamespace(id="sess-1")))
    monkeypatch.setattr(consumer_mod.runtime, "cancel", cancel_mock)

    sent = []

    class FakeConsumer(consumer_mod.AIAssistantConsumer):
        def __init__(self):
            self.client_key = "testclient"
            self.selected = "sess-1"

        async def send_json(self, content, close=False):
            sent.append(content)

    async def run():
        consumer = FakeConsumer()
        await consumer.receive_json(
            {"type": "remote.pull", "request_id": "r-slow", "sid": "sid-1", "remote_path": "/tmp/fw.bin"}
        )
        await asyncio.to_thread(started.wait, 2)
        await consumer.receive_json({"type": "turn.cancel", "session_id": "sess-1"})
        cancel_mock.assert_awaited_once_with("sess-1")
        assert not any(m.get("request_id") == "r-slow" for m in sent)
        release.set()
        await asyncio.gather(*tuple(consumer._remote_tasks))

    asyncio.run(run())

    pull_msg = next(m for m in sent if m.get("request_id") == "r-slow")
    assert pull_msg["type"] == "remote.transfer.result"
    assert pull_msg["status"] == "ok"


def test_websocket_remote_action_exception_emits_matching_request_id(monkeypatch):
    import asyncio

    from iotsploit_django.websocket import ai_assistant_consumer_impl as consumer_mod

    def boom(action, payload):
        raise RuntimeError(f"unexpected {action} crash")

    monkeypatch.setattr(consumer_mod, "execute_remote_action", boom)
    monkeypatch.setattr(consumer_mod, "list_active_sessions", lambda: [])

    sent = []

    class FakeConsumer(consumer_mod.AIAssistantConsumer):
        def __init__(self):
            self.client_key = "testclient"
            self.selected = None

        async def send_json(self, content, close=False):
            sent.append(content)

    async def run():
        consumer = FakeConsumer()
        await consumer.receive_json({"type": "remote.list", "request_id": "req-list", "sid": "sid-1", "path": "/tmp"})
        await consumer.receive_json(
            {"type": "remote.pull", "request_id": "req-pull", "sid": "sid-1", "remote_path": "/tmp/a.bin"}
        )
        await asyncio.gather(*tuple(consumer._remote_tasks))

    asyncio.run(run())

    list_msg = next(m for m in sent if m.get("request_id") == "req-list")
    assert list_msg["type"] == "remote.list.result"
    assert list_msg["status"] == "error"
    assert list_msg["error"] == "transport_error"

    pull_msg = next(m for m in sent if m.get("request_id") == "req-pull")
    assert pull_msg["type"] == "remote.transfer.result"
    assert pull_msg["status"] == "error"
    assert pull_msg["error"] == "transport_error"


def test_websocket_disconnect_cancels_inflight_remote_tasks(monkeypatch):
    import asyncio

    from iotsploit_django.websocket import ai_assistant_consumer_impl as consumer_mod

    async def hang_list(self, data):
        await asyncio.Event().wait()

    monkeypatch.setattr(consumer_mod.AIAssistantConsumer, "_run_remote_list", hang_list)

    class FakeConsumer(consumer_mod.AIAssistantConsumer):
        def __init__(self):
            self.client_key = "testclient"
            self.selected = None

        async def send_json(self, content, close=False):
            pass

    async def run():
        consumer = FakeConsumer()
        await consumer.receive_json({"type": "remote.list", "request_id": "req-hang", "sid": "sid-1", "path": "."})
        tasks = tuple(consumer._remote_tasks)
        assert len(tasks) == 1
        await consumer.disconnect(1000)
        results = await asyncio.gather(*tasks, return_exceptions=True)
        assert isinstance(results[0], asyncio.CancelledError)
        assert not consumer._remote_tasks

    asyncio.run(run())
