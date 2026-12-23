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
