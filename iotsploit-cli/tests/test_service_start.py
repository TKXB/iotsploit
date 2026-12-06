"""Service startup uses one endpoint selection for listeners and their clients."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import cmd2
import pytest

from iotsploit_cli.commands import django_commands
from iotsploit_cli.commands.django_commands import DjangoCommands


pytestmark = pytest.mark.unit


class Process:
    def __init__(self, command, **kwargs):
        self.command = command
        self.kwargs = kwargs
        self.terminated = False
        self.killed = False

    def poll(self):
        return 0 if self.terminated else None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True
        self.terminated = True


class StubbornProcess(Process):
    """A process whose poll() still reports running after SIGTERM and SIGKILL."""

    def terminate(self):
        pass

    def kill(self):
        self.killed = True


class ServiceHarness(DjangoCommands):
    def __init__(self):
        self.django_server_process = None
        self.daphne_server_process = None
        self.mcp_bridge_process = None
        self.celery_worker_process = None
        self.interactive_worker_process = None
        self.streaming_worker_process = None
        self.errors = []

    def poutput(self, _message):
        return None

    def perror(self, message):
        self.errors.append(message)

    def pwarning(self, _message):
        return None

    def _check_redis_available(self):
        return True, "Redis is available"


class LegacyShell(cmd2.Cmd, DjangoCommands):
    def __init__(self):
        super().__init__()
        self.options = None

    def _start_services(self, **options):
        self.options = options


@pytest.fixture
def launched(monkeypatch):
    processes = []
    posts = []

    def popen(command, **kwargs):
        process = Process(command, **kwargs)
        processes.append(process)
        return process

    def post(url, **_kwargs):
        posts.append(url)
        return SimpleNamespace(status_code=200, text="")

    monkeypatch.setattr(django_commands.subprocess, "Popen", popen)
    monkeypatch.setattr("requests.post", post)
    monkeypatch.setenv("IOTSPLOIT_SERVICE_LOG_TO_CONSOLE", "1")
    monkeypatch.setenv("IOTSPLOIT_DJANGO_API_BASE_URL", "original-api")
    monkeypatch.setenv("IOTSPLOIT_DJANGO_WS_BASE_URL", "original-ws")
    monkeypatch.setenv("IOTSPLOIT_MCP_URL", "original-mcp")
    return processes, posts


@pytest.mark.parametrize("mcp_port", [9900, 19900])
def test_local_runtime_launches_one_mcp_listener(monkeypatch, launched, mcp_port):
    processes, posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="local"))
    shell = ServiceHarness()

    result = shell._start_services(
        host="0.0.0.0",
        api_port=8080,
        ws_port=8081,
        mcp_host="0.0.0.0",
        mcp_port=mcp_port,
    )

    assert result is True
    assert [process.command for process in processes] == [
        [
            django_commands.sys.executable,
            "-m",
            "daphne",
            "--verbosity",
            "0",
            "-e",
            "tcp:8080:interface=0.0.0.0",
            "-e",
            "tcp:8081:interface=0.0.0.0",
            "iotsploit_django.asgi:application",
        ],
        [
            django_commands.sys.executable,
            "-m",
            "iotsploit_mcp.cli",
            "http",
            "--host",
            "0.0.0.0",
            "--port",
            str(mcp_port),
        ],
    ]
    assert posts == ["http://127.0.0.1:8080/api/initialize_devices/"]
    assert processes[0].kwargs["env"]["IOTSPLOIT_MCP_URL"] == f"http://127.0.0.1:{mcp_port}/mcp"
    assert processes[1].kwargs["env"]["IOTSPLOIT_DJANGO_API_BASE_URL"] == "http://127.0.0.1:8080"


def test_distributed_runtime_applies_custom_api_and_websocket_endpoints(monkeypatch, launched):
    processes, _posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="distributed"))
    shell = ServiceHarness()

    result = shell._start_services(
        host="192.0.2.20",
        api_port=8080,
        ws_port=8081,
        mcp_host="127.0.0.1",
        mcp_port=19900,
    )

    assert result is True
    assert processes[0].command[-1] == "192.0.2.20:8080"
    assert processes[1].command == [
        django_commands.sys.executable,
        "-m",
        "daphne",
        "-b",
        "192.0.2.20",
        "-p",
        "8081",
        "iotsploit_django.asgi:application",
    ]


def test_duplicate_ports_fail_before_processes_start(launched):
    processes, _posts = launched
    shell = ServiceHarness()

    result = shell._start_services(
        host="127.0.0.1",
        api_port=8888,
        ws_port=8888,
        mcp_host="127.0.0.1",
        mcp_port=9900,
    )

    assert result is False
    assert processes == []
    assert shell.errors == ["--api-port, --ws-port, and --mcp-port must use distinct ports"]


def test_legacy_runserver_accepts_the_shared_endpoint_options():
    shell = LegacyShell()

    shell.onecmd_plus_hooks("runserver --host 192.0.2.20 --api-port 8080 --ws-port 8081 --mcp-port 19900")

    assert shell.options == {
        "host": "192.0.2.20",
        "api_port": 8080,
        "ws_port": 8081,
        "mcp_host": "127.0.0.1",
        "mcp_port": 19900,
    }


def test_stop_uses_the_selected_api_endpoint(launched):
    _processes, posts = launched
    shell = ServiceHarness()
    shell.daphne_server_process = Process([])
    shell._service_api_base_url = "http://192.0.2.20:8080"

    shell.do_stop_server("")

    assert posts == ["http://192.0.2.20:8080/api/cleanup_devices/"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux desktop startup credential")
def test_loopback_start_passes_private_package_credential_to_django_only(monkeypatch, tmp_path, launched):
    processes, _posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="local"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))

    ServiceHarness()._start_services(
        host="127.0.0.1", api_port=8888, ws_port=9999, mcp_host="127.0.0.1", mcp_port=9900,
    )

    descriptor = tmp_path / "iotsploit" / "local-plugin-packages"
    api, ws, token = descriptor.read_text().splitlines()
    assert (api, ws) == ("http://127.0.0.1:8888", "ws://127.0.0.1:9999")
    assert descriptor.stat().st_mode & 0o777 == 0o600
    assert processes[0].kwargs["env"]["IOTSPLOIT_PLUGIN_PACKAGES_HTTP_TOKEN"] == token
    assert "IOTSPLOIT_PLUGIN_PACKAGES_HTTP_TOKEN" not in processes[1].kwargs["env"]


@pytest.mark.skipif(django_commands.os.name != "posix", reason="POSIX process groups")
@pytest.mark.parametrize("group_member_alive", [False, True])
def test_mcp_group_shutdown_reaps_exited_leader(monkeypatch, group_member_alive):
    leader = SimpleNamespace(pid=123, returncode=None)

    def poll():
        leader.returncode = -django_commands.signal.SIGTERM
        return leader.returncode

    def killpg(pid, sig):
        assert (pid, sig) == (leader.pid, 0)
        if leader.returncode is not None and not group_member_alive:
            raise ProcessLookupError

    leader.poll = poll
    monkeypatch.setattr(django_commands.os, "killpg", killpg)

    stopped = django_commands._wait_for_exit(leader, group=True, timeout=0)

    assert stopped is (not group_member_alive)
    assert leader.returncode == -django_commands.signal.SIGTERM


def test_restart_stops_then_starts_and_remembers_endpoints(monkeypatch, launched):
    processes, _posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="local"))
    shell = ServiceHarness()
    previous = Process([])
    shell.daphne_server_process = previous
    endpoints = {
        "host": "0.0.0.0",
        "api_port": 8080,
        "ws_port": 8081,
        "mcp_host": "127.0.0.1",
        "mcp_port": 19900,
    }

    result = shell._restart_services(**endpoints)

    assert result is True
    assert previous.terminated is True
    assert shell.daphne_server_process is not previous
    assert len(processes) == 2
    assert shell._service_start_options == endpoints


def test_restart_aborts_when_shutdown_is_not_confirmed(monkeypatch, launched):
    processes, _posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="local"))
    monkeypatch.setattr(django_commands, "SHUTDOWN_TIMEOUT", 0.05)
    monkeypatch.setattr(django_commands, "KILL_TIMEOUT", 0.05)
    shell = ServiceHarness()
    stubborn = StubbornProcess([])
    shell.django_server_process = stubborn

    result = shell._restart_services(
        host="127.0.0.1", api_port=8888, ws_port=9999, mcp_host="127.0.0.1", mcp_port=19000,
    )

    assert result is False
    assert shell.django_server_process is stubborn
    assert stubborn.killed is True
    assert processes == []
    assert shell.errors == ["Could not confirm all services stopped; restart aborted."]


def test_restart_validates_endpoints_before_stopping(launched):
    _processes, _posts = launched
    shell = ServiceHarness()
    running = Process([])
    shell.daphne_server_process = running

    result = shell._restart_services(
        host="127.0.0.1", api_port=8888, ws_port=8888, mcp_host="127.0.0.1", mcp_port=9900,
    )

    assert result is False
    assert running.terminated is False
    assert shell.daphne_server_process is running
    assert shell.errors == ["--api-port, --ws-port, and --mcp-port must use distinct ports"]


def test_successful_start_remembers_endpoints(monkeypatch, launched):
    _processes, _posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="local"))
    shell = ServiceHarness()

    result = shell._start_services(
        host="0.0.0.0", api_port=8080, ws_port=8081, mcp_host="127.0.0.1", mcp_port=19900,
    )

    assert result is True
    assert shell._service_start_options == {
        "host": "0.0.0.0",
        "api_port": 8080,
        "ws_port": 8081,
        "mcp_host": "127.0.0.1",
        "mcp_port": 19900,
    }


def test_failed_initialization_preserves_remembered_endpoints(monkeypatch, launched):
    _processes, _posts = launched
    monkeypatch.setattr(django_commands, "settings", SimpleNamespace(IOTSPLOIT_RUNTIME="local"))
    monkeypatch.setattr(
        "requests.post", lambda _url, **_kwargs: SimpleNamespace(status_code=500, text="boom")
    )
    shell = ServiceHarness()
    shell._service_start_options = {
        "host": "127.0.0.1",
        "api_port": 8888,
        "ws_port": 9999,
        "mcp_host": "127.0.0.1",
        "mcp_port": 9900,
    }
    remembered = dict(shell._service_start_options)

    result = shell._start_services(
        host="0.0.0.0", api_port=8080, ws_port=8081, mcp_host="127.0.0.1", mcp_port=19900,
    )

    assert result is False
    assert shell._service_start_options == remembered
