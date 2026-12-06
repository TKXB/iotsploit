#!/usr/bin/env python

import cmd2
from cmd2 import ansi
import sys
import subprocess
import time
import signal
from .base_commands import BaseCommands
from iotsploit_cli import output
from iotsploit_core.utils import iots_logger
import os
import socket
from pathlib import Path
from secrets import token_hex
from tempfile import NamedTemporaryFile
from typing import Tuple

from django.conf import settings
from iotsploit_core.utils.helpers import log_dir, process_group_kwargs, terminate_process_group

from .resource_commands import add_service_start_arguments, service_start_kwargs

logger = iots_logger.get_logger(__name__)


runserver_parser = cmd2.Cmd2ArgumentParser(description="Start the backend service suite")
add_service_start_arguments(runserver_parser)


SERVICE_PROCESS_ATTRIBUTES = (
    "django_server_process",
    "daphne_server_process",
    "mcp_bridge_process",
    "celery_worker_process",
    "interactive_worker_process",
    "streaming_worker_process",
)

# These processes are launched with start_new_session=True, so their pid is
# also the process-group id and the group can still be signalled after the
# leader exits.
PROCESS_GROUP_ATTRIBUTES = frozenset({"mcp_bridge_process"})

SHUTDOWN_TIMEOUT = 10.0
KILL_TIMEOUT = 5.0
DEVICE_CLEANUP_TIMEOUT = 5.0
INITIALIZE_REQUEST_TIMEOUT = 5.0


def _process_is_alive(process):
    return process is not None and process.poll() is None


def _process_group_is_alive(process):
    if process is None:
        return False
    if os.name != "posix":
        return _process_is_alive(process)
    # Reap an exited leader before checking whether any group members remain.
    process.poll()
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_process_group(process, sig):
    if os.name == "posix":
        try:
            os.killpg(process.pid, sig)
            return
        except ProcessLookupError:
            return
        except (AttributeError, OSError):
            pass
    if sig == getattr(signal, "SIGKILL", None) and hasattr(process, "kill"):
        process.kill()
    else:
        process.terminate()


def _wait_for_exit(process, *, group, timeout):
    deadline = time.monotonic() + timeout
    while True:
        alive = _process_group_is_alive(process) if group else _process_is_alive(process)
        if not alive:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _configure_local_package_access(env, api_url, ws_url):
    cache = Path(env.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "iotsploit"
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    token = token_hex(32)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=cache, delete=False) as credential:
        path = Path(credential.name)
        credential.write(f"{api_url}\n{ws_url}\n{token}\n")
    try:
        path.replace(cache / "local-plugin-packages")
    finally:
        path.unlink(missing_ok=True)

    env["IOTSPLOIT_PLUGIN_PACKAGES_HTTP_HOST"] = api_url.removeprefix("http://")
    env["IOTSPLOIT_PLUGIN_PACKAGES_HTTP_TOKEN"] = token


class DjangoCommands(BaseCommands):
    """Django-related commands for the SAT Shell"""

    def _services_log_to_console(self) -> bool:
        override = os.getenv("IOTSPLOIT_SERVICE_LOG_TO_CONSOLE", "").strip().lower()
        return override in ("1", "true", "yes", "y", "on")

    def _open_service_log(self, service_name: str):
        if not hasattr(self, "_service_log_files"):
            self._service_log_files = []

        service_log_dir = log_dir()
        service_log_dir.mkdir(parents=True, exist_ok=True)
        log_path = service_log_dir / f"{service_name}.log"
        log_file = open(log_path, "a", buffering=1, encoding="utf-8")
        self._service_log_files.append(log_file)
        return log_file, log_path

    def _service_stdio(self, service_name: str):
        if self._services_log_to_console():
            return sys.stdout, sys.stderr, None

        log_file, log_path = self._open_service_log(service_name)
        return log_file, subprocess.STDOUT, log_path

    def _close_service_log_files(self):
        for log_file in getattr(self, "_service_log_files", []):
            try:
                log_file.close()
            except Exception:
                pass
        self._service_log_files = []

    def _check_redis_available(self) -> Tuple[bool, str]:
        """
        Preflight check for Redis reachability using Django settings.

        Returns (ok, message). If ok is False, message contains human-friendly guidance.
        """
        redis_host = getattr(settings, 'REDIS_HOST', '127.0.0.1')
        redis_port = int(getattr(settings, 'REDIS_PORT', 6379))
        redis_db = int(getattr(settings, 'REDIS_DB', 0))

        # Quick TCP reachability check first to avoid long client timeouts
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            try:
                sock.connect((redis_host, redis_port))
            except Exception:
                guide = (
                    f"Redis is not reachable at {redis_host}:{redis_port}.\n"
                    "Celery and WebSocket features require Redis.\n\n"
                    "How to start Redis:\n"
                    "  - If you use Docker: docker run --name redis -p 6379:6379 -d redis:latest\n"
                    "  - On Ubuntu/Debian: sudo apt install redis-server && sudo systemctl start redis-server\n"
                    "  - Or inside project (docker-compose): enable the redis service\n\n"
                    "Please start Redis and try again."
                )
                return False, guide

        try:
            import redis

            redis.Redis(host=redis_host, port=redis_port, db=redis_db).ping()
        except Exception as e:  # pragma: no cover
            return False, (
                f"Connected to {redis_host}:{redis_port} but Redis ping failed: {e}\n"
                "Install the iotsploit-django distributed extra and ensure Redis is healthy."
            )

        return True, "Redis is available"

    @cmd2.with_category('Django Commands')
    @cmd2.with_argparser(runserver_parser)
    def do_runserver(self, args):
        'Start the local or distributed backend runtime in the background'
        return self._start_services(**service_start_kwargs(args))

    def _validate_service_endpoints(self, *, api_port, ws_port, mcp_port):
        ports = (api_port, ws_port, mcp_port)
        if len(set(ports)) != len(ports):
            self.perror("--api-port, --ws-port, and --mcp-port must use distinct ports")
            return False

        return True

    def _start_services(self, *, host, api_port, ws_port, mcp_host, mcp_port):
        if not self._validate_service_endpoints(api_port=api_port, ws_port=ws_port, mcp_port=mcp_port):
            return False

        if self.django_server_process or self.daphne_server_process:
            self.poutput("Servers are already running.")
            return False

        try:
            distributed = settings.IOTSPLOIT_RUNTIME == "distributed"
            logger.debug("Starting the %s backend runtime", settings.IOTSPLOIT_RUNTIME)

            api_client_host = "127.0.0.1" if host == "0.0.0.0" else host
            mcp_client_host = "127.0.0.1" if mcp_host == "0.0.0.0" else mcp_host
            api_base_url = f"http://{api_client_host}:{api_port}"
            ws_base_url = f"ws://{api_client_host}:{ws_port}"
            mcp_url = f"http://{mcp_client_host}:{mcp_port}/mcp"

            if distributed:
                redis_ok, redis_msg = self._check_redis_available()
                if not redis_ok:
                    self.poutput(ansi.style("\n[ERROR] Redis is unavailable.", fg=ansi.Fg.RED, bold=True))
                    self.poutput(redis_msg)
                    return False

            django_cmd = [sys.executable, '-m', 'django', 'runserver', '--noreload', f'{host}:{api_port}']
            if distributed:
                daphne_cmd = [
                    sys.executable, '-m', 'daphne', '-b', host, '-p', str(ws_port),
                    'iotsploit_django.asgi:application',
                ]
            else:
                daphne_cmd = [
                    sys.executable, '-m', 'daphne', '--verbosity', '0',
                    '-e', f'tcp:{api_port}:interface={host}',
                    '-e', f'tcp:{ws_port}:interface={host}',
                    'iotsploit_django.asgi:application',
                ]
            mcp_bridge_cmd = [
                sys.executable,
                '-m',
                'iotsploit_mcp.cli',
                'http',
                '--host',
                mcp_host,
                '--port',
                str(mcp_port),
            ]
            celery_cmd = [
                sys.executable,
                '-m',
                'celery',
                '-A',
                'iotsploit_django.tasks.celery_app:app',
                'worker',
                '--loglevel=info'
            ]
            # Interactive runs are routed to their own queue (see
            # CELERY_TASK_ROUTES) and need a worker that consumes it. Without
            # this process the GUI would queue an interactive plugin and wait
            # forever with nothing to run it. Concurrency 1 keeps a single
            # question open at a time, and the separate process means a run
            # parked on a prompt never occupies a general worker slot.
            interactive_celery_cmd = [
                sys.executable,
                '-m',
                'celery',
                '-A',
                'iotsploit_django.tasks.celery_app:app',
                'worker',
                '--loglevel=info',
                '-Q',
                'interactive',
                '-c',
                '1',
                '-n',
                'interactive@%h',
            ]
            streaming_celery_cmd = [
                sys.executable,
                '-m',
                'celery',
                '-A',
                'iotsploit_django.tasks.celery_app:app',
                'worker',
                '--loglevel=info',
                '-Q',
                'streaming',
                '-n',
                'streaming@%h',
            ]
            os.environ["IOTSPLOIT_DJANGO_API_BASE_URL"] = api_base_url
            os.environ["IOTSPLOIT_DJANGO_WS_BASE_URL"] = ws_base_url
            os.environ["IOTSPLOIT_MCP_URL"] = mcp_url
            self._service_api_base_url = api_base_url
            service_env = os.environ.copy()
            django_env = service_env.copy()
            if sys.platform == "linux" and host == "127.0.0.1":
                try:
                    _configure_local_package_access(django_env, api_base_url, ws_base_url)
                except OSError:
                    logger.warning("Could not prepare local plugin package access", exc_info=True)
            
            if distributed:
                logger.debug("Running Django command: %s", ' '.join(django_cmd))
            logger.debug("Running Daphne command: %s", ' '.join(daphne_cmd))
            logger.debug("Running MCP HTTP server command: %s", ' '.join(mcp_bridge_cmd))
            if distributed:
                logger.debug("Running Celery command: %s", ' '.join(celery_cmd))
                logger.debug("Running interactive Celery command: %s", ' '.join(interactive_celery_cmd))
                logger.debug("Running streaming Celery command: %s", ' '.join(streaming_celery_cmd))
            if not self._services_log_to_console():
                logger.info("Service logs are redirected to %s", log_dir())
            
            if distributed:
                django_stdout, django_stderr, _ = self._service_stdio("django")
                self.django_server_process = subprocess.Popen(
                    django_cmd,
                    stdout=django_stdout,
                    stderr=django_stderr,
                    universal_newlines=True,
                    env=django_env,
                )
            
            daphne_stdout, daphne_stderr, _ = self._service_stdio("daphne")
            self.daphne_server_process = subprocess.Popen(
                daphne_cmd, 
                stdout=daphne_stdout,
                stderr=daphne_stderr,
                universal_newlines=True,
                env=django_env,
            )
            
            # Start the MCP HTTP server in its own process group so that we can
            # later terminate the entire group
            # Set up environment variables for MCP bridge (Django API URL)
            mcp_env = service_env.copy()
            mcp_env["IOTSPLOIT_MCP_READONLY"] = "0"
            
            mcp_stdout, mcp_stderr, _ = self._service_stdio("mcp")
            self.mcp_bridge_process = subprocess.Popen(
                mcp_bridge_cmd,
                stdout=mcp_stdout,
                stderr=mcp_stderr,
                universal_newlines=True,
                env=mcp_env,
                **process_group_kwargs(),
            )

            if distributed:
                celery_stdout, celery_stderr, _ = self._service_stdio("celery")
                self.celery_worker_process = subprocess.Popen(
                    celery_cmd, stdout=celery_stdout, stderr=celery_stderr,
                    universal_newlines=True, env=service_env,
                )
                interactive_stdout, interactive_stderr, _ = self._service_stdio("celery-interactive")
                self.interactive_worker_process = subprocess.Popen(
                    interactive_celery_cmd, stdout=interactive_stdout, stderr=interactive_stderr,
                    universal_newlines=True, env=service_env,
                )
                streaming_stdout, streaming_stderr, _ = self._service_stdio("celery-streaming")
                self.streaming_worker_process = subprocess.Popen(
                    streaming_celery_cmd, stdout=streaming_stdout, stderr=streaming_stderr,
                    universal_newlines=True, env=service_env,
                )
            
            rows = [
                ["HTTP API", f"http://{host}:{api_port}"],
                ["WebSocket", f"ws://{host}:{ws_port}"],
                ["MCP", f"http://{mcp_host}:{mcp_port}/mcp"],
            ]
            rows.append(["Workers", "standard, interactive, streaming" if distributed else "in-process thread pools"])
            self.poutput(ansi.style("Services started:", fg=ansi.Fg.GREEN))
            self.poutput(output.table(["SERVICE", "ADDRESS"], rows))
            if not self._services_log_to_console():
                self.poutput(f"Logs: {log_dir()}")
            if mcp_host != "127.0.0.1":
                self.pwarning("MCP is exposed beyond loopback and does not authenticate incoming requests")
            
            # Wait for HTTP server to be available and initialize devices
            import requests
            max_retries = 30
            retry_interval = 1

            logger.debug("Waiting for HTTP server to be available...")
            ready = False
            for attempt in range(max_retries):
                try:
                    response = requests.post(
                        f'{api_base_url}/api/initialize_devices/',
                        timeout=INITIALIZE_REQUEST_TIMEOUT,
                    )
                except requests.exceptions.ConnectionError:
                    if attempt < max_retries - 1:
                        time.sleep(retry_interval)
                    else:
                        logger.error("HTTP server did not become available in time")
                    continue
                except Exception as e:
                    logger.error(f"Error initializing devices: {str(e)}")
                    break

                if response.status_code == 200:
                    logger.debug("Devices initialized successfully via HTTP API")
                    ready = True
                else:
                    logger.error(f"Failed to initialize devices: {response.text}")
                break

            if not ready:
                return False

            self._service_start_options = {
                "host": host,
                "api_port": api_port,
                "ws_port": ws_port,
                "mcp_host": mcp_host,
                "mcp_port": mcp_port,
            }
            return True

        except Exception as e:
            logger.error(f"Failed to start servers: {str(e)}")
            logger.debug("Detailed traceback:", exc_info=True)
            return False

    def _services_running(self):
        return any(
            _process_is_alive(getattr(self, attribute, None))
            for attribute in SERVICE_PROCESS_ATTRIBUTES
        )

    def _cleanup_devices(self):
        # Only attempt HTTP cleanup if the Django server process is still alive
        api_process = self.django_server_process or self.daphne_server_process
        if not (api_process and api_process.poll() is None):
            logger.debug("Django server not running, skipping HTTP device cleanup")
            return

        import requests
        try:
            api_base_url = getattr(self, "_service_api_base_url", "http://127.0.0.1:8888")
            response = requests.post(
                f'{api_base_url}/api/cleanup_devices/',
                timeout=DEVICE_CLEANUP_TIMEOUT,
            )
            if response.status_code == 200:
                logger.debug("Devices cleaned up successfully via HTTP API")
            else:
                logger.error(f"Failed to cleanup devices: {response.text}")
        except requests.exceptions.ConnectionError:
            logger.warning("Could not reach HTTP server for device cleanup")
        except Exception as e:
            logger.error(f"Error during device cleanup: {str(e)}")

    def _stop_services(self):
        """Terminate every service and confirm it is gone.

        Returns False when any process or process group survives the shutdown
        deadline, in which case the process attributes are left in place.
        """
        targets = []
        for attribute in SERVICE_PROCESS_ATTRIBUTES:
            process = getattr(self, attribute, None)
            if process is not None:
                targets.append((attribute, process, attribute in PROCESS_GROUP_ATTRIBUTES))

        for attribute, process, group in targets:
            try:
                if group:
                    terminate_process_group(process)
                else:
                    process.terminate()
            except ProcessLookupError:
                pass
            except Exception as e:
                logger.error(f"Failed to terminate {attribute}: {e}")

        survivors = [
            target
            for target in targets
            if not _wait_for_exit(target[1], group=target[2], timeout=SHUTDOWN_TIMEOUT)
        ]
        for attribute, process, group in survivors:
            logger.warning("Escalating termination of %s", attribute)
            try:
                if group:
                    _signal_process_group(process, getattr(signal, "SIGKILL", signal.SIGTERM))
                else:
                    process.kill()
            except ProcessLookupError:
                pass
            except Exception as e:
                logger.error(f"Failed to kill {attribute}: {e}")

        remaining = [
            target
            for target in survivors
            if not _wait_for_exit(target[1], group=target[2], timeout=KILL_TIMEOUT)
        ]
        if remaining:
            logger.error(
                "Could not confirm shutdown of: %s",
                ", ".join(attribute for attribute, _process, _group in remaining),
            )
            return False

        for attribute, _process, _group in targets:
            setattr(self, attribute, None)
        return True

    def _restart_services(self, **options):
        if not self._validate_service_endpoints(
            api_port=options["api_port"],
            ws_port=options["ws_port"],
            mcp_port=options["mcp_port"],
        ):
            return False

        running = self._services_running()
        self._cleanup_devices()
        if not self._stop_services():
            self.perror("Could not confirm all services stopped; restart aborted.")
            return False

        self._close_service_log_files()
        if running:
            self.poutput("Services stopped; restarting...")
        else:
            self.poutput("Services were not running; starting...")

        ready = self._start_services(**options)
        if ready is not True:
            self.perror("Service restart did not reach a ready state.")
        return ready is True

    @cmd2.with_category('Django Commands')
    def do_stop_server(self, arg):
        'Stop Django development server, Daphne WebSocket server, MCP HTTP server, and Celery worker'
        try:
            self._cleanup_devices()
            running = self._services_running()
            if not self._stop_services():
                self.perror("Could not confirm all services stopped.")
                return

            self._close_service_log_files()
            if running:
                self.poutput("Services stopped.")
            else:
                self.poutput("No services were running.")
        except Exception as e:
            logger.error(f"Error stopping servers: {str(e)}")
            logger.debug("Detailed error:", exc_info=True)
