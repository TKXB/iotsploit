# iotsploit-django

`iotsploit-django` is IoTSploit's Django outer ring: HTTP/WebSocket APIs, ORM,
and composition of `iotsploit-core` and `iotsploit-fuzzer`.

Local mode is the default:

```bash
IOTSPLOIT_RUNTIME=local python -m daphne \
  -e tcp:8888:interface=127.0.0.1 \
  -e tcp:9999:interface=127.0.0.1 \
  iotsploit_django.asgi:application
```

It uses SQLite for durable execution and fuzzer state, a single ASGI process, and
bounded thread pools. Redis and Celery are not installed or started.

Distributed mode keeps Redis-backed Channels and Celery workers:

```bash
pip install 'iotsploit-django[distributed]'
IOTSPLOIT_RUNTIME=distributed celery \
  -A iotsploit_django.tasks.celery_app:app worker --loglevel=info
```

Start workers for the default (`celery`), `interactive`, and `streaming` queues.
Both modes use the same SQLite records as the source of truth; changing modes
requires a process restart and `python manage.py migrate` after upgrades.
All processes in distributed mode must use the same database path. Containers
set `IOTSPLOIT_DATABASE_PATH=/app/data/db.sqlite3` on their shared data volume.

Production settings require `SECRET_KEY`, `ALLOWED_HOSTS`, and
`CORS_ALLOWED_ORIGINS`. Most HTTP routes rely on external access control. Bind Daphne to loopback
and put access control in front of it.

## Managing plugin wheels from Flutter

### Same Linux machine

Run `service start` in the IoTSploit CLI using its default loopback bind
address. Then run `./scripts/startup.sh -f dev -p linux -a run` from the
Flutter checkout. The launcher uses curl to check the private startup
credential and selects the local HTTP and WebSocket addresses for that GUI
session. The Django service's Python environment must be writable by its
service account.

### Separate hosts

The service's Python environment must be writable by the service account.
The API inspects wheel metadata without importing code, validates `iotsploit.*` plugin entry points (for example
`iotsploit.exploit_plugins`, `iotsploit.custom`, or `iotsploit.demo`), and
checks Python, IoTSploit Core, and dependency versions before installing with
`pip install --no-deps`. Installation and removal affect the Django service's
Python environment and reload the plugin catalog.

For HTTPS, set a high-entropy `IOTSPLOIT_PLUGIN_PACKAGES_TOKEN` in the Django
service environment. If a reverse proxy terminates TLS, set
`IOTSPLOIT_TRUST_PROXY_HTTPS=1` only when the proxy is the sole route to Django
and strips incoming `X-Forwarded-Proto` headers before setting its own.

For remote HTTP, set a separate high-entropy `IOTSPLOIT_PLUGIN_PACKAGES_HTTP_TOKEN`
before starting the backend and leave `IOTSPLOIT_PLUGIN_PACKAGES_HTTP_HOST` unset.
Start the service with `--host 0.0.0.0` to listen on all interfaces, or use
`--host <LAN-IP>` for a specific interface. Use the
reachable address in the GUI, for example `http://10.8.0.10:8888`. HTTP sends
the token unencrypted. The local CLI launcher manages its own loopback token.

Launch Flutter desktop with `IOTSPLOIT_PLUGIN_PACKAGES_TOKEN` set to the token
for the selected transport. Set `IOTSPLOIT_PLUGIN_PACKAGES_URL` to the exact
API Base URL from Server Connection. The package manager sends the credential
only to that backend.
The Plugins page's **Manage packages** dialog shows the backend and identifies
the package, version, and compatibility before applying a change.

The routes under `/api/plugin_packages/` use this bearer credential:
- `GET /api/plugin_packages/` lists installed user plugin wheels from package metadata.
- `GET /api/plugin_packages/<distribution>/` returns metadata details for one installed package.
- `POST /api/plugin_packages/review/` inspects a multipart `wheel` upload and reports compatibility without installing.
- `POST /api/plugin_packages/install/` validates and installs a multipart `wheel` upload and reloads the plugin catalog.
- `POST /api/plugin_packages/<distribution>/uninstall/` removes an installed user plugin distribution and reloads the plugin catalog.
