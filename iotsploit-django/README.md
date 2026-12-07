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

The Django service's Python environment must be writable by its service account.
The API inspects wheel metadata without importing code, validates `iotsploit.*`
plugin entry points (for example `iotsploit.exploit_plugins`, `iotsploit.custom`,
or `iotsploit.demo`), and checks Python, IoTSploit Core, and dependency versions
before installing with `pip install --no-deps`. Installation and removal affect
the Django service's Python environment and reload the plugin catalog.

In Flutter desktop, select the backend in **Settings → Server Connection**
(loopback HTTP, LAN HTTP such as `http://192.168.128.123:8888`, or HTTPS) and
open **Manage packages** on the Plugins page. As with the rest of the HTTP API,
put network or external access control in front of Daphne when exposing it
beyond a trusted host or LAN.

Routes under `/api/plugin_packages/`:
- `GET /api/plugin_packages/` lists installed user plugin wheels from package metadata.
- `GET /api/plugin_packages/<distribution>/` returns metadata details for one installed package.
- `POST /api/plugin_packages/review/` inspects a multipart `wheel` upload and reports compatibility without installing.
- `POST /api/plugin_packages/install/` validates and installs a multipart `wheel` upload and reloads the plugin catalog.
- `POST /api/plugin_packages/<distribution>/uninstall/` removes an installed user plugin distribution and reloads the plugin catalog.
