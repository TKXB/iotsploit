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

## Managing the TKX-280 examples from Flutter

Stage these published TKX-280 attachments in a server-side directory readable
by the Django service:

- `iotsploit_demo_plugin-0.2.0-py3-none-any.whl`
- `iotsploit_sample_summary-0.1.0-py3-none-any.whl`

### Same Linux machine

Put the wheels in `${XDG_DATA_HOME:-$HOME/.local/share}/iotsploit/plugin-packages`
or set `IOTSPLOIT_PLUGIN_PACKAGES_DIR` to their directory. Run `service start`
in the IoTSploit CLI using its default loopback bind address. Then run
`./scripts/startup.sh -f dev -p linux -a run` from the Flutter checkout.
The launcher uses curl to check the private startup credential and selects
the local HTTP and WebSocket addresses for that GUI session. The Django
service's Python environment must be writable by its service account.

### Separate hosts

Set `IOTSPLOIT_PLUGIN_PACKAGES_DIR` to that directory and
`IOTSPLOIT_PLUGIN_PACKAGES_TOKEN` to a high-entropy administrator token on the
Django host. The service's Python environment must be writable by the service
account. The API checks each staged wheel against its published SHA-256 and
checks Python, IoTSploit Core, and dependency versions before installing.
Installation and removal affect the Django service's Python environment.

Serve Django over HTTPS. If a reverse proxy terminates TLS, set
`IOTSPLOIT_TRUST_PROXY_HTTPS=1` only when the proxy is the sole route to Django
and strips incoming `X-Forwarded-Proto` headers before setting its own.

Launch Flutter desktop with the same `IOTSPLOIT_PLUGIN_PACKAGES_TOKEN` and set
`IOTSPLOIT_PLUGIN_PACKAGES_URL` to the exact HTTPS backend URL from Server
Connection. The package manager sends the credential only to that backend.
The Plugins page's **Manage packages** dialog shows the backend and identifies
the package and version before applying a change.

The routes under `/api/plugin_packages/` use this bearer credential. GET the
collection to list examples and their SHA-256 fingerprints, or
`<package-id>/` to review one. Flutter reads the operator's chosen wheel
locally and matches its fingerprint to that list before asking the server
to install its staged copy. POST to
`<package-id>/install/` or `<package-id>/uninstall/` to change its state.
