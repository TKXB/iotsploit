# iotsploit-mcp

`iotsploit-mcp` exposes IoTSploit to external coding agents through MCP over
streamable HTTP. It is intended to run on the IoTSploit rig, next to
`iotsploit-django`, `iotsploit-core`, the plugin packages, and the attached
hardware.

## Commands

Start the MCP HTTP endpoint:

```bash
export IOTSPLOIT_DJANGO_API_BASE_URL="http://127.0.0.1:8888"
iotsploit-mcp
iotsploit-mcp http --host 127.0.0.1 --port 9900
```

The MCP endpoint is `http://<rig-host>:9900/mcp`.

Assistant chat uses the selected model directly. The explicitly confirmed
Scan devices action uses this MCP endpoint. See
[`ai_assistant_runtime.md`](../docs/exec-plans/active/ai_assistant_runtime.md)
for setup and the client protocol.

Bind to `127.0.0.1` for local use (the default). The HTTP endpoint does not
require authentication in this MVP. If you expose the service beyond loopback
(`0.0.0.0` or a LAN address), protect it with a firewall, TLS/reverse proxy, or
re-add authentication before sharing the rig.

## Agent Config

Claude Code:

```bash
claude mcp add --transport http iotsploit http://<rig-host>:9900/mcp
```

Codex, Cursor, or generic MCP config:

```json
{
  "mcpServers": {
    "iotsploit": {
      "type": "http",
      "url": "http://<rig-host>:9900/mcp"
    }
  }
}
```

## Environment

- `IOTSPLOIT_MCP_HOST`: optional default host for the MCP server.
- `IOTSPLOIT_MCP_PORT`: optional default port for the MCP server.
- `IOTSPLOIT_DJANGO_API_BASE_URL`: Django API base URL, default
  `http://127.0.0.1:8888`.
- `IOTSPLOIT_DJANGO_API_TIMEOUT_S`: Django request timeout in seconds.
- `IOTSPLOIT_MCP_LOG_TO_FILE`: set to `1` to enable MCP file logging.

## Current Tool Surface

This branch exposes an HTTP-backed MCP surface. Inspection-safe read-only tools
(registered in both default and `IOTSPLOIT_MCP_READONLY=1` modes; never scan
hardware, attach probes, open live sockets, or persist writes) are:

- System & diagnostics: `system_status`, `system_health`, `get_priv_status`,
  `get_console_logs`, `list_urls`
- Plugins/groups/packages: `list_plugins`, `describe_plugin`,
  `get_plugin_execution`, `list_groups`, `list_plugin_packages`
- Drivers/devices (cached/static): `list_device_drivers`, `describe_driver`,
  `list_recovery_drivers`, `list_known_devices`, `device_info`,
  `get_driver_states`, `get_device_state`
- Targets & schemas: `list_targets`, `get_target`, `get_current_target`,
  `get_target_types`, `get_component_types`, `get_facet_schemas`
- Observations: `get_current_observations` (supports `include_samples`)
- CAN log inspection (upload-confined, log-only): `inspect_can_log`,
  `identify_can_bus_log`
- Firmware: `firmware_list`, `firmware_info`
- Fuzzer discovery & results: `fuzzer_list_campaigns`, `fuzzer_campaign_status`,
  `fuzzer_campaign_statistics`, `fuzzer_results_summary`, `fuzzer_artifacts`,
  `fuzzer_logs`, `fuzzer_files_tree`
- Tools/files: `get_tools_status`, `get_tool_details`, `list_files`
- Local rig helper: `list_serial_ports`

Active hardware discovery tools (excluded in `IOTSPLOIT_MCP_READONLY=1` mode):
`scan_devices`, `list_devices`.

The mutating tools are `create_target`, `edit_target`, `select_target`,
`execute_plugin`, `cancel_plugin_execution`, `answer_plugin_input`,
`connect_device`, `disconnect_device`, `execute_device_command`,
`set_driver_enabled` and `record_observations`. `execute_plugin` runs an
enabled exploit plugin against the current target and can interact with
attached hardware or the target. `connect_device` and `disconnect_device`
initialize, connect, and close a scanned device under its `DeviceDriverManager`
lease for stateful drivers (such as ESP32, J-Link, FT2232, logic analyzer, and
SocketCAN `send`). `execute_device_command` runs one command a driver publishes
(see `describe_driver`) on one scanned device, such as an ESP32 SCPI command;
some commands, like `flash_firmware` and `erase_flash`, are irreversible. It
needs the driver enabled, which `set_driver_enabled` does; that setting
persists and applies to every client. Django does not yet authenticate these
requests (see "Mutating `/api/` requests are unauthenticated" in
`docs/exec-plans/tech-debt-tracker.md`), and the MCP endpoint itself is
unauthenticated too, so loopback binding is currently the only control: keep
both bound to loopback or otherwise protected.

Beyond the opt-in local sessions below, other mutating or destructive tools remain prohibited until backend auth
hardening and the two-key safety gate described in the implementation proposal
are complete.

`record_observations` records findings an agent produced itself, rather than by
running a plugin. It cannot claim to be a plugin: the backend stores the source
as `agent:<label>`, refusing a caller-supplied `source` outright, and `source`
is one of a scan's comparable scope fields -- so an agent's complete snapshot
replaces only its own previous snapshot of the same scope and can never make a
tool's measurement disappear. Pass `is_complete=False` for a spot check; the
facts are kept as history but do not define current state.

## Local connection sessions

Use a trusted single-user rig. Keep both servers on loopback with one Django
process, no reverse proxy and no request-body logging. Existing MCP tools
continue to use their existing access rules. The six session tools are available
whenever MCP read-only mode is off (`IOTSPLOIT_MCP_READONLY=0`), and their
dedicated Django endpoints only accept loopback requests.

```sh
export IOTSPLOIT_DJANGO_API_BASE_URL=http://127.0.0.1:8888
```

Start the services in separate processes (or via `poetry run iotsploit`). For
local development from the repository root, use `poetry run python manage.py
runserver 127.0.0.1:8888 --noreload` and `poetry run iotsploit-mcp http --host
127.0.0.1 --port 9900`.

Use one of these commands in the operator terminal, or call the `remote_login`
MCP tool directly (prefer `key_path` for SSH keys on the rig so passwords stay
out of chat history). Passwords and key passphrases in the terminal use a hidden
prompt and contact Django directly.

```sh
poetry run python -m iotsploit_mcp.remote_login ssh HOST USER
poetry run python -m iotsploit_mcp.remote_login ssh HOST USER --key KEY_FILE
poetry run python -m iotsploit_mcp.remote_login adb DEVICE_SERIAL
poetry run python -m iotsploit_mcp.remote_login adb DEVICE_SERIAL --host ADB_HOST --port ADB_PORT
```

- SSH uses the existing login directory. It checks user known hosts, then
  records previously unseen keys in the rig's `~/.config/iotsploit/known_hosts`.
  Verify the first connection on a trusted network or preload the host key.
  A changed key blocks login. The login probes SFTP and runs `pwd` to check
  exec availability. No remote directory or service is installed.
- Android accepts an authorized USB, TCP/IP (e.g. `192.168.78.166:5555`), or
  remote ADB server (`--host`/`--port`) transport with shell UID 2000. Text
  `remote_read`/`remote_write` use single filenames in `/sdcard/Download`;
  binary `remote_pull`/`remote_push` support both relative and absolute paths.
  A changed transport ID, unreachable server, or unexpected privilege
  invalidates the session.
- Give the trusted local client the single-use ticket within 60 seconds.
  Call `remote_open(ticket)` and use the returned `session_id` as `sid`.
  Treat both as bearer secrets. A session closes after 15 idle minutes,
  on backend restart or on `remote_close(sid)`.
- `remote_sessions()` lists active SSH and ADB sessions with transport, target,
  default directory, capabilities, and remaining idle time.
- `remote_list(sid, path=".")` returns up to 100 names.
  `remote_read(sid, path)` returns UTF-8 text and `sha256`.
  Use relative paths with letters, digits, underscores, dots and hyphens.
  Hidden components, traversal and SSH symlinks are rejected.
- `remote_write(sid, path, text, base_sha)` accepts up to 256 KiB of
  non-executable .txt, .md, .csv, .json or .log data. Pass the digest from
  the read to reject stale edits. Omitting it allows overwriting current
  content. The service stages a sibling, checks the version again, renames
  and verifies by reading back. SSH replacement requires POSIX rename support.
  Avoid concurrent writers. The final check and rename are separate operations.
  Re-read after an interrupted save before retrying.
- `remote_pull(sid, remote_path, local_path=None)` pulls an arbitrary or binary
  file (up to `IOTSPLOIT_REMOTE_TRANSFER_MAX_BYTES`, default 50 MiB) from the
  target into Django's `uploads/remote_transfers/` area (returning `host_path`,
  `file_path`, `download_url`, `size_bytes`, `sha256`) and optionally copies it
  to `local_path` on the rig.
- `remote_push(sid, remote_path, local_path=None, file_path=None)` pushes an
  arbitrary or binary file from the rig (`local_path`) or Django's managed
  uploads area (`file_path`) to `remote_path` on the target and returns
  `size_bytes` and `sha256`.
- `remote_exec(sid, cmd, timeout=30)` runs a shell command on the connected
  target and returns stdout, stderr and the exit code. The timeout is 1–30
  seconds and output is limited to 64 KiB. A timeout invalidates the session
  and does not guarantee remote termination.

Run `poetry run python tools/testing/remote_session_e2e.py` on Linux with
OpenSSH's SFTP server installed to test the MCP HTTP client, Django, a
short-lived SSH test server and an ADB simulator. No physical target is used.
