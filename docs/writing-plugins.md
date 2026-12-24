# Writing Plugins

An exploit plugin subclasses `BasePlugin` and runs against a `Target`; a device
driver subclasses `BaseDeviceDriver` and owns a physical interface. Register
either as an entry point — `iotsploit.exploit_plugins` or
`iotsploit.device_drivers` — in its package's `pyproject.toml`, then
`poetry install`; an unregistered plugin fails invisibly. See
`docs/architecture.md` for the layout, `.agents/standards/testing.md` for tests.

## Package and share the demo plugin

The interactive demo in `templates/iotsploit-plugin-template/` is a Python
wheel named `iotsploit-demo-plugin`. Build it with Poetry and share the
`.whl` from the template's `dist/` directory.

```sh
cd templates/iotsploit-plugin-template
poetry build --format wheel
```

Start the IoTSploit shell from the template directory to use the commands
below. If you downloaded the wheel, substitute its local path. Inspection
prints the name, version, Python requirement, dependencies, and entry points
from the archive metadata without importing the demo.

```text
inspect_plugin_pkg dist/iotsploit_demo_plugin-0.2.0-py3-none-any.whl
install_plugin_pkg dist/iotsploit_demo_plugin-0.2.0-py3-none-any.whl
plugin list
plugin run "Interactive Wheel Demo"
uninstall_plugin_pkg iotsploit-demo-plugin
```

Installation requires a compatible Python and an installed
`iotsploit-core>=0.0.11,<0.1`. If an older demo wheel is installed, uninstall
it before installing the new one. The demo asks which sample scenario to run,
how many records to summarize, and whether to proceed. The standalone
`iotsploit-demo` command still prints the greeting.

### Package another local demo or offline utility

The example in `templates/iotsploit-sample-summary/` packages a utility that
summarizes a bundled JSON sample. Give the distribution its own Python package
name, declare supported Python and Core versions, and register one entry point
under `iotsploit.demo`. The entry point name is its CLI ID. Use lower-case
letters, digits, dots, underscores, or hyphens, starting with a letter or digit.
The entry point callable takes the terminal interaction adapter and returns an
`ExploitResult` with a status, message, and data. Use the adapter when the
utility needs prompts.

From the repository root, build the sample with
`poetry -C templates/iotsploit-sample-summary build --format wheel`. In the
IoTSploit shell started from that same directory, run:

```text
install_plugin_pkg templates/iotsploit-sample-summary/dist/iotsploit_sample_summary-0.1.0-py3-none-any.whl
plugin list
plugin run sample-summary
uninstall_plugin_pkg iotsploit-sample-summary
```

Each wheel is installed and removed independently. Use the distribution name
for uninstall and the entry point ID for `plugin run`.

## What a good plugin is

1. Answers one question, reusing the drivers, protocol packages, and privileged
   helper that exist rather than growing its own.
2. Declares what it takes and needs — `Parameters` and `REQUIRES` — instead of
   degrading quietly when something is missing.
3. Produces evidence: a failure never looks like an empty result, a measured
   value is never a copied declaration, a sample is never marked a census.
4. Is bounded and reversible: every loop has a limit, everything opened is
   closed in a `finally`, and it takes down only what it brought up.
5. Says what it does to the world, physical effects included — read-only
   software is not electrically inert.

## Exploit plugin

```python
hookimpl = pluggy.HookimplMarker("exploit_mgr")


class MyScanPlugin(BasePlugin):
    REQUIRES = ()  # "platform:linux", "module:can", "binary:frida", "privileged-helper", "wifi"
    # Optional metadata for any "binary:<name>" entry in REQUIRES (shown in Tools Status):
    # TOOL_METADATA = {"frida": {"description": "...", "install_hint": "pip install frida-tools", "min_version": "16.0"}}

    def __init__(self):
        super().__init__({
            'Name': 'My Scan',
            'Description': 'What it does, in one line.',
            'License': 'GPL',
            'Author': ['iotsploit'],
            'Parameters': {                      # type: str | int | bool | list
                'duration': {'type': 'int', 'required': False, 'default': 30,
                             'description': 'Seconds to run',
                             'validation': {'min': 1, 'max': 600}},
            },
        })

    @hookimpl
    def initialize(self, ctx=None):
        self.ctx = ctx          # cached once; per-run state belongs in execute

    @hookimpl
    def execute(self, target=None, parameters=None) -> ExploitResult:
        try:
            found = self._run(target, (parameters or {}).get('duration', 30))
        except ValueError as exc:            # bad input: say so, no traceback
            return ExploitResult(False, str(exc), {})
        finally:
            self._undo()                     # routes, links, sockets
        return ExploitResult(True, f"{len(found)} found.", {'found': found})
```

Long-running or streaming work implements `execute_async` returning
`AsyncExploitResult`, and awaits `ctx.interaction.a*` to prompt the operator.
`ctx` also carries `wifi` and `has_interaction`; `iotsploit_priv.call` runs
root-only actions, `iotsploit_protocols` holds the CAN/DoIP/UDS/SOME-IP codecs.
Pluggy rejects a hookimpl whose argument names are not in the hookspec, and a
blocking `request()` inside `execute_async` raises — use `arequest`.
`AsyncExploitResult` is read once, when the coroutine returns, so updating its
`progress` while running changes nothing anyone sees: log instead. Records on
the `iotsploit_exploits` namespace become Control Panel `log` events and shell
terminal lines as they happen, which is also why `logging.getLogger(__name__)`
is the only logger that reaches the operator. Stopping is cooperative — `stop()`
sets a flag your loop has to check.

## Which file to copy

`demo/` is a gallery, one plugin per capability. Each is small, runs anywhere,
and names the production plugin that does the same thing at scale.

| To learn | Read | At scale |
|---|---|---|
| Parameters, target reading, recording observations | `demo/observations.py` | `nmap_scan`, `uds/probe.py` |
| `execute_async`, progress, cooperative `stop()` | `demo/async_run.py` | `serial/picocom_serial_reader.py` |
| Operator prompts, every kind and every failure | `demo/interactive.py` | `uds/probe.py`, `canbus/live_capture.py` |
| `REQUIRES`, the bounded privileged helper | `demo/privileged.py` | |
| Streaming live data to the UI | `demo/stream.py` | `canbus/live_capture.py` |

## Reading the target

`target` is a model (Django) or a plain dict (MCP, CLI, tests) — read both:

```python
def _target_ip(target):
    if isinstance(target, dict):
        return str(target.get('ip_address') or '').strip()
    return str(getattr(target, 'ip_address', '') or '').strip()
```

Fields: `target_id`, `name`, `type`, `ip_address`, `properties`; a vehicle adds
`buses[]`, `edges[]`, and `components[]` each carrying `facets{}`. Prefer an
existing reader (`TargetCanCatalog.from_target`) to walking components. A
missing target or field is an input error, never a default.

## Recording observations

Optional pair. The manager opens a scan per declared scope before the run, so a
crash records as a failed scan rather than as silence.

```python
def observation_scopes(self, target, parameters):
    ip = _target_ip(target)                    # [] records nothing
    return [ObservationScope(scope_key=f"host:{ip}")] if ip else []

def observation_batches(self, result):
    key = (getattr(result, 'data', None) or {}).get('scope_key')
    if not key:                                # gate on this, not on success
        return []
    facts = [Fact(protocol='tcp', subject_kind='port', subject_id='22',
                  observed_property='state', value='open')]
    return [ObservationBatch(scope_key=key, facts=facts, is_complete=True)]
```

Scope decides comparability — a fast and a full scan are different scopes, and
no credential belongs in `scope_key`. `is_complete=True` is a census and clears
prior state; a time-boxed sample is `False`. Every declared scope must return a
batch or it is recorded failed, ids must be canonical (`"0x123"` and `"123"`
never reconcile), and `subject_kind='self'` takes `subject_id=None`.
`ExploitResult.data` is the response and is not persisted; facts are.

## Device driver

Implement the lifecycle and set `self.supported_commands`; the base class wires
the rest.

```python
_scan_impl() -> List[Device]     # then initialize, connect, command, reset, close
_initialize_impl(device) -> bool
_connect_impl(device) -> bool
_command_impl(device, command, args=None) -> Optional[str]
_reset_impl(device) -> bool
_close_impl(device) -> bool
```

A command that takes input declares it the way a plugin declares `Parameters`.
The Drivers page builds its form from this, and MCP's `describe_driver` reports
it; the interactive CLI does not collect parameters yet -- `dc` sends the
command with no `args`, so the driver falls through to its own defaults:

```python
self.supported_commands = {
    "dump": "Display current interface status",          # takes no input
    "send": {
        "description": "Send a CAN message",
        "parameters": {
            "id": {"type": "str", "required": True,
                   "description": "CAN id in hex, e.g. 0x123"},
            "mode": {"type": "str", "required": True, "default": "raw",
                     "validation": {"choices": ["raw", "fd"]}},
            "is_extended_id": {"type": "bool", "required": False,
                               "default": False,
                               "description": "Use a 29-bit identifier"},
        },
    },
}
```

A parameter that names its values is picked from a menu rather than typed. Say
them under `validation.choices`, or as `choices`/`options` on the parameter;
an entry is the value itself or `{"value": ..., "label": ...}` when the value
is not what the operator recognises. A `bool` gets the menu for free and
arrives as a real boolean -- `bool("false")` is true, so a typed one was worse
than useless.

When the values depend on the host rather than on the driver, override
`get_command_parameters()` and fill them in there: it is called when a caller
is about to collect input, not when the driver was imported.
`usb_explorer/drv_usb_explorer.py` is the worked example -- it offers what is
plugged in right now, and copies the declaration rather than writing the scan
into it.

For continuous data add `_setup_acquisition` / `_acquisition_loop` /
`_cleanup_acquisition` and broadcast `StreamData`; streaming is already wired.

### Packaging a device driver as a wheel

Device drivers can be built and installed from `.whl` archives the same way as
exploit plugins: declare supported Python and `iotsploit-core` versions in
`pyproject.toml`, register one or more `BaseDeviceDriver` subclasses under
`[tool.poetry.plugins."iotsploit.device_drivers"]`, build with
`poetry build --format wheel`, and install via the Flutter **Drivers → Manage
packages** dialog (or `install_plugin_pkg` in the shell). Uninstalling a driver
wheel closes its open devices and releases hardware leases before removing the
package.

## Test

Take the highest rung and say which: real hardware on the rig (`hardware`), a
virtual device (`vcan0`, `os.openpty()`, a loopback listener), or a fake at the
transport seam (`test_drv_socketcan.py`). Add a `contract` test that the entry
point loads and a `django` test through `POST /api/execute_plugin/` — coercion
and serialization happen only there. Mark every file with `pytestmark`.

```bash
tools/testing/test-python-full.sh   # the gate, before commit
poetry run pytest -m hardware       # on the rig, before claiming it works
```
