"""Inspect and manage wheels for local IoTSploit demos and offline utilities."""

import re
import subprocess
import sys
from collections import Counter
from collections.abc import Collection
from configparser import ConfigParser, Error as ConfigError
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from importlib import metadata
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

DEMO_DIST = "iotsploit-demo-plugin"
DEMO_ENTRY_POINT = "iotsploit-demo"
DEMO_TARGET = "iotsploit_demo_plugin:main"
LOCAL_PLUGIN_GROUP = "iotsploit.demo"
INTERACTIVE_DEMO_TARGET = "iotsploit_demo_plugin:run_demo"
DEMO_NAME = "Interactive Wheel Demo"
GREETING_ENTRIES = {"console_scripts": {DEMO_ENTRY_POINT: DEMO_TARGET}}
INTERACTIVE_DEMO_ENTRIES = {
    **GREETING_ENTRIES,
    LOCAL_PLUGIN_GROUP: {DEMO_ENTRY_POINT: INTERACTIVE_DEMO_TARGET},
}
PLUGIN_ID = re.compile(r"[a-z0-9][a-z0-9_.-]*")
PLUGIN_TARGET = re.compile(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*:[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*")


@dataclass(frozen=True)
class WheelMetadata:
    name: str
    version: str
    requires_python: str | None
    requires_dist: list[str]
    entry_points: dict[str, dict[str, str]]


def inspect_wheel(path: Path) -> WheelMetadata:
    """Read distribution metadata directly from the archive."""
    filename_name, filename_version, _, _ = parse_wheel_filename(path.name)
    try:
        with ZipFile(path) as wheel:
            metadata_files = [
                name for name in wheel.namelist()
                if name.endswith(".dist-info/METADATA") and name.count("/") == 1
            ]
            if len(metadata_files) != 1:
                raise ValueError("Expected one top-level .dist-info/METADATA file.")
            metadata_file = metadata_files[0]
            message = BytesParser(policy=policy.default).parsebytes(wheel.read(metadata_file))
            entry_file = Path(metadata_file).with_name("entry_points.txt").as_posix()
            entries = ConfigParser(interpolation=None, delimiters=("=",))
            entries.optionxform = str
            if entry_file in wheel.namelist():
                entries.read_string(wheel.read(entry_file).decode("utf-8"))
    except (BadZipFile, ConfigError, RuntimeError, UnicodeError) as exc:
        raise ValueError("Invalid wheel archive or entry-point metadata.") from exc

    name = message.get("Name")
    version = message.get("Version")
    if (
        not name or canonicalize_name(name) != filename_name
        or not version or Version(version) != filename_version
    ):
        raise ValueError("Wheel filename and distribution metadata do not match.")

    return WheelMetadata(
        name=name,
        version=version,
        requires_python=message.get("Requires-Python"),
        requires_dist=message.get_all("Requires-Dist", []),
        entry_points={group: dict(entries[group]) for group in entries.sections()},
    )


def _local_plugin_id(name: str, entries: dict[str, dict[str, str]]) -> str | None:
    if canonicalize_name(name) == DEMO_DIST:
        return DEMO_ENTRY_POINT if entries == INTERACTIVE_DEMO_ENTRIES else None
    if entries.keys() != {LOCAL_PLUGIN_GROUP} or len(entries[LOCAL_PLUGIN_GROUP]) != 1:
        return None
    plugin_id, target = next(iter(entries[LOCAL_PLUGIN_GROUP].items()))
    if plugin_id != DEMO_ENTRY_POINT and PLUGIN_ID.fullmatch(plugin_id) and PLUGIN_TARGET.fullmatch(target):
        return plugin_id
    return None


def _distribution_entries(distribution: metadata.Distribution) -> dict[str, dict[str, str]]:
    groups: dict[str, dict[str, str]] = {}
    for entry in distribution.entry_points:
        groups.setdefault(entry.group, {})[entry.name] = entry.value
    return groups


def _is_greeting_wheel(name: str, entries: dict[str, dict[str, str]]) -> bool:
    return canonicalize_name(name) == DEMO_DIST and entries == GREETING_ENTRIES


def _plugin_label(plugin_id: str) -> str:
    return DEMO_NAME if plugin_id == DEMO_ENTRY_POINT else plugin_id


def validate_local_wheel(wheel: WheelMetadata, existing_plugin_names: Collection[str] = ()) -> None:
    plugin_id = _local_plugin_id(wheel.name, wheel.entry_points)
    if plugin_id is None and not _is_greeting_wheel(wheel.name, wheel.entry_points):
        raise ValueError(f"Expected one {LOCAL_PLUGIN_GROUP} plugin entry point.")

    environment = default_environment()
    if not wheel.requires_python or environment["python_full_version"] not in SpecifierSet(wheel.requires_python):
        raise ValueError(f"Wheel requires Python {wheel.requires_python or '(unspecified)'}.")
    marker_environment = {**environment, "extra": ""}
    requires_core = False
    for declaration in wheel.requires_dist:
        requirement = Requirement(declaration)
        if requirement.marker and not requirement.marker.evaluate(environment=marker_environment):
            continue
        if canonicalize_name(requirement.name) == "iotsploit-core":
            requires_core = bool(requirement.specifier)
        try:
            installed_version = metadata.version(requirement.name)
        except metadata.PackageNotFoundError:
            raise ValueError(f"Missing dependency {requirement}.") from None
        if requirement.url or requirement.extras or installed_version not in requirement.specifier:
            raise ValueError(f"Unsatisfied dependency {requirement} (installed: {installed_version}).")
    if not requires_core:
        raise ValueError("The wheel must declare an iotsploit-core version requirement.")

    if plugin_id is not None and _plugin_label(plugin_id) in existing_plugin_names:
        raise ValueError(f"Plugin name {_plugin_label(plugin_id)} is already in use.")
    for group, entries in wheel.entry_points.items():
        for name in entries:
            if metadata.entry_points(group=group, name=name):
                raise ValueError(f"Entry point {name} is already installed.")
    try:
        metadata.version(wheel.name)
    except metadata.PackageNotFoundError:
        pass
    else:
        raise ValueError(f"Distribution {wheel.name} is already installed.")


def install_local_wheel(path: Path, existing_plugin_names: Collection[str] = ()) -> None:
    validate_local_wheel(inspect_wheel(path), existing_plugin_names)
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--no-deps", str(path.resolve())], check=True
    )


def installed_local_plugins() -> dict[str, metadata.EntryPoint]:
    """List unambiguous local plugin entry points without importing their code."""
    candidates = metadata.entry_points(group=LOCAL_PLUGIN_GROUP)
    counts = Counter(entry.name for entry in candidates)
    plugins = {}
    for entry in candidates:
        if counts[entry.name] != 1 or entry.dist is None:
            continue
        entries = _distribution_entries(entry.dist)
        if _local_plugin_id(entry.dist.metadata.get("Name", ""), entries) == entry.name:
            plugins[_plugin_label(entry.name)] = entry
    return plugins


def uninstall_local_wheel(distribution: str) -> None:
    name = canonicalize_name(distribution, validate=True)
    try:
        installed = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        raise ValueError(f"{name} is not installed.") from None
    entries = _distribution_entries(installed)
    if _local_plugin_id(name, entries) is None and not _is_greeting_wheel(name, entries):
        raise ValueError(f"{name} does not provide a local plugin.")
    subprocess.run([sys.executable, "-m", "pip", "uninstall", "--yes", name], check=True)
