"""Inspect and manage user-authored IoTSploit plugin wheels."""

from __future__ import annotations

import importlib
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Collection, Mapping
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

LOCAL_PLUGIN_GROUP = "iotsploit.demo"
EXPLOIT_PLUGIN_GROUP = "iotsploit.exploit_plugins"
DEVICE_DRIVER_GROUP = "iotsploit.device_drivers"
EXCLUDED_PLUGIN_GROUPS = frozenset({"iotsploit.monitors"})
ALLOWED_EXTRA_GROUPS = frozenset({"console_scripts"})
PLUGIN_GROUP_NAME = re.compile(r"iotsploit\.[a-zA-Z0-9][a-zA-Z0-9_.-]*")
BUILT_IN_DISTRIBUTIONS = frozenset(
    {
        "iotsploit-core",
        "iotsploit-django",
        "iotsploit-cli",
        "iotsploit-exploits",
        "iotsploit-drivers",
        "iotsploit-platforms",
        "iotsploit-protocols",
        "iotsploit-mcp",
        "iotsploit-priv",
    }
)
MAX_WHEEL_BYTES = 32 * 1024 * 1024
PLUGIN_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
PLUGIN_TARGET = re.compile(
    r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*:[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*"
)


@dataclass(frozen=True)
class WheelMetadata:
    name: str
    version: str
    requires_python: str | None
    requires_dist: list[str]
    entry_points: dict[str, dict[str, str]]
    summary: str = ""
    author: str = ""
    license: str = ""


def _header_value(message, *keys: str) -> str:
    for key in keys:
        value = message.get(key)
        if value and value.strip():
            return value.strip()
    return ""


def inspect_wheel(path: Path) -> WheelMetadata:
    """Read distribution metadata directly from the archive without importing code."""
    filename_name, filename_version, _, _ = parse_wheel_filename(path.name)
    try:
        with ZipFile(path) as wheel:
            metadata_files = [
                name
                for name in wheel.namelist()
                if name.endswith(".dist-info/METADATA") and name.count("/") == 1
            ]
            if len(metadata_files) != 1:
                raise ValueError("Expected one top-level .dist-info/METADATA file.")
            metadata_file = metadata_files[0]
            message = BytesParser(policy=policy.default).parsebytes(
                wheel.read(metadata_file)
            )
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
        not name
        or canonicalize_name(name) != filename_name
        or not version
        or Version(version) != filename_version
    ):
        raise ValueError("Wheel filename and distribution metadata do not match.")

    return WheelMetadata(
        name=name,
        version=version,
        requires_python=message.get("Requires-Python"),
        requires_dist=message.get_all("Requires-Dist", []),
        entry_points={group: dict(entries[group]) for group in entries.sections()},
        summary=_header_value(message, "Summary"),
        author=_header_value(message, "Author", "Author-email"),
        license=_header_value(message, "License", "License-Expression"),
    )


def _distribution_entries(
    distribution: metadata.Distribution,
) -> dict[str, dict[str, str]]:
    groups: dict[str, dict[str, str]] = {}
    for entry in distribution.entry_points:
        groups.setdefault(entry.group, {})[entry.name] = entry.value
    return groups


def is_plugin_group(group: str) -> bool:
    """Return True for any installable IoTSploit plugin or device-driver entry-point group."""
    return group not in EXCLUDED_PLUGIN_GROUPS and bool(PLUGIN_GROUP_NAME.fullmatch(group))


def plugin_entry_points(
    name: str, entries: dict[str, dict[str, str]]
) -> list[tuple[str, str, str]]:
    """Return validated `(group, entry_name, target)` entries for a user plugin wheel."""
    try:
        canonical = canonicalize_name(name, validate=True)
    except Exception:
        return []
    if canonical in BUILT_IN_DISTRIBUTIONS:
        return []
    found: list[tuple[str, str, str]] = []
    for group, group_entries in entries.items():
        if group in ALLOWED_EXTRA_GROUPS:
            continue
        if not is_plugin_group(group):
            return []
        for entry_name, target in group_entries.items():
            if not (PLUGIN_ID.fullmatch(entry_name) and PLUGIN_TARGET.fullmatch(target)):
                return []
            found.append((group, entry_name, target))
    return found


def validate_local_wheel(
    wheel: WheelMetadata,
    existing_plugin_names: Collection[str] = (),
    existing_driver_names: Collection[str] = (),
) -> None:
    canonical = canonicalize_name(wheel.name)
    if canonical in BUILT_IN_DISTRIBUTIONS:
        raise ValueError(f"Cannot install over built-in package {wheel.name}.")

    plugin_eps = plugin_entry_points(wheel.name, wheel.entry_points)
    if not plugin_eps:
        raise ValueError(
            "Expected at least one iotsploit.* plugin or driver entry point "
            "(for example iotsploit.exploit_plugins, iotsploit.device_drivers, or iotsploit.custom)."
        )

    environment = default_environment()
    if not wheel.requires_python or environment[
        "python_full_version"
    ] not in SpecifierSet(wheel.requires_python):
        raise ValueError(
            f"Wheel requires Python {wheel.requires_python or '(unspecified)'}."
        )

    marker_environment = {**environment, "extra": ""}
    requires_core = False
    for declaration in wheel.requires_dist:
        requirement = Requirement(declaration)
        if requirement.marker and not requirement.marker.evaluate(
            environment=marker_environment
        ):
            continue
        if canonicalize_name(requirement.name) == "iotsploit-core":
            requires_core = bool(requirement.specifier)
        try:
            installed_version = metadata.version(requirement.name)
        except metadata.PackageNotFoundError:
            raise ValueError(f"Missing dependency {requirement}.") from None
        if (
            requirement.url
            or requirement.extras
            or installed_version not in requirement.specifier
        ):
            raise ValueError(
                f"Unsatisfied dependency {requirement} (installed: {installed_version})."
            )
    if not requires_core:
        raise ValueError(
            "The wheel must declare an iotsploit-core version requirement."
        )

    existing_plugins = set(existing_plugin_names)
    existing_drivers = set(existing_driver_names)
    for group, entry_name, _target in plugin_eps:
        if group == DEVICE_DRIVER_GROUP:
            if entry_name in existing_drivers:
                raise ValueError(f"Driver name {entry_name} is already in use.")
        elif entry_name in existing_plugins:
            raise ValueError(f"Plugin name {entry_name} is already in use.")
        if metadata.entry_points(group=group, name=entry_name):
            raise ValueError(f"Entry point {entry_name} is already installed.")
    for group, entries in wheel.entry_points.items():
        if is_plugin_group(group):
            continue
        for entry_name in entries:
            if metadata.entry_points(group=group, name=entry_name):
                raise ValueError(f"Entry point {entry_name} is already installed.")

    try:
        metadata.version(wheel.name)
    except metadata.PackageNotFoundError:
        pass
    else:
        raise ValueError(f"Distribution {wheel.name} is already installed.")


def _package_kinds(plugin_names: list[str], driver_names: list[str]) -> list[str]:
    kinds: list[str] = []
    if plugin_names:
        kinds.append("plugin")
    if driver_names:
        kinds.append("driver")
    return kinds


def describe_wheel_metadata(
    wheel: WheelMetadata,
    *,
    sha256: str | None = None,
    compatible: bool | None = None,
    reason: str | None = None,
) -> dict:
    """Format parsed wheel metadata into a JSON-serializable package payload."""
    canonical = canonicalize_name(wheel.name)
    eps = plugin_entry_points(wheel.name, wheel.entry_points)
    entry_list = [
        {"group": group, "name": entry_name, "target": target}
        for group, entry_name, target in eps
    ]
    plugin_names = [
        entry_name for group, entry_name, _ in eps if group != DEVICE_DRIVER_GROUP
    ]
    driver_names = [
        entry_name for group, entry_name, _ in eps if group == DEVICE_DRIVER_GROUP
    ]
    all_names = [*plugin_names, *driver_names]
    display_name = all_names[0] if len(all_names) == 1 else wheel.name
    payload = {
        "distribution": canonical,
        "name": display_name,
        "version": wheel.version,
        "summary": wheel.summary,
        "author": wheel.author,
        "license": wheel.license,
        "requires_python": wheel.requires_python,
        "requires_dist": list(wheel.requires_dist),
        "plugins": plugin_names,
        "drivers": driver_names,
        "kinds": _package_kinds(plugin_names, driver_names),
        "entry_points": entry_list,
    }
    if sha256 is not None:
        payload["sha256"] = sha256
    if compatible is not None:
        payload["compatible"] = compatible
        payload["reason"] = reason
    return payload


def _describe_distribution(
    distribution: metadata.Distribution,
    *,
    plugin_name_map: Mapping[str, str] | None = None,
) -> dict | None:
    meta = distribution.metadata
    raw_name = (meta.get("Name") or "").strip()
    if not raw_name:
        return None
    entries = _distribution_entries(distribution)
    eps = plugin_entry_points(raw_name, entries)
    if not eps:
        return None
    canonical = canonicalize_name(raw_name)
    name_map = plugin_name_map or {}
    plugin_names: list[str] = []
    driver_names: list[str] = []
    entry_list: list[dict[str, str]] = []
    for group, entry_name, target in eps:
        if group == DEVICE_DRIVER_GROUP:
            driver_names.append(entry_name)
        else:
            if group == EXPLOIT_PLUGIN_GROUP:
                dotted = target.replace(":", ".", 1)
                resolved = name_map.get(dotted, entry_name)
            else:
                resolved = entry_name
            plugin_names.append(resolved)
        entry_list.append({"group": group, "name": entry_name, "target": target})
    all_names = [*plugin_names, *driver_names]
    display_name = all_names[0] if len(all_names) == 1 else raw_name
    return {
        "distribution": canonical,
        "name": display_name,
        "version": distribution.version,
        "summary": _header_value(meta, "Summary"),
        "author": _header_value(meta, "Author", "Author-email"),
        "license": _header_value(meta, "License", "License-Expression"),
        "requires_python": meta.get("Requires-Python"),
        "requires_dist": list(meta.get_all("Requires-Dist") or []),
        "plugins": plugin_names,
        "drivers": driver_names,
        "kinds": _package_kinds(plugin_names, driver_names),
        "entry_points": entry_list,
        "state": "installed",
    }


def installed_plugin_packages(
    *,
    plugin_name_map: Mapping[str, str] | None = None,
    kind: str | None = None,
) -> list[dict]:
    """List installed user plugin and driver distributions purely from Python package metadata."""
    importlib.invalidate_caches()
    by_dist: dict[str, dict] = {}
    for distribution in metadata.distributions():
        described = _describe_distribution(distribution, plugin_name_map=plugin_name_map)
        if described is None:
            continue
        if kind and kind not in described["kinds"]:
            continue
        by_dist.setdefault(described["distribution"], described)
    return sorted(by_dist.values(), key=lambda pkg: (pkg["name"].lower(), pkg["distribution"]))


def distribution_driver_entry_points(distribution: str) -> list[str]:
    """Return validated `iotsploit.device_drivers` entry-point names for an installed distribution."""
    try:
        name = canonicalize_name(distribution, validate=True)
    except Exception:
        return []
    if name in BUILT_IN_DISTRIBUTIONS:
        return []
    importlib.invalidate_caches()
    try:
        installed = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return []
    entries = _distribution_entries(installed)
    return [
        entry_name
        for group, entry_name, _ in plugin_entry_points(name, entries)
        if group == DEVICE_DRIVER_GROUP
    ]


def installed_local_plugins() -> dict[str, metadata.EntryPoint]:
    """List unambiguous custom `iotsploit.*` entry points without importing their code."""
    importlib.invalidate_caches()
    all_eps = metadata.entry_points()
    groups = getattr(all_eps, "groups", None)
    if groups is None:
        groups = all_eps.keys() if isinstance(all_eps, dict) else {ep.group for ep in all_eps}
    candidates = []
    for group in sorted(groups):
        if group in (EXPLOIT_PLUGIN_GROUP, DEVICE_DRIVER_GROUP) or not is_plugin_group(group):
            continue
        candidates.extend(metadata.entry_points(group=group))
    counts = Counter(entry.name for entry in candidates)
    plugins: dict[str, metadata.EntryPoint] = {}
    for entry in candidates:
        if counts[entry.name] != 1 or entry.dist is None:
            continue
        raw_name = (entry.dist.metadata.get("Name") or "").strip()
        entries = _distribution_entries(entry.dist)
        valid_eps = plugin_entry_points(raw_name, entries)
        if any(group == entry.group and name == entry.name for group, name, _ in valid_eps):
            plugins[entry.name] = entry
    return plugins


def _top_level_modules(distribution: metadata.Distribution) -> set[str]:
    modules: set[str] = set()
    top_level = distribution.read_text("top_level.txt")
    if top_level:
        for line in top_level.splitlines():
            mod = line.strip()
            if mod:
                modules.add(mod)
    for file in distribution.files or ():
        parts = file.parts
        if not parts:
            continue
        head = parts[0]
        if head.endswith((".dist-info", ".data")) or head == "__pycache__":
            continue
        if len(parts) == 1 and head.endswith(".py"):
            modules.add(Path(head).stem)
        elif len(parts) > 1 and head.isidentifier():
            modules.add(head)
    return modules


def _purge_modules(roots: Collection[str]) -> None:
    if not roots:
        return
    prefixes = tuple(f"{root}." for root in roots)
    for mod_name in list(sys.modules):
        if mod_name in roots or mod_name.startswith(prefixes):
            sys.modules.pop(mod_name, None)


def install_local_wheel(
    path: Path,
    existing_plugin_names: Collection[str] = (),
    existing_driver_names: Collection[str] = (),
) -> WheelMetadata:
    wheel = inspect_wheel(path)
    validate_local_wheel(wheel, existing_plugin_names, existing_driver_names)
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--no-deps", str(path.resolve())],
        check=True,
    )
    importlib.invalidate_caches()
    return wheel


def uninstall_local_wheel(distribution: str) -> str:
    name = canonicalize_name(distribution, validate=True)
    if name in BUILT_IN_DISTRIBUTIONS:
        raise ValueError(f"Cannot uninstall built-in package {name}.")
    importlib.invalidate_caches()
    try:
        installed = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        raise ValueError(f"{name} is not installed.") from None
    entries = _distribution_entries(installed)
    if not plugin_entry_points(name, entries):
        raise ValueError(f"{name} does not provide an IoTSploit plugin or driver.")
    roots = _top_level_modules(installed)
    subprocess.run([sys.executable, "-m", "pip", "uninstall", "--yes", name], check=True)
    _purge_modules(roots)
    importlib.invalidate_caches()
    return name
