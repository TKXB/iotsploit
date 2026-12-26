#!/usr/bin/env python3
"""Tool management: code-derived discovery, validation, and cross-platform execution."""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .execution_backend import ExecutionResult, get_execution_backend_manager

logger = logging.getLogger(__name__)

# Detection results older than this (seconds) are re-probed; fresh ones are served
# from the runtime cache instead of re-running every tool's `--version`.
TOOL_CACHE_TTL_SECONDS = 3600

ALL_PLATFORMS: tuple[str, ...] = ("linux", "darwin", "windows")
_VALID_PLATFORMS = frozenset(ALL_PLATFORMS)

# Allowed keys in owner-declared TOOL_METADATA[binary_name].
# Platform gating lives solely in REQUIRES ("platform:<os>") so there is one source of truth.
VALID_TOOL_METADATA_KEYS = frozenset(
    {"description", "install_hint", "min_version", "max_version", "aliases"}
)
_SCALAR_METADATA_KEYS: tuple[str, ...] = (
    "description",
    "install_hint",
    "min_version",
    "max_version",
)


def normalize_tool_metadata(raw: Any, *, owner: str) -> Dict[str, Dict[str, Any]]:
    """Validate and normalize owner-declared ``TOOL_METADATA`` defensively.

    Returns ``{binary_name: {valid_field: value}}``. Never raises — malformed
    entries from a third-party plugin/driver log a warning and are ignored so
    other tools continue syncing cleanly.
    """
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        logger.warning(
            "Ignoring invalid TOOL_METADATA on %s: expected mapping, got %s",
            owner,
            type(raw).__name__,
        )
        return {}

    normalized: Dict[str, Dict[str, Any]] = {}
    for raw_name, raw_spec in raw.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            logger.warning(
                "Ignoring non-string or empty tool key %r in TOOL_METADATA on %s",
                raw_name,
                owner,
            )
            continue
        tool_name = raw_name.strip()
        if not isinstance(raw_spec, Mapping):
            logger.warning(
                "Ignoring invalid TOOL_METADATA[%r] on %s: expected mapping, got %s",
                tool_name,
                owner,
                type(raw_spec).__name__,
            )
            continue

        cleaned: Dict[str, Any] = {}
        for key, value in raw_spec.items():
            if key not in VALID_TOOL_METADATA_KEYS:
                logger.warning(
                    "Ignoring unknown TOOL_METADATA key %r for tool %r on %s",
                    key,
                    tool_name,
                    owner,
                )
                continue
            if value is None:
                continue
            if key in _SCALAR_METADATA_KEYS:
                if isinstance(value, str) and value.strip():
                    cleaned[key] = value.strip()
                else:
                    logger.warning(
                        "Ignoring invalid TOOL_METADATA[%r][%r] on %s: expected non-empty str",
                        tool_name,
                        key,
                        owner,
                    )
            elif key == "aliases":
                if isinstance(value, (list, tuple, set)) and not isinstance(value, (str, bytes)):
                    valid_aliases = [
                        item.strip()
                        for item in value
                        if isinstance(item, str) and item.strip()
                    ]
                    if len(valid_aliases) != len(value):
                        logger.warning(
                            "Dropped non-string or empty alias entries in TOOL_METADATA[%r] on %s",
                            tool_name,
                            owner,
                        )
                    if valid_aliases:
                        cleaned["aliases"] = sorted(set(valid_aliases))
                else:
                    logger.warning(
                        "Ignoring invalid TOOL_METADATA[%r]['aliases'] on %s: expected list of strings",
                        tool_name,
                        owner,
                    )
        if cleaned:
            normalized[tool_name] = cleaned

    return normalized


def extract_owner_tool_metadata(owner_obj: Any, *, owner: str) -> Dict[str, Dict[str, Any]]:
    """Safely read and validate ``TOOL_METADATA`` from a plugin, driver, or programmer class."""
    try:
        raw = getattr(owner_obj, "TOOL_METADATA", None)
    except Exception as exc:
        logger.warning("Failed reading TOOL_METADATA from %s: %s", owner, exc)
        return {}
    return normalize_tool_metadata(raw, owner=owner)


def default_tool_metadata(name: str, used_by: Sequence[str] = ()) -> Dict[str, Any]:
    """Return generic fallback metadata for ``name`` when no owner declared it."""
    if used_by:
        description = f"External binary '{name}' used by {', '.join(used_by)}"
    else:
        description = f"External binary '{name}'"
    return {
        "description": description,
        "install_hint": f"Install '{name}' and ensure it is on PATH.",
        "min_version": None,
        "max_version": None,
        "aliases": [],
        "platforms": list(ALL_PLATFORMS),
    }


def _order_platforms(platforms: Sequence[str]) -> List[str]:
    ordered = [p for p in ALL_PLATFORMS if p in platforms]
    return ordered or list(ALL_PLATFORMS)


class ToolStatus(Enum):
    """Tool availability status"""

    AVAILABLE = "available"
    MISSING = "missing"
    INVALID = "invalid"
    PERMISSION_DENIED = "permission_denied"
    VERSION_MISMATCH = "version_mismatch"


@dataclass
class ToolInfo:
    """Information about a registered external binary."""

    name: str
    path: Optional[str] = None
    version: Optional[str] = None
    status: ToolStatus = ToolStatus.MISSING
    aliases: List[str] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    platforms: List[str] = field(default_factory=lambda: list(ALL_PLATFORMS))
    min_version: Optional[str] = None
    max_version: Optional[str] = None
    last_checked: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    description: Optional[str] = None
    required: bool = False
    install_hint: Optional[str] = None
    source: str = "manual"
    used_by: List[str] = field(default_factory=list)


@dataclass
class CategoryInfo:
    """Information about the tool category"""

    name: str
    description: str
    tools: List[str] = field(default_factory=list)


class SystemHealth(Enum):
    """System health status"""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    CRITICAL = "critical"


@dataclass
class SystemStatus:
    """Overall system status"""

    health: SystemHealth
    total_tools: int
    available_tools: int
    missing_tools: int
    required_missing: int
    can_operate: bool
    recommendations: List[str] = field(default_factory=list)


class ToolRegistry:
    """In-memory tool registry backed by a host-local runtime probe cache."""

    def __init__(self, cache_path: Optional[str] = None):
        self.tools: Dict[str, ToolInfo] = {}
        self.cache_path = cache_path or self._get_default_cache_path()
        self._lock = threading.RLock()
        self._cache_overlay: Dict[str, Dict[str, Any]] = {}
        self._load_cache_overlay()

    def _get_default_cache_path(self) -> str:
        """Store host-specific probe cache under ~/.iotsploit/, independent of cwd."""
        cache_dir = Path.home() / ".iotsploit"
        return str(cache_dir / ".tools_cache.json")

    def _load_cache_overlay(self) -> None:
        """Read machine-specific detection results from the runtime cache."""
        if not os.path.exists(self.cache_path):
            return
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                cache = json.load(f)
        except Exception as exc:
            logger.warning("Ignoring unreadable tool cache %s: %s", self.cache_path, exc)
            return
        tools_cache = cache.get("tools", {})
        if isinstance(tools_cache, dict):
            self._cache_overlay = {
                name: entry for name, entry in tools_cache.items() if isinstance(entry, dict)
            }

    def apply_cached_runtime(self, tool_info: ToolInfo) -> None:
        """Overlay cached probe fields onto ``tool_info`` when available."""
        runtime = self._cache_overlay.get(tool_info.name)
        if not runtime:
            return
        if "path" in runtime and tool_info.path is None:
            tool_info.path = runtime["path"]
        if "version" in runtime and tool_info.version is None:
            tool_info.version = runtime["version"]
        if "last_checked" in runtime and tool_info.last_checked is None:
            tool_info.last_checked = runtime["last_checked"]
        if isinstance(runtime.get("status"), str):
            try:
                tool_info.status = ToolStatus(runtime["status"])
            except ValueError:
                tool_info.status = ToolStatus.MISSING

    def save_cache(self) -> None:
        """Persist machine-specific detection results to the runtime cache."""
        try:
            with self._lock:
                cache = {
                    "tools": {
                        name: {
                            "path": tool.path,
                            "version": tool.version,
                            "status": tool.status.value if hasattr(tool.status, "value") else str(tool.status),
                            "last_checked": tool.last_checked,
                        }
                        for name, tool in self.tools.items()
                    }
                }
                self._cache_overlay = dict(cache["tools"])
                Path(self.cache_path).parent.mkdir(parents=True, exist_ok=True)
                with open(self.cache_path, "w", encoding="utf-8") as f:
                    json.dump(cache, f, indent=2)
            logger.debug("Saved tool runtime cache to %s", self.cache_path)
        except Exception as exc:
            logger.error("Failed to save tool cache: %s", exc)

    def clear_cache_overlay(self) -> None:
        """Discard in-memory cache overlay entries."""
        with self._lock:
            self._cache_overlay.clear()

    def register_tool(self, tool_info: ToolInfo) -> None:
        """Register or replace a tool in memory."""
        with self._lock:
            self.tools[tool_info.name] = tool_info

    def unregister_tool(self, name: str) -> bool:
        """Remove a tool from the in-memory registry."""
        with self._lock:
            removed = self.tools.pop(name, None)
            self._cache_overlay.pop(name, None)
            return removed is not None

    def get_tool(self, name: str) -> Optional[ToolInfo]:
        """Get tool information by name or alias."""
        with self._lock:
            if name in self.tools:
                return self.tools[name]

            for tool in self.tools.values():
                if name in tool.aliases:
                    return tool

            return None

    def list_tools(self) -> List[ToolInfo]:
        """List all registered tools."""
        with self._lock:
            return list(self.tools.values())


class PathResolver:
    """Resolves tool paths across different platforms."""

    def __init__(self):
        self.platform = platform.system().lower()
        self.search_paths = self._get_search_paths()
        self._path_cache: Dict[str, str] = {}

    def clear_cache(self) -> None:
        """Clear cached path resolutions and refresh search paths from PATH."""
        self._path_cache.clear()
        self.search_paths = self._get_search_paths()

    def _get_search_paths(self) -> List[str]:
        """Get platform-specific search paths."""
        paths: List[str] = []

        system_path = os.environ.get("PATH", "")
        if system_path:
            paths.extend(system_path.split(os.pathsep))

        if self.platform == "linux":
            paths.extend([
                "/usr/bin", "/usr/local/bin", "/bin", "/sbin",
                "/usr/sbin", "/usr/local/sbin", "/opt/bin",
            ])
        elif self.platform == "darwin":
            paths.extend([
                "/usr/bin", "/usr/local/bin", "/bin", "/sbin",
                "/usr/sbin", "/opt/homebrew/bin", "/usr/local/sbin",
            ])
        elif self.platform == "windows":
            paths.extend([
                "C:\\Windows\\System32", "C:\\Windows",
                "C:\\Program Files", "C:\\Program Files (x86)",
            ])

        home = Path.home()
        paths.extend([
            str(home / "bin"),
            str(home / ".local" / "bin"),
            str(home / "go" / "bin"),
        ])

        return [p for p in paths if p and os.path.exists(p)]

    def resolve_tool_path(self, tool_name: str, aliases: Optional[List[str]] = None) -> Optional[str]:
        """Resolve the full path to a tool."""
        cache_key = f"{tool_name}:{','.join(aliases or [])}"
        if cache_key in self._path_cache:
            cached_path = self._path_cache[cache_key]
            if self._validate_executable(cached_path):
                return cached_path
            del self._path_cache[cache_key]

        names_to_try = [tool_name] + (aliases or [])

        for name in names_to_try:
            path = shutil.which(name)
            if path and self._validate_executable(path):
                self._path_cache[cache_key] = path
                return path

            for search_path in self.search_paths:
                potential_path = os.path.join(search_path, name)

                if self.platform == "windows" and not potential_path.endswith(".exe"):
                    potential_path += ".exe"

                if os.path.exists(potential_path) and self._validate_executable(potential_path):
                    self._path_cache[cache_key] = potential_path
                    return potential_path

        return None

    def _validate_executable(self, path: str) -> bool:
        """Validate that a path points to an executable file."""
        try:
            return os.path.isfile(path) and os.access(path, os.X_OK)
        except (OSError, PermissionError):
            return False


class ToolValidator:
    """Validates tool availability and versions."""

    def __init__(self, path_resolver: PathResolver):
        self.path_resolver = path_resolver

    def validate_tool(self, tool_info: ToolInfo, *, force_refresh: bool = False) -> ToolInfo:
        """Validate a tool and update its runtime status.

        When ``force_refresh`` is True, cached path and version values are
        cleared first so binaries moved on disk or upgraded in place are
        rediscovered cleanly. Even on a normal validation, a previously cached
        path that no longer exists on disk is cleared and re-resolved.
        """
        current_platform = platform.system().lower()
        if current_platform not in tool_info.platforms:
            tool_info.path = None
            tool_info.version = None
            tool_info.status = ToolStatus.INVALID
            tool_info.last_checked = time.time()
            return tool_info

        if force_refresh or (tool_info.path and not os.path.exists(tool_info.path)):
            tool_info.path = None
            tool_info.version = None
            tool_info.last_checked = None

        if not tool_info.path:
            tool_info.path = self.path_resolver.resolve_tool_path(
                tool_info.name, tool_info.aliases
            )

        if not tool_info.path:
            tool_info.version = None
            tool_info.status = ToolStatus.MISSING
            tool_info.last_checked = time.time()
            return tool_info

        if not os.access(tool_info.path, os.X_OK):
            tool_info.version = None
            tool_info.status = ToolStatus.PERMISSION_DENIED
            tool_info.last_checked = time.time()
            return tool_info

        try:
            version = self._get_tool_version(tool_info)
            if version:
                tool_info.version = version
                if self._check_version_compatibility(tool_info):
                    tool_info.status = ToolStatus.AVAILABLE
                else:
                    tool_info.status = ToolStatus.VERSION_MISMATCH
            else:
                tool_info.version = None
                tool_info.status = ToolStatus.AVAILABLE
        except Exception as exc:
            logger.warning("Version check failed for %s: %s", tool_info.name, exc)
            tool_info.status = ToolStatus.AVAILABLE

        tool_info.last_checked = time.time()
        return tool_info

    def _get_tool_version(self, tool_info: ToolInfo) -> Optional[str]:
        """Get tool version."""
        version_commands = [
            ["--version"],
            ["-v"],
            ["-V"],
            ["version"],
            ["--help"],
        ]

        for cmd_args in version_commands:
            try:
                result = subprocess.run(
                    [tool_info.path] + cmd_args,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )

                output = result.stdout + result.stderr
                version = self._extract_version(output)
                if version:
                    return version

            except (subprocess.TimeoutExpired, subprocess.SubprocessError, FileNotFoundError):
                continue

        return None

    def _extract_version(self, output: str) -> Optional[str]:
        """Extract version number from command output."""
        patterns = [
            r"version\s+(\d+\.\d+(?:\.\d+)?)",
            r"v(\d+\.\d+(?:\.\d+)?)",
            r"(\d+\.\d+(?:\.\d+)?)",
            r"Version:\s*(\d+\.\d+(?:\.\d+)?)",
        ]

        for pattern in patterns:
            match = re.search(pattern, output, re.IGNORECASE)
            if match:
                return match.group(1)

        return None

    def _check_version_compatibility(self, tool_info: ToolInfo) -> bool:
        """Check if tool version meets requirements."""
        if not tool_info.version:
            return True

        try:
            from packaging import version

            tool_version = version.parse(tool_info.version)

            if tool_info.min_version:
                min_ver = version.parse(tool_info.min_version)
                if tool_version < min_ver:
                    return False

            if tool_info.max_version:
                max_ver = version.parse(tool_info.max_version)
                if tool_version > max_ver:
                    return False

            return True
        except Exception:
            return True


class ToolExecutor:
    """Executes tools with proper environment and error handling."""

    def __init__(self, tool_registry: ToolRegistry, validator: ToolValidator):
        self.registry = tool_registry
        self.validator = validator
        self.backend_manager = get_execution_backend_manager()

    def execute_tool(
        self,
        tool_name: str,
        args: List[str],
        working_dir: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        backend: Optional[str] = None,
    ) -> ExecutionResult:
        """Execute a tool with given arguments."""
        tool_info = self.registry.get_tool(tool_name)
        if not tool_info:
            raise ValueError(f"Tool '{tool_name}' not found in registry")

        tool_info = self.validator.validate_tool(tool_info)
        if tool_info.status != ToolStatus.AVAILABLE:
            raise RuntimeError(f"Tool '{tool_name}' is not available: {tool_info.status.value}")

        logger.info("Executing: %s %s", tool_info.path, " ".join(args))

        return self.backend_manager.execute(
            tool_path=tool_info.path,
            args=args,
            backend=backend,
            working_dir=working_dir,
            env=env,
            timeout=timeout,
        )


class ToolManager:
    """Main tool management interface with code-derived ownership tracking."""

    def __init__(self, cache_path: Optional[str] = None):
        self.registry = ToolRegistry(cache_path=cache_path)
        self.path_resolver = PathResolver()
        self.validator = ToolValidator(self.path_resolver)
        self.executor = ToolExecutor(self.registry, self.validator)
        self.backend_manager = get_execution_backend_manager()
        # Maps tool_name -> {owner_key -> {"display", "namespace", "platforms"}}
        self._derived_owners: Dict[str, Dict[str, Dict[str, Any]]] = {}
        # Tools registered directly without an owner (retained across syncs)
        self._manual_tools: set[str] = set()
        self._sync_callback: Optional[Callable[[], None]] = None
        self._lock = threading.RLock()

    def set_sync_callback(self, callback: Optional[Callable[[], None]]) -> None:
        """Register a callback invoked on reload_configurations()."""
        self._sync_callback = callback

    def _current_platform(self) -> str:
        return platform.system().lower()

    def is_applicable(self, tool: ToolInfo | str) -> bool:
        """Return True if ``tool`` applies to the current host platform."""
        tool_info = self.registry.get_tool(tool) if isinstance(tool, str) else tool
        if not tool_info:
            return False
        return self._current_platform() in tool_info.platforms

    def get_applicable_tools(self) -> List[ToolInfo]:
        """Return all registered tools supported on the current host platform."""
        return [
            tool for tool in self.registry.list_tools() if self.is_applicable(tool)
        ]

    # ========== Ownership & Derivation ==========

    def sync_from_requirements(
        self,
        plugin_requirements: Optional[Dict[str, Sequence[str]]] = None,
        driver_requirements: Optional[Dict[str, Sequence[str]]] = None,
        firmware_tools: Optional[Dict[str, Sequence[str]]] = None,
        *,
        plugin_metadata: Optional[Dict[str, Any]] = None,
        driver_metadata: Optional[Dict[str, Any]] = None,
        firmware_metadata: Optional[Dict[str, Any]] = None,
        probe: bool = True,
    ) -> Dict[str, ToolInfo]:
        """Reconcile derived tools from declared plugin, driver, and firmware requirements.

        Only namespaces explicitly passed (not ``None``) are replaced. Shared
        binaries merge their ``used_by`` owners, platform constraints, and
        owner-declared metadata; a derived tool is removed only when its last
        owner disappears.
        """
        namespace_inputs: List[tuple[str, Dict[str, Sequence[str]], Dict[str, Any]]] = []
        if plugin_requirements is not None:
            namespace_inputs.append(("plugin", plugin_requirements, plugin_metadata or {}))
        if driver_requirements is not None:
            namespace_inputs.append(("driver", driver_requirements, driver_metadata or {}))
        if firmware_tools is not None:
            namespace_inputs.append(("firmware", firmware_tools, firmware_metadata or {}))

        with self._lock:
            for namespace, owner_map, metadata_map in namespace_inputs:
                # Drop stale owner entries for this namespace first.
                for owners in self._derived_owners.values():
                    for key in [k for k, spec in owners.items() if spec["namespace"] == namespace]:
                        del owners[key]

                # Add current owner declarations for this namespace.
                for owner_name, requirements in owner_map.items():
                    reqs = tuple(requirements or ())
                    explicit_platforms = [
                        value
                        for req in reqs
                        for kind, sep, value in (req.partition(":"),)
                        if sep and kind == "platform" and value in _VALID_PLATFORMS
                    ]
                    owner_platforms = _order_platforms(explicit_platforms) if explicit_platforms else None

                    owner_key = f"{namespace}:{owner_name}"
                    try:
                        raw_owner_meta = metadata_map.get(owner_name) if isinstance(metadata_map, Mapping) else None
                        validated_owner_meta = normalize_tool_metadata(raw_owner_meta, owner=owner_key)
                    except Exception as exc:
                        logger.warning("Failed to process TOOL_METADATA for %s: %s", owner_key, exc)
                        validated_owner_meta = {}

                    for req in reqs:
                        kind, sep, value = req.partition(":")
                        if not sep or kind != "binary" or not value:
                            continue
                        tool_name = value.strip()
                        if not tool_name:
                            continue
                        self._derived_owners.setdefault(tool_name, {})[owner_key] = {
                            "display": owner_name,
                            "namespace": namespace,
                            "platforms": owner_platforms,
                            "metadata": dict(validated_owner_meta.get(tool_name, {})),
                        }

            revalidated = self._reconcile_derived_tools(probe=probe)

        if revalidated:
            self.registry.save_cache()

        return dict(self.registry.tools)

    def _merge_owner_metadata(
        self,
        tool_name: str,
        owners: Dict[str, Dict[str, Any]],
        *,
        used_by: Sequence[str],
    ) -> Dict[str, Any]:
        """Deterministically merge owner-declared metadata for ``tool_name``.

        Owners are visited in sorted ``owner_key`` order. For scalar fields
        (description, install_hint, min_version, max_version), the first
        non-empty value wins and conflicts are logged as warnings. Aliases
        are unioned deterministically. Missing fields fall back to
        ``default_tool_metadata()``.
        """
        defaults = default_tool_metadata(tool_name, used_by=used_by)
        chosen: Dict[str, Any] = {}
        chosen_by: Dict[str, str] = {}
        aliases: set[str] = set()

        for owner_key, spec in sorted(owners.items()):
            meta = spec.get("metadata") or {}
            if not isinstance(meta, Mapping):
                continue
            for field_name in _SCALAR_METADATA_KEYS:
                value = meta.get(field_name)
                if not value:
                    continue
                if field_name not in chosen:
                    chosen[field_name] = value
                    chosen_by[field_name] = owner_key
                elif chosen[field_name] != value:
                    logger.warning(
                        "Conflicting TOOL_METADATA for '%s' field '%s': keeping %r from %s, ignoring %r from %s",
                        tool_name,
                        field_name,
                        chosen[field_name],
                        chosen_by[field_name],
                        value,
                        owner_key,
                    )
            for alias in meta.get("aliases") or ():
                aliases.add(alias)

        return {
            "description": chosen.get("description") or defaults["description"],
            "install_hint": chosen.get("install_hint") or defaults["install_hint"],
            "min_version": chosen.get("min_version", defaults["min_version"]),
            "max_version": chosen.get("max_version", defaults["max_version"]),
            "aliases": sorted(aliases) if aliases else list(defaults["aliases"]),
            "platforms": list(defaults["platforms"]),
        }

    def unregister_owner(self, owner: str) -> List[str]:
        """Remove a single owner and prune any derived tool whose last owner disappeared.

        ``owner`` may be a namespaced key (e.g. ``"plugin:nmap_scan"``) or a
        plain owner name (e.g. ``"nmap_scan"``). Returns names of removed tools.
        """
        removed_tools: List[str] = []
        with self._lock:
            before = set(self.registry.tools.keys())
            for owners in self._derived_owners.values():
                for key in list(owners.keys()):
                    if key == owner or owners[key]["display"] == owner:
                        del owners[key]
            self._reconcile_derived_tools(probe=False)
            after = set(self.registry.tools.keys())
            removed_tools = sorted(before - after)
        if removed_tools:
            self.registry.save_cache()
        return removed_tools

    def _reconcile_derived_tools(self, *, probe: bool) -> int:
        """Rebuild registry entries from ``_derived_owners``. Caller holds ``_lock``."""
        now = time.time()
        revalidated = 0

        for tool_name in list(self._derived_owners.keys()):
            owners = self._derived_owners[tool_name]
            if not owners:
                del self._derived_owners[tool_name]
                if tool_name not in self._manual_tools:
                    self.registry.unregister_tool(tool_name)
                else:
                    existing = self.registry.get_tool(tool_name)
                    if existing:
                        existing.used_by = []
                        existing.source = "manual"
                continue

            used_by = sorted({spec["display"] for spec in owners.values()})
            resolved = self._merge_owner_metadata(tool_name, owners, used_by=used_by)

            merged_platforms: set[str] = set()
            for spec in owners.values():
                if spec["platforms"] is not None:
                    merged_platforms.update(spec["platforms"])
                else:
                    merged_platforms.update(resolved["platforms"])
            platforms = _order_platforms(list(merged_platforms))

            namespaces = {spec["namespace"] for spec in owners.values()}
            if "plugin" in namespaces:
                source = "plugin_requires"
            elif "driver" in namespaces:
                source = "driver_requires"
            else:
                source = "firmware"

            existing = self.registry.tools.get(tool_name)
            if existing is not None:
                platforms_changed = existing.platforms != platforms
                constraints_changed = (
                    existing.min_version != resolved["min_version"]
                    or existing.max_version != resolved["max_version"]
                    or existing.aliases != resolved["aliases"]
                )
                existing.used_by = used_by
                existing.platforms = platforms
                existing.source = source
                existing.description = resolved["description"]
                existing.install_hint = resolved["install_hint"]
                existing.min_version = resolved["min_version"]
                existing.max_version = resolved["max_version"]
                existing.aliases = list(resolved["aliases"])
                tool_info = existing
                needs_probe = (
                    platforms_changed
                    or constraints_changed
                    or not tool_info.last_checked
                    or (now - tool_info.last_checked) >= TOOL_CACHE_TTL_SECONDS
                    or (tool_info.path is not None and not os.path.exists(tool_info.path))
                )
            else:
                tool_info = ToolInfo(
                    name=tool_name,
                    aliases=list(resolved["aliases"]),
                    platforms=platforms,
                    min_version=resolved["min_version"],
                    max_version=resolved["max_version"],
                    description=resolved["description"],
                    required=False,
                    install_hint=resolved["install_hint"],
                    source=source,
                    used_by=used_by,
                )
                self.registry.apply_cached_runtime(tool_info)
                version_status_stale = False
                if tool_info.version and tool_info.status in (
                    ToolStatus.AVAILABLE,
                    ToolStatus.VERSION_MISMATCH,
                ):
                    expected = (
                        ToolStatus.AVAILABLE
                        if self.validator._check_version_compatibility(tool_info)
                        else ToolStatus.VERSION_MISMATCH
                    )
                    if tool_info.status != expected:
                        tool_info.status = expected
                        version_status_stale = True
                self.registry.register_tool(tool_info)
                needs_probe = (
                    version_status_stale
                    or not tool_info.last_checked
                    or (now - tool_info.last_checked) >= TOOL_CACHE_TTL_SECONDS
                    or (tool_info.path is not None and not os.path.exists(tool_info.path))
                    or not self.is_applicable(tool_info)
                )

            if probe and needs_probe:
                self.registry.tools[tool_name] = self.validator.validate_tool(tool_info)
                revalidated += 1

        return revalidated

    # ========== Discovery & Execution ==========

    def discover_tools(self, *, force_refresh: bool = False) -> Dict[str, ToolStatus]:
        """Discover and validate all registered tools.

        Pass ``force_refresh=True`` to clear cached path resolutions and
        re-probe every binary from scratch.
        """
        results: Dict[str, ToolStatus] = {}
        with self._lock:
            if force_refresh:
                self.path_resolver.clear_cache()
                self.registry.clear_cache_overlay()

            for tool_name, tool_info in list(self.registry.tools.items()):
                validated_tool = self.validator.validate_tool(
                    tool_info, force_refresh=force_refresh
                )
                self.registry.tools[tool_name] = validated_tool
                results[tool_name] = validated_tool.status

        self.registry.save_cache()
        return results

    def get_tool_status(self, tool_name: str, *, force_refresh: bool = False) -> Optional[ToolStatus]:
        """Get the status of a specific tool."""
        tool_info = self.registry.get_tool(tool_name)
        if not tool_info:
            return None

        stale = (
            force_refresh
            or not tool_info.last_checked
            or (time.time() - tool_info.last_checked) > TOOL_CACHE_TTL_SECONDS
            or (tool_info.path is not None and not os.path.exists(tool_info.path))
        )
        if stale:
            if force_refresh:
                self.path_resolver.clear_cache()
            tool_info = self.validator.validate_tool(tool_info, force_refresh=force_refresh)
            self.registry.tools[tool_info.name] = tool_info
            self.registry.save_cache()

        return tool_info.status

    def execute(self, tool_name: str, args: List[str], **kwargs) -> ExecutionResult:
        """Execute a tool with arguments."""
        return self.executor.execute_tool(tool_name, args, **kwargs)

    def is_available(self, tool_name: str) -> bool:
        """Check if a tool is available for use."""
        status = self.get_tool_status(tool_name)
        return status == ToolStatus.AVAILABLE

    def list_available_tools(self) -> List[str]:
        """List all available tools on the current platform."""
        return [
            tool.name for tool in self.get_applicable_tools() if self.is_available(tool.name)
        ]

    def add_tool(
        self,
        name: str,
        path: Optional[str] = None,
        aliases: Optional[List[str]] = None,
        save_config: bool = False,
        *,
        owner: Optional[str] = None,
        source: str = "manual",
        required: bool = False,
        description: Optional[str] = None,
        install_hint: Optional[str] = None,
        platforms: Optional[List[str]] = None,
        min_version: Optional[str] = None,
        max_version: Optional[str] = None,
        **kwargs,
    ) -> bool:
        """Register a tool in memory and probe its availability.

        ``save_config`` is retained as an ignored compatibility parameter now
        that static tool definitions are code-derived rather than written to
        ``conf/tools.json``.
        """
        del save_config
        defaults = default_tool_metadata(name, used_by=[owner] if owner else ())

        with self._lock:
            existing = self.registry.tools.get(name)
            if owner is not None:
                namespace = (
                    "plugin"
                    if source == "plugin_requires"
                    else "driver"
                    if source == "driver_requires"
                    else "firmware"
                    if source == "firmware"
                    else "manual"
                )
                owner_key = f"{namespace}:{owner}"
                owner_meta: Dict[str, Any] = {}
                if description:
                    owner_meta["description"] = description
                if install_hint:
                    owner_meta["install_hint"] = install_hint
                if min_version:
                    owner_meta["min_version"] = min_version
                if max_version:
                    owner_meta["max_version"] = max_version
                if aliases:
                    owner_meta["aliases"] = list(aliases)
                self._derived_owners.setdefault(name, {})[owner_key] = {
                    "display": owner,
                    "namespace": namespace,
                    "platforms": _order_platforms(platforms) if platforms else None,
                    "metadata": owner_meta,
                }
            else:
                self._manual_tools.add(name)

            used_by = (
                sorted({spec["display"] for spec in self._derived_owners.get(name, {}).values()})
                if name in self._derived_owners
                else (list(existing.used_by) if existing else [])
            )

            merged_platforms = _order_platforms(platforms) if platforms else (
                list(existing.platforms) if existing else list(defaults["platforms"])
            )

            tool_info = ToolInfo(
                name=name,
                path=path if path is not None else (existing.path if existing else None),
                aliases=aliases if aliases is not None else (
                    list(existing.aliases) if existing else list(defaults["aliases"])
                ),
                platforms=merged_platforms,
                min_version=min_version if min_version is not None else (
                    existing.min_version if existing else defaults["min_version"]
                ),
                max_version=max_version if max_version is not None else (
                    existing.max_version if existing else defaults["max_version"]
                ),
                description=description or (existing.description if existing else defaults["description"]),
                required=required or (existing.required if existing else False),
                install_hint=install_hint or (existing.install_hint if existing else defaults["install_hint"]),
                source=source if source != "manual" or existing is None else existing.source,
                used_by=used_by,
                **kwargs,
            )

            validated_tool = self.validator.validate_tool(tool_info)
            self.registry.register_tool(validated_tool)

        self.registry.save_cache()
        return validated_tool.status == ToolStatus.AVAILABLE

    def remove_tool(self, name: str) -> bool:
        """Remove a tool from the in-memory registry and ownership table."""
        with self._lock:
            self._derived_owners.pop(name, None)
            self._manual_tools.discard(name)
            removed = self.registry.unregister_tool(name)
        if removed:
            self.registry.save_cache()
        return removed

    # ========== Status, Health & Metadata ==========

    def get_category_info(self) -> CategoryInfo:
        """Return category metadata derived from applicable registered tools."""
        applicable_names = [tool.name for tool in self.get_applicable_tools()]
        return CategoryInfo(
            name="IoTSploit Tools",
            description="External binaries derived from loaded plugins, drivers, and firmware programmers",
            tools=applicable_names,
        )

    def get_available_tools(self) -> List[str]:
        """Get list of available tools applicable to this host."""
        return [
            tool.name for tool in self.get_applicable_tools() if self.is_available(tool.name)
        ]

    def get_missing_tools(self) -> List[str]:
        """Get list of missing tools applicable to this host."""
        return [
            tool.name for tool in self.get_applicable_tools() if not self.is_available(tool.name)
        ]

    def get_required_tools(self) -> List[str]:
        """Get list of system-wide required tools applicable to this host."""
        return [
            tool.name for tool in self.get_applicable_tools() if tool.required
        ]

    def get_optional_tools(self) -> List[str]:
        """Get list of optional tools applicable to this host."""
        return [
            tool.name for tool in self.get_applicable_tools() if not tool.required
        ]

    def validate_tools(self) -> Dict[str, Any]:
        """Validate all tools applicable to the current host platform."""
        applicable = self.get_applicable_tools()
        results: Dict[str, Any] = {
            "total_tools": len(applicable),
            "available_tools": [],
            "missing_tools": [],
            "required_missing": [],
            "can_operate": True,
        }

        for tool in applicable:
            if self.is_available(tool.name):
                results["available_tools"].append(tool.name)
            else:
                results["missing_tools"].append(tool.name)
                if tool.required:
                    results["required_missing"].append(tool.name)

        results["can_operate"] = len(results["required_missing"]) == 0
        return results

    def get_install_hints(self) -> Dict[str, str]:
        """Get installation hints for missing tools applicable to this host."""
        hints: Dict[str, str] = {}
        for tool_name in self.get_missing_tools():
            tool_info = self.registry.get_tool(tool_name)
            if tool_info and tool_info.install_hint:
                hints[tool_name] = tool_info.install_hint
        return hints

    def reload_configurations(self) -> None:
        """Re-sync tool declarations (if wired) and force a fresh binary probe."""
        if self._sync_callback is not None:
            self._sync_callback()
        self.discover_tools(force_refresh=True)
        logger.info("Refreshed derived tool registry and binary probes")

    def get_config_stats(self) -> Dict[str, Any]:
        """Get statistics about registered tools directly from the registry."""
        tools = self.registry.list_tools()
        stats: Dict[str, Any] = {
            "total_tools": len(tools),
            "applicable_tools": len(self.get_applicable_tools()),
            "total_aliases": sum(len(t.aliases) for t in tools),
            "tools_by_platform": {p: 0 for p in ALL_PLATFORMS},
            "tools_by_source": {},
            "required_tools": 0,
            "optional_tools": 0,
        }

        for tool in tools:
            for plat in tool.platforms:
                if plat in stats["tools_by_platform"]:
                    stats["tools_by_platform"][plat] += 1
            stats["tools_by_source"][tool.source] = stats["tools_by_source"].get(tool.source, 0) + 1
            if tool.required:
                stats["required_tools"] += 1
            else:
                stats["optional_tools"] += 1

        return stats

    def get_system_status(self) -> SystemStatus:
        """Get comprehensive system status."""
        validation = self.validate_tools()

        if validation["required_missing"]:
            health = SystemHealth.CRITICAL
        elif validation["missing_tools"]:
            health = SystemHealth.DEGRADED
        else:
            health = SystemHealth.HEALTHY

        recommendations: List[str] = []
        if validation["required_missing"]:
            recommendations.append(f"Install {len(validation['required_missing'])} required tools")
        if len(validation["missing_tools"]) > len(validation["required_missing"]):
            optional_missing = len(validation["missing_tools"]) - len(validation["required_missing"])
            recommendations.append(f"Consider installing {optional_missing} optional tools")

        return SystemStatus(
            health=health,
            total_tools=validation["total_tools"],
            available_tools=len(validation["available_tools"]),
            missing_tools=len(validation["missing_tools"]),
            required_missing=len(validation["required_missing"]),
            can_operate=validation["can_operate"],
            recommendations=recommendations,
        )

    def get_health_report(self) -> Dict[str, Any]:
        """Get detailed health report."""
        status = self.get_system_status()
        validation = self.validate_tools()

        return {
            "timestamp": self._get_timestamp(),
            "system_health": status.health.value,
            "can_operate": status.can_operate,
            "summary": {
                "total_tools": status.total_tools,
                "available_tools": status.available_tools,
                "missing_tools": status.missing_tools,
                "required_missing": status.required_missing,
            },
            "tools": {
                "available": validation["available_tools"],
                "missing": validation["missing_tools"],
                "required_missing": validation["required_missing"],
            },
            "recommendations": status.recommendations,
            "backend_status": self.backend_manager.get_status(),
            "queue_status": {
                "total_tasks": 0,
                "pending_tasks": 0,
                "running_tasks": 0,
                "completed_tasks": 0,
                "failed_tasks": 0,
                "cancelled_tasks": 0,
                "average_execution_time": 0.0,
                "queue_size": 0,
            },
        }

    def _get_timestamp(self) -> str:
        """Get current timestamp."""
        return datetime.now().isoformat()

    def get_system_health(self, force_refresh: bool = False):
        """Get system health with category status."""
        if force_refresh:
            self.discover_tools(force_refresh=False)
        status = self.get_system_status()
        validation = self.validate_tools()

        class HealthStatus:
            def __init__(self, status_obj: SystemStatus, validation_obj: Dict[str, Any]):
                self.status = status_obj.health.value
                self.total_tools = status_obj.total_tools
                self.available_tools = status_obj.available_tools
                self.missing_tools = status_obj.missing_tools
                self.missing_critical_tools = status_obj.required_missing
                self.recommendations = status_obj.recommendations
                self.category_status = {
                    "tools": {
                        "total_tools": validation_obj["total_tools"],
                        "available_tools": validation_obj["available_tools"],
                        "missing_tools": validation_obj["missing_tools"],
                        "can_operate": validation_obj["can_operate"],
                    }
                }

        return HealthStatus(status, validation)

    def get_installation_recommendations(self) -> Dict[str, Dict[str, List[str]]]:
        """Get installation recommendations by category."""
        missing_tools = self.get_missing_tools()
        required_tools = self.get_required_tools()

        required_missing = [t for t in missing_tools if t in required_tools]
        optional_missing = [t for t in missing_tools if t not in required_tools]

        return {
            "tools": {
                "required": required_missing,
                "optional": optional_missing,
            }
        }

    # Lifecycle management
    def cleanup(self) -> None:
        """Cleanup resources."""
        logger.info("Tool manager cleaned up")

    def shutdown(self, wait: bool = True) -> None:
        """Shutdown the system."""
        del wait
        self.cleanup()


def get_tool_manager() -> ToolManager:
    """Get a singleton tool manager instance."""
    if not hasattr(get_tool_manager, "_instance"):
        get_tool_manager._instance = ToolManager()
    return get_tool_manager._instance


def reset_tool_manager() -> None:
    """Reset the singleton ToolManager instance (primarily for tests)."""
    if hasattr(get_tool_manager, "_instance"):
        delattr(get_tool_manager, "_instance")


def execute_tool(tool_name: str, args: List[str], **kwargs) -> ExecutionResult:
    """Execute a tool using the default tool manager."""
    return get_tool_manager().execute(tool_name, args, **kwargs)


def is_tool_available(tool_name: str) -> bool:
    """Check if a tool is available."""
    return get_tool_manager().is_available(tool_name)
