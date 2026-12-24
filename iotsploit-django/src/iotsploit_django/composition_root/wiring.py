from __future__ import annotations

"""Public wiring helpers for Django HTTP/WS/tasks.

Rule: business code (views/tasks) should import dependencies from here, not
instantiate adapters directly.
"""

from pathlib import Path
from typing import Optional
import logging

from iotsploit_core.core.device_manager import DeviceDriverManager
from iotsploit_core.core.exploit_manager import ExploitPluginManager
from iotsploit_core.core.monitoring import MonitorService
from iotsploit_core.core.tool_manager import ToolManager, get_tool_manager
from iotsploit_core.core.tool_service import (
    FIRMWARE_TOOL_DECLARATIONS,
    FIRMWARE_TOOL_METADATA,
)
from iotsploit_core.ports.resource_lease import ResourceLeasePort

from iotsploit_django.composition_root import core_container, fuzzer_container

logger = logging.getLogger(__name__)


_exploit_mgr: Optional[ExploitPluginManager] = None
_device_mgr: Optional[DeviceDriverManager] = None
_resource_lease: Optional[ResourceLeasePort] = None
_monitor_service: Optional[MonitorService] = None
_stream_configured: bool = False


def get_exploit_plugin_manager(
    *,
    plugins_dir: str | Path | None = None,
) -> ExploitPluginManager:
    global _exploit_mgr
    if _exploit_mgr is None:
        _exploit_mgr = core_container.build_exploit_plugin_manager(
            plugins_dir=plugins_dir,
        )
    return _exploit_mgr


def get_device_driver_manager(
    *,
    plugins_dir: str | Path | None = None,
    usb_config_file: str | Path | None = None,
    use_persistence: bool = True,
) -> DeviceDriverManager:
    global _device_mgr
    if _device_mgr is None:
        _device_mgr = core_container.build_device_driver_manager(
            plugins_dir=plugins_dir,
            usb_config_file=usb_config_file,
            use_persistence=use_persistence,
            resource_lease=get_resource_lease(),
        )
    return _device_mgr


def get_resource_lease() -> ResourceLeasePort:
    """One lease per process: in-process holders must see each other too."""
    global _resource_lease
    if _resource_lease is None:
        _resource_lease = core_container.build_resource_lease()
    return _resource_lease


def get_monitor_service() -> MonitorService:
    global _monitor_service
    if _monitor_service is None:
        _monitor_service = core_container.build_monitor_service(
            get_device_driver_manager(), get_resource_lease()
        )
    return _monitor_service


def ensure_stream_backend_configured() -> None:
    global _stream_configured
    if not _stream_configured:
        core_container.configure_stream_backend()
        _stream_configured = True


def sync_tool_manager(
    tool_manager: Optional[ToolManager] = None,
    *,
    force_refresh: bool = False,
) -> ToolManager:
    """Sync the code-derived ToolManager from discovered plugins, drivers, and firmware programmers."""
    manager = tool_manager or get_tool_manager()

    plugin_reqs: dict[str, tuple[str, ...]] | None = None
    plugin_meta: dict[str, dict] | None = None
    driver_reqs: dict[str, tuple[str, ...]] | None = None
    driver_meta: dict[str, dict] | None = None

    try:
        exploit_mgr = get_exploit_plugin_manager()
        plugin_reqs = {}
        plugin_meta = {}
        fallback_plugin_meta = getattr(exploit_mgr, "plugin_tool_metadata", {}) or {}
        for name, entry in exploit_mgr.plugin_registry.items():
            plugin_reqs[name] = tuple(entry.get("requirements", ()))
            if "tool_metadata" in entry:
                plugin_meta[name] = entry["tool_metadata"]
            elif name in fallback_plugin_meta:
                plugin_meta[name] = fallback_plugin_meta[name]
    except Exception as exc:
        logger.warning("Could not collect exploit plugin requirements for tool sync: %s", exc)

    try:
        device_mgr = get_device_driver_manager()
        driver_reqs = {
            name: tuple(reqs)
            for name, reqs in device_mgr.driver_requirements.items()
        }
        raw_driver_meta = getattr(device_mgr, "driver_tool_metadata", None)
        if isinstance(raw_driver_meta, dict):
            driver_meta = {
                name: raw_driver_meta[name]
                for name in driver_reqs
                if name in raw_driver_meta
            }
    except Exception as exc:
        logger.warning("Could not collect device driver requirements for tool sync: %s", exc)

    manager.set_sync_callback(lambda: sync_tool_manager(manager, force_refresh=False))
    manager.sync_from_requirements(
        plugin_requirements=plugin_reqs,
        driver_requirements=driver_reqs,
        firmware_tools=FIRMWARE_TOOL_DECLARATIONS,
        plugin_metadata=plugin_meta,
        driver_metadata=driver_meta,
        firmware_metadata=FIRMWARE_TOOL_METADATA,
        probe=not force_refresh,
    )
    if force_refresh:
        manager.discover_tools(force_refresh=True)
    return manager


# IoT fuzzer wiring passthroughs (stage-4).
get_fuzzer_manager = fuzzer_container.get_fuzzer_manager
get_fuzzer_service = fuzzer_container.get_fuzzer_service
get_protocol_adapter = fuzzer_container.get_protocol_adapter
get_fuzzer_bridge = fuzzer_container.get_fuzzer_bridge

