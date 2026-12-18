"""Management of user-authored IoTSploit plugin wheels."""

from __future__ import annotations

import importlib
import logging
import os
import sys
from hashlib import sha256
from pathlib import Path
from subprocess import SubprocessError
from tempfile import TemporaryDirectory

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename

from iotsploit_core.ports.resource_lease import ResourceBusyError
from iotsploit_django.adapters import plugin_wheel
from iotsploit_django.adapters.filelock.resource_lease import FileResourceLease
from iotsploit_django.composition_root.wiring import (
    get_device_driver_manager,
    get_exploit_plugin_manager,
)

logger = logging.getLogger(__name__)
_lease = FileResourceLease(process="django-plugin-packages")
_resource = "plugin-packages-" + sha256(os.fsencode(sys.prefix)).hexdigest()


def _error(message: str, status: int) -> JsonResponse:
    return JsonResponse({"message": message}, status=status)


def _plugin_name_map() -> dict[str, str]:
    try:
        from iotsploit_django.adapters.django.plugins.models import Plugin

        return {
            p.module_path: p.name
            for p in Plugin.objects.filter(enabled=True)
            if p.module_path
        }
    except Exception:
        return {}


def _existing_plugin_names() -> set[str]:
    try:
        return set(get_exploit_plugin_manager().list_plugins())
    except Exception:
        return set()


def _existing_driver_names() -> set[str]:
    try:
        return set(get_device_driver_manager().list_drivers())
    except Exception:
        return set()


def _reload_plugins() -> None:
    importlib.invalidate_caches()
    get_exploit_plugin_manager().load_plugins()


def _reload_drivers() -> None:
    importlib.invalidate_caches()
    get_device_driver_manager().reload_entry_point_drivers()


def _unload_drivers(driver_names: list[str]) -> None:
    if driver_names:
        get_device_driver_manager().unload_drivers(driver_names)


def _wheel_kinds(wheel: plugin_wheel.WheelMetadata) -> tuple[bool, bool]:
    eps = plugin_wheel.plugin_entry_points(wheel.name, wheel.entry_points)
    has_drivers = any(group == plugin_wheel.DEVICE_DRIVER_GROUP for group, _, _ in eps)
    has_plugins = any(group != plugin_wheel.DEVICE_DRIVER_GROUP for group, _, _ in eps)
    return has_plugins, has_drivers


def _read_uploaded_wheel(request) -> tuple[str, bytes]:
    uploaded = request.FILES.get("wheel")
    if uploaded is None:
        raise ValueError("Choose a Python wheel (.whl) to upload.")
    filename = Path(uploaded.name or "").name
    if not filename or filename != (uploaded.name or "").strip().split("/")[-1].split("\\")[-1]:
        raise ValueError("Invalid wheel filename.")
    if not filename.lower().endswith(".whl"):
        raise ValueError("Choose a Python wheel (.whl).")
    try:
        parse_wheel_filename(filename)
    except InvalidWheelFilename as exc:
        raise ValueError("Invalid wheel filename.") from exc

    declared_size = getattr(uploaded, "size", None)
    if declared_size is not None and declared_size > plugin_wheel.MAX_WHEEL_BYTES:
        raise ValueError("Choose a wheel of 32 MiB or less.")

    chunks: list[bytes] = []
    total = 0
    for chunk in uploaded.chunks():
        total += len(chunk)
        if total > plugin_wheel.MAX_WHEEL_BYTES:
            raise ValueError("Choose a wheel of 32 MiB or less.")
        chunks.append(chunk)
    return filename, b"".join(chunks)


@require_GET
def list_packages(request):
    kind = (request.GET.get("kind") or "").strip().lower() or None
    if kind not in (None, "all", "plugin", "driver"):
        return _error("Invalid package kind filter.", 400)
    packages = plugin_wheel.installed_plugin_packages(
        plugin_name_map=_plugin_name_map(),
        kind=None if kind == "all" else kind,
    )
    return JsonResponse({"packages": packages})


@require_GET
def package_detail(request, package_id: str):
    try:
        canonical = canonicalize_name(package_id, validate=True)
    except Exception:
        return _error("Unknown plugin package.", 404)
    for package in plugin_wheel.installed_plugin_packages(plugin_name_map=_plugin_name_map()):
        if package["distribution"] == canonical:
            return JsonResponse(package)
    return _error("Plugin package is not installed.", 404)


@csrf_exempt
@require_POST
def review_wheel(request):
    try:
        filename, contents = _read_uploaded_wheel(request)
        with TemporaryDirectory() as directory:
            path = Path(directory) / filename
            path.write_bytes(contents)
            wheel = plugin_wheel.inspect_wheel(path)
    except ValueError as exc:
        return _error(str(exc), 400)

    reason = None
    has_plugins, has_drivers = _wheel_kinds(wheel)
    try:
        plugin_wheel.validate_local_wheel(
            wheel,
            _existing_plugin_names() if has_plugins else (),
            _existing_driver_names() if has_drivers else (),
        )
    except ValueError as exc:
        reason = str(exc)

    payload = plugin_wheel.describe_wheel_metadata(
        wheel,
        sha256=sha256(contents).hexdigest(),
        compatible=reason is None,
        reason=reason,
    )
    return JsonResponse(payload)


@csrf_exempt
@require_POST
def install_wheel(request):
    try:
        filename, contents = _read_uploaded_wheel(request)
    except ValueError as exc:
        return _error(str(exc), 400)

    try:
        _lease.acquire(_resource, "package management API")
    except ResourceBusyError:
        return _error("Another package change is in progress. Try again after it finishes.", 409)

    try:
        with TemporaryDirectory() as directory:
            path = Path(directory) / filename
            path.write_bytes(contents)
            inspected = plugin_wheel.inspect_wheel(path)
            has_plugins, has_drivers = _wheel_kinds(inspected)
            existing_plugins = _existing_plugin_names() if has_plugins else ()
            existing_drivers = _existing_driver_names() if has_drivers else ()
            if has_drivers:
                wheel = plugin_wheel.install_local_wheel(
                    path, existing_plugins, existing_drivers
                )
            else:
                wheel = plugin_wheel.install_local_wheel(path, existing_plugins)
        if has_plugins:
            _reload_plugins()
        if has_drivers:
            _reload_drivers()
        canonical = canonicalize_name(wheel.name)
        for package in plugin_wheel.installed_plugin_packages(plugin_name_map=_plugin_name_map()):
            if package["distribution"] == canonical:
                return JsonResponse(package)
        return _error("The Python environment did not register the installed package.", 500)
    except ValueError as exc:
        return _error(str(exc), 409)
    except (OSError, SubprocessError):
        logger.exception("Package installation failed for %s", filename)
        return _error("The backend could not install the package. Check the backend logs.", 500)
    finally:
        _lease.release(_resource, "package management API")


@csrf_exempt
@require_POST
def uninstall_package(request, package_id: str):
    try:
        _lease.acquire(_resource, "package management API")
    except ResourceBusyError:
        return _error("Another package change is in progress. Try again after it finishes.", 409)

    driver_names: list[str] = []
    try:
        driver_names = plugin_wheel.distribution_driver_entry_points(package_id)
        _unload_drivers(driver_names)
        canonical = plugin_wheel.uninstall_local_wheel(package_id)
        _reload_plugins()
        if driver_names:
            _reload_drivers()
        return JsonResponse({"distribution": canonical, "state": "uninstalled"})
    except ValueError as exc:
        return _error(str(exc), 409)
    except (OSError, SubprocessError):
        if driver_names:
            _reload_drivers()
        logger.exception("Package removal failed for %s", package_id)
        return _error("The backend could not uninstall the package. Check the backend logs.", 500)
    finally:
        _lease.release(_resource, "package management API")
