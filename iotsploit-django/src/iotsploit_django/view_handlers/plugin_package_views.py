"""Administrator access to the two published TKX-280 example wheels."""

import logging
import os
import sys
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
from importlib import metadata
from io import BytesIO
from pathlib import Path
from subprocess import SubprocessError
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from iotsploit_core.ports.resource_lease import ResourceBusyError
from iotsploit_django.adapters import plugin_wheel
from iotsploit_django.adapters.filelock.resource_lease import FileResourceLease

logger = logging.getLogger(__name__)
_lease = FileResourceLease(process="django-plugin-packages")
_resource = "plugin-packages-" + sha256(os.fsencode(sys.prefix)).hexdigest()


@dataclass(frozen=True)
class ExampleWheel:
    name: str
    distribution: str
    version: str
    digest: str

    @property
    def filename(self):
        return f"{self.distribution.replace('-', '_')}-{self.version}-py3-none-any.whl"


_EXAMPLES = {
    "interactive-wheel-demo": ExampleWheel(
        "Interactive Wheel Demo", "iotsploit-demo-plugin", "0.2.0",
        "8a031be785658824b332744b14aa052b6a642c024daafe51b890a48a9b57b08e",
    ),
    "sample-summary": ExampleWheel(
        "Sample Summary", "iotsploit-sample-summary", "0.1.0",
        "a1d30901d1d2d859804d9c10abb08e7082ef6b6f112723882811350d8933b11f",
    ),
}


def _error(message, status):
    return JsonResponse({"message": message}, status=status)


def _access_error(request):
    if request.is_secure():
        token = os.environ.get("IOTSPLOIT_PLUGIN_PACKAGES_TOKEN")
    else:
        expected_host = os.environ.get("IOTSPLOIT_PLUGIN_PACKAGES_HTTP_HOST")
        if (
            not expected_host
            or request.META.get("REMOTE_ADDR") != "127.0.0.1"
            or request.META.get("HTTP_HOST") != expected_host
        ):
            return _error("HTTP package management requires the local CLI backend.", 403)
        token = os.environ.get("IOTSPLOIT_PLUGIN_PACKAGES_HTTP_TOKEN")
    if not token:
        return _error("Package management is disabled on this backend.", 503)
    supplied = request.headers.get("Authorization", "").encode("utf-8")
    if not compare_digest(supplied, f"Bearer {token}".encode("utf-8")):
        return _error("Package management requires administrator access on this backend.", 403)
    return None


def _verified_wheel(example):
    directory = os.environ.get("IOTSPLOIT_PLUGIN_PACKAGES_DIR")
    if not directory:
        raise ValueError("The example wheel has not been staged on this backend.")
    try:
        with (Path(directory) / example.filename).open("rb") as wheel:
            contents = wheel.read(64 * 1024)
    except OSError:
        raise ValueError("The example wheel could not be read on this backend.") from None
    if sha256(contents).hexdigest() != example.digest:
        raise ValueError("The staged wheel does not match the published example.")
    return contents


def _state(example):
    try:
        installed = metadata.distribution(example.distribution)
    except metadata.PackageNotFoundError:
        return "available"
    if installed.version != example.version:
        return "conflict"
    # Pip can omit the archive hash for local installs. Compare the staged
    # wheel's files directly; pip rewrites RECORD when installing.
    try:
        with ZipFile(BytesIO(_verified_wheel(example))) as wheel:
            for name in wheel.namelist():
                if name.endswith(("/", ".dist-info/RECORD")):
                    continue
                expected = wheel.read(name)
                with installed.locate_file(name).open("rb") as file:
                    if file.read(len(expected) + 1) != expected:
                        return "conflict"
    except (OSError, ValueError):
        return "conflict"
    return "installed"


def _describe(package_id, example):
    return {
        "id": package_id,
        "name": example.name,
        "distribution": example.distribution,
        "version": example.version,
        "sha256": example.digest,
        "state": _state(example),
    }


@require_GET
def list_packages(request):
    if (denied := _access_error(request)) is not None:
        return denied
    return JsonResponse({"packages": [_describe(key, example) for key, example in _EXAMPLES.items()]})


@require_GET
def review_package(request, package_id):
    if (denied := _access_error(request)) is not None:
        return denied
    if (example := _EXAMPLES.get(package_id)) is None:
        return _error("Unknown example package.", 404)
    package = _describe(package_id, example)
    try:
        contents = _verified_wheel(example)
    except ValueError as exc:
        return _error(str(exc), 409)
    with TemporaryDirectory() as directory:
        path = Path(directory) / example.filename
        path.write_bytes(contents)
        wheel = plugin_wheel.inspect_wheel(path)
    reason = None
    try:
        plugin_wheel.validate_local_wheel(wheel)
    except ValueError as exc:
        reason = str(exc)
    package.update(
        requires_python=wheel.requires_python,
        requires_dist=wheel.requires_dist,
        entry_point=next(iter(wheel.entry_points[plugin_wheel.LOCAL_PLUGIN_GROUP])),
        reason=reason,
    )
    return JsonResponse(package)


@csrf_exempt  # These operations authenticate exclusively via the explicit bearer header.
@require_POST
def change_package(request, package_id, *, install):
    if (denied := _access_error(request)) is not None:
        return denied
    if (example := _EXAMPLES.get(package_id)) is None:
        return _error("Unknown example package.", 404)
    try:
        _lease.acquire(_resource, "package management API")
    except ResourceBusyError:
        return _error("Another package change is in progress. Try again after it finishes.", 409)
    try:
        state = _state(example)
        if state == "conflict":
            return _error("A different build of this package is already installed.", 409)
        if install and state == "available":
            contents = _verified_wheel(example)
            with TemporaryDirectory() as directory:
                path = Path(directory) / example.filename
                path.write_bytes(contents)
                plugin_wheel.install_local_wheel(path)
        elif not install and state == "installed":
            plugin_wheel.uninstall_local_wheel(example.distribution)
        package = _describe(package_id, example)
        expected_state = "installed" if install else "available"
        if package["state"] != expected_state:
            return _error("The Python environment did not reach the requested package state.", 500)
        return JsonResponse(package)
    except ValueError as exc:
        return _error(str(exc), 409)
    except (OSError, SubprocessError):
        logger.exception("Package change failed for %s", package_id)
        return _error("The backend could not change the package. Check the backend logs.", 500)
    finally:
        _lease.release(_resource, "package management API")
