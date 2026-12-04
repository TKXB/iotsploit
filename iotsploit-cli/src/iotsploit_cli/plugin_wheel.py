"""Inspect and manage the standalone IoTSploit demo wheel."""

import subprocess
import sys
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


def install_demo_wheel(path: Path) -> None:
    wheel = inspect_wheel(path)
    expected_entries = {"console_scripts": {DEMO_ENTRY_POINT: DEMO_TARGET}}
    if canonicalize_name(wheel.name) != DEMO_DIST or wheel.entry_points != expected_entries:
        raise ValueError(f"Expected the {DEMO_DIST} wheel with its standalone {DEMO_ENTRY_POINT} entry point.")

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
        raise ValueError("The demo wheel must declare an iotsploit-core version requirement.")

    if metadata.entry_points(group="console_scripts", name=DEMO_ENTRY_POINT):
        raise ValueError(f"Entry point {DEMO_ENTRY_POINT} is already installed.")
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--no-deps", str(path.resolve())], check=True
    )


def uninstall_demo_wheel(distribution: str) -> None:
    if canonicalize_name(distribution) != DEMO_DIST:
        raise ValueError(f"Only {DEMO_DIST} can be uninstalled with this command.")
    try:
        metadata.version(DEMO_DIST)
    except metadata.PackageNotFoundError:
        raise ValueError(f"{DEMO_DIST} is not installed.") from None
    subprocess.run([sys.executable, "-m", "pip", "uninstall", "--yes", DEMO_DIST], check=True)
