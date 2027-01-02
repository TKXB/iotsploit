import hashlib
import logging
import os
import re
import shlex
import stat
import subprocess
import tempfile
import threading
import uuid
from contextlib import suppress
from typing import NamedTuple

from iotsploit_django.tools.usb_mgr import USB_Mgr
from iotsploit_django.tools.sat_utils import *
from iotsploit_django.adapters.django.target_models import TargetManager
from iotsploit_core.core.tool_manager import PathResolver

logger = logging.getLogger(__name__)


class _ADBDevice(NamedTuple):
    """Compatibility record for ``adb devices`` output.

    Exposes ``.serial`` so existing callers that check ``dev.serial``
    continue to work after the pwntools removal.
    """

    serial: str
    state: str
    transport_id: str = ""
    usb: str = ""
    product: str = ""
    model: str = ""
    device: str = ""


class ADB_Mgr:
    """
    ADB Manager for interacting with Android devices.

    Usage with target model:
    1. Define ADB devices in the target JSON:
       - Use 'adb_device' as the component type
       - Specify adb_serial_id, usb_vendor_id, and usb_product_id fields
       - Example:
         {
           "component_id": "comp_001",
           "name": "My Device",
           "type": "adb_device",
           "status": "active",
           "adb_serial_id": "DEVICE_SERIAL_ID",
           "usb_vendor_id": "0x18d1",
           "usb_product_id": "0x4ee7"
         }

    2. Access devices by name or type:
       - Use the device name (e.g., "DHU", "TCAM", "MyDevice")
       - Or direct serial id if known
    """

    # Remote directory for temporary scripts on the device
    __temp_script_dir = "/data/local/tmp/iotsploit"

    # Default timeout for ADB commands (seconds)
    __adb_timeout = 30

    # Singleton pattern implementation
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super(ADB_Mgr, cls).__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    @staticmethod
    def Instance():
        return ADB_Mgr()

    def __init__(self):
        if not hasattr(self, "_initialized") or not self._initialized:
            logger.info("Initializing ADB_Mgr singleton")
            self.__last_connect_serial = None
            self.__last_adb_root = None
            self.__root_states = {}  # per-serial root state: True/False/None
            self.__adb_lock = threading.Lock()  # guards root/unroot transitions
            self._target_manager = TargetManager.get_instance()
            self._adb_path = PathResolver().resolve_tool_path("adb")
            self._initialized = True

    def _run_adb(self, args, *, serial=None, host=None, port=None, timeout=None):
        """Run an adb command as an argument list.

        Never uses ``shell=True`` — all values are passed as list elements
        to prevent host-shell injection.

        Args:
            args: list of adb sub-command arguments (e.g. ["shell", "ls"])
            serial: device serial; when set, ``-s <serial>`` is inserted
            host: remote ADB server host; when set, ``-H <host>`` is inserted
            port: remote ADB server port; when set, ``-P <port>`` is inserted
            timeout: command timeout in seconds (default: ``__adb_timeout``)

        Returns:
            ``subprocess.CompletedProcess`` with ``stdout``/``stderr`` as text.
        """
        if not hasattr(self, "_adb_path"):
            self._adb_path = PathResolver().resolve_tool_path("adb")
        if not self._adb_path:
            raise RuntimeError("Required tool is unavailable: adb")
        cmd = [self._adb_path]
        if host:
            cmd.extend(["-H", host])
        if port is not None:
            cmd.extend(["-P", str(port)])
        if serial:
            cmd.extend(["-s", serial])
        cmd.extend(args)
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout or self.__adb_timeout,
        )

    def init_adb_service(self):
        """ADB_mgr must be initialized in the main thread"""
        logger.info("Init ADB Services As Root")
        self.list_devices()

    def query_adb_serial_id(self, device_identifier):
        """
        Get ADB serial ID for any ADB device by name or type

        Args:
            device_identifier: Device name or type

        Returns:
            ADB serial ID string
        """
        current_target = self._target_manager.get_current_target()
        if not current_target:
            raise_err("No current target set. Cannot query ADB serial ID.")

        # First try by name (for backward compatibility with DHU_NAME/TCAM_NAME)
        adb_device = current_target.get_adb_device_by_name(device_identifier)

        # If not found by name, try by type
        if not adb_device:
            adb_device = current_target.get_adb_device_by_type(device_identifier)

        if adb_device and adb_device.adb_serial_id:
            logger.info(f"ADB device '{device_identifier}' serial ID found: {adb_device.adb_serial_id}")
            return adb_device.adb_serial_id

        # If we have USB IDs, use them to find the device
        if adb_device and adb_device.usb_vendor_id and adb_device.usb_product_id:
            logger.info(f"Using USB IDs to find ADB device '{device_identifier}'")
            return self._find_device_by_usb_ids(adb_device.usb_vendor_id, adb_device.usb_product_id, device_identifier)

        raise_err(f"ADB device '{device_identifier}' not found in target or missing required information")

    def query_dhu_adb_serial_id(self):
        """Get DHU device serial ID from target or by USB device"""
        current_target = self._target_manager.get_current_target()
        if not current_target:
            raise_err("No current target set. Cannot query DHU ADB serial ID.")

        # Get DHU from components
        dhu_device = current_target.get_adb_device_by_name("DHU")

        if dhu_device and dhu_device.adb_serial_id:
            logger.info(f"DHU ADB SERIAL ID Found: {dhu_device.adb_serial_id}")
            return dhu_device.adb_serial_id

        logger.info("DHU ADB SERIAL ID NOT Found! Use usb_vendor_id AND usb_product_id Instead")

        # Try to get vendor/product ID from DHU component
        if dhu_device and dhu_device.usb_vendor_id and dhu_device.usb_product_id:
            return self._find_device_by_usb_ids(dhu_device.usb_vendor_id, dhu_device.usb_product_id, "DHU")
        else:
            raise_err("DHU ADB Serial ID and USB IDs not configured in target")

    def query_tcam_adb_serial_id(self):
        """Get TCAM device serial ID from target or by USB device"""
        current_target = self._target_manager.get_current_target()
        if not current_target:
            raise_err("No current target set. Cannot query TCAM ADB serial ID.")

        # Get TCAM from components
        tcam_device = current_target.get_adb_device_by_name("TCAM")

        if tcam_device and tcam_device.adb_serial_id:
            logger.info(f"TCAM ADB SERIAL ID Found: {tcam_device.adb_serial_id}")
            return tcam_device.adb_serial_id

        logger.info("TCAM ADB SERIAL ID NOT Found! Use usb_vendor_id AND usb_product_id Instead")

        # Try to get vendor/product ID from TCAM component
        if tcam_device and tcam_device.usb_vendor_id and tcam_device.usb_product_id:
            return self._find_device_by_usb_ids(tcam_device.usb_vendor_id, tcam_device.usb_product_id, "TCAM")
        else:
            raise_err("TCAM ADB Serial ID and USB IDs not configured in target")

    def _find_device_by_usb_ids(self, vendor_id, product_id, device_name):
        """Find device serial by vendor ID and product ID"""
        for usb in USB_Mgr.Instance().list_usb_devices():
            if usb["idVendor"] == int(vendor_id, 16) and usb["idProduct"] == int(product_id, 16):
                logger.info(f"Find {device_name} USB In USB List: {usb}")
                return usb["iSerialNumber"]

        raise_err(f"{device_name} ADB Serial ID 查询失败! 连接的USB设备中没有找到匹配设备")

    def __recheck_device_serial(self, device_serial):
        """Resolve special device serial placeholders to actual values"""
        # For backwards compatibility
        if device_serial == "DHU":
            device_serial = self.query_dhu_adb_serial_id()
        elif device_serial == "TCAM":
            device_serial = self.query_tcam_adb_serial_id()
        # Try to resolve as an ADB device from the target model
        elif not (device_serial and re.match(r"[A-Za-z0-9.:]+$", device_serial)):
            try:
                device_serial = self.query_adb_serial_id(device_serial)
            except Exception as e:
                logger.debug(f"Could not find ADB device '{device_serial}': {str(e)}")
                # If not found as a name/type, keep as is - could be a direct serial

        if device_serial is None:
            raise_err(f"Device Serial: {device_serial} Invalid!")

        return device_serial

    def check_connect_status(self, device_serial):
        """Check if the device is connected via ADB"""
        if device_serial is None:
            raise_err("Device Serial Invalid!")

        # Find the actual device serial if a placeholder was provided
        device_serial_checked = None

        # For backwards compatibility
        if device_serial == "DHU":
            try:
                device_serial_checked = self.query_dhu_adb_serial_id()
            except Exception:
                logger.info("DHU ADB device not found")
                return False
        elif device_serial == "TCAM":
            try:
                device_serial_checked = self.query_tcam_adb_serial_id()
            except Exception:
                logger.info("TCAM ADB device not found")
                return False
        # General device lookup by name or type
        elif not re.match(r"[A-Za-z0-9.:]+$", device_serial):
            try:
                device_serial_checked = self.query_adb_serial_id(device_serial)
            except Exception:
                logger.info(f"ADB device '{device_serial}' not found")
                return False
        else:
            device_serial_checked = device_serial

        # Check if the device is in the ADB device list
        adb_devices = self.list_devices()
        for dev in adb_devices:
            if dev.serial == device_serial_checked:
                logger.info(f"Find Serial IN ADB: {dev}")
                return True

        logger.info(f"Serial: {device_serial_checked} Not Found IN ADB Devices")
        return False

    def list_devices(self, *, host=None, port=None):
        """
        Check ADB connection status.

        Args:
            host: optional remote ADB server host (``-H``)
            port: optional remote ADB server port (``-P``)

        Returns:
            List of ``_ADBDevice`` records in ``device`` state.
        """
        try:
            result = self._run_adb(["devices", "-l"], host=host, port=port)
        except FileNotFoundError:
            logger.error("ADB not found. Please install ADB and add it to your PATH")
            return []
        except subprocess.TimeoutExpired:
            logger.error("ADB devices command timed out")
            return []
        except Exception:
            logger.exception("ADB List Devices Fail!")
            return []

        if getattr(result, "returncode", 0) != 0:
            logger.warning("ADB devices command failed with exit code %s", result.returncode)
            return []

        devices = []
        in_device_list = False
        for line in result.stdout.splitlines():
            stripped = line.strip()
            # Skip daemon startup messages and blank lines
            if not stripped:
                continue
            if stripped.startswith("List of devices attached"):
                in_device_list = True
                continue
            if not in_device_list:
                continue

            parts = stripped.split()
            if len(parts) < 2:
                continue  # malformed row
            serial = parts[0]
            state = parts[1]
            if state != "device":
                logger.debug(f"ADB device {serial} state={state}, skipping")
                continue

            # Parse key=value detail fields (usb:, product:, model:, device:, transport_id:)
            details = {}
            for token in parts[2:]:
                if ":" in token:
                    k, v = token.split(":", 1)
                    details[k] = v

            devices.append(
                _ADBDevice(
                    serial=serial,
                    state=state,
                    transport_id=details.get("transport_id", ""),
                    usb=details.get("usb", ""),
                    product=details.get("product", ""),
                    model=details.get("model", ""),
                    device=details.get("device", ""),
                )
            )

        logger.info(f"Curr ADB Devices Count: {len(devices)}\n{devices}")
        return devices

    def connect_dev(self, device_serial, root_require=False, force_unroot=False):
        """
        Connect to a device via ADB and optionally request root access

        Args:
            device_serial: Device serial ID or placeholder
            root_require: Whether root access is required
            force_unroot: Force non-root access even if previously rooted

        Returns:
            Device serial if connected successfully, None otherwise
        """
        device_serial_checked = self.__recheck_device_serial(device_serial)

        # Check if reconnection is needed
        need_reconnect = False
        if device_serial_checked != self.__last_connect_serial:
            need_reconnect = True
        if root_require and self.__last_adb_root is False:
            need_reconnect = True
        if not root_require and force_unroot and self.__last_adb_root:
            need_reconnect = True

        if not need_reconnect:
            logger.info(
                f"Current: {self.__last_connect_serial}_{self.__last_adb_root} "
                f"Need: {device_serial_checked}_{root_require}_{force_unroot} "
                f"Match requirements. Skip"
            )
            return self.__last_connect_serial

        logger.info(
            f"Current: {self.__last_connect_serial}_{self.__last_adb_root} "
            f"Need: {device_serial_checked}_{root_require}_{force_unroot} "
            f"ADB Connect Start"
        )

        # Reset connection state
        self.__last_connect_serial = None
        self.__last_adb_root = None

        try:
            # Find device in ADB device list
            device_list = self.list_devices()
            target_dev = None
            for dev in device_list:
                if dev.serial == device_serial_checked:
                    target_dev = dev
                    break

            if target_dev is None:
                logger.error(f"ADB Find Device Fail! Serial: {device_serial_checked} Not Found")
                return None

            # Wait for device to be ready (replaces pwntools context.device + adb.wait_for_device)
            self._run_adb(["wait-for-device"], serial=device_serial_checked)
            logger.info(f"ADB Connect Device Success: {target_dev}")

        except FileNotFoundError:
            logger.error("ADB not found. Please install ADB and add it to your PATH")
            return None
        except Exception:
            logger.exception("ADB Connect Device Fail! Connect Abort")
            return None

        # Handle root requirements
        if root_require:
            logger.info("ADB Root Required.")
            if self.__last_adb_root is not True:
                try:
                    self._run_adb(["root"], serial=device_serial_checked)
                    sat_sleep(2)
                    self.__root_states[device_serial_checked] = True
                    logger.info("ADB Root Required. Restart ADBD As Root.")
                    self.__last_adb_root = True
                except Exception:
                    logger.exception("ADB Root Fail! Connect Abort")
                    self.__last_adb_root = None
                    return None
            else:
                logger.info("ADB Already Rooted")
        else:
            if force_unroot:
                logger.info("ADB Force UnRoot Required.")
                if self.__last_adb_root is not False:
                    try:
                        self._run_adb(["unroot"], serial=device_serial_checked)
                        sat_sleep(2)
                        self.__root_states[device_serial_checked] = False
                        logger.info("ADB Root NOT Required. Restart ADBD As Shell.")
                        self.__last_adb_root = False
                    except Exception:
                        self.__last_adb_root = None
                        logger.exception("ADB UnRoot Request Fail! Connect Abort.")
                        return None
                else:
                    logger.info("ADB Already UnRooted")
            else:
                logger.info("ADB Force UnRoot NOT Required.")
                if self.__last_adb_root is None:
                    logger.info("Default ADB Treat As Shell.")
                    self.__last_adb_root = False

        self.__last_connect_serial = device_serial_checked
        return self.__last_connect_serial

    def pull_file(self, device_serial, android_file_path, sat_file_path):
        """
        Pull a file from an Android device

        Args:
            device_serial: Device serial ID or placeholder
            android_file_path: Path to file on Android device
            sat_file_path: Path to save file on host

        Returns:
            1: Success
            -1: Device connect fail
            -2: File pull fail
        """
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            self._run_adb(["pull", android_file_path, sat_file_path], serial=con_dev)
            logger.info(f"Device: {device_serial} Pull File {android_file_path} -> {sat_file_path} Success.")
            return 1
        except Exception:
            logger.exception(f"Device: {device_serial} Pull File {android_file_path} -> {sat_file_path} Fail!")
            return -2

    def push_file(self, device_serial, sat_file_path, android_file_path):
        """
        Push a file to an Android device

        Args:
            device_serial: Device serial ID or placeholder
            sat_file_path: Path to file on host
            android_file_path: Path to save file on Android device

        Returns:
            1: Success
            -1: Device connect fail
            -2: File push fail
        """
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            self._run_adb(["push", sat_file_path, android_file_path], serial=con_dev)
            logger.info(f"Device: {device_serial} Push File {sat_file_path} -> {android_file_path} Success.")
            return 1
        except Exception:
            logger.exception(f"Device: {device_serial} Push File {sat_file_path} -> {android_file_path} Fail!")
            return -2

    def list_installed_apps(self, device_serial):
        """
        List installed apps on an Android device

        Args:
            device_serial: Device serial ID or placeholder

        Returns:
            List of package names or None on failure
        """
        con_dev = self.connect_dev(device_serial)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            app_list = []
            result = self._run_adb(["shell", "pm", "list", "packages"], serial=con_dev)
            packages = result.stdout
            for package_line in packages.splitlines():
                app_list.append(package_line.replace("package:", ""))
            logger.info(f"Device: {device_serial} List Installed APPs Success. APPs: {app_list}")
            return app_list

        except Exception:
            logger.exception(f"Device: {device_serial} List Installed APPs Fail!")
            return None

    def query_dir_status(self, device_serial, dir_path):
        """
        Get directory listing details from an Android device

        Args:
            device_serial: Device serial ID or placeholder
            dir_path: Directory path to list

        Returns:
            List of directory contents (permissions, owner, name) or None on failure
        """
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            result_list = []
            result = self._run_adb(["shell", "ls", "-l", dir_path], serial=con_dev)
            results = result.stdout
            if results.startswith("total "):
                for line in results.splitlines()[1:]:
                    # Split by whitespace but handle multiword filenames
                    parts = line.split()
                    if len(parts) >= 8:
                        item_dict = {"type": parts[0], "owner": f"{parts[2]}:{parts[3]}", "name": parts[-1]}
                        result_list.append(item_dict)

                logger.info(f"Device: {device_serial} List Query Dir: {dir_path} Success. Dir Status: {result_list}")
                return result_list
            else:
                logger.info(f"Device: {device_serial} List Query Dir: {dir_path} Fail! Dir Not Exists.")
                return []

        except Exception:
            logger.exception(f"Device: {device_serial} List Query Dir: {dir_path} Fail! ADB Cmd Fail!")
            return None

    def shell_cmd(self, device_serial, cmd, root_required=True):
        """
        Execute a shell command on an Android device

        Args:
            device_serial: Device serial ID or placeholder
            cmd: Shell command to execute
            root_required: Whether root access is required

        Returns:
            Command output as string
        """
        if root_required:
            con_dev = self.connect_dev(device_serial, True)
        else:
            con_dev = self.connect_dev(device_serial, False)

        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        logger.info(f"Device: {device_serial} Execute Shell CMD: {cmd} Start -->>")

        # Use a per-call unique remote script name to prevent concurrent overwrites
        script_name = f"tmp_{uuid.uuid4().hex}.sh"
        remote_script_path = f"{self.__temp_script_dir}/{script_name}"

        local_fd = None
        local_path = None
        try:
            # Write script content to a local temp file
            local_fd, local_path = tempfile.mkstemp(suffix=".sh")
            with os.fdopen(local_fd, "w") as f:
                f.write(cmd)
            local_fd = None  # file handle closed by the context manager

            # Ensure remote directory exists
            self._run_adb(["shell", "mkdir", "-p", self.__temp_script_dir], serial=con_dev)

            # Push script to device
            self._run_adb(["push", local_path, remote_script_path], serial=con_dev)

            # Execute script remotely
            result = self._run_adb(["shell", "sh", remote_script_path], serial=con_dev)
            results = result.stdout
            logger.info(f"Device: {device_serial} Execute Shell CMD: {cmd} Finish -->>")

            return results

        except FileNotFoundError:
            logger.error("ADB not found. Please install ADB and add it to your PATH")
            return None
        except subprocess.TimeoutExpired:
            logger.error(f"Device: {device_serial} Shell CMD timed out: {cmd}")
            return None
        except Exception:
            logger.exception(f"Device: {device_serial} Execute Shell CMD Fail! CMD: {cmd}")
            return None
        finally:
            # Clean up local temp file
            if local_fd is not None:
                try:
                    os.close(local_fd)
                except OSError:
                    pass
            if local_path and os.path.exists(local_path):
                try:
                    os.remove(local_path)
                except OSError:
                    pass
            # Clean up remote temp script (best-effort)
            try:
                self._run_adb(["shell", "rm", "-f", remote_script_path], serial=con_dev, timeout=5)
            except Exception:
                pass

    def _filter_file_items(self, items, passdirs, passsids, hasSelinux, allowdirs=None, is_dir=False):
        """Helper function to filter file listings by path and SELinux context"""
        filtered_items = []
        for item in items:
            # Add trailing slash to directories for consistent path handling
            path = item["filepath"]
            if is_dir:
                path = path + "/"
                item["dirpath"] = path
                del item["filepath"]

            # Filter by path prefixes (exclude virtual directories)
            if any(path.startswith(excluded) for excluded in passdirs):
                continue

            # Filter by mount points
            if allowdirs:
                if not any(path.startswith(allowed) for allowed in allowdirs):
                    continue

            # Filter by SELinux context
            if hasSelinux and any(passsid in item["sid"] for passsid in passsids):
                continue

            filtered_items.append(item)

        return filtered_items

    def query_writable_mount_dirs(self, device_serial):
        """Get list of writable mount points on device"""
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            cmd = (
                "mount | grep rw | grep -v function | grep -v tmpfs | grep -v bpf | "
                "grep -v binder | grep -v configfs | grep -v tracefs | "
                "grep -v cgroup | grep -v selinuxfs | grep -v proc | grep -v devpts | grep -v sysfs"
            )
            results = self.shell_cmd(device_serial, cmd)

            # Extract mount points
            dirs = []
            itemre = re.compile(r"on\s+(\S+)")
            for line in results.splitlines():
                match = itemre.findall(line)
                if match:
                    dirs.append(match[0] + "/")

            return dirs
        except Exception:
            logger.exception(f"Device: {device_serial} query mount Fail! ADB Cmd Fail!")
            return []

    def _parse_permission_listings(self, results):
        """Parse permissions listing output from ls -l -Z"""
        items = []
        itemregx = re.compile(r"(\S+)\s+\S+\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s+(.*)")
        for line in results.splitlines():
            match = itemregx.findall(line)
            if match:
                items.append(
                    {
                        "rwx": match[0][0],
                        "owner": match[0][1],
                        "group": match[0][2],
                        "sid": match[0][3],
                        "filepath": match[0][4],
                    }
                )
        return items

    def _query_permissions(self, device_serial, finddir, permission, item_type, namefilter, passdirs, passsids):
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            directory_args = "-d " if item_type == "d" else ""
            name_arg = ""
            if namefilter:
                name_arg = f' -name "{namefilter}"'
            cmd = (
                f"find {finddir} -perm -{permission} -type {item_type}{name_arg} "
                f"-print0 2>/dev/null | xargs -0 -r ls {directory_args}-l -Z 2>/dev/null"
            )
            results = self.shell_cmd(device_serial, cmd)
            hasSelinux = self.query_android_selinux_status(device_serial)
            allowdirs = self.query_writable_mount_dirs(device_serial) if permission == 2 else None
            items = self._parse_permission_listings(results)
            return self._filter_file_items(
                items,
                passdirs,
                passsids,
                hasSelinux,
                allowdirs,
                is_dir=item_type == "d",
            )
        except Exception:
            logger.exception(f"Device: {device_serial} query_{item_type}_permission Fail! ADB Cmd Fail!")
            return None

    def query_dirs_permission_writable_by_any_user(
        self, device_serial, finddir, namefilter="", passdirs=[], passsids=[]
    ):
        """Find directories writable by any user."""
        return self._query_permissions(device_serial, finddir, 2, "d", namefilter, passdirs, passsids)

    def query_files_permission_readable_by_any_user(
        self, device_serial, finddir, namefilter="", passdirs=[], passsids=[]
    ):
        """Find files readable by any user."""
        return self._query_permissions(device_serial, finddir, 4, "f", namefilter, passdirs, passsids)

    def query_files_permission_writable_by_any_user(
        self, device_serial, finddir, namefilter="", passdirs=[], passsids=[]
    ):
        """Find files writable by any user."""
        return self._query_permissions(device_serial, finddir, 2, "f", namefilter, passdirs, passsids)

    def query_files_permission_suid(self, device_serial):
        """
        Find SUID files on the device

        Args:
            device_serial: Device serial ID or placeholder

        Returns:
            List of SUID files with details
        """
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            cmd = "find / -perm -4000 -print0 2>/dev/null | xargs -0 -r ls -l -Z 2>/dev/null"
            results = self.shell_cmd(device_serial, cmd)

            # Just parse, no filtering
            items = self._parse_permission_listings(results)

            return items

        except Exception:
            logger.exception(f"Device: {device_serial} Query SUID Files Permissions Fail! ADB Cmd Fail!")
            return None

    # TODO: Implement activity launching with specific user
    def start_activity_with_user(self, device_serial, activity_name, user):
        """Start an activity as a specific user (not implemented yet)"""
        logger.info("start_activity_with_user called! 功能尚未实现")
        return 1

    def install_apk(self, device_serial, apk_path):
        """
        Install an APK on the device

        Args:
            device_serial: Device serial ID or placeholder
            apk_path: Path to APK file

        Returns:
            True if installation was successful, False otherwise
        """
        con_dev = self.connect_dev(device_serial)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            result = self._run_adb(["install", apk_path], serial=con_dev)
            output = (result.stdout or "") + (result.stderr or "")

            if "success" in output.lower():
                logger.info(f"Install APK Finish: {apk_path}")
                return True
            else:
                logger.warning(f"Install APK failed: {apk_path}. Result: {output}")
                return False
        except Exception:
            logger.exception(f"Device: {device_serial} Install APK Fail: {apk_path}")
            return False

    def uninstall_apk(self, device_serial, package_id):
        """
        Uninstall an app from the device

        Args:
            device_serial: Device serial ID or placeholder
            package_id: Package name to uninstall

        Returns:
            True if uninstallation was successful, False otherwise
        """
        con_dev = self.connect_dev(device_serial, True)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            self._run_adb(["uninstall", package_id], serial=con_dev)
            logger.info(f"Device: {device_serial} UnInstall Package Finish: {package_id}")
            return True
        except Exception:
            logger.exception(f"Device: {device_serial} UnInstall Package Fail: {package_id}")
            return False

    def query_android_selinux_status(self, device_serial):
        """
        Check SELinux status on the device

        Args:
            device_serial: Device serial ID or placeholder

        Returns:
            True if SELinux is enforcing, False if permissive/disabled, None on error
        """
        con_dev = self.connect_dev(device_serial)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            result = self._run_adb(["shell", "getenforce"], serial=con_dev)
            selinux_status = result.stdout.strip()
            logger.info(f"Device: {device_serial} Query SeLinux Status Success. Status: {selinux_status}")
            return selinux_status == "Enforcing"
        except Exception:
            logger.exception(f"Device: {device_serial} Query SeLinux Status Fail! ADB Cmd Fail!")
            return None

    def query_android_security_patch_status(self, device_serial):
        """
        Get Android security patch level

        Args:
            device_serial: Device serial ID or placeholder

        Returns:
            Security patch date as string, or None on error
        """
        con_dev = self.connect_dev(device_serial)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            result = self._run_adb(["shell", "getprop", "ro.build.version.security_patch"], serial=con_dev)
            security_patch = result.stdout.strip()
            logger.info(f"Device: {device_serial} Query Security Patch Status Success. Status: {security_patch}")
            return security_patch
        except Exception:
            logger.exception(f"Device: {device_serial} Query Security Patch Status Fail!")
            return None

    def query_android_webview_version(self, device_serial):
        """
        Get WebView version on the device

        Args:
            device_serial: Device serial ID or placeholder

        Returns:
            WebView version as string, or None on error
        """
        con_dev = self.connect_dev(device_serial)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            # Try Android WebView
            result1 = self.shell_cmd(device_serial, "dumpsys package com.android.webview | grep versionName", False)
            logger.info(f"Device: {device_serial} Query Package com.android.webview Finish. Result: {result1}")

            # Try Google WebView
            result2 = self.shell_cmd(
                device_serial, "dumpsys package com.google.android.webview | grep versionName", False
            )
            logger.info(f"Device: {device_serial} Query Package com.google.android.webview Finish. Result: {result2}")

            # Return the first valid result
            version = result1 if result1 else result2

            if not version:
                raise_err("未找到webview")

            return version

        except Exception:
            logger.exception(f"Device: {device_serial} Dumpsys Packages Fail!")
            return None

    def list_debug_apps(self, device_serial, keylist):
        """
        Find apps matching debug/test keywords

        Args:
            device_serial: Device serial ID or placeholder
            keylist: List of keywords to search for in package names

        Returns:
            List of matching package names, or None on error
        """
        con_dev = self.connect_dev(device_serial)
        if con_dev is None:
            raise_err(f"Device {device_serial} Connect Fail!")

        try:
            app_list = []
            for key in keylist:
                packages = self.shell_cmd(device_serial, f"pm list packages | grep -i {key}", False)
                for package_line in packages.splitlines():
                    package_item = package_line.replace("package:", "")
                    if package_item and package_item not in app_list:
                        app_list.append(package_item)

            logger.info(f"Device: {device_serial} List Installed Test APPs Success. APPs: {app_list}")
            return app_list
        except Exception:
            logger.exception(f"Device: {device_serial} List Installed Test APPs Fail!")
            return None


class SessionADB:
    """Bind to an authorized USB, TCP/IP, or remote-server ADB transport without changing daemon privileges."""

    root = "/sdcard/Download"
    caps = {
        "files": True,
        "list": True,
        "pull": True,
        "push": True,
        "read": True,
        "write": True,
        "exec": True,
    }

    def __init__(self, serial, host=None, port=None):
        if not isinstance(serial, str) or not serial or serial.startswith("-"):
            raise ValueError
        if host is not None:
            if (
                not isinstance(host, str)
                or not host
                or host.startswith("-")
                or not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+", host)
            ):
                raise ValueError
        if port is not None:
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError
        self.manager = ADB_Mgr.Instance()
        self.serial = serial
        self.host = host
        self.port = port
        self._server_args = []
        if host is not None:
            self._server_args.extend(["-H", host])
        if port is not None:
            self._server_args.extend(["-P", str(port)])
        if host is not None and port is not None:
            self.target_label = f"{serial}@{host}:{port}"
        elif host is not None:
            self.target_label = f"{serial}@{host}"
        elif port is not None:
            self.target_label = f"{serial}@127.0.0.1:{port}"
        else:
            self.target_label = serial
        self.default_dir = self.root
        self.transport = self._transport()
        self.check()

    def _list_devices(self):
        if self.host is None and self.port is None:
            return self.manager.list_devices()
        return self.manager.list_devices(host=self.host, port=self.port)

    def _transport(self):
        matches = [d for d in self._list_devices() if d.serial == self.serial]
        if len(matches) != 1 or not matches[0].transport_id:
            raise ConnectionError
        return matches[0].transport_id

    def close(self):
        # The ADB daemon is shared with other users of the rig.
        self.transport = None

    def check(self):
        if self.transport != self._transport():
            raise ConnectionError
        self._shell("true")

    def _run(self, *args, timeout=30):
        return subprocess.run(
            [self.manager._adb_path, *self._server_args, "-s", self.serial, *args],
            capture_output=True,
            timeout=timeout,
            check=False,
        )

    def _shell(self, command, timeout=30, *, diagnostic=False):
        result = self._run("shell", "-T", 'test "$(id -u)" = 2000 || exit 125; ' + command, timeout=timeout)
        if result.returncode == 125 or result.stderr.startswith((b"adb:", b"error: device")):
            raise ConnectionError
        if not diagnostic and result.returncode:
            if b"No such file" in result.stderr:
                raise FileNotFoundError
            raise PermissionError
        return result

    def _path(self, path):
        # Shared storage has no POSIX symlinks. Only single safe filenames.
        if path != "." and not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", path):
            raise ValueError
        return self.root + "/" + path

    def _transfer_path(self, path):
        if path == ".":
            return self.root
        if path.startswith("/"):
            return path
        return f"{self.root}/{path}"

    @staticmethod
    def _raise_adb_transfer_error(result):
        text = (result.stderr or b"") + b"\n" + (result.stdout or b"")
        lower = text.lower()
        if b"adb:" in lower or b"error: device" in lower or b"device offline" in lower or b"not found" in lower:
            raise ConnectionError
        if b"does not exist" in lower or b"no such file" in lower:
            raise FileNotFoundError
        if b"permission denied" in lower or b"read-only file system" in lower:
            raise PermissionError
        raise OSError

    def list(self, path):
        target = shlex.quote(path) if path.startswith("/") else self._path(path)
        return self._shell(f"ls -1 {target}").stdout.decode(errors="replace").splitlines()[:100]

    def list_detailed(self, path):
        target = shlex.quote(self._transfer_path(path))
        raw = self._shell(f"ls -1p {target}").stdout.decode(errors="replace").splitlines()[:100]
        items = []
        for entry in raw:
            if not entry:
                continue
            is_dir = entry.endswith("/")
            items.append({"name": entry.rstrip("/"), "is_dir": is_dir, "size": None})
        items.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
        return items

    def pull(self, remote_path, dest_path, limit):
        target = self._transfer_path(remote_path)
        self.check()
        result = self._run("pull", target, str(dest_path), timeout=120)
        if result.returncode != 0:
            with suppress(OSError):
                os.unlink(dest_path)
            self._raise_adb_transfer_error(result)
        if not os.path.isfile(dest_path):
            raise FileNotFoundError
        size = os.path.getsize(dest_path)
        if size > limit:
            with suppress(OSError):
                os.unlink(dest_path)
            raise OverflowError
        hasher = hashlib.sha256()
        with open(dest_path, "rb") as fh:
            while chunk := fh.read(65536):
                hasher.update(chunk)
        return size, hasher.hexdigest()

    def push(self, src_path, remote_path, limit):
        src_stat = os.stat(src_path)
        if not stat.S_ISREG(src_stat.st_mode):
            raise ValueError
        if src_stat.st_size > limit:
            raise OverflowError
        target = self._transfer_path(remote_path)
        self.check()
        parent_dir, _, _ = target.rpartition("/")
        stage_prefix = f"{parent_dir}/" if parent_dir else "/"
        stage = f"{stage_prefix}stage_{uuid.uuid4().hex}"
        committed = False
        try:
            result = self._run("push", str(src_path), stage, timeout=120)
            if result.returncode != 0:
                self._raise_adb_transfer_error(result)
            self._shell(f"mv -f {shlex.quote(stage)} {shlex.quote(target)}")
            committed = True
        finally:
            if not committed:
                with suppress(Exception):
                    self._shell(f"rm -f {shlex.quote(stage)}", timeout=10)
        hasher = hashlib.sha256()
        with open(src_path, "rb") as fh:
            while chunk := fh.read(65536):
                hasher.update(chunk)
        return src_stat.st_size, hasher.hexdigest()

    def read(self, path, limit):
        return self._shell(f"head -c {limit + 1} {self._path(path)}").stdout

    def write(self, path, data, stage, existing):
        self._path(path)
        self.check()
        # Only push to a randomly named sibling on the selected serial.
        with tempfile.NamedTemporaryFile() as temp:
            temp.write(data)
            temp.flush()
            if self._run("push", temp.name, self._path(stage)).returncode:
                raise OSError

    def commit(self, stage, path, existing):
        self._shell(f"mv {'-f' if existing else '-n'} {self._path(stage)} {self._path(path)}")

    def discard(self, stage):
        self._shell(f"rm -f {self._path(stage)}")

    def execute(self, cmd, timeout):
        result = self._shell(cmd, timeout, diagnostic=True)
        if len(result.stdout) + len(result.stderr) > 65536:
            raise OverflowError
        return result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace"), result.returncode
