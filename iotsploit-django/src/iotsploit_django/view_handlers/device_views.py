from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from django.http import HttpRequest
import json
import logging

from iotsploit_core.core.device_spec import DeviceState
from iotsploit_django.tools.monitor_mgr import Pi_Mgr
from iotsploit_django.composition_root.wiring import get_device_driver_manager
logger = logging.getLogger(__name__)

@require_GET
def device_info(request: HttpRequest):
    """Get host device information (hostname, IPs, CPU temp, battery).

    Credentials (such as Wi-Fi passwords) are intentionally omitted.
    """
    try:
        monitor = Pi_Mgr()
        system_info = monitor.get_system_info()
        uname = system_info.get("uname")
        return JsonResponse({
            "status": "success",
            "hostname": system_info.get("hostname"),
            "ip_addresses": system_info.get("ip_addresses", {}),
            "platform": {
                "system": getattr(uname, "system", None),
                "release": getattr(uname, "release", None),
                "machine": getattr(uname, "machine", None),
            },
            "cpu_temperature": monitor.get_cpu_temperature(),
            "battery_status": monitor.get_battery_status(),
        })
    except Exception as e:
        logger.error(f"Error getting device info: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to get device info: {str(e)}",
        }, status=500)

@csrf_exempt
@require_POST
def scan_all_devices(request):
    """Scan for devices across every loaded driver.

    DeviceDriverManager exposes a per-driver scan_devices(driver_name); there is
    no single all-driver method, so we iterate list_drivers() and aggregate the
    (serialized) results per driver.
    """
    try:
        device_manager = get_device_driver_manager()
        drivers = device_manager.list_drivers()

        results = {}
        total_found = 0
        for driver_name in drivers:
            scan_result = device_manager.scan_devices(driver_name)

            if scan_result.get("status") != "success":
                results[driver_name] = {
                    "status": scan_result.get("status", "error"),
                    "message": scan_result.get("message", ""),
                    "devices": [],
                }
                continue

            devices = [
                dev.to_dict(encode_json=True)
                for dev in scan_result.get("devices", [])
            ]
            total_found += len(devices)
            results[driver_name] = {
                "status": "success",
                "devices": devices,
            }

        return JsonResponse({
            "status": "success",
            "devices_found": total_found,
            "results": results,
        })

    except Exception as e:
        logger.error(f"Error scanning all devices: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to scan all devices: {str(e)}"
        }, status=500)

@csrf_exempt
@require_POST
def scan_specific_device(request, driver_name):
    """Scan for devices using a specific device driver."""
    try:
        device_manager = get_device_driver_manager()
        
        available_drivers = device_manager.list_drivers()
        if driver_name not in available_drivers:
            return JsonResponse({
                "status": "error",
                "message": f"Device '{driver_name}' not found. Available devices: {available_drivers}"
            }, status=404)
        
        scan_result = device_manager.scan_devices(driver_name)
        if scan_result.get("status") != "success":
            return JsonResponse({
                "status": "error",
                "driver": driver_name,
                "devices_found": False,
                "devices": [],
                "message": scan_result.get("message", f"Failed to scan with device driver: {driver_name}"),
            })

        devices = [dev.to_dict(encode_json=True) for dev in scan_result.get("devices", [])]
        if devices:
            return JsonResponse({
                "status": "success",
                "driver": driver_name,
                "devices_found": True,
                "devices": devices,
            })
        return JsonResponse({
            "status": "success",
            "driver": driver_name,
            "devices_found": False,
            "devices": [],
            "message": "No devices found",
        })
            
    except Exception as e:
        logger.error(f"Error scanning with device driver: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to scan with device driver: {str(e)}"
        }, status=500)

@csrf_exempt
@require_POST
def list_devices(request):
    """Scan with every enabled driver and return the devices found, one flat list.

    Each device names its ``driver``, the route its commands go to. The list
    comes from the driver manager that owns the hardware, so the UI and the
    shell see the same devices.
    """
    try:
        device_manager = get_device_driver_manager()
        devices = []
        for driver_name in device_manager.list_drivers():
            # A disabled or unavailable driver reports an error and lists nothing.
            for device in device_manager.scan_devices(driver_name).get("devices", []):
                device_dict = device.to_dict(encode_json=True)
                formatted_device = {
                    "device_id": device_dict["device_id"],
                    "name": device_dict["name"],
                    "device_type": device.device_type.value,
                    "driver": driver_name,
                    # Every device here was found by a scan; the UI's CAN screen
                    # selects on this.
                    "source": "dynamic",
                }
                for field in ("port", "baud_rate", "vendor_id", "product_id", "interface"):
                    if field in device_dict:
                        formatted_device[field] = device_dict[field]
                if "attributes" in device_dict:
                    formatted_device["attributes"] = device_dict["attributes"]
                devices.append(formatted_device)

        response = {"status": "success", "devices": devices}
        if not devices:
            response["message"] = "No devices found"
        return JsonResponse(response)

    except Exception as e:
        logger.error(f"Error scanning devices: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to scan devices: {str(e)}"
        }, status=500)

@csrf_exempt
@require_POST
def initialize_devices(request):
    """
    Initialize all available devices
    """
    try:
        # 直接使用 DeviceDriverManager 的单例
        device_manager = get_device_driver_manager()
        
        # Log driver states before initialization
        logger.info("Driver states before initialization:")
        for driver_name, enabled in device_manager.driver_states.items():
            logger.info(f"  Driver {driver_name}: {'enabled' if enabled else 'disabled'}")
        
        results = device_manager.initialize_all_devices()
        
        return JsonResponse({
            "status": "success",
            "results": results
        })

    except Exception as e:
        logger.error(f"Error in device initialization: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": str(e)
        }, status=500)

@csrf_exempt
@require_POST
def cleanup_devices(request):
    """
    Clean up all device connections and reset states
    """
    try:
        device_manager = get_device_driver_manager()
        if not device_manager:
            return JsonResponse({
                "status": "success",
                "message": "No device manager to clean up"
            })

        results = device_manager.cleanup_all_devices()
        return JsonResponse({
            "status": "success",
            "results": results
        })

    except Exception as e:
        logger.error(f"Error in device cleanup: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": str(e)
        }, status=500)


@require_GET
def list_known_devices(request):
    """Return already-discovered devices from driver caches without probing hardware."""
    try:
        device_manager = get_device_driver_manager()
        devices = []
        for driver_name in device_manager.list_drivers():
            driver = device_manager.get_driver_instance(driver_name)
            if not driver:
                continue
            cached = getattr(driver, "_devices", None)
            if not isinstance(cached, dict):
                continue
            driver_enabled = device_manager.is_driver_enabled(driver_name)
            for device in cached.values():
                device_dict = device.to_dict(encode_json=True)
                device_id = device_dict["device_id"]
                formatted_device = {
                    "device_id": device_id,
                    "name": device_dict["name"],
                    "device_type": device.device_type.value,
                    "driver": driver_name,
                    "driver_enabled": driver_enabled,
                    "state": device_manager.get_device_state(driver_name, device_id).value,
                    "source": "cached",
                }
                for field in ("port", "baud_rate", "vendor_id", "product_id", "interface"):
                    if field in device_dict:
                        formatted_device[field] = device_dict[field]
                if "attributes" in device_dict:
                    formatted_device["attributes"] = device_dict["attributes"]
                devices.append(formatted_device)

        response = {"status": "success", "devices": devices}
        if not devices:
            response["message"] = "No known devices cached"
        return JsonResponse(response)

    except Exception as e:
        logger.error(f"Error listing known devices: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to list known devices: {str(e)}",
        }, status=500)


@require_GET
def device_state(request, driver_name, device_id):
    """Return the lifecycle state for one scanned device."""
    device_manager = get_device_driver_manager()
    driver = device_manager.get_driver_instance(driver_name)
    if not driver:
        return JsonResponse({
            "status": "error",
            "message": f"Driver '{driver_name}' not found",
        }, status=404)

    state = device_manager.get_device_state(driver_name, device_id)
    device = driver.get_device(device_id)
    return JsonResponse({
        "status": "success",
        "driver": driver_name,
        "device_id": device_id,
        "state": state.value,
        "driver_enabled": device_manager.is_driver_enabled(driver_name),
        "known": device is not None,
    })


@csrf_exempt
@require_POST
def connect_device(request, driver_name, device_id):
    """Initialize (if needed) and connect one scanned device under its driver lease."""
    device_manager = get_device_driver_manager()
    driver = device_manager.get_driver_instance(driver_name)
    if not driver:
        return JsonResponse({
            "status": "error",
            "message": f"Driver '{driver_name}' not found",
        }, status=404)

    if not device_manager.is_driver_enabled(driver_name):
        return JsonResponse({
            "status": "error",
            "driver": driver_name,
            "device_id": device_id,
            "state": device_manager.get_device_state(driver_name, device_id).value,
            "message": f"Driver {driver_name} is disabled",
        })

    device = driver.get_device(device_id)
    if not device:
        return JsonResponse({
            "status": "error",
            "driver": driver_name,
            "device_id": device_id,
            "state": device_manager.get_device_state(driver_name, device_id).value,
            "message": f"Device '{device_id}' not found. Scan devices first.",
        }, status=404)

    options = None
    if request.body and request.body.strip() and request.content_type != "multipart/form-data":
        try:
            data = json.loads(request.body)
        except ValueError:
            return JsonResponse({"status": "error", "message": "Invalid JSON body"}, status=400)
        if not isinstance(data, dict):
            return JsonResponse({"status": "error", "message": "Request body must be a JSON object"}, status=400)
        options = data.get("options")
        if options is not None and not isinstance(options, dict):
            return JsonResponse({"status": "error", "message": "options must be a JSON object"}, status=400)

    if device_manager.get_device_state(driver_name, device_id) == DeviceState.CONNECTED and not options:
        return JsonResponse({
            "status": "success",
            "driver": driver_name,
            "device_id": device_id,
            "state": DeviceState.CONNECTED.value,
            "message": "Device already connected",
        })

    prev_attributes = dict(device.attributes or {}) if options else None
    if options:
        device.attributes.update(options)

    result = device_manager.connect_device(driver_name, device)
    if options and result.get("status") != "success" and prev_attributes is not None:
        device.attributes.clear()
        device.attributes.update(prev_attributes)

    return JsonResponse({
        **result,
        "driver": driver_name,
        "device_id": device_id,
        "state": device_manager.get_device_state(driver_name, device_id).value,
    })


@csrf_exempt
@require_POST
def disconnect_device(request, driver_name, device_id):
    """Close one scanned device and release its driver lease."""
    device_manager = get_device_driver_manager()
    driver = device_manager.get_driver_instance(driver_name)
    if not driver:
        return JsonResponse({
            "status": "error",
            "message": f"Driver '{driver_name}' not found",
        }, status=404)

    device = driver.get_device(device_id)
    if not device:
        return JsonResponse({
            "status": "error",
            "driver": driver_name,
            "device_id": device_id,
            "state": device_manager.get_device_state(driver_name, device_id).value,
            "message": f"Device '{device_id}' not found",
        }, status=404)

    result = device_manager.close_device(driver_name, device)
    return JsonResponse({
        **result,
        "driver": driver_name,
        "device_id": device_id,
        "state": device_manager.get_device_state(driver_name, device_id).value,
    })
