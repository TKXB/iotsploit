from django.urls import path

from iotsploit_django.view_handlers.device_views import (
    cleanup_devices,
    connect_device,
    device_info,
    device_state,
    disconnect_device,
    initialize_devices,
    list_devices,
    list_known_devices,
    scan_all_devices,
    scan_specific_device,
)


urlpatterns = [
    path("device_info/", device_info, name="device_info"),
    path("scan_all_devices/", scan_all_devices, name="scan_all_devices"),
    path("scan_device/<str:driver_name>/", scan_specific_device, name="scan_specific_device"),
    path("list_devices/", list_devices, name="list_devices"),
    path("devices/known/", list_known_devices, name="list_known_devices"),
    path("initialize_devices/", initialize_devices, name="initialize_devices"),
    path("cleanup_devices/", cleanup_devices, name="cleanup_devices"),
    path("devices/<str:driver_name>/<str:device_id>/state/", device_state, name="device_state"),
    path("devices/<str:driver_name>/<str:device_id>/connect/", connect_device, name="connect_device"),
    path("devices/<str:driver_name>/<str:device_id>/disconnect/", disconnect_device, name="disconnect_device"),
]


