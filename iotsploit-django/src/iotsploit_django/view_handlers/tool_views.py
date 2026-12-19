from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from iotsploit_core.core.tool_manager import get_tool_manager
from iotsploit_django.composition_root.wiring import (
    ensure_stream_backend_configured,
    sync_tool_manager,
)
from iotsploit_django.tools.xlogger import xlog
from iotsploit_priv import INSTALL_HINT, VERB_TABLE_HASH
from iotsploit_priv.native import native_status

ensure_stream_backend_configured()

logger = xlog.get_logger("views")


def _get_synced_tool_manager(*, force_refresh: bool = False):
    manager = get_tool_manager()
    return sync_tool_manager(manager, force_refresh=force_refresh)


@require_http_methods(["GET"])
def get_tools_status(request):
    """
    Get comprehensive tools status including discovery results, categories, and health info.

    Returns:
        JSON response with tools status, categories, and system health information
    """
    try:
        manager = _get_synced_tool_manager(force_refresh=False)

        # Probe any newly-derived or stale tools while keeping fresh cache hits fast.
        discovery_results = manager.discover_tools(force_refresh=False)
        system_health = manager.get_system_health(force_refresh=False)
        available_tools = manager.get_available_tools()
        missing_tools = manager.get_missing_tools()
        required_tools = manager.get_required_tools()
        optional_tools = manager.get_optional_tools()
        category_info = manager.get_category_info()
        install_recommendations = manager.get_installation_recommendations()
        install_hints = manager.get_install_hints()

        # Build detailed tool list restricted to binaries applicable on this host.
        tools_detail = []
        for tool_name, status in discovery_results.items():
            tool_info = manager.registry.get_tool(tool_name)
            if not tool_info or not manager.is_applicable(tool_info):
                continue

            tools_detail.append({
                "name": tool_name,
                "status": status.value,
                "available": status.value == "available",
                "required": tool_info.required,
                "description": tool_info.description or f"External binary '{tool_name}'",
                "version": tool_info.version,
                "path": tool_info.path,
                "install_hint": (
                    tool_info.install_hint
                    or install_hints.get(tool_name)
                    or f"Install '{tool_name}' and ensure it is on PATH."
                ),
                "source": tool_info.source,
                "used_by": list(tool_info.used_by),
            })

        response_data = {
            "status": "success",
            "timestamp": manager._get_timestamp(),
            "system_health": {
                "status": system_health.status,
                "total_tools": system_health.total_tools,
                "available_tools": system_health.available_tools,
                "missing_tools": system_health.missing_tools,
                "missing_critical_tools": system_health.missing_critical_tools,
                "can_operate": system_health.category_status["tools"]["can_operate"],
                "recommendations": system_health.recommendations,
            },
            "category": {
                "name": category_info.name,
                "description": category_info.description,
                "total_tools": len(category_info.tools),
            },
            "tools": {
                "all": tools_detail,
                "available": available_tools,
                "missing": missing_tools,
                "required": required_tools,
                "optional": optional_tools,
            },
            "installation": install_recommendations,
        }

        return JsonResponse(response_data)

    except Exception as e:
        logger.exception("Error getting tools status")
        return JsonResponse({
            "status": "error",
            "message": str(e),
        }, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def refresh_tools(request):
    """
    Re-sync derived tool definitions and force a fresh binary discovery/validation pass.

    Returns:
        JSON response with updated discovery results
    """
    try:
        manager = _get_synced_tool_manager(force_refresh=True)
        system_health = manager.get_system_health(force_refresh=False)

        applicable_results = {
            tool.name: tool.status.value
            for tool in manager.get_applicable_tools()
        }

        response_data = {
            "status": "success",
            "message": "Tools refreshed successfully",
            "timestamp": manager._get_timestamp(),
            "discovery_results": applicable_results,
            "system_health": {
                "status": system_health.status,
                "available_tools": system_health.available_tools,
                "missing_tools": system_health.missing_tools,
                "can_operate": system_health.category_status["tools"]["can_operate"],
            },
        }

        return JsonResponse(response_data)

    except Exception as e:
        logger.exception("Error refreshing tools")
        return JsonResponse({
            "status": "error",
            "message": str(e),
        }, status=500)


@require_http_methods(["GET"])
def get_tool_details(request, tool_name):
    """
    Get detailed information about a specific tool.

    Args:
        tool_name: Name of the tool to get details for

    Returns:
        JSON response with detailed tool information
    """
    try:
        manager = _get_synced_tool_manager(force_refresh=False)

        tool_info = manager.registry.get_tool(tool_name)
        if not tool_info:
            return JsonResponse({
                "status": "error",
                "message": f"Tool {tool_name} not found",
            }, status=404)

        validated_tool = manager.validator.validate_tool(tool_info)
        manager.registry.tools[validated_tool.name] = validated_tool
        manager.registry.save_cache()

        response_data = {
            "status": "success",
            "tool": {
                "name": validated_tool.name,
                "status": validated_tool.status.value,
                "available": validated_tool.status.value == "available",
                "path": validated_tool.path,
                "version": validated_tool.version,
                "aliases": validated_tool.aliases,
                "platforms": validated_tool.platforms,
                "min_version": validated_tool.min_version,
                "max_version": validated_tool.max_version,
                "last_checked": validated_tool.last_checked,
                "description": validated_tool.description or f"External binary '{validated_tool.name}'",
                "required": validated_tool.required,
                "install_hint": (
                    validated_tool.install_hint
                    or f"Install '{validated_tool.name}' and ensure it is on PATH."
                ),
                "source": validated_tool.source,
                "used_by": list(validated_tool.used_by),
                "metadata": validated_tool.metadata,
            },
        }

        return JsonResponse(response_data)

    except Exception as e:
        logger.exception(f"Error getting tool details for {tool_name}")
        return JsonResponse({
            "status": "error",
            "message": str(e),
        }, status=500)


@require_http_methods(["GET"])
def get_system_health(request):
    """
    Get current system health status.

    Returns:
        JSON response with system health information
    """
    try:
        manager = _get_synced_tool_manager(force_refresh=False)
        health_report = manager.get_health_report()

        return JsonResponse({
            "status": "success",
            "health_report": health_report,
        })

    except Exception as e:
        logger.exception("Error getting system health")
        return JsonResponse({
            "status": "error",
            "message": str(e),
        }, status=500)


# The three outcomes `native_status` reports, named for the UI. Its exit code is
# the CLI's contract; a caller drawing a status light needs the meaning.
_PRIV_STATES = {0: "healthy", 1: "absent", 2: "broken"}


@require_http_methods(["GET"])
def get_priv_status(request):
    """
    Report privileged-helper health -- the check `priv status` runs, over HTTP.

    Returns:
        JSON response with the helper state and the diagnostic lines that
        explain it.
    """
    try:
        status = native_status()

        return JsonResponse({
            "status": "success",
            "code": status.code,
            "state": _PRIV_STATES.get(status.code, "broken"),
            "lines": list(status.lines),
            "verb_table_sha256": VERB_TABLE_HASH,
            "install_hint": INSTALL_HINT,
        })

    except Exception as e:
        logger.exception("Error getting privileged helper status")
        return JsonResponse({
            "status": "error",
            "message": str(e),
        }, status=500)
