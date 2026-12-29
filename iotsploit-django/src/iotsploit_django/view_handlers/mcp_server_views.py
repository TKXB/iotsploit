"""REST endpoints for project-level AI Assistant MCP servers."""

import json

from asgiref.sync import async_to_sync
from django.core.exceptions import ObjectDoesNotExist
from django.db import IntegrityError
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from iotsploit_django.adapters.django.assistant import MCPServer
from iotsploit_django.agent_runtime.mcp_policy import (
    MCP_SERVER_NAME,
    MCP_TRANSPORT_HTTP,
    mcp_url,
    validate_headers,
    validate_server_name,
    validate_server_transport,
    validate_server_url,
)
from iotsploit_django.agent_runtime.providers import test_mcp_server


def _serialize_builtin():
    return {
        "id": None,
        "name": MCP_SERVER_NAME,
        "url": mcp_url(),
        "transport": MCP_TRANSPORT_HTTP,
        "headers_masked": {},
        "enabled": True,
        "builtin": True,
        "required": True,
        "created_at": "",
        "updated_at": "",
    }


def _serialize_server(server):
    return {
        "id": server.id,
        "name": server.name,
        "url": server.url,
        "transport": getattr(server, "transport", MCP_TRANSPORT_HTTP) or MCP_TRANSPORT_HTTP,
        "headers_masked": server.get_masked_headers(),
        "enabled": bool(server.enabled),
        "builtin": False,
        "required": False,
        "created_at": server.created_at.isoformat() if server.created_at else "",
        "updated_at": server.updated_at.isoformat() if server.updated_at else "",
    }


def _parse_json_body(request):
    try:
        data = json.loads(request.body or b"{}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON data: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")
    return data


@csrf_exempt
@require_http_methods(["GET"])
def mcp_server_list(request):
    servers = [_serialize_builtin(), *(_serialize_server(s) for s in MCPServer.objects.all().order_by("name"))]
    return JsonResponse({"success": True, "data": servers, "count": len(servers)})


@csrf_exempt
@require_http_methods(["POST"])
def mcp_server_create(request):
    try:
        data = _parse_json_body(request)
        name = validate_server_name(data.get("name"))
        url = validate_server_url(data.get("url"))
        transport = validate_server_transport(data.get("transport"))
        headers = validate_headers(data.get("headers"))
        enabled = bool(data.get("enabled", True))
        server = MCPServer(name=name, url=url, transport=transport, enabled=enabled)
        server.set_headers(headers)
        server.save()
        return JsonResponse({"success": True, "data": _serialize_server(server)}, status=201)
    except ValueError as exc:
        return JsonResponse({"success": False, "error": str(exc)}, status=400)
    except IntegrityError:
        return JsonResponse({"success": False, "error": "An MCP server with this name already exists."}, status=400)


@csrf_exempt
@require_http_methods(["PUT", "PATCH"])
def mcp_server_update(request, pk):
    try:
        server = MCPServer.objects.get(pk=pk)
        data = _parse_json_body(request)
        if "name" in data:
            server.name = validate_server_name(data["name"])
        if "url" in data:
            server.url = validate_server_url(data["url"])
        if "transport" in data:
            server.transport = validate_server_transport(data["transport"])
        if "enabled" in data:
            server.enabled = bool(data["enabled"])
        if "headers" in data and data["headers"] is not None:
            server.set_headers(validate_headers(data["headers"]))
        server.save()
        return JsonResponse({"success": True, "data": _serialize_server(server)})
    except ObjectDoesNotExist:
        return JsonResponse({"success": False, "error": "MCP server not found."}, status=404)
    except ValueError as exc:
        return JsonResponse({"success": False, "error": str(exc)}, status=400)
    except IntegrityError:
        return JsonResponse({"success": False, "error": "An MCP server with this name already exists."}, status=400)


@csrf_exempt
@require_http_methods(["DELETE"])
def mcp_server_delete(request, pk):
    try:
        server = MCPServer.objects.get(pk=pk)
        server.delete()
        return JsonResponse({"success": True})
    except ObjectDoesNotExist:
        return JsonResponse({"success": False, "error": "MCP server not found."}, status=404)


@csrf_exempt
@require_http_methods(["POST"])
def mcp_server_test(request, pk):
    try:
        server = MCPServer.objects.get(pk=pk)
    except ObjectDoesNotExist:
        return JsonResponse({"success": False, "error": "MCP server not found."}, status=404)
    result = async_to_sync(test_mcp_server)(
        server.url,
        headers=server.get_headers(),
        transport=getattr(server, "transport", MCP_TRANSPORT_HTTP) or MCP_TRANSPORT_HTTP,
        server_name=server.name,
    )
    return JsonResponse(result)


@csrf_exempt
@require_http_methods(["POST"])
def mcp_server_builtin_test(request):
    result = async_to_sync(test_mcp_server)(mcp_url())
    return JsonResponse(result)
