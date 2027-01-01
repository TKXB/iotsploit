"""REST endpoints for AI Assistant HTTP/HTTPS/SOCKS5 proxy configuration."""

import json

from asgiref.sync import async_to_sync
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from iotsploit_django.adapters.django.assistant import AssistantProxyConfig
from iotsploit_django.agent_runtime.proxy_policy import (
    DEFAULT_TEST_URL,
    KEEP_PROXY_SENTINEL,
    detect_env_proxy,
    mask_proxy_url,
    proxy_discovery_summary,
    test_proxy_connection,
    validate_no_proxy,
    validate_proxy_url,
    validate_targets,
)


def _parse_json_body(request):
    try:
        data = json.loads(request.body or b"{}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON data: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")
    return data


def _serialize_config(row: AssistantProxyConfig) -> dict:
    settings = row.to_proxy_settings()
    summary = proxy_discovery_summary(settings)
    detected = detect_env_proxy()
    return {
        "enabled": settings.enabled,
        "http_proxy": mask_proxy_url(settings.http_proxy),
        "https_proxy": mask_proxy_url(settings.https_proxy),
        "has_http_proxy": bool(settings.http_proxy),
        "has_https_proxy": bool(settings.https_proxy),
        "no_proxy": settings.no_proxy,
        "targets": dict(settings.targets),
        "effective_source": summary["source"],
        "effective_endpoint": summary["endpoint"],
        "env_detected": {
            "source": detected["source"],
            "http_proxy": mask_proxy_url(detected["http_proxy"]),
            "https_proxy": mask_proxy_url(detected["https_proxy"]),
            "all_proxy": mask_proxy_url(detected["all_proxy"]),
            "no_proxy": detected["no_proxy"],
        },
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
    }


def _resolve_submitted_proxy(raw_value, existing_plain: str, *, field_name: str) -> str:
    if raw_value is None:
        return existing_plain
    if not isinstance(raw_value, str):
        raise ValueError(f"{field_name} must be a string.")
    cleaned = raw_value.strip()
    if cleaned == KEEP_PROXY_SENTINEL:
        return existing_plain
    if existing_plain and cleaned == mask_proxy_url(existing_plain):
        return existing_plain
    return validate_proxy_url(cleaned, field_name=field_name)


@csrf_exempt
@require_http_methods(["GET", "PUT", "PATCH"])
def assistant_proxy_config(request):
    row = AssistantProxyConfig.load()
    if request.method == "GET":
        return JsonResponse({"success": True, "data": _serialize_config(row)})

    try:
        data = _parse_json_body(request)
        existing_http = row.get_http_proxy()
        existing_https = row.get_https_proxy()

        enabled = bool(data["enabled"]) if "enabled" in data else bool(row.enabled)
        http_proxy = (
            _resolve_submitted_proxy(data["http_proxy"], existing_http, field_name="HTTP Proxy URL")
            if "http_proxy" in data
            else existing_http
        )
        https_proxy = (
            _resolve_submitted_proxy(data["https_proxy"], existing_https, field_name="HTTPS Proxy URL")
            if "https_proxy" in data
            else existing_https
        )
        no_proxy = validate_no_proxy(data["no_proxy"]) if "no_proxy" in data else row.no_proxy
        targets = validate_targets(data["targets"]) if "targets" in data else validate_targets(row.targets)

        if enabled and not (http_proxy or https_proxy):
            raise ValueError("Enter an HTTP, HTTPS, or SOCKS5 proxy URL when proxy is enabled.")

        row.enabled = enabled
        row.set_http_proxy(http_proxy)
        row.set_https_proxy(https_proxy)
        row.no_proxy = no_proxy
        row.targets = targets
        row.save()
        return JsonResponse({"success": True, "data": _serialize_config(row)})
    except ValueError as exc:
        return JsonResponse({"success": False, "error": str(exc)}, status=400)


@csrf_exempt
@require_http_methods(["POST"])
def assistant_proxy_test(request):
    try:
        data = _parse_json_body(request)
        row = AssistantProxyConfig.load()
        existing_http = row.get_http_proxy()
        existing_https = row.get_https_proxy()

        http_proxy = (
            _resolve_submitted_proxy(data["http_proxy"], existing_http, field_name="HTTP Proxy URL")
            if "http_proxy" in data
            else existing_http
        )
        https_proxy = (
            _resolve_submitted_proxy(data["https_proxy"], existing_https, field_name="HTTPS Proxy URL")
            if "https_proxy" in data
            else existing_https
        )
        test_url = data.get("test_url") or DEFAULT_TEST_URL

        result = async_to_sync(test_proxy_connection)(http_proxy, https_proxy, test_url=test_url)
        return JsonResponse(result)
    except ValueError as exc:
        return JsonResponse({"success": False, "error": str(exc)}, status=400)
