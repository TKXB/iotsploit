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
    UNPARSEABLE_PROXY_PLACEHOLDER,
    ProxyDecryptionError,
    detect_env_proxy,
    has_masked_credentials,
    mask_proxy_url,
    proxy_discovery_summary,
    sanitize_proxy_error_text,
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
        "has_http_proxy": bool(settings.http_proxy) or bool(row.http_proxy_encrypted),
        "has_https_proxy": bool(settings.https_proxy) or bool(row.https_proxy_encrypted),
        "no_proxy": settings.no_proxy,
        "targets": dict(settings.targets),
        "effective_source": summary["source"],
        "effective_endpoint": summary["endpoint"],
        "decryption_error": settings.decryption_error,
        "env_detected": {
            "source": detected["source"],
            "http_proxy": mask_proxy_url(detected["http_proxy"]),
            "https_proxy": mask_proxy_url(detected["https_proxy"]),
            "all_proxy": mask_proxy_url(detected["all_proxy"]),
            "no_proxy": detected["no_proxy"],
        },
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
    }


def _read_existing_proxy(getter) -> tuple[str, str]:
    try:
        return getter(), ""
    except ProxyDecryptionError as exc:
        return "", str(exc)


def _resolve_submitted_proxy(
    raw_value,
    existing_plain: str,
    existing_error: str,
    *,
    field_name: str,
) -> str:
    if raw_value is None:
        if existing_error:
            raise ValueError(existing_error)
        return existing_plain
    if not isinstance(raw_value, str):
        raise ValueError(f"{field_name} must be a string.")
    cleaned = raw_value.strip()
    if cleaned == KEEP_PROXY_SENTINEL:
        if existing_error:
            raise ValueError(existing_error)
        return existing_plain
    existing_masked = mask_proxy_url(existing_plain) if existing_plain else ""
    if existing_plain and existing_masked != UNPARSEABLE_PROXY_PLACEHOLDER and cleaned == existing_masked:
        return existing_plain
    if has_masked_credentials(cleaned):
        raise ValueError(
            f"{field_name} contains masked credentials ('****'). "
            "Re-enter the full username and password when changing the proxy URL."
        )
    return validate_proxy_url(cleaned, field_name=field_name)


@csrf_exempt
@require_http_methods(["GET", "PUT", "PATCH"])
def assistant_proxy_config(request):
    row = AssistantProxyConfig.load()
    if request.method == "GET":
        return JsonResponse({"success": True, "data": _serialize_config(row)})

    try:
        data = _parse_json_body(request)
        existing_http, existing_http_err = _read_existing_proxy(row.get_http_proxy)
        existing_https, existing_https_err = _read_existing_proxy(row.get_https_proxy)

        enabled = bool(data["enabled"]) if "enabled" in data else bool(row.enabled)
        if "http_proxy" in data:
            http_proxy = _resolve_submitted_proxy(
                data["http_proxy"], existing_http, existing_http_err, field_name="HTTP Proxy URL"
            )
        else:
            if enabled and existing_http_err:
                raise ValueError(existing_http_err)
            http_proxy = existing_http

        if "https_proxy" in data:
            https_proxy = _resolve_submitted_proxy(
                data["https_proxy"], existing_https, existing_https_err, field_name="HTTPS Proxy URL"
            )
        else:
            if enabled and existing_https_err:
                raise ValueError(existing_https_err)
            https_proxy = existing_https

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
        return JsonResponse({"success": False, "error": sanitize_proxy_error_text(str(exc))}, status=400)


@csrf_exempt
@require_http_methods(["POST"])
def assistant_proxy_test(request):
    try:
        data = _parse_json_body(request)
        row = AssistantProxyConfig.load()
        existing_http, existing_http_err = _read_existing_proxy(row.get_http_proxy)
        existing_https, existing_https_err = _read_existing_proxy(row.get_https_proxy)

        if "http_proxy" in data:
            http_proxy = _resolve_submitted_proxy(
                data["http_proxy"], existing_http, existing_http_err, field_name="HTTP Proxy URL"
            )
        else:
            if existing_http_err:
                raise ValueError(existing_http_err)
            http_proxy = existing_http

        if "https_proxy" in data:
            https_proxy = _resolve_submitted_proxy(
                data["https_proxy"], existing_https, existing_https_err, field_name="HTTPS Proxy URL"
            )
        else:
            if existing_https_err and not http_proxy:
                raise ValueError(existing_https_err)
            https_proxy = existing_https

        test_url = data.get("test_url") or DEFAULT_TEST_URL

        result = async_to_sync(test_proxy_connection)(http_proxy, https_proxy, test_url=test_url)
        return JsonResponse(result)
    except ValueError as exc:
        return JsonResponse({"success": False, "error": sanitize_proxy_error_text(str(exc))}, status=400)
