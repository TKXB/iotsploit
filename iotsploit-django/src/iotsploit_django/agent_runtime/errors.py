"""Canonical typed error codes and classification helpers for assistant runtime."""

from __future__ import annotations

import asyncio

BACKEND_UNREACHABLE = "BackendUnreachable"
BACKEND_TIMEOUT = "BackendTimeout"
PLUGIN_FAILED = "PluginFailed"
PLUGIN_BLOCKED = "PluginBlocked"
AGENT_PROTOCOL_ERROR = "AgentProtocolError"
PROVIDER_AUTH_ERROR = "ProviderAuthError"

ALL_ERROR_CODES = frozenset({
    BACKEND_UNREACHABLE,
    BACKEND_TIMEOUT,
    PLUGIN_FAILED,
    PLUGIN_BLOCKED,
    AGENT_PROTOCOL_ERROR,
    PROVIDER_AUTH_ERROR,
})

_AUTH_KEYWORDS = (
    "api key",
    "api_key",
    "unauthorized",
    "authentication",
    "invalid x-api-key",
    "incorrect api key",
    "invalid_api_key",
    "permission denied",
)


def _short(text: str, limit: int = 240) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


class AssistantError(ValueError):
    """Typed assistant error inheriting from ValueError for caller compatibility."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def classify_provider_error(exc: Exception) -> AssistantError:
    """Classify OpenAI / Anthropic / HTTP provider SDK exceptions into AssistantError."""
    if isinstance(exc, AssistantError):
        return exc

    status_code = getattr(exc, "status_code", None)
    name = type(exc).__name__
    text = str(exc)
    lower = text.lower()

    if (
        status_code in {401, 403}
        or name in {"AuthenticationError", "PermissionDeniedError"}
        or any(word in lower for word in _AUTH_KEYWORDS)
    ):
        detail = _short(text) or "Invalid or unauthorized credentials."
        return AssistantError(PROVIDER_AUTH_ERROR, f"Provider authentication failed: {detail}")

    if status_code == 429 or name == "RateLimitError":
        detail = _short(text) or "Rate limit exceeded."
        return AssistantError(PLUGIN_BLOCKED, f"Provider rate limit reached: {detail}")

    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) or "Timeout" in name:
        detail = _short(text) or "Request timed out."
        return AssistantError(BACKEND_TIMEOUT, f"Provider request timed out: {detail}")

    if isinstance(exc, (ConnectionError, OSError)) or "Connection" in name:
        detail = _short(text) or "Connection failed."
        return AssistantError(BACKEND_UNREACHABLE, f"Provider endpoint unreachable: {detail}")

    detail = _short(text)
    msg = f"Provider request failed ({name}): {detail}" if detail else f"Provider request failed ({name})."
    return AssistantError(AGENT_PROTOCOL_ERROR, msg)
