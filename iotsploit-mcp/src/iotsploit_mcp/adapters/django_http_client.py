from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import requests


ERROR_BACKEND_UNREACHABLE = "BackendUnreachable"
ERROR_BACKEND_TIMEOUT = "BackendTimeout"
ERROR_PLUGIN_FAILED = "PluginFailed"
ERROR_PLUGIN_BLOCKED = "PluginBlocked"

_BLOCKED_STATUS_CODES = frozenset({403, 409, 423, 429})


def _extract_backend_message(resp: Any) -> str | None:
    try:
        payload = resp.json()
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    for key in ("message", "detail"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    err = payload.get("error")
    if isinstance(err, str) and err.strip():
        return err.strip()
    if isinstance(err, dict):
        msg = err.get("message")
        if isinstance(msg, str) and msg.strip():
            return msg.strip()
    return None


@dataclass(frozen=True)
class DjangoHttpApiConfig:
    base_url: str
    timeout_s: float = 5.0
    exec_timeout_s: float = 120.0


class DjangoHttpError(RuntimeError):
    """Raised when the Django API is unreachable, times out, or returns a non-2xx response."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        response_text: str | None = None,
    ) -> None:
        super().__init__(message)
        if code is None:
            if status_code in _BLOCKED_STATUS_CODES:
                code = ERROR_PLUGIN_BLOCKED
            elif status_code is not None:
                code = ERROR_PLUGIN_FAILED
            else:
                code = ERROR_BACKEND_UNREACHABLE
        self.code = code
        self.status_code = status_code
        self.response_text = response_text


class DjangoHttpClient:
    """Small typed client for the IoTSploit Django HTTP API."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_s: float = 5.0,
        exec_timeout_s: float = 120.0,
        session: requests.Session | None = None,
    ) -> None:
        base_url = (base_url or "").strip().rstrip("/")
        if not base_url:
            raise ValueError("base_url is required for DjangoHttpClient")
        self.config = DjangoHttpApiConfig(
            base_url=base_url,
            timeout_s=float(timeout_s),
            exec_timeout_s=float(exec_timeout_s),
        )
        self._session = session or requests.Session()

    @staticmethod
    def from_env() -> "DjangoHttpClient":
        return DjangoHttpClient(
            base_url=os.getenv("IOTSPLOIT_DJANGO_API_BASE_URL", "http://127.0.0.1:8888"),
            timeout_s=float(os.getenv("IOTSPLOIT_DJANGO_API_TIMEOUT_S", "5.0")),
            exec_timeout_s=float(os.getenv("IOTSPLOIT_DJANGO_API_EXEC_TIMEOUT_S", "120.0")),
        )

    def headers(self, *, json_body: bool = False) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if json_body:
            headers["Content-Type"] = "application/json"
        return headers

    def url(self, path: str) -> str:
        path = path if path.startswith("/") else f"/{path}"
        return f"{self.config.base_url}{path}"

    def get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        return self._request("GET", path, params=params, timeout_s=timeout_s)

    def post(
        self,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        return self._request("POST", path, json=json, timeout_s=timeout_s)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        context = f"{method.upper()} {path}"
        effective_timeout = self.config.timeout_s if timeout_s is None else float(timeout_s)
        try:
            resp = self._session.request(
                method=method.upper(),
                url=self.url(path),
                params=params,
                json=json,
                headers=self.headers(json_body=json is not None),
                timeout=effective_timeout,
            )
        except requests.Timeout as exc:
            raise DjangoHttpError(
                f"Django API request timed out after {effective_timeout}s ({context} at {self.config.base_url}). {exc}",
                code=ERROR_BACKEND_TIMEOUT,
            ) from exc
        except requests.ConnectionError as exc:
            raise DjangoHttpError(
                f"Django API not reachable at {self.config.base_url} ({context}); start the IoTSploit Django backend first. {exc}",
                code=ERROR_BACKEND_UNREACHABLE,
            ) from exc
        except requests.RequestException as exc:
            raise DjangoHttpError(
                f"Django API not reachable at {self.config.base_url} ({context}); start the IoTSploit Django backend first. {exc}",
                code=ERROR_BACKEND_UNREACHABLE,
            ) from exc

        if not 200 <= resp.status_code < 300:
            backend_message = _extract_backend_message(resp)
            code = ERROR_PLUGIN_BLOCKED if resp.status_code in _BLOCKED_STATUS_CODES else ERROR_PLUGIN_FAILED
            msg = f"{context} failed: HTTP {resp.status_code}"
            if backend_message:
                msg = f"{msg}: {backend_message}"
            raise DjangoHttpError(
                msg,
                code=code,
                status_code=resp.status_code,
                response_text=resp.text[:1000],
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise DjangoHttpError(
                f"{context} returned non-JSON response",
                code=ERROR_PLUGIN_FAILED,
                response_text=resp.text[:1000],
            ) from exc

        if not isinstance(payload, dict):
            raise DjangoHttpError(
                f"{context} returned unexpected JSON payload: {type(payload).__name__}",
                code=ERROR_PLUGIN_FAILED,
            )
        return payload

    def remote(self, action: str, **payload: Any) -> dict[str, Any]:
        """Do not forward session credentials via proxies, redirects or nonlocal endpoints."""
        from urllib.parse import urlsplit

        url = urlsplit(self.config.base_url)
        if (
            url.scheme != "http"
            or url.hostname not in ("127.0.0.1", "::1")
            or url.username
            or url.password
            or url.path
            or url.query
            or url.fragment
        ):
            raise ValueError("Remote sessions require a literal loopback Django URL")
        token = os.environ["IOTSPLOIT_REMOTE_TOKEN"]
        if len(token) < 32:
            raise ValueError("Remote sessions disabled")
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(
                self.url(f"/api/remote/{action}/"),
                json=payload,
                headers={"Authorization": "Bearer " + token},
                allow_redirects=False,
                timeout=(3, 60),
            )
        if response.status_code != 200:
            raise DjangoHttpError("Remote request refused", status_code=response.status_code)
        return response.json()
