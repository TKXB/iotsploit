"""Scoped HTTP/HTTPS/SOCKS5 proxy policy for AI Assistant CLIs and API providers."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import time
from urllib.parse import urlparse, urlunparse

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
import httpx

from .errors import AGENT_PROTOCOL_ERROR, AssistantError
from .mcp_policy import _fernet as _legacy_fernet, ensure_loopback_no_proxy

PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
SOCKS_SCHEMES = frozenset({"socks5", "socks5h"})
DEFAULT_NO_PROXY = "127.0.0.1,localhost,::1"
DEFAULT_TEST_URL = "https://api.openai.com"
KEEP_PROXY_SENTINEL = "__KEEP__"
MASK_TOKEN = "****"
UNPARSEABLE_PROXY_PLACEHOLDER = "<unparseable-proxy>"

PROXY_TARGET_KEYS = ("codex", "claude", "opencode", "agy", "qoderclicn", "api_providers")
DEFAULT_PROXY_TARGETS = {
    "codex": True,
    "claude": True,
    "opencode": True,
    "agy": True,
    "qoderclicn": False,
    "api_providers": True,
}

PROXY_ENV_KEYS = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
NO_PROXY_ENV_KEYS = ("NO_PROXY", "no_proxy")
ASSISTANT_HTTP_PROXY_ENV = "IOTSPLOIT_ASSISTANT_HTTP_PROXY"
ASSISTANT_HTTPS_PROXY_ENV = "IOTSPLOIT_ASSISTANT_HTTPS_PROXY"
ASSISTANT_ALL_PROXY_ENV = "IOTSPLOIT_ASSISTANT_ALL_PROXY"
ASSISTANT_NO_PROXY_ENV = "IOTSPLOIT_ASSISTANT_NO_PROXY"

# Greedy up to the final '@' inside each URL token (without crossing whitespace or another '://'),
# so passwords containing '@', '#', '?', or '/' cannot leak a trailing suffix.
_GENERIC_CREDENTIAL_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)(?:(?!://)[^\s])+@")
_BARE_CREDENTIAL_RE = re.compile(r"(?<![^\s'\"(\[{<=])([^\s/@:'\"(\[{<=]+:(?!//)(?:(?!://)[^\s])+)@")


class ProxyDecryptionError(ValueError):
    """Raised when a persisted proxy credential cannot be decrypted."""


@dataclass(frozen=True)
class ProxySettings:
    enabled: bool = False
    http_proxy: str = ""
    https_proxy: str = ""
    no_proxy: str = DEFAULT_NO_PROXY
    targets: dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_PROXY_TARGETS))
    decryption_error: str = ""

    @property
    def effective_http_proxy(self) -> str:
        return self.http_proxy or self.https_proxy

    @property
    def effective_https_proxy(self) -> str:
        return self.https_proxy or self.http_proxy

    @property
    def has_proxy(self) -> bool:
        return bool(self.http_proxy or self.https_proxy)


def _installation_key_path() -> Path:
    root = Path(
        os.getenv(
            "IOTSPLOIT_ASSISTANT_STATE_DIR",
            str(Path.home() / ".local" / "state" / "iotsploit" / "assistant"),
        )
    )
    return root / ".proxy_secret.key"


def _primary_fernet(*, create: bool = True) -> Fernet | None:
    configured = getattr(settings, "AI_MODEL_ENCRYPTION_KEY", None)
    if configured:
        key = configured.encode() if isinstance(configured, str) else configured
        return Fernet(key)

    key_path = _installation_key_path()
    if key_path.is_file():
        raw = key_path.read_bytes().strip()
        if raw:
            return Fernet(raw)
    if not create:
        return None

    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    generated = Fernet.generate_key()
    try:
        fd = os.open(str(key_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raw = key_path.read_bytes().strip()
        return Fernet(raw)
    else:
        try:
            os.write(fd, generated)
        finally:
            os.close(fd)
        try:
            key_path.chmod(0o600)
        except OSError:
            pass
        return Fernet(generated)


def _parse_proxy_url(cleaned: str, *, field_name: str = "Proxy URL"):
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(f"{field_name} cannot contain whitespace or control characters.")
    if any(ch in cleaned for ch in ("?", "#", ";", "\\")):
        raise ValueError(
            f"{field_name} cannot include a path, query, or fragment. "
            "Percent-encode reserved characters (such as '#', '?', '/', '@') in credentials."
        )
    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"{field_name} must be a valid http://, https://, socks5://, or socks5h:// URL."
        ) from exc
    scheme = (parsed.scheme or "").lower()
    try:
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError(
            f"{field_name} must be a valid http://, https://, socks5://, or socks5h:// URL."
        ) from exc
    if scheme not in PROXY_SCHEMES or not hostname:
        raise ValueError(
            f"{field_name} must be a valid http://, https://, socks5://, or socks5h:// URL."
        )
    if parsed.path or parsed.params or parsed.query or parsed.fragment:
        raise ValueError(
            f"{field_name} cannot include a path, query, or fragment. "
            "Percent-encode reserved characters (such as '#', '?', '/', '@') in credentials."
        )
    if (parsed.netloc or "").count("@") > 1:
        raise ValueError(
            f"{field_name} contains multiple '@' characters in the authority. "
            "Percent-encode '@' as '%40' in credentials."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} has an invalid port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{field_name} port must be between 1 and 65535.")
    return parsed, scheme, port


def validate_proxy_url(url, *, field_name: str = "Proxy URL") -> str:
    if url is None:
        return ""
    if not isinstance(url, str):
        raise ValueError(f"{field_name} must be a string.")
    cleaned = url.strip()
    if not cleaned:
        return ""
    _parse_proxy_url(cleaned, field_name=field_name)
    return cleaned


def has_masked_credentials(url: str) -> bool:
    cleaned = (url or "").strip()
    if not cleaned:
        return False
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return f"{MASK_TOKEN}@" in cleaned
    if parsed.password == MASK_TOKEN or parsed.username == MASK_TOKEN:
        return True
    if "@" in (parsed.netloc or ""):
        userinfo = parsed.netloc.rsplit("@", 1)[0]
        if userinfo == MASK_TOKEN or userinfo.endswith(f":{MASK_TOKEN}") or userinfo.startswith(f"{MASK_TOKEN}:"):
            return True
    return False


def validate_no_proxy(value) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("No Proxy must be a comma-separated string.")
    if any(ch in value for ch in ("\r", "\n")):
        raise ValueError("No Proxy cannot contain newline characters.")
    items = []
    seen = set()
    for raw in value.split(","):
        item = raw.strip()
        if not item:
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            items.append(item)
    return ",".join(items)


def validate_targets(targets) -> dict[str, bool]:
    merged = dict(DEFAULT_PROXY_TARGETS)
    if targets is None:
        return merged
    if not isinstance(targets, dict):
        raise ValueError("Targets must be a JSON object mapping target names to booleans.")
    for key, value in targets.items():
        if key not in DEFAULT_PROXY_TARGETS:
            raise ValueError(f"Unknown proxy target '{key}'. Allowed: {', '.join(PROXY_TARGET_KEYS)}.")
        merged[key] = bool(value)
    return merged


def validate_test_url(url) -> str:
    if url is None or (isinstance(url, str) and not url.strip()):
        return DEFAULT_TEST_URL
    if not isinstance(url, str):
        raise ValueError("Test URL must be a string.")
    cleaned = url.strip()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("Test URL cannot contain whitespace or control characters.")
    try:
        parsed = urlparse(cleaned)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Test URL must be a valid http:// or https:// URL.") from exc
    if (parsed.scheme or "").lower() not in {"http", "https"} or not hostname:
        raise ValueError("Test URL must be a valid http:// or https:// URL.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Test URL port must be between 1 and 65535.")
    return cleaned


def encrypt_proxy_url(url: str) -> str:
    cleaned = validate_proxy_url(url)
    if not cleaned:
        return ""
    fernet = _primary_fernet(create=True)
    token = fernet.encrypt(cleaned.encode("utf-8"))
    return base64.urlsafe_b64encode(token).decode("ascii")


def decrypt_proxy_url(encrypted: str) -> str:
    if not encrypted:
        return ""
    try:
        token = base64.urlsafe_b64decode(encrypted.encode("ascii"))
    except Exception as exc:
        raise ProxyDecryptionError(
            "Stored proxy credentials could not be decrypted. "
            "Re-enter and save the proxy URL in AI Assistant Settings -> Proxy."
        ) from exc

    candidates = []
    try:
        primary = _primary_fernet(create=False)
        if primary is not None:
            candidates.append(primary)
    except Exception:
        pass
    try:
        # Backward-compatible fallback for rows encrypted before per-installation keys.
        candidates.append(_legacy_fernet())
    except Exception:
        pass

    for fernet in candidates:
        try:
            return fernet.decrypt(token).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, ValueError):
            continue

    raise ProxyDecryptionError(
        "Stored proxy credentials could not be decrypted. "
        "Re-enter and save the proxy URL in AI Assistant Settings -> Proxy."
    )


def _format_host_port(hostname: str, port: int | None) -> str:
    host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    return f"{host}:{port}" if port is not None else host


def mask_proxy_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        parsed, _, port = _parse_proxy_url(cleaned)
    except ValueError:
        return UNPARSEABLE_PROXY_PLACEHOLDER
    if parsed.username is None and parsed.password is None and "@" not in (parsed.netloc or ""):
        return cleaned
    hostport = _format_host_port(parsed.hostname, port)
    if parsed.username and parsed.password is not None:
        netloc = f"{parsed.username}:{MASK_TOKEN}@{hostport}"
    else:
        netloc = f"{MASK_TOKEN}@{hostport}"
    return urlunparse((parsed.scheme, netloc, "", "", "", ""))


def proxy_endpoint_label(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        parsed, scheme, port = _parse_proxy_url(cleaned)
    except ValueError:
        return UNPARSEABLE_PROXY_PLACEHOLDER
    hostport = _format_host_port(parsed.hostname, port)
    if scheme in SOCKS_SCHEMES:
        return f"{scheme}://{hostport}"
    return hostport


def sanitize_proxy_error_text(text: str) -> str:
    redacted = _GENERIC_CREDENTIAL_URL_RE.sub(rf"\1{MASK_TOKEN}@", str(text or ""))
    return _BARE_CREDENTIAL_RE.sub(f"{MASK_TOKEN}@", redacted)


def merge_no_proxy(*values: str) -> str:
    items = []
    seen = set()
    for val in (*values, DEFAULT_NO_PROXY):
        if not val:
            continue
        for raw in str(val).split(","):
            item = raw.strip()
            if not item:
                continue
            key = item.lower()
            if key not in seen:
                seen.add(key)
                items.append(item)
    return ",".join(items)


def _is_socks_url(url: str) -> bool:
    if not url:
        return False
    try:
        return (urlparse(url).scheme or "").lower() in SOCKS_SCHEMES
    except ValueError:
        return False


def detect_env_proxy(environ=None) -> dict:
    env = os.environ if environ is None else environ
    assistant_http = (env.get(ASSISTANT_HTTP_PROXY_ENV) or "").strip()
    assistant_https = (env.get(ASSISTANT_HTTPS_PROXY_ENV) or "").strip()
    assistant_all = (env.get(ASSISTANT_ALL_PROXY_ENV) or "").strip()
    assistant_no = (env.get(ASSISTANT_NO_PROXY_ENV) or "").strip()
    if assistant_http or assistant_https or assistant_all:
        return {
            "source": "assistant_env",
            "http_proxy": assistant_http or assistant_all,
            "https_proxy": assistant_https or assistant_http or assistant_all,
            "all_proxy": assistant_all,
            "no_proxy": assistant_no,
        }

    ambient_http = (env.get("HTTP_PROXY") or env.get("http_proxy") or "").strip()
    ambient_https = (env.get("HTTPS_PROXY") or env.get("https_proxy") or "").strip()
    ambient_all = (env.get("ALL_PROXY") or env.get("all_proxy") or "").strip()
    ambient_no = (env.get("NO_PROXY") or env.get("no_proxy") or "").strip()
    if ambient_http or ambient_https or ambient_all:
        return {
            "source": "env",
            "http_proxy": ambient_http or ambient_all,
            "https_proxy": ambient_https or ambient_http or ambient_all,
            "all_proxy": ambient_all,
            "no_proxy": ambient_no,
        }
    return {
        "source": "none",
        "http_proxy": "",
        "https_proxy": "",
        "all_proxy": "",
        "no_proxy": ambient_no,
    }


def proxy_discovery_summary(db_settings: ProxySettings | None, environ=None) -> dict:
    if db_settings and db_settings.enabled:
        if db_settings.decryption_error:
            return {
                "enabled": True,
                "source": "ui",
                "endpoint": "",
                "error": db_settings.decryption_error,
                "targets": dict(db_settings.targets),
            }
        if db_settings.has_proxy:
            primary = db_settings.effective_https_proxy or db_settings.effective_http_proxy
            return {
                "enabled": True,
                "source": "ui",
                "endpoint": proxy_endpoint_label(primary),
                "targets": dict(db_settings.targets),
            }
    detected = detect_env_proxy(environ)
    if detected["source"] != "none":
        primary = detected["https_proxy"] or detected["http_proxy"] or detected["all_proxy"]
        return {
            "enabled": True,
            "source": "env",
            "endpoint": proxy_endpoint_label(primary),
            "targets": {key: True for key in PROXY_TARGET_KEYS},
        }
    return {
        "enabled": False,
        "source": "none",
        "endpoint": "",
        "targets": dict(db_settings.targets) if db_settings else dict(DEFAULT_PROXY_TARGETS),
    }


def _strip_proxy_env(env: dict) -> None:
    for key in PROXY_ENV_KEYS:
        env.pop(key, None)


def _inject_proxy_env(env: dict, *, http_proxy: str, https_proxy: str, all_proxy: str = "", no_proxy: str = "") -> None:
    _strip_proxy_env(env)
    if http_proxy:
        env["HTTP_PROXY"] = http_proxy
        env["http_proxy"] = http_proxy
    if https_proxy:
        env["HTTPS_PROXY"] = https_proxy
        env["https_proxy"] = https_proxy
    socks_fallback = all_proxy
    if not socks_fallback:
        for candidate in (https_proxy, http_proxy):
            if _is_socks_url(candidate):
                socks_fallback = candidate
                break
    if socks_fallback:
        env["ALL_PROXY"] = socks_fallback
        env["all_proxy"] = socks_fallback
    merged_no = merge_no_proxy(no_proxy)
    env["NO_PROXY"] = merged_no
    env["no_proxy"] = merged_no


def apply_cli_proxy_env(
    env: dict,
    engine: str,
    db_settings: ProxySettings | None,
    servers=None,
    environ=None,
) -> dict:
    """Apply resolved proxy settings onto a CLI subprocess env without mutating os.environ."""
    if db_settings is not None and db_settings.enabled:
        if not db_settings.targets.get(engine, False):
            # Explicitly strip inherited host proxy vars so an unchecked engine is guaranteed direct,
            # even if persisted credentials for other engines cannot be decrypted.
            _strip_proxy_env(env)
            return env
        if db_settings.decryption_error:
            raise AssistantError(AGENT_PROTOCOL_ERROR, db_settings.decryption_error)
        if not db_settings.has_proxy:
            raise AssistantError(
                AGENT_PROTOCOL_ERROR,
                "Assistant proxy is enabled but no proxy URL is configured. Update AI Assistant Settings -> Proxy.",
            )
        _inject_proxy_env(
            env,
            http_proxy=db_settings.effective_http_proxy,
            https_proxy=db_settings.effective_https_proxy,
            no_proxy=db_settings.no_proxy,
        )
        return ensure_loopback_no_proxy(env, servers)

    detected = detect_env_proxy(environ)
    if detected["source"] == "assistant_env":
        _inject_proxy_env(
            env,
            http_proxy=detected["http_proxy"],
            https_proxy=detected["https_proxy"],
            all_proxy=detected["all_proxy"],
            no_proxy=detected["no_proxy"],
        )
        return ensure_loopback_no_proxy(env, servers)

    # Preserve ambient HTTP(S)_PROXY/ALL_PROXY already copied into env, and ensure
    # SOCKS5 in HTTP(S)_PROXY also populates ALL_PROXY if unset for CLIs that check it.
    if detected["source"] == "env":
        if not (env.get("ALL_PROXY") or env.get("all_proxy")):
            for candidate in (detected["https_proxy"], detected["http_proxy"]):
                if _is_socks_url(candidate):
                    env["ALL_PROXY"] = candidate
                    env["all_proxy"] = candidate
                    break
    return ensure_loopback_no_proxy(env, servers)


def should_bypass_proxy(target_url: str, no_proxy: str) -> bool:
    try:
        parsed = urlparse(target_url or "")
        host = (parsed.hostname or "").strip().lower()
    except ValueError:
        return True
    if not host:
        return True
    if host in {"127.0.0.1", "localhost", "::1"}:
        return True

    target_ip = None
    try:
        target_ip = ipaddress.ip_address(host)
        if target_ip.is_loopback:
            return True
    except ValueError:
        pass

    merged = merge_no_proxy(no_proxy)
    for raw in merged.split(","):
        entry = raw.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True
        if "/" in entry and target_ip is not None:
            try:
                if target_ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass
            continue
        rule_host = entry
        if rule_host.startswith("["):
            end = rule_host.find("]")
            if end != -1:
                rule_host = rule_host[1:end]
        elif rule_host.count(":") == 1:
            rule_host = rule_host.split(":", 1)[0]
        if rule_host.startswith("."):
            suffix = rule_host[1:]
            if host == suffix or host.endswith("." + suffix):
                return True
        else:
            if host == rule_host or host.endswith("." + rule_host):
                return True
    return False


def _build_httpx_for_proxies(*, http_proxy: str, https_proxy: str, timeout: float | None = None) -> httpx.AsyncClient:
    kwargs = {"trust_env": False}
    if timeout is not None:
        kwargs["timeout"] = timeout
    if http_proxy and https_proxy and http_proxy != https_proxy:
        mounts = {
            "http://": httpx.AsyncHTTPTransport(proxy=http_proxy),
            "https://": httpx.AsyncHTTPTransport(proxy=https_proxy),
        }
        return httpx.AsyncClient(mounts=mounts, **kwargs)
    single = https_proxy or http_proxy
    if single:
        return httpx.AsyncClient(proxy=single, **kwargs)
    return httpx.AsyncClient(**kwargs)


def build_provider_httpx_client(
    target_url: str,
    db_settings: ProxySettings | None,
    environ=None,
) -> httpx.AsyncClient | None:
    """Build an explicit httpx.AsyncClient for API-mode LLM calls, or None to use SDK defaults."""
    if db_settings is not None and db_settings.enabled:
        if not db_settings.targets.get("api_providers", True):
            return httpx.AsyncClient(trust_env=False)
        if db_settings.decryption_error:
            raise AssistantError(AGENT_PROTOCOL_ERROR, db_settings.decryption_error)
        if not db_settings.has_proxy:
            raise AssistantError(
                AGENT_PROTOCOL_ERROR,
                "Assistant proxy is enabled but no proxy URL is configured. Update AI Assistant Settings -> Proxy.",
            )
        if should_bypass_proxy(target_url, db_settings.no_proxy):
            return httpx.AsyncClient(trust_env=False)
        return _build_httpx_for_proxies(
            http_proxy=db_settings.effective_http_proxy,
            https_proxy=db_settings.effective_https_proxy,
        )

    detected = detect_env_proxy(environ)
    if detected["source"] != "none" and should_bypass_proxy(target_url, detected["no_proxy"]):
        # Always force direct transport for loopback/NO_PROXY targets (e.g. Ollama on 127.0.0.1)
        # even when ambient ALL_PROXY/HTTP_PROXY is set without NO_PROXY.
        return httpx.AsyncClient(trust_env=False)

    if detected["source"] == "assistant_env":
        return _build_httpx_for_proxies(
            http_proxy=detected["http_proxy"],
            https_proxy=detected["https_proxy"],
        )

    return None


async def test_proxy_connection(
    http_proxy: str,
    https_proxy: str = "",
    *,
    test_url: str = DEFAULT_TEST_URL,
    timeout: float = 8.0,
) -> dict:
    """Verify proxy connectivity (HTTP, HTTPS, or SOCKS5/SOCKS5H) against an upstream probe URL."""
    cleaned_http = validate_proxy_url(http_proxy, field_name="HTTP Proxy URL")
    cleaned_https = validate_proxy_url(https_proxy, field_name="HTTPS Proxy URL")
    cleaned_test_url = validate_test_url(test_url)

    scheme = (urlparse(cleaned_test_url).scheme or "https").lower()
    chosen = (cleaned_https or cleaned_http) if scheme == "https" else (cleaned_http or cleaned_https)
    if not chosen:
        raise ValueError("Enter an HTTP or SOCKS5 proxy URL to test.")

    label = proxy_endpoint_label(chosen)
    started = time.monotonic()
    try:
        async with httpx.AsyncClient(
            proxy=chosen,
            trust_env=False,
            timeout=timeout,
            follow_redirects=False,
        ) as client:
            response = await client.head(cleaned_test_url)
        latency_ms = int((time.monotonic() - started) * 1000)
        if response.status_code == 407:
            return {
                "success": False,
                "status_code": 407,
                "latency_ms": latency_ms,
                "proxy_label": label,
                "test_url": cleaned_test_url,
                "error": "Proxy authentication failed (HTTP 407). Check proxy username and password.",
            }
        return {
            "success": True,
            "status_code": response.status_code,
            "latency_ms": latency_ms,
            "proxy_label": label,
            "test_url": cleaned_test_url,
        }
    except httpx.ProxyError as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        detail = sanitize_proxy_error_text(str(exc)) or type(exc).__name__
        return {
            "success": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "proxy_label": label,
            "test_url": cleaned_test_url,
            "error": f"Proxy error: {detail}",
        }
    except (httpx.ConnectTimeout, httpx.ReadTimeout) as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        return {
            "success": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "proxy_label": label,
            "test_url": cleaned_test_url,
            "error": f"Proxy connection timed out after {timeout:g}s ({type(exc).__name__}).",
        }
    except Exception as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        detail = sanitize_proxy_error_text(str(exc)) or type(exc).__name__
        return {
            "success": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "proxy_label": label,
            "test_url": cleaned_test_url,
            "error": f"Could not reach {cleaned_test_url} via {label}: {detail}",
        }
