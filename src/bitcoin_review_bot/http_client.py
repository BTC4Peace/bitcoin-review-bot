"""Hardened stdlib HTTP(S) JSON client with retries, local HTTP allowlist, and redirects disabled."""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any


def _redact_http_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Redact credentials without creating a top-level import cycle with backends/config."""
    from bitcoin_review_bot.backends.base import redact_secrets

    return redact_secrets(text, extra_secrets)

HTTP_TIMEOUT_SECONDS: float = 120.0
MAX_API_RESPONSE_BYTES: int = 2 * 1024 * 1024
MAX_HTTP_ERROR_BODY_BYTES: int = 8192
MAX_RETRY_AFTER_SECONDS: float = 30.0
MIN_RETRY_AFTER_SECONDS: float = 0.05
RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")

LOCAL_HTTP_HOSTS: frozenset[str] = frozenset(
    {"127.0.0.1", "localhost", "::1", "startos.internal", "bitcoin-audit-worker"}
)
_STARTOS_BRIDGE_NET = ipaddress.ip_network("10.0.3.0/24")


def is_allowed_local_http_host(hostname: str | None) -> bool:
    """Return True if hostname is an explicitly allowlisted local or StartOS bridge HTTP host."""
    if not isinstance(hostname, str) or not hostname:
        return False
    lowered = hostname.lower()
    if lowered in LOCAL_HTTP_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(lowered)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in _STARTOS_BRIDGE_NET


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so API credentials are never forwarded cross-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect refused ({msg})",
            headers,
            fp,
        )


def _retry_delay(exc: urllib.error.HTTPError, attempt: int) -> float:
    default_wait = float(attempt * 5)
    if exc.code == 429 and exc.headers:
        retry_after = (exc.headers.get("Retry-After") or "").strip()
        if _RETRY_AFTER_RE.fullmatch(retry_after):
            val = float(retry_after)
            if math.isfinite(val):
                return max(MIN_RETRY_AFTER_SECONDS, min(val, MAX_RETRY_AFTER_SECONDS))
    return default_wait


def _extract_header_secrets(headers: Mapping[str, str]) -> list[str]:
    secrets: list[str] = []
    for k, v in headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        val = v.strip()
        if not val:
            continue
        low_k = k.strip().lower()
        if low_k in ("authorization", "x-api-key", "x-goog-api-key", "api-key", "proxy-authorization"):
            secrets.append(val)
            parts = val.split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                secrets.append(parts[1].strip())
    return secrets


def _request_json(
    method: str,
    url: str,
    headers: Mapping[str, str],
    payload: Mapping[str, Any] | None = None,
    *,
    provider_label: str = "API",
    timeout: float = HTTP_TIMEOUT_SECONDS,
    max_response_bytes: int = MAX_API_RESPONSE_BYTES,
    max_attempts: int = 3,
    ssl_context: ssl.SSLContext | None = None,
    deadline_monotonic: float | None = None,
    allow_local_http: bool = False,
) -> dict[str, Any]:
    """Send an HTTP(S) JSON request (GET or POST) without following redirects."""
    header_secrets = _extract_header_secrets(headers)
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"Refusing empty endpoint URL for {provider_label}.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError(f"Refusing endpoint URL with whitespace/control chars for {provider_label}.")
    try:
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid endpoint URL for {provider_label}.") from exc

    scheme = parsed.scheme.lower()
    if not parsed.netloc or not hostname or parsed.netloc.startswith("-") or hostname.startswith("-"):
        raise ValueError(f"Refusing non-HTTPS endpoint URL for {provider_label}.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"Refusing endpoint URL with embedded userinfo for {provider_label}.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Refusing endpoint URL with out-of-range port for {provider_label}.")
    if scheme == "https":
        pass
    elif scheme == "http" and allow_local_http and is_allowed_local_http_host(hostname):
        pass
    else:
        raise ValueError(f"Refusing non-HTTPS endpoint URL for {provider_label}.")

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be a finite number > 0 (got {timeout!r}).")
    if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
        raise ValueError(f"max_response_bytes must be an integer > 0 (got {max_response_bytes!r}).")
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError(f"max_attempts must be an integer >= 1 (got {max_attempts!r}).")

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if scheme == "https":
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )
    else:
        # Never forward local/bridge HTTP requests (or Bearer tokens) through ambient HTTP_PROXY.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    last_err = ""
    for attempt in range(1, max_attempts + 1):
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{provider_label} exceeded deadline.")
            req_timeout = min(float(timeout), remaining)
        else:
            req_timeout = float(timeout)

        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers=dict(headers),
        )
        try:
            with opener.open(req, timeout=req_timeout) as resp:
                raw = resp.read(max_response_bytes + 1)
                if len(raw) > max_response_bytes:
                    raise RuntimeError(f"{provider_label} response exceeded size limit.")
                decoded = json.loads(raw.decode("utf-8"))
                if not isinstance(decoded, dict):
                    raise RuntimeError(
                        f"{provider_label} returned non-object JSON ({type(decoded).__name__})."
                    )
                return decoded
        except urllib.error.HTTPError as exc:
            try:
                body = (
                    exc.read(MAX_HTTP_ERROR_BODY_BYTES).decode("utf-8", errors="replace")
                    if getattr(exc, "fp", None) is not None
                    else str(exc.reason)
                )
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            safe_body = _redact_http_text(body, header_secrets)
            last_err = f"HTTP {exc.code}: {safe_body}"
            if exc.code in RETRYABLE_STATUS_CODES and attempt < max_attempts:
                wait = _retry_delay(exc, attempt)
                if deadline_monotonic is not None and (time.monotonic() + wait) >= deadline_monotonic:
                    raise TimeoutError(
                        f"{provider_label} exceeded deadline waiting to retry after HTTP {exc.code}."
                    ) from exc
                print(
                    f"{provider_label} returned HTTP {exc.code} (attempt {attempt}/{max_attempts}); retrying in {wait}s...",
                    file=sys.stderr,
                )
                time.sleep(wait)
                continue
            raise RuntimeError(last_err) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            http.client.HTTPException,
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as exc:
            safe_exc = _redact_http_text(str(exc), header_secrets)
            if deadline_monotonic is not None and (
                time.monotonic() >= deadline_monotonic
                or (isinstance(exc, TimeoutError) and req_timeout < float(timeout))
            ):
                raise TimeoutError(f"{provider_label} exceeded deadline.") from exc
            last_err = safe_exc
            if attempt < max_attempts:
                wait = float(attempt * 5)
                if deadline_monotonic is not None and (time.monotonic() + wait) >= deadline_monotonic:
                    raise TimeoutError(
                        f"{provider_label} exceeded deadline waiting to retry: {safe_exc}"
                    ) from exc
                print(
                    f"{provider_label} network error (attempt {attempt}/{max_attempts}): {safe_exc}; retrying in {wait}s...",
                    file=sys.stderr,
                )
                time.sleep(wait)
                continue
            raise RuntimeError(last_err) from exc

    raise RuntimeError(last_err or f"{provider_label} request failed.")


def post_json(
    url: str,
    headers: Mapping[str, str],
    payload: Mapping[str, Any],
    *,
    provider_label: str = "API",
    timeout: float = HTTP_TIMEOUT_SECONDS,
    max_response_bytes: int = MAX_API_RESPONSE_BYTES,
    max_attempts: int = 3,
    ssl_context: ssl.SSLContext | None = None,
    deadline_monotonic: float | None = None,
    allow_local_http: bool = False,
) -> dict[str, Any]:
    """POST a JSON payload to an HTTP(S) endpoint without following redirects."""
    return _request_json(
        "POST",
        url,
        headers,
        payload,
        provider_label=provider_label,
        timeout=timeout,
        max_response_bytes=max_response_bytes,
        max_attempts=max_attempts,
        ssl_context=ssl_context,
        deadline_monotonic=deadline_monotonic,
        allow_local_http=allow_local_http,
    )


def get_json(
    url: str,
    headers: Mapping[str, str],
    *,
    provider_label: str = "API",
    timeout: float = 15.0,
    max_response_bytes: int = MAX_API_RESPONSE_BYTES,
    max_attempts: int = 2,
    ssl_context: ssl.SSLContext | None = None,
    deadline_monotonic: float | None = None,
    allow_local_http: bool = False,
) -> dict[str, Any]:
    """GET a JSON object from an HTTP(S) endpoint without following redirects."""
    return _request_json(
        "GET",
        url,
        headers,
        None,
        provider_label=provider_label,
        timeout=timeout,
        max_response_bytes=max_response_bytes,
        max_attempts=max_attempts,
        ssl_context=ssl_context,
        deadline_monotonic=deadline_monotonic,
        allow_local_http=allow_local_http,
    )
