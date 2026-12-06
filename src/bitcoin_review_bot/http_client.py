"""Hardened stdlib HTTPS JSON client with retries and redirects disabled."""

from __future__ import annotations

import http.client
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

HTTP_TIMEOUT_SECONDS: float = 120.0
MAX_API_RESPONSE_BYTES: int = 2 * 1024 * 1024
MAX_RETRY_AFTER_SECONDS: float = 30.0
MIN_RETRY_AFTER_SECONDS: float = 0.05
RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")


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
) -> dict[str, Any]:
    """Send an HTTPS JSON request (GET or POST) without following redirects."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"Refusing empty endpoint URL for {provider_label}.")
    try:
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError(f"Invalid endpoint URL for {provider_label}: {url!r}") from exc

    if parsed.scheme.lower() != "https" or not parsed.netloc or not hostname:
        raise ValueError(f"Refusing non-HTTPS endpoint URL for {provider_label}: {url!r}")

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be a finite number > 0 (got {timeout!r}).")
    if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
        raise ValueError(f"max_response_bytes must be an integer > 0 (got {max_response_bytes!r}).")
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError(f"max_attempts must be an integer >= 1 (got {max_attempts!r}).")

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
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
                    exc.read(500).decode("utf-8", errors="replace")
                    if getattr(exc, "fp", None) is not None
                    else str(exc.reason)
                )
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            last_err = f"HTTP {exc.code}: {body}"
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
            if deadline_monotonic is not None and (
                time.monotonic() >= deadline_monotonic
                or (isinstance(exc, TimeoutError) and req_timeout < float(timeout))
            ):
                raise TimeoutError(f"{provider_label} exceeded deadline.") from exc
            last_err = str(exc)
            if attempt < max_attempts:
                wait = float(attempt * 5)
                if deadline_monotonic is not None and (time.monotonic() + wait) >= deadline_monotonic:
                    raise TimeoutError(
                        f"{provider_label} exceeded deadline waiting to retry: {exc}"
                    ) from exc
                print(
                    f"{provider_label} network error (attempt {attempt}/{max_attempts}): {exc}; retrying in {wait}s...",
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
) -> dict[str, Any]:
    """POST a JSON payload to an HTTPS endpoint without following redirects."""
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
) -> dict[str, Any]:
    """GET a JSON object from an HTTPS endpoint without following redirects."""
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
    )
