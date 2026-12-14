"""Redacted Discord-compatible HTTPS webhook notifier for bitcoin-audit-worker infra errors."""

from __future__ import annotations

import http.client
import inspect
import json
import logging
import math
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger("bitcoin_audit_worker.webhook")

_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_DISCORD_CONTENT_CHARS = 1950
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[^\s\"']+")
_URL_CRED_RE = re.compile(r"(https?://)([^:@\s/]+):([^@\s/]+)@")
_DISCORD_WEBHOOK_RE = re.compile(
    r"https://(?:discord(?:app)?\.com)/api/webhooks/\d+/[^\s\"'`]+"
)


def validate_webhook_url(url: str) -> str:
    """Validate an HTTPS-only webhook URL with no userinfo or whitespace/control chars."""
    if not isinstance(url, str) or not url:
        raise ValueError("webhook_url must be a non-empty string.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("webhook_url must not contain whitespace or control characters.")
    cleaned = url
    try:
        parsed = urlsplit(cleaned)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("webhook_url is not a valid URL.") from exc

    if parsed.scheme.lower() != "https":
        raise ValueError("webhook_url must use https://.")
    if (
        not parsed.netloc
        or not hostname
        or parsed.netloc.startswith("-")
        or hostname.startswith("-")
    ):
        raise ValueError("webhook_url must include a valid host.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("webhook_url must not embed userinfo credentials.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("webhook_url port out of range (1..65535).")
    return cleaned


def _redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    out = str(text or "")
    for secret in extra_secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    out = _DISCORD_WEBHOOK_RE.sub("[REDACTED_WEBHOOK]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]:[REDACTED]@", out)
    return out


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so webhook URLs and requests cannot be redirected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect refused ({msg})",
            headers,
            fp,
        )


def _retry_delay(headers: Any, status_code: int, attempt: int) -> float:
    if status_code == 429 and headers is not None:
        raw = str(headers.get("Retry-After") or "").strip()
        if _RETRY_AFTER_RE.fullmatch(raw):
            val = float(raw)
            if math.isfinite(val) and val >= 0.0:
                return min(val, 10.0)
    return min(5.0, float(attempt))


class WorkerWebhookNotifier:
    """Best-effort, deduplicated Discord webhook notifier for audit-worker infra errors."""

    def __init__(
        self,
        webhook_url: str = "",
        *,
        timeout_s: float = 10.0,
        max_retries: int = 2,
        dedup_window_s: float = 300.0,
        extra_secrets: Sequence[str] = (),
        http_post_fn: Callable[..., Any] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.webhook_url: str = str(webhook_url or "").strip()
        self.timeout_s: float = max(1.0, float(timeout_s))
        self.max_retries: int = max(0, int(max_retries))
        self.dedup_window_s: float = max(0.0, float(dedup_window_s))
        self._extra_secrets: tuple[str, ...] = tuple(
            s for s in (*extra_secrets, self.webhook_url) if isinstance(s, str) and s
        )
        self._http_post_fn = http_post_fn
        self._sleep_fn = sleep_fn
        self._monotonic_fn = monotonic_fn
        self._dedup_lock = threading.Lock()
        self._recent_alerts: dict[tuple[str, str], float] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def _sanitize(self, text: str, extra: Sequence[str] = ()) -> str:
        secrets = (*self._extra_secrets, *(s for s in extra if s))
        return _redact_text(text, secrets)

    def _call_custom_post(
        self, url: str, headers: dict[str, str], body: bytes
    ) -> int:
        assert self._http_post_fn is not None
        try:
            sig = inspect.signature(self._http_post_fn)
            params = sig.parameters
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            positional = [
                p
                for p in params.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_var_pos = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
            )
            if has_var_kw or ("headers" in params and "timeout" in params):
                res = self._http_post_fn(
                    url, body, headers=headers, timeout=self.timeout_s
                )
            elif has_var_pos or len(positional) >= 4:
                res = self._http_post_fn(url, body, headers, self.timeout_s)
            elif len(positional) == 3:
                res = self._http_post_fn(url, body, headers)
            elif len(positional) == 2:
                res = self._http_post_fn(url, body)
            else:
                res = self._http_post_fn(url)
        except (ValueError, TypeError):
            res = self._http_post_fn(url, body, headers=headers, timeout=self.timeout_s)

        if isinstance(res, tuple) and len(res) >= 1:
            return int(res[0])
        if isinstance(res, int):
            return res
        return 204

    def _default_post(self, url: str, headers: dict[str, str], body: bytes) -> int:
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        with opener.open(req, timeout=self.timeout_s) as resp:
            return int(getattr(resp, "status", 204))

    def _should_suppress_duplicate(self, category: str, key: str) -> bool:
        if self.dedup_window_s <= 0.0:
            return False
        now = self._monotonic_fn()
        dedup_tuple = (category, key)
        with self._dedup_lock:
            # Prune stale entries so map stays bounded
            stale = [
                k
                for k, ts in self._recent_alerts.items()
                if (now - ts) >= self.dedup_window_s
            ]
            for k in stale:
                self._recent_alerts.pop(k, None)
            prev = self._recent_alerts.get(dedup_tuple)
            if prev is not None and (now - prev) < self.dedup_window_s:
                return True
            self._recent_alerts[dedup_tuple] = now
            return False

    def notify_error(
        self,
        *,
        category: str,
        summary: str,
        details: str = "",
        dedup_key: str = "",
        extra_secrets: Sequence[str] = (),
    ) -> bool:
        """Send an audit-worker infrastructure error notification. Never raises."""
        if not self.webhook_url:
            return False

        try:
            url = validate_webhook_url(self.webhook_url)
        except ValueError as exc:
            logger.warning(
                "Invalid audit-worker webhook URL skipped: %s",
                self._sanitize(str(exc), extra_secrets),
            )
            return False

        eff_key = dedup_key or summary[:120]
        if self._should_suppress_duplicate(category, eff_key):
            return False

        safe_summary = self._sanitize(summary, extra_secrets)[:300]
        safe_details = self._sanitize(details, extra_secrets)[:900]
        lines = [
            f"[bitcoin-audit-worker] Error (`{category}`): {safe_summary}",
        ]
        if safe_details:
            lines.append(f"- details: `{safe_details}`")
        content = "\n".join(lines)
        if len(content) > _MAX_DISCORD_CONTENT_CHARS:
            content = content[: _MAX_DISCORD_CONTENT_CHARS - 3] + "..."

        body = json.dumps({"content": content}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "bitcoin-audit-worker/0.3.0",
        }
        max_attempts = 1 + self.max_retries

        for attempt in range(1, max_attempts + 1):
            try:
                if self._http_post_fn is not None:
                    status = self._call_custom_post(url, headers, body)
                else:
                    status = self._default_post(url, headers, body)

                if 200 <= status < 300:
                    return True
                if status in _RETRYABLE_STATUS_CODES or status >= 500:
                    if attempt < max_attempts:
                        self._sleep_fn(_retry_delay(None, status, attempt))
                        continue
                    logger.warning(
                        "Worker webhook returned HTTP %d after %d attempts.",
                        status,
                        attempt,
                    )
                    return False
                logger.warning("Worker webhook rejected request with HTTP %d.", status)
                return False
            except urllib.error.HTTPError as exc:
                code = int(exc.code)
                hdrs = exc.headers
                try:
                    exc.close()
                except Exception:
                    pass
                if (code == 429 or 500 <= code < 600) and attempt < max_attempts:
                    self._sleep_fn(_retry_delay(hdrs, code, attempt))
                    continue
                logger.warning(
                    "Worker webhook HTTP error %d: %s",
                    code,
                    self._sanitize(str(exc.reason), extra_secrets),
                )
                return False
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
                ValueError,
                RuntimeError,
            ) as exc:
                if attempt < max_attempts:
                    self._sleep_fn(min(5.0, float(attempt)))
                    continue
                logger.warning(
                    "Worker webhook delivery failed: %s",
                    self._sanitize(str(exc), extra_secrets),
                )
                return False

        return False
