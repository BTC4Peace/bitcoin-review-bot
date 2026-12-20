"""Redacted Discord-compatible HTTPS webhook notifier for bitcoin-audit-worker infra errors."""

from __future__ import annotations

import http.client
import inspect
import ipaddress
import json
import logging
import math
import queue
import re
import socket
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
_MAX_RECENT_ALERTS = 1024
_DEFAULT_DISPATCH_QUEUE_MAXSIZE = 64
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[^\s\"']+")
_URL_CRED_RE = re.compile(r"(?i)(https?://)([^@\s/]+)@")
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[^\s\"'`]+"
)
_FORBIDDEN_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


def _is_global_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_reserved
        and not ip_obj.is_multicast
        and not ip_obj.is_unspecified
    )


def _validate_resolved_ips(hostname: str, port: int) -> None:
    """Resolve hostname via DNS and verify every returned IP address is globally routable."""
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"webhook host {hostname!r} could not be resolved: {exc}") from exc
    if not addr_infos:
        raise ValueError(f"webhook host {hostname!r} resolved to no addresses.")
    for info in addr_infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]) if sockaddr else ""
        # Strip IPv6 scope ID if present (e.g., fe80::1%eth0)
        if "%" in raw_ip:
            raw_ip = raw_ip.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"webhook host resolved to unparseable IP {raw_ip!r}") from exc
        if not _is_global_ip(ip_obj):
            raise ValueError(f"webhook host {hostname!r} resolved to non-global IP {ip_obj}")


def validate_webhook_url(
    url: str,
    *,
    allow_localhost: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Validate an HTTPS-only webhook URL against injection and SSRF rules."""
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

    host_norm = hostname.rstrip(".").lower()
    try:
        ip_obj = ipaddress.ip_address(host_norm)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not _is_global_ip(ip_obj):
            if not (allow_localhost and ip_obj.is_loopback):
                raise ValueError("webhook_url must not target private, loopback, or non-global IPs.")
    else:
        if host_norm == "localhost":
            if not allow_localhost:
                raise ValueError("webhook_url must not target localhost.")
        elif host_norm.endswith(_FORBIDDEN_HOST_SUFFIXES) or "." not in host_norm:
            raise ValueError("webhook_url must not target internal hostnames.")
        elif resolve_dns:
            _validate_resolved_ips(host_norm, port or 443)

    return cleaned


def _redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    out = str(text or "")
    for secret in extra_secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    out = _DISCORD_WEBHOOK_RE.sub("[REDACTED_WEBHOOK]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]@", out)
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
        secrets_provider: Callable[[], Sequence[str]] | None = None,
        http_post_fn: Callable[..., Any] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        async_dispatch: bool | None = None,
        queue_maxsize: int = _DEFAULT_DISPATCH_QUEUE_MAXSIZE,
    ) -> None:
        self.webhook_url: str = str(webhook_url or "").strip()
        self.timeout_s: float = max(1.0, float(timeout_s))
        self.max_retries: int = max(0, int(max_retries))
        self.dedup_window_s: float = max(0.0, float(dedup_window_s))
        self._extra_secrets: tuple[str, ...] = tuple(
            s for s in (*extra_secrets, self.webhook_url) if isinstance(s, str) and s
        )
        self._secrets_provider = secrets_provider
        self._http_post_fn = http_post_fn
        self._sleep_fn = sleep_fn
        self._monotonic_fn = monotonic_fn
        self._dedup_lock = threading.Lock()
        self._recent_alerts: dict[tuple[str, str], float] = {}

        # Async background delivery prevents HTTP handlers from stalling on retries/timeouts.
        # Defaults to async in production (http_post_fn is None), sync when tests inject http_post_fn.
        self._async_dispatch = (
            bool(async_dispatch) if async_dispatch is not None else (http_post_fn is None)
        )
        self._queue: queue.Queue[tuple[str, dict[str, str], bytes, tuple[str, ...]] | None] | None = None
        self._worker_lock = threading.Lock()
        self._worker_thread: threading.Thread | None = None
        self._closed = False
        if self._async_dispatch:
            self._queue = queue.Queue(maxsize=max(1, int(queue_maxsize)))

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def _collect_secrets(self, extra: Sequence[str] = ()) -> tuple[str, ...]:
        dynamic: Sequence[str] = ()
        if self._secrets_provider is not None:
            try:
                dynamic = tuple(s for s in self._secrets_provider() if isinstance(s, str) and s)
            except Exception:
                dynamic = ()
        return (*self._extra_secrets, *dynamic, *(s for s in extra if isinstance(s, str) and s))

    def _sanitize(self, text: str, extra: Sequence[str] = ()) -> str:
        return _redact_text(text, self._collect_secrets(extra))

    def _ensure_worker_started(self) -> None:
        if not self._async_dispatch or self._queue is None:
            return
        with self._worker_lock:
            if self._closed:
                return
            if self._worker_thread is None or not self._worker_thread.is_alive():
                self._worker_thread = threading.Thread(
                    target=self._dispatch_loop,
                    name="webhook-dispatcher",
                    daemon=True,
                )
                self._worker_thread.start()

    def _dispatch_loop(self) -> None:
        q = self._queue
        if q is None:
            return
        while True:
            item = q.get()
            try:
                if item is None:
                    return
                url, headers, body, extra_secrets = item
                self._deliver(url, headers, body, extra_secrets)
            except Exception as exc:
                logger.debug("Webhook background dispatch error: %s", self._sanitize(str(exc)))
            finally:
                q.task_done()

    def flush(self, timeout_s: float = 5.0) -> None:
        """Wait briefly for queued background webhook deliveries to drain."""
        q = self._queue
        if q is None:
            return
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        while q.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.02)

    def shutdown(self, timeout_s: float = 2.0) -> None:
        """Stop the background webhook dispatcher cleanly."""
        q = self._queue
        with self._worker_lock:
            self._closed = True
            th = self._worker_thread
            self._worker_thread = None
        if q is not None and th is not None and th.is_alive():
            try:
                q.put_nowait(None)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.task_done()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
            th.join(timeout=max(0.1, float(timeout_s)))

    def _call_custom_post(
        self, url: str, headers: dict[str, str], body: bytes
    ) -> int:
        if self._http_post_fn is None:
            raise RuntimeError("HTTP post callable is not configured")
        sig: inspect.Signature | None = None
        try:
            sig = inspect.signature(self._http_post_fn)
        except (ValueError, TypeError):
            sig = None

        if sig is None:
            res = self._http_post_fn(url, body, headers=headers, timeout=self.timeout_s)
        else:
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

        if isinstance(res, tuple) and len(res) >= 1:
            return int(res[0])
        if isinstance(res, int):
            return res
        return 204

    def _default_post(self, url: str, headers: dict[str, str], body: bytes) -> int:
        # Re-validate with DNS resolution right before dialing to block DNS-rebinding/internal IPs.
        validate_webhook_url(url, allow_localhost=False, resolve_dns=True)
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
            if len(self._recent_alerts) >= _MAX_RECENT_ALERTS:
                # Evict oldest entries to enforce hard cap even under unique-key flood
                excess = len(self._recent_alerts) - _MAX_RECENT_ALERTS + 1
                oldest_keys = sorted(self._recent_alerts, key=lambda k: self._recent_alerts[k])[:excess]
                for k in oldest_keys:
                    self._recent_alerts.pop(k, None)
            self._recent_alerts[dedup_tuple] = now
            return False

    def _deliver(
        self,
        url: str,
        headers: dict[str, str],
        body: bytes,
        extra_secrets: Sequence[str],
    ) -> bool:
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
            url = validate_webhook_url(
                self.webhook_url,
                allow_localhost=(self._http_post_fn is not None),
                resolve_dns=False,
            )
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

        payload = {
            "content": content,
            "allowed_mentions": {"parse": []},
        }
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "bitcoin-audit-worker/0.3.0",
        }

        if self._async_dispatch and self._queue is not None:
            if self._closed:
                return False
            self._ensure_worker_started()
            try:
                self._queue.put_nowait((url, headers, body, tuple(extra_secrets)))
                return True
            except queue.Full:
                logger.warning("Worker webhook dispatch queue full; dropping alert (%s).", category)
                return False

        return self._deliver(url, headers, body, extra_secrets)
