"""Redacted metadata-only Discord-compatible webhook notifier for newly discovered crashes."""

from __future__ import annotations

import http.client
import inspect
import json
import logging
import math
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from bitcoin_fuzz_lab.config import ConfigError, FuzzerConfig, validate_webhook_url
from bitcoin_fuzz_lab.crash_vault import CrashRecord
from bitcoin_fuzz_lab.process_guard import redact_secrets

logger = logging.getLogger("bitcoin_fuzz_lab.webhook")

_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_DISCORD_CONTENT_CHARS = 1950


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


class DiscordWebhookNotifier:
    """Metadata-only Discord webhook notifier that fires strictly for new crashes."""

    def __init__(
        self,
        config_or_url: FuzzerConfig | str = "",
        *,
        timeout_s: float = 10.0,
        max_retries: int = 2,
        http_post_fn: Callable[..., Any] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if isinstance(config_or_url, FuzzerConfig) or hasattr(config_or_url, "webhook_url"):
            raw_url = getattr(config_or_url, "webhook_url", "")
            eff_timeout = getattr(config_or_url, "webhook_timeout_s", timeout_s)
        else:
            raw_url = str(config_or_url or "")
            eff_timeout = timeout_s

        self.webhook_url: str = raw_url.strip()
        self.timeout_s: float = max(1.0, float(eff_timeout))
        self.max_retries: int = max(0, int(max_retries))
        self._http_post_fn = http_post_fn
        self._sleep_fn = sleep_fn

    @staticmethod
    def format_crash_alert(record: CrashRecord) -> dict[str, str]:
        """Format a strictly metadata-only alert payload with no trace/repro bytes or secrets."""
        safe_sig = redact_secrets(record.signature or "")[:300]
        safe_ref = redact_secrets(record.ref_label or "")
        lines = [
            f"[bitcoin-fuzz-lab] New crash discovered: `{record.crash_id}`",
            f"- engine: `{record.engine}`",
            f"- target: `{record.target}`",
            f"- target_sha: `{record.target_sha}`",
            f"- ref_label: `{safe_ref}`",
            f"- signature: `{safe_sig}`",
            f"- discovered_at: `{record.discovered_at}`",
            "Inspect full crash artifacts locally in `/data/crashes/` or via the authenticated dashboard.",
        ]
        content = "\n".join(lines)
        if len(content) > _MAX_DISCORD_CONTENT_CHARS:
            content = content[: _MAX_DISCORD_CONTENT_CHARS - 3] + "..."
        return {"content": content}

    @staticmethod
    def format_quota_alert(*, backend: str, reason: str, summary: str = "") -> dict[str, str]:
        """Format a redacted alert when Part 2 LLM credits/quota drop below configured margin."""
        safe_backend = redact_secrets(backend or "unknown")[:80]
        safe_reason = redact_secrets(reason or summary or "credit/quota below margin")[:600]
        lines = [
            f"[bitcoin-fuzz-lab] Part 2 LLM credits/quota below configured margin (`{safe_backend}`)",
            f"- details: {safe_reason}",
        ]
        if summary and summary != reason:
            lines.append(f"- summary: {redact_secrets(summary)[:300]}")
        content = "\n".join(lines)
        if len(content) > _MAX_DISCORD_CONTENT_CHARS:
            content = content[: _MAX_DISCORD_CONTENT_CHARS - 3] + "..."
        return {"content": content}

    def _call_custom_post(
        self, url: str, headers: dict[str, str], body: bytes
    ) -> int:
        if self._http_post_fn is None:
            raise RuntimeError("HTTP post callable is not configured")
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

    def _post_payload(self, payload: dict[str, str]) -> bool:
        """Validate webhook URL and POST JSON payload with retries and secret redaction."""
        if not self.webhook_url:
            return False

        try:
            url = validate_webhook_url(self.webhook_url)
        except ConfigError as exc:
            logger.warning(
                "Invalid webhook URL skipped: %s",
                redact_secrets(str(exc), (self.webhook_url,)),
            )
            return False

        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "bitcoin-fuzz-lab/0.1.0",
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
                    logger.warning("Webhook returned HTTP %d after %d attempts.", status, attempt)
                    return False
                logger.warning("Webhook rejected request with HTTP %d.", status)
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
                    "Webhook HTTP error %d: %s",
                    code,
                    redact_secrets(str(exc.reason), (url,)),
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
                    "Webhook delivery failed: %s",
                    redact_secrets(str(exc), (url,)),
                )
                return False

        return False

    def notify_crash(self, record: CrashRecord, *, is_new: bool) -> bool:
        """Send webhook notification iff is_new is True and webhook_url is configured."""
        if not is_new or not self.webhook_url:
            return False
        return self._post_payload(self.format_crash_alert(record))

    def notify_quota_blocked(self, *, backend: str, reason: str, summary: str = "") -> bool:
        """Send webhook notification when Part 2 LLM credit/quota check fails."""
        if not self.webhook_url:
            return False
        return self._post_payload(
            self.format_quota_alert(backend=backend, reason=reason, summary=summary)
        )
