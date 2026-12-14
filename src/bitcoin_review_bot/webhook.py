"""Redacted Discord-compatible HTTPS webhook notifier for bitcoin-review-bot."""

from __future__ import annotations

import http.client
import inspect
import json
import math
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import ConfigError, WebhookConfig, resolve_webhook_url

_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_DISCORD_CONTENT_CHARS = 1950


def validate_webhook_url(url: str) -> str:
    """Validate an HTTPS-only webhook URL with no userinfo or whitespace/control chars."""
    if not isinstance(url, str) or not url:
        raise ConfigError("webhook.url must be a non-empty string.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ConfigError("webhook.url must not contain whitespace or control characters.")
    cleaned = url
    try:
        parsed = urlsplit(cleaned)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigError("webhook.url is not a valid URL.") from exc

    if parsed.scheme.lower() != "https":
        raise ConfigError("webhook.url must use https://.")
    if (
        not parsed.netloc
        or not hostname
        or parsed.netloc.startswith("-")
        or hostname.startswith("-")
    ):
        raise ConfigError("webhook.url must include a valid host.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError("webhook.url must not embed userinfo credentials.")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError("webhook.url port out of range (1..65535).")
    return cleaned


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
    """Best-effort, secret-redacted Discord webhook notifier for bitcoin-review-bot."""

    def __init__(
        self,
        config_or_url: WebhookConfig | str | None = None,
        *,
        timeout_s: float = 10.0,
        max_retries: int = 2,
        extra_secrets: Sequence[str] = (),
        http_post_fn: Callable[..., Any] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if isinstance(config_or_url, WebhookConfig):
            raw_url = resolve_webhook_url(config_or_url)
            eff_timeout = config_or_url.timeout_s
        elif isinstance(config_or_url, str):
            raw_url = config_or_url.strip()
            eff_timeout = timeout_s
        else:
            raw_url = ""
            eff_timeout = timeout_s

        self.webhook_url: str = raw_url
        self.timeout_s: float = max(1.0, float(eff_timeout))
        self.max_retries: int = max(0, int(max_retries))
        self._extra_secrets: tuple[str, ...] = tuple(
            s for s in (*extra_secrets, raw_url) if isinstance(s, str) and s
        )
        self._http_post_fn = http_post_fn
        self._sleep_fn = sleep_fn

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def _sanitize(self, text: str) -> str:
        return redact_secrets(str(text or ""), self._extra_secrets)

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

    def send_message(self, content: str) -> bool:
        """Send a redacted Discord webhook message. Never raises."""
        if not self.webhook_url:
            return False

        try:
            url = validate_webhook_url(self.webhook_url)
        except ConfigError as exc:
            print(
                f"[webhook] Invalid webhook URL skipped: {self._sanitize(str(exc))}",
                file=sys.stderr,
                flush=True,
            )
            return False

        safe_content = self._sanitize(content).strip()
        if not safe_content:
            return False
        if len(safe_content) > _MAX_DISCORD_CONTENT_CHARS:
            safe_content = safe_content[: _MAX_DISCORD_CONTENT_CHARS - 3] + "..."

        body = json.dumps({"content": safe_content}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "bitcoin-review-bot/0.4.0",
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
                    print(
                        f"[webhook] Webhook returned HTTP {status} after {attempt} attempts.",
                        file=sys.stderr,
                        flush=True,
                    )
                    return False
                print(
                    f"[webhook] Webhook rejected request with HTTP {status}.",
                    file=sys.stderr,
                    flush=True,
                )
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
                print(
                    f"[webhook] Webhook HTTP error {code}: {self._sanitize(str(exc.reason))}",
                    file=sys.stderr,
                    flush=True,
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
                print(
                    f"[webhook] Webhook delivery failed: {self._sanitize(str(exc))}",
                    file=sys.stderr,
                    flush=True,
                )
                return False

        return False

    def notify_pr_detected(
        self,
        *,
        source: str,
        ref_label: str,
        title: str,
        url: str = "",
        mode: str = "",
    ) -> bool:
        """Notify when review-bot picks up a new PR or upstream merge to work on."""
        lines = [
            f"[bitcoin-review-bot] Started work on {source}: `{ref_label}`",
            f"- title: {title[:240]}",
        ]
        if mode:
            lines.append(f"- mode: `{mode}`")
        if url:
            lines.append(f"- url: {url}")
        return self.send_message("\n".join(lines))

    def notify_pr_posted(
        self,
        *,
        pr_url: str,
        title: str,
        pr_number: int | None = None,
        is_draft: bool = False,
        action: str = "opened",
        mode: str = "",
        help_wanted: bool = False,
        degraded: bool = False,
    ) -> bool:
        """Notify when review-bot opens a PR/Draft PR, promotes a Draft PR, or posts a PR review."""
        kind = "Draft PR" if is_draft else "PR"
        num_str = f" #{pr_number}" if pr_number is not None else ""
        flags: list[str] = []
        if help_wanted:
            flags.append("help-wanted")
        if degraded:
            flags.append("degraded")
        flag_str = f" ({', '.join(flags)})" if flags else ""
        lines = [
            f"[bitcoin-review-bot] {action.capitalize()} {kind}{num_str}{flag_str}",
            f"- title: {title[:240]}",
        ]
        if mode:
            lines.append(f"- mode: `{mode}`")
        if pr_url:
            lines.append(f"- url: {pr_url}")
        return self.send_message("\n".join(lines))

    def notify_rolling_issue(
        self,
        *,
        target_repo: str,
        issue_number: int,
        action: str,
        pending_count: int,
        recent_titles: Sequence[str] = (),
    ) -> bool:
        """Notify when the rolling conflict tracking issue is created, updated, or closed."""
        issue_url = f"https://github.com/{target_repo}/issues/{issue_number}"
        lines = [
            f"[bitcoin-review-bot] Rolling conflict issue #{issue_number} {action}",
            f"- pending blocked upstream merges: `{pending_count}`",
            f"- url: {issue_url}",
        ]
        for item in list(recent_titles)[:5]:
            if item.strip():
                lines.append(f"- item: {item.strip()[:180]}")
        return self.send_message("\n".join(lines))

    def notify_quota_blocked(self, *, details: str) -> bool:
        """Notify once per outage when LLM credits/quota drop below configured margin."""
        lines = [
            "[bitcoin-review-bot] LLM credits/quota below configured margin (paused)",
            f"- details: {details[:600]}",
        ]
        return self.send_message("\n".join(lines))
