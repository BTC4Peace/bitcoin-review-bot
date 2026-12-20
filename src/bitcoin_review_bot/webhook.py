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
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import ConfigError, WebhookConfig, resolve_webhook_url
from bitcoin_review_bot.models import PostReviewReport

_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_DISCORD_CONTENT_CHARS = 1950
_MAX_DISCORD_EMBED_DESC_CHARS = 3900
_MAX_DISCORD_EMBEDS_COMBINED_CHARS = 5800
_MAX_DISCORD_EMBED_TITLE_CHARS = 256
_MAX_DISCORD_EMBED_FIELD_NAME_CHARS = 256
_MAX_DISCORD_EMBED_FIELD_VALUE_CHARS = 1024
_MAX_DISCORD_EMBED_FOOTER_CHARS = 2048
_MAX_DISCORD_EMBED_AUTHOR_NAME_CHARS = 256
_MAX_DISCORD_EMBEDS_PER_POST = 10
_MAX_DISCORD_EMBED_FIELDS = 25

POST_REVIEW_VERDICT_COLORS: dict[str, int] = {
    "good": 0x2ECC71,
    "attention": 0xF1C40F,
    "flaw": 0xE74C3C,
}

_SENTENCE_END_RE = re.compile(r"[.!?](?=\s)")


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
        raw_val = None
        if hasattr(headers, "get"):
            raw_val = headers.get("Retry-After")
            if raw_val is None:
                raw_val = headers.get("retry-after")
        raw = str(raw_val or "").strip()
        if _RETRY_AFTER_RE.fullmatch(raw):
            val = float(raw)
            if math.isfinite(val) and val >= 0.0:
                return min(val, 10.0)
    return min(5.0, float(attempt))


def _cap_text(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3].rstrip() + "..."


def _split_text_cleanly(text: str, first_budget: int, next_budget: int) -> list[str]:
    remaining = text.strip()
    if not remaining:
        return []
    first_budget = max(1, first_budget)
    next_budget = max(1, next_budget)
    chunks: list[str] = []

    while remaining:
        budget = first_budget if not chunks else next_budget
        if len(remaining) <= budget:
            chunks.append(remaining)
            break

        window = remaining[: budget + 1]
        min_preferred = max(1, budget // 2)
        split_at = -1

        para_idx = window.rfind("\n\n")
        if para_idx >= min_preferred:
            split_at = para_idx

        if split_at < 0:
            line_idx = window.rfind("\n")
            if line_idx >= min_preferred:
                split_at = line_idx

        if split_at < 0:
            last_sent: re.Match[str] | None = None
            for match in _SENTENCE_END_RE.finditer(window):
                if match.end() <= budget:
                    last_sent = match
            if last_sent is not None and last_sent.end() >= min_preferred:
                split_at = last_sent.end()

        if split_at < 0:
            min_fallback = max(1, budget // 3)
            if para_idx >= min_fallback:
                split_at = para_idx
            else:
                line_idx = window.rfind("\n")
                if line_idx >= min_fallback:
                    split_at = line_idx

        if split_at < 0:
            for idx in range(min(budget, len(window) - 1), 0, -1):
                if window[idx].isspace():
                    split_at = idx
                    break

        if split_at <= 0:
            split_at = budget

        chunk = remaining[:split_at].rstrip()
        if not chunk:
            chunk = remaining[:budget]
            remaining = remaining[budget:].lstrip()
        else:
            remaining = remaining[split_at:].lstrip()
        chunks.append(chunk)

    return chunks


def _embed_char_count(embed: Mapping[str, Any]) -> int:
    total = len(str(embed.get("title") or ""))
    total += len(str(embed.get("description") or ""))
    footer = embed.get("footer")
    if isinstance(footer, Mapping):
        total += len(str(footer.get("text") or ""))
    author = embed.get("author")
    if isinstance(author, Mapping):
        total += len(str(author.get("name") or ""))
    fields = embed.get("fields")
    if isinstance(fields, Sequence) and not isinstance(fields, (str, bytes)):
        for f in fields:
            if isinstance(f, Mapping):
                total += len(str(f.get("name") or "")) + len(str(f.get("value") or ""))
    return total


def _fit_embed_within_budget(embed: dict[str, Any], max_total: int) -> dict[str, Any]:
    if _embed_char_count(embed) <= max_total:
        return embed

    desc = str(embed.get("description") or "")
    overhead = _embed_char_count(embed) - len(desc)
    if overhead <= max_total:
        avail = max_total - overhead
        if avail <= 0:
            embed.pop("description", None)
        else:
            embed["description"] = _cap_text(desc, avail)
        return embed

    embed.pop("description", None)
    footer = embed.get("footer")
    if isinstance(footer, dict) and "text" in footer:
        excess = _embed_char_count(embed) - max_total
        if excess > 0:
            ftext = str(footer["text"])
            keep = max(0, len(ftext) - excess)
            if keep == 0:
                embed.pop("footer", None)
            else:
                footer["text"] = _cap_text(ftext, keep)

    fields = embed.get("fields")
    if isinstance(fields, list):
        while fields and _embed_char_count(embed) > max_total:
            excess = _embed_char_count(embed) - max_total
            longest = max(fields, key=lambda item: len(str(item.get("value") or "")))
            val = str(longest.get("value") or "")
            if len(val) > excess + 3:
                longest["value"] = _cap_text(val, len(val) - excess)
            else:
                fields.pop()
        if not fields:
            embed.pop("fields", None)

    if _embed_char_count(embed) > max_total and "title" in embed:
        excess = _embed_char_count(embed) - max_total
        title = str(embed["title"])
        keep = max(0, len(title) - excess)
        if keep == 0:
            embed.pop("title", None)
        else:
            embed["title"] = _cap_text(title, keep)

    return embed


def _sanitize_embed(raw: Mapping[str, Any], secrets: Sequence[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}

    if "color" in raw and isinstance(raw["color"], int) and not isinstance(raw["color"], bool):
        out["color"] = raw["color"]

    if "title" in raw and raw["title"] is not None:
        title = _cap_text(
            redact_secrets(str(raw["title"]), secrets).strip(),
            _MAX_DISCORD_EMBED_TITLE_CHARS,
        )
        if title:
            out["title"] = title

    if "description" in raw and raw["description"] is not None:
        desc = _cap_text(
            redact_secrets(str(raw["description"]), secrets).strip(),
            _MAX_DISCORD_EMBED_DESC_CHARS,
        )
        if desc:
            out["description"] = desc

    if "url" in raw and raw["url"] is not None:
        url_val = redact_secrets(str(raw["url"]), secrets).strip()
        if url_val:
            out["url"] = url_val

    if "timestamp" in raw and raw["timestamp"] is not None:
        ts_val = redact_secrets(str(raw["timestamp"]), secrets).strip()
        if ts_val:
            out["timestamp"] = ts_val

    author = raw.get("author")
    if isinstance(author, Mapping):
        aname = _cap_text(
            redact_secrets(str(author.get("name") or ""), secrets).strip(),
            _MAX_DISCORD_EMBED_AUTHOR_NAME_CHARS,
        )
        if aname:
            author_obj: dict[str, Any] = {"name": aname}
            if author.get("url") is not None:
                aurl = redact_secrets(str(author["url"]), secrets).strip()
                if aurl:
                    author_obj["url"] = aurl
            out["author"] = author_obj

    footer = raw.get("footer")
    if isinstance(footer, Mapping):
        ftext = _cap_text(
            redact_secrets(str(footer.get("text") or ""), secrets).strip(),
            _MAX_DISCORD_EMBED_FOOTER_CHARS,
        )
        if ftext:
            out["footer"] = {"text": ftext}

    raw_fields = raw.get("fields")
    if isinstance(raw_fields, Sequence) and not isinstance(raw_fields, (str, bytes)):
        clean_fields: list[dict[str, Any]] = []
        for item in raw_fields[:_MAX_DISCORD_EMBED_FIELDS]:
            if not isinstance(item, Mapping):
                continue
            fname = _cap_text(
                redact_secrets(str(item.get("name") or ""), secrets).strip(),
                _MAX_DISCORD_EMBED_FIELD_NAME_CHARS,
            )
            fval = _cap_text(
                redact_secrets(str(item.get("value") or ""), secrets).strip(),
                _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS,
            )
            if not fname and not fval:
                continue
            field_obj: dict[str, Any] = {
                "name": fname or "-",
                "value": fval or "-",
            }
            if "inline" in item and isinstance(item["inline"], bool):
                field_obj["inline"] = item["inline"]
            clean_fields.append(field_obj)
        if clean_fields:
            out["fields"] = clean_fields

    return _fit_embed_within_budget(out, _MAX_DISCORD_EMBEDS_COMBINED_CHARS)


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

    def add_secret(self, secret: str) -> None:
        """Register an additional secret string (e.g. minted App token) for redaction."""
        if isinstance(secret, str) and secret and secret not in self._extra_secrets:
            self._extra_secrets = (*self._extra_secrets, secret)

    def _sanitize(self, text: str) -> str:
        return redact_secrets(str(text or ""), self._extra_secrets)

    def _sanitize_with(self, text: Any, secrets: Sequence[str]) -> str:
        return redact_secrets("" if text is None else str(text), secrets)

    def _merged_secrets(
        self,
        *,
        target_url: str = "",
        extra_secrets: Sequence[str] = (),
    ) -> tuple[str, ...]:
        seen: set[str] = set()
        merged: list[str] = []
        for item in (*self._extra_secrets, *extra_secrets, target_url):
            if isinstance(item, str) and item and item not in seen:
                seen.add(item)
                merged.append(item)
        return tuple(merged)

    def _call_custom_post_raw(
        self, url: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, Any]:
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

        if isinstance(res, tuple) and len(res) >= 2:
            return int(res[0]), res[1]
        if isinstance(res, tuple) and len(res) >= 1:
            return int(res[0]), None
        if isinstance(res, int):
            return res, None
        return 204, None

    def _default_post(self, url: str, headers: dict[str, str], body: bytes) -> int:
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        with opener.open(req, timeout=self.timeout_s) as resp:
            return int(getattr(resp, "status", 204))

    def _post_json(
        self,
        url: str,
        payload: Mapping[str, Any],
        *,
        secrets: Sequence[str],
    ) -> bool:
        try:
            body = json.dumps(payload).encode("utf-8")
        except (TypeError, ValueError) as exc:
            print(
                f"[webhook] Failed to serialize webhook payload: {self._sanitize_with(exc, secrets)}",
                file=sys.stderr,
                flush=True,
            )
            return False

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "bitcoin-review-bot/0.4.0",
        }
        max_attempts = 1 + self.max_retries

        for attempt in range(1, max_attempts + 1):
            try:
                if self._http_post_fn is not None:
                    status, resp_headers = self._call_custom_post_raw(url, headers, body)
                else:
                    status = self._default_post(url, headers, body)
                    resp_headers = None

                if 200 <= status < 300:
                    return True
                if status in _RETRYABLE_STATUS_CODES or status >= 500:
                    if attempt < max_attempts:
                        self._sleep_fn(_retry_delay(resp_headers, status, attempt))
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
                    f"[webhook] Webhook HTTP error {code}: {self._sanitize_with(exc.reason, secrets)}",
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
                    f"[webhook] Webhook delivery failed: {self._sanitize_with(exc, secrets)}",
                    file=sys.stderr,
                    flush=True,
                )
                return False
            except Exception as exc:
                print(
                    f"[webhook] Unexpected webhook error: {self._sanitize_with(exc, secrets)}",
                    file=sys.stderr,
                    flush=True,
                )
                return False

        return False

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

        return self._post_json(
            url,
            {"content": safe_content, "allowed_mentions": {"parse": []}},
            secrets=self._extra_secrets,
        )

    def send_embeds(
        self,
        embeds: Sequence[Mapping[str, Any]],
        *,
        content: str = "",
        webhook_url_override: str = "",
        extra_secrets: Sequence[str] = (),
    ) -> bool:
        """Send redacted Discord embed payload(s), batching across POSTs as needed. Never raises."""
        try:
            target_url = (webhook_url_override or "").strip() or self.webhook_url
            if not target_url:
                return False

            secrets = self._merged_secrets(target_url=target_url, extra_secrets=extra_secrets)

            try:
                url = validate_webhook_url(target_url)
            except ConfigError as exc:
                print(
                    f"[webhook] Invalid webhook URL skipped: {self._sanitize_with(exc, secrets)}",
                    file=sys.stderr,
                    flush=True,
                )
                return False

            safe_content = self._sanitize_with(content, secrets).strip()
            if len(safe_content) > _MAX_DISCORD_CONTENT_CHARS:
                safe_content = _cap_text(safe_content, _MAX_DISCORD_CONTENT_CHARS)

            sanitized_embeds: list[dict[str, Any]] = []
            for raw_embed in embeds:
                if not isinstance(raw_embed, Mapping):
                    continue
                cleaned = _sanitize_embed(raw_embed, secrets)
                if cleaned:
                    sanitized_embeds.append(cleaned)

            if not sanitized_embeds and not safe_content:
                return False

            if not sanitized_embeds:
                return self._post_json(
                    url,
                    {"content": safe_content, "allowed_mentions": {"parse": []}},
                    secrets=secrets,
                )

            batches: list[list[dict[str, Any]]] = []
            current_batch: list[dict[str, Any]] = []
            current_chars = 0
            for embed in sanitized_embeds:
                embed_chars = _embed_char_count(embed)
                if current_batch and (
                    len(current_batch) >= _MAX_DISCORD_EMBEDS_PER_POST
                    or current_chars + embed_chars > _MAX_DISCORD_EMBEDS_COMBINED_CHARS
                ):
                    batches.append(current_batch)
                    current_batch = []
                    current_chars = 0
                current_batch.append(embed)
                current_chars += embed_chars
            if current_batch:
                batches.append(current_batch)

            all_ok = True
            for idx, batch in enumerate(batches):
                payload: dict[str, Any] = {"embeds": batch, "allowed_mentions": {"parse": []}}
                if idx == 0 and safe_content:
                    payload["content"] = safe_content
                if not self._post_json(url, payload, secrets=secrets):
                    all_ok = False
            return all_ok
        except Exception as exc:
            secrets = self._merged_secrets(
                target_url=(webhook_url_override or "").strip() or self.webhook_url,
                extra_secrets=extra_secrets,
            )
            print(
                f"[webhook] Unexpected send_embeds error: {self._sanitize_with(exc, secrets)}",
                file=sys.stderr,
                flush=True,
            )
            return False

    def notify_post_review_report(
        self,
        report: PostReviewReport,
        *,
        pr_url: str = "",
        pr_number: int | None = None,
        title: str = "",
        action: str = "",
        triage: str = "",
        dynamic_summary: str = "",
        tokens_summary: str = "",
        worker_health: str = "",
        webhook_url_override: str = "",
        extra_secrets: Sequence[str] = (),
    ) -> bool:
        """Format and send a PostReviewReport as one or more redacted Discord Embeds. Never raises."""
        try:
            target_url = (webhook_url_override or "").strip() or self.webhook_url
            if not target_url:
                return False

            secrets = self._merged_secrets(target_url=target_url, extra_secrets=extra_secrets)

            verdict = str(report.verdict or "attention").strip().lower()
            color = POST_REVIEW_VERDICT_COLORS.get(
                verdict, POST_REVIEW_VERDICT_COLORS["attention"]
            )
            verdict_label = verdict.upper()

            safe_pr_url = self._sanitize_with(pr_url, secrets).strip()
            safe_pr_title = self._sanitize_with(title, secrets).strip()
            safe_action = self._sanitize_with(action, secrets).strip()
            safe_triage = self._sanitize_with(triage, secrets).strip()
            safe_dynamic = self._sanitize_with(dynamic_summary, secrets).strip()
            safe_tokens = self._sanitize_with(tokens_summary, secrets).strip()
            safe_worker_health = self._sanitize_with(worker_health, secrets).strip()
            safe_summary = self._sanitize_with(report.summary_markdown, secrets).strip()
            safe_error = self._sanitize_with(report.error, secrets).strip()
            safe_backend = self._sanitize_with(report.backend_name, secrets).strip()
            safe_model = self._sanitize_with(report.model, secrets).strip()

            if not safe_summary:
                if report.hygiene_findings:
                    safe_findings = [
                        f"- {self._sanitize_with(item, secrets).strip()}"
                        for item in report.hygiene_findings
                        if str(item or "").strip()
                    ]
                    safe_summary = "\n".join(safe_findings)
                if not safe_summary and safe_error:
                    safe_summary = f"Post-review audit fallback: {safe_error}"
                if not safe_summary:
                    safe_summary = "No post-review summary produced."

            title_parts = [f"[Post-Review: {verdict_label}]"]
            if pr_number is not None:
                title_parts.append(f"PR #{pr_number}")
            if safe_action:
                title_parts.append(f"({safe_action})")
            header_prefix = " ".join(title_parts)
            raw_title = f"{header_prefix} — {safe_pr_title}" if safe_pr_title else header_prefix
            embed_title = _cap_text(raw_title, _MAX_DISCORD_EMBED_TITLE_CHARS)

            fields: list[dict[str, Any]] = []
            for fname, fval in (
                ("Triage", safe_triage),
                ("Dynamic", safe_dynamic),
                ("Tokens", safe_tokens),
                ("Worker Health", safe_worker_health),
            ):
                if fval:
                    fields.append(
                        {
                            "name": fname,
                            "value": _cap_text(fval, _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS),
                            "inline": True,
                        }
                    )

            footer_parts: list[str] = []
            if safe_backend and safe_model:
                footer_parts.append(f"{safe_backend} ({safe_model})")
            elif safe_backend:
                footer_parts.append(safe_backend)
            elif safe_model:
                footer_parts.append(safe_model)
            else:
                footer_parts.append("deterministic")
            if not report.ok:
                footer_parts.append("fallback")
            if report.rounds_used > 0:
                footer_parts.append(f"{report.rounds_used} rounds")
            if report.elapsed_s > 0:
                footer_parts.append(f"{report.elapsed_s:.1f}s")
            if report.usage.total > 0:
                footer_parts.append(f"{report.usage.total:,} tok")
            footer_text = _cap_text(" | ".join(footer_parts), _MAX_DISCORD_EMBED_FOOTER_CHARS)

            overhead = (
                len(embed_title)
                + sum(len(f["name"]) + len(f["value"]) for f in fields)
                + len(footer_text)
            )
            max_overhead = _MAX_DISCORD_EMBEDS_COMBINED_CHARS - 256
            if overhead > max_overhead:
                excess = overhead - max_overhead
                if footer_text and len(footer_text) > 128:
                    cut = min(excess, len(footer_text) - 128)
                    footer_text = _cap_text(footer_text, len(footer_text) - cut)
                    excess -= cut
                while excess > 0 and fields:
                    longest = max(fields, key=lambda item: len(item["value"]))
                    val = longest["value"]
                    if len(val) > 64:
                        cut = min(excess, len(val) - 64)
                        longest["value"] = _cap_text(val, len(val) - cut)
                        excess -= cut
                    else:
                        fields.pop()
                        excess = (
                            len(embed_title)
                            + sum(len(f["name"]) + len(f["value"]) for f in fields)
                            + len(footer_text)
                            - max_overhead
                        )
                if excess > 0 and footer_text:
                    keep = max(0, len(footer_text) - excess)
                    footer_text = _cap_text(footer_text, keep) if keep > 0 else ""
                overhead = (
                    len(embed_title)
                    + sum(len(f["name"]) + len(f["value"]) for f in fields)
                    + len(footer_text)
                )

            first_budget = min(
                _MAX_DISCORD_EMBED_DESC_CHARS,
                max(256, _MAX_DISCORD_EMBEDS_COMBINED_CHARS - overhead),
            )
            chunks = _split_text_cleanly(
                safe_summary,
                first_budget,
                _MAX_DISCORD_EMBED_DESC_CHARS,
            )
            if not chunks:
                chunks = ["No post-review summary produced."]

            valid_url = (
                safe_pr_url
                if safe_pr_url.startswith(("https://", "http://"))
                and "[REDACTED]" not in safe_pr_url
                else ""
            )

            primary_embed: dict[str, Any] = {
                "title": embed_title,
                "description": chunks[0],
                "color": color,
            }
            if valid_url:
                primary_embed["url"] = valid_url
            if fields:
                primary_embed["fields"] = fields
            if footer_text:
                primary_embed["footer"] = {"text": footer_text}

            embeds: list[dict[str, Any]] = [primary_embed]
            total_parts = len(chunks)
            if total_parts > 1:
                follow_prefix = f"[Post-Review: {verdict_label}]"
                if pr_number is not None:
                    follow_prefix += f" PR #{pr_number}"
                for idx, chunk in enumerate(chunks[1:], start=2):
                    follow_title = _cap_text(
                        f"{follow_prefix} ... (continued {idx}/{total_parts})",
                        _MAX_DISCORD_EMBED_TITLE_CHARS,
                    )
                    follow_embed: dict[str, Any] = {
                        "title": follow_title,
                        "description": chunk,
                        "color": color,
                    }
                    if valid_url:
                        follow_embed["url"] = valid_url
                    embeds.append(follow_embed)

            return self.send_embeds(
                embeds,
                webhook_url_override=webhook_url_override,
                extra_secrets=extra_secrets,
            )
        except Exception as exc:
            secrets = self._merged_secrets(
                target_url=(webhook_url_override or "").strip() or self.webhook_url,
                extra_secrets=extra_secrets,
            )
            print(
                f"[webhook] Unexpected notify_post_review_report error: {self._sanitize_with(exc, secrets)}",
                file=sys.stderr,
                flush=True,
            )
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

    def notify_security_hold(
        self,
        *,
        hold_id: str,
        ref_label: str,
        title: str,
        outcome: str,
        reason: str,
        private_repro_path: str,
        pr_number: int | None = None,
        repro_summary: str = "",
        webhook_url_override: str = "",
        extra_secrets: Sequence[str] = (),
    ) -> bool:
        """Send a high-priority Discord embed alerting on a responsible-disclosure hold. Never raises."""
        try:
            target_url = (webhook_url_override or "").strip() or self.webhook_url
            if not target_url:
                return False

            secrets = self._merged_secrets(target_url=target_url, extra_secrets=extra_secrets)

            safe_hold_id = self._sanitize_with(hold_id, secrets).strip()
            safe_ref = self._sanitize_with(ref_label, secrets).strip()
            safe_title = self._sanitize_with(title, secrets).strip()
            safe_outcome = self._sanitize_with(outcome, secrets).strip() or "UNKNOWN"
            safe_reason = (
                self._sanitize_with(reason, secrets).strip()
                or "Security-sensitive reproduced finding"
            )
            safe_bundle_path = self._sanitize_with(private_repro_path, secrets).strip()
            safe_repro_summary = self._sanitize_with(repro_summary, secrets).strip()

            ref_parts: list[str] = []
            if safe_ref:
                ref_parts.append(f"`{safe_ref}`")
            if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0:
                pr_tag = f"PR #{pr_number}"
                if pr_tag not in safe_ref:
                    ref_parts.append(pr_tag)
            if safe_title:
                ref_parts.append(safe_title)
            ref_value = " — ".join(ref_parts) if ref_parts else (safe_hold_id or "-")

            cmd_lines = [
                f"`docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-publish-held {safe_hold_id}`",
                f"`docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-publish-held {safe_hold_id} --include-repro`",
            ]
            if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0:
                cmd_lines.append(
                    f"`docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-rereview {pr_number} --allow-security-publish`"
                )

            fields: list[dict[str, Any]] = [
                {
                    "name": "Reference",
                    "value": _cap_text(ref_value, _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS),
                    "inline": False,
                },
                {
                    "name": "Calibration",
                    "value": _cap_text(f"`{safe_outcome}`", _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS),
                    "inline": True,
                },
                {
                    "name": "Private Bundle",
                    "value": _cap_text(
                        f"`{safe_bundle_path or '-'}` (Hold ID: `{safe_hold_id}`)",
                        _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS,
                    ),
                    "inline": False,
                },
                {
                    "name": "Security Reason",
                    "value": _cap_text(safe_reason, _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS),
                    "inline": False,
                },
            ]
            if safe_repro_summary:
                fields.append(
                    {
                        "name": "Repro Summary",
                        "value": _cap_text(safe_repro_summary, _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS),
                        "inline": False,
                    }
                )
            fields.append(
                {
                    "name": "Publish Anyway (Operator Override)",
                    "value": _cap_text("\n".join(cmd_lines), _MAX_DISCORD_EMBED_FIELD_VALUE_CHARS),
                    "inline": False,
                }
            )

            embed: dict[str, Any] = {
                "title": "[SECURITY HOLD] PR / Commit Held From Public GitHub",
                "description": _cap_text(
                    "Public GitHub push/PR/comment suppressed pending operator review.",
                    _MAX_DISCORD_EMBED_DESC_CHARS,
                ),
                "color": 0xE74C3C,
                "fields": fields,
                "footer": {"text": f"Hold ID: {safe_hold_id}"},
            }

            return self.send_embeds(
                [embed],
                webhook_url_override=webhook_url_override,
                extra_secrets=extra_secrets,
            )
        except Exception as exc:
            secrets = self._merged_secrets(
                target_url=(webhook_url_override or "").strip() or self.webhook_url,
                extra_secrets=extra_secrets,
            )
            print(
                f"[webhook] Unexpected notify_security_hold error: {self._sanitize_with(exc, secrets)}",
                file=sys.stderr,
                flush=True,
            )
            return False


WebhookNotifier = DiscordWebhookNotifier
