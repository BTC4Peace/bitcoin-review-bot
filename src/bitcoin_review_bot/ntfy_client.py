"""Outbound ntfy SSE subscriber with strict URL validation, backoff, and zero payload trust."""

from __future__ import annotations

import codecs
import http.client
import os
import random
import selectors
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import ConfigError, NtfyConfig, resolve_ntfy_topic, resolve_secret
from bitcoin_review_bot.http_client import _NoRedirectHandler

MAX_SSE_LINE_BYTES: int = 64 * 1024
MAX_SSE_EVENT_BYTES: int = 256 * 1024
_USER_AGENT: str = "bitcoin-review-bot/0.1"


class NtfyConfigError(ValueError):
    """Raised when ntfy URL or topic validation fails."""


@dataclass(frozen=True, slots=True)
class SseEvent:
    """Single parsed Server-Sent Event frame."""

    event: str
    data: str
    event_id: str = ""


def _has_ctrl_or_ws(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text)


def validate_ntfy_url(url: str, *, require_https: bool = False) -> str:
    """Validate and normalize an ntfy server base URL."""
    if not isinstance(url, str) or not url.strip():
        raise NtfyConfigError("ntfy URL must be a non-empty string.")
    if _has_ctrl_or_ws(url):
        raise NtfyConfigError(f"ntfy URL must not contain whitespace or control characters: {url!r}")
    raw = url
    try:
        parsed = urllib.parse.urlsplit(raw)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise NtfyConfigError(f"Invalid ntfy URL {raw!r}: {exc}") from exc

    allowed = ("https",) if require_https else ("http", "https")
    scheme = parsed.scheme.lower()
    if scheme not in allowed or not parsed.netloc or not hostname:
        raise NtfyConfigError(f"ntfy URL must use {'/'.join(allowed)} with a valid host: {raw!r}")
    if port is not None and not (1 <= port <= 65535):
        raise NtfyConfigError(f"ntfy URL port out of range (1..65535): {raw!r}")
    if "?" in raw or "#" in raw or parsed.query or parsed.fragment:
        raise NtfyConfigError(f"ntfy URL must not contain query parameters or fragments: {raw!r}")
    if parsed.username is not None or parsed.password is not None:
        raise NtfyConfigError(f"ntfy URL must not embed userinfo credentials: {raw!r}")

    return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def validate_ntfy_topic(topic: str) -> str:
    """Validate that an ntfy topic is a safe single URL path segment."""
    if not isinstance(topic, str) or not topic.strip():
        raise NtfyConfigError("ntfy topic must be a non-empty string.")
    if (
        _has_ctrl_or_ws(topic)
        or any(ch in topic for ch in ("/", "\\", "?", "#"))
        or topic in (".", "..")
    ):
        raise NtfyConfigError(f"Invalid ntfy topic {topic!r}: must be a single path segment.")
    return topic


def build_sse_url(url: str, topic: str, *, require_https: bool = False) -> str:
    """Build `<base_url>/<topic>/sse?since=none` after strict validation."""
    clean_base = validate_ntfy_url(url, require_https=require_https)
    clean_topic = validate_ntfy_topic(topic)
    quoted_topic = urllib.parse.quote(clean_topic, safe="")
    return f"{clean_base}/{quoted_topic}/sse?since=none"


class SseParser:
    """Incremental line-oriented WHATWG Server-Sent Events parser."""

    MAX_LINE_BYTES: int = MAX_SSE_LINE_BYTES
    MAX_EVENT_BYTES: int = MAX_SSE_EVENT_BYTES

    def __init__(
        self,
        *,
        max_line_bytes: int = MAX_SSE_LINE_BYTES,
        max_event_bytes: int = MAX_SSE_EVENT_BYTES,
    ) -> None:
        if max_line_bytes <= 0:
            raise ValueError("max_line_bytes must be > 0.")
        if max_event_bytes <= 0:
            raise ValueError("max_event_bytes must be > 0.")
        self._max_line_bytes = max_line_bytes
        self._max_event_bytes = max_event_bytes
        self._first_line = True
        self._event_type = ""
        self._data_lines: list[str] = []
        self._event_bytes = 0
        self._last_id = ""
        self._chunk_buf = ""
        self._pending_cr = False
        self._pending_cr_line_bytes = 0

    def _reset_state(self) -> None:
        self._event_type = ""
        self._data_lines.clear()
        self._event_bytes = 0
        self._chunk_buf = ""
        self._pending_cr = False
        self._pending_cr_line_bytes = 0

    def _check_line_bytes(self, text: str) -> int:
        line_bytes = len(text.encode("utf-8"))
        if line_bytes > self._max_line_bytes:
            self._reset_state()
            raise RuntimeError(
                f"SSE line exceeded MAX_LINE_BYTES ({self._max_line_bytes})."
            )
        return line_bytes

    def feed_line(self, raw_line: str) -> SseEvent | None:
        """Feed a single decoded line (with or without trailing newline)."""
        self._check_line_bytes(raw_line)
        line = raw_line
        if self._first_line:
            self._first_line = False
            if line.startswith("\ufeff"):
                line = line[1:]

        if line.endswith("\r\n"):
            line = line[:-2]
        elif line.endswith("\n") or line.endswith("\r"):
            line = line[:-1]

        if line == "":
            if not self._data_lines:
                self._event_type = ""
                self._event_bytes = 0
                return None
            ev = SseEvent(
                event=self._event_type or "message",
                data="\n".join(self._data_lines),
                event_id=self._last_id,
            )
            self._event_type = ""
            self._data_lines.clear()
            self._event_bytes = 0
            return ev

        if line.startswith(":"):
            return None

        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]

        if field == "event":
            self._event_type = value
        elif field == "data":
            added = len(value.encode("utf-8")) + (1 if self._data_lines else 0)
            if self._event_bytes + added > self._max_event_bytes:
                self._reset_state()
                raise RuntimeError(
                    f"SSE event exceeded MAX_EVENT_BYTES ({self._max_event_bytes})."
                )
            self._data_lines.append(value)
            self._event_bytes += added
        elif field == "id":
            if "\x00" not in value:
                self._last_id = value
        # Ignore "retry" and unknown SSE fields.
        return None

    def feed_chunk(self, chunk: str) -> list[SseEvent]:
        """Feed an arbitrary decoded text chunk and return all dispatched events."""
        if not chunk:
            return []
        text = chunk
        if self._pending_cr:
            pending_bytes = self._pending_cr_line_bytes
            self._pending_cr = False
            self._pending_cr_line_bytes = 0
            if text.startswith("\n"):
                if pending_bytes + 1 > self._max_line_bytes:
                    self._reset_state()
                    raise RuntimeError(
                        f"SSE line exceeded MAX_LINE_BYTES ({self._max_line_bytes})."
                    )
                text = text[1:]

        events: list[SseEvent] = []
        data = self._chunk_buf + text
        self._chunk_buf = ""

        start = 0
        i = 0
        n = len(data)
        while i < n:
            ch = data[i]
            if ch == "\n":
                ev = self.feed_line(data[start : i + 1])
                if ev is not None:
                    events.append(ev)
                i += 1
                start = i
            elif ch == "\r":
                if i + 1 < n and data[i + 1] == "\n":
                    ev = self.feed_line(data[start : i + 2])
                    if ev is not None:
                        events.append(ev)
                    i += 2
                else:
                    line_str = data[start : i + 1]
                    line_bytes = len(line_str.encode("utf-8"))
                    ev = self.feed_line(line_str)
                    if ev is not None:
                        events.append(ev)
                    if i + 1 == n:
                        self._pending_cr = True
                        self._pending_cr_line_bytes = line_bytes
                    i += 1
                start = i
            else:
                i += 1

        if start < n:
            rem = data[start:]
            self._check_line_bytes(rem)
            self._chunk_buf = rem
        return events


class NtfySubscriber:
    """Outbound ntfy SSE subscriber with exponential backoff + jitter."""

    def __init__(
        self,
        cfg: NtfyConfig,
        *,
        on_wakeup: Callable[[], None] | None = None,
        wakeup_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
        ssl_context: ssl.SSLContext | None = None,
        require_https: bool = False,
        rng: random.Random | None = None,
        max_line_bytes: int = MAX_SSE_LINE_BYTES,
        max_event_bytes: int = MAX_SSE_EVENT_BYTES,
    ) -> None:
        self.cfg = cfg
        try:
            resolved_topic = resolve_ntfy_topic(cfg)
        except ConfigError as exc:
            raise NtfyConfigError(str(exc)) from exc
        self._topic = resolved_topic
        self.sse_url = build_sse_url(cfg.url, resolved_topic, require_https=require_https)
        self.on_wakeup = on_wakeup
        self.wakeup_event = wakeup_event
        self.stop_event = stop_event if stop_event is not None else threading.Event()
        self._ssl_context = ssl_context
        self._rng = rng if rng is not None else random.Random()
        self._max_line_bytes = max_line_bytes
        self._max_event_bytes = max_event_bytes

    def _resolve_token(self) -> str:
        return resolve_secret(self.cfg.token_env, required=False)

    def _secrets_to_redact(self, token: str = "") -> list[str]:
        items: list[str] = []
        if token:
            items.append(token)
        if self._topic:
            items.append(self._topic)
        return items

    def _build_opener(self) -> urllib.request.OpenerDirector:
        if self._ssl_context is not None:
            ctx = self._ssl_context
        else:
            cafile = os.environ.get("SSL_CERT_FILE", "").strip() or None
            capath = os.environ.get("SSL_CERT_DIR", "").strip() or None
            ctx = ssl.create_default_context(cafile=cafile, capath=capath)
        return urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )

    def _compute_backoff(self, attempt: int) -> float:
        bounded_attempt = max(0, min(attempt, 20))
        raw = min(self.cfg.reconnect_max_s, self.cfg.reconnect_initial_s * (2**bounded_attempt))
        jittered = raw * (0.5 + 0.5 * self._rng.random())
        return min(self.cfg.reconnect_max_s, max(0.0, jittered))

    def _emit_wakeup(self) -> None:
        if self.wakeup_event is not None:
            self.wakeup_event.set()
        if self.on_wakeup is not None:
            try:
                self.on_wakeup()
            except Exception as exc:
                token = self._resolve_token()
                msg = redact_secrets(f"ntfy wakeup callback error: {exc}", self._secrets_to_redact(token))
                print(msg, file=sys.stderr)

    def _dispatch_event(self, ev: SseEvent) -> bool:
        """Handle a parsed SSE event without inspecting/trusting its payload."""
        if ev.event in ("open", "keepalive"):
            return True
        if ev.event == "message":
            self._emit_wakeup()
            return True
        return False

    def _read_stream_chunk(self, resp: object) -> bytes:
        read1_fn = getattr(resp, "read1", None)
        if callable(read1_fn):
            return read1_fn(8192)  # type: ignore[no-any-return]
        read_fn = getattr(resp, "read", None)
        if callable(read_fn):
            return read_fn(8192)  # type: ignore[no-any-return]
        return resp.readline(self._max_line_bytes + 1)  # type: ignore[attr-defined,no-any-return]

    def _feed_decoded(
        self,
        text: str,
        parser: SseParser,
    ) -> None:
        if not text:
            return
        for ev in parser.feed_chunk(text):
            self._dispatch_event(ev)
            if self.stop_event.is_set():
                return

    def listen_once(self) -> bool:
        """Connect to the SSE endpoint and read until EOF, error, or stop_event.

        Returns True if the stream successfully connected and processed SSE traffic.
        """
        if self.stop_event.is_set():
            return False

        token = self._resolve_token()
        headers = {
            "Accept": "text/event-stream",
            "Cache-Control": "no-cache",
            "User-Agent": _USER_AGENT,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(self.sse_url, method="GET", headers=headers)
        opener = self._build_opener()
        parser = SseParser(
            max_line_bytes=self._max_line_bytes,
            max_event_bytes=self._max_event_bytes,
        )
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        connected = False

        resp = opener.open(req, timeout=self.cfg.socket_timeout_s)
        connected = True
        sel: selectors.BaseSelector | None = None
        try:
            fp = getattr(resp, "fp", None)
            raw = getattr(fp, "raw", None) if fp is not None else None
            sock = getattr(raw, "_sock", None) if raw is not None else None

            if sock is not None and callable(getattr(sock, "fileno", None)):
                sel = selectors.DefaultSelector()
                sel.register(sock, selectors.EVENT_READ)
                sock.settimeout(self.cfg.socket_timeout_s)
                idle_deadline = time.monotonic() + self.cfg.socket_timeout_s

                while not self.stop_event.is_set():
                    has_ready = False
                    pending_fn = getattr(sock, "pending", None)
                    if callable(pending_fn) and pending_fn() > 0:
                        has_ready = True
                    elif hasattr(fp, "peek"):
                        sock.setblocking(False)
                        try:
                            peeked = fp.peek(1)
                        except (BlockingIOError, ssl.SSLWantReadError):
                            peeked = b""
                        finally:
                            sock.setblocking(True)
                            sock.settimeout(self.cfg.socket_timeout_s)
                        if peeked:
                            if getattr(resp, "chunked", False) and getattr(resp, "chunk_left", None) == 0:
                                if len(peeked) > 2 or peeked not in (b"\r", b"\r\n"):
                                    has_ready = True
                            else:
                                has_ready = True

                    if not has_ready:
                        remaining = idle_deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("ntfy SSE socket idle timeout")
                        poll_s = min(0.25, remaining)
                        if not sel.select(timeout=poll_s):
                            if self.stop_event.is_set():
                                break
                            if time.monotonic() >= idle_deadline:
                                raise TimeoutError("ntfy SSE socket idle timeout")
                            continue

                    if self.stop_event.is_set():
                        break

                    chunk = self._read_stream_chunk(resp)
                    if not chunk:
                        break
                    idle_deadline = time.monotonic() + self.cfg.socket_timeout_s
                    self._feed_decoded(decoder.decode(chunk), parser)
            else:
                while not self.stop_event.is_set():
                    chunk = self._read_stream_chunk(resp)
                    if not chunk:
                        break
                    self._feed_decoded(decoder.decode(chunk), parser)

            if not self.stop_event.is_set():
                tail = decoder.decode(b"", final=True)
                self._feed_decoded(tail, parser)
        finally:
            if sel is not None:
                try:
                    sel.close()
                except Exception:
                    pass
            try:
                close_fn = getattr(resp, "close", None)
                if callable(close_fn):
                    close_fn()
            except Exception:
                pass

        return connected

    def run_forever(self) -> None:
        """Subscribe and reconnect with exponential backoff + jitter until stop_event is set."""
        attempt = 0
        while not self.stop_event.is_set():
            token = self._resolve_token()
            try:
                connected = self.listen_once()
                if self.stop_event.is_set():
                    break
                # Stream reached EOF cleanly; reset attempt if it was open, then pause briefly
                # before reconnecting so a fast-closing server cannot spin tightly.
                if connected:
                    attempt = 0
                delay = self._compute_backoff(attempt)
                attempt = min(attempt + 1, 20)
                self.stop_event.wait(delay)
            except urllib.error.HTTPError as exc:
                try:
                    exc.close()
                except Exception:
                    pass
                if self.stop_event.is_set():
                    break
                delay = self._compute_backoff(attempt)
                attempt = min(attempt + 1, 20)
                msg = redact_secrets(
                    f"ntfy SSE HTTP {exc.code}: {exc.reason}; reconnecting in {delay:.2f}s",
                    self._secrets_to_redact(token),
                )
                print(msg, file=sys.stderr)
                self.stop_event.wait(delay)
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                OSError,
                RuntimeError,
            ) as exc:
                if self.stop_event.is_set():
                    break
                delay = self._compute_backoff(attempt)
                attempt = min(attempt + 1, 20)
                msg = redact_secrets(
                    f"ntfy SSE connection error ({type(exc).__name__}: {exc}); reconnecting in {delay:.2f}s",
                    self._secrets_to_redact(token),
                )
                print(msg, file=sys.stderr)
                self.stop_event.wait(delay)

    def stop(self) -> None:
        """Signal shutdown so listen_once() and run_forever() exit cleanly."""
        self.stop_event.set()


def subscribe_sse(
    cfg: NtfyConfig,
    on_wakeup: Callable[[], None],
    *,
    stop_event: threading.Event,
    wakeup_event: threading.Event | None = None,
    ssl_context: ssl.SSLContext | None = None,
    require_https: bool = False,
    rng: random.Random | None = None,
) -> None:
    """Convenience function subscribing to ntfy SSE until stop_event is set."""
    subscriber = NtfySubscriber(
        cfg,
        on_wakeup=on_wakeup,
        wakeup_event=wakeup_event,
        stop_event=stop_event,
        ssl_context=ssl_context,
        require_https=require_https,
        rng=rng,
    )
    subscriber.run_forever()


__all__ = [
    "MAX_SSE_EVENT_BYTES",
    "MAX_SSE_LINE_BYTES",
    "NtfyConfigError",
    "NtfySubscriber",
    "SseEvent",
    "SseParser",
    "build_sse_url",
    "subscribe_sse",
    "validate_ntfy_topic",
    "validate_ntfy_url",
]
