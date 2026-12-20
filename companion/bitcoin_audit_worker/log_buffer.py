"""Thread-safe bounded in-memory log ring buffer for companion worker job handoff."""

from __future__ import annotations

import logging
import re
import threading
from collections import deque
from collections.abc import Callable

_JOB_TAG_RE = re.compile(r"\[job\s+([^\]]+)\]")
_JOB_START_RE = re.compile(r"\[job\s+([^\]]+)\]\s+START\b")
_JOB_DONE_RE = re.compile(r"\[job\s+([^\]]+)\]\s+DONE\b")

_CTEST_TICK_RE = re.compile(r"ctest_all:\s+\d+/\d+\s+\(\d+s\)\s*$")
_FUNC_TICK_RE = re.compile(
    r"functional_all:\s+\d+/\d+\s+\(\d+\s+passed,\s+\d+\s+skipped,\s+\d+\s+failed(?:,\s+\d+s)?\)\s*$"
)
_TSAN_TICK_RE = re.compile(r"tsan_verify:\s+(?:ctest|func)\s+\d+/\d+\b")

_ZERO_FAILED_RE = re.compile(r"\b0\s+failed\b", re.IGNORECASE)
_PRESERVE_TOKEN_RE = re.compile(
    r"(?:->\s*(?:ok|fail|timeout|skip)\b|oom-guard|fuzz_smoke:|fuzz_coverage|mutation_planner"
    r"|\b(?:start|done|failed|timeout|error|warning)\b)",
    re.IGNORECASE,
)

# ANSI CSI/OSC escape sequences and C0/DEL control characters (excluding \t which is normalized to space)
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HTTP_ACCESS_LOG_RE = re.compile(
    r'\s-\s+"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+\S+\s+HTTP/[0-9.]+"\s+\d{3}\b'
)

MAX_ENTRY_BYTES = 2048
_TRUNCATION_NOTICE = "[... earlier log lines truncated ...]\n"


def _is_benign_startup_warning(levelno: int, logger_name: str, text: str) -> bool:
    if levelno != logging.WARNING or logger_name != "huggingface_hub.hf_api":
        return False
    return "offline mode is enabled" in text and "Using cached commit hash" in text


def _is_http_access_log(logger_name: str, text: str) -> bool:
    if logger_name != "bitcoin_audit_worker":
        return False
    return _HTTP_ACCESS_LOG_RE.search(text) is not None


def _sanitize_and_cap_entry(text: str, max_bytes: int = MAX_ENTRY_BYTES) -> str:
    """Strip ANSI escapes/control chars, fold newlines onto one line, and cap UTF-8 byte length."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = cleaned.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned).strip()
    if not cleaned:
        return ""
    encoded = cleaned.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return cleaned
    ellipsis = b"..."
    budget = max(0, max_bytes - len(ellipsis))
    prefix = encoded[:budget]
    # Avoid splitting a multi-byte UTF-8 sequence at the boundary
    return prefix.decode("utf-8", errors="ignore") + "..."


def _is_collapsible_tick(levelno: int, logger_name: str, text: str) -> bool:
    if levelno >= logging.WARNING:
        return False
    if logger_name.startswith("mutation_planner"):
        return False
    stripped = text.rstrip("\r\n")
    if not stripped or "\n" in stripped:
        return False

    is_func_tick = False
    if _CTEST_TICK_RE.search(stripped):
        pass
    elif _FUNC_TICK_RE.search(stripped):
        is_func_tick = True
    elif _TSAN_TICK_RE.search(stripped):
        pass
    else:
        return False

    token_probe = _ZERO_FAILED_RE.sub("", stripped) if is_func_tick else stripped
    if _PRESERVE_TOKEN_RE.search(token_probe):
        return False
    return True


def _truncate_tail_utf8(text: str, max_bytes: int) -> str:
    if not text or max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text

    notice_bytes = _TRUNCATION_NOTICE.encode("utf-8")
    if max_bytes <= len(notice_bytes):
        tail = encoded[-max_bytes:]
        start = 0
        while start < len(tail) and (tail[start] & 0xC0) == 0x80:
            start += 1
        return tail[start:].decode("utf-8", errors="replace")

    budget = max_bytes - len(notice_bytes)
    tail = encoded[-budget:]
    start = 0
    while start < len(tail) and (tail[start] & 0xC0) == 0x80:
        start += 1
    tail_bytes = tail[start:]

    if len(encoded) > budget and encoded[-budget - 1 : -budget] != b"\n":
        nl_idx = tail_bytes.find(b"\n")
        if nl_idx != -1 and nl_idx + 1 < len(tail_bytes):
            tail_bytes = tail_bytes[nl_idx + 1 :]

    return _TRUNCATION_NOTICE + tail_bytes.decode("utf-8", errors="replace")


class WorkerLogRingBuffer(logging.Handler):
    """Thread-safe bounded logging.Handler capturing worker logs for post-review handoff."""

    def __init__(
        self,
        *,
        maxlen: int = 2000,
        pre_job_cap: int = 40,
        max_entry_bytes: int = MAX_ENTRY_BYTES,
        redactor: Callable[[str], str] | None = None,
    ) -> None:
        super().__init__()
        self._maxlen = max(1, int(maxlen))
        self._pre_job_cap = max(0, int(pre_job_cap))
        self._max_entry_bytes = max(64, int(max_entry_bytes))
        self._buf_lock = threading.Lock()
        self._redactor: Callable[[str], str] | None = redactor
        self._entries: deque[tuple[int, int, str, str]] = deque(maxlen=self._maxlen)
        self._seq = 0

    def set_redactor(self, redactor: Callable[[str], str] | None) -> None:
        """Install or replace a secret-redaction callback applied to every log entry."""
        with self._buf_lock:
            self._redactor = redactor

    def emit(self, record: logging.LogRecord) -> None:
        try:
            text = self.format(record)
            if not isinstance(text, str):
                text = str(text)
            if not text:
                return
            with self._buf_lock:
                redactor = self._redactor
            if redactor is not None:
                try:
                    text = redactor(text)
                except Exception:
                    pass
            text = _sanitize_and_cap_entry(text, self._max_entry_bytes)
            if not text:
                return
            levelno = int(getattr(record, "levelno", logging.INFO))
            logger_name = str(getattr(record, "name", "") or "")
            with self._buf_lock:
                self._seq += 1
                self._entries.append((self._seq, levelno, logger_name, text))
        except Exception:
            return

    def current_seq(self) -> int:
        with self._buf_lock:
            return self._seq

    def snapshot_for_job(
        self,
        start_seq: int,
        job_tag: str = "",
        *,
        max_bytes: int = 16_384,
    ) -> str:
        if max_bytes <= 0:
            return ""
        with self._buf_lock:
            entries = list(self._entries)

        tag = (job_tag or "").strip()
        pre_job: list[tuple[int, int, str, str]] = []
        job_window: list[tuple[int, int, str, str]] = []

        # Track other-job START..DONE spans before start_seq so untagged WARNING/ERROR lines
        # emitted during a previous job do not bleed into this job's pre_job context.
        seen_other_starts: set[str] = set()
        active_other_jobs: set[str] = set()
        for seq, _levelno, _logger_name, text in entries:
            if seq > start_seq:
                break
            m_start = _JOB_START_RE.search(text)
            if m_start is not None:
                other = m_start.group(1).strip()
                if not tag or other != tag:
                    seen_other_starts.add(other)
            m_done = _JOB_DONE_RE.search(text)
            if m_done is not None:
                other = m_done.group(1).strip()
                if (not tag or other != tag) and other not in seen_other_starts:
                    # Prior job's START rolled off the ring buffer before its DONE.
                    active_other_jobs.add(other)

        for item in entries:
            seq, levelno, logger_name, text = item
            if _is_benign_startup_warning(levelno, logger_name, text):
                continue
            if _is_http_access_log(logger_name, text):
                continue
            if seq <= start_seq:
                m_start = _JOB_START_RE.search(text)
                if m_start is not None:
                    other = m_start.group(1).strip()
                    if not tag or other != tag:
                        active_other_jobs.add(other)
                        continue
                m_done = _JOB_DONE_RE.search(text)
                if m_done is not None:
                    other = m_done.group(1).strip()
                    if not tag or other != tag:
                        active_other_jobs.discard(other)
                        continue
                m = _JOB_TAG_RE.search(text)
                if m is not None and (not tag or m.group(1).strip() != tag):
                    continue
                if "[warmup]" in text:
                    pre_job.append(item)
                elif levelno >= logging.WARNING and not active_other_jobs:
                    pre_job.append(item)
            else:
                if tag and f"[job {tag}]" not in text:
                    m = _JOB_TAG_RE.search(text)
                    if m is not None and m.group(1).strip() != tag:
                        continue
                job_window.append(item)

        if self._pre_job_cap > 0:
            pre_job = pre_job[-self._pre_job_cap :]
        else:
            pre_job = []

        selected = pre_job + job_window
        if not selected:
            return ""

        collapsed_lines: list[str] = []
        tick_run: list[str] = []

        def _flush_ticks() -> None:
            if not tick_run:
                return
            if len(tick_run) == 1:
                collapsed_lines.append(tick_run[0])
            else:
                collapsed_lines.append(f"[... {len(tick_run)} progress ticks omitted ...]")
            tick_run.clear()

        for _seq, levelno, logger_name, text in selected:
            if _is_collapsible_tick(levelno, logger_name, text):
                tick_run.append(text)
            else:
                _flush_ticks()
                collapsed_lines.append(text)
        _flush_ticks()

        joined = "\n".join(collapsed_lines)
        return _truncate_tail_utf8(joined, max_bytes)


__all__ = ["WorkerLogRingBuffer"]
