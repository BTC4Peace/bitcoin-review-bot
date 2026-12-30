"""Shared process execution, environment scrubbing, and RAM-guard utilities."""

from __future__ import annotations

import errno
import inspect
import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

logger = logging.getLogger("bitcoin_audit_worker.proc_utils")

MAX_TAIL_BYTES = 8_192
DEFAULT_MAX_CAPTURE_BYTES = 512 * 1024
DEFAULT_CHILD_OOM_SCORE_ADJ = 900
DEFAULT_TEST_MAX_FILE_SIZE_MB = 512
DEFAULT_MUTATION_MAX_VMEM_MB = 4096
DEFAULT_CCACHE_SLOPPINESS = "include_file_mtime,include_file_ctime,time_macros"
DEFAULT_ACTIVE_OOM_WAIT_S = 300.0
OOM_GUARD_RETURN_CODE = -9
RAM_WATCHDOG_POLL_S = 0.5

_SENSITIVE_ENV_PREFIXES: tuple[str, ...] = (
    "WORKER_",
)
_SENSITIVE_ENV_SUBSTRINGS: tuple[str, ...] = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "WEBHOOK",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
    "BEARER",
)
_DANGEROUS_ENV_EXACT: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_DEBUG",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
    }
)

_RAM_GUARD_LOCK = threading.Lock()
_ACTIVE_MAX_RAM_GB: float = 28.0
_ACTIVE_MIN_HOST_FREE_RAM_GB: float = 12.0

_ACTIVE_PIDS_LOCK = threading.Lock()
_ACTIVE_CHILD_PIDS: set[int] = set()

_OOM_GUARD_HOOK_LOCK = threading.Lock()
_OOM_GUARD_HOOK: Callable[[str], None] | None = None


def set_oom_guard_hook(
    cb: Callable[[str], None] | None,
) -> Callable[[str], None] | None:
    """Register a best-effort callback invoked immediately before OOM-GUARD kills a process group.

    Returns the previously registered callback so callers can safely restore it in ``finally``.
    """
    global _OOM_GUARD_HOOK
    with _OOM_GUARD_HOOK_LOCK:
        prev = _OOM_GUARD_HOOK
        _OOM_GUARD_HOOK = cb
        return prev


def scrub_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a copy of base_env (or os.environ) with secrets and loader hijack vars stripped."""
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for raw_key, raw_val in source.items():
        key = str(raw_key)
        upper = key.upper()
        if upper in _DANGEROUS_ENV_EXACT:
            continue
        if any(upper.startswith(pref) for pref in _SENSITIVE_ENV_PREFIXES):
            continue
        if any(sub in upper for sub in _SENSITIVE_ENV_SUBSTRINGS):
            continue
        cleaned[key] = str(raw_val)
    return cleaned


def register_active_child_pid(pid: int) -> None:
    if pid > 0:
        with _ACTIVE_PIDS_LOCK:
            _ACTIVE_CHILD_PIDS.add(int(pid))


def unregister_active_child_pid(pid: int) -> None:
    if pid > 0:
        with _ACTIVE_PIDS_LOCK:
            _ACTIVE_CHILD_PIDS.discard(int(pid))


def get_active_child_pids() -> frozenset[int]:
    with _ACTIVE_PIDS_LOCK:
        return frozenset(_ACTIVE_CHILD_PIDS)


_BOOST_SKIPPED_DISABLED_LINE_RE = re.compile(
    r'^[ \t]*'
    r'(?:'
    r'(?:'
    r'unknown location'
    r'|(?:[A-Za-z]:[\\/]+|/+|\\\\)'
    r'(?:[^:\r\n"\s(/\\][^:\r\n"\t]*[^:\r\n"\s(/\\]|[^:\r\n"\s(/\\])'
    r'|(?:[^:\r\n"\s()/\\]+[/\\]+)+[^:\r\n"\s()/\\]+'
    r'|[^:\r\n"\s()/\\]+\.[A-Za-z0-9_+-]+'
    r')\(\d+\):[ \t]+'
    r')?'
    r'Test (?:suite|case) "[^"\r\n]+" is skipped because disabled\.?[ \t]*$'
)


def strip_boost_disabled_lines(text: str) -> str:
    """Remove noisy Boost.Test 'Test suite/case \"...\" is skipped because disabled' lines.

    Matches both bare lines and compiler-format `<path>(<line>): ` prefixed lines
    emitted by `test_bitcoin --log_level=test_suite`.
    """
    if not text:
        return ""
    return "".join(
        line
        for line in text.splitlines(keepends=True)
        if not _BOOST_SKIPPED_DISABLED_LINE_RE.match(line.rstrip("\r\n"))
    )


def _tail_utf8(text: str, max_bytes: int = MAX_TAIL_BYTES) -> str:
    """Return the last <= max_bytes UTF-8 bytes without splitting multi-byte chars."""
    if not text or max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    marker = "[truncated]...\n"
    marker_bytes = marker.encode("utf-8")
    if max_bytes <= len(marker_bytes):
        tail = encoded[-max_bytes:]
        start = 0
        while start < len(tail) and (tail[start] & 0xC0) == 0x80:
            start += 1
        return tail[start:].decode("utf-8", errors="replace")
    budget = max_bytes - len(marker_bytes)
    tail = encoded[-budget:]
    start = 0
    while start < len(tail) and (tail[start] & 0xC0) == 0x80:
        start += 1
    return marker + tail[start:].decode("utf-8", errors="replace")


class _BoundedTailBuffer:
    """Rolling UTF-8 byte-bounded tail buffer for subprocess stdout capture."""

    def __init__(self, max_bytes: int = DEFAULT_MAX_CAPTURE_BYTES) -> None:
        self._max_bytes = max(1024, int(max_bytes))
        self._chunks: deque[tuple[str, int]] = deque()
        self._total_bytes = 0
        self.truncated = False

    def append(self, text: str) -> None:
        if not text:
            return
        encoded = text.encode("utf-8", errors="replace")
        size = len(encoded)
        if size >= self._max_bytes:
            self._chunks.clear()
            tail = encoded[-self._max_bytes :]
            start = 0
            while start < len(tail) and (tail[start] & 0xC0) == 0x80:
                start += 1
            clipped = tail[start:].decode("utf-8", errors="replace")
            clipped_len = len(tail) - start
            self._chunks.append((clipped, clipped_len))
            self._total_bytes = clipped_len
            self.truncated = True
            return

        self._chunks.append((text, size))
        self._total_bytes += size
        while self._total_bytes > self._max_bytes and len(self._chunks) > 1:
            _, dropped_len = self._chunks.popleft()
            self._total_bytes -= dropped_len
            self.truncated = True

    def getvalue(self) -> str:
        return "".join(chunk for chunk, _ in self._chunks)


def configure_ram_guard(max_worker_ram_gb: float, min_host_free_ram_gb: float) -> None:
    """Update process-wide RAM watchdog defaults from active DynamicConfig."""
    global _ACTIVE_MAX_RAM_GB, _ACTIVE_MIN_HOST_FREE_RAM_GB
    with _RAM_GUARD_LOCK:
        _ACTIVE_MAX_RAM_GB = max(0.0, float(max_worker_ram_gb))
        _ACTIVE_MIN_HOST_FREE_RAM_GB = max(0.0, float(min_host_free_ram_gb))


def get_ram_guard_config() -> tuple[float, float]:
    """Return active (max_worker_ram_gb, min_host_free_ram_gb) thresholds."""
    with _RAM_GUARD_LOCK:
        return _ACTIVE_MAX_RAM_GB, _ACTIVE_MIN_HOST_FREE_RAM_GB


def read_host_memory_mb() -> tuple[float, float] | None:
    """Read Linux /proc/meminfo and return (mem_total_mb, mem_available_mb), or None on non-Linux."""
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return None
    total_kb = 0
    avail_kb: int | None = None
    free_kb = 0
    buffers_kb = 0
    cached_kb = 0
    try:
        with meminfo.open("r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        total_kb = int(parts[1])
                elif line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        avail_kb = int(parts[1])
                elif line.startswith("MemFree:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        free_kb = int(parts[1])
                elif line.startswith("Buffers:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        buffers_kb = int(parts[1])
                elif line.startswith("Cached:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        cached_kb = int(parts[1])
    except (OSError, ValueError):
        return None
    if total_kb <= 0:
        return None
    effective_avail_kb = avail_kb if avail_kb is not None else (free_kb + buffers_kb + cached_kb)
    return (round(total_kb / 1024.0, 1), round(max(0, effective_avail_kb) / 1024.0, 1))


def _collect_descendant_pids(root_pids: Sequence[int]) -> set[int]:
    """Collect all Linux PIDs belonging to any root_pid's process group or descendant subtree."""
    roots = {int(p) for p in root_pids if isinstance(p, int) and p > 1}
    if not roots:
        return set()
    proc_root = Path("/proc")
    if not proc_root.exists():
        return set(roots)

    children_by_ppid: dict[int, list[int]] = {}
    matching_pids: set[int] = set(roots)
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return matching_pids

    for entry in entries:
        name = entry.name
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            stat_text = (entry / "stat").read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        rparen = stat_text.rfind(")")
        if rparen == -1:
            continue
        fields = stat_text[rparen + 2 :].split()
        if len(fields) < 3:
            continue
        if fields[0] in ("Z", "X", "x"):
            continue
        try:
            ppid = int(fields[1])
            pgrp = int(fields[2])
        except ValueError:
            continue
        children_by_ppid.setdefault(ppid, []).append(pid)
        if pgrp in roots:
            matching_pids.add(pid)

    queue = deque(matching_pids)
    while queue:
        cur = queue.popleft()
        for child in children_by_ppid.get(cur, ()):
            if child not in matching_pids:
                matching_pids.add(child)
                queue.append(child)

    self_pid = os.getpid()
    matching_pids.discard(self_pid)
    return {pid for pid in matching_pids if pid > 1}


def read_process_groups_rss_mb(root_pids: Sequence[int]) -> float:
    """Sum physical VmRSS (MiB) across unique Linux processes in all given root process trees."""
    proc_root = Path("/proc")
    if not root_pids or not proc_root.exists():
        return 0.0
    matching_pids = _collect_descendant_pids(root_pids)
    if not matching_pids:
        return 0.0
    total_rss_kb = 0
    for pid in matching_pids:
        try:
            status_text = (proc_root / str(pid) / "status").read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        for line in status_text.splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        total_rss_kb += int(parts[1])
                    except ValueError:
                        pass
                break
    return round(total_rss_kb / 1024.0, 1)


def read_process_group_rss_mb(root_pid: int) -> float:
    """Sum physical VmRSS (MiB) across all Linux processes in root_pid's process group or subtree."""
    if root_pid <= 0:
        return 0.0
    return read_process_groups_rss_mb((root_pid,))


def _effective_ram_limits_mb(
    max_ram_gb: float,
    min_host_free_ram_gb: float,
    mem_total_mb: float,
) -> tuple[float, float]:
    """Convert GB limits to MiB, adapting reserve gracefully on small CI hosts."""
    max_ram_mb = max(0.0, float(max_ram_gb) * 1024.0)
    min_free_mb = max(0.0, float(min_host_free_ram_gb) * 1024.0)
    if min_free_mb > 0.0 and mem_total_mb > 0.0 and min_free_mb >= mem_total_mb * 0.6:
        min_free_mb = max(512.0, round(mem_total_mb * 0.20, 1))
    return max_ram_mb, min_free_mb


def check_ram_guard(
    root_pid: int | None,
    *,
    max_ram_gb: float,
    min_host_free_ram_gb: float,
    read_host_memory_fn: Callable[[], tuple[float, float] | None] | None = None,
    read_rss_fn: Callable[[int], float] | None = None,
) -> tuple[bool, str]:
    """Check whether active child tree RSS or host MemAvailable breached the RAM guard."""
    if max_ram_gb <= 0.0 and min_host_free_ram_gb <= 0.0:
        return False, ""
    host_fn = read_host_memory_fn or read_host_memory_mb
    rss_fn = read_rss_fn or read_process_group_rss_mb

    mem = host_fn()
    if mem is None:
        return False, ""
    mem_total_mb, mem_avail_mb = mem
    max_ram_mb, min_free_mb = _effective_ram_limits_mb(
        max_ram_gb,
        min_host_free_ram_gb,
        mem_total_mb,
    )

    active_pids = get_active_child_pids()
    other_pids = [p for p in active_pids if p and p != root_pid]
    if not other_pids:
        child_rss_mb = rss_fn(root_pid) if root_pid else 0.0
    else:
        all_roots = ([root_pid] if root_pid else []) + other_pids
        if rss_fn is read_process_group_rss_mb:
            child_rss_mb = read_process_groups_rss_mb(all_roots)
        else:
            child_rss_mb = sum(rss_fn(p) for p in all_roots)

    if max_ram_mb > 0.0 and child_rss_mb > max_ram_mb:
        return (
            True,
            f"[OOM-GUARD] Terminated subprocess group (pgid={root_pid}): "
            f"child_rss={child_rss_mb:.0f}MB exceeded limit={max_ram_mb:.0f}MB "
            f"(host_avail={mem_avail_mb:.0f}MB / total={mem_total_mb:.0f}MB)",
        )
    if min_free_mb > 0.0 and mem_avail_mb < min_free_mb:
        return (
            True,
            f"[OOM-GUARD] Terminated subprocess group (pgid={root_pid}): "
            f"host_avail={mem_avail_mb:.0f}MB dropped below reserve={min_free_mb:.0f}MB "
            f"(child_rss={child_rss_mb:.0f}MB, total={mem_total_mb:.0f}MB)",
        )
    return False, ""


def wait_for_host_memory(
    min_host_free_ram_gb: float,
    *,
    max_wait_s: float = 30.0,
    suite_name: str = "",
    stop_event: threading.Event | None = None,
    read_host_memory_fn: Callable[[], tuple[float, float] | None] | None = None,
) -> tuple[bool, str]:
    """Pre-suite memory gate: wait briefly for host MemAvailable to meet reserve before launching."""
    if min_host_free_ram_gb <= 0.0:
        return True, ""
    host_fn = read_host_memory_fn or read_host_memory_mb
    mem = host_fn()
    if mem is None:
        return True, ""
    mem_total_mb, mem_avail_mb = mem
    _, min_free_mb = _effective_ram_limits_mb(0.0, min_host_free_ram_gb, mem_total_mb)
    if min_free_mb <= 0.0 or mem_avail_mb >= min_free_mb:
        return True, ""

    label = suite_name or "heavy suite"
    logger.warning(
        "[OOM-GUARD] Host MemAvailable=%.0fMB < reserve=%.0fMB before %s; waiting up to %.0fs...",
        mem_avail_mb,
        min_free_mb,
        label,
        max_wait_s,
    )
    wait_started = time.monotonic()
    last_progress_log = wait_started
    deadline = wait_started + max(0.0, max_wait_s)
    while time.monotonic() < deadline:
        if stop_event is not None and stop_event.is_set():
            break
        sleep_step = min(2.0, max(0.1, deadline - time.monotonic()))
        if stop_event is not None:
            stop_event.wait(timeout=sleep_step)
        else:
            time.sleep(sleep_step)
        if stop_event is not None and stop_event.is_set():
            break
        mem = host_fn()
        if mem is None:
            return True, ""
        mem_total_mb, mem_avail_mb = mem
        _, min_free_mb = _effective_ram_limits_mb(0.0, min_host_free_ram_gb, mem_total_mb)
        if mem_avail_mb >= min_free_mb:
            logger.info(
                "[OOM-GUARD] Host MemAvailable recovered to %.0fMB (>= %.0fMB); proceeding with %s.",
                mem_avail_mb,
                min_free_mb,
                label,
            )
            return True, ""
        now = time.monotonic()
        if (now - last_progress_log) >= 30.0 and now < deadline:
            last_progress_log = now
            logger.info(
                "[OOM-GUARD] Still waiting for host memory before %s "
                "(avail=%.0fMB < reserve=%.0fMB, %.0fs/%.0fs)...",
                label,
                mem_avail_mb,
                min_free_mb,
                now - wait_started,
                max_wait_s,
            )

    return (
        False,
        f"[OOM-GUARD] Aborted {label} before launch: host_avail={mem_avail_mb:.0f}MB "
        f"remained below reserve={min_free_mb:.0f}MB (total={mem_total_mb:.0f}MB)",
    )


def _resolve_executable(cmd0: str, *, cwd: Path, env: Mapping[str, str]) -> str:
    """Verify cmd[0] exists BEFORE wrapping with nice/ionice/sh -c so missing binaries raise FileNotFoundError."""
    exe = str(cmd0 or "")
    if not exe:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), exe)

    has_sep = (os.sep in exe) or (os.altsep is not None and os.altsep in exe)
    p = Path(exe)
    if has_sep or p.is_absolute():
        cand = p if p.is_absolute() else (cwd / p)
        if cand.is_file():
            return exe
        if os.name == "nt":
            if shutil.which(str(cand), path=env.get("PATH")):
                return exe
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), exe)

    found = shutil.which(exe, path=env.get("PATH"))
    if not found:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), exe)
    return exe


def _wrap_low_priority(cmd: Sequence[str]) -> list[str]:
    """Wrap command with nice -n 15 / ionice -c 3 on POSIX when those binaries are available."""
    if os.name == "nt":
        return list(cmd)
    prefix: list[str] = []
    if shutil.which("nice"):
        prefix.extend(["nice", "-n", "15"])
    if shutil.which("ionice"):
        prefix.extend(["ionice", "-c", "3"])
    return [*prefix, *cmd]


def short_job_tmp_dir(tmp_root: Path, job_id: str, suffix: str) -> Path:
    """Return a short per-job temp path under tmp_root so AF_UNIX sockets stay under SUN_LEN."""
    clean = re.sub(r"[^A-Za-z0-9_-]", "", str(job_id or ""))[:12]
    if not clean:
        clean = uuid.uuid4().hex[:10]
    clean_suffix = re.sub(r"[^A-Za-z0-9_-]", "", str(suffix or ""))[:8]
    name = f"{clean}_{clean_suffix}" if clean_suffix else clean
    return Path(tmp_root) / name


def call_with_supported_kwargs(
    fn: Callable[..., Any],
    *args: Any,
    optional_kwargs: Mapping[str, Any] | None = None,
    **required_kwargs: Any,
) -> Any:
    """Call fn forwarding non-None optional_kwargs only when fn (or its mock side_effect) accepts them."""
    call_kwargs = dict(required_kwargs)
    if optional_kwargs:
        non_none = {k: v for k, v in optional_kwargs.items() if v is not None}
        if non_none:
            params: Mapping[str, inspect.Parameter] = {}
            has_varkw = False
            try:
                se = getattr(fn, "side_effect", None)
                target_fn = se if callable(se) else fn
                params = inspect.signature(target_fn).parameters
                has_varkw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
                )
            except (TypeError, ValueError):
                params = {}
                has_varkw = False
            for k, v in non_none.items():
                if has_varkw or k in params:
                    call_kwargs[k] = v
    return fn(*args, **call_kwargs)


def _wrap_max_file_size(
    cmd: Sequence[str],
    max_file_size_mb: int,
) -> list[str]:
    """Cap per-file write size via POSIX sh `ulimit -f` (512-byte blocks) without preexec_fn."""
    if os.name == "nt":
        return list(cmd)
    mb = int(max_file_size_mb)
    if mb <= 0:
        return list(cmd)
    sh_bin = shutil.which("sh")
    if not sh_bin:
        return list(cmd)
    blocks_512 = mb * 2048
    return [
        sh_bin,
        "-c",
        f'ulimit -f {blocks_512} 2>/dev/null || true; exec "$@"',
        "fsize-guard",
        *cmd,
    ]


def _wrap_max_vmem(
    cmd: Sequence[str],
    max_vmem_mb: int,
    *,
    malloc_arena_max: int = 2,
) -> list[str]:
    """Cap per-process virtual address space via POSIX sh `ulimit -v` (KiB) + MALLOC_ARENA_MAX."""
    if os.name == "nt":
        return list(cmd)
    mb = int(max_vmem_mb)
    if mb <= 0:
        return list(cmd)
    sh_bin = shutil.which("sh")
    if not sh_bin:
        return list(cmd)
    kib = mb * 1024
    arena_part = (
        f"export MALLOC_ARENA_MAX={int(malloc_arena_max)}; "
        if int(malloc_arena_max) > 0
        else ""
    )
    return [
        sh_bin,
        "-c",
        f'ulimit -v {kib} 2>/dev/null || true; {arena_part}exec "$@"',
        "vmem-guard",
        *cmd,
    ]


def _wrap_oom_score_adj(
    cmd: Sequence[str],
    score: int = DEFAULT_CHILD_OOM_SCORE_ADJ,
) -> list[str]:
    """Raise Linux child oom_score_adj via sh exec so kernel OOM sacrifices test children first."""
    if os.name == "nt" or not Path("/proc/self/oom_score_adj").exists():
        return list(cmd)
    sh_bin = shutil.which("sh")
    if not sh_bin:
        return list(cmd)
    clamped = max(-1000, min(1000, int(score)))
    return [
        sh_bin,
        "-c",
        f'printf "%s\\n" {clamped} > /proc/self/oom_score_adj 2>/dev/null || true; exec "$@"',
        "oom-guard",
        *cmd,
    ]


def _kill_process_group(proc: subprocess.Popen[str], *, force: bool = False) -> None:
    """Terminate or force-kill a subprocess, its POSIX process group, and all /proc BFS descendants."""
    if os.name != "nt":
        sig = getattr(signal, "SIGKILL", signal.SIGTERM) if force else signal.SIGTERM
        descendants = _collect_descendant_pids((proc.pid,))
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            pass
        for pid in descendants:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
    except OSError:
        pass


def _run_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    on_line: Callable[[str], None] | None = None,
    max_ram_gb: float | None = None,
    min_host_free_ram_gb: float | None = None,
    oom_score_adj: int | None = DEFAULT_CHILD_OOM_SCORE_ADJ,
    max_file_size_mb: int | None = None,
    max_vmem_mb: int | None = None,
    max_capture_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
    poll_interval_s: float | None = None,
    read_host_memory_fn: Callable[[], tuple[float, float] | None] | None = None,
    check_ram_guard_fn: Callable[..., tuple[bool, str]] | None = None,
    kill_fn: Callable[..., None] | None = None,
    wrap_low_priority_fn: Callable[[Sequence[str]], list[str]] | None = None,
    wrap_oom_score_adj_fn: Callable[[Sequence[str], int], list[str]] | None = None,
    wrap_max_file_size_fn: Callable[[Sequence[str], int], list[str]] | None = None,
    wrap_max_vmem_fn: Callable[[Sequence[str], int], list[str]] | None = None,
) -> tuple[int, str, bool, float]:
    """Run a subprocess with scrubbed env, pre-wrap binary check, bounded stdout, and RAM watchdog."""
    if not cmd:
        raise ValueError("Subprocess command must be non-empty")

    eff_env = scrub_subprocess_env(env)
    _resolve_executable(str(cmd[0]), cwd=cwd, env=eff_env)

    low_prio = wrap_low_priority_fn or _wrap_low_priority
    oom_wrap = wrap_oom_score_adj_fn or _wrap_oom_score_adj
    fsize_wrap = wrap_max_file_size_fn or _wrap_max_file_size
    vmem_wrap = wrap_max_vmem_fn or _wrap_max_vmem
    killer = kill_fn or _kill_process_group
    host_mem_fn = read_host_memory_fn or read_host_memory_mb
    ram_guard_fn = check_ram_guard_fn or check_ram_guard
    eff_poll_s = RAM_WATCHDOG_POLL_S if poll_interval_s is None else max(0.01, float(poll_interval_s))

    actual_cmd = low_prio(cmd) if low_priority else list(cmd)
    if max_file_size_mb is not None and int(max_file_size_mb) > 0:
        actual_cmd = fsize_wrap(actual_cmd, int(max_file_size_mb))
    if max_vmem_mb is not None and int(max_vmem_mb) > 0:
        actual_cmd = vmem_wrap(actual_cmd, int(max_vmem_mb))
    if oom_score_adj is not None:
        actual_cmd = oom_wrap(actual_cmd, oom_score_adj)

    started = time.monotonic()
    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": eff_env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if on_line is not None:
        popen_kwargs["bufsize"] = 1
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(actual_cmd, **popen_kwargs)
    register_active_child_pid(proc.pid)

    cfg_max_gb, cfg_min_free_gb = get_ram_guard_config()
    eff_max_gb = cfg_max_gb if max_ram_gb is None else max(0.0, float(max_ram_gb))
    eff_min_free_gb = (
        cfg_min_free_gb if min_host_free_ram_gb is None else max(0.0, float(min_host_free_ram_gb))
    )

    stop_watchdog = threading.Event()
    oom_lock = threading.Lock()
    oom_reason_box: list[str] = []
    watchdog: threading.Thread | None = None

    if (eff_max_gb > 0.0 or eff_min_free_gb > 0.0) and host_mem_fn() is not None:
        def _ram_watchdog() -> None:
            while not stop_watchdog.wait(eff_poll_s):
                if proc.poll() is not None:
                    return
                breached, reason = ram_guard_fn(
                    proc.pid,
                    max_ram_gb=eff_max_gb,
                    min_host_free_ram_gb=eff_min_free_gb,
                )
                if breached:
                    with oom_lock:
                        if not oom_reason_box:
                            oom_reason_box.append(reason)
                    logger.warning("%s", reason)
                    with _OOM_GUARD_HOOK_LOCK:
                        oom_hook = _OOM_GUARD_HOOK
                    if oom_hook is not None:
                        try:
                            oom_hook(reason)
                        except Exception:
                            pass
                    killer(proc, force=True)
                    return

        watchdog = threading.Thread(
            target=_ram_watchdog,
            name="subproc-ram-watchdog",
            daemon=True,
        )
        watchdog.start()

    def _finish_watchdog() -> str:
        stop_watchdog.set()
        if watchdog is not None:
            watchdog.join(timeout=2.0)
        with oom_lock:
            return oom_reason_box[0] if oom_reason_box else ""

    tail_buf = _BoundedTailBuffer(max_bytes=max_capture_bytes)

    def _drain_stdout() -> None:
        stream = proc.stdout
        if stream is None:
            return
        try:
            if on_line is not None:
                while True:
                    line = stream.readline(65_536)
                    if not line:
                        break
                    tail_buf.append(line)
                    try:
                        on_line(line)
                    except Exception:
                        pass
            else:
                while True:
                    chunk = stream.read(16_384)
                    if not chunk:
                        break
                    tail_buf.append(chunk)
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    reader = threading.Thread(target=_drain_stdout, name="subproc-stdout-drain", daemon=True)
    reader.start()
    reaped_orphans = False

    def _reap_orphaned_children() -> bool:
        nonlocal reaped_orphans
        if os.name == "nt" or proc.poll() is None:
            return False
        orphans = sorted(
            pid
            for pid in _collect_descendant_pids((proc.pid,))
            if pid != proc.pid and pid > 1 and pid != os.getpid()
        )
        if not orphans:
            return False
        reaped_orphans = True
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        logger.warning(
            "Reaping %d orphaned child process(es) left in pgid=%d after exit: %s",
            len(orphans),
            proc.pid,
            orphans[:16],
        )
        try:
            os.killpg(proc.pid, sigkill)
        except OSError:
            pass
        for pid in orphans:
            try:
                os.kill(pid, sigkill)
            except OSError:
                pass
        return True

    try:
        try:
            proc.wait(timeout=max(0.1, timeout_s))
            oom_reason = _finish_watchdog()
            reader.join(timeout=0.5)
            if reader.is_alive():
                _reap_orphaned_children()
                reader.join(timeout=4.5)
            elapsed = round(time.monotonic() - started, 3)
            if oom_reason:
                tail_buf.append(f"\n{oom_reason}\n")
                if on_line is not None:
                    try:
                        on_line(oom_reason + "\n")
                    except Exception:
                        pass
                return OOM_GUARD_RETURN_CODE, tail_buf.getvalue(), False, elapsed
            rc = proc.returncode if proc.returncode is not None else 0
            return rc, tail_buf.getvalue(), False, elapsed
        except subprocess.TimeoutExpired:
            oom_reason = _finish_watchdog()
            killer(proc, force=False)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                killer(proc, force=True)
                try:
                    proc.wait(timeout=3.0)
                except (subprocess.TimeoutExpired, OSError):
                    pass
            reader.join(timeout=3.0)
            elapsed = round(time.monotonic() - started, 3)
            if oom_reason:
                tail_buf.append(f"\n{oom_reason}\n")
                return OOM_GUARD_RETURN_CODE, tail_buf.getvalue(), False, elapsed
            return -1, tail_buf.getvalue(), True, elapsed
    finally:
        _finish_watchdog()
        if not reaped_orphans:
            _reap_orphaned_children()
        unregister_active_child_pid(proc.pid)


def is_oom_guarded_result(rc: int, output: str, *, timed_out: bool = False) -> bool:
    """Return True if a subprocess failed due to [OOM-GUARD] or SIGKILL (-9), not timeout."""
    if timed_out or rc == 0:
        return False
    return rc == OOM_GUARD_RETURN_CODE or "[OOM-GUARD]" in (output or "")


def is_host_memory_oom_guarded(rc: int, output: str, *, timed_out: bool = False) -> bool:
    """Return True if a subprocess was terminated by [OOM-GUARD] due to host reserve pressure."""
    if not is_oom_guarded_result(rc, output, timed_out=timed_out):
        return False
    return "dropped below reserve=" in (output or "")


def step_down_build_jobs(build_jobs: int) -> int:
    """Return stepped-down CMake -j concurrency for a single post-OOM-GUARD build retry."""
    jobs = max(1, int(build_jobs))
    return max(1, min(2, jobs - 1))


__all__ = [
    "DEFAULT_ACTIVE_OOM_WAIT_S",
    "DEFAULT_CHILD_OOM_SCORE_ADJ",
    "DEFAULT_MAX_CAPTURE_BYTES",
    "DEFAULT_MUTATION_MAX_VMEM_MB",
    "DEFAULT_TEST_MAX_FILE_SIZE_MB",
    "MAX_TAIL_BYTES",
    "OOM_GUARD_RETURN_CODE",
    "RAM_WATCHDOG_POLL_S",
    "_BoundedTailBuffer",
    "_collect_descendant_pids",
    "_effective_ram_limits_mb",
    "_kill_process_group",
    "_resolve_executable",
    "_run_subprocess",
    "_tail_utf8",
    "_wrap_low_priority",
    "_wrap_max_file_size",
    "_wrap_max_vmem",
    "_wrap_oom_score_adj",
    "call_with_supported_kwargs",
    "check_ram_guard",
    "configure_ram_guard",
    "get_active_child_pids",
    "get_ram_guard_config",
    "is_host_memory_oom_guarded",
    "is_oom_guarded_result",
    "read_host_memory_mb",
    "read_process_group_rss_mb",
    "read_process_groups_rss_mb",
    "register_active_child_pid",
    "scrub_subprocess_env",
    "set_oom_guard_hook",
    "short_job_tmp_dir",
    "step_down_build_jobs",
    "strip_boost_disabled_lines",
    "unregister_active_child_pid",
    "wait_for_host_memory",
]
