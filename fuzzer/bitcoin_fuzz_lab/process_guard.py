"""Subprocess isolation, secret stripping, redaction, and physical RAM watchdog."""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("bitcoin_fuzz_lab.process_guard")

OOM_GUARD_RETURN_CODE = -9
DEFAULT_CHILD_OOM_SCORE_ADJ = 900
PREEMPT_POLL_S = 0.1
RAM_WATCHDOG_POLL_S = 0.5
SIGTERM_GRACE_S = 2.0

STRIPPED_SECRET_ENV_KEYS: tuple[str, ...] = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AI_API_KEY",
    "OPENAI_API_KEY",
    "GROK_API_KEY",
    "XAI_API_KEY",
    "FUZZ_WEBHOOK_URL",
    "FUZZ_LAB_WEBHOOK_URL",
    "FUZZ_API_KEY",
    "FUZZ_LAB_API_KEY",
    "FUZZ_LAB_LLM_API_KEY",
    "AUDIT_WORKER_API_KEY",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
)

_STRIPPED_SECRET_UPPER = frozenset(k.upper() for k in STRIPPED_SECRET_ENV_KEYS)
_SECRET_REDACT_ENV_KEYS = frozenset(
    k.upper() for k in STRIPPED_SECRET_ENV_KEYS if not k.upper().startswith("XDG_")
)
_STRIPPED_GIT_EXACT_UPPER = frozenset(
    {
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_LITERAL_PATHSPECS",
    }
)


@dataclass(frozen=True, slots=True)
class SubprocessResult:
    """Outcome of a guarded subprocess execution."""

    returncode: int
    output: str
    timed_out: bool
    preempted: bool
    oom_killed: bool
    elapsed_s: float


def clean_fuzz_env(
    base_env: Mapping[str, str] | None = None,
    *,
    extra_strip: Sequence[str] = (),
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a sanitized subprocess environment with secrets, git overrides, and XDG stripped."""
    src = os.environ if base_env is None else base_env
    extra_strip_upper = frozenset(k.upper() for k in extra_strip if isinstance(k, str))
    env: dict[str, str] = {}

    for key, val in src.items():
        upper = key.upper()
        if upper in _STRIPPED_SECRET_UPPER or upper in extra_strip_upper:
            continue
        if upper.startswith("GIT_CONFIG") or upper in _STRIPPED_GIT_EXACT_UPPER:
            continue
        env[key] = val

    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["HOME"] = "/nonexistent"

    if extra_env:
        for key, val in extra_env.items():
            env[str(key)] = str(val)
    return env


def redact_secrets(
    text: str,
    secrets: Sequence[str] = (),
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Replace any known secret values (len >= 4, longest-first) in text with [REDACTED]."""
    if not text:
        return text
    env_map = os.environ if environ is None else environ
    candidates: set[str] = set()

    for sec in secrets:
        if isinstance(sec, str):
            trimmed = sec.strip()
            if len(trimmed) >= 4:
                candidates.add(trimmed)

    for key, val in env_map.items():
        if not isinstance(val, str):
            continue
        upper = key.upper()
        if (
            upper in _SECRET_REDACT_ENV_KEYS
            or upper.endswith(("_API_KEY", "_TOKEN", "_WEBHOOK_URL", "_SECRET"))
        ):
            trimmed = val.strip()
            if len(trimmed) >= 4:
                candidates.add(trimmed)

    if not candidates:
        return text

    redacted = text
    for secret in sorted(candidates, key=len, reverse=True):
        if secret in redacted:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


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


def read_process_group_rss_mb(root_pid: int) -> float:
    """Sum physical VmRSS (MiB) across all Linux processes in root_pid's process group or subtree."""
    proc_root = Path("/proc")
    if root_pid <= 0 or not proc_root.exists():
        return 0.0
    children_by_ppid: dict[int, list[int]] = {}
    matching_pids: set[int] = {root_pid}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return 0.0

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
        try:
            ppid = int(fields[1])
            pgrp = int(fields[2])
        except ValueError:
            continue
        children_by_ppid.setdefault(ppid, []).append(pid)
        if pgrp == root_pid:
            matching_pids.add(pid)

    queue = deque(matching_pids)
    while queue:
        cur = queue.popleft()
        for child in children_by_ppid.get(cur, ()):
            if child not in matching_pids:
                matching_pids.add(child)
                queue.append(child)

    total_rss_kb = 0
    for pid in matching_pids:
        try:
            status_text = (proc_root / str(pid) / "status").read_text(
                encoding="ascii", errors="replace"
            )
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


def _effective_ram_limits_mb(
    max_ram_gb: float,
    min_host_free_ram_gb: float,
    mem_total_mb: float,
) -> tuple[float, float]:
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
) -> tuple[bool, str]:
    """Check whether child RSS or host MemAvailable breached the configured RAM guard."""
    if max_ram_gb <= 0.0 and min_host_free_ram_gb <= 0.0:
        return False, ""
    mem = read_host_memory_mb()
    if mem is None:
        return False, ""
    mem_total_mb, mem_avail_mb = mem
    max_ram_mb, min_free_mb = _effective_ram_limits_mb(
        max_ram_gb,
        min_host_free_ram_gb,
        mem_total_mb,
    )
    child_rss_mb = read_process_group_rss_mb(root_pid) if root_pid else 0.0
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
) -> tuple[bool, str]:
    """Pre-slot memory gate: wait briefly for host MemAvailable to meet reserve."""
    if min_host_free_ram_gb <= 0.0:
        return True, ""
    mem = read_host_memory_mb()
    if mem is None:
        return True, ""
    mem_total_mb, mem_avail_mb = mem
    _, min_free_mb = _effective_ram_limits_mb(0.0, min_host_free_ram_gb, mem_total_mb)
    if min_free_mb <= 0.0 or mem_avail_mb >= min_free_mb:
        return True, ""

    label = suite_name or "fuzz slot"
    logger.warning(
        "[OOM-GUARD] Host MemAvailable=%.0fMB < reserve=%.0fMB before %s; waiting up to %.0fs...",
        mem_avail_mb,
        min_free_mb,
        label,
        max_wait_s,
    )
    deadline = time.monotonic() + max(0.0, max_wait_s)
    while time.monotonic() < deadline:
        if stop_event is not None and stop_event.is_set():
            break
        sleep_step = min(2.0, max(0.1, deadline - time.monotonic()))
        if stop_event is not None:
            stop_event.wait(timeout=sleep_step)
        else:
            time.sleep(sleep_step)
        mem = read_host_memory_mb()
        if mem is None:
            return True, ""
        mem_total_mb, mem_avail_mb = mem
        _, min_free_mb = _effective_ram_limits_mb(0.0, min_host_free_ram_gb, mem_total_mb)
        if mem_avail_mb >= min_free_mb:
            return True, ""

    return (
        False,
        f"[OOM-GUARD] Aborted {label} before launch: host_avail={mem_avail_mb:.0f}MB "
        f"remained below reserve={min_free_mb:.0f}MB (total={mem_total_mb:.0f}MB)",
    )


def _wrap_low_priority(cmd: Sequence[str]) -> list[str]:
    if os.name == "nt":
        return list(cmd)
    prefix: list[str] = []
    if shutil.which("nice"):
        prefix.extend(["nice", "-n", "19"])
    if shutil.which("ionice"):
        prefix.extend(["ionice", "-c", "3"])
    return [*prefix, *cmd]


def _wrap_oom_score_adj(
    cmd: Sequence[str],
    score: int = DEFAULT_CHILD_OOM_SCORE_ADJ,
) -> list[str]:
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
    """Terminate or force-kill a subprocess and its POSIX process group."""
    if os.name != "nt":
        sig = signal.SIGKILL if force else signal.SIGTERM
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            pass
    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
    except OSError:
        pass


def run_guarded_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path | str,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    max_ram_gb: float = 12.0,
    min_host_free_ram_gb: float = 12.0,
    oom_score_adj: int | None = DEFAULT_CHILD_OOM_SCORE_ADJ,
    preempt_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> SubprocessResult:
    """Run a subprocess with low priority, oom_score_adj, 0.1s preemption, and 0.5s RAM guard."""
    if (preempt_event is not None and preempt_event.is_set()) or (
        stop_event is not None and stop_event.is_set()
    ):
        return SubprocessResult(
            returncode=-15,
            output="",
            timed_out=False,
            preempted=True,
            oom_killed=False,
            elapsed_s=0.0,
        )

    actual_cmd = _wrap_low_priority(cmd) if low_priority else list(cmd)
    if oom_score_adj is not None:
        actual_cmd = _wrap_oom_score_adj(actual_cmd, oom_score_adj)

    started = time.monotonic()
    deadline = started + max(0.1, float(timeout_s))

    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": dict(env) if env is not None else clean_fuzz_env(),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(actual_cmd, **popen_kwargs)

    chunks: list[str] = []

    def _drain_stdout() -> None:
        stream = proc.stdout
        if stream is None:
            return
        try:
            for line in stream:
                chunks.append(line)
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    reader = threading.Thread(target=_drain_stdout, name="fuzz-subproc-drain", daemon=True)
    reader.start()

    timed_out = False
    preempted = False
    oom_killed = False
    oom_reason = ""
    last_ram_check = started
    ram_guard_enabled = (max_ram_gb > 0.0 or min_host_free_ram_gb > 0.0) and (
        read_host_memory_mb() is not None
    )

    try:
        while True:
            if (preempt_event is not None and preempt_event.is_set()) or (
                stop_event is not None and stop_event.is_set()
            ):
                preempted = True
                break

            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                break

            if ram_guard_enabled and (now - last_ram_check) >= RAM_WATCHDOG_POLL_S:
                last_ram_check = now
                breached, reason = check_ram_guard(
                    proc.pid,
                    max_ram_gb=max_ram_gb,
                    min_host_free_ram_gb=min_host_free_ram_gb,
                )
                if breached:
                    oom_killed = True
                    oom_reason = reason
                    logger.warning("%s", reason)
                    break

            if proc.poll() is not None:
                break

            step = min(PREEMPT_POLL_S, max(0.01, deadline - now))
            if preempt_event is not None:
                preempt_event.wait(timeout=step)
            elif stop_event is not None:
                stop_event.wait(timeout=step)
            else:
                time.sleep(step)

        if preempted or timed_out or oom_killed:
            _kill_process_group(proc, force=False)
            try:
                proc.wait(timeout=SIGTERM_GRACE_S)
            except subprocess.TimeoutExpired:
                _kill_process_group(proc, force=True)
                try:
                    proc.wait(timeout=1.0)
                except (subprocess.TimeoutExpired, OSError):
                    pass
    finally:
        reader.join(timeout=2.0)

    elapsed_s = round(time.monotonic() - started, 3)
    if oom_killed and oom_reason:
        chunks.append(f"\n{oom_reason}\n")

    output = "".join(chunks)
    if oom_killed:
        rc = OOM_GUARD_RETURN_CODE
    elif timed_out:
        rc = -1
    elif preempted:
        rc = proc.returncode if proc.returncode is not None else -15
    else:
        rc = proc.returncode if proc.returncode is not None else 0

    return SubprocessResult(
        returncode=rc,
        output=output,
        timed_out=timed_out,
        preempted=preempted,
        oom_killed=oom_killed,
        elapsed_s=elapsed_s,
    )
