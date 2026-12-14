"""Honggfuzz fuzzing engine with startup seccomp/ptrace compatibility probe."""

from __future__ import annotations

import logging
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name
from bitcoin_fuzz_lab.engines.base import (
    EngineSlotResult,
    ensure_nonempty_seed_dir,
    export_files_by_sha256,
    find_dict_file,
    staging_crashes_dir,
    staging_seeds_dir,
)
from bitcoin_fuzz_lab.git_builder import resolve_binary
from bitcoin_fuzz_lab.process_guard import clean_fuzz_env, run_guarded_subprocess

logger = logging.getLogger("bitcoin_fuzz_lab.engines.honggfuzz")

_HFUZZ_PROBE_LOCK = threading.Lock()
_HFUZZ_PROBE_RESULT: tuple[bool, str] | None = None

_SECCOMP_MARKERS = (
    "ptrace",
    "seccomp",
    "operation not permitted",
    "eperm",
    "personality",
    "arch_prctl",
    "cannot attach",
)
_HFUZZ_EXECS_RE = re.compile(r"iterations\s*[:=]\s*(\d+)", re.IGNORECASE)


def reset_honggfuzz_probe_cache() -> None:
    """Reset cached Honggfuzz seccomp/ptrace probe result (used by unit tests)."""
    global _HFUZZ_PROBE_RESULT
    with _HFUZZ_PROBE_LOCK:
        _HFUZZ_PROBE_RESULT = None


def probe_honggfuzz_supported(honggfuzz_bin: str = "honggfuzz") -> tuple[bool, str]:
    """Run a 3s self-test to detect whether container ptrace/seccomp allows Honggfuzz."""
    global _HFUZZ_PROBE_RESULT
    with _HFUZZ_PROBE_LOCK:
        if _HFUZZ_PROBE_RESULT is not None:
            return _HFUZZ_PROBE_RESULT

    tmp_root = Path(tempfile.mkdtemp(prefix="hfuzz_probe_"))
    in_dir = tmp_root / "in"
    ws_dir = tmp_root / "ws"
    in_dir.mkdir(parents=True, exist_ok=True)
    ws_dir.mkdir(parents=True, exist_ok=True)
    (in_dir / "seed").write_bytes(b"\x00")
    probe_target = shutil.which("true") or "/bin/true"

    result: tuple[bool, str]
    try:
        res = run_guarded_subprocess(
            [
                honggfuzz_bin,
                "--run_time",
                "1",
                "-n",
                "1",
                "--input",
                str(in_dir),
                "--workspace",
                str(ws_dir),
                "--",
                probe_target,
            ],
            cwd=tmp_root,
            env=clean_fuzz_env(),
            timeout_s=3.0,
            low_priority=True,
            max_ram_gb=0.0,
            min_host_free_ram_gb=0.0,
        )
        low_out = (res.output or "").lower()
        if any(marker in low_out for marker in _SECCOMP_MARKERS):
            result = (False, "unavailable_seccomp")
        elif res.timed_out or res.returncode != 0:
            result = (False, "unavailable_seccomp")
        else:
            result = (True, "ok")
    except OSError:
        result = (False, "unavailable_missing")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    with _HFUZZ_PROBE_LOCK:
        _HFUZZ_PROBE_RESULT = result
    logger.info("Honggfuzz seccomp/ptrace probe: %s (%s)", result[0], result[1])
    return result


def run_honggfuzz_slot(
    config: FuzzerConfig,
    *,
    target: str,
    worktree_dir: Path,
    slot_duration_s: int | None = None,
    honggfuzz_bin: str = "honggfuzz",
    hfuzz_target_bin: Path | None = None,
    preempt_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> EngineSlotResult:
    """Execute one bounded Honggfuzz slot, or skip cleanly when unavailable_seccomp."""
    safe_target = validate_target_name(target)
    started = time.monotonic()

    supported, probe_reason = probe_honggfuzz_supported(honggfuzz_bin)
    if not supported:
        return EngineSlotResult(
            engine="honggfuzz",
            target=safe_target,
            ok=True,
            skipped_reason=probe_reason,
        )

    target_bin = hfuzz_target_bin or resolve_binary(
        Path(config.data_dir) / "build_hfuzz" / "bin" / "fuzz"
    )
    if not target_bin.is_file():
        return EngineSlotResult(
            engine="honggfuzz",
            target=safe_target,
            ok=True,
            skipped_reason="missing_build_hfuzz",
        )

    slot_s = max(1, int(slot_duration_s or config.slot_duration_s))
    cores = max(1, int(config.fuzz_cores))

    work_root = Path(config.work_dir) / "hfuzz" / safe_target
    work_root.mkdir(parents=True, exist_ok=True)
    seed_dir = ensure_nonempty_seed_dir(config, safe_target, work_root / "fallback_seeds")
    dict_file = find_dict_file(Path(config.qa_assets_dir), safe_target)

    cmd: list[str] = [
        honggfuzz_bin,
        "--run_time",
        str(slot_s),
        "-n",
        str(cores),
        "--input",
        str(seed_dir),
        "--workspace",
        str(work_root),
    ]
    if dict_file is not None:
        cmd.extend(["-w", str(dict_file)])
    cmd.extend(["--", str(target_bin)])

    env = clean_fuzz_env(extra_env={"FUZZ": safe_target})

    try:
        res = run_guarded_subprocess(
            cmd,
            cwd=worktree_dir if worktree_dir.is_dir() else target_bin.parent,
            env=env,
            timeout_s=float(slot_s + 60),
            low_priority=True,
            max_ram_gb=float(config.max_ram_gb),
            min_host_free_ram_gb=float(config.min_host_free_ram_gb),
            preempt_event=preempt_event,
            stop_event=stop_event,
        )
    except OSError as exc:
        return EngineSlotResult(
            engine="honggfuzz",
            target=safe_target,
            ok=False,
            duration_s=round(time.monotonic() - started, 3),
            skipped_reason="honggfuzz_exec_error",
            details={"error": str(exc)},
        )

    low_out = (res.output or "").lower()
    if any(marker in low_out for marker in _SECCOMP_MARKERS):
        global _HFUZZ_PROBE_RESULT
        with _HFUZZ_PROBE_LOCK:
            _HFUZZ_PROBE_RESULT = (False, "unavailable_seccomp")
        return EngineSlotResult(
            engine="honggfuzz",
            target=safe_target,
            ok=True,
            duration_s=round(time.monotonic() - started, 3),
            preempted=res.preempted,
            skipped_reason="unavailable_seccomp",
        )

    # Export Honggfuzz workspace corpus & crashes into staging for replay_engine
    new_seeds = export_files_by_sha256(
        [work_root / "input", work_root],
        staging_seeds_dir(config, "honggfuzz", safe_target),
        ignore_names={"HONGGFUZZ.REPORT.TXT", "README.txt"},
    )
    crash_candidates = [
        p
        for p in work_root.iterdir()
        if p.is_file() and p.name.endswith(".fuzz")
    ]
    crashes_staged = 0
    if crash_candidates:
        crash_stage_dir = staging_crashes_dir(config, "honggfuzz", safe_target)
        crash_stage_dir.mkdir(parents=True, exist_ok=True)
        for cp in crash_candidates:
            dst = crash_stage_dir / cp.name
            if not dst.exists():
                try:
                    shutil.copy2(cp, dst)
                    crashes_staged += 1
                except OSError:
                    pass

    execs = 0
    m = _HFUZZ_EXECS_RE.search(res.output or "")
    if m:
        execs = int(m.group(1))

    ok = (not res.preempted) and (not res.oom_killed) and (res.returncode == 0 or res.timed_out)
    return EngineSlotResult(
        engine="honggfuzz",
        target=safe_target,
        ok=ok,
        duration_s=round(time.monotonic() - started, 3),
        execs=execs,
        new_seeds=new_seeds,
        crashes_found=crashes_staged,
        preempted=res.preempted,
        details={
            "used_dict": dict_file is not None,
            "returncode": res.returncode,
            "timed_out": res.timed_out,
            "oom_killed": res.oom_killed,
        },
    )
