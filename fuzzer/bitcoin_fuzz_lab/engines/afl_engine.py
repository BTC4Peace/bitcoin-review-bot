"""AFL++ (afl-clang-lto + optional CMPLOG) time-sliced fuzzing engine."""

from __future__ import annotations

import logging
import shutil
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

logger = logging.getLogger("bitcoin_fuzz_lab.engines.afl")


def _parse_afl_execs_done(afl_out_dir: Path) -> int:
    for stats_path in sorted(afl_out_dir.glob("*/fuzzer_stats")):
        try:
            for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("execs_done"):
                    _, val = line.split(":", 1)
                    return int(val.strip())
        except (OSError, ValueError):
            continue
    return 0


def run_afl_slot(
    config: FuzzerConfig,
    *,
    target: str,
    worktree_dir: Path,
    slot_duration_s: int | None = None,
    afl_bin_path: Path | None = None,
    cmplog_bin_path: Path | None = None,
    preempt_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> EngineSlotResult:
    """Execute one bounded AFL++ slot with optional CMPLOG and dictionary."""
    safe_target = validate_target_name(target)
    started = time.monotonic()
    slot_s = max(1, int(slot_duration_s or config.slot_duration_s))

    afl_fuzz = shutil.which("afl-fuzz")
    if not afl_fuzz:
        return EngineSlotResult(
            engine="afl",
            target=safe_target,
            ok=True,
            skipped_reason="missing_afl_fuzz",
        )

    afl_bin = afl_bin_path or resolve_binary(Path(config.data_dir) / "build_afl" / "bin" / "fuzz")
    if not afl_bin.is_file():
        return EngineSlotResult(
            engine="afl",
            target=safe_target,
            ok=True,
            skipped_reason="missing_build_afl",
        )

    cmplog_bin = cmplog_bin_path or resolve_binary(
        Path(config.data_dir) / "build_afl_cmplog" / "bin" / "fuzz"
    )

    work_root = Path(config.work_dir) / "afl" / safe_target
    fallback_seed_dir = work_root / "fallback_seeds"
    seed_dir = ensure_nonempty_seed_dir(config, safe_target, fallback_seed_dir)
    out_dir = work_root / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    dict_file = find_dict_file(Path(config.qa_assets_dir), safe_target)

    cmd: list[str] = [
        afl_fuzz,
        "-i",
        str(seed_dir),
        "-o",
        str(out_dir),
        "-V",
        str(slot_s),
    ]
    if dict_file is not None:
        cmd.extend(["-x", str(dict_file)])
    if cmplog_bin.is_file():
        cmd.extend(["-c", str(cmplog_bin)])
    cmd.extend(["--", str(afl_bin)])

    env = clean_fuzz_env(
        extra_env={
            "FUZZ": safe_target,
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
            "AFL_SKIP_CPUFREQ": "1",
            "AFL_NO_AFFINITY": "1",
            "AFL_EXIT_ON_TIME": "1",
        }
    )

    try:
        res = run_guarded_subprocess(
            cmd,
            cwd=worktree_dir if worktree_dir.is_dir() else afl_bin.parent,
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
            engine="afl",
            target=safe_target,
            ok=False,
            duration_s=round(time.monotonic() - started, 3),
            skipped_reason="afl_exec_error",
            details={"error": str(exc)},
        )

    queue_dirs = [p for p in out_dir.glob("*/queue") if p.is_dir()]
    crash_dirs = [p for p in out_dir.glob("*/crashes") if p.is_dir()]
    new_seeds = export_files_by_sha256(
        queue_dirs,
        staging_seeds_dir(config, "afl", safe_target),
    )
    crashes_staged = export_files_by_sha256(
        crash_dirs,
        staging_crashes_dir(config, "afl", safe_target),
    )
    execs = _parse_afl_execs_done(out_dir)

    ok = (not res.preempted) and (not res.oom_killed) and (res.returncode == 0 or res.timed_out)
    return EngineSlotResult(
        engine="afl",
        target=safe_target,
        ok=ok,
        duration_s=round(time.monotonic() - started, 3),
        execs=execs,
        new_seeds=new_seeds,
        crashes_found=crashes_staged,
        preempted=res.preempted,
        details={
            "used_cmplog": cmplog_bin.is_file(),
            "used_dict": dict_file is not None,
            "returncode": res.returncode,
            "timed_out": res.timed_out,
            "oom_killed": res.oom_killed,
        },
    )
