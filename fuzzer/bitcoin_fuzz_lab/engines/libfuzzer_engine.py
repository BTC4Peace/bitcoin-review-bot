"""libFuzzer-nosan high-throughput exploration engine."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name
from bitcoin_fuzz_lab.engines.base import (
    EngineSlotResult,
    export_files_by_sha256,
    find_dict_file,
    find_qa_seed_dir,
    parse_libfuzzer_runs,
    shared_corpus_dir,
    staging_crashes_dir,
    staging_seeds_dir,
)
from bitcoin_fuzz_lab.git_builder import resolve_binary
from bitcoin_fuzz_lab.process_guard import clean_fuzz_env, run_guarded_subprocess

logger = logging.getLogger("bitcoin_fuzz_lab.engines.libfuzzer")


def _is_addrman_target(target: str) -> bool:
    return "addrman" in target or target.startswith("address_")


def run_libfuzzer_slot(
    config: FuzzerConfig,
    *,
    target: str,
    worktree_dir: Path,
    slot_duration_s: int | None = None,
    fuzz_bin_path: Path | None = None,
    preempt_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> EngineSlotResult:
    """Execute one bounded libFuzzer-nosan slot with dictionary and multi-worker flags."""
    safe_target = validate_target_name(target)
    started = time.monotonic()

    fuzz_bin = fuzz_bin_path or resolve_binary(
        Path(config.data_dir) / "build_fuzz_nosan" / "bin" / "fuzz"
    )
    if not fuzz_bin.is_file():
        return EngineSlotResult(
            engine="libfuzzer",
            target=safe_target,
            ok=True,
            skipped_reason="missing_build_fuzz_nosan",
        )

    slot_s = max(1, int(slot_duration_s or config.slot_duration_s))
    cores = max(1, int(config.fuzz_cores))

    work_root = Path(config.work_dir) / "libfuzzer" / safe_target
    work_corpus = work_root / "work"
    art_dir = work_root / "artifacts"
    work_corpus.mkdir(parents=True, exist_ok=True)
    art_dir.mkdir(parents=True, exist_ok=True)

    dict_file = find_dict_file(Path(config.qa_assets_dir), safe_target)
    qa_seed_dir = find_qa_seed_dir(Path(config.qa_assets_dir), safe_target)
    corp_dir = shared_corpus_dir(config, safe_target)

    cmd: list[str] = [
        str(fuzz_bin),
        f"-max_total_time={slot_s}",
        f"-jobs={cores}",
        f"-workers={cores}",
        "-max_len=65536",
        f"-rss_limit_mb={config.fuzz_rss_limit_mb}",
        "-reload=0",
        f"-artifact_prefix={art_dir}/",
    ]
    if dict_file is not None:
        cmd.append(f"-dict={dict_file}")

    cmd.append(str(work_corpus))
    if qa_seed_dir is not None:
        cmd.append(str(qa_seed_dir))
    if corp_dir.is_dir() and any(p.is_file() for p in corp_dir.iterdir()):
        cmd.append(str(corp_dir))

    if _is_addrman_target(safe_target):
        cmd.extend(["--", "--checkaddrman=5"])

    env = clean_fuzz_env(extra_env={"FUZZ": safe_target})

    try:
        res = run_guarded_subprocess(
            cmd,
            cwd=worktree_dir if worktree_dir.is_dir() else fuzz_bin.parent,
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
            engine="libfuzzer",
            target=safe_target,
            ok=False,
            duration_s=round(time.monotonic() - started, 3),
            skipped_reason="libfuzzer_exec_error",
            details={"error": str(exc)},
        )

    execs = parse_libfuzzer_runs(res.output)
    new_seeds = export_files_by_sha256(
        [work_corpus],
        staging_seeds_dir(config, "libfuzzer", safe_target),
    )
    crashes_staged = export_files_by_sha256(
        [art_dir],
        staging_crashes_dir(config, "libfuzzer", safe_target),
    )

    ok = (not res.preempted) and (not res.timed_out) and (not res.oom_killed) and (
        res.returncode == 0 or crashes_staged > 0
    )
    return EngineSlotResult(
        engine="libfuzzer",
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
