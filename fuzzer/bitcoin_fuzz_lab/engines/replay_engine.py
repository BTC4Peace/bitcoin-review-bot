"""Cross-engine corpus merge, ASan/UBSan/LSan + Valgrind + nondeterminism replay, and crash minimization."""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.engines.base import (
    EngineSlotResult,
    find_qa_seed_dir,
    parse_libfuzzer_runs,
    shared_corpus_dir,
    staging_crashes_dir,
    staging_seeds_dir,
)
from bitcoin_fuzz_lab.git_builder import resolve_binary
from bitcoin_fuzz_lab.process_guard import clean_fuzz_env, run_guarded_subprocess
from bitcoin_fuzz_lab.webhook import DiscordWebhookNotifier

logger = logging.getLogger("bitcoin_fuzz_lab.engines.replay")

MAX_VALGRIND_SEEDS_PER_TARGET = 64
_LSAN_PROBE_LOCK = threading.Lock()
_LSAN_PROBE_RESULT: bool | None = None


def reset_lsan_probe_cache() -> None:
    """Reset cached LSan ptrace probe result (used by unit tests)."""
    global _LSAN_PROBE_RESULT
    with _LSAN_PROBE_LOCK:
        _LSAN_PROBE_RESULT = None


def build_sanitizer_env(
    worktree_dir: Path,
    *,
    detect_leaks: bool = False,
    target: str = "",
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build sanitized ASan/UBSan/LSan runtime environment via clean_fuzz_env."""
    env_vars: dict[str, str] = {
        "ASAN_OPTIONS": (
            f"detect_leaks={1 if detect_leaks else 0}:"
            "detect_stack_use_after_return=1:"
            "check_initialization_order=1:"
            "strict_init_order=1:"
            "abort_on_error=1"
        ),
        "QT_QPA_PLATFORM": "minimal",
    }
    if detect_leaks:
        lsan_supp = worktree_dir / "test" / "sanitizer_suppressions" / "lsan"
        if lsan_supp.is_file():
            env_vars["LSAN_OPTIONS"] = f"suppressions={lsan_supp}:print_suppressions=0"
        else:
            env_vars["LSAN_OPTIONS"] = "print_suppressions=0"

    ubsan_supp = worktree_dir / "test" / "sanitizer_suppressions" / "ubsan"
    if ubsan_supp.is_file():
        env_vars["UBSAN_OPTIONS"] = (
            f"suppressions={ubsan_supp}:print_stacktrace=1:halt_on_error=1:report_error_type=1"
        )
    else:
        env_vars["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1:report_error_type=1"

    symbolizer = ""
    for cand in ("/usr/bin/llvm-symbolizer-20", "/usr/bin/llvm-symbolizer"):
        if Path(cand).exists():
            symbolizer = cand
            break
    if not symbolizer:
        symbolizer = shutil.which("llvm-symbolizer-20") or shutil.which("llvm-symbolizer") or ""
    if symbolizer:
        env_vars["ASAN_SYMBOLIZER_PATH"] = symbolizer
        env_vars["UBSAN_SYMBOLIZER_PATH"] = symbolizer
        env_vars["LSAN_SYMBOLIZER_PATH"] = symbolizer
        env_vars["MSAN_SYMBOLIZER_PATH"] = symbolizer

    if target:
        env_vars["FUZZ"] = target
    if extra_env:
        env_vars.update(extra_env)
    return clean_fuzz_env(extra_env=env_vars)


def probe_lsan_supported(fuzz_san_bin: Path, worktree_dir: Path) -> bool:
    """Auto-probe once whether LeakSanitizer works in this container (requires ptrace)."""
    global _LSAN_PROBE_RESULT
    with _LSAN_PROBE_LOCK:
        if _LSAN_PROBE_RESULT is not None:
            return _LSAN_PROBE_RESULT

    if not fuzz_san_bin.is_file():
        return False

    env = build_sanitizer_env(worktree_dir, detect_leaks=True)
    try:
        res = run_guarded_subprocess(
            [str(fuzz_san_bin), "--help"],
            cwd=worktree_dir if worktree_dir.is_dir() else fuzz_san_bin.parent,
            env=env,
            timeout_s=10.0,
            low_priority=True,
            max_ram_gb=0.0,
            min_host_free_ram_gb=0.0,
        )
        low_out = (res.output or "").lower()
        lsan_fatal = (
            "leaksanitizer has encountered a fatal error" in low_out
            or "ptrace" in low_out
            or "stoptheworld" in low_out
        )
        supported = (not res.timed_out) and (res.returncode == 0) and (not lsan_fatal)
    except OSError:
        supported = False

    with _LSAN_PROBE_LOCK:
        _LSAN_PROBE_RESULT = supported
    logger.info(
        "LSan auto-probe (%s): %s",
        fuzz_san_bin.name,
        "enabled (detect_leaks=1)" if supported else "disabled (container ptrace unavailable)",
    )
    return supported


def _minimize_and_record_crash(
    *,
    config: FuzzerConfig,
    crash_path: Path,
    origin_engine: str,
    target: str,
    target_sha: str,
    ref_label: str,
    fuzz_san_bin: Path,
    worktree_dir: Path,
    env: dict[str, str],
    initial_trace: str,
    build_flags: str,
    crash_vault: CrashVault | None,
    webhook: DiscordWebhookNotifier | None,
    preempt_event: threading.Event | None,
    stop_event: threading.Event | None,
) -> bool:
    """Reproduce, minimize, verify determinism, and persist a crash artifact."""
    cwd = worktree_dir if worktree_dir.is_dir() else fuzz_san_bin.parent
    repro_res = run_guarded_subprocess(
        [str(fuzz_san_bin), str(crash_path)],
        cwd=cwd,
        env=env,
        timeout_s=30.0,
        low_priority=True,
        max_ram_gb=float(config.max_ram_gb),
        min_host_free_ram_gb=float(config.min_host_free_ram_gb),
        preempt_event=preempt_event,
        stop_event=stop_event,
    )
    if repro_res.preempted:
        return False
    reproduced = (not repro_res.timed_out) and (repro_res.returncode != 0)
    trace_text = repro_res.output or initial_trace

    tmp_min_dir = Path(tempfile.mkdtemp(prefix=f"min_{target}_", dir=str(Path(config.tmp_dir))))
    try:
        min_art = tmp_min_dir / f"min_{crash_path.name}"
        if reproduced:
            run_guarded_subprocess(
                [
                    str(fuzz_san_bin),
                    "-minimize_crash=1",
                    "-max_total_time=30",
                    f"-exact_artifact_path={min_art}",
                    str(crash_path),
                ],
                cwd=cwd,
                env=env,
                timeout_s=35.0,
                low_priority=True,
                max_ram_gb=float(config.max_ram_gb),
                min_host_free_ram_gb=float(config.min_host_free_ram_gb),
                preempt_event=preempt_event,
                stop_event=stop_event,
            )
        final_art = min_art if (min_art.is_file() and min_art.stat().st_size > 0) else crash_path

        # Determinism check on final artifact
        deterministic = reproduced
        if reproduced:
            det_res = run_guarded_subprocess(
                [str(fuzz_san_bin), str(final_art)],
                cwd=cwd,
                env=env,
                timeout_s=30.0,
                low_priority=True,
                max_ram_gb=float(config.max_ram_gb),
                min_host_free_ram_gb=float(config.min_host_free_ram_gb),
                preempt_event=preempt_event,
                stop_event=stop_event,
            )
            deterministic = (not det_res.timed_out) and (det_res.returncode != 0)
            if det_res.output:
                trace_text = det_res.output

        repro_bytes = final_art.read_bytes()
        if crash_vault is not None:
            repro_cmd = f"FUZZ={target} {fuzz_san_bin} <reproducer.bin>"
            rec, is_new = crash_vault.record_crash(
                engine=origin_engine,
                target=target,
                target_sha=target_sha,
                ref_label=ref_label,
                trace_text=trace_text,
                repro_bytes=repro_bytes,
                deterministic=deterministic,
                build_flags=build_flags,
                repro_cmd=repro_cmd,
            )
            if webhook is not None:
                webhook.notify_crash(rec, is_new=is_new)
        return True
    finally:
        shutil.rmtree(tmp_min_dir, ignore_errors=True)


def run_replay_slot(
    config: FuzzerConfig,
    *,
    target: str,
    worktree_dir: Path,
    target_sha: str = "",
    ref_label: str = "master",
    crash_vault: CrashVault | None = None,
    webhook: DiscordWebhookNotifier | None = None,
    preempt_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> EngineSlotResult:
    """Merge cross-engine seeds and replay on ASan/UBSan/LSan, Valgrind, and FUZZ_NONDETERMINISM=1."""
    safe_target = validate_target_name(target)
    started = time.monotonic()

    nosan_bin = resolve_binary(Path(config.data_dir) / "build_fuzz_nosan" / "bin" / "fuzz")
    san_bin = resolve_binary(Path(config.data_dir) / "build_fuzz_san" / "bin" / "fuzz")
    vg_bin = resolve_binary(Path(config.data_dir) / "build_valgrind" / "bin" / "fuzz")

    if not san_bin.is_file() and not nosan_bin.is_file():
        return EngineSlotResult(
            engine="replay",
            target=safe_target,
            ok=True,
            skipped_reason="missing_fuzz_builds",
        )

    Path(config.tmp_dir).mkdir(parents=True, exist_ok=True)
    corp_dir = shared_corpus_dir(config, safe_target)
    corp_dir.mkdir(parents=True, exist_ok=True)

    # 1. Cross-engine corpus merge (qa-assets + AFL++ + Honggfuzz + libFuzzer -> corpora_dir/<target>)
    before_names = {p.name for p in corp_dir.iterdir() if p.is_file()}
    source_dirs: list[Path] = []
    qa_seed_dir = find_qa_seed_dir(Path(config.qa_assets_dir), safe_target)
    if qa_seed_dir is not None:
        source_dirs.append(qa_seed_dir)
    for eng in ("afl", "honggfuzz", "libfuzzer"):
        sdir = staging_seeds_dir(config, eng, safe_target)
        if sdir.is_dir() and any(p.is_file() for p in sdir.iterdir()):
            source_dirs.append(sdir)

    merge_bin = nosan_bin if nosan_bin.is_file() else san_bin
    cwd = worktree_dir if worktree_dir.is_dir() else merge_bin.parent
    merge_env = clean_fuzz_env(extra_env={"FUZZ": safe_target})

    if source_dirs and merge_bin.is_file():
        merge_cmd = [
            str(merge_bin),
            "-merge=1",
            "-set_cover_merge=1",
            "-prefer_small=1",
            str(corp_dir),
            *[str(d) for d in source_dirs],
        ]
        merge_res = run_guarded_subprocess(
            merge_cmd,
            cwd=cwd,
            env=merge_env,
            timeout_s=120.0,
            low_priority=True,
            max_ram_gb=float(config.max_ram_gb),
            min_host_free_ram_gb=float(config.min_host_free_ram_gb),
            preempt_event=preempt_event,
            stop_event=stop_event,
        )
        if merge_res.preempted:
            return EngineSlotResult(
                engine="replay",
                target=safe_target,
                ok=False,
                duration_s=round(time.monotonic() - started, 3),
                preempted=True,
            )

    after_files = [p for p in corp_dir.iterdir() if p.is_file()]
    new_seed_files = [p for p in after_files if p.name not in before_names]
    new_seeds_count = len(new_seed_files)

    # Clear staged seeds after merge attempt so future slots only track incremental growth
    for eng in ("afl", "honggfuzz", "libfuzzer"):
        sdir = staging_seeds_dir(config, eng, safe_target)
        if sdir.is_dir():
            for fp in sdir.iterdir():
                if fp.is_file():
                    try:
                        fp.unlink()
                    except OSError:
                        pass

    lsan_ok = False
    san_execs = 0
    crashes_found = 0
    valgrind_checked = 0
    nondeterminism_ok = True
    tmp_work = Path(tempfile.mkdtemp(prefix=f"replay_{safe_target}_", dir=str(config.tmp_dir)))

    try:
        san_art_dir = tmp_work / "san_artifacts"
        san_art_dir.mkdir(parents=True, exist_ok=True)

        # 2. Replay newly merged seeds + staged crashes on build_fuzz_san
        if san_bin.is_file():
            lsan_ok = probe_lsan_supported(san_bin, worktree_dir)
            san_env = build_sanitizer_env(
                worktree_dir,
                detect_leaks=lsan_ok,
                target=safe_target,
            )

            # Replay staged crash artifacts from AFL++ / Honggfuzz / libFuzzer first
            for eng in ("afl", "honggfuzz", "libfuzzer"):
                cdir = staging_crashes_dir(config, eng, safe_target)
                if not cdir.is_dir():
                    continue
                for cp in sorted(cdir.iterdir(), key=lambda p: p.name):
                    if not cp.is_file():
                        continue
                    if preempt_event is not None and preempt_event.is_set():
                        return EngineSlotResult(
                            engine="replay",
                            target=safe_target,
                            ok=False,
                            duration_s=round(time.monotonic() - started, 3),
                            new_seeds=new_seeds_count,
                            crashes_found=crashes_found,
                            preempted=True,
                        )
                    ok_rec = _minimize_and_record_crash(
                        config=config,
                        crash_path=cp,
                        origin_engine=eng,
                        target=safe_target,
                        target_sha=target_sha,
                        ref_label=ref_label,
                        fuzz_san_bin=san_bin,
                        worktree_dir=worktree_dir,
                        env=san_env,
                        initial_trace="",
                        build_flags=f"build_fuzz_san(lsan={int(lsan_ok)})",
                        crash_vault=crash_vault,
                        webhook=webhook,
                        preempt_event=preempt_event,
                        stop_event=stop_event,
                    )
                    if ok_rec:
                        crashes_found += 1
                    try:
                        cp.unlink()
                    except OSError:
                        pass

            # Replay newly merged seeds (or full corpus dir if seeds exist)
            replay_target_dir: Path | None = None
            if new_seed_files:
                new_dir = tmp_work / "new_seeds"
                new_dir.mkdir(parents=True, exist_ok=True)
                for sf in new_seed_files:
                    shutil.copy2(sf, new_dir / sf.name)
                replay_target_dir = new_dir
            elif any(corp_dir.iterdir()):
                replay_target_dir = corp_dir

            if replay_target_dir is not None:
                san_res = run_guarded_subprocess(
                    [
                        str(san_bin),
                        "-runs=1",
                        f"-rss_limit_mb={config.fuzz_rss_limit_mb}",
                        f"-artifact_prefix={san_art_dir}/",
                        str(replay_target_dir),
                    ],
                    cwd=cwd,
                    env=san_env,
                    timeout_s=float(config.slot_duration_s),
                    low_priority=True,
                    max_ram_gb=float(config.max_ram_gb),
                    min_host_free_ram_gb=float(config.min_host_free_ram_gb),
                    preempt_event=preempt_event,
                    stop_event=stop_event,
                )
                if san_res.preempted:
                    return EngineSlotResult(
                        engine="replay",
                        target=safe_target,
                        ok=False,
                        duration_s=round(time.monotonic() - started, 3),
                        new_seeds=new_seeds_count,
                        crashes_found=crashes_found,
                        preempted=True,
                    )
                san_execs += parse_libfuzzer_runs(san_res.output)
                if san_res.returncode != 0 or san_res.timed_out:
                    arts = sorted(p for p in san_art_dir.iterdir() if p.is_file())
                    for art in arts[:3]:
                        if _minimize_and_record_crash(
                            config=config,
                            crash_path=art,
                            origin_engine="replay_san",
                            target=safe_target,
                            target_sha=target_sha,
                            ref_label=ref_label,
                            fuzz_san_bin=san_bin,
                            worktree_dir=worktree_dir,
                            env=san_env,
                            initial_trace=san_res.output,
                            build_flags=f"build_fuzz_san(lsan={int(lsan_ok)})",
                            crash_vault=crash_vault,
                            webhook=webhook,
                            preempt_event=preempt_event,
                            stop_event=stop_event,
                        ):
                            crashes_found += 1

            # 3. FUZZ_NONDETERMINISM=1 (-runs=1 check)
            nd_dir = replay_target_dir or corp_dir
            if any(nd_dir.iterdir()):
                nd_env = dict(san_env)
                nd_env["FUZZ_NONDETERMINISM"] = "1"
                nd_res = run_guarded_subprocess(
                    [str(san_bin), "-runs=1", str(nd_dir)],
                    cwd=cwd,
                    env=nd_env,
                    timeout_s=60.0,
                    low_priority=True,
                    max_ram_gb=float(config.max_ram_gb),
                    min_host_free_ram_gb=float(config.min_host_free_ram_gb),
                    preempt_event=preempt_event,
                    stop_event=stop_event,
                )
                if nd_res.preempted:
                    return EngineSlotResult(
                        engine="replay",
                        target=safe_target,
                        ok=False,
                        duration_s=round(time.monotonic() - started, 3),
                        new_seeds=new_seeds_count,
                        crashes_found=crashes_found,
                        preempted=True,
                    )
                if nd_res.returncode != 0 or nd_res.timed_out:
                    nondeterminism_ok = False
                    if crash_vault is not None:
                        rec, is_new = crash_vault.record_crash(
                            engine="replay_nondeterminism",
                            target=safe_target,
                            target_sha=target_sha,
                            ref_label=ref_label,
                            trace_text=nd_res.output or "FUZZ_NONDETERMINISM=1 failure",
                            repro_bytes=None,
                            deterministic=False,
                            build_flags="FUZZ_NONDETERMINISM=1",
                            repro_cmd=f"FUZZ_NONDETERMINISM=1 FUZZ={safe_target} {san_bin} -runs=1 {nd_dir}",
                        )
                        if webhook is not None:
                            webhook.notify_crash(rec, is_new=is_new)
                        crashes_found += 1

        # 4. Valgrind replay (up to 64 smallest new seeds when enabled)
        if config.valgrind_replay_enabled and vg_bin.is_file():
            pool = new_seed_files if new_seed_files else after_files
            if pool:
                pool_sorted = sorted(pool, key=lambda p: (p.stat().st_size, p.name))
                subset = pool_sorted[:MAX_VALGRIND_SEEDS_PER_TARGET]
                vg_dir = tmp_work / "vg_seeds"
                vg_dir.mkdir(parents=True, exist_ok=True)
                for idx, sf in enumerate(subset):
                    shutil.copy2(sf, vg_dir / f"{idx:03d}_{sf.name}")
                valgrind_checked = len(subset)
                vg_env = clean_fuzz_env(extra_env={"FUZZ": safe_target})
                try:
                    vg_res = run_guarded_subprocess(
                        [
                            "valgrind",
                            "--quiet",
                            "--error-exitcode=1",
                            "--leak-check=no",
                            str(vg_bin),
                            str(vg_dir),
                        ],
                        cwd=cwd,
                        env=vg_env,
                        timeout_s=float(config.slot_duration_s),
                        low_priority=True,
                        max_ram_gb=float(config.max_ram_gb),
                        min_host_free_ram_gb=float(config.min_host_free_ram_gb),
                        preempt_event=preempt_event,
                        stop_event=stop_event,
                    )
                except OSError as exc:
                    logger.debug("valgrind unavailable: %s", exc)
                else:
                    if vg_res.preempted:
                        return EngineSlotResult(
                            engine="replay",
                            target=safe_target,
                            ok=False,
                            duration_s=round(time.monotonic() - started, 3),
                            new_seeds=new_seeds_count,
                            crashes_found=crashes_found,
                            preempted=True,
                        )
                    if vg_res.returncode != 0 or vg_res.timed_out:
                        crashes_found += 1
                        if crash_vault is not None:
                            rec, is_new = crash_vault.record_crash(
                                engine="valgrind",
                                target=safe_target,
                                target_sha=target_sha,
                                ref_label=ref_label,
                                trace_text=vg_res.output or "valgrind error",
                                repro_bytes=None,
                                deterministic=True,
                                build_flags="build_valgrind",
                                repro_cmd=(
                                    f"FUZZ={safe_target} valgrind --quiet --error-exitcode=1 "
                                    f"{vg_bin} <seed_dir>"
                                ),
                            )
                            if webhook is not None:
                                webhook.notify_crash(rec, is_new=is_new)

        ok = nondeterminism_ok and (crashes_found == 0)
        return EngineSlotResult(
            engine="replay",
            target=safe_target,
            ok=ok,
            duration_s=round(time.monotonic() - started, 3),
            execs=san_execs,
            new_seeds=new_seeds_count,
            crashes_found=crashes_found,
            preempted=False,
            details={
                "lsan_supported": lsan_ok,
                "valgrind_seeds_checked": valgrind_checked,
                "nondeterminism_ok": nondeterminism_ok,
            },
        )
    finally:
        shutil.rmtree(tmp_work, ignore_errors=True)
