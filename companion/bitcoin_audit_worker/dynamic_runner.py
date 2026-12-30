"""Dynamic build, sanitizer test, mutation, TSan, Valgrind, and deep/idle fuzz runner."""

from __future__ import annotations

import ast
import csv
import difflib
import hashlib
import inspect
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from bitcoin_audit_worker import alt_macro_probe, fuzz_deep_runner, mutation_runner, proc_utils, repro_runner, tsan_matrix_runner
from bitcoin_audit_worker.git_sync import (
    GitCloneManager,
    _remove_tree,
    apply_patch_index,
    run_git,
)
from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer
from bitcoin_audit_worker.proc_utils import (
    DEFAULT_ACTIVE_OOM_WAIT_S,
    DEFAULT_CCACHE_SLOPPINESS,
    DEFAULT_CHILD_OOM_SCORE_ADJ,
    DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_TEST_MAX_FILE_SIZE_MB,
    OOM_GUARD_RETURN_CODE,  # noqa: F401
    RAM_WATCHDOG_POLL_S,
    _effective_ram_limits_mb,  # noqa: F401
    _kill_process_group,
    _tail_utf8,
    call_with_supported_kwargs,
    configure_ram_guard,
    is_host_memory_oom_guarded,
    is_oom_guarded_result,
    read_host_memory_mb,
    read_process_group_rss_mb,
    scrub_subprocess_env,
    set_oom_guard_hook,
    short_job_tmp_dir,
    step_down_build_jobs,
    strip_boost_disabled_lines,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer
from bitcoin_audit_worker.telemetry import TelemetryRecorder, format_snapshot_inline

logger = logging.getLogger("bitcoin_audit_worker.dynamic")

DYNAMIC_SUITES = (
    "ctest_all",
    "unit_stress",
    "functional_all",
    "flake_stress",
    "fuzz_smoke",
    "draft_compile_check",
    "mutation_test",
    "tsan_verify",
    "clang_tidy",
    "nowallet_compile",
    "gcc_compile",
    "valgrind_fuzz",
    "fuzz_coverage",
    "bench_sanity",
    "lint_check",
)
ADVISORY_DYNAMIC_SUITES = frozenset({"mutation_test", "fuzz_coverage", "clang_tidy"})
MAX_TAIL_BYTES = 8_192
MAX_DIFF_WARNINGS = 50
MAX_PATCH_BYTES = 1_048_576
MAX_TEST_HELPER_FUZZ_FANOUT = 15
JOB_RING_BUFFER_SIZE = 32
DEFAULT_SANITIZERS = "address,float-divide-by-zero,integer,undefined"
DEFAULT_LLVM_SYMBOLIZER = "/usr/bin/llvm-symbolizer"

_LSAN_PROBE_LOCK = threading.Lock()
_LSAN_PROBE_RESULT: bool | None = None

_BOOST_SUITE_RE = re.compile(
    r"\bBOOST_(?:FIXTURE_TEST_SUITE|AUTO_TEST_SUITE)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_SAFE_UNIT_SUITE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_/-]{0,127}$")
_SAFE_FUNC_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.py$")
_CONFLICT_MARKER_RE = re.compile(r"leftover conflict marker", re.IGNORECASE)
_SLOW_CANDIDATE_FUNC_SUBSTRINGS = (
    "feature_dbcrash",
    "feature_fee_estimation",
    "feature_txindex_compatibility",
    "migration",
    "backwards_compatibility",
    "feature_pruning",
    "feature_reindex",
    "interface_usdt_",
)
_FUZZ_TARGET_RE = re.compile(
    r"\bFUZZ_TARGET(?:_INIT)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_CTEST_SUMMARY_RE = re.compile(
    r"(\d+)%\s+tests\s+passed,\s+(\d+)\s+tests\s+failed\s+out\s+of\s+(\d+)"
)
_CTEST_FAILED_LINE_RE = re.compile(r"^\s*\d+\s*-\s*([^\s(]+)")
_DIAG_LINE_RE = re.compile(
    r"^(.*?):(\d+):(?:\d+:)?\s*(warning:|error:.*\[[^\]]*-Werror[^\]]*\])\s*(.*)$",
    re.IGNORECASE,
)
_LIBFUZZER_DONE_RE = re.compile(r"Done\s+(\d+)\s+runs")
_LIBFUZZER_STAT_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")
_PURE_FUZZ_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/fuzz/[^/]+\.cpp$")
_PURE_UNIT_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/[^/]+_tests\.cpp$")
_QT_UNIT_CPP_RE = re.compile(r"^src/qt/test/.+\.(?:cpp|h|hpp|hh|cc|cxx)$", re.IGNORECASE)
_QT_LOCALE_TS_RE = re.compile(r"^src/qt/locale/.+\.ts$")
_DBCRASH_RELEVANT_PREFIXES = (
    "src/dbwrapper",
    "src/txdb",
    "src/leveldb/",
    "src/validation",
    "src/coins",
    "src/flatfile",
    "src/index/",
    "src/node/blockstorage",
    "src/node/chainstate",
    "src/node/coinstats",
    "src/node/utxo_snapshot",
    "src/kernel/chain",
    "src/kernel/coinstats",
    "test/functional/feature_dbcrash.py",
)


def is_dbcrash_relevant(changed_files: Sequence[str] | None) -> bool:
    """Return True if changed_files touches DB, LevelDB, coins, chainstate, or feature_dbcrash.py."""
    norm = [_normalize_rel_path(p).lower() for p in (changed_files or []) if _normalize_rel_path(p)]
    if not norm:
        return False
    return any(p.startswith(_DBCRASH_RELEVANT_PREFIXES) for p in norm)


def should_exclude_secp256k1_ctest(changed_files: Sequence[str] | None) -> bool:
    """Exclude standalone secp256k1 ctest targets unless src/secp256k1/ is modified."""
    norm = [_normalize_rel_path(p).lower() for p in (changed_files or []) if _normalize_rel_path(p)]
    if not norm:
        return False
    return not any(p.startswith("src/secp256k1/") for p in norm)


def should_exclude_dbcrash_under_asan(
    changed_files: Sequence[str] | None,
    sanitizers: str,
) -> bool:
    """Match Bitcoin Core ASan CI: unconditionally exclude 60+ min feature_dbcrash.py under ASan.

    When DB/chainstate/coins files changed, feature_dbcrash.py is offloaded to the fast
    non-ASan GCC build via should_run_gcc_dbcrash() instead of starving downstream suites.
    """
    _ = changed_files
    return "address" in (sanitizers or "").lower()


def should_run_gcc_dbcrash(
    changed_files: Sequence[str] | None,
    sanitizers: str,
    *,
    gcc_build_ready: bool,
) -> bool:
    """Return True when feature_dbcrash.py was excluded from ASan and should run on non-ASan GCC."""
    return (
        gcc_build_ready
        and should_exclude_dbcrash_under_asan(changed_files, sanitizers)
        and is_dbcrash_relevant(changed_files)
    )


class DynamicDisabledError(RuntimeError):
    """Raised when dynamic verification is disabled."""


class DynamicConflictError(RuntimeError):
    """Raised when a warm-up or dynamic job is already running."""


@dataclass(frozen=True, slots=True)
class DynamicConfig:
    enabled: bool = True
    worktree_dir: Path = Path("/data/worktrees/dynamic")
    build_dir: Path = Path("/data/build")
    fuzz_build_dir: Path = Path("/data/build-fuzz")
    ccache_dir: Path = Path("/data/ccache")
    fuzz_corpora_dir: Path = Path("/data/fuzz_corpora")
    tmp_dir: Path = Path("/data/tmp")
    tsan_build_dir: Path = Path("/data/build-tsan")
    tsan_libcxx_dir: Path = Path("/opt/tsan-libcxx")
    nowallet_build_dir: Path = Path("/data/build-nowallet")
    gcc_build_dir: Path = Path("/data/build-gcc")
    fuzz_nosan_build_dir: Path = Path("/data/build-fuzz-nosan")
    valgrind_build_dir: Path = Path("/data/build-valgrind")
    cov_build_dir: Path = Path("/data/build-cov")
    fuzz_discovered_dir: Path = Path("/data/fuzz_discovered")
    fuzz_crashes_dir: Path = Path("/data/fuzz_crashes")
    mutation_dir: Path = Path("/data/mutation")
    ccache_max_gb: int = 80
    build_jobs: int = 8
    link_jobs: int = 2
    sanitizers: str = DEFAULT_SANITIZERS
    ctest_jobs: int = 8
    ctest_timeout_s: float = 1200.0
    unit_runs: int = 5
    qt_direct_unit_runs: int = 10
    unit_timeout_s: float = 300.0
    functional_jobs: int = 6
    functional_timeout_factor: int = 2
    functional_timeout_s: float = 2700.0
    flake_runs: int = 10
    flake_jobs: int = 2
    flake_timeout_s: float = 1200.0
    fuzz_enabled: bool = True
    fuzz_jobs: int = 2
    fuzz_seconds_per_target: int = 180
    fuzz_pure_seconds_per_target: int = 300
    fuzz_deep_seconds: int = 300
    fuzz_rss_limit_mb: int = 4096
    fuzz_timeout_s: float = 1200.0
    qa_assets_url: str = "https://github.com/bitcoin-core/qa-assets.git"
    overall_timeout_s: float = 3600.0
    warmup_repo_url: str = "https://github.com/bitcoin/bitcoin.git"
    warmup_branch: str = "master"
    functional_scope: str = "candidate"
    valgrind_new_seeds_only: bool = True
    mutation_enabled: bool = True
    tsan_enabled: bool = False
    tsan_ctest_jobs: int = 2
    tsan_functional_jobs: int = 1
    clang_tidy_enabled: bool = True
    alt_macro_probes_enabled: bool = True
    compile_matrix_enabled: bool = False
    valgrind_fuzz_enabled: bool = True
    fuzz_coverage_enabled: bool = True
    idle_fuzz_enabled: bool = True
    bench_sanity_enabled: bool = False
    repro_verify_enabled: bool = True
    tsan_timeout_s: float = 1200.0
    clang_tidy_timeout_s: float = 120.0
    alt_macro_probe_timeout_s: float = 300.0
    compile_matrix_timeout_s: float = 600.0
    valgrind_timeout_s: float = 900.0
    fuzz_coverage_target_timeout_s: float = 300.0
    mutation_timeout_s: float = 1200.0
    mutation_mutant_timeout_s: float = 90.0
    mutation_max_high_risk: int = 100
    mutation_max_normal: int = 50
    bench_sanity_timeout_s: float = 600.0
    lint_timeout_s: float = 60.0
    max_worker_ram_gb: int = 28
    min_host_free_ram_gb: int = 12
    startup_warmup_delay_s: float = 30.0

    def __post_init__(self) -> None:
        anchor: Path | None = None
        if self.tmp_dir != Path("/data/tmp"):
            anchor = self.tmp_dir.parent
        elif self.build_dir != Path("/data/build"):
            anchor = self.build_dir.parent
        if anchor is None:
            return
        for attr, default_sub in (
            ("worktree_dir", Path("worktrees") / "dynamic"),
            ("build_dir", Path("build")),
            ("fuzz_build_dir", Path("build-fuzz")),
            ("ccache_dir", Path("ccache")),
            ("fuzz_corpora_dir", Path("fuzz_corpora")),
            ("tmp_dir", Path("tmp")),
            ("tsan_build_dir", Path("build-tsan")),
            ("nowallet_build_dir", Path("build-nowallet")),
            ("gcc_build_dir", Path("build-gcc")),
            ("fuzz_nosan_build_dir", Path("build-fuzz-nosan")),
            ("valgrind_build_dir", Path("build-valgrind")),
            ("cov_build_dir", Path("build-cov")),
            ("fuzz_discovered_dir", Path("fuzz_discovered")),
            ("fuzz_crashes_dir", Path("fuzz_crashes")),
            ("mutation_dir", Path("mutation")),
        ):
            if getattr(self, attr) == Path("/data") / default_sub:
                object.__setattr__(self, attr, anchor / default_sub)


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _merge_fuzz_coverage_refresh(
    prefilter_res: Mapping[str, Any],
    prefilter_lines: Mapping[str, set[int]],
    post_res: Mapping[str, Any],
    post_lines: Mapping[str, set[int]],
    changed_lines_by_file: Mapping[str, set[int]],
    *,
    worktree_dir: Path | None = None,
) -> tuple[dict[str, Any], dict[str, set[int]]]:
    """Union pre-filter and post-merge fuzz coverage so target capping never drops hits."""
    merged_res: dict[str, Any] = dict(post_res)
    merged_res["elapsed_s"] = round(
        float(prefilter_res.get("elapsed_s", 0.0) or 0.0)
        + float(post_res.get("elapsed_s", 0.0) or 0.0),
        3,
    )
    for meta_key in (
        "targets_checked",
        "targets_reaching_changed_files",
        "targets_filtered_out",
        "targets_pinned",
        "targets_deferred_by_cap",
        "target_hits",
        "prefilter_complete",
    ):
        if meta_key in prefilter_res:
            merged_res[meta_key] = prefilter_res[meta_key]

    pre_norm_lines: dict[str, set[int]] = {}
    for raw_rel, lines_set in prefilter_lines.items():
        norm_rel = _normalize_rel_path(raw_rel)
        if norm_rel:
            pre_norm_lines.setdefault(norm_rel, set()).update(
                int(ln) for ln in lines_set if int(ln) > 0
            )

    post_norm_lines: dict[str, set[int]] = {}
    for raw_rel, lines_set in post_lines.items():
        norm_rel = _normalize_rel_path(raw_rel)
        if norm_rel:
            post_norm_lines.setdefault(norm_rel, set()).update(
                int(ln) for ln in lines_set if int(ln) > 0
            )

    merged_lines: dict[str, set[int]] = {k: set(v) for k, v in pre_norm_lines.items()}
    for norm_rel, lines_set in post_norm_lines.items():
        merged_lines.setdefault(norm_rel, set()).update(lines_set)

    filtered_changed: dict[str, set[int]] = {}
    has_prefilter_only_changed_hits = False
    for raw_rel, raw_chg in changed_lines_by_file.items():
        norm_rel = _normalize_rel_path(raw_rel)
        if not norm_rel:
            continue
        chg_set = {int(ln) for ln in raw_chg if int(ln) > 0}
        if worktree_dir is not None and chg_set:
            chg_set = fuzz_deep_runner.filter_cpp_comment_and_blank_lines(
                worktree_dir,
                norm_rel,
                chg_set,
            )
        if not chg_set:
            continue
        filtered_changed[norm_rel] = chg_set
        if (pre_norm_lines.get(norm_rel, set()) & chg_set) - post_norm_lines.get(norm_rel, set()):
            has_prefilter_only_changed_hits = True

    if has_prefilter_only_changed_hits:
        total_lines = 0
        covered_lines = 0
        uncovered_hunks: list[dict[str, Any]] = []
        for norm_rel in sorted(filtered_changed):
            chg_set = filtered_changed[norm_rel]
            cov_set = merged_lines.get(norm_rel, set())
            hit_set = chg_set & cov_set
            miss_lines = sorted(chg_set - cov_set)
            total_lines += len(chg_set)
            covered_lines += len(hit_set)
            if miss_lines:
                uncovered_hunks.append({"file": norm_rel, "lines": miss_lines})
        merged_res["changed_lines_total"] = total_lines
        merged_res["changed_lines_covered"] = covered_lines
        merged_res["coverage_pct"] = (
            round(100.0 * covered_lines / total_lines, 1) if total_lines > 0 else 0.0
        )
        merged_res["uncovered_hunks"] = uncovered_hunks

    return merged_res, merged_lines


def reset_lsan_probe_cache() -> None:
    """Reset cached LSan ptrace probe result (used by unit tests)."""
    global _LSAN_PROBE_RESULT
    with _LSAN_PROBE_LOCK:
        _LSAN_PROBE_RESULT = None


def probe_lsan_supported(
    probe_binary: Path,
    worktree_dir: Path,
    config: DynamicConfig,
) -> bool:
    """Auto-probe once whether LeakSanitizer works in this container (requires ptrace)."""
    global _LSAN_PROBE_RESULT
    if "address" not in (config.sanitizers or "").lower():
        return False
    with _LSAN_PROBE_LOCK:
        if _LSAN_PROBE_RESULT is not None:
            return _LSAN_PROBE_RESULT
    if not probe_binary.is_file():
        return False
    env = build_sanitizer_env(worktree_dir, config, detect_leaks=True)
    try:
        rc, out, timed_out, _ = _run_subprocess(
            [str(probe_binary), "--help"],
            cwd=worktree_dir,
            env=env,
            timeout_s=10.0,
            low_priority=True,
        )
    except OSError:
        supported = False
    else:
        low_out = (out or "").lower()
        lsan_fatal = (
            "leaksanitizer has encountered a fatal error" in low_out
            or "ptrace" in low_out
            or "stoptheworld" in low_out
        )
        supported = (not timed_out) and (rc == 0) and (not lsan_fatal)
    with _LSAN_PROBE_LOCK:
        _LSAN_PROBE_RESULT = supported
    logger.info(
        "LSan auto-probe (%s): %s",
        probe_binary.name,
        "enabled (detect_leaks=1)" if supported else "disabled (container ptrace unavailable)",
    )
    return supported


_SENSITIVE_ENV_SUBSTRINGS = proc_utils._SENSITIVE_ENV_SUBSTRINGS


def build_sanitizer_env(
    worktree_dir: Path,
    config: DynamicConfig,
    *,
    detect_leaks: bool = False,
) -> dict[str, str]:
    """Build runtime environment with ASan/LSan/UBSan options, symbolizer, Qt minimal, and ccache."""
    env = scrub_subprocess_env()
    env["ASAN_OPTIONS"] = (
        f"detect_leaks={1 if detect_leaks else 0}:"
        "detect_stack_use_after_return=1:"
        "check_initialization_order=1:"
        "strict_init_order=1:"
        "abort_on_error=1"
    )
    if detect_leaks:
        lsan_supp = worktree_dir / "test" / "sanitizer_suppressions" / "lsan"
        if lsan_supp.is_file():
            env["LSAN_OPTIONS"] = f"suppressions={lsan_supp}:print_suppressions=0"
        else:
            env["LSAN_OPTIONS"] = "print_suppressions=0"
    suppressions_path = worktree_dir / "test" / "sanitizer_suppressions" / "ubsan"
    env["UBSAN_OPTIONS"] = (
        f"suppressions={suppressions_path}:"
        "print_stacktrace=1:"
        "halt_on_error=1:"
        "report_error_type=1"
    )
    symbolizer = ""
    if Path(DEFAULT_LLVM_SYMBOLIZER).exists():
        symbolizer = DEFAULT_LLVM_SYMBOLIZER
    else:
        which_sym = shutil.which("llvm-symbolizer")
        if which_sym:
            symbolizer = which_sym
        elif os.environ.get("LLVM_SYMBOLIZER_PATH"):
            symbolizer = os.environ["LLVM_SYMBOLIZER_PATH"]
    if symbolizer:
        env["ASAN_SYMBOLIZER_PATH"] = symbolizer
        env["UBSAN_SYMBOLIZER_PATH"] = symbolizer
        env["MSAN_SYMBOLIZER_PATH"] = symbolizer
        env["LSAN_SYMBOLIZER_PATH"] = symbolizer

    env["QT_QPA_PLATFORM"] = "minimal"
    env["CCACHE_DIR"] = str(config.ccache_dir)
    env["CCACHE_MAXSIZE"] = f"{config.ccache_max_gb}G"
    env["CCACHE_COMPILERCHECK"] = "content"
    env["CCACHE_SLOPPINESS"] = DEFAULT_CCACHE_SLOPPINESS
    return env


def check_ram_guard(
    root_pid: int | None,
    *,
    max_ram_gb: float,
    min_host_free_ram_gb: float,
) -> tuple[bool, str]:
    """Check whether child RSS or host MemAvailable breached the configured RAM guard."""
    return proc_utils.check_ram_guard(
        root_pid,
        max_ram_gb=max_ram_gb,
        min_host_free_ram_gb=min_host_free_ram_gb,
        read_host_memory_fn=read_host_memory_mb,
        read_rss_fn=read_process_group_rss_mb,
    )


def wait_for_host_memory(
    min_host_free_ram_gb: float,
    *,
    max_wait_s: float = 30.0,
    suite_name: str = "",
    stop_event: threading.Event | None = None,
) -> tuple[bool, str]:
    """Pre-suite memory gate: wait briefly for host MemAvailable to meet reserve before launching."""
    return proc_utils.wait_for_host_memory(
        min_host_free_ram_gb,
        max_wait_s=max_wait_s,
        suite_name=suite_name,
        stop_event=stop_event,
        read_host_memory_fn=read_host_memory_mb,
    )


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
) -> tuple[int, str, bool, float]:
    """Run a subprocess with scrubbed env, pre-wrap binary check, bounded capture, and RAM guard."""
    return proc_utils._run_subprocess(
        cmd,
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
        on_line=on_line,
        max_ram_gb=max_ram_gb,
        min_host_free_ram_gb=min_host_free_ram_gb,
        oom_score_adj=oom_score_adj,
        max_file_size_mb=max_file_size_mb,
        max_vmem_mb=max_vmem_mb,
        max_capture_bytes=max_capture_bytes,
        poll_interval_s=RAM_WATCHDOG_POLL_S,
        read_host_memory_fn=read_host_memory_mb,
        check_ram_guard_fn=check_ram_guard,
        kill_fn=_kill_process_group,
        wrap_low_priority_fn=_wrap_low_priority,
        wrap_oom_score_adj_fn=_wrap_oom_score_adj,
    )


def _call_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    on_line: Callable[[str], None] | None = None,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    """Invoke _run_subprocess, forwarding optional kwargs only when the target callable accepts them."""
    return call_with_supported_kwargs(
        _run_subprocess,
        cmd,
        optional_kwargs={
            "on_line": on_line,
            "max_file_size_mb": max_file_size_mb,
        },
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


def _invoke_call_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    on_line: Callable[[str], None] | None = None,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    """Invoke _call_subprocess, forwarding optional kwargs only when _call_subprocess accepts them."""
    return call_with_supported_kwargs(
        _call_subprocess,
        cmd,
        optional_kwargs={
            "on_line": on_line,
            "max_file_size_mb": max_file_size_mb,
        },
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


_CTEST_PROGRESS_RE = re.compile(r"^\s*(\d+)/(\d+)\s+Test\s+#\d+:\s+(\S+)")
_FUNC_PROGRESS_RE = re.compile(
    r"^\s*(\d+)/(\d+)\s+-\s+(.+?)\s+(passed|skipped|failed)\b",
    re.IGNORECASE,
)


def _parse_test_runner_raw_scripts(test_runner_path: Path) -> tuple[list[str], list[str]]:
    """Safely parse raw script-name occurrences from BASE_SCRIPTS and EXTENDED_SCRIPTS via ast.parse."""
    source = test_runner_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(source, filename=str(test_runner_path))

    str_constants: dict[str, str] = {}
    list_nodes: dict[str, ast.AST] = {}

    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        str_constants[target.id] = node.value.value
                    elif target.id in ("BASE_SCRIPTS", "EXTENDED_SCRIPTS"):
                        list_nodes[target.id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                str_constants[node.target.id] = node.value.value
            elif node.target.id in ("BASE_SCRIPTS", "EXTENDED_SCRIPTS"):
                list_nodes[node.target.id] = node.value

    def _resolve_raw(node: ast.AST | None) -> list[str]:
        if node is None:
            return []
        raw_items: list[str] = []
        if isinstance(node, (ast.List, ast.Tuple)):
            for elt in node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    raw_items.append(elt.value)
                elif isinstance(elt, ast.Name) and elt.id in str_constants:
                    raw_items.append(str_constants[elt.id])
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            raw_items.extend(_resolve_raw(node.left))
            raw_items.extend(_resolve_raw(node.right))

        out: list[str] = []
        for item in raw_items:
            parts = item.strip().split()
            if parts:
                out.append(parts[0])
        return out

    return (
        _resolve_raw(list_nodes.get("BASE_SCRIPTS")),
        _resolve_raw(list_nodes.get("EXTENDED_SCRIPTS")),
    )


def parse_test_runner_scripts(test_runner_path: Path) -> tuple[list[str], list[str]]:
    """Safely parse BASE_SCRIPTS and EXTENDED_SCRIPTS from test_runner.py using ast.parse."""
    raw_base, raw_ext = _parse_test_runner_raw_scripts(test_runner_path)
    return list(dict.fromkeys(raw_base)), list(dict.fromkeys(raw_ext))


def _parse_multi_variant_scripts(test_runner_path: Path) -> set[str] | None:
    """Return script names appearing >1 time across BASE_SCRIPTS/EXTENDED_SCRIPTS.

    Returns an empty set if test_runner_path does not exist or parses with no multi-variant
    entries; returns None on read/parse error so callers fail safe and avoid pruning scripts.
    """
    if not test_runner_path.is_file():
        return set()
    try:
        raw_base, raw_ext = _parse_test_runner_raw_scripts(test_runner_path)
    except (OSError, SyntaxError, ValueError):
        return None
    counts: dict[str, int] = {}
    for script in (*raw_base, *raw_ext):
        counts[script] = counts.get(script, 0) + 1
    return {script for script, cnt in counts.items() if cnt > 1}


def extract_boost_test_suites(cpp_path: Path) -> list[str]:
    """Extract all BOOST_FIXTURE_TEST_SUITE and BOOST_AUTO_TEST_SUITE names from a C++ file."""
    text = cpp_path.read_text(encoding="utf-8", errors="replace")
    return list(dict.fromkeys(_BOOST_SUITE_RE.findall(text)))


def extract_fuzz_targets(cpp_path: Path) -> list[str]:
    """Extract all FUZZ_TARGET and FUZZ_TARGET_INIT names from a C++ fuzz file."""
    text = cpp_path.read_text(encoding="utf-8", errors="replace")
    return list(dict.fromkeys(_FUZZ_TARGET_RE.findall(text)))


_NON_BUILD_CONFIG_FILES = frozenset(
    {
        "ruff.toml",
        ".ruff.toml",
        ".clang-format",
        ".editorconfig",
        ".gitattributes",
        ".gitignore",
        ".mailmap",
        ".python-version",
        ".cirrus.yml",
        ".cirrus.star",
        "codeowners",
    }
)
_DEFAULT_LINT_PY_EXCLUDES: tuple[str, ...] = (
    "src/crc32c",
    "src/crypto/ctaes",
    "src/ipc/libmultiprocess",
    "src/leveldb",
    "src/minisketch",
    "src/secp256k1",
    "doc/release-notes/release-notes-*",
)
_SAFE_GIT_EXCLUDE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./*-]{0,127}$")
_RUST_CHAR_LITERAL_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,16}\}|.)|[^'\\\n\r])'"
)
_RUFF_SUMMARY_LINE_RE = re.compile(
    r"^(?:Found \d+ error|\[\*\] |No fixes available\b|\d+ unsafe fix(?:es)? available\b)"
)
_MAX_LINT_PY_EXCLUDES = 32
_MAX_UTIL_RS_BYTES = 262_144
_RUFF_BATCH_SIZE = 500


def _is_ruff_config_path(path: str) -> bool:
    norm = _normalize_rel_path(str(path or ""))
    if not norm or norm.startswith("-") or "\x00" in norm or ".." in norm.split("/"):
        return False
    return norm.rsplit("/", 1)[-1].lower() in ("ruff.toml", ".ruff.toml")


def _has_symlink_component(base_resolved: Path, rel_parts: Sequence[str]) -> bool:
    """Return True if any path component relative to base_resolved is a symlink."""
    cur = base_resolved
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _tokenize_rust(text: str) -> list[tuple[str, str]]:
    """Tokenize Rust source into (kind, value) tokens, skipping comments and char literals.

    Handles // line comments, nested /* /* */ */ block comments, raw strings (r#"..."#),
    byte/C strings, normal strings, and char literals without confusing lifetimes ('static).
    """
    tokens: list[tuple[str, str]] = []
    n = len(text)
    idx = 0
    while idx < n:
        ch = text[idx]
        if ch.isspace():
            idx += 1
            continue
        if ch == "/" and idx + 1 < n and text[idx + 1] == "/":
            nl = text.find("\n", idx + 2)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "/" and idx + 1 < n and text[idx + 1] == "*":
            depth = 1
            idx += 2
            while idx < n and depth > 0:
                if text[idx] == "/" and idx + 1 < n and text[idx + 1] == "*":
                    depth += 1
                    idx += 2
                elif text[idx] == "*" and idx + 1 < n and text[idx + 1] == "/":
                    depth -= 1
                    idx += 2
                else:
                    idx += 1
            continue
        raw_prefix_len = 0
        if ch == "r":
            raw_prefix_len = 1
        elif ch in ("b", "c") and idx + 1 < n and text[idx + 1] == "r":
            raw_prefix_len = 2
        if raw_prefix_len:
            j = idx + raw_prefix_len
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - (idx + raw_prefix_len)
                content_start = j + 1
                close_seq = '"' + ("#" * hashes)
                end_pos = text.find(close_seq, content_start)
                if end_pos == -1:
                    break
                if raw_prefix_len == 1:
                    tokens.append(("str", text[content_start:end_pos]))
                idx = end_pos + len(close_seq)
                continue
        if ch in ("b", "c") and idx + 1 < n and text[idx + 1] == '"':
            idx += 2
            while idx < n:
                if text[idx] == "\\" and idx + 1 < n:
                    idx += 2
                    continue
                if text[idx] == '"':
                    idx += 1
                    break
                idx += 1
            continue
        if ch == "b" and idx + 1 < n and text[idx + 1] == "'":
            m_bchar = _RUST_CHAR_LITERAL_RE.match(text, idx + 1)
            if m_bchar is not None:
                idx = m_bchar.end()
                continue
        if ch == '"':
            start = idx + 1
            idx = start
            while idx < n:
                if text[idx] == "\\" and idx + 1 < n:
                    idx += 2
                    continue
                if text[idx] == '"':
                    tokens.append(("str", text[start:idx]))
                    idx += 1
                    break
                idx += 1
            else:
                break
            continue
        if ch == "'":
            m_char = _RUST_CHAR_LITERAL_RE.match(text, idx)
            if m_char is not None:
                idx = m_char.end()
                continue
            tokens.append(("punct", "'"))
            idx += 1
            continue
        if ch.isalpha() or ch == "_":
            start = idx
            idx += 1
            while idx < n and (text[idx].isalnum() or text[idx] == "_"):
                idx += 1
            tokens.append(("ident", text[start:idx]))
            continue
        tokens.append(("punct", ch))
        idx += 1
    return tokens


def _extract_rust_fn_body_tokens(
    tokens: Sequence[tuple[str, str]],
    fn_name: str,
) -> list[tuple[str, str]] | None:
    """Return balanced `{ ... }` body tokens of `fn <fn_name>(...)`."""
    n = len(tokens)
    idx = 0
    while idx + 2 < n:
        if tokens[idx] == ("ident", "fn") and tokens[idx + 1] == ("ident", fn_name):
            j = idx + 2
            if j < n and tokens[j] == ("punct", "<"):
                angle_depth = 1
                j += 1
                while j < n and angle_depth > 0:
                    if tokens[j] == ("punct", "<"):
                        angle_depth += 1
                    elif tokens[j] == ("punct", ">"):
                        angle_depth -= 1
                    j += 1
            if j < n and tokens[j] == ("punct", "("):
                paren_depth = 1
                j += 1
                while j < n and paren_depth > 0:
                    if tokens[j] == ("punct", "("):
                        paren_depth += 1
                    elif tokens[j] == ("punct", ")"):
                        paren_depth -= 1
                    j += 1
                while j < n and tokens[j] not in (("punct", "{"), ("punct", ";")):
                    j += 1
                if j < n and tokens[j] == ("punct", "{"):
                    body_start = j + 1
                    brace_depth = 1
                    j += 1
                    while j < n and brace_depth > 0:
                        if tokens[j] == ("punct", "{"):
                            brace_depth += 1
                        elif tokens[j] == ("punct", "}"):
                            brace_depth -= 1
                        j += 1
                    if brace_depth == 0:
                        return list(tokens[body_start : j - 1])
        idx += 1
    return None


def _extract_rust_bracket_literals(
    body_tokens: Sequence[tuple[str, str]],
    *,
    require_prefix: bool = True,
) -> list[str]:
    """Extract string literal tokens inside balanced `vec![...]` / `&[...]` (or bare `[...]`)."""
    literals: list[str] = []
    n = len(body_tokens)
    idx = 0
    while idx < n:
        bracket_start: int | None = None
        if require_prefix:
            if (
                idx + 2 < n
                and body_tokens[idx] == ("ident", "vec")
                and body_tokens[idx + 1] == ("punct", "!")
                and body_tokens[idx + 2] == ("punct", "[")
            ):
                bracket_start = idx + 3
            elif (
                idx + 1 < n
                and body_tokens[idx] == ("punct", "&")
                and body_tokens[idx + 1] == ("punct", "[")
            ):
                bracket_start = idx + 2
        elif body_tokens[idx] == ("punct", "["):
            bracket_start = idx + 1

        if bracket_start is None:
            idx += 1
            continue

        j = bracket_start
        depth = 1
        while j < n and depth > 0:
            if body_tokens[j] == ("punct", "["):
                depth += 1
            elif body_tokens[j] == ("punct", "]"):
                depth -= 1
            j += 1
        if depth != 0:
            break
        for kind, val in body_tokens[bracket_start : j - 1]:
            if kind == "str":
                literals.append(val)
        idx = j
    return literals


def _is_safe_git_exclude(raw: str) -> bool:
    if not raw or not _SAFE_GIT_EXCLUDE_RE.fullmatch(raw):
        return False
    parts = raw.split("/")
    if "//" in raw or ".." in parts or "." in parts:
        return False
    return True


def _extract_lint_py_excludes(worktree_dir: Path) -> tuple[str, ...]:
    """Parse Bitcoin Core `util.rs` lint exclusions safely, with static fallback."""
    wt_resolved = worktree_dir.resolve()
    rel_parts = ("test", "lint", "test_runner", "src", "util.rs")
    util_rs = wt_resolved.joinpath(*rel_parts)
    try:
        if _has_symlink_component(wt_resolved, rel_parts):
            return _DEFAULT_LINT_PY_EXCLUDES
        lst = util_rs.lstat()
        if not stat.S_ISREG(lst.st_mode) or lst.st_size > _MAX_UTIL_RS_BYTES:
            return _DEFAULT_LINT_PY_EXCLUDES
        resolved = util_rs.resolve()
        if resolved == wt_resolved or not resolved.is_relative_to(wt_resolved):
            return _DEFAULT_LINT_PY_EXCLUDES
        with resolved.open("rb") as fh:
            raw_bytes = fh.read(_MAX_UTIL_RS_BYTES + 1)
        if len(raw_bytes) > _MAX_UTIL_RS_BYTES:
            return _DEFAULT_LINT_PY_EXCLUDES
        text = raw_bytes.decode("utf-8", errors="replace")
    except OSError:
        return _DEFAULT_LINT_PY_EXCLUDES

    tokens = _tokenize_rust(text)
    subtrees_tokens = _extract_rust_fn_body_tokens(tokens, "get_subtrees")
    if not subtrees_tokens:
        return _DEFAULT_LINT_PY_EXCLUDES

    raw_subtrees = _extract_rust_bracket_literals(subtrees_tokens, require_prefix=True)
    if not raw_subtrees:
        raw_subtrees = _extract_rust_bracket_literals(subtrees_tokens, require_prefix=False)
    subtrees = [entry for entry in raw_subtrees if _is_safe_git_exclude(entry)]
    if not subtrees:
        return _DEFAULT_LINT_PY_EXCLUDES

    extra_excludes: list[str] = []
    defaults_tokens = _extract_rust_fn_body_tokens(tokens, "get_pathspecs_default_excludes")
    if defaults_tokens:
        raw_extra = _extract_rust_bracket_literals(defaults_tokens, require_prefix=True)
        if not raw_extra:
            raw_extra = _extract_rust_bracket_literals(defaults_tokens, require_prefix=False)
        extra_excludes = [entry for entry in raw_extra if _is_safe_git_exclude(entry)]

    combined = list(dict.fromkeys([*subtrees, *extra_excludes]))
    return tuple(combined[:_MAX_LINT_PY_EXCLUDES])


def _filter_safe_worktree_files(
    wt_resolved: Path,
    paths: Sequence[str],
    *,
    suffix: str = "",
) -> list[str]:
    """Keep deduplicated relative paths that exist as non-symlink regular files inside wt_resolved."""
    want_suffix = suffix.lower()
    safe_files: list[str] = []
    seen: set[str] = set()
    for raw_rel in paths:
        rel = _normalize_rel_path(str(raw_rel or ""))
        parts = rel.split("/") if rel else []
        if (
            not rel
            or rel in seen
            or rel.startswith("-")
            or "\x00" in rel
            or "" in parts
            or ".." in parts
            or "." in parts
        ):
            continue
        if want_suffix and not rel.lower().endswith(want_suffix):
            continue
        cand = wt_resolved / rel
        try:
            if _has_symlink_component(wt_resolved, parts) or not cand.is_file():
                continue
            resolved = cand.resolve()
            if resolved == wt_resolved or not resolved.is_relative_to(wt_resolved):
                continue
        except OSError:
            continue
        seen.add(rel)
        safe_files.append(rel)
    return safe_files


def _list_repo_lint_py_files(
    worktree_dir: Path,
    timeout_s: float,
) -> tuple[bool, list[str]]:
    """List tracked non-excluded `.py` files mirroring Bitcoin Core's `lint_py.rs`."""
    wt_resolved = worktree_dir.resolve()
    excludes = _extract_lint_py_excludes(worktree_dir)
    cmd = [
        "-c",
        "core.quotePath=false",
        "ls-files",
        "-z",
        "--",
        "*.py",
        *(f":(exclude){ex}" for ex in excludes),
    ]
    try:
        proc = run_git(
            cmd,
            cwd=worktree_dir,
            timeout_s=min(30.0, max(1.0, timeout_s)),
            check=False,
        )
    except Exception:
        return (False, [])
    if proc.returncode != 0:
        return (False, [])
    raw_entries = [entry for entry in (proc.stdout or "").split("\x00") if entry]
    return (True, _filter_safe_worktree_files(wt_resolved, raw_entries, suffix=".py"))


def _summarize_ruff_exit2_error(
    raw_output: str,
    *,
    worktree_dir: Path | None = None,
) -> str:
    """Compact ruff exit-2 config/CLI failure output into a concise single-line notice."""
    text = raw_output or ""
    if worktree_dir is not None:
        bases: list[Path] = [worktree_dir]
        try:
            bases.append(worktree_dir.resolve())
        except OSError:
            pass
        prefixes: list[str] = []
        for base in bases:
            raw_prefix = str(base).rstrip("/\\")
            if raw_prefix:
                prefixes.append(raw_prefix + "/")
                prefixes.append(raw_prefix + "\\")
                posix_prefix = raw_prefix.replace("\\", "/")
                if posix_prefix != raw_prefix:
                    prefixes.append(posix_prefix + "/")
        for pref in dict.fromkeys(prefixes):
            text = text.replace(pref, "")
    lines: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if re.fullmatch(r"[|^~\s]+", stripped):
            continue
        lines.append(stripped)
    if len(lines) > 1 and lines[0].lower() == "ruff failed":
        lines = lines[1:]
    if not lines:
        return "check ruff.toml syntax or ruff version compatibility"
    joined = re.sub(r"\s+", " ", "; ".join(lines[:6])).strip()
    if len(joined) > 300:
        return joined[:297].rstrip() + "..."
    return joined


def _format_lint_log_detail(lint_res: Mapping[str, Any]) -> str:
    """Format concise log detail for lint_check completion logs."""
    files_checked = int(lint_res.get("files_checked", 0) or 0)
    ruff_warns = len(lint_res.get("ruff_warnings") or ())
    if str(lint_res.get("ruff_scope") or "").strip().lower() == "repo":
        ruff_files = int(lint_res.get("ruff_files_checked", 0) or 0)
        return (
            f"{files_checked} py file(s), "
            f"repo-wide ruff {ruff_files} py, "
            f"{ruff_warns} ruff warn"
        )
    return f"{files_checked} py file(s), {ruff_warns} ruff warn"


_CONTRIB_FUNCTIONAL_TESTED_PREFIXES = (
    "contrib/linearize/",
    "contrib/signet/",
    "contrib/utxo-tools/",
)
_CONTRIB_CODE_OR_BUILD_SUFFIXES = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".mm",
    ".m",
    ".cmake",
    ".supp",
)


def _is_contrib_code_or_build(path: str) -> bool:
    if not path.startswith("contrib/"):
        return False
    lowered = path.lower()
    name = lowered.rsplit("/", 1)[-1]
    return name == "cmakelists.txt" or lowered.endswith(_CONTRIB_CODE_OR_BUILD_SUFFIXES)


_CPP_SOURCE_SUFFIXES: tuple[str, ...] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".mm",
    ".m",
)
_BLOCK_COMMENT_NONGREEDY = r"/\*(?:(?!\*/).)*\*/"
_TRAIL_COMMENT = rf"(?://.*|{_BLOCK_COMMENT_NONGREEDY})?"
_IWYU_INCLUDE_RE = re.compile(rf'^#\s*include\s*(?:<[^>\n]+>|"[^"\n]+")\s*{_TRAIL_COMMENT}$')
_IWYU_FWD_DECL_RE = re.compile(
    r"^(?:namespace\s+[A-Za-z_][A-Za-z0-9_:]*\s*\{\s*)?"
    r"(?:class|struct|enum\s+class)\s+[A-Za-z_][A-Za-z0-9_]*"
    rf"(?:\s*:\s*[A-Za-z_][A-Za-z0-9_:]*)?\s*;\s*\}}?\s*{_TRAIL_COMMENT}$"
)
_IWYU_NS_OPEN_RE = re.compile(rf"^namespace\s+[A-Za-z_][A-Za-z0-9_:]*\s*\{{\s*{_TRAIL_COMMENT}$")
_IWYU_NS_CLOSE_RE = re.compile(rf"^\}}\s*{_TRAIL_COMMENT}$")
_IWYU_NS_CLOSE_LABELED_RE = re.compile(
    r"^\}\s*(?://\s*namespace\b.*|/\*\s*namespace\b(?:(?!\*/).)*\*/)$"
)
_IWYU_SINGLE_COMMENT_RE = re.compile(rf"^(?://.*|{_BLOCK_COMMENT_NONGREEDY})$")


def _is_benign_iwyu_diff_line(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    if stripped.endswith("\\"):
        return False
    return bool(
        _IWYU_INCLUDE_RE.fullmatch(stripped)
        or _IWYU_FWD_DECL_RE.fullmatch(stripped)
        or _IWYU_NS_OPEN_RE.fullmatch(stripped)
        or _IWYU_NS_CLOSE_LABELED_RE.fullmatch(stripped)
        or _IWYU_SINGLE_COMMENT_RE.fullmatch(stripped)
    )


_CPP_3CHAR_OPS = frozenset({"<=>", "->*", "<<=", ">>=", "..."})
_CPP_2CHAR_OPS = frozenset(
    {
        "::",
        "->",
        ".*",
        "++",
        "--",
        "<<",
        ">>",
        "<=",
        ">=",
        "==",
        "!=",
        "&&",
        "||",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "&=",
        "|=",
        "^=",
        "##",
    }
)
_COMMENT_ONLY_REJECT_PREFIXES = (
    "test/sanitizer_suppressions/",
    "ci/",
    "depends/",
    "test/lint/",
    "cmake/",
)
_COMMENT_ONLY_REJECT_SUFFIXES = (
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".pl",
    ".rb",
    ".ps1",
    ".bat",
    ".cmd",
    ".supp",
    ".cmake",
)


def _tokenize_cpp_without_comments(text: str) -> tuple[str, ...] | None:
    """Strip C++ comments and emit normalized non-whitespace tokens (preserving literals & # directives).

    Uses ISO C++ phase-3 comment replacement (each /* ... */ becomes a single space, not newlines)
    so multi-line comments inside preprocessor directives never spoof directive boundaries.
    Returns None (fail-safe) if comment/literal lexing fails or an unsafe backslash continuation occurs.
    """
    core = fuzz_deep_runner._strip_cpp_comments_core(text)
    if core is None:
        return None
    src = core[3]
    if not src:
        return ()
    n = len(src)
    tokens: list[str] = []
    at_line_start = True
    in_preproc = False
    pending_preproc_space = False
    i = 0

    def _emit(tok: str) -> None:
        nonlocal pending_preproc_space, at_line_start
        if in_preproc and pending_preproc_space and tokens and tokens[-1] != "#":
            tokens.append(" ")
        pending_preproc_space = False
        tokens.append(tok)
        at_line_start = False

    while i < n:
        ch = src[i]

        if ch == "\n":
            if in_preproc:
                tokens.append("\n")
                in_preproc = False
                pending_preproc_space = False
            at_line_start = True
            i += 1
            continue

        if ch in (" ", "\t", "\v", "\f"):
            while i < n and src[i] in (" ", "\t", "\v", "\f"):
                i += 1
            if in_preproc and not at_line_start:
                pending_preproc_space = True
            continue

        if ch == "\\" and fuzz_deep_runner._is_cpp_line_continuation(src, i):
            j = i + 1
            while j < n and src[j] in (" ", "\t"):
                j += 1
            next_idx = j + 1  # first character after '\n'
            if not in_preproc:
                # Outside preprocessor directives, allow only strictly whitespace-bounded
                # continuations (e.g. `throw std::runtime_error("..." \\\n    + x)`) which
                # cannot splice identifiers, operators, literals, or comment delimiters.
                if not (
                    i > 0
                    and src[i - 1] in (" ", "\t")
                    and next_idx < n
                    and src[next_idx] in (" ", "\t")
                ):
                    return None
                i = next_idx  # preserve at_line_start per ISO C++ Phase 2
                continue
            if (
                i > 0
                and fuzz_deep_runner._is_cpp_ident_char(src[i - 1])
                and next_idx < n
                and (
                    fuzz_deep_runner._is_cpp_ident_char(src[next_idx])
                    or src[next_idx] in ("/", "*")
                )
            ):
                return None
            i = next_idx  # consume '\n' and stay in_preproc
            pending_preproc_space = True
            continue

        if ch == "#" and at_line_start and not in_preproc:
            in_preproc = True
            pending_preproc_space = False
            at_line_start = False
            tokens.append("#")
            i += 1
            continue

        prev_is_ident = i > 0 and fuzz_deep_runner._is_cpp_ident_char(src[i - 1])
        if not prev_is_ident and ch in ("R", "u", "U", "L"):
            matched_raw = ""
            for pref in fuzz_deep_runner._RAW_STRING_PREFIXES:
                if src.startswith(pref, i):
                    matched_raw = pref
                    break
            if matched_raw:
                delim_start = i + len(matched_raw)
                paren_idx = src.find("(", delim_start)
                if paren_idx == -1:
                    return None
                delim = src[delim_start:paren_idx]
                close_seq = f"){delim}\""
                close_idx = src.find(close_seq, paren_idx + 1)
                if close_idx == -1:
                    return None
                end_idx = close_idx + len(close_seq)
                _emit(src[i:end_idx])
                i = end_idx
                continue

            matched_str = ""
            for pref in fuzz_deep_runner._NORMAL_STRING_PREFIXES:
                if src.startswith(pref, i):
                    matched_str = pref
                    break
            if matched_str:
                start = i
                i += len(matched_str)
                while i < n:
                    c = src[i]
                    if c == "\\":
                        i += 2
                        continue
                    i += 1
                    if c == "\"":
                        break
                _emit(src[start:i])
                continue

            matched_chr = ""
            for pref in fuzz_deep_runner._CHAR_LITERAL_PREFIXES:
                if src.startswith(pref, i):
                    matched_chr = pref
                    break
            if matched_chr:
                start = i
                i += len(matched_chr)
                while i < n:
                    c = src[i]
                    if c == "\\":
                        i += 2
                        continue
                    i += 1
                    if c == "'":
                        break
                _emit(src[start:i])
                continue

        if ch == "\"":
            start = i
            i += 1
            while i < n:
                c = src[i]
                if c == "\\":
                    i += 2
                    continue
                i += 1
                if c == "\"":
                    break
            _emit(src[start:i])
            continue

        if ch == "'":
            start = i
            i += 1
            while i < n:
                c = src[i]
                if c == "\\":
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
            _emit(src[start:i])
            continue

        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and fuzz_deep_runner._is_cpp_ident_char(src[i]):
                i += 1
            _emit(src[start:i])
            continue

        if ch.isdigit():
            start = i
            i += 1
            while i < n:
                c = src[i]
                if c in fuzz_deep_runner._NUMBER_BODY_CHARS:
                    i += 1
                elif c == "'" and i + 1 < n and src[i + 1] in fuzz_deep_runner._HEX_DIGITS:
                    i += 2
                else:
                    break
            _emit(src[start:i])
            continue

        if i + 3 <= n and src[i : i + 3] in _CPP_3CHAR_OPS:
            _emit(src[i : i + 3])
            i += 3
            continue
        if i + 2 <= n and src[i : i + 2] in _CPP_2CHAR_OPS:
            _emit(src[i : i + 2])
            i += 2
            continue

        _emit(ch)
        i += 1

    if in_preproc:
        tokens.append("\n")
    return tuple(tokens)


def _worktree_file_exists(worktree_dir: Path, rel: str) -> bool:
    try:
        wt_resolved = fuzz_deep_runner._strip_win_extended_prefix(worktree_dir.resolve())
        cand = fuzz_deep_runner._strip_win_extended_prefix((worktree_dir / rel).resolve())
        return cand.is_relative_to(wt_resolved) and cand.is_file()
    except OSError:
        return False


def _load_git_blob_text(worktree_dir: Path, rev: str, rel: str) -> str | None:
    try:
        proc = run_git(
            ["show", f"{rev}:{rel}"],
            cwd=worktree_dir,
            timeout_s=30.0,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _check_benign_iwyu_diff_lines(diff_lines: Sequence[str]) -> bool:
    saw_change = False
    open_ns: dict[str, int] = {"+": 0, "-": 0}
    for raw_line in diff_lines:
        if raw_line.startswith(("+++", "---", "@@")):
            continue
        if raw_line.startswith(("+", "-")):
            saw_change = True
            sign = raw_line[0]
            content = raw_line[1:].strip()
            if not content:
                continue
            if content.endswith("\\"):
                return False
            if _IWYU_NS_OPEN_RE.fullmatch(content):
                open_ns[sign] += 1
                continue
            if _IWYU_NS_CLOSE_RE.fullmatch(content):
                if open_ns[sign] > 0:
                    open_ns[sign] -= 1
                    continue
                if _IWYU_NS_CLOSE_LABELED_RE.fullmatch(content):
                    continue
                return False
            if not _is_benign_iwyu_diff_line(content):
                return False
    return saw_change and open_ns["+"] == 0 and open_ns["-"] == 0


def _is_iwyu_or_comment_only_file_via_strip(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
    rel: str,
) -> bool:
    """Verify a C++ file on disk via full-file C++ comment & literal lexing."""
    if not rel or not rel.lower().endswith(_CPP_SOURCE_SUFFIXES):
        return False
    if not _worktree_file_exists(worktree_dir, rel):
        return False
    base_text = _load_git_blob_text(worktree_dir, base_sha, rel)
    head_text = _load_git_blob_text(worktree_dir, head_sha, rel)
    if base_text is None or head_text is None:
        return False
    base_tokens = _tokenize_cpp_without_comments(base_text)
    head_tokens = _tokenize_cpp_without_comments(head_text)
    if base_tokens is None or head_tokens is None:
        return False
    if base_tokens == head_tokens:
        return True

    base_core = fuzz_deep_runner._strip_cpp_comments_core(base_text)
    head_core = fuzz_deep_runner._strip_cpp_comments_core(head_text)
    if base_core is None or head_core is None:
        return False
    _, _, base_cont_lit, base_phase3 = base_core
    _, _, head_cont_lit, head_phase3 = head_core
    base_norm = [
        f"\x00LIT:{ln}" if (idx in base_cont_lit) else ln.strip()
        for idx, ln in enumerate(base_phase3.splitlines(), start=1)
        if (idx in base_cont_lit) or ln.strip()
    ]
    head_norm = [
        f"\x00LIT:{ln}" if (idx in head_cont_lit) else ln.strip()
        for idx, ln in enumerate(head_phase3.splitlines(), start=1)
        if (idx in head_cont_lit) or ln.strip()
    ]
    diff_lines = list(difflib.unified_diff(base_norm, head_norm, n=0))
    return _check_benign_iwyu_diff_lines(diff_lines)


def _is_iwyu_or_comment_only_diff(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
    files: Sequence[str],
) -> bool:
    """Return True iff every changed line in `files` is strictly #include / forward decl / comment.

    Supports multi-line /* ... */ and /** ... */ block comments via a C++ comment-stripping
    fallback on base_sha/head_sha when files exist on disk in `worktree_dir`.
    Fails safe (returns False) if diff cannot be read, is empty, has backslash continuations
    touching comments, edits inside raw/multi-line string literals, or touches any constant,
    macro, struct field, enum value, or function body.
    """
    norm_files = [_normalize_rel_path(p) for p in files if _normalize_rel_path(p)]
    if not norm_files or not base_sha or not head_sha or base_sha == head_sha:
        return False
    try:
        proc = run_git(
            ["-c", "core.quotePath=false", "diff", "-U0", f"{base_sha}..{head_sha}", "--", *norm_files],
            cwd=worktree_dir,
            timeout_s=30.0,
            check=False,
        )
    except Exception:
        return False
    if proc.returncode != 0 or not proc.stdout:
        return False

    saw_change = False
    open_ns: dict[str, int] = {"+": 0, "-": 0}
    current_file = ""
    current_failed = False
    unattributed_failure = False
    seen_files: list[str] = []
    failed_files: list[str] = []

    def _finish_file() -> None:
        nonlocal current_failed, unattributed_failure
        if current_file and current_file not in seen_files:
            seen_files.append(current_file)
        if current_failed or open_ns["+"] != 0 or open_ns["-"] != 0:
            if current_file:
                if current_file not in failed_files:
                    failed_files.append(current_file)
            else:
                unattributed_failure = True
        open_ns["+"] = 0
        open_ns["-"] = 0
        current_failed = False

    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("diff --git "):
            _finish_file()
            rest = raw_line[len("diff --git ") :]
            if " b/" in rest:
                current_file = _normalize_rel_path(rest.rsplit(" b/", 1)[1])
            else:
                current_file = ""
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target != "/dev/null":
                if target.startswith("b/"):
                    target = target[2:]
                current_file = _normalize_rel_path(target)
            continue
        if raw_line.startswith(("new file", "deleted file", "rename ")):
            current_failed = True
            continue
        if raw_line.startswith(("---", "@@", "index ", "similarity ")):
            continue
        if raw_line.startswith(("+", "-")):
            saw_change = True
            if current_failed:
                continue
            sign = raw_line[0]
            content = raw_line[1:].strip()
            if not content:
                continue
            if content.endswith("\\"):
                current_failed = True
                continue
            if _IWYU_NS_OPEN_RE.fullmatch(content):
                open_ns[sign] += 1
                continue
            if _IWYU_NS_CLOSE_RE.fullmatch(content):
                if open_ns[sign] > 0:
                    open_ns[sign] -= 1
                    continue
                if _IWYU_NS_CLOSE_LABELED_RE.fullmatch(content):
                    continue
                current_failed = True
                continue
            if not _is_benign_iwyu_diff_line(content):
                current_failed = True
    _finish_file()

    if not saw_change or unattributed_failure:
        return False

    failed_set = set(failed_files)
    for rel in failed_files:
        if not _is_iwyu_or_comment_only_file_via_strip(worktree_dir, base_sha, head_sha, rel):
            return False

    # Also verify changed C++ files present on disk so edits inside multi-line raw string
    # literals (e.g. `// ...` or `#include ...` inside R"(...)") cannot spoof the diff regex.
    for rel in seen_files:
        if rel in failed_set:
            continue
        if rel.lower().endswith(_CPP_SOURCE_SUFFIXES) and _worktree_file_exists(worktree_dir, rel):
            if not _is_iwyu_or_comment_only_file_via_strip(worktree_dir, base_sha, head_sha, rel):
                return False
    return True


def _is_pure_doc_path_for_comment_fast_path(path: str) -> bool:
    lowered = path.lower()
    name = path.rsplit("/", 1)[-1]
    if lowered.endswith(_COMMENT_ONLY_REJECT_SUFFIXES):
        return False
    if path.startswith("doc/"):
        return True
    if lowered.endswith(".md"):
        return True
    if name.startswith(("README", "COPYING", "SECURITY")):
        return True
    if _QT_LOCALE_TS_RE.fullmatch(path):
        return True
    return False


def _all_cpp_files_comment_only(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
    cpp_files: Sequence[str],
) -> bool:
    if not cpp_files or not base_sha or not head_sha or base_sha == head_sha:
        return False
    saw_change = False
    for rel in dict.fromkeys(cpp_files):
        if not _worktree_file_exists(worktree_dir, rel):
            return False
        base_text = _load_git_blob_text(worktree_dir, base_sha, rel)
        head_text = _load_git_blob_text(worktree_dir, head_sha, rel)
        if base_text is None or head_text is None:
            return False
        if base_text != head_text:
            saw_change = True
        base_tokens = _tokenize_cpp_without_comments(base_text)
        head_tokens = _tokenize_cpp_without_comments(head_text)
        if base_tokens is None or head_tokens is None:
            return False
        if base_tokens != head_tokens:
            return False
    return saw_change


def _is_pure_comment_only_cpp_pr(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
    changed_files: Sequence[str],
) -> bool:
    """Return True iff every changed C++ file has zero non-whitespace token diffs after stripping comments.

    Rejects any non-doc, build, script, .py, or .supp files and fails safe on missing files,
    git show failures, unclosed comments/literals, or backslash continuations touching comments.
    """
    cpp_files: list[str] = []
    for raw in changed_files:
        rel = _normalize_rel_path(raw)
        if not rel:
            continue
        low = rel.lower()
        name = low.rsplit("/", 1)[-1]
        if (
            rel.startswith(_COMMENT_ONLY_REJECT_PREFIXES)
            or low.endswith(_COMMENT_ONLY_REJECT_SUFFIXES)
            or name == "cmakelists.txt"
        ):
            return False
        if low.endswith(_CPP_SOURCE_SUFFIXES):
            cpp_files.append(rel)
            continue
        if _is_pure_doc_path_for_comment_fast_path(rel):
            continue
        return False
    return _all_cpp_files_comment_only(worktree_dir, base_sha, head_sha, cpp_files)


_NON_TEST_CODE_REJECT_SUFFIXES: tuple[str, ...] = (
    *_CPP_SOURCE_SUFFIXES,
    ".s",
    ".asm",
    ".capnp",
)
_NON_TEST_DOC_REJECT_SUFFIXES: tuple[str, ...] = (
    *_COMMENT_ONLY_REJECT_SUFFIXES,
    *_NON_TEST_CODE_REJECT_SUFFIXES,
    ".in",
)


def _list_git_diff_files_no_renames(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
) -> list[str] | None:
    """Return normalized changed paths between base_sha and head_sha with rename detection disabled."""
    try:
        proc = run_git(
            [
                "-c",
                "core.quotePath=false",
                "diff",
                "--name-only",
                "--no-renames",
                f"{base_sha}..{head_sha}",
            ],
            cwd=worktree_dir,
            timeout_s=30.0,
        )
    except Exception:
        return None
    return [
        rel
        for line in proc.stdout.splitlines()
        if (rel := _normalize_rel_path(line))
    ]


def _is_non_fuzz_test_or_doc_path(path: str) -> bool:
    """Return True iff `path` cannot affect `bin/fuzz` or production C++ binaries."""
    norm = _normalize_rel_path(path)
    if not norm or ".." in norm.split("/"):
        return False
    low = norm.lower()
    name = low.rsplit("/", 1)[-1]
    if (
        low.startswith(_COMMENT_ONLY_REJECT_PREFIXES)
        or low.endswith((".supp", ".cmake"))
        or name == "cmakelists.txt"
    ):
        return False
    if _PURE_UNIT_CPP_RE.fullmatch(norm) and "/fuzz/" not in low:
        return True
    if norm.startswith("src/qt/test/") and _QT_UNIT_CPP_RE.fullmatch(norm) and "/fuzz/" not in low:
        return True
    if _is_standalone_functional_py(norm):
        return True
    if norm == "test/functional/test_runner.py":
        return True
    if norm.startswith(
        (
            "test/functional/test_framework/",
            "test/functional/data/",
            "test/functional/mocks/",
        )
    ):
        return not low.endswith(_NON_TEST_CODE_REJECT_SUFFIXES)
    if norm.startswith("doc/"):
        return not low.endswith(_NON_TEST_DOC_REJECT_SUFFIXES)
    if low.endswith(".md"):
        return True
    if name in ("readme", "copying", "security") or (
        name.startswith(("readme", "copying", "security"))
        and low.endswith((".txt", ".rst", ".adoc"))
    ):
        return True
    if _QT_LOCALE_TS_RE.fullmatch(norm):
        return True
    return False


def _is_non_test_cpp_comment_only_pr(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
    changed_files: Sequence[str],
) -> bool:
    """Return True iff every non-unit-test / non-functional-py / non-doc changed file
    is an existing C++ file with zero non-comment token diffs.

    Cross-checks `git diff --name-only --no-renames base_sha..head_sha` so renamed-away
    or caller-omitted production, fuzz, or build files fail closed.
    """
    if not base_sha or not head_sha or base_sha == head_sha:
        return False

    def _partition_files(paths: Sequence[str]) -> list[str] | None:
        cpp_out: list[str] = []
        for raw in paths:
            rel = _normalize_rel_path(raw)
            if not rel:
                continue
            if ".." in rel.split("/"):
                return None
            if _is_non_fuzz_test_or_doc_path(rel):
                continue
            low = rel.lower()
            if low.startswith(_COMMENT_ONLY_REJECT_PREFIXES):
                return None
            if low.endswith(_CPP_SOURCE_SUFFIXES):
                cpp_out.append(rel)
                continue
            return None
        return cpp_out

    caller_non_test_cpp = _partition_files(changed_files)
    if not caller_non_test_cpp:
        return False

    actual_diff_files = _list_git_diff_files_no_renames(worktree_dir, base_sha, head_sha)
    if actual_diff_files is None:
        return False
    actual_non_test_cpp = _partition_files(actual_diff_files)
    if not actual_non_test_cpp:
        return False

    return _all_cpp_files_comment_only(
        worktree_dir,
        base_sha,
        head_sha,
        [*caller_non_test_cpp, *actual_non_test_cpp],
    )


def _is_pure_iwyu_cpp_pr(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
    changed_files: Sequence[str],
) -> bool:
    """Return True iff every C++ change is pure IWYU/forward-decl/comment and no build/asm/supp files changed.

    Fails safe (returns False) if no C++ files changed, any build/CMake/asm/sanitizer-suppression
    or unrecognized non-doc file changed, or any C++ file touches executable/macro/type-body lines.
    """
    cpp_files: list[str] = []
    for raw in changed_files:
        rel = _normalize_rel_path(raw)
        if not rel:
            continue
        low = rel.lower()
        if rel.startswith("test/sanitizer_suppressions/") or low.endswith(".supp"):
            return False
        if low.endswith(_CPP_SOURCE_SUFFIXES):
            cpp_files.append(rel)
            continue
        if _is_doc_or_non_code_path(rel):
            continue
        if rel.startswith("test/functional/") and low.endswith(".py"):
            continue
        return False
    if not cpp_files:
        return False
    return _is_iwyu_or_comment_only_diff(worktree_dir, base_sha, head_sha, cpp_files)


def _is_doc_or_non_code_path(path: str) -> bool:
    lowered = path.lower()
    name = path.rsplit("/", 1)[-1]
    if path.startswith(("doc/", ".github/", "test/lint/", "ci/", "depends/")):
        return True
    if (
        path.startswith(("share/examples/", "share/pixmaps/", "share/qt/"))
        or path == "share/setup.nsi.in"
    ):
        return True
    if lowered.endswith(".md"):
        return True
    if name.startswith(("README", "COPYING", "SECURITY")):
        return True
    if _QT_LOCALE_TS_RE.fullmatch(path):
        return True
    if lowered in _NON_BUILD_CONFIG_FILES or _is_ruff_config_path(path):
        return True
    if path.startswith("contrib/"):
        if path.startswith(_CONTRIB_FUNCTIONAL_TESTED_PREFIXES):
            return False
        if _is_contrib_code_or_build(path):
            return False
        return True
    return False


def _is_qt_code_path(path: str) -> bool:
    if _is_doc_or_non_code_path(path):
        return False
    return path.startswith("src/qt/") or path == "src/init/bitcoin-qt.cpp"


def _is_standalone_functional_py(path: str) -> bool:
    if not path.startswith("test/functional/") or not path.endswith(".py"):
        return False
    if path == "test/functional/test_runner.py":
        return False
    if path.startswith(
        (
            "test/functional/test_framework/",
            "test/functional/data/",
            "test/functional/mocks/",
        )
    ):
        return False
    return True


def _is_framework_util_or_share_path(path: str) -> bool:
    return (
        path == "test/functional/test_runner.py"
        or path.startswith(
            (
                "test/functional/test_framework/",
                "test/functional/data/",
                "test/functional/mocks/",
                "test/util/",
                "share/rpcauth/",
                *_CONTRIB_FUNCTIONAL_TESTED_PREFIXES,
            )
        )
    )


def _touches_build_or_prod(path: str) -> bool:
    if path == "CMakeLists.txt" or path.endswith("/CMakeLists.txt"):
        return True
    if path.startswith("cmake/"):
        return True
    if _is_contrib_code_or_build(path):
        return True
    if path.startswith("src/"):
        return True
    return False


def classify_changed_files(
    changed_files: Sequence[str],
    *,
    has_prod_cpp_changes: bool = False,
    draft_compile_check: bool = False,
    has_patch: bool = False,
) -> str:
    """Classify PR changed files into one of the Strict Skip Matrix change classes.

    Returns one of:
      "empty", "docs", "qt_only", "functional_only", "framework_or_util",
      "fuzz_only", "unit_only", "full".
    """
    _ = has_patch  # Kept for signature compatibility; target-base patches classify by changed_files.
    if draft_compile_check:
        return "full"

    norm_files = list(dict.fromkeys(_normalize_rel_path(p) for p in changed_files if _normalize_rel_path(p)))
    if not norm_files:
        return "full" if has_prod_cpp_changes else "empty"

    code_files = [p for p in norm_files if not _is_doc_or_non_code_path(p)]
    if not code_files:
        return "full" if has_prod_cpp_changes else "docs"

    if all(_is_qt_code_path(p) for p in code_files):
        return "qt_only"

    if has_prod_cpp_changes:
        return "full"

    if all(_PURE_FUZZ_CPP_RE.fullmatch(p) for p in code_files):
        return "fuzz_only"

    if all(_PURE_UNIT_CPP_RE.fullmatch(p) or _QT_UNIT_CPP_RE.fullmatch(p) for p in code_files):
        return "unit_only"

    if not any(_touches_build_or_prod(p) for p in code_files):
        if all(_is_standalone_functional_py(p) for p in code_files):
            return "functional_only"
        if all(
            _is_framework_util_or_share_path(p)
            or _is_standalone_functional_py(p)
            for p in code_files
        ) and any(_is_framework_util_or_share_path(p) for p in code_files):
            return "framework_or_util"

    return "full"


def build_primary_cmake_configure_cmd(
    worktree_dir: Path,
    build_dir: Path,
    config: DynamicConfig,
) -> list[str]:
    return [
        "cmake",
        "-S", str(worktree_dir),
        "-B", str(build_dir),
        "-G", "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS=-ftrivial-auto-var-init=pattern",
        "-DCMAKE_CXX_FLAGS=-ftrivial-auto-var-init=pattern",
        # Keep full -g (never -g1/-gline-tables-only) on sanitizer builds: Clang
        # -gline-tables-only omits ClassName:: DIEs on inlined methods, breaking
        # test/sanitizer_suppressions/ubsan ClassName::MethodName matching.
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        f"-DSANITIZERS={config.sanitizers}",
        "-DAPPEND_CPPFLAGS=-DARENA_DEBUG -DDEBUG_LOCKORDER -DDEBUG_LOCKCONTENTION -DRPC_DOC_CHECK -DABORT_ON_FAILED_ASSUME",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
        "-DBUILD_GUI=ON",
        "-DBUILD_GUI_TESTS=ON",
        "-DWITH_QRENCODE=ON",
        "-DBUILD_UTIL_CHAINSTATE=ON",
        "-DBUILD_KERNEL_LIB=ON",
        "-DBUILD_KERNEL_TEST=ON",
        "-DBUILD_BENCH=ON",
        "-DBUILD_FUZZ_BINARY=ON",
        "-DBUILD_TESTS=ON",
        "-DENABLE_WALLET=ON",
        "-DWITH_ZMQ=ON",
        "-DENABLE_IPC=ON",
        "-DINSTALL_MAN=OFF",
    ]


def build_fuzz_cmake_configure_cmd(
    worktree_dir: Path,
    fuzz_build_dir: Path,
    config: DynamicConfig,
) -> list[str]:
    return [
        "cmake",
        "-S", str(worktree_dir),
        "-B", str(fuzz_build_dir),
        "-G", "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS=-ftrivial-auto-var-init=pattern",
        "-DCMAKE_CXX_FLAGS=-ftrivial-auto-var-init=pattern",
        # Keep full -g (never -g1/-gline-tables-only) so UBSan suppression rules
        # match qualified ClassName::MethodName frames on inlined methods.
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
        "-DBUILD_FOR_FUZZING=ON",
        "-DSANITIZERS=fuzzer,address,undefined,float-divide-by-zero,integer",
        "-DAPPEND_CPPFLAGS=-DARENA_DEBUG -DDEBUG_LOCKORDER -DABORT_ON_FAILED_ASSUME",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:/")


def _touches_cmake_build_files(changed_files: Sequence[str] | None) -> bool:
    """Return True if changed_files touches CMakeLists.txt, */CMakeLists.txt, or cmake/**."""
    for raw in changed_files or ():
        norm = _normalize_rel_path(raw).lower()
        if not norm:
            continue
        if norm == "cmakelists.txt" or norm.endswith("/cmakelists.txt") or norm.startswith("cmake/"):
            return True
    return False


def _resolve_in_tree_diag_path(
    raw_path: str,
    worktree_dir: Path,
    wt_resolved: Path,
    *,
    build_dir: Path | None = None,
) -> str | None:
    """Validate strict worktree_dir containment BEFORE normalizing to a repo-relative POSIX path."""
    cleaned = (raw_path or "").strip()
    if not cleaned or "\x00" in cleaned:
        return None
    p_norm = cleaned.replace("\\", "/")
    wt_norm = str(worktree_dir).replace("\\", "/").rstrip("/")
    wt_res_norm = str(wt_resolved).replace("\\", "/").rstrip("/")

    for prefix in (wt_norm + "/", wt_res_norm + "/"):
        if prefix != "/" and p_norm.startswith(prefix):
            rel_part = p_norm[len(prefix) :]
            if ".." in PurePosixPath(rel_part).parts:
                return None
            try:
                cand = (wt_resolved / rel_part).resolve()
                if not cand.is_relative_to(wt_resolved):
                    return None
            except OSError:
                return None
            return _normalize_rel_path(rel_part)

    is_abs_like = p_norm.startswith("/") or bool(_DRIVE_PATH_RE.match(p_norm))
    if is_abs_like:
        p_obj = Path(cleaned)
        if p_obj.is_absolute():
            try:
                resolved = p_obj.resolve()
                if resolved.is_relative_to(wt_resolved):
                    rel = resolved.relative_to(wt_resolved).as_posix()
                    if ".." not in PurePosixPath(rel).parts:
                        return _normalize_rel_path(rel)
            except OSError:
                return None
        return None

    # Relative path emitted from build_dir (e.g. ../worktrees/dynamic/src/net.cpp)
    if build_dir is not None:
        try:
            cand_from_build = (build_dir / cleaned).resolve()
            if cand_from_build.is_relative_to(wt_resolved):
                rel = cand_from_build.relative_to(wt_resolved).as_posix()
                if ".." not in PurePosixPath(rel).parts:
                    return _normalize_rel_path(rel)
        except OSError:
            pass

    if ".." in PurePosixPath(p_norm).parts:
        return None
    try:
        cand = (wt_resolved / p_norm).resolve()
        if not cand.is_relative_to(wt_resolved):
            return None
        if build_dir is not None:
            cand_build = (build_dir / p_norm).resolve()
            if cand_build.is_file() and not cand.is_file():
                return None
    except OSError:
        return None
    return _normalize_rel_path(p_norm)


def extract_diff_warnings(
    output: str,
    changed_files: Sequence[str],
    *,
    worktree_dir: Path | None = None,
    build_dir: Path | None = None,
) -> list[str]:
    """Filter Clang/GCC/Ninja warning and -Werror lines matching changed_files (or all in-tree files on CMake PRs)."""
    norm_changed = [_normalize_rel_path(p) for p in changed_files if _normalize_rel_path(p)]
    if not output or not norm_changed:
        return []
    all_in_tree = _touches_cmake_build_files(norm_changed)
    wt_resolved = worktree_dir.resolve() if worktree_dir is not None else None
    out: list[str] = []
    seen: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low_line = line.lower()
        if "warning:" not in low_line and "-werror" not in low_line:
            continue
        norm_line = line.replace("\\", "/")
        match = _DIAG_LINE_RE.match(norm_line)
        if not match:
            continue
        raw_path = match.group(1).strip()
        if worktree_dir is not None and wt_resolved is not None:
            rel_path = _resolve_in_tree_diag_path(
                raw_path,
                worktree_dir,
                wt_resolved,
                build_dir=build_dir,
            )
            if not rel_path:
                continue
            if not all_in_tree and not any(
                rel_path == cf or rel_path.endswith("/" + cf) for cf in norm_changed
            ):
                continue
            emitted_line = rel_path + norm_line[match.end(1) :]
        else:
            p_norm = raw_path.replace("\\", "/")
            if ".." in PurePosixPath(p_norm).parts:
                continue
            if all_in_tree:
                if p_norm.startswith("/") or bool(_DRIVE_PATH_RE.match(p_norm)):
                    continue
                rel_path = _normalize_rel_path(p_norm)
                if not rel_path:
                    continue
                emitted_line = rel_path + norm_line[match.end(1) :]
            else:
                diag_path = _normalize_rel_path(p_norm)
                if not any(diag_path == cf or diag_path.endswith("/" + cf) for cf in norm_changed):
                    continue
                emitted_line = line
        if emitted_line not in seen:
            seen.add(emitted_line)
            out.append(emitted_line)
            if len(out) >= MAX_DIFF_WARNINGS:
                break
    return out


def _ccache_size_mb(ccache_dir: Path) -> float:
    if not ccache_dir.exists():
        return 0.0
    total = 0
    try:
        for root, _dirs, files in os.walk(ccache_dir):
            for fname in files:
                try:
                    total += (Path(root) / fname).stat().st_size
                except OSError:
                    continue
    except OSError:
        return 0.0
    return round(total / (1024 * 1024), 2)


def _query_ccache_hit_rate(env: Mapping[str, str], cwd: Path) -> str:
    if not shutil.which("ccache"):
        return ""
    try:
        proc = subprocess.run(
            ["ccache", "-s"],
            cwd=str(cwd),
            env=scrub_subprocess_env(env),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m = re.search(r"Hits:\s*\d+\s*/\s*\d+\s*\(([\d.]+)\s*%\)", text)
    if m:
        return f"{float(m.group(1)):.1f}%"
    m2 = re.search(r"hit\s+rate[^0-9]*([\d.]+)\s*%", text, re.IGNORECASE)
    if m2:
        return f"{float(m2.group(1)):.1f}%"
    return ""


def _resolve_binary(base_path: Path) -> Path:
    if base_path.exists():
        return base_path
    if os.name == "nt":
        exe = base_path.with_suffix(base_path.suffix + ".exe") if base_path.suffix else Path(str(base_path) + ".exe")
        if exe.exists():
            return exe
    return base_path


_CANDIDATE_ID_PREFIXES = ("fuzz:", "unit:", "functional:")


def _strip_candidate_prefix(raw: str) -> str:
    val = raw.strip()
    low = val.lower()
    for prefix in _CANDIDATE_ID_PREFIXES:
        if low.startswith(prefix):
            return val[len(prefix):].strip()
    return val


def _normalize_candidate_list(items: Any) -> list[str]:
    if not items or not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, str):
            val = _strip_candidate_prefix(item)
        elif isinstance(item, Mapping):
            raw = item.get("test_id") or item.get("id") or item.get("name") or item.get("target") or ""
            val = _strip_candidate_prefix(str(raw))
        else:
            val = _strip_candidate_prefix(str(item))
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


_PROD_HEADER_EXTENSIONS = (".h", ".hpp", ".hh")
_PROD_SOURCE_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c")


def _expand_test_helper_fuzz_targets(
    worktree_dir: Path,
    changed_files: Sequence[str],
    *,
    max_helper_fanout: int = MAX_TEST_HELPER_FUZZ_FANOUT,
) -> list[str]:
    """Expand changed production headers (+ paired .h of changed .cpp/.cc/.c) via 1 hop of test-helper headers.

    Scans fuzz-target .cpp files under src/test/fuzz/ and src/wallet/test/fuzz/ to collect
    test-helper headers (src/**/test/**/*.h, excluding *_test.h and *_tests.h) whose
    fuzz-target .cpp fan-out is <= max_helper_fanout. Non-target helper .cpp files
    (e.g. src/test/fuzz/util/*.cpp, fuzz.cpp) define no FUZZ_TARGET and do not count
    toward fan-out. Targets in matching fuzz .cpp files are returned unpinned so
    downstream fuzz_coverage pre-filtering drops 0-hit targets automatically.
    """
    try:
        wt_resolved = fuzz_deep_runner._strip_win_extended_prefix(worktree_dir.resolve())
    except (OSError, ValueError):
        return []

    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)

    def _is_safe_worktree_path(target: Path, *, expect_dir: bool) -> bool:
        try:
            cur = target
            while cur != worktree_dir:
                if cur.is_symlink():
                    return False
                is_junc = getattr(cur, "is_junction", None)
                if callable(is_junc) and is_junc():
                    return False
                if reparse_flag:
                    cur_st = cur.lstat()
                    if getattr(cur_st, "st_file_attributes", 0) & reparse_flag:
                        return False
                parent = cur.parent
                if parent == cur:
                    return False
                cur = parent
            if expect_dir:
                if not target.is_dir():
                    return False
            elif not target.is_file():
                return False
            target_resolved = fuzz_deep_runner._strip_win_extended_prefix(target.resolve())
            return target_resolved.is_relative_to(wt_resolved)
        except (OSError, ValueError):
            return False

    changed_prod_headers: set[str] = set()
    for raw in changed_files:
        norm = _normalize_rel_path(str(raw or ""))
        if not norm or "\x00" in norm or ".." in PurePosixPath(norm).parts:
            continue
        if not mutation_runner.is_production_cpp_path(norm):
            continue
        lowered = norm.lower()
        if any(lowered.endswith(ext) for ext in _PROD_HEADER_EXTENSIONS):
            changed_prod_headers.add(norm)
            if norm.startswith("src/"):
                changed_prod_headers.add(norm[4:])
            continue
        for ext in _PROD_SOURCE_EXTENSIONS:
            if lowered.endswith(ext):
                stem = norm[: -len(ext)]
                paired_h = f"{stem}.h"
                changed_prod_headers.add(paired_h)
                if paired_h.startswith("src/"):
                    changed_prod_headers.add(paired_h[4:])
                for extra_ext in (".hpp", ".hh"):
                    paired_extra = f"{stem}{extra_ext}"
                    paired_extra_path = worktree_dir / paired_extra
                    if _is_safe_worktree_path(paired_extra_path, expect_dir=False):
                        changed_prod_headers.add(paired_extra)
                        if paired_extra.startswith("src/"):
                            changed_prod_headers.add(paired_extra[4:])
                break

    if not changed_prod_headers:
        return []

    fuzz_dirs = (
        worktree_dir / "src" / "test" / "fuzz",
        worktree_dir / "src" / "wallet" / "test" / "fuzz",
    )
    helper_to_cpps: dict[str, list[Path]] = {}
    cpp_to_targets: dict[Path, list[str]] = {}

    for fdir in fuzz_dirs:
        if not _is_safe_worktree_path(fdir, expect_dir=True):
            continue
        cpp_paths: list[Path] = []
        for cur_dir, dirnames, filenames in os.walk(fdir, followlinks=False):
            cur_path = Path(cur_dir)
            dirnames[:] = sorted(
                dname for dname in dirnames if _is_safe_worktree_path(cur_path / dname, expect_dir=True)
            )
            for fname in sorted(filenames):
                if fname.endswith(".cpp"):
                    cpp_paths.append(cur_path / fname)
        for cpp_path in sorted(cpp_paths):
            if not _is_safe_worktree_path(cpp_path, expect_dir=False):
                continue
            try:
                text = cpp_path.read_text(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                continue
            cpp_targets = [
                t
                for t in dict.fromkeys(_FUZZ_TARGET_RE.findall(text))
                if fuzz_deep_runner.is_safe_fuzz_target(t)
            ]
            if not cpp_targets:
                continue
            cpp_to_targets[cpp_path] = cpp_targets
            seen_in_cpp: set[str] = set()
            for line in text.splitlines():
                m = fuzz_deep_runner._INCLUDE_LINE_RE.match(line)
                if not m:
                    continue
                inc_path = _normalize_rel_path(m.group(1))
                if not inc_path or "\x00" in inc_path or ".." in PurePosixPath(inc_path).parts:
                    continue
                rel_helper = inc_path if inc_path.startswith("src/") else f"src/{inc_path}"
                low_helper = rel_helper.lower()
                if "/test/" not in f"/{low_helper}":
                    continue
                if not low_helper.endswith(".h") or low_helper.endswith(("_test.h", "_tests.h")):
                    continue
                if rel_helper not in seen_in_cpp:
                    seen_in_cpp.add(rel_helper)
                    helper_to_cpps.setdefault(rel_helper, []).append(cpp_path)

    if not helper_to_cpps:
        return []

    matched_cpps: list[Path] = []
    seen_cpps: set[Path] = set()
    for rel_helper, cpps in sorted(helper_to_cpps.items()):
        if len(cpps) > max_helper_fanout:
            continue
        helper_path = worktree_dir / rel_helper
        if not _is_safe_worktree_path(helper_path, expect_dir=False):
            continue
        try:
            helper_text = helper_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            continue
        matched_prod = False
        for line in helper_text.splitlines():
            m = fuzz_deep_runner._INCLUDE_LINE_RE.match(line)
            if not m:
                continue
            inc_path = _normalize_rel_path(m.group(1))
            if not inc_path or "\x00" in inc_path or ".." in PurePosixPath(inc_path).parts:
                continue
            if inc_path in changed_prod_headers or f"src/{inc_path}" in changed_prod_headers:
                matched_prod = True
                break
        if matched_prod:
            for cpp_path in cpps:
                if cpp_path not in seen_cpps:
                    seen_cpps.add(cpp_path)
                    matched_cpps.append(cpp_path)

    expanded_targets: list[str] = []
    seen_targets: set[str] = set()
    for cpp_path in sorted(matched_cpps):
        for t in cpp_to_targets.get(cpp_path, ()):
            if t not in seen_targets:
                seen_targets.add(t)
                expanded_targets.append(t)
    return expanded_targets


def _collect_deterministic_cli_functional_scripts(
    worktree_dir: Path,
    changed_files: Sequence[str] | None,
) -> list[str]:
    """Deterministically map CLI utility / util-data changes to functional scripts existing on disk."""
    scripts: list[str] = []
    seen: set[str] = set()
    func_root = (worktree_dir / "test" / "functional").resolve()

    def _try_add(short_name: str) -> None:
        if short_name in seen:
            return
        cand_path = worktree_dir / "test" / "functional" / short_name
        try:
            if not cand_path.is_file() or not cand_path.resolve().is_relative_to(func_root):
                return
        except OSError:
            return
        seen.add(short_name)
        scripts.append(short_name)

    for raw in changed_files or ():
        low = _normalize_rel_path(str(raw or "")).lower()
        if not low:
            continue
        if low.startswith("test/functional/data/util/") or low in (
            "src/bitcoin-tx.cpp",
            "src/bitcoin-util.cpp",
        ):
            _try_add("tool_utils.py")
        if low in (
            "src/bitcoin-wallet.cpp",
            "src/wallet/wallettool.cpp",
            "src/wallet/wallettool.h",
        ):
            _try_add("tool_wallet.py")
        if low in ("src/bitcoin-cli.cpp", "src/bitcoin-cli-stdin.cpp"):
            _try_add("interface_bitcoin_cli.py")
    return scripts


def _collect_candidate_functional_scripts(
    worktree_dir: Path,
    changed_files: Sequence[str] | None,
    candidate_tests: Mapping[str, Any] | None,
) -> list[str]:
    """Collect deduped candidate/changed standalone test/functional/*.py scripts existing on disk."""
    scripts: list[str] = []
    seen: set[str] = set()

    func_root = (worktree_dir / "test" / "functional").resolve()

    def _try_add_script(short_name: str) -> None:
        if (
            not _SAFE_FUNC_SCRIPT_RE.fullmatch(short_name)
            or ".." in short_name
            or short_name == "test_runner.py"
        ):
            return
        cand_path = worktree_dir / "test" / "functional" / short_name
        try:
            if not cand_path.is_file() or not cand_path.resolve().is_relative_to(func_root):
                return
        except OSError:
            return
        if short_name not in seen:
            seen.add(short_name)
            scripts.append(short_name)

    norm_changed: list[str] = []
    for raw in changed_files or ():
        rel = _normalize_rel_path(str(raw or ""))
        if not rel:
            continue
        norm_changed.append(rel)
        if _is_standalone_functional_py(rel):
            _try_add_script(rel[len("test/functional/"):])

    for cli_script in _collect_deterministic_cli_functional_scripts(worktree_dir, norm_changed):
        _try_add_script(cli_script)

    if isinstance(candidate_tests, Mapping):
        for cand in _normalize_candidate_list(candidate_tests.get("functional")):
            norm_c = _normalize_rel_path(str(cand or ""))
            short_name = norm_c[len("test/functional/"):] if norm_c.startswith("test/functional/") else norm_c
            parts = short_name.split()
            short_name = parts[0] if parts else ""
            _try_add_script(short_name)

    return scripts


def _default_suites_payload(config: DynamicConfig, *, is_pure_fuzz: bool = False) -> dict[str, dict[str, Any]]:
    fuzz_secs = config.fuzz_pure_seconds_per_target if is_pure_fuzz else config.fuzz_seconds_per_target
    return {
        "ctest_all": {
            "ran": False,
            "ok": True,
            "oom_guarded": False,
            "total": 0,
            "passed": 0,
            "failed": 0,
            "elapsed_s": 0.0,
            "timed_out": False,
            "failed_tests": [],
            "failure_tail": "",
        },
        "unit_stress": {
            "ran": False,
            "ok": True,
            "runs_per_suite": config.unit_runs,
            "elapsed_s": 0.0,
            "timed_out": False,
            "results": [],
        },
        "functional_all": {
            "ran": False,
            "ok": True,
            "oom_guarded": False,
            "total": 0,
            "passed": 0,
            "skipped": 0,
            "failed": 0,
            "elapsed_s": 0.0,
            "timed_out": False,
            "skipped_tests": [],
            "failed_results": [],
            "failure_tail": "",
        },
        "flake_stress": {
            "ran": False,
            "ok": True,
            "oom_guarded": False,
            "runs_per_file": config.flake_runs,
            "elapsed_s": 0.0,
            "timed_out": False,
            "failure_tail": "",
            "results": [],
        },
        "fuzz_smoke": {
            "ran": False,
            "ok": True,
            "oom_guarded": False,
            "seconds_per_target": fuzz_secs,
            "elapsed_s": 0.0,
            "timed_out": False,
            "nondeterminism_ok": True,
            "nondeterminism_timed_out": False,
            "results": [],
        },
        "mutation_test": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "oom_guarded": False,
            "elapsed_s": 0.0,
            "total_mutants": 0,
            "killed": 0,
            "survived": 0,
            "timeout": 0,
            "unviable": 0,
            "untested": 0,
            "mutation_score": 1.0,
            "coverage_guided": False,
            "survivors": [],
            "functional_only_kills": [],
            "stage2_tested": 0,
            "stage2_untested": 0,
            "stage2_timed_out": False,
            "error": "",
        },
        "fuzz_coverage": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "changed_lines_total": 0,
            "changed_lines_covered": 0,
            "coverage_pct": 0.0,
            "uncovered_hunks": [],
            "error": "",
        },
        "tsan_verify": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "build_ok": True,
            "build_elapsed_s": 0.0,
            "ctest_total": 0,
            "ctest_passed": 0,
            "ctest_failed": 0,
            "functional_total": 0,
            "functional_passed": 0,
            "functional_failed": 0,
            "failed_tests": [],
            "failure_tail": "",
        },
        "clang_tidy": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "files_checked": 0,
            "warning_count": 0,
            "diagnostics": [],
            "error": "",
        },
        "nowallet_compile": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "ccache_hit_rate": "",
            "diff_warnings": [],
            "error_tail": "",
        },
        "gcc_compile": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "ccache_hit_rate": "",
            "diff_warnings": [],
            "error_tail": "",
        },
        "valgrind_fuzz": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "results": [],
        },
        "bench_sanity": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "failure_tail": "",
        },
        "lint_check": {
            "ran": False,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 0.0,
            "files_checked": 0,
            "ruff_scope": "diff",
            "ruff_files_checked": 0,
            "syntax_errors": [],
            "conflict_markers": [],
            "ruff_warnings": [],
            "failure_tail": "",
        },
    }


def _format_fuzz_cov_detail(
    fc_res: Mapping[str, Any],
    *,
    selected_count: int | None = None,
) -> str:
    """Format concise fuzz_coverage status detail with reachability and diff-line coverage."""
    reaching = fc_res.get("targets_reaching_changed_files") or []
    checked = fc_res.get("targets_checked") or []
    cov = int(fc_res.get("changed_lines_covered", 0) or 0)
    tot = int(fc_res.get("changed_lines_total", 0) or 0)
    pct = float(fc_res.get("coverage_pct", 0.0) or 0.0)
    if not fc_res.get("ran", False):
        return str(fc_res.get("error") or "skipped")
    if checked or (selected_count is not None and selected_count > 0):
        denom = len(checked) if checked else int(selected_count)  # type: ignore[arg-type]
        return f"{len(reaching)}/{denom} reachable, diff={cov}/{tot} ({pct:.1f}%)"
    if tot > 0:
        return f"diff={cov}/{tot} ({pct:.1f}%)"
    return str(fc_res.get("error") or "")


def _compute_all_passed(
    *,
    status: str,
    build: Mapping[str, Any],
    fuzz_build: Mapping[str, Any],
    suites: Mapping[str, Mapping[str, Any]],
) -> bool:
    if status != "completed":
        return False
    if not bool(build.get("ok", False)):
        return False
    if fuzz_build.get("ran") and not bool(fuzz_build.get("ok", False)):
        return False
    for name, suite_res in suites.items():
        if name in ADVISORY_DYNAMIC_SUITES:
            continue
        if suite_res.get("ran"):
            if not bool(suite_res.get("ok", False)) or bool(suite_res.get("timed_out", False)):
                return False
    return True


def _suite_has_real_non_infra_failure(res: Mapping[str, Any]) -> bool:
    """Return True if a multi-target suite has a genuine non-OOM, non-timeout failure."""
    if res.get("nondeterminism_ok") is False:
        return True
    suite_oom = bool(res.get("oom_guarded")) or (
        "[OOM-GUARD]" in str(res.get("failure_tail") or res.get("error_tail") or "")
    )
    suite_to = bool(res.get("timed_out"))
    sub_results = res.get("results")
    if isinstance(sub_results, Sequence) and not isinstance(sub_results, (str, bytes)):
        for item in sub_results:
            if not isinstance(item, Mapping):
                continue
            min_rep = item.get("minimized_reproducer")
            if isinstance(min_rep, Mapping) and bool(min_rep.get("reproduced", False)):
                return True
            if item.get("ok", True):
                continue
            item_oom = bool(item.get("oom_guarded")) or "[OOM-GUARD]" in str(
                item.get("failure_tail") or item.get("error_tail") or ""
            )
            item_to = bool(item.get("timed_out"))
            if item_oom or item_to:
                continue
            if (suite_to and "timed_out" not in item) or (suite_oom and "oom_guarded" not in item):
                continue
            return True
    return False


def _build_failure_summary(
    *,
    status: str,
    error: str,
    build: Mapping[str, Any],
    fuzz_build: Mapping[str, Any],
    suites: Mapping[str, Mapping[str, Any]],
) -> str:
    parts: list[str] = []
    if not build.get("ok", True):
        if bool(build.get("oom_guarded")) or "[OOM-GUARD]" in str(build.get("error_tail") or ""):
            parts.append("primary build aborted by [OOM-GUARD]")
        else:
            parts.append("primary build failed")
    if fuzz_build.get("ran") and not fuzz_build.get("ok", True):
        if bool(fuzz_build.get("oom_guarded")) or "[OOM-GUARD]" in str(fuzz_build.get("error_tail") or ""):
            parts.append("fuzz build aborted by [OOM-GUARD]")
        else:
            parts.append("fuzz build failed")
    for name, res in suites.items():
        if name in ADVISORY_DYNAMIC_SUITES:
            continue
        if not res.get("ran"):
            continue
        suite_oom = bool(res.get("oom_guarded")) or (
            "[OOM-GUARD]" in str(res.get("failure_tail") or res.get("error_tail") or "")
        )
        suite_to = bool(res.get("timed_out"))
        has_real_fail = _suite_has_real_non_infra_failure(res)
        if has_real_fail:
            parts.append(f"{name} failed")
            if suite_oom:
                parts.append(f"{name} aborted by [OOM-GUARD]")
            elif suite_to:
                parts.append(f"{name} timed out")
        elif suite_oom:
            parts.append(f"{name} aborted by [OOM-GUARD]")
        elif suite_to:
            parts.append(f"{name} timed out")
        elif not res.get("ok", True):
            parts.append(f"{name} failed")
    if status == "timed_out" and not any("timed out" in p for p in parts):
        parts.append("overall dynamic verification timeout exceeded")
    if not parts and error:
        return error.splitlines()[0][:200]
    return "; ".join(parts)


_PRIMARY_BUILD_STAMP_NAME = ".built_cpp_tree_sha"
_CPP_BUILD_INPUT_PATHS = ("src", "cmake", "CMakeLists.txt", "CMakePresets.json")


def compute_cpp_build_tree_stamp(worktree_dir: Path) -> str:
    """Compute a deterministic fingerprint of C++/CMake inputs in worktree_dir (empty on git error)."""
    try:
        ls_proc = run_git(
            ["ls-tree", "HEAD", "--", *_CPP_BUILD_INPUT_PATHS],
            cwd=worktree_dir,
            timeout_s=30.0,
            check=False,
        )
        if ls_proc.returncode != 0:
            return ""
        diff_proc = run_git(
            ["diff", "HEAD", "--", *_CPP_BUILD_INPUT_PATHS],
            cwd=worktree_dir,
            timeout_s=30.0,
            check=False,
        )
        if diff_proc.returncode != 0:
            return ""
        untracked_proc = run_git(
            ["ls-files", "--others", "--exclude-standard", "--", *_CPP_BUILD_INPUT_PATHS],
            cwd=worktree_dir,
            timeout_s=30.0,
            check=False,
        )
        if untracked_proc.returncode != 0:
            return ""
    except Exception:
        return ""

    h = hashlib.sha256()
    h.update(b"ls-tree\0")
    h.update((ls_proc.stdout or "").encode("utf-8", errors="replace"))
    h.update(b"\0diff\0")
    h.update((diff_proc.stdout or "").encode("utf-8", errors="replace"))
    h.update(b"\0untracked\0")
    for rel in sorted(ln.strip() for ln in (untracked_proc.stdout or "").splitlines() if ln.strip()):
        h.update(rel.encode("utf-8", errors="replace"))
        h.update(b"\0")
        p = worktree_dir / rel
        if p.is_file():
            try:
                h.update(p.read_bytes())
            except OSError:
                return ""
        h.update(b"\0")
    return h.hexdigest()


class DynamicRunner:
    """Executes dynamic CMake builds, sanitizer suites, mutation, TSan, Valgrind, and fuzzing."""

    def __init__(
        self,
        config: DynamicConfig,
        git_manager: GitCloneManager,
        static_analyzer: StaticAnalyzer | None = None,
        telemetry: TelemetryRecorder | None = None,
        log_buffer: WorkerLogRingBuffer | None = None,
    ) -> None:
        self.config = config
        self.git_manager = git_manager
        self.static_analyzer = static_analyzer
        self.telemetry = telemetry or TelemetryRecorder(Path(config.tmp_dir).parent / "telemetry.jsonl")
        self.log_buffer = log_buffer
        self._corpora_lock = threading.Lock()
        configure_ram_guard(config.max_worker_ram_gb, config.min_host_free_ram_gb)

    def _has_warm_binaries(self) -> bool:
        bdir = self.config.build_dir
        has_bitcoind = (bdir / "bin" / "bitcoind").exists() or (bdir / "bin" / "bitcoind.exe").exists()
        has_runner = (bdir / "test" / "functional" / "test_runner.py").exists()
        has_cfg = (bdir / "test" / "config.ini").exists()
        return has_bitcoind and has_runner and has_cfg

    def _primary_build_stamp_path(self) -> Path:
        return self.config.build_dir / _PRIMARY_BUILD_STAMP_NAME

    def _write_primary_build_stamp(self, worktree_dir: Path) -> None:
        stamp = compute_cpp_build_tree_stamp(worktree_dir)
        if not stamp:
            return
        stamp_path = self._primary_build_stamp_path()
        try:
            stamp_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = stamp_path.with_suffix(".tmp")
            tmp_path.write_text(stamp + "\n", encoding="utf-8")
            os.replace(tmp_path, stamp_path)
        except OSError:
            pass

    def _clear_primary_build_stamp(self) -> None:
        try:
            self._primary_build_stamp_path().unlink(missing_ok=True)
        except OSError:
            pass

    def _has_warm_binaries_for_worktree(self, worktree_dir: Path) -> bool:
        if not self._has_warm_binaries():
            return False
        stamp_path = self._primary_build_stamp_path()
        try:
            saved = stamp_path.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        if not saved:
            return False
        current = compute_cpp_build_tree_stamp(worktree_dir)
        return bool(current) and saved == current

    def _remaining_s(self, deadline: float) -> float:
        return deadline - time.monotonic()

    def _run_primary_build(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        *,
        targets: Sequence[str],
        deadline: float,
    ) -> tuple[dict[str, Any], bool]:
        started = time.monotonic()
        env = build_sanitizer_env(worktree_dir, self.config)
        self.config.build_dir.mkdir(parents=True, exist_ok=True)
        self.config.ccache_dir.mkdir(parents=True, exist_ok=True)

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": False,
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": list(targets),
                    "elapsed_s": 0.0,
                    "ccache_hit_rate": "",
                    "diff_warnings": [],
                    "error_tail": "overall timeout exceeded before primary configure",
                },
                True,
            )

        cfg_cmd = build_primary_cmake_configure_cmd(worktree_dir, self.config.build_dir, self.config)
        rc, cfg_out, timed_out, _ = _run_subprocess(
            cfg_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        cfg_warnings = extract_diff_warnings(
            cfg_out,
            changed_files,
            worktree_dir=worktree_dir,
            build_dir=Path(self.config.build_dir),
        )
        if timed_out or rc != 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": is_oom_guarded_result(rc, cfg_out, timed_out=timed_out),
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": list(targets),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                    "diff_warnings": cfg_warnings,
                    "error_tail": _tail_utf8(cfg_out, MAX_TAIL_BYTES),
                },
                timed_out,
            )

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": False,
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": list(targets),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                    "diff_warnings": cfg_warnings,
                    "error_tail": "overall timeout exceeded before primary build",
                },
                True,
            )

        build_jobs = max(1, int(self.config.build_jobs))
        retry_jobs = step_down_build_jobs(build_jobs)
        build_cmd = [
            "cmake",
            "--build",
            str(self.config.build_dir),
            "-j",
            str(build_jobs),
        ]
        if list(targets) == ["fuzz"]:
            build_cmd.extend(["--target", "fuzz"])
        rc, build_out, timed_out, _ = _run_subprocess(
            build_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        build_warnings = extract_diff_warnings(
            build_out,
            changed_files,
            worktree_dir=worktree_dir,
            build_dir=Path(self.config.build_dir),
        )
        diff_warnings = list(dict.fromkeys([*cfg_warnings, *build_warnings]))[:MAX_DIFF_WARNINGS]
        is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
        if (
            is_oom
            and (retry_jobs < build_jobs or is_host_memory_oom_guarded(rc, build_out, timed_out=timed_out))
            and self._remaining_s(deadline) > 15.0
        ):
            logger.warning(
                "primary build hit OOM-GUARD at -j %d; retrying once with -j %d...",
                build_jobs,
                retry_jobs,
            )
            mem_ok, _mem_reason = wait_for_host_memory(
                self.config.min_host_free_ram_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                suite_name=f"primary build (-j {retry_jobs} retry)",
            )
            rem_retry = self._remaining_s(deadline)
            if mem_ok and rem_retry > 5.0:
                retry_cmd = [
                    "cmake",
                    "--build",
                    str(self.config.build_dir),
                    "-j",
                    str(retry_jobs),
                ]
                if list(targets) == ["fuzz"]:
                    retry_cmd.extend(["--target", "fuzz"])
                rc, retry_out, timed_out, _ = _run_subprocess(
                    retry_cmd,
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=max(1.0, rem_retry),
                    low_priority=True,
                )
                retry_warnings = extract_diff_warnings(
                    retry_out,
                    changed_files,
                    worktree_dir=worktree_dir,
                    build_dir=Path(self.config.build_dir),
                )
                diff_warnings = list(dict.fromkeys([*diff_warnings, *retry_warnings]))[:MAX_DIFF_WARNINGS]
                build_out = retry_out
                is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)

        ok = (not timed_out) and (rc == 0)
        if list(targets) == ["all"]:
            if ok:
                self._write_primary_build_stamp(worktree_dir)
            else:
                self._clear_primary_build_stamp()
        return (
            {
                "ran": True,
                "ok": ok,
                "oom_guarded": bool(is_oom and not ok),
                "skipped_no_cpp_changes": False,
                "sanitizers": self.config.sanitizers,
                "targets": list(targets),
                "elapsed_s": round(time.monotonic() - started, 3),
                "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                "diff_warnings": diff_warnings,
                "error_tail": "" if ok else _tail_utf8(build_out, MAX_TAIL_BYTES),
            },
            timed_out,
        )

    def _run_fuzz_build(
        self,
        worktree_dir: Path,
        *,
        deadline: float,
        changed_files: Sequence[str] = (),
    ) -> tuple[dict[str, Any], bool]:
        started = time.monotonic()
        env = build_sanitizer_env(worktree_dir, self.config)
        self.config.fuzz_build_dir.mkdir(parents=True, exist_ok=True)
        self.config.ccache_dir.mkdir(parents=True, exist_ok=True)

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": False,
                    "elapsed_s": 0.0,
                    "diff_warnings": [],
                    "error_tail": "overall timeout exceeded before fuzz configure",
                },
                True,
            )

        cfg_cmd = build_fuzz_cmake_configure_cmd(worktree_dir, self.config.fuzz_build_dir, self.config)
        rc, cfg_out, timed_out, _ = _run_subprocess(
            cfg_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        cfg_warnings = extract_diff_warnings(
            cfg_out,
            changed_files,
            worktree_dir=worktree_dir,
            build_dir=Path(self.config.fuzz_build_dir),
        )
        if timed_out or rc != 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": is_oom_guarded_result(rc, cfg_out, timed_out=timed_out),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "diff_warnings": cfg_warnings,
                    "error_tail": _tail_utf8(cfg_out, MAX_TAIL_BYTES),
                },
                timed_out,
            )

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": False,
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "diff_warnings": cfg_warnings,
                    "error_tail": "overall timeout exceeded before fuzz build",
                },
                True,
            )

        build_jobs = max(1, int(self.config.build_jobs))
        retry_jobs = step_down_build_jobs(build_jobs)
        rc, build_out, timed_out, _ = _run_subprocess(
            [
                "cmake",
                "--build",
                str(self.config.fuzz_build_dir),
                "-j",
                str(build_jobs),
            ],
            cwd=worktree_dir,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        build_warnings = extract_diff_warnings(
            build_out,
            changed_files,
            worktree_dir=worktree_dir,
            build_dir=Path(self.config.fuzz_build_dir),
        )
        diff_warnings = list(dict.fromkeys([*cfg_warnings, *build_warnings]))[:MAX_DIFF_WARNINGS]
        is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
        if (
            is_oom
            and (retry_jobs < build_jobs or is_host_memory_oom_guarded(rc, build_out, timed_out=timed_out))
            and self._remaining_s(deadline) > 15.0
        ):
            logger.warning(
                "fuzz build hit OOM-GUARD at -j %d; retrying once with -j %d...",
                build_jobs,
                retry_jobs,
            )
            mem_ok, _mem_reason = wait_for_host_memory(
                self.config.min_host_free_ram_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                suite_name=f"fuzz build (-j {retry_jobs} retry)",
            )
            rem_retry = self._remaining_s(deadline)
            if mem_ok and rem_retry > 5.0:
                rc, retry_out, timed_out, _ = _run_subprocess(
                    [
                        "cmake",
                        "--build",
                        str(self.config.fuzz_build_dir),
                        "-j",
                        str(retry_jobs),
                    ],
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=max(1.0, rem_retry),
                    low_priority=True,
                )
                retry_warnings = extract_diff_warnings(
                    retry_out,
                    changed_files,
                    worktree_dir=worktree_dir,
                    build_dir=Path(self.config.fuzz_build_dir),
                )
                diff_warnings = list(dict.fromkeys([*diff_warnings, *retry_warnings]))[:MAX_DIFF_WARNINGS]
                build_out = retry_out
                is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)

        ok = (not timed_out) and (rc == 0)
        repro_stamp = self.config.fuzz_build_dir / ".repro_head_sha"
        if ok:
            try:
                head_proc = run_git(["rev-parse", "HEAD"], cwd=worktree_dir, timeout_s=15.0, check=False)
                if head_proc.returncode == 0 and head_proc.stdout.strip():
                    repro_stamp.write_text(head_proc.stdout.strip().lower() + "\n", encoding="utf-8")
            except Exception:
                pass
        else:
            try:
                repro_stamp.unlink(missing_ok=True)
            except OSError:
                pass
        return (
            {
                "ran": True,
                "ok": ok,
                "oom_guarded": bool(is_oom and not ok),
                "elapsed_s": round(time.monotonic() - started, 3),
                "diff_warnings": diff_warnings,
                "error_tail": "" if ok else _tail_utf8(build_out, MAX_TAIL_BYTES),
            },
            timed_out,
        )

    def _symlink_refresh_if_needed(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        deadline: float,
    ) -> tuple[bool, bool, str]:
        """Refresh CMake symlinks if any changed test/functional/* file is missing or stale in build_dir."""
        needs_refresh = False
        for rel in changed_files:
            if rel.startswith("test/functional/"):
                in_wt = (worktree_dir / rel).exists()
                in_build = (self.config.build_dir / rel).exists()
                if (in_wt and not in_build) or (in_build and not in_wt):
                    needs_refresh = True
                    break
        if not needs_refresh:
            return True, False, ""

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return False, True, "overall timeout exceeded before symlink refresh"
        env = build_sanitizer_env(worktree_dir, self.config)
        rc, out, timed_out, _ = _run_subprocess(
            ["cmake", "-S", str(worktree_dir), "-B", str(self.config.build_dir)],
            cwd=worktree_dir,
            env=env,
            timeout_s=min(120.0, max(1.0, rem)),
        )
        if timed_out or rc != 0:
            return False, timed_out, _tail_utf8(out, MAX_TAIL_BYTES)
        return True, False, ""

    def _build_optional_tree(
        self,
        build_dir: Path,
        cfg_cmd: list[str],
        *,
        label: str,
        deadline: float,
    ) -> None:
        wt = self.config.worktree_dir
        build_dir.mkdir(parents=True, exist_ok=True)
        self.config.ccache_dir.mkdir(parents=True, exist_ok=True)
        env = build_sanitizer_env(wt, self.config)
        rem = self._remaining_s(deadline)
        if rem <= 0:
            raise RuntimeError(f"{label} warm-up timeout exceeded before configure")
        rc, out, to, _ = _run_subprocess(cfg_cmd, cwd=wt, env=env, timeout_s=max(1.0, rem), low_priority=True)
        if to or rc != 0:
            raise RuntimeError(out or f"{label} warm-up configure failed")
        rem = self._remaining_s(deadline)
        if rem <= 0:
            raise RuntimeError(f"{label} warm-up timeout exceeded before build")
        build_jobs = max(1, int(self.config.build_jobs))
        retry_jobs = step_down_build_jobs(build_jobs)
        rc, b_out, to, _ = _run_subprocess(
            [
                "cmake",
                "--build",
                str(build_dir),
                "-j",
                str(build_jobs),
            ],
            cwd=wt,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        if is_oom_guarded_result(rc, b_out, timed_out=to) and retry_jobs < build_jobs and self._remaining_s(deadline) > 15.0:
            logger.warning(
                "%s warm-up build hit OOM-GUARD at -j %d; retrying once with -j %d...",
                label,
                build_jobs,
                retry_jobs,
            )
            mem_ok, _mem_reason = wait_for_host_memory(
                self.config.min_host_free_ram_gb,
                max_wait_s=min(30.0, max(1.0, self._remaining_s(deadline) - 10.0)),
                suite_name=f"warmup:{label} (-j {retry_jobs} retry)",
            )
            rem_retry = self._remaining_s(deadline)
            if mem_ok and rem_retry > 5.0:
                rc, b_out, to, _ = _run_subprocess(
                    [
                        "cmake",
                        "--build",
                        str(build_dir),
                        "-j",
                        str(retry_jobs),
                    ],
                    cwd=wt,
                    env=env,
                    timeout_s=max(1.0, rem_retry),
                    low_priority=True,
                )
        if to or rc != 0:
            raise RuntimeError(b_out or f"{label} warm-up build failed")

    def warm_stage_primary(self, repo_url: str, sha: str) -> None:
        wt = self.git_manager.prepare_worktree(
            repo_url,
            sha,
            sha,
            self.config.worktree_dir,
        )
        deadline = time.monotonic() + self.config.overall_timeout_s
        build_res, timed_out = self._run_primary_build(wt, [], targets=["all"], deadline=deadline)
        if timed_out or not build_res["ok"]:
            raise RuntimeError(build_res.get("error_tail") or "Primary warm-up build failed")

    def warm_stage_fuzz(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        fuzz_res, timed_out = self._run_fuzz_build(
            self.config.worktree_dir,
            deadline=deadline,
            changed_files=(),
        )
        if timed_out or not fuzz_res["ok"]:
            raise RuntimeError(fuzz_res.get("error_tail") or "Fuzz warm-up build failed")

    def warm_stage_fuzz_nosan(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        cmd = fuzz_deep_runner.build_fuzz_nosan_cmake_configure_cmd(
            self.config.worktree_dir,
            self.config.fuzz_nosan_build_dir,
            self.config,
        )
        self._build_optional_tree(self.config.fuzz_nosan_build_dir, cmd, label="fuzz-nosan", deadline=deadline)

    def warm_stage_valgrind(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        cmd = fuzz_deep_runner.build_valgrind_cmake_configure_cmd(
            self.config.worktree_dir,
            self.config.valgrind_build_dir,
            self.config,
        )
        self._build_optional_tree(self.config.valgrind_build_dir, cmd, label="valgrind", deadline=deadline)

    def warm_stage_cov(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        cmd = fuzz_deep_runner.build_cov_cmake_configure_cmd(
            self.config.worktree_dir,
            self.config.cov_build_dir,
            self.config,
        )
        self._build_optional_tree(self.config.cov_build_dir, cmd, label="cov", deadline=deadline)

    def warm_stage_tsan(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        cmd = tsan_matrix_runner.build_tsan_cmake_configure_cmd(
            self.config.worktree_dir,
            self.config.tsan_build_dir,
            self.config,
        )
        self._build_optional_tree(self.config.tsan_build_dir, cmd, label="tsan", deadline=deadline)

    def warm_stage_nowallet(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        cmd = tsan_matrix_runner.build_nowallet_cmake_configure_cmd(
            self.config.worktree_dir,
            self.config.nowallet_build_dir,
            self.config,
        )
        self._build_optional_tree(self.config.nowallet_build_dir, cmd, label="nowallet", deadline=deadline)

    def warm_stage_gcc(self) -> None:
        deadline = time.monotonic() + self.config.overall_timeout_s
        cmd = tsan_matrix_runner.build_gcc_cmake_configure_cmd(
            self.config.worktree_dir,
            self.config.gcc_build_dir,
            self.config,
        )
        self._build_optional_tree(self.config.gcc_build_dir, cmd, label="gcc", deadline=deadline)

    def _run_ctest_all(
        self,
        worktree_dir: Path,
        deadline: float,
        *,
        changed_files: Sequence[str] | None = None,
        job_tag: str = "",
        progress_cb: Callable[[str], None] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": False,
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "elapsed_s": 0.0,
                    "timed_out": True,
                    "failed_tests": [],
                    "failure_tail": "overall timeout exceeded before ctest_all",
                },
                True,
            )
        ctest_tmp_dir = short_job_tmp_dir(self.config.tmp_dir, job_tag, "ct")
        env = build_sanitizer_env(worktree_dir, self.config)
        env["TMPDIR"] = str(ctest_tmp_dir)
        initial_jobs = max(1, int(self.config.ctest_jobs))
        retry_jobs = min(2, max(1, initial_jobs // 2))
        exclude_secp = should_exclude_secp256k1_ctest(changed_files)
        prefix = f"[job {job_tag}] " if job_tag else ""
        if exclude_secp:
            logger.info("%sctest_all: excluding ^secp256k1\\. (unchanged standalone crypto lib)", prefix)

        def _build_ctest_cmd(jobs: int) -> list[str]:
            ctest_cmd = [
                "ctest",
                "--test-dir",
                str(self.config.build_dir),
                "--output-on-failure",
                "--no-tests=error",
                f"-j{jobs}",
            ]
            if exclude_secp:
                ctest_cmd.extend(["-E", r"^secp256k1\."])
            return ctest_cmd

        started = time.monotonic()
        last_log_t = started
        last_log_idx = 0
        stream_stats = {"total": 0, "passed": 0, "failed": 0}
        stream_failed_tests: list[str] = []

        def _reset_stream() -> None:
            nonlocal last_log_idx
            last_log_idx = 0
            stream_stats["total"] = 0
            stream_stats["passed"] = 0
            stream_stats["failed"] = 0
            stream_failed_tests.clear()

        def _on_ctest_line(line: str) -> None:
            nonlocal last_log_t, last_log_idx
            m_prog = _CTEST_PROGRESS_RE.match(line)
            if not m_prog:
                return
            idx = int(m_prog.group(1))
            tot = int(m_prog.group(2))
            tname = m_prog.group(3)
            stream_stats["total"] = max(stream_stats["total"], tot)
            if " Passed " in line:
                stream_stats["passed"] += 1
            elif (
                "***Failed" in line
                or "***Exception" in line
                or "***Timeout" in line
                or "***Not Run" in line
            ):
                stream_stats["failed"] += 1
                if tname and tname not in stream_failed_tests:
                    stream_failed_tests.append(tname)
            elapsed_now = int(time.monotonic() - started)
            detail = f"{idx}/{tot} ({elapsed_now}s)"
            if progress_cb is not None:
                progress_cb(detail)
            now = time.monotonic()
            if idx == 1 or (idx - last_log_idx) >= 50 or (now - last_log_t) >= 60.0 or idx == tot:
                last_log_t = now
                last_log_idx = idx
                logger.info("%sctest_all: %s", prefix, detail)

        def _parse_ctest_attempt(
            attempt_out: str,
            *,
            incomplete: bool,
        ) -> tuple[int, int, int, list[str]]:
            a_total = 0
            a_passed = 0
            a_failed = 0
            a_failed_tests: list[str] = []
            m = _CTEST_SUMMARY_RE.search(attempt_out)
            if m:
                a_failed = int(m.group(2))
                a_total = int(m.group(3))
                a_passed = max(0, a_total - a_failed)
            elif incomplete:
                parsed_total = 0
                parsed_passed = 0
                parsed_failed = 0
                parsed_failed_names: list[str] = []
                for raw_line in attempt_out.splitlines():
                    m_prog = _CTEST_PROGRESS_RE.match(raw_line)
                    if not m_prog:
                        continue
                    parsed_total = max(parsed_total, int(m_prog.group(2)))
                    if " Passed " in raw_line:
                        parsed_passed += 1
                    elif (
                        "***Failed" in raw_line
                        or "***Exception" in raw_line
                        or "***Timeout" in raw_line
                        or "***Not Run" in raw_line
                    ):
                        parsed_failed += 1
                        nm = m_prog.group(3)
                        if nm and nm not in parsed_failed_names:
                            parsed_failed_names.append(nm)
                stream_done = stream_stats["passed"] + stream_stats["failed"]
                parsed_done = parsed_passed + parsed_failed
                if stream_stats["total"] > 0 and (stream_done >= parsed_done or stream_stats["failed"] > parsed_failed):
                    a_total = stream_stats["total"]
                    a_passed = stream_stats["passed"]
                    a_failed = stream_stats["failed"]
                    a_failed_tests.extend(stream_failed_tests)
                elif parsed_total > 0:
                    a_total = parsed_total
                    a_passed = parsed_passed
                    a_failed = parsed_failed
                    a_failed_tests.extend(parsed_failed_names)

            in_failed_section = False
            for line in attempt_out.splitlines():
                if "The following tests FAILED:" in line:
                    in_failed_section = True
                    continue
                if in_failed_section:
                    fm = _CTEST_FAILED_LINE_RE.match(line)
                    if fm:
                        nm = fm.group(1)
                        if nm not in a_failed_tests:
                            a_failed_tests.append(nm)
                    elif not line.strip():
                        in_failed_section = False
            return a_total, a_passed, a_failed, a_failed_tests

        try:
            ctest_tmp_dir.mkdir(parents=True, exist_ok=True)
            rc, out, timed_out, elapsed = _invoke_call_subprocess(
                _build_ctest_cmd(initial_jobs),
                cwd=worktree_dir,
                env=env,
                timeout_s=min(self.config.ctest_timeout_s, max(1.0, rem)),
                on_line=_on_ctest_line,
                max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
            )
            total, passed, failed, failed_tests = _parse_ctest_attempt(out, incomplete=(timed_out or rc != 0))
            is_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)
            if (
                is_oom
                and (retry_jobs < initial_jobs or is_host_memory_oom_guarded(rc, out, timed_out=timed_out))
                and failed == 0
                and stream_stats["failed"] == 0
                and not failed_tests
                and self._remaining_s(deadline) > 15.0
            ):
                logger.warning(
                    "%sctest_all hit OOM-GUARD at -j%d (0 test failures); retrying once with -j%d...",
                    prefix,
                    initial_jobs,
                    retry_jobs,
                )
                mem_ok, _mem_reason = wait_for_host_memory(
                    self.config.min_host_free_ram_gb,
                    max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                    suite_name=f"ctest_all (-j{retry_jobs} retry)",
                )
                rem_retry = self._remaining_s(deadline)
                if mem_ok and rem_retry > 5.0:
                    _reset_stream()
                    rc, out, timed_out, retry_elapsed = _invoke_call_subprocess(
                        _build_ctest_cmd(retry_jobs),
                        cwd=worktree_dir,
                        env=env,
                        timeout_s=min(self.config.ctest_timeout_s, max(1.0, rem_retry)),
                        on_line=_on_ctest_line,
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                    elapsed = round(elapsed + retry_elapsed, 3)
                    total, passed, failed, failed_tests = _parse_ctest_attempt(
                        out,
                        incomplete=(timed_out or rc != 0),
                    )
                    is_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)

            ok = (not timed_out) and (rc == 0) and (total > 0) and (failed == 0)
            return (
                {
                    "ran": True,
                    "ok": ok,
                    "oom_guarded": bool(is_oom and not ok),
                    "total": total,
                    "passed": passed,
                    "failed": failed,
                    "elapsed_s": elapsed,
                    "timed_out": timed_out,
                    "failed_tests": failed_tests,
                    "failure_tail": "" if ok else _tail_utf8(out, MAX_TAIL_BYTES),
                },
                timed_out,
            )
        finally:
            _remove_tree(ctest_tmp_dir)

    def _run_bench_sanity(
        self,
        worktree_dir: Path,
        deadline: float,
    ) -> tuple[dict[str, Any], bool]:
        """Run bench_bitcoin -sanity-check using the already-built ASan/UBSan binary."""
        bench_bin = _resolve_binary(self.config.build_dir / "bin" / "bench_bitcoin")
        if not bench_bin.exists():
            return (
                {
                    "ran": False,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 0.0,
                    "failure_tail": "",
                },
                False,
            )
        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "elapsed_s": 0.0,
                    "failure_tail": "overall timeout exceeded before bench_sanity",
                },
                True,
            )
        lsan_ok = probe_lsan_supported(bench_bin, worktree_dir, self.config)
        env = build_sanitizer_env(worktree_dir, self.config, detect_leaks=lsan_ok)
        rc, out, timed_out, elapsed = _run_subprocess(
            [str(bench_bin), "-sanity-check"],
            cwd=worktree_dir,
            env=env,
            timeout_s=min(self.config.bench_sanity_timeout_s, max(1.0, rem)),
            low_priority=True,
        )
        ok = (not timed_out) and (rc == 0)
        return (
            {
                "ran": True,
                "ok": ok,
                "timed_out": timed_out,
                "elapsed_s": elapsed,
                "failure_tail": "" if ok else _tail_utf8(out, MAX_TAIL_BYTES),
            },
            timed_out,
        )

    def _run_lint_check(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        base_sha: str,
        head_sha: str,
        deadline: float,
    ) -> tuple[dict[str, Any], bool]:
        """Run fast Python syntax (py_compile), git conflict-marker, and advisory ruff checks."""
        wt_resolved = worktree_dir.resolve()
        py_files = _filter_safe_worktree_files(wt_resolved, changed_files, suffix=".py")
        ruff_cfg_files = _filter_safe_worktree_files(
            wt_resolved,
            [p for p in changed_files if _is_ruff_config_path(str(p or ""))],
        )
        ruff_config_changed = any(_is_ruff_config_path(str(p or "")) for p in changed_files)
        if not py_files and not ruff_config_changed:
            return (
                {
                    "ran": False,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 0.0,
                    "files_checked": 0,
                    "ruff_scope": "diff",
                    "ruff_files_checked": 0,
                    "syntax_errors": [],
                    "conflict_markers": [],
                    "ruff_warnings": [],
                    "failure_tail": "",
                },
                False,
            )

        started = time.monotonic()
        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "elapsed_s": 0.0,
                    "files_checked": len(py_files),
                    "ruff_scope": "diff",
                    "ruff_files_checked": 0,
                    "syntax_errors": [],
                    "conflict_markers": [],
                    "ruff_warnings": [],
                    "failure_tail": "overall timeout exceeded before lint_check",
                },
                True,
            )

        syntax_errors: list[str] = []
        conflict_markers: list[str] = []
        ruff_warnings: list[str] = []
        failure_parts: list[str] = []
        any_timeout = False
        ruff_scope = "diff"
        ruff_files_checked = 0
        lint_env = scrub_subprocess_env()

        # 1. Hard-gating Python syntax compilation check (-I isolates from untrusted worktree imports)
        if py_files:
            rc, py_out, py_to, _ = _run_subprocess(
                [sys.executable, "-I", "-m", "py_compile", "--", *py_files],
                cwd=worktree_dir,
                env=lint_env,
                timeout_s=min(self.config.lint_timeout_s, max(1.0, rem)),
                low_priority=True,
            )
            if py_to:
                any_timeout = True
                failure_parts.append("py_compile timed out")
            elif rc != 0:
                for line in (py_out or "").splitlines():
                    stripped = line.strip()
                    if stripped:
                        syntax_errors.append(stripped)
                failure_parts.append(py_out or "py_compile failed")

        # 2. Hard-gating leftover conflict marker check via git diff --check
        diff_targets = list(dict.fromkeys([*py_files, *ruff_cfg_files]))
        rem = self._remaining_s(deadline)
        if not any_timeout and rem > 0 and diff_targets and base_sha and head_sha and base_sha != head_sha:
            try:
                chk_proc = run_git(
                    ["diff", "--check", f"{base_sha}..{head_sha}", "--", *diff_targets],
                    cwd=worktree_dir,
                    timeout_s=min(30.0, max(1.0, rem)),
                    check=False,
                )
                if chk_proc.returncode != 0 and chk_proc.stdout:
                    for line in chk_proc.stdout.splitlines():
                        if _CONFLICT_MARKER_RE.search(line):
                            conflict_markers.append(line.strip())
                    if conflict_markers:
                        failure_parts.append("\n".join(conflict_markers[:20]))
            except Exception:
                pass

        # 3. Advisory ruff check (repo-wide when ruff.toml/.ruff.toml changed, diff-scoped otherwise)
        rem = self._remaining_s(deadline)
        ruff_bin = shutil.which("ruff")
        if not any_timeout and rem > 0 and ruff_bin:
            if ruff_config_changed:
                ls_ok, repo_py_files = _list_repo_lint_py_files(worktree_dir, rem)
                if ls_ok:
                    ruff_scope = "repo"
                    ruff_targets = repo_py_files
                else:
                    ruff_scope = "diff"
                    ruff_targets = py_files
            else:
                ruff_scope = "diff"
                ruff_targets = py_files

            for batch_start in range(0, len(ruff_targets), _RUFF_BATCH_SIZE):
                rem = self._remaining_s(deadline)
                if rem <= 0:
                    any_timeout = True
                    failure_parts.append("ruff check timed out")
                    break
                batch = ruff_targets[batch_start : batch_start + _RUFF_BATCH_SIZE]
                r_rc, r_out, r_to, _ = _run_subprocess(
                    [ruff_bin, "check", "--no-cache", "--output-format=concise", "--", *batch],
                    cwd=worktree_dir,
                    env=lint_env,
                    timeout_s=min(self.config.lint_timeout_s, max(1.0, rem)),
                    low_priority=True,
                )
                if r_to:
                    any_timeout = True
                    failure_parts.append("ruff check timed out")
                    break
                if r_rc == 2:
                    detail = _summarize_ruff_exit2_error(r_out, worktree_dir=worktree_dir)
                    ruff_warnings.insert(0, f"ruff config/version error (exit 2): {detail}")
                    del ruff_warnings[MAX_DIFF_WARNINGS:]
                    break
                if r_rc not in (0, 1):
                    ruff_warnings.insert(0, f"ruff check failed (exit {r_rc})")
                    del ruff_warnings[MAX_DIFF_WARNINGS:]
                    break
                ruff_files_checked += len(batch)
                if r_rc == 1:
                    batch_added = False
                    for line in (r_out or "").splitlines():
                        stripped = line.strip()
                        if stripped and not _RUFF_SUMMARY_LINE_RE.match(stripped):
                            if len(ruff_warnings) < MAX_DIFF_WARNINGS:
                                ruff_warnings.append(stripped)
                                batch_added = True
                            else:
                                break
                    if not batch_added and len(ruff_warnings) < MAX_DIFF_WARNINGS:
                        ruff_warnings.append(f"ruff check exited with code {r_rc}")

        ok = (not any_timeout) and (not syntax_errors) and (not conflict_markers)
        return (
            {
                "ran": True,
                "ok": ok,
                "timed_out": any_timeout,
                "elapsed_s": round(time.monotonic() - started, 3),
                "files_checked": len(py_files),
                "ruff_scope": ruff_scope,
                "ruff_files_checked": ruff_files_checked,
                "syntax_errors": syntax_errors[:25],
                "conflict_markers": conflict_markers[:25],
                "ruff_warnings": ruff_warnings[:MAX_DIFF_WARNINGS],
                "failure_tail": "" if ok else _tail_utf8("\n".join(failure_parts), MAX_TAIL_BYTES),
            },
            any_timeout,
        )

    def _run_unit_stress(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        deadline: float,
        *,
        candidate_unit_tests: Sequence[str] = (),
        job_tag: str = "",
    ) -> tuple[dict[str, Any], bool]:
        boost_suites: list[str] = []
        seen_suites: set[str] = set()
        run_qt_tests = False
        direct_qt_test_edit = False
        used_candidates = False
        norm_changed = [
            rel
            for raw_rel in changed_files
            if (rel := _normalize_rel_path(raw_rel))
        ]

        for rel in norm_changed:
            if _QT_UNIT_CPP_RE.fullmatch(rel):
                run_qt_tests = True
                direct_qt_test_edit = True
                continue
            if _is_qt_code_path(rel):
                run_qt_tests = True
                if rel.startswith("src/qt/test/"):
                    direct_qt_test_edit = True
                continue
            if _PURE_UNIT_CPP_RE.fullmatch(rel):
                cpp_path = worktree_dir / rel
                if cpp_path.exists():
                    for suite_name in extract_boost_test_suites(cpp_path):
                        if suite_name not in seen_suites:
                            seen_suites.add(suite_name)
                            boost_suites.append(suite_name)

        has_non_qt_code = any(
            not _is_doc_or_non_code_path(rel) and not _is_qt_code_path(rel)
            for rel in norm_changed
        )
        if not boost_suites and (not run_qt_tests or has_non_qt_code) and candidate_unit_tests:
            for cand in candidate_unit_tests:
                sname = str(cand or "").strip()
                if (
                    not sname
                    or not _SAFE_UNIT_SUITE_RE.fullmatch(sname)
                    or ".." in sname
                    or "//" in sname
                    or sname.endswith("/")
                ):
                    continue
                if sname not in seen_suites:
                    seen_suites.add(sname)
                    boost_suites.append(sname)
                    if len(boost_suites) >= 3:
                        break
            used_candidates = bool(boost_suites)

        if not boost_suites and not run_qt_tests:
            return (
                {
                    "ran": False,
                    "ok": True,
                    "oom_guarded": False,
                    "runs_per_suite": self.config.unit_runs,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "results": [],
                },
                False,
            )

        started = time.monotonic()
        unit_tmp_dir = short_job_tmp_dir(self.config.tmp_dir, job_tag, "u")
        test_bitcoin_bin = _resolve_binary(self.config.build_dir / "bin" / "test_bitcoin")
        lsan_ok = probe_lsan_supported(test_bitcoin_bin, worktree_dir, self.config) if boost_suites else False
        env_unit = build_sanitizer_env(worktree_dir, self.config, detect_leaks=lsan_ok)
        env_unit["TMPDIR"] = str(unit_tmp_dir)
        env_qt = build_sanitizer_env(worktree_dir, self.config, detect_leaks=False)
        env_qt["TMPDIR"] = str(unit_tmp_dir)
        boost_runs_target = min(self.config.unit_runs, 5) if used_candidates else self.config.unit_runs
        qt_runs_target = (
            max(self.config.unit_runs, self.config.qt_direct_unit_runs)
            if direct_qt_test_edit
            else min(self.config.unit_runs, 5)
        )
        results: list[dict[str, Any]] = []
        any_timeout = False
        any_oom = False

        try:
            unit_tmp_dir.mkdir(parents=True, exist_ok=True)
            for suite in boost_suites:
                s_started = time.monotonic()
                runs_done = 0
                passed_cnt = 0
                failed_cnt = 0
                non_oom_failures = 0
                tail = ""
                suite_to = False
                suite_oom = False
                oom_retries_used = 0
                while runs_done < boost_runs_target:
                    rem = self._remaining_s(deadline)
                    if rem <= 0:
                        any_timeout = True
                        suite_to = True
                        failed_cnt += 1
                        runs_done += 1
                        tail = _tail_utf8("overall timeout exceeded during unit_stress", MAX_TAIL_BYTES)
                        break
                    cmd = [
                        str(test_bitcoin_bin),
                        f"--run_test={suite}",
                        "--catch_system_error=no",
                        "--log_level=test_suite",
                        "--",
                        "-printtoconsole=1",
                    ]
                    try:
                        rc, out, timed_out, _ = call_with_supported_kwargs(
                            _run_subprocess,
                            cmd,
                            optional_kwargs={"max_file_size_mb": DEFAULT_TEST_MAX_FILE_SIZE_MB},
                            cwd=worktree_dir,
                            env=env_unit,
                            timeout_s=min(self.config.unit_timeout_s, max(1.0, rem)),
                        )
                    except OSError as exc:
                        runs_done += 1
                        failed_cnt += 1
                        non_oom_failures += 1
                        tail = _tail_utf8(
                            f"failed to launch {test_bitcoin_bin.name}: {exc.strerror or type(exc).__name__}",
                            MAX_TAIL_BYTES,
                        )
                        break
                    if timed_out:
                        runs_done += 1
                        any_timeout = True
                        suite_to = True
                        failed_cnt += 1
                        cleaned_out = strip_boost_disabled_lines(out)
                        tail = _tail_utf8(
                            cleaned_out if cleaned_out.strip() else "unit_stress run timed out",
                            MAX_TAIL_BYTES,
                        )
                        break
                    run_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)
                    if (
                        run_oom
                        and is_host_memory_oom_guarded(rc, out, timed_out=timed_out)
                        and non_oom_failures == 0
                        and oom_retries_used == 0
                        and self._remaining_s(deadline) > 15.0
                    ):
                        logger.warning(
                            "unit_stress:%s hit host-memory OOM-GUARD; waiting for host RAM and retrying iteration once...",
                            suite,
                        )
                        oom_retries_used += 1
                        mem_ok, _mem_reason = wait_for_host_memory(
                            self.config.min_host_free_ram_gb,
                            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                            suite_name=f"unit_stress:{suite} (host-mem retry)",
                        )
                        if mem_ok and self._remaining_s(deadline) > 5.0:
                            continue
                    runs_done += 1
                    if rc == 0:
                        passed_cnt += 1
                    elif run_oom:
                        suite_oom = True
                        any_oom = True
                        failed_cnt += 1
                        if non_oom_failures == 0:
                            tail = _tail_utf8(strip_boost_disabled_lines(out), MAX_TAIL_BYTES)
                        break
                    else:
                        failed_cnt += 1
                        non_oom_failures += 1
                        tail = _tail_utf8(strip_boost_disabled_lines(out), MAX_TAIL_BYTES)
                suite_ok = (not suite_to) and (not suite_oom) and (failed_cnt == 0) and (runs_done == boost_runs_target)
                results.append(
                    {
                        "suite": suite,
                        "ok": suite_ok,
                        "oom_guarded": bool(suite_oom and non_oom_failures == 0 and not suite_ok),
                        "timed_out": bool(suite_to),
                        "target_runs": boost_runs_target,
                        "runs": runs_done,
                        "passed": passed_cnt,
                        "failed": failed_cnt,
                        "elapsed_s": round(time.monotonic() - s_started, 3),
                        "failure_tail": tail,
                    }
                )
                if any_timeout:
                    break

            if run_qt_tests and not any_timeout:
                qt_started = time.monotonic()
                test_qt_bin = _resolve_binary(self.config.build_dir / "bin" / "test_bitcoin-qt")
                runs_done = 0
                passed_cnt = 0
                failed_cnt = 0
                non_oom_failures = 0
                tail = ""
                suite_to = False
                suite_oom = False
                oom_retries_used = 0
                while runs_done < qt_runs_target:
                    rem = self._remaining_s(deadline)
                    if rem <= 0:
                        any_timeout = True
                        suite_to = True
                        failed_cnt += 1
                        runs_done += 1
                        tail = _tail_utf8("overall timeout exceeded during test_bitcoin-qt", MAX_TAIL_BYTES)
                        break
                    try:
                        rc, out, timed_out, _ = call_with_supported_kwargs(
                            _run_subprocess,
                            [str(test_qt_bin)],
                            optional_kwargs={"max_file_size_mb": DEFAULT_TEST_MAX_FILE_SIZE_MB},
                            cwd=worktree_dir,
                            env=env_qt,
                            timeout_s=min(self.config.unit_timeout_s, max(1.0, rem)),
                        )
                    except OSError as exc:
                        runs_done += 1
                        failed_cnt += 1
                        non_oom_failures += 1
                        tail = _tail_utf8(
                            f"failed to launch {test_qt_bin.name}: {exc.strerror or type(exc).__name__}",
                            MAX_TAIL_BYTES,
                        )
                        break
                    if timed_out:
                        runs_done += 1
                        any_timeout = True
                        suite_to = True
                        failed_cnt += 1
                        tail = _tail_utf8(out or "test_bitcoin-qt run timed out", MAX_TAIL_BYTES)
                        break
                    run_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)
                    if (
                        run_oom
                        and is_host_memory_oom_guarded(rc, out, timed_out=timed_out)
                        and non_oom_failures == 0
                        and oom_retries_used == 0
                        and self._remaining_s(deadline) > 15.0
                    ):
                        logger.warning(
                            "unit_stress:test_bitcoin-qt hit host-memory OOM-GUARD; "
                            "waiting for host RAM and retrying iteration once...",
                        )
                        oom_retries_used += 1
                        mem_ok, _mem_reason = wait_for_host_memory(
                            self.config.min_host_free_ram_gb,
                            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                            suite_name="unit_stress:test_bitcoin-qt (host-mem retry)",
                        )
                        if mem_ok and self._remaining_s(deadline) > 5.0:
                            continue
                    runs_done += 1
                    if rc == 0:
                        passed_cnt += 1
                    elif run_oom:
                        suite_oom = True
                        any_oom = True
                        failed_cnt += 1
                        if non_oom_failures == 0:
                            tail = _tail_utf8(out, MAX_TAIL_BYTES)
                        break
                    else:
                        failed_cnt += 1
                        non_oom_failures += 1
                        tail = _tail_utf8(out, MAX_TAIL_BYTES)
                suite_ok = (not suite_to) and (not suite_oom) and (failed_cnt == 0) and (runs_done == qt_runs_target)
                results.append(
                    {
                        "suite": "test_bitcoin-qt",
                        "ok": suite_ok,
                        "oom_guarded": bool(suite_oom and non_oom_failures == 0 and not suite_ok),
                        "timed_out": bool(suite_to),
                        "target_runs": qt_runs_target,
                        "runs": runs_done,
                        "passed": passed_cnt,
                        "failed": failed_cnt,
                        "elapsed_s": round(time.monotonic() - qt_started, 3),
                        "failure_tail": tail,
                    }
                )
        finally:
            _remove_tree(unit_tmp_dir)

        ok = (
            (not any_timeout)
            and (not any_oom)
            and bool(results)
            and all(r["failed"] == 0 and r["runs"] == r["target_runs"] for r in results)
        )
        runs_per_suite = qt_runs_target if (run_qt_tests and not boost_suites) else boost_runs_target
        return (
            {
                "ran": True,
                "ok": ok,
                "oom_guarded": bool(any_oom and not ok),
                "runs_per_suite": runs_per_suite,
                "elapsed_s": round(time.monotonic() - started, 3),
                "timed_out": any_timeout,
                "results": results,
            },
            any_timeout,
        )

    def _run_functional_all(
        self,
        worktree_dir: Path,
        job_id: str,
        deadline: float,
        *,
        changed_files: Sequence[str] | None = None,
        gcc_build_ready: bool = False,
        candidate_scripts: Sequence[str] | None = None,
        scope: str = "full",
        progress_cb: Callable[[str], None] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        eff_scope = "candidate" if str(scope or "").strip().lower() == "candidate" else "full"
        rem = self._remaining_s(deadline)
        if rem <= 0:
            to_res: dict[str, Any] = {
                "ran": True,
                "ok": False,
                "oom_guarded": False,
                "scope": eff_scope,
                "total": 0,
                "passed": 0,
                "skipped": 0,
                "failed": 0,
                "elapsed_s": 0.0,
                "timed_out": True,
                "skipped_tests": [],
                "failed_results": [],
                "failure_tail": "overall timeout exceeded before functional_all",
            }
            if eff_scope == "candidate":
                to_res["scripts_requested"] = list(candidate_scripts or ())
            return to_res, True

        exclude_dbcrash = should_exclude_dbcrash_under_asan(changed_files, self.config.sanitizers)
        run_gcc_dbcrash = should_run_gcc_dbcrash(
            changed_files,
            self.config.sanitizers,
            gcc_build_ready=gcc_build_ready,
        )
        gcc_runner = self.config.gcc_build_dir / "test" / "functional" / "test_runner.py"
        gcc_bitcoind = self.config.gcc_build_dir / "bin" / "bitcoind"
        db_rem = min(2400.0, max(0.0, self._remaining_s(deadline)))
        launch_gcc_dbcrash = (
            run_gcc_dbcrash
            and gcc_runner.exists()
            and gcc_bitcoind.exists()
            and db_rem >= 30.0
        )

        scripts: list[str] = []
        if eff_scope == "candidate":
            for raw_s in candidate_scripts or ():
                s = str(raw_s or "").strip()
                if not s:
                    continue
                if exclude_dbcrash and s == "feature_dbcrash.py":
                    continue
                if s not in scripts:
                    scripts.append(s)
            if not scripts and not launch_gcc_dbcrash:
                return (
                    {
                        "ran": False,
                        "ok": True,
                        "oom_guarded": False,
                        "scope": "candidate",
                        "skip_reason": "0 candidate/changed functional scripts; full sweep delegated to CI",
                        "scripts_requested": [],
                        "total": 0,
                        "passed": 0,
                        "skipped": 0,
                        "failed": 0,
                        "elapsed_s": 0.0,
                        "timed_out": False,
                        "skipped_tests": [],
                        "failed_results": [],
                        "failure_tail": "",
                    },
                    False,
                )

        run_asan_runner = (eff_scope == "full") or bool(scripts)
        tmp_job_dir = short_job_tmp_dir(self.config.tmp_dir, job_id, "f")
        csv_path = tmp_job_dir / "results.csv"
        runner_path = self.config.build_dir / "test" / "functional" / "test_runner.py"
        env = build_sanitizer_env(worktree_dir, self.config)
        env["PYTHONUNBUFFERED"] = "1"
        env["TMPDIR"] = str(tmp_job_dir)
        asan_func_jobs = (
            max(1, int(self.config.functional_jobs) - 1)
            if launch_gcc_dbcrash
            else max(1, int(self.config.functional_jobs))
        )
        cmd = [
            sys.executable,
            str(runner_path),
        ]
        if eff_scope == "full":
            cmd.append("--extended")
        cmd.extend([
            f"--jobs={asan_func_jobs}",
            f"--timeout-factor={self.config.functional_timeout_factor}",
            f"--tmpdirprefix={tmp_job_dir}",
            "--combinedlogslen=25",
            f"--resultsfile={csv_path}",
        ])
        if eff_scope == "candidate" and scripts:
            cmd.extend(scripts)
        if exclude_dbcrash:
            if eff_scope == "full":
                cmd.append("--exclude=feature_dbcrash.py")
            if launch_gcc_dbcrash:
                logger.info(
                    "[job %s] functional_all: excluding feature_dbcrash.py from ASan run "
                    "(DB/chainstate PR -> running concurrently on non-ASan GCC build, asan_jobs=%d, dbcrash_timeout=%.0fs)",
                    job_id[:8],
                    asan_func_jobs,
                    db_rem,
                )
            elif run_gcc_dbcrash:
                logger.info(
                    "[job %s] functional_all: skipping non-ASan GCC feature_dbcrash.py "
                    "(runner=%s, bitcoind=%s, rem=%.0fs)",
                    job_id[:8],
                    gcc_runner.exists(),
                    gcc_bitcoind.exists(),
                    db_rem,
                )
            elif is_dbcrash_relevant(changed_files):
                logger.info(
                    "[job %s] functional_all: excluding feature_dbcrash.py under ASan "
                    "(non-ASan GCC build unavailable)",
                    job_id[:8],
                )
            else:
                logger.info(
                    "[job %s] functional_all: excluding feature_dbcrash.py (non-DB/chainstate PR under ASan)",
                    job_id[:8],
                )
        started = time.monotonic()
        last_log_t = started
        last_log_count = 0
        stream_stats = {"passed": 0, "skipped": 0, "failed": 0, "total": 0}
        stream_completed: dict[str, str] = {}
        stream_skipped_tests: list[str] = []
        stream_failed_results: list[dict[str, str]] = []
        job_tag = job_id[:8]

        def _reset_stream_stats() -> None:
            nonlocal last_log_count
            last_log_count = 0
            stream_stats["passed"] = 0
            stream_stats["skipped"] = 0
            stream_stats["failed"] = 0
            stream_stats["total"] = 0
            stream_completed.clear()
            stream_skipped_tests.clear()
            stream_failed_results.clear()

        def _on_func_line(line: str) -> None:
            nonlocal last_log_t, last_log_count
            m_prog = _FUNC_PROGRESS_RE.match(line)
            if not m_prog:
                return
            done_idx = int(m_prog.group(1))
            tot = int(m_prog.group(2))
            test_name = m_prog.group(3).strip()
            status_raw = m_prog.group(4)
            status_low = status_raw.lower()
            stream_stats["total"] = max(stream_stats["total"], tot)
            if status_low == "passed":
                stream_stats["passed"] += 1
                if test_name and stream_completed.get(test_name) != "failed":
                    stream_completed[test_name] = "passed"
            elif status_low == "skipped":
                stream_stats["skipped"] += 1
                if test_name:
                    stream_skipped_tests.append(test_name)
                    if stream_completed.get(test_name) != "failed":
                        stream_completed[test_name] = "skipped"
            else:
                stream_stats["failed"] += 1
                if test_name:
                    stream_failed_results.append({"test": test_name, "status": status_raw})
                    stream_completed[test_name] = "failed"
            elapsed_now = int(time.monotonic() - started)
            detail = (
                f"{done_idx}/{tot} "
                f"({stream_stats['passed']} passed, {stream_stats['skipped']} skipped, "
                f"{stream_stats['failed']} failed, {elapsed_now}s)"
            )
            if progress_cb is not None:
                progress_cb(detail)
            now = time.monotonic()
            if status_low == "failed":
                logger.warning("[job %s] functional_all FAILED: %s (%s)", job_tag, test_name, detail)
                last_log_t = now
                last_log_count = done_idx
            elif done_idx == 1 or (done_idx - last_log_count) >= 25 or (now - last_log_t) >= 60.0 or done_idx == tot:
                last_log_t = now
                last_log_count = done_idx
                logger.info("[job %s] functional_all: %s", job_tag, detail)

        def _parse_attempt_results(
            attempt_csv: Path,
            attempt_out: str,
        ) -> tuple[int, int, int, int, list[str], list[dict[str, str]], dict[str, str]]:
            a_passed = 0
            a_skipped = 0
            a_failed = 0
            a_skipped_tests: list[str] = []
            a_failed_results: list[dict[str, str]] = []
            a_completed: dict[str, str] = {}

            if attempt_csv.exists():
                with attempt_csv.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                    reader = csv.reader(fh)
                    for row in reader:
                        if not row:
                            continue
                        test_name = row[0].strip()
                        if not test_name or test_name.lower() == "test" or test_name == "ALL":
                            continue
                        status_val = row[1].strip() if len(row) > 1 else ""
                        low = status_val.lower()
                        if low == "passed":
                            a_passed += 1
                            if a_completed.get(test_name) != "failed":
                                a_completed[test_name] = "passed"
                        elif low == "skipped":
                            a_skipped += 1
                            a_skipped_tests.append(test_name)
                            if a_completed.get(test_name) != "failed":
                                a_completed[test_name] = "skipped"
                        else:
                            a_failed += 1
                            a_failed_results.append({"test": test_name, "status": status_val})
                            a_completed[test_name] = "failed"

            a_total = a_passed + a_skipped + a_failed
            if a_total == 0:
                # Fallback when test_runner.py timed out or was OOM-guarded before writing results.csv:
                # parse progress lines like "445/507 - wallet_sendall.py passed, 12 s".
                out_passed = 0
                out_skipped = 0
                out_failed = 0
                out_skipped_tests: list[str] = []
                out_failed_results: list[dict[str, str]] = []
                out_completed: dict[str, str] = {}
                reported_total = 0
                if attempt_out:
                    for m in re.finditer(
                        r"(?m)^\s*(\d+)/(\d+)\s+-\s+(.+?)\s+(passed|skipped|failed)\b",
                        attempt_out,
                        re.IGNORECASE,
                    ):
                        reported_total = max(reported_total, int(m.group(2)))
                        test_name = m.group(3).strip()
                        status_low = m.group(4).lower()
                        if status_low == "passed":
                            out_passed += 1
                            if test_name and out_completed.get(test_name) != "failed":
                                out_completed[test_name] = "passed"
                        elif status_low == "skipped":
                            out_skipped += 1
                            out_skipped_tests.append(test_name)
                            if test_name and out_completed.get(test_name) != "failed":
                                out_completed[test_name] = "skipped"
                        else:
                            out_failed += 1
                            out_failed_results.append({"test": test_name, "status": m.group(4)})
                            if test_name:
                                out_completed[test_name] = "failed"
                stream_done = stream_stats["passed"] + stream_stats["skipped"] + stream_stats["failed"]
                out_done = out_passed + out_skipped + out_failed
                if stream_done > out_done or stream_stats["failed"] > out_failed:
                    a_passed = stream_stats["passed"]
                    a_skipped = stream_stats["skipped"]
                    a_failed = stream_stats["failed"]
                    a_skipped_tests = list(stream_skipped_tests)
                    a_failed_results = list(stream_failed_results)
                    a_completed = dict(stream_completed)
                    a_total = max(stream_stats["total"], stream_done)
                else:
                    a_passed = out_passed
                    a_skipped = out_skipped
                    a_failed = out_failed
                    a_skipped_tests = out_skipped_tests
                    a_failed_results = out_failed_results
                    a_completed = out_completed
                    a_total = max(reported_total, out_done)
            return a_total, a_passed, a_skipped, a_failed, a_skipped_tests, a_failed_results, a_completed

        try:
            tmp_job_dir.mkdir(parents=True, exist_ok=True)
            db_holder: dict[str, Any] = {}
            db_thread: threading.Thread | None = None
            db_env: dict[str, str] = {}
            db_csv = tmp_job_dir / "db" / "results.csv"
            if launch_gcc_dbcrash:
                db_tmp_dir = tmp_job_dir / "db"
                db_tmp_dir.mkdir(parents=True, exist_ok=True)
                db_env = scrub_subprocess_env()
                for san_var in ("ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS", "TSAN_OPTIONS"):
                    db_env.pop(san_var, None)
                db_env["PYTHONUNBUFFERED"] = "1"
                db_env["QT_QPA_PLATFORM"] = "minimal"
                db_env["TMPDIR"] = str(db_tmp_dir)
                db_cmd = [
                    sys.executable,
                    str(gcc_runner),
                    "feature_dbcrash.py",
                    "--jobs=1",
                    f"--timeout-factor={self.config.functional_timeout_factor}",
                    f"--tmpdirprefix={db_tmp_dir}",
                    "--combinedlogslen=25",
                    f"--resultsfile={db_csv}",
                ]

                def _run_dbcrash_bg() -> None:
                    db_rc, db_out, db_to, db_elapsed = _invoke_call_subprocess(
                        db_cmd,
                        cwd=worktree_dir,
                        env=db_env,
                        timeout_s=db_rem,
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                    db_holder["result"] = (db_rc, db_out, db_to, db_elapsed)
                    logger.info(
                        "[job %s] functional_all: feature_dbcrash.py (GCC) -> %s (%.1fs)",
                        job_tag,
                        "TIMEOUT" if db_to else ("OK" if db_rc == 0 else "FAIL"),
                        db_elapsed,
                    )

                logger.info(
                    "[job %s] functional_all: starting feature_dbcrash.py on non-ASan GCC build in parallel (timeout=%.0fs)...",
                    job_tag,
                    db_rem,
                )
                db_thread = threading.Thread(target=_run_dbcrash_bg, name=f"dbcrash-gcc-{job_tag}", daemon=True)
                db_thread.start()

            passed = 0
            skipped = 0
            failed = 0
            total = 0
            skipped_tests: list[str] = []
            failed_results: list[dict[str, str]] = []
            asan_oom = False
            db_oom = False
            retry_ran_zero = False

            if run_asan_runner:
                try:
                    rc, out, timed_out, elapsed = _invoke_call_subprocess(
                        cmd,
                        cwd=worktree_dir,
                        env=env,
                        timeout_s=min(self.config.functional_timeout_s, max(1.0, rem)),
                        on_line=_on_func_line,
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                    (
                        total,
                        passed,
                        skipped,
                        failed,
                        skipped_tests,
                        failed_results,
                        completed_map,
                    ) = _parse_attempt_results(csv_path, out)
                    asan_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)
                    retry_jobs = max(1, asan_func_jobs // 2)
                    if (
                        asan_oom
                        and (retry_jobs < asan_func_jobs or is_host_memory_oom_guarded(rc, out, timed_out=timed_out))
                        and failed == 0
                        and stream_stats["failed"] == 0
                        and self._remaining_s(deadline) > 15.0
                    ):
                        prev_total = total
                        carry_passed = 0
                        carry_skipped = 0
                        carry_skipped_tests: list[str] = []
                        retry_scripts = list(scripts)
                        if eff_scope == "candidate" and scripts:
                            wt_runner = worktree_dir / "test" / "functional" / "test_runner.py"
                            runner_for_ast = runner_path if runner_path.exists() else wt_runner
                            multi_variants = _parse_multi_variant_scripts(runner_for_ast)
                            if multi_variants is not None:
                                for s in scripts:
                                    if any(k.startswith(f"{s} ") for k in completed_map):
                                        multi_variants.add(s)
                                already_done = {
                                    s
                                    for s in scripts
                                    if s not in multi_variants
                                    and completed_map.get(s) in ("passed", "skipped")
                                }
                                remaining_scripts = [s for s in scripts if s not in already_done]
                                if remaining_scripts:
                                    retry_scripts = remaining_scripts
                                    carry_passed = sum(
                                        1
                                        for s in scripts
                                        if s in already_done and completed_map.get(s) == "passed"
                                    )
                                    carry_skipped_tests = [
                                        s
                                        for s in scripts
                                        if s in already_done and completed_map.get(s) == "skipped"
                                    ]
                                    carry_skipped = len(carry_skipped_tests)

                        logger.warning(
                            "[job %s] functional_all hit OOM-GUARD at jobs=%d (0 test failures); "
                            "retrying once with jobs=%d%s...",
                            job_tag,
                            asan_func_jobs,
                            retry_jobs,
                            f" ({len(retry_scripts)}/{len(scripts)} remaining script(s))"
                            if eff_scope == "candidate" and scripts
                            else "",
                        )
                        mem_ok, _mem_reason = wait_for_host_memory(
                            self.config.min_host_free_ram_gb,
                            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                            suite_name=f"functional_all (jobs={retry_jobs} retry)",
                        )
                        rem_retry = self._remaining_s(deadline)
                        if mem_ok and rem_retry > 5.0:
                            retry_tmp_dir = tmp_job_dir / "r"
                            retry_tmp_dir.mkdir(parents=True, exist_ok=True)
                            retry_csv_path = retry_tmp_dir / "results.csv"
                            retry_env = dict(env)
                            retry_env["TMPDIR"] = str(retry_tmp_dir)
                            retry_cmd = [
                                sys.executable,
                                str(runner_path),
                            ]
                            if eff_scope == "full":
                                retry_cmd.append("--extended")
                            retry_cmd.extend([
                                f"--jobs={retry_jobs}",
                                f"--timeout-factor={self.config.functional_timeout_factor}",
                                f"--tmpdirprefix={retry_tmp_dir}",
                                "--combinedlogslen=25",
                                f"--resultsfile={retry_csv_path}",
                            ])
                            if eff_scope == "candidate" and retry_scripts:
                                retry_cmd.extend(retry_scripts)
                            if exclude_dbcrash and eff_scope == "full":
                                retry_cmd.append("--exclude=feature_dbcrash.py")
                            _reset_stream_stats()
                            rc, out, timed_out, retry_elapsed = _invoke_call_subprocess(
                                retry_cmd,
                                cwd=worktree_dir,
                                env=retry_env,
                                timeout_s=min(self.config.functional_timeout_s, max(1.0, rem_retry)),
                                on_line=_on_func_line,
                                max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                            )
                            elapsed = round(elapsed + retry_elapsed, 3)
                            (
                                r_total,
                                r_passed,
                                r_skipped,
                                r_failed,
                                r_skipped_tests,
                                r_failed_results,
                                _r_completed,
                            ) = _parse_attempt_results(retry_csv_path, out)
                            retry_ran_zero = r_total == 0
                            passed = carry_passed + r_passed
                            skipped = carry_skipped + r_skipped
                            failed = r_failed
                            skipped_tests = [*carry_skipped_tests, *r_skipped_tests]
                            failed_results = list(r_failed_results)
                            carried_total = carry_passed + carry_skipped
                            preserve_prev = (
                                prev_total
                                if (carried_total > 0 and (timed_out or rc != 0 or r_total == 0))
                                else 0
                            )
                            total = max(carried_total + r_total, passed + skipped + failed, preserve_prev)
                            asan_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)
                finally:
                    if db_thread is not None:
                        if db_thread.is_alive() and progress_cb is not None:
                            progress_cb("waiting on feature_dbcrash.py (non-ASan GCC)")
                        db_thread.join()
            else:
                rc, out, timed_out, elapsed = 0, "", False, 0.0
                if db_thread is not None:
                    if db_thread.is_alive() and progress_cb is not None:
                        progress_cb("waiting on feature_dbcrash.py (non-ASan GCC)")
                    db_thread.join()

            def _parse_dbcrash_csv(
                csv_file: Path,
            ) -> tuple[int, int, int, list[str], list[dict[str, str]]]:
                d_passed = 0
                d_skipped = 0
                d_failed = 0
                d_skipped_tests: list[str] = []
                d_failed_results: list[dict[str, str]] = []
                if csv_file.exists():
                    with csv_file.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                        for row in csv.reader(fh):
                            if not row:
                                continue
                            tname = row[0].strip()
                            if not tname or tname.lower() == "test" or tname == "ALL":
                                continue
                            st_val = row[1].strip() if len(row) > 1 else ""
                            low = st_val.lower()
                            if low == "passed":
                                d_passed += 1
                            elif low == "skipped":
                                d_skipped += 1
                                d_skipped_tests.append(f"{tname} (gcc)")
                            else:
                                d_failed += 1
                                d_failed_results.append({"test": f"{tname} (gcc)", "status": st_val})
                return d_passed, d_skipped, d_failed, d_skipped_tests, d_failed_results

            ok = (
                (not timed_out)
                and (not retry_ran_zero)
                and (rc == 0)
                and (total > 0)
                and (failed == 0)
                if run_asan_runner
                else False
            )
            combined_out = out
            dbcrash_gcc_info: dict[str, Any] | None = None
            if "result" in db_holder:
                db_rc, db_out, db_to, db_elapsed = db_holder["result"]
                db_oom = is_oom_guarded_result(db_rc, db_out, timed_out=db_to)
                db_passed, db_skipped, db_failed, db_skipped_tests, db_failed_results = _parse_dbcrash_csv(db_csv)
                db_out_failed = bool(
                    re.search(r"(?m)^\s*\d+/\d+\s+-\s+.+?\s+failed\b", db_out or "", re.IGNORECASE)
                )
                if (
                    db_oom
                    and db_failed == 0
                    and not db_out_failed
                    and (run_asan_runner or is_host_memory_oom_guarded(db_rc, db_out, timed_out=db_to))
                    and self._remaining_s(deadline) > 15.0
                ):
                    logger.warning(
                        "[job %s] functional_all: feature_dbcrash.py (GCC) hit OOM-GUARD%s; retrying once solo...",
                        job_tag,
                        " during parallel ASan batch" if run_asan_runner else "",
                    )
                    mem_ok, _mem_reason = wait_for_host_memory(
                        self.config.min_host_free_ram_gb,
                        max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                        suite_name="functional_all:feature_dbcrash (solo retry)",
                    )
                    rem_db_retry = self._remaining_s(deadline)
                    if mem_ok and rem_db_retry > 5.0:
                        db_retry_tmp_dir = tmp_job_dir / "dbr"
                        db_retry_tmp_dir.mkdir(parents=True, exist_ok=True)
                        db_retry_csv = db_retry_tmp_dir / "results.csv"
                        db_retry_env = dict(db_env)
                        db_retry_env["TMPDIR"] = str(db_retry_tmp_dir)
                        db_retry_cmd = [
                            sys.executable,
                            str(gcc_runner),
                            "feature_dbcrash.py",
                            "--jobs=1",
                            f"--timeout-factor={self.config.functional_timeout_factor}",
                            f"--tmpdirprefix={db_retry_tmp_dir}",
                            "--combinedlogslen=25",
                            f"--resultsfile={db_retry_csv}",
                        ]
                        db_rc, db_out, db_to, db_retry_elapsed = _invoke_call_subprocess(
                            db_retry_cmd,
                            cwd=worktree_dir,
                            env=db_retry_env,
                            timeout_s=min(2400.0, max(1.0, rem_db_retry)),
                            max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                        )
                        db_elapsed = round(db_elapsed + db_retry_elapsed, 3)
                        db_oom = is_oom_guarded_result(db_rc, db_out, timed_out=db_to)
                        db_csv = db_retry_csv
                        (
                            db_passed,
                            db_skipped,
                            db_failed,
                            db_skipped_tests,
                            db_failed_results,
                        ) = _parse_dbcrash_csv(db_csv)
                        logger.info(
                            "[job %s] functional_all: feature_dbcrash.py (GCC solo retry) -> %s (%.1fs)",
                            job_tag,
                            "TIMEOUT" if db_to else ("OK" if db_rc == 0 else "FAIL"),
                            db_retry_elapsed,
                        )

                elapsed = round(max(elapsed, time.monotonic() - started), 3)
                skipped_tests.extend(db_skipped_tests)
                failed_results.extend(db_failed_results)
                if (db_passed + db_skipped + db_failed) == 0:
                    if db_to:
                        db_failed = 1
                        failed_results.append({"test": "feature_dbcrash.py (gcc)", "status": "Timeout"})
                    elif db_rc == 0:
                        db_passed = 1
                    else:
                        db_failed = 1
                        failed_results.append({"test": "feature_dbcrash.py (gcc)", "status": f"Failed (rc={db_rc})"})
                passed += db_passed
                skipped += db_skipped
                failed += db_failed
                total += db_passed + db_skipped + db_failed
                db_ok = (not db_to) and (db_rc == 0) and (db_failed == 0)
                dbcrash_gcc_info = {
                    "ran": True,
                    "ok": db_ok,
                    "timed_out": db_to,
                    "elapsed_s": db_elapsed,
                }
                if db_to:
                    timed_out = True
                if not run_asan_runner:
                    ok = db_ok and (total > 0) and (failed == 0)
                elif not db_ok:
                    ok = False
                if not db_ok:
                    combined_out = (combined_out + "\n[feature_dbcrash.py (GCC)]\n" + db_out).strip()
            res_payload: dict[str, Any] = {
                "ran": True,
                "ok": ok,
                "oom_guarded": bool((asan_oom or db_oom) and not ok),
                "scope": eff_scope,
                "total": total,
                "passed": passed,
                "skipped": skipped,
                "failed": failed,
                "elapsed_s": elapsed,
                "timed_out": timed_out,
                "skipped_tests": skipped_tests,
                "failed_results": failed_results,
                "failure_tail": "" if ok else _tail_utf8(combined_out, MAX_TAIL_BYTES),
            }
            if eff_scope == "candidate":
                res_payload["scripts_requested"] = list(scripts)
            if dbcrash_gcc_info is not None:
                res_payload["dbcrash_gcc"] = dbcrash_gcc_info
            return res_payload, timed_out
        finally:
            _remove_tree(tmp_job_dir)

    def _run_flake_stress(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        job_id: str,
        deadline: float,
        *,
        candidate_functional_tests: Sequence[str] = (),
    ) -> tuple[dict[str, Any], bool]:
        build_runner = self.config.build_dir / "test" / "functional" / "test_runner.py"
        wt_runner = worktree_dir / "test" / "functional" / "test_runner.py"
        runner_for_ast = build_runner if build_runner.exists() else wt_runner
        allowed_scripts: set[str] = set()
        if runner_for_ast.exists():
            base_scripts, ext_scripts = parse_test_runner_scripts(runner_for_ast)
            allowed_scripts = set(base_scripts) | set(ext_scripts)

        scripts: list[str] = []
        seen_scripts: set[str] = set()
        used_candidates = False
        func_root = (worktree_dir / "test" / "functional").resolve()
        for rel in changed_files:
            if not _is_standalone_functional_py(rel):
                continue
            short_name = rel[len("test/functional/"):]
            if (
                not _SAFE_FUNC_SCRIPT_RE.fullmatch(short_name)
                or ".." in short_name
                or short_name == "test_runner.py"
            ):
                continue
            if allowed_scripts and short_name not in allowed_scripts:
                continue
            if short_name not in seen_scripts:
                seen_scripts.add(short_name)
                scripts.append(short_name)

        if not scripts and candidate_functional_tests:
            prioritized_cands = mutation_runner.prioritize_candidate_functional_scripts(
                candidate_functional_tests,
                changed_files,
            )
            for cand in prioritized_cands:
                norm_c = _normalize_rel_path(str(cand or ""))
                short_name = norm_c[len("test/functional/"):] if norm_c.startswith("test/functional/") else norm_c
                if (
                    not _SAFE_FUNC_SCRIPT_RE.fullmatch(short_name)
                    or ".." in short_name
                    or short_name == "test_runner.py"
                ):
                    continue
                low_name = short_name.lower()
                if any(bad in low_name for bad in _SLOW_CANDIDATE_FUNC_SUBSTRINGS):
                    continue
                if allowed_scripts and short_name not in allowed_scripts:
                    continue
                cand_path = worktree_dir / "test" / "functional" / short_name
                try:
                    if not cand_path.is_file() or not cand_path.resolve().is_relative_to(func_root):
                        continue
                except OSError:
                    continue
                if short_name not in seen_scripts:
                    seen_scripts.add(short_name)
                    scripts.append(short_name)
                    if len(scripts) >= 2:
                        break
            used_candidates = bool(scripts)

        runs_per_file = min(self.config.flake_runs, 5) if used_candidates else self.config.flake_runs
        if not scripts:
            return (
                {
                    "ran": False,
                    "ok": True,
                    "oom_guarded": False,
                    "runs_per_file": self.config.flake_runs,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "failure_tail": "",
                    "results": [],
                },
                False,
            )

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": False,
                    "runs_per_file": runs_per_file,
                    "elapsed_s": 0.0,
                    "timed_out": True,
                    "failure_tail": "overall timeout exceeded before flake_stress",
                    "results": [
                        {
                            "test": s,
                            "runs": 0,
                            "passed": 0,
                            "failed": 0,
                            "skipped": 0,
                            "skipped_all": False,
                            "elapsed_s": 0.0,
                            "failure_tail": "overall timeout exceeded before flake_stress",
                        }
                        for s in scripts
                    ],
                },
                True,
            )

        tmp_job_dir = short_job_tmp_dir(self.config.tmp_dir, job_id, "fl")
        csv_path = tmp_job_dir / "flake_results.csv"
        env = build_sanitizer_env(worktree_dir, self.config)
        env["TMPDIR"] = str(tmp_job_dir)
        # Round-robin across scripts so multi-script PRs don't stack identical copies
        # of the heaviest multi-node ASan test onto every worker slot simultaneously.
        repeated_scripts = [s for _ in range(runs_per_file) for s in scripts]
        # Scale timeout proportionally when a PR modifies >3 scripts or directly edits
        # known slow functional tests so full runs_per_file stress at conservative
        # concurrency does not artificially hit the base flake_timeout_s cap.
        base_flake_s = float(self.config.flake_timeout_s)
        slow_scripts_count = sum(
            1
            for s in scripts
            if any(bad in s.lower() for bad in _SLOW_CANDIDATE_FUNC_SUBSTRINGS)
        )
        per_script_budget_s = min(max(180.0, base_flake_s / 4.0), base_flake_s / 3.0)
        multi_script_cap_s = max(base_flake_s * 1.5, 1800.0)
        scaled_flake_timeout_s = (
            min(multi_script_cap_s, max(base_flake_s, float(len(scripts)) * per_script_budget_s))
            if len(scripts) > 3
            else base_flake_s
        )
        if slow_scripts_count > 0:
            slow_budget_s = base_flake_s * 2.0 * slow_scripts_count
            scaled_flake_timeout_s = max(
                scaled_flake_timeout_s,
                min(slow_budget_s, base_flake_s * 3.0),
            )

        def _parse_attempt_results(raw_out: str) -> dict[str, dict[str, Any]]:
            parsed: dict[str, dict[str, Any]] = {
                s: {
                    "test": s,
                    "runs": 0,
                    "passed": 0,
                    "failed": 0,
                    "skipped": 0,
                    "skipped_all": False,
                    "elapsed_s": 0.0,
                    "failure_tail": "",
                }
                for s in scripts
            }
            csv_runs = 0
            if csv_path.exists():
                with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                    reader = csv.reader(fh)
                    for row in reader:
                        if not row:
                            continue
                        raw_test = row[0].strip()
                        if not raw_test or raw_test.lower() == "test" or raw_test == "ALL":
                            continue
                        base_name = raw_test.split()[0]
                        entry = parsed.setdefault(
                            base_name,
                            {
                                "test": base_name,
                                "runs": 0,
                                "passed": 0,
                                "failed": 0,
                                "skipped": 0,
                                "skipped_all": False,
                                "elapsed_s": 0.0,
                                "failure_tail": "",
                            },
                        )
                        status_val = (row[1].strip() if len(row) > 1 else "").lower()
                        try:
                            dur = float(row[2].strip()) if len(row) > 2 else 0.0
                        except ValueError:
                            dur = 0.0
                        entry["runs"] += 1
                        csv_runs += 1
                        entry["elapsed_s"] = round(entry["elapsed_s"] + dur, 3)
                        if status_val == "passed":
                            entry["passed"] += 1
                        elif status_val == "skipped":
                            entry["skipped"] += 1
                        else:
                            entry["failed"] += 1
            if csv_runs == 0 and raw_out:
                # Fallback when test_runner.py was killed (OOM-GUARD/timeout) before writing CSV:
                # parse progress lines like "11/90 - rpc_psbt.py passed, Duration: 15 s".
                for raw_line in raw_out.splitlines():
                    m = _FUNC_PROGRESS_RE.match(raw_line)
                    if not m:
                        continue
                    base_name = m.group(3).strip().split()[0]
                    if not base_name:
                        continue
                    entry = parsed.setdefault(
                        base_name,
                        {
                            "test": base_name,
                            "runs": 0,
                            "passed": 0,
                            "failed": 0,
                            "skipped": 0,
                            "skipped_all": False,
                            "elapsed_s": 0.0,
                            "failure_tail": "",
                        },
                    )
                    status_low = m.group(4).lower()
                    dur_m = re.search(r"(?:Duration:\s*|,\s*)([0-9]+(?:\.[0-9]+)?)\s*s\b", raw_line, re.IGNORECASE)
                    dur_val = float(dur_m.group(1)) if dur_m else 0.0
                    entry["runs"] += 1
                    entry["elapsed_s"] = round(entry["elapsed_s"] + dur_val, 3)
                    if status_low == "passed":
                        entry["passed"] += 1
                    elif status_low == "skipped":
                        entry["skipped"] += 1
                    else:
                        entry["failed"] += 1
            return parsed

        try:
            attempt_jobs = max(1, int(self.config.flake_jobs))
            total_elapsed = 0.0
            retried_single_job = False
            rc = 0
            out = ""
            timed_out = False
            is_oom = False
            agg: dict[str, dict[str, Any]] = {}
            while True:
                _remove_tree(tmp_job_dir)
                tmp_job_dir.mkdir(parents=True, exist_ok=True)
                cmd = [
                    sys.executable,
                    str(build_runner),
                    f"--jobs={attempt_jobs}",
                    f"--timeout-factor={max(1, int(self.config.functional_timeout_factor))}",
                    f"--tmpdirprefix={tmp_job_dir}",
                    "--combinedlogslen=25",
                    f"--resultsfile={csv_path}",
                    *repeated_scripts,
                ]
                rem_now = self._remaining_s(deadline)
                rc, out, timed_out, elapsed = call_with_supported_kwargs(
                    _run_subprocess,
                    cmd,
                    optional_kwargs={"max_file_size_mb": DEFAULT_TEST_MAX_FILE_SIZE_MB},
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(scaled_flake_timeout_s, max(1.0, rem_now)),
                )
                total_elapsed = round(total_elapsed + elapsed, 3)
                agg = _parse_attempt_results(out)
                is_oom = is_oom_guarded_result(rc, out, timed_out=timed_out)
                any_failed = any(entry["failed"] > 0 for entry in agg.values())

                # Safe OOM fallback: if OOM-GUARD killed a parallel run (or host-reserve killed jobs=1)
                # before any test failed, wait for host RAM recovery and retry once serialized (--jobs=1).
                if (
                    is_oom
                    and (attempt_jobs > 1 or is_host_memory_oom_guarded(rc, out, timed_out=timed_out))
                    and not retried_single_job
                    and not any_failed
                    and self._remaining_s(deadline) > 15.0
                ):
                    logger.warning(
                        "[job %s] flake_stress hit OOM-GUARD at jobs=%d (0 test failures); retrying once with jobs=1...",
                        job_id[:8],
                        attempt_jobs,
                    )
                    retried_single_job = True
                    attempt_jobs = 1
                    _remove_tree(tmp_job_dir)
                    mem_ok, _mem_reason = wait_for_host_memory(
                        self.config.min_host_free_ram_gb,
                        max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline) - 10.0)),
                        suite_name="flake_stress (jobs=1 retry)",
                    )
                    if mem_ok and self._remaining_s(deadline) > 5.0:
                        continue
                break

            tail = _tail_utf8(out, MAX_TAIL_BYTES)
            results: list[dict[str, Any]] = []
            total_runs = 0
            for entry in agg.values():
                entry["skipped_all"] = entry["passed"] == 0 and entry["skipped"] > 0
                incomplete = (timed_out or rc != 0) and entry["runs"] < runs_per_file
                if entry["failed"] > 0 or incomplete:
                    entry["failure_tail"] = tail
                total_runs += entry["runs"]
                results.append(entry)

            ok = (
                (not timed_out)
                and (rc == 0)
                and (total_runs > 0)
                and all(r["failed"] == 0 for r in results)
            )
            if not ok and results and not any(r["failure_tail"] for r in results):
                results[0]["failure_tail"] = tail
            return (
                {
                    "ran": True,
                    "ok": ok,
                    "oom_guarded": bool(is_oom and not ok),
                    "runs_per_file": runs_per_file,
                    "elapsed_s": total_elapsed,
                    "timed_out": timed_out,
                    "failure_tail": "" if ok else tail,
                    "results": results,
                },
                timed_out,
            )
        finally:
            _remove_tree(tmp_job_dir)

    def _ensure_seed_corpus(self, target: str) -> Path | None:
        seed_dir, _ = fuzz_deep_runner.ensure_fuzz_corpus_and_dicts(
            target,
            self.config,
            self._corpora_lock,
        )
        return seed_dir

    def _collect_fuzz_targets(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        candidate_tests: Mapping[str, Any] | None,
    ) -> list[str]:
        targets: list[str] = []
        seen: set[str] = set()
        norm_changed = [_normalize_rel_path(str(raw or "")) for raw in changed_files]
        for rel in norm_changed:
            if _PURE_FUZZ_CPP_RE.fullmatch(rel):
                cpp_path = worktree_dir / rel
                if cpp_path.exists():
                    for t in extract_fuzz_targets(cpp_path):
                        if fuzz_deep_runner.is_safe_fuzz_target(t) and t not in seen:
                            seen.add(t)
                            targets.append(t)
        if isinstance(candidate_tests, Mapping):
            for t in _normalize_candidate_list(candidate_tests.get("fuzz")):
                if fuzz_deep_runner.is_safe_fuzz_target(t) and t not in seen:
                    seen.add(t)
                    targets.append(t)
        for t in _expand_test_helper_fuzz_targets(worktree_dir, norm_changed):
            if t not in seen:
                seen.add(t)
                targets.append(t)
        return targets

    def _run_fuzz_smoke(
        self,
        worktree_dir: Path,
        targets: Sequence[str],
        *,
        seconds_per_target: int,
        head_sha: str,
        job_id: str,
        deadline: float,
        reserve_downstream: bool = True,
        changed_files: Sequence[str] | None = None,
        target_replay_s: Mapping[str, float] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], bool, list[str]]:
        if not self.config.fuzz_enabled or not targets:
            return (
                {"ran": False, "ok": True, "elapsed_s": 0.0, "diff_warnings": [], "error_tail": ""},
                {
                    "ran": False,
                    "ok": True,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": False,
                    "results": [],
                },
                False,
                [],
            )

        fuzz_build, build_timed_out = self._run_fuzz_build(
            worktree_dir,
            deadline=deadline,
            changed_files=changed_files or (),
        )
        if build_timed_out or not fuzz_build["ok"]:
            return (
                fuzz_build,
                {
                    "ran": False,
                    "ok": True,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": False,
                    "results": [],
                },
                build_timed_out,
                [],
            )

        fuzz_bin = _resolve_binary(self.config.fuzz_build_dir / "bin" / "fuzz")
        env = build_sanitizer_env(worktree_dir, self.config)
        list_env = dict(env)
        list_env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"

        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                fuzz_build,
                {
                    "ran": True,
                    "ok": False,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": True,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": False,
                    "results": [],
                },
                True,
                [],
            )

        rc, list_out, list_timed_out, _ = _run_subprocess(
            [str(fuzz_bin)],
            cwd=worktree_dir,
            env=list_env,
            timeout_s=min(60.0, max(1.0, rem)),
        )
        if list_timed_out:
            return (
                fuzz_build,
                {
                    "ran": True,
                    "ok": False,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": True,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": False,
                    "results": [
                        {
                            "target": t,
                            "ok": False,
                            "timed_out": True,
                            "oom_guarded": False,
                            "seeded_corpus": False,
                            "used_dict": False,
                            "replay_runs": 0,
                            "runs": 0,
                            "new_seeds_merged": 0,
                            "new_seed_files": [],
                            "elapsed_s": 0.0,
                            "failure_tail": _tail_utf8(list_out or "PRINT_ALL_FUZZ_TARGETS_AND_ABORT timed out", MAX_TAIL_BYTES),
                            "minimized_reproducer": fuzz_deep_runner._default_minimized_reproducer(),
                        }
                        for t in targets
                    ],
                },
                True,
                [],
            )
        if rc != 0:
            list_oom = is_oom_guarded_result(rc, list_out)
            return (
                fuzz_build,
                {
                    "ran": True,
                    "ok": False,
                    "oom_guarded": list_oom,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": False,
                    "results": [
                        {
                            "target": targets[0],
                            "ok": False,
                            "timed_out": False,
                            "oom_guarded": list_oom,
                            "seeded_corpus": False,
                            "used_dict": False,
                            "replay_runs": 0,
                            "runs": 0,
                            "new_seeds_merged": 0,
                            "new_seed_files": [],
                            "elapsed_s": 0.0,
                            "failure_tail": _tail_utf8(list_out, MAX_TAIL_BYTES),
                            "minimized_reproducer": fuzz_deep_runner._default_minimized_reproducer(),
                        }
                    ],
                },
                False,
                [],
            )

        available = {line.strip() for line in list_out.splitlines() if line.strip()}
        valid_targets = [t for t in targets if t in available]
        if not valid_targets:
            return (
                fuzz_build,
                {
                    "ran": False,
                    "ok": True,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": False,
                    "results": [],
                },
                False,
                [],
            )

        fs_res, fuzz_to = fuzz_deep_runner.run_deep_fuzz(
            worktree_dir,
            valid_targets,
            seconds_per_target=seconds_per_target,
            head_sha=head_sha,
            fuzz_bin=fuzz_bin,
            config=self.config,
            job_id=job_id,
            deadline=deadline,
            corpora_lock=self._corpora_lock,
            reserve_downstream=reserve_downstream,
            changed_files=changed_files,
            target_replay_s=target_replay_s,
        )
        return fuzz_build, fs_res, fuzz_to, valid_targets

    def run_job(
        self,
        *,
        job_id: str,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        pr_number: int | None = None,
        has_prod_cpp_changes: bool = False,
        suites: Sequence[str] = (),
        changed_files: Sequence[str] | None = None,
        candidate_tests: Mapping[str, Any] | None = None,
        patch_text: str = "",
        priority: str = "high",
        dry_run: bool = False,
        progress_cb: Callable[[str, str, str, dict[str, Any] | None], None] | None = None,
    ) -> dict[str, Any]:
        def _on_oom_guard(reason: str) -> None:
            try:
                detail = str(reason or "").strip()
                if "): " in detail:
                    detail = detail.split("): ", 1)[1].strip()
                self.telemetry.record_sample(
                    "oom_guard",
                    target=detail[:160],
                    event="oom_guard",
                )
            except Exception:
                pass

        prev_oom_hook = set_oom_guard_hook(_on_oom_guard)
        try:
            return self._run_job_impl(
                job_id=job_id,
                repo_url=repo_url,
                base_sha=base_sha,
                head_sha=head_sha,
                pr_number=pr_number,
                has_prod_cpp_changes=has_prod_cpp_changes,
                suites=suites,
                changed_files=changed_files,
                candidate_tests=candidate_tests,
                patch_text=patch_text,
                priority=priority,
                dry_run=dry_run,
                progress_cb=progress_cb,
            )
        finally:
            set_oom_guard_hook(prev_oom_hook)

    def _run_job_impl(
        self,
        *,
        job_id: str,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        pr_number: int | None = None,
        has_prod_cpp_changes: bool = False,
        suites: Sequence[str] = (),
        changed_files: Sequence[str] | None = None,
        candidate_tests: Mapping[str, Any] | None = None,
        patch_text: str = "",
        priority: str = "high",
        dry_run: bool = False,
        progress_cb: Callable[[str, str, str, dict[str, Any] | None], None] | None = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        deadline = started + self.config.overall_timeout_s
        suites_requested = list(dict.fromkeys(suites))
        is_draft_compile = "draft_compile_check" in suites_requested
        job_tag = job_id[:8]
        log_start_seq = self.log_buffer.current_seq() if self.log_buffer is not None else 0
        tel_start_seq = self.telemetry.current_seq()
        self.telemetry.start_activity("job_prep", target=head_sha[:12])

        def _notify(event: str, suite_name: str, detail: str = "", meta: dict[str, Any] | None = None) -> None:
            if event == "suite_start":
                try:
                    self.telemetry.update_activity(suite_name, target=detail[:48], event="start")
                except Exception:
                    pass
            if progress_cb is not None:
                try:
                    progress_cb(event, suite_name, detail, meta)
                except Exception:
                    pass

        def _suite_status_label(res: Mapping[str, Any]) -> str:
            if _suite_has_real_non_infra_failure(res):
                return "FAIL"
            if res.get("oom_guarded"):
                return "OOM-GUARD"
            tail_txt = str(res.get("failure_tail") or res.get("error_tail") or "")
            if "[OOM-GUARD]" in tail_txt:
                return "OOM-GUARD"
            if res.get("timed_out"):
                return "TIMEOUT"
            return "OK" if res.get("ok") else "FAIL"

        def _log_suite_done(name: str, res: Mapping[str, Any], detail: str = "") -> None:
            st = _suite_status_label(res)
            el = float(res.get("elapsed_s", 0.0) or 0.0)
            rem_s = max(0, int(self._remaining_s(deadline)))
            tel_str = ""
            try:
                snap = self.telemetry.record_sample(name, target=detail[:48], event="done")
                tel_str = format_snapshot_inline(snap)
            except Exception:
                tel_str = ""
            extra = f"{detail}, " if detail else ""
            tel_suffix = f", {tel_str}" if tel_str else ""
            logger.info("[job %s] %s -> %s (%s%.1fs, rem=%ds%s)", job_tag, name, st, extra, el, rem_s, tel_suffix)
            if st in ("FAIL", "TIMEOUT", "OOM-GUARD"):
                raw_tail = str(res.get("failure_tail") or res.get("error_tail") or "").strip()
                if not raw_tail:
                    parts: list[str] = []
                    nd_tail = str(res.get("nondeterminism_tail") or "").strip()
                    if nd_tail:
                        parts.append(nd_tail)
                    elif res.get("nondeterminism_ok") is False:
                        parts.append("standalone primary fuzz replay failed")
                    elif res.get("nondeterminism_timed_out"):
                        parts.append("standalone primary fuzz replay timed out")
                    sub_results = res.get("results")
                    if isinstance(sub_results, Sequence) and not isinstance(sub_results, (str, bytes)):
                        for item in sub_results:
                            if not isinstance(item, Mapping):
                                continue
                            item_failed = (not item.get("ok", True)) or int(item.get("failed", 0) or 0) > 0
                            if not item_failed:
                                continue
                            label = str(
                                item.get("target")
                                or item.get("suite")
                                or item.get("script")
                                or item.get("test")
                                or "item"
                            )
                            sub_tail = str(item.get("failure_tail") or item.get("error_tail") or "").strip()
                            parts.append(f"[{label}] {sub_tail}" if sub_tail else f"[{label}] failed")
                    raw_tail = "\n".join(parts).strip()
                if not raw_tail:
                    raw_tail = str(res.get("error") or "").strip()
                if raw_tail:
                    tail_lines = [ln for ln in raw_tail.splitlines() if ln.strip()][-20:]
                    if tail_lines:
                        logger.warning(
                            "[job %s] %s %s tail (last %d lines):\n%s",
                            job_tag,
                            name,
                            st,
                            len(tail_lines),
                            "\n".join(f"  | {ln}" for ln in tail_lines),
                        )
            _notify(
                "suite_done",
                name,
                detail,
                {"status": st.lower(), "elapsed_s": round(el, 1), "detail": detail},
            )

        build: dict[str, Any] = {
            "ran": False,
            "ok": True,
            "oom_guarded": False,
            "skipped_no_cpp_changes": False,
            "sanitizers": self.config.sanitizers,
            "targets": ["all"],
            "elapsed_s": 0.0,
            "ccache_hit_rate": "",
            "diff_warnings": [],
            "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
            "error_tail": "",
        }
        fuzz_build: dict[str, Any] = {
            "ran": False,
            "ok": True,
            "oom_guarded": False,
            "elapsed_s": 0.0,
            "diff_warnings": [],
            "error_tail": "",
        }
        suite_results = _default_suites_payload(self.config)
        patch_applied = False
        is_pure_iwyu_pr = False
        is_pure_comment_only_pr = False
        job_warnings: list[str] = []

        def _finalize(status: str, error: str = "") -> dict[str, Any]:
            all_passed = _compute_all_passed(
                status=status,
                build=build,
                fuzz_build=fuzz_build,
                suites=suite_results,
            )
            failure_summary = (
                ""
                if all_passed
                else _build_failure_summary(
                    status=status,
                    error=error,
                    build=build,
                    fuzz_build=fuzz_build,
                    suites=suite_results,
                )
            )
            elapsed_total = round(time.monotonic() - started, 3)
            timing_bits: list[str] = []
            if build.get("ran"):
                timing_bits.append(f"build={build.get('elapsed_s', 0):.0f}s")
            elif build.get("skipped_no_cpp_changes"):
                timing_bits.append("build=skip")
            for sname, sres in suite_results.items():
                if sres.get("ran"):
                    timing_bits.append(f"{sname}={sres.get('elapsed_s', 0):.0f}s")
            timings_str = " ".join(timing_bits)
            end_snap = self.telemetry.stop_activity(
                phase=f"job:{status}",
                target=head_sha[:12],
                event="end",
            )
            job_tel = self.telemetry.summarize_since(tel_start_seq)
            peak_c = job_tel.get("peak_cpu_temp_c")
            end_tel_str = format_snapshot_inline(end_snap)
            peak_str = f" peak_cpu={peak_c:.1f}C" if isinstance(peak_c, (int, float)) else ""
            tel_note = f" [{end_tel_str}{peak_str}]" if (end_tel_str or peak_str) else ""
            logger.info(
                "[job %s] DONE status=%s all_passed=%s elapsed=%.1fs/%.0fs%s%s",
                job_tag,
                status,
                all_passed,
                elapsed_total,
                self.config.overall_timeout_s,
                f" ({timings_str})" if timings_str else "",
                tel_note,
            )
            worker_log_summary = (
                self.log_buffer.snapshot_for_job(log_start_seq, job_tag)
                if self.log_buffer is not None
                else ""
            )
            return {
                "job_id": job_id,
                "job_type": "dry_run" if dry_run else "pr_audit",
                "dry_run": dry_run,
                "priority": priority,
                "status": status,
                "all_passed": all_passed,
                "failure_summary": failure_summary,
                "repo_url": repo_url,
                "base_sha": base_sha,
                "head_sha": head_sha,
                "suites_requested": suites_requested,
                "patch_applied": patch_applied,
                "iwyu_fast_path": is_pure_iwyu_pr,
                "comment_only_fast_path": is_pure_comment_only_pr,
                "elapsed_s": elapsed_total,
                "error": error,
                "warnings": list(job_warnings),
                "telemetry": job_tel,
                "worker_log_summary": worker_log_summary,
                "build": build,
                "fuzz_build": fuzz_build,
                "suites": suite_results,
            }

        if len(patch_text.encode("utf-8")) > MAX_PATCH_BYTES:
            return _finalize("failed", f"patch_text exceeds {MAX_PATCH_BYTES} bytes")

        try:
            wt = self.git_manager.prepare_worktree(
                repo_url,
                base_sha,
                head_sha,
                self.config.worktree_dir,
                pr_number=pr_number,
            )
        except Exception as exc:
            return _finalize("failed", f"Worktree preparation failed: {exc}")

        effective_head = head_sha
        effective_candidates = dict(candidate_tests) if isinstance(candidate_tests, Mapping) else {}
        norm_changed = [
            _normalize_rel_path(p)
            for p in (changed_files or [])
            if _normalize_rel_path(p)
        ]

        if patch_text:
            try:
                apply_proc = apply_patch_index(wt, patch_text, timeout_s=60.0)
            except (ValueError, subprocess.SubprocessError) as exc:
                build["ok"] = False
                build["error_tail"] = _tail_utf8(f"git apply failed: {exc}", MAX_TAIL_BYTES)
                return _finalize("failed", "Patch failed to apply")

            if apply_proc.returncode != 0:
                detail = apply_proc.stderr or apply_proc.stdout or "git apply failed"
                build["ok"] = False
                build["error_tail"] = _tail_utf8(detail, MAX_TAIL_BYTES)
                return _finalize("failed", "Patch failed to apply")

            run_git(
                [
                    "-c",
                    "user.name=bitcoin-audit-worker",
                    "-c",
                    "user.email=worker@local",
                    "commit",
                    "--no-gpg-sign",
                    "--no-verify",
                    "--allow-empty",
                    "-m",
                    "draft_compile_check",
                ],
                cwd=wt,
                timeout_s=60.0,
            )
            effective_head = run_git(["rev-parse", "HEAD"], cwd=wt, timeout_s=30.0).stdout.strip().lower()
            patch_applied = True

            diff_proc = run_git(
                ["diff", "--name-only", f"{base_sha}..{effective_head}"],
                cwd=wt,
                timeout_s=60.0,
            )
            norm_changed = [
                _normalize_rel_path(line)
                for line in diff_proc.stdout.splitlines()
                if _normalize_rel_path(line)
            ]

            if self.static_analyzer is not None:
                try:
                    sa_res = self.static_analyzer.analyze(
                        wt,
                        base_sha,
                        effective_head,
                        pr_meta={"number": pr_number} if pr_number else None,
                    )
                    if isinstance(sa_res.get("has_prod_cpp_changes"), bool):
                        has_prod_cpp_changes = has_prod_cpp_changes or sa_res["has_prod_cpp_changes"]
                    sa_cands = sa_res.get("candidate_tests")
                    if isinstance(sa_cands, Mapping):
                        for cat in ("unit", "functional", "fuzz"):
                            merged_cat = list(
                                dict.fromkeys(
                                    [
                                        *_normalize_candidate_list(effective_candidates.get(cat)),
                                        *_normalize_candidate_list(sa_cands.get(cat)),
                                    ]
                                )
                            )
                            effective_candidates[cat] = merged_cat
                except Exception as exc:
                    logger.debug("StaticAnalyzer enrichment on patched worktree skipped: %s", exc)
        elif not norm_changed and base_sha != head_sha:
            try:
                diff_proc = run_git(
                    ["diff", "--name-only", f"{base_sha}..{head_sha}"],
                    cwd=wt,
                    timeout_s=60.0,
                )
                norm_changed = [
                    _normalize_rel_path(line)
                    for line in diff_proc.stdout.splitlines()
                    if _normalize_rel_path(line)
                ]
            except Exception as exc:
                logger.debug("git diff --name-only fallback failed: %s", exc)

        suppression_edits = [
            p for p in norm_changed if p.startswith("test/sanitizer_suppressions/")
        ]
        if suppression_edits:
            supp_msg = (
                "PR modifies sanitizer suppression file(s): "
                + ", ".join(suppression_edits[:10])
                + " — review carefully for suppressed sanitizer bugs."
            )
            job_warnings.append(supp_msg)
            logger.warning("[job %s] %s", job_tag, supp_msg)

        change_class = classify_changed_files(
            norm_changed,
            has_prod_cpp_changes=has_prod_cpp_changes,
            draft_compile_check=False,
            has_patch=False,
        )
        has_qt_code = any(_is_qt_code_path(p) for p in norm_changed)
        is_pure_comment_only_pr = (
            (not is_draft_compile)
            and change_class in ("full", "fuzz_only", "unit_only", "qt_only")
            and _is_pure_comment_only_cpp_pr(
                wt,
                base_sha,
                effective_head,
                norm_changed,
            )
        )
        is_pure_iwyu_pr = (
            (not is_pure_comment_only_pr)
            and change_class in ("full", "fuzz_only")
            and _is_pure_iwyu_cpp_pr(
                wt,
                base_sha,
                effective_head,
                norm_changed,
            )
        )
        is_non_test_cpp_comment_only = (
            (not is_draft_compile)
            and (not is_pure_comment_only_pr)
            and (not is_pure_iwyu_pr)
            and change_class == "full"
            and _is_non_test_cpp_comment_only_pr(
                wt,
                base_sha,
                effective_head,
                norm_changed,
            )
        )
        high_risk_files = [p for p in norm_changed if mutation_runner.is_high_risk_cpp_path(p)]
        is_high_risk_pr = (
            bool(high_risk_files)
            and not is_pure_comment_only_pr
            and not is_pure_iwyu_pr
            and not _is_iwyu_or_comment_only_diff(
                wt,
                base_sha,
                effective_head,
                high_risk_files,
            )
        )
        fuzz_secs = (
            self.config.fuzz_deep_seconds
            if (change_class == "fuzz_only" and not is_draft_compile) or is_high_risk_pr
            else self.config.fuzz_seconds_per_target
        )
        suite_results["fuzz_smoke"]["seconds_per_target"] = fuzz_secs

        if not is_draft_compile and change_class in ("empty", "docs"):
            build["skipped_no_cpp_changes"] = True
            if (
                change_class == "docs"
                and "lint_check" in suites_requested
                and any(
                    p.lower().endswith(".py") or _is_ruff_config_path(p)
                    for p in norm_changed
                )
            ):
                _notify("suite_start", "lint_check", "checking Python syntax & lint")
                lint_res, lint_to = self._run_lint_check(wt, norm_changed, base_sha, effective_head, deadline)
                suite_results["lint_check"] = lint_res
                if lint_res.get("ran"):
                    _log_suite_done("lint_check", lint_res, _format_lint_log_detail(lint_res))
                if lint_to:
                    return _finalize("timed_out")
                if lint_res.get("ran") and not lint_res.get("ok"):
                    return _finalize("failed")
            return _finalize("completed")

        # Determine requested suite set per SPEC 3.4
        if suites_requested == ["draft_compile_check"]:
            requested_set = {
                "ctest_all",
                "unit_stress",
                "functional_all",
                "flake_stress",
                "fuzz_smoke",
            }
            if self.config.compile_matrix_enabled:
                requested_set |= {"nowallet_compile", "gcc_compile"}
        else:
            requested_set = set(suites_requested)

        configure_ram_guard(self.config.max_worker_ram_gb, self.config.min_host_free_ram_gb)
        logger.info(
            "[job %s] START%s head=%s class=%s suites=%d timeout=%.0fs (func_cap=%.0fs, ram_cap=%dGB, host_reserve=%dGB)",
            job_tag,
            " [dry-run]" if dry_run else "",
            effective_head[:12],
            change_class,
            len(requested_set),
            self.config.overall_timeout_s,
            self.config.functional_timeout_s,
            self.config.max_worker_ram_gb,
            self.config.min_host_free_ram_gb,
        )
        if is_pure_comment_only_pr:
            logger.info(
                "[job %s] pure comment-only C++ diff detected; running primary build + clang_tidy only "
                "(skipping ctest_all, unit_stress, functional_all, flake_stress, fuzz, valgrind, mutation, tsan).",
                job_tag,
            )
        elif is_pure_iwyu_pr:
            has_edited_func_py = any(
                p.startswith("test/functional/") and p.lower().endswith(".py")
                for p in norm_changed
            )
            logger.info(
                "[job %s] pure IWYU/comment-only C++ diff detected; keeping primary build (all targets incl. fuzz), "
                "clang_tidy, ctest_all, unit_stress, functional_all; skipping fuzz/valgrind/mutation/tsan%s.",
                job_tag,
                "" if has_edited_func_py else " and unedited flake_stress",
            )
        elif is_non_test_cpp_comment_only:
            logger.info(
                "[job %s] non-test C++ changes are strictly comment-only; keeping build, compile matrix, "
                "alt_macro_probes, clang_tidy, ctest_all, unit_stress, functional_all, flake_stress, tsan; "
                "skipping fuzz_coverage, fuzz_smoke, valgrind_fuzz, mutation_test.",
                job_tag,
            )

        # 1. Primary Build / Fast-path Symlink Guard (requires matching C++ tree stamp)
        warm_ready = self._has_warm_binaries_for_worktree(wt)
        build_timed_out = False
        if not is_draft_compile and change_class in ("functional_only", "framework_or_util") and warm_ready:
            build["ran"] = False
            build["ok"] = True
            build["skipped_no_cpp_changes"] = True
            logger.info("[job %s] primary build -> SKIPPED (warm C++ tree stamp match)", job_tag)
            _notify("suite_done", "build", "skipped (warm stamp match)", {"status": "skipped", "elapsed_s": 0.0})
            ref_ok, ref_timed_out, ref_err = self._symlink_refresh_if_needed(wt, norm_changed, deadline)
            if not ref_ok:
                build["ok"] = False
                build["error_tail"] = ref_err
                return _finalize("timed_out" if ref_timed_out else "failed")
        else:
            if (
                not is_draft_compile
                and change_class in ("functional_only", "framework_or_util")
                and self._has_warm_binaries()
                and not warm_ready
            ):
                logger.info(
                    "[job %s] Primary warm binaries do not match worktree C++ tree stamp; "
                    "running incremental primary rebuild before functional tests.",
                    job_tag,
                )
            targets = ["fuzz"] if (not is_draft_compile and change_class == "fuzz_only") else ["all"]
            _notify("suite_start", "build", f"targets={','.join(targets)}")
            logger.info("[job %s] primary build -> starting (targets=%s, jobs=%d)...", job_tag, ",".join(targets), self.config.build_jobs)
            build_res, build_timed_out = self._run_primary_build(
                wt,
                norm_changed,
                targets=targets,
                deadline=deadline,
            )
            build.update(build_res)
            cc_note = f"ccache={build.get('ccache_hit_rate')}" if build.get("ccache_hit_rate") else ""
            _log_suite_done("build", {**build, "timed_out": build_timed_out}, cc_note)
            if build_timed_out and not is_draft_compile:
                return _finalize("timed_out")
            if not build["ok"] and not is_draft_compile:
                return _finalize("failed")

        # 2. Secondary Compile Matrix (nowallet_compile & gcc_compile) — runs immediately after primary build
        want_nowallet = (
            "nowallet_compile" in requested_set
            and self.config.compile_matrix_enabled
            and (
                is_draft_compile
                or change_class in ("full", "qt_only")
                or (change_class == "unit_only" and has_qt_code)
            )
            and not is_pure_comment_only_pr
        )
        want_gcc = (
            "gcc_compile" in requested_set
            and self.config.compile_matrix_enabled
            and (
                is_draft_compile
                or change_class in ("full", "qt_only")
                or (change_class == "unit_only" and has_qt_code)
            )
            and not is_pure_comment_only_pr
        )
        any_timeout = bool(build_timed_out)
        if is_draft_compile and not build["ok"]:
            # Draft primary build failed/timed out already
            build["error_tail"] = _tail_utf8(f"[primary]\n{build.get('error_tail', '')}".strip(), MAX_TAIL_BYTES)
            return _finalize("timed_out" if build_timed_out else "failed")

        nw_to = False
        if want_nowallet and not any_timeout:
            run_nw_qt = (not is_draft_compile) and (not is_pure_comment_only_pr) and has_qt_code
            _notify(
                "suite_start",
                "nowallet_compile",
                "building ENABLE_WALLET=OFF + test_bitcoin-qt" if run_nw_qt else "building ENABLE_WALLET=OFF",
            )
            nw_res, nw_to = tsan_matrix_runner.run_nowallet_compile(
                wt,
                self.config,
                deadline=deadline,
                run_qt_tests=run_nw_qt,
                changed_files=norm_changed,
            )
            suite_results["nowallet_compile"] = nw_res
            nw_qt_status = (
                "OK"
                if nw_res.get("qt_test_ok")
                else (
                    "TIMEOUT"
                    if nw_res.get("timed_out")
                    else ("OOM-GUARD" if nw_res.get("oom_guarded") else "FAIL")
                )
            )
            nw_qt_elapsed = float(nw_res.get("qt_test_elapsed_s", 0.0) or 0.0)
            nw_detail = (
                f"qt_test={nw_qt_status} ({nw_qt_elapsed:.1f}s)"
                if nw_res.get("qt_test_ran")
                else ""
            )
            _log_suite_done("nowallet_compile", nw_res, nw_detail)
            if nw_to:
                any_timeout = True

        gcc_to = False
        if want_gcc and not any_timeout:
            _notify("suite_start", "gcc_compile", "building with GCC")
            gcc_res, gcc_to = tsan_matrix_runner.run_gcc_compile(
                wt,
                self.config,
                deadline=deadline,
                changed_files=norm_changed,
            )
            suite_results["gcc_compile"] = gcc_res
            _log_suite_done("gcc_compile", gcc_res)
            if gcc_to:
                any_timeout = True

        # 2b. Single-TU alternate-macro -fsyntax-only probes (advisory; attached to build["alt_macro_probes"])
        want_alt_macro = (
            not is_draft_compile
            and not is_pure_comment_only_pr
            and build.get("ran")
            and build.get("ok")
            and self.config.alt_macro_probes_enabled
            and not any_timeout
            and self._remaining_s(deadline) > 5.0
        )
        if want_alt_macro:
            _notify("suite_start", "alt_macro_probes", "probing alternate macro builds")
            amp_res = alt_macro_probe.run_alt_macro_probes(
                wt,
                norm_changed,
                base_sha=base_sha,
                head_sha=effective_head,
                config=self.config,
                git_manager=self.git_manager,
                job_id=job_id,
                deadline=deadline,
                nowallet_ran=(
                    bool(suite_results["nowallet_compile"].get("ran"))
                    and not bool(suite_results["nowallet_compile"].get("oom_guarded"))
                ),
            )
            build["alt_macro_probes"] = amp_res
            if amp_res.get("ran"):
                amp_new_n = len(amp_res.get("new_diagnostics") or [])
                amp_pre_n = int(amp_res.get("preexisting_count", 0) or 0)
                amp_detail = (
                    f"{amp_res.get('probed_count', 0)} probe(s), "
                    f"{amp_new_n} new diag(s), {amp_pre_n} pre-existing"
                )
                amp_el = float(amp_res.get("elapsed_s", 0.0) or 0.0)
                if amp_res.get("timed_out"):
                    logger.warning(
                        "[job %s] alt_macro_probes -> TIMEOUT (%.1fs; %s)",
                        job_tag,
                        amp_el,
                        amp_detail,
                    )
                elif amp_res.get("oom_guarded"):
                    logger.warning(
                        "[job %s] alt_macro_probes -> OOM-GUARD (%.1fs; %s)",
                        job_tag,
                        amp_el,
                        amp_detail,
                    )
                else:
                    logger.info(
                        "[job %s] alt_macro_probes -> OK (%.1fs; %s)",
                        job_tag,
                        amp_el,
                        amp_detail,
                    )
                _notify(
                    "suite_done",
                    "alt_macro_probes",
                    amp_detail,
                    {
                        "status": (
                            "timed_out"
                            if amp_res.get("timed_out")
                            else ("oom_guarded" if amp_res.get("oom_guarded") else "pass")
                        ),
                        "elapsed_s": round(amp_el, 1),
                        "detail": amp_detail,
                    },
                )

        if is_draft_compile:
            draft_compile_failures: list[str] = []
            draft_compile_oom = bool(build.get("oom_guarded"))
            if not build["ok"]:
                draft_compile_failures.append(f"[primary]\n{build.get('error_tail', '')}")
            if suite_results["nowallet_compile"]["ran"] and (
                not suite_results["nowallet_compile"]["ok"] or suite_results["nowallet_compile"]["timed_out"]
            ):
                if suite_results["nowallet_compile"].get("oom_guarded"):
                    draft_compile_oom = True
                draft_compile_failures.append(
                    f"[nowallet_compile]\n{suite_results['nowallet_compile'].get('error_tail', '')}"
                )
            if suite_results["gcc_compile"]["ran"] and (
                not suite_results["gcc_compile"]["ok"] or suite_results["gcc_compile"]["timed_out"]
            ):
                if suite_results["gcc_compile"].get("oom_guarded"):
                    draft_compile_oom = True
                draft_compile_failures.append(
                    f"[gcc_compile]\n{suite_results['gcc_compile'].get('error_tail', '')}"
                )
            if draft_compile_failures:
                build["ok"] = False
                if draft_compile_oom:
                    build["oom_guarded"] = True
                build["error_tail"] = _tail_utf8("\n\n".join(draft_compile_failures), MAX_TAIL_BYTES)
                return _finalize("timed_out" if (any_timeout or nw_to or gcc_to) else "failed")

        # 3. Diff-scoped clang-tidy (advisory; reads fresh compile_commands.json)
        want_tidy = (
            "clang_tidy" in requested_set
            and self.config.clang_tidy_enabled
            and change_class in ("fuzz_only", "unit_only", "qt_only", "full")
        )
        if want_tidy and self._remaining_s(deadline) > 0:
            _notify("suite_start", "clang_tidy", "scanning diff")
            tidy_res, _tidy_to = tsan_matrix_runner.run_clang_tidy(
                wt,
                norm_changed,
                base_sha,
                effective_head,
                self.config,
                deadline=deadline,
            )
            suite_results["clang_tidy"] = tidy_res
            _log_suite_done("clang_tidy", tidy_res, f"{tidy_res.get('warning_count', 0)} warn")

        # 3b. Fast Python lint_check (py_compile + conflict markers + optional ruff)
        want_lint = "lint_check" in requested_set and any(
            p.lower().endswith(".py") or _is_ruff_config_path(p) for p in norm_changed
        )
        if want_lint and self._remaining_s(deadline) > 0:
            _notify("suite_start", "lint_check", "checking Python syntax & lint")
            lint_res, lint_to = self._run_lint_check(wt, norm_changed, base_sha, effective_head, deadline)
            suite_results["lint_check"] = lint_res
            if lint_res.get("ran"):
                _log_suite_done("lint_check", lint_res, _format_lint_log_detail(lint_res))
            if lint_to:
                any_timeout = True

        # 4. CTest -> bench_sanity -> unit_stress -> flake_stress -> functional_all
        # Run flake_stress BEFORE functional_all so 10x concurrent consecutive-portseed
        # stress testing on modified functional tests is never starved by a long functional_all run.
        want_ctest = (
            "ctest_all" in requested_set
            and not is_pure_comment_only_pr
            and (
                change_class in ("unit_only", "qt_only", "full")
                or (change_class == "framework_or_util" and any(p.startswith("test/util/") for p in norm_changed))
                or (is_draft_compile and change_class in ("empty", "docs") and has_prod_cpp_changes)
            )
        )
        want_bench = "bench_sanity" in requested_set and change_class == "full" and not is_pure_comment_only_pr
        want_unit = "unit_stress" in requested_set and change_class in ("unit_only", "qt_only", "full") and not is_pure_comment_only_pr
        want_func = "functional_all" in requested_set and change_class in ("framework_or_util", "full") and not is_pure_comment_only_pr
        want_flake = (
            "flake_stress" in requested_set
            and not is_pure_comment_only_pr
            and change_class in ("functional_only", "framework_or_util", "full")
            and (
                not is_pure_iwyu_pr
                or any(
                    p.startswith("test/functional/") and p.lower().endswith(".py")
                    for p in norm_changed
                )
            )
        )

        if want_ctest and self._remaining_s(deadline) > 0:
            _notify("suite_start", "ctest_all", f"jobs={self.config.ctest_jobs}")
            logger.info("[job %s] ctest_all -> starting (jobs=%d)...", job_tag, self.config.ctest_jobs)
            ctest_res, ctest_to = self._run_ctest_all(
                wt,
                deadline,
                changed_files=norm_changed,
                job_tag=job_tag,
                progress_cb=lambda d: _notify("suite_progress", "ctest_all", d),
            )
            suite_results["ctest_all"] = ctest_res
            _log_suite_done("ctest_all", ctest_res, f"{ctest_res.get('passed', 0)}/{ctest_res.get('total', 0)} passed")
            if ctest_to:
                any_timeout = True

        # Overlap single-threaded bench_sanity and unit_stress when both are requested
        if want_bench and want_unit and self._remaining_s(deadline) > 0:
            _notify("suite_start", "bench_sanity", "bench_bitcoin + unit_stress (parallel)")
            cand_units = _normalize_candidate_list(effective_candidates.get("unit"))
            with ThreadPoolExecutor(max_workers=2) as bu_pool:
                bench_fut = bu_pool.submit(self._run_bench_sanity, wt, deadline)
                unit_fut = bu_pool.submit(
                    self._run_unit_stress,
                    wt,
                    norm_changed,
                    deadline,
                    candidate_unit_tests=cand_units,
                    job_tag=job_tag,
                )
                bench_res, bench_to = bench_fut.result()
                unit_res, unit_to = unit_fut.result()
            suite_results["bench_sanity"] = bench_res
            if bench_res.get("ran"):
                _log_suite_done("bench_sanity", bench_res)
            if bench_to:
                any_timeout = True
            suite_results["unit_stress"] = unit_res
            if unit_res.get("ran"):
                _log_suite_done("unit_stress", unit_res, f"{len(unit_res.get('results', []))} suite(s)")
            if unit_to:
                any_timeout = True
        else:
            if want_bench and self._remaining_s(deadline) > 0:
                _notify("suite_start", "bench_sanity", "bench_bitcoin -sanity-check")
                bench_res, bench_to = self._run_bench_sanity(wt, deadline)
                suite_results["bench_sanity"] = bench_res
                if bench_res.get("ran"):
                    _log_suite_done("bench_sanity", bench_res)
                if bench_to:
                    any_timeout = True

            if want_unit and self._remaining_s(deadline) > 0:
                has_direct_qt_test = any(
                    _QT_UNIT_CPP_RE.fullmatch(p)
                    or (p.startswith("src/qt/test/") and _is_qt_code_path(p))
                    for p in norm_changed
                )
                has_non_qt_unit_code = any(
                    not _is_doc_or_non_code_path(p) and not _is_qt_code_path(p)
                    for p in norm_changed
                )
                if has_direct_qt_test:
                    qt_start_runs = max(self.config.unit_runs, self.config.qt_direct_unit_runs)
                    if has_non_qt_unit_code and qt_start_runs != self.config.unit_runs:
                        unit_start_detail = (
                            f"runs={min(self.config.unit_runs, qt_start_runs)}"
                            f"-{max(self.config.unit_runs, qt_start_runs)}"
                        )
                    else:
                        unit_start_detail = f"runs={qt_start_runs}"
                else:
                    unit_start_detail = f"runs={self.config.unit_runs}"
                _notify("suite_start", "unit_stress", unit_start_detail)
                unit_res, unit_to = self._run_unit_stress(
                    wt,
                    norm_changed,
                    deadline,
                    candidate_unit_tests=_normalize_candidate_list(effective_candidates.get("unit")),
                    job_tag=job_tag,
                )
                suite_results["unit_stress"] = unit_res
                if unit_res.get("ran"):
                    _log_suite_done("unit_stress", unit_res, f"{len(unit_res.get('results', []))} suite(s)")
                if unit_to:
                    any_timeout = True

        if want_flake and self._remaining_s(deadline) > 0:
            cli_func_cands = _collect_deterministic_cli_functional_scripts(wt, norm_changed)
            cand_func_list = list(
                dict.fromkeys(
                    [
                        *cli_func_cands,
                        *_normalize_candidate_list(effective_candidates.get("functional")),
                    ]
                )
            )
            has_standalone_func = any(_is_standalone_functional_py(p) for p in norm_changed)
            will_maybe_flake = has_standalone_func or bool(cand_func_list)
            if will_maybe_flake:
                mem_ok, mem_reason = wait_for_host_memory(
                    self.config.min_host_free_ram_gb,
                    max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline))),
                    suite_name="flake_stress",
                )
            else:
                mem_ok, mem_reason = True, ""
            if not mem_ok:
                flake_res = {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "oom_guarded": True,
                    "runs_per_file": self.config.flake_runs,
                    "elapsed_s": 0.0,
                    "results": [],
                    "failure_tail": mem_reason,
                }
                flake_to = False
            else:
                _notify("suite_start", "flake_stress", f"runs={self.config.flake_runs}")
                if has_standalone_func:
                    logger.info(
                        "[job %s] flake_stress -> starting (runs=%d, jobs=%d)...",
                        job_tag,
                        self.config.flake_runs,
                        self.config.flake_jobs,
                    )
                flake_res, flake_to = self._run_flake_stress(
                    wt,
                    norm_changed,
                    job_id,
                    deadline,
                    candidate_functional_tests=cand_func_list,
                )
            suite_results["flake_stress"] = flake_res
            if flake_res.get("ran"):
                flake_results = flake_res.get("results")
                flake_count = len(flake_results) if isinstance(flake_results, list) else 0
                _log_suite_done("flake_stress", flake_res, f"{flake_count} script(s)")
            if flake_to:
                any_timeout = True

        if want_func and self._remaining_s(deadline) > 0:
            func_scope = (
                "full"
                if (self.config.functional_scope == "full" or change_class == "framework_or_util")
                else "candidate"
            )
            cand_func_scripts = (
                _collect_candidate_functional_scripts(wt, norm_changed, effective_candidates)
                if func_scope == "candidate"
                else []
            )
            gcc_ready = bool(
                suite_results["gcc_compile"].get("ran")
                and suite_results["gcc_compile"].get("ok")
                and not suite_results["gcc_compile"].get("timed_out")
            )
            if (
                func_scope == "candidate"
                and not cand_func_scripts
                and not should_run_gcc_dbcrash(
                    norm_changed,
                    self.config.sanitizers,
                    gcc_build_ready=gcc_ready,
                )
            ):
                func_res, func_to = self._run_functional_all(
                    wt,
                    job_id,
                    deadline,
                    changed_files=norm_changed,
                    gcc_build_ready=gcc_ready,
                    candidate_scripts=(),
                    scope="candidate",
                )
                suite_results["functional_all"] = func_res
                skip_reason = str(func_res.get("skip_reason") or "0 candidate/changed functional scripts")
                logger.info("[job %s] functional_all -> SKIP (%s)", job_tag, skip_reason)
                _notify("suite_done", "functional_all", skip_reason, {"status": "skipped", "elapsed_s": 0.0})
            else:
                mem_ok, mem_reason = wait_for_host_memory(
                    self.config.min_host_free_ram_gb,
                    max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline))),
                    suite_name="functional_all",
                )
                if not mem_ok:
                    func_res = {
                        "ran": True,
                        "ok": False,
                        "scope": func_scope,
                        "timed_out": False,
                        "oom_guarded": True,
                        "elapsed_s": 0.0,
                        "total": 0,
                        "passed": 0,
                        "failed": 0,
                        "skipped": 0,
                        "skipped_tests": [],
                        "failed_results": [],
                        "failure_tail": mem_reason,
                    }
                    func_to = False
                else:
                    func_cap = min(self.config.functional_timeout_s, max(1.0, self._remaining_s(deadline)))
                    _notify("suite_start", "functional_all", f"jobs={self.config.functional_jobs}, cap={int(func_cap)}s")
                    logger.info(
                        "[job %s] functional_all -> starting (scope=%s, jobs=%d, timeout=%.0fs)...",
                        job_tag,
                        func_scope,
                        self.config.functional_jobs,
                        func_cap,
                    )
                    func_res, func_to = self._run_functional_all(
                        wt,
                        job_id,
                        deadline,
                        changed_files=norm_changed,
                        gcc_build_ready=gcc_ready,
                        candidate_scripts=cand_func_scripts if func_scope == "candidate" else None,
                        scope=func_scope,
                        progress_cb=lambda d: _notify("suite_progress", "functional_all", d),
                    )
                suite_results["functional_all"] = func_res
                if not func_res.get("ran") and func_res.get("skip_reason"):
                    skip_reason = str(func_res["skip_reason"])
                    logger.info("[job %s] functional_all -> SKIP (%s)", job_tag, skip_reason)
                    _notify("suite_done", "functional_all", skip_reason, {"status": "skipped", "elapsed_s": 0.0})
                else:
                    _log_suite_done(
                        "functional_all",
                        func_res,
                        f"{func_res.get('passed', 0)}/{func_res.get('total', 0)} passed, "
                        f"{func_res.get('skipped', 0)} skipped, {func_res.get('failed', 0)} failed",
                    )
                if func_to:
                    any_timeout = True

        # 5. True ThreadSanitizer (TSan) verification (hard-gating)
        want_tsan = (
            "tsan_verify" in requested_set
            and self.config.tsan_enabled
            and change_class in ("unit_only", "full")
            and not is_pure_iwyu_pr
            and not is_pure_comment_only_pr
        )
        if want_tsan and self._remaining_s(deadline) > 0:
            mem_ok, mem_reason = wait_for_host_memory(
                self.config.min_host_free_ram_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline))),
                suite_name="tsan_verify",
            )
            if not mem_ok:
                tsan_res = {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "oom_guarded": True,
                    "elapsed_s": 0.0,
                    "build_ok": False,
                    "build_elapsed_s": 0.0,
                    "ctest_total": 0,
                    "ctest_passed": 0,
                    "ctest_failed": 0,
                    "functional_total": 0,
                    "functional_passed": 0,
                    "functional_failed": 0,
                    "failed_tests": [],
                    "failure_tail": mem_reason,
                }
                tsan_to = False
            else:
                _notify(
                    "suite_start",
                    "tsan_verify",
                    f"ctest_jobs={self.config.tsan_ctest_jobs}, func_jobs={self.config.tsan_functional_jobs}",
                )
                logger.info(
                    "[job %s] tsan_verify -> starting (ctest_jobs=%d, func_jobs=%d)...",
                    job_tag,
                    self.config.tsan_ctest_jobs,
                    self.config.tsan_functional_jobs,
                )
                tsan_kwargs: dict[str, Any] = {
                    "job_id": job_id,
                    "deadline": deadline,
                }
                try:
                    _tsan_fn = getattr(tsan_matrix_runner.run_tsan_verify, "side_effect", None)
                    _tsan_target = _tsan_fn if callable(_tsan_fn) else tsan_matrix_runner.run_tsan_verify
                    _tsan_params = inspect.signature(_tsan_target).parameters
                    _tsan_has_varkw = any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in _tsan_params.values()
                    )
                    if "job_tag" in _tsan_params or _tsan_has_varkw:
                        tsan_kwargs["job_tag"] = job_tag
                    if "progress_cb" in _tsan_params or _tsan_has_varkw:
                        tsan_kwargs["progress_cb"] = lambda d: _notify("suite_progress", "tsan_verify", d)
                except (TypeError, ValueError):
                    pass
                tsan_res, tsan_to = tsan_matrix_runner.run_tsan_verify(
                    wt,
                    norm_changed,
                    effective_candidates,
                    self.config,
                    **tsan_kwargs,
                )
            suite_results["tsan_verify"] = tsan_res
            if tsan_res.get("ran"):
                _log_suite_done(
                    "tsan_verify",
                    tsan_res,
                    f"ctest {tsan_res.get('ctest_passed', 0)}/{tsan_res.get('ctest_total', 0)}, "
                    f"func {tsan_res.get('functional_passed', 0)}/{tsan_res.get('functional_total', 0)}",
                )
            if tsan_to:
                any_timeout = True

        # 6. Coverage-guided fuzz pre-filter -> fuzz_smoke -> valgrind_fuzz -> optional post-merge cov refresh
        skip_fuzz_and_mutation = (
            is_pure_iwyu_pr
            or is_pure_comment_only_pr
            or is_non_test_cpp_comment_only
        )
        fuzz_targets = (
            self._collect_fuzz_targets(wt, norm_changed, effective_candidates)
            if (change_class in ("fuzz_only", "full") and not skip_fuzz_and_mutation)
            else []
        )
        want_fuzz = (
            "fuzz_smoke" in requested_set
            and change_class in ("fuzz_only", "full")
            and not skip_fuzz_and_mutation
        )
        want_fuzz_cov_req = (
            "fuzz_coverage" in requested_set
            and self.config.fuzz_coverage_enabled
            and bool(fuzz_targets)
            and change_class in ("fuzz_only", "full")
            and not skip_fuzz_and_mutation
        )
        want_mutation = (
            "mutation_test" in requested_set
            and self.config.mutation_enabled
            and change_class == "full"
            and not skip_fuzz_and_mutation
        )
        cov_covered_lines: dict[str, set[int]] = {}
        changed_lines_by_file: dict[str, set[int]] = {}
        if (want_fuzz_cov_req or want_mutation) and self._remaining_s(deadline) > 0:
            changed_lines_by_file = mutation_runner.extract_diff_changed_lines(
                wt,
                base_sha,
                effective_head,
            )

        selected_fuzz_targets = list(fuzz_targets)
        filtered_out_fuzz_targets: list[str] = []
        deferred_fuzz_targets: list[str] = []
        cov_target_replay_s: dict[str, float] = {}
        prefilter_ran_cov = False
        prefilter_cov_res: dict[str, Any] = {}
        prefilter_cov_lines: dict[str, set[int]] = {}
        modified_fuzz_targets: set[str] = set()
        for rel in norm_changed:
            if _PURE_FUZZ_CPP_RE.fullmatch(rel):
                cpp_path = wt / rel
                if cpp_path.is_file():
                    modified_fuzz_targets.update(extract_fuzz_targets(cpp_path))
        pinned_fuzz_targets: set[str] = set()

        # On 'full' PRs, run fuzz_coverage FIRST to measure per-target reachability across
        # changed production files (+ sibling .cpp for header-only edits). Unreachable targets
        # (0 lines hit, not pinned by direct diff or direct header #include) are filtered out
        # before spending budget on fuzz_smoke and valgrind_fuzz. Fail-open if coverage fails.
        should_prefilter = (
            want_fuzz_cov_req
            and change_class == "full"
            and bool(fuzz_targets)
            and bool(changed_lines_by_file)
            and self._remaining_s(deadline) > 0
        )
        if should_prefilter:
            pinned_fuzz_targets = fuzz_deep_runner.find_directly_relevant_fuzz_targets(
                wt,
                norm_changed,
                fuzz_targets,
            )
            reachability_files = sorted(
                fuzz_deep_runner.expand_reachability_files(norm_changed, wt)
            )
            _notify("suite_start", "fuzz_coverage", f"pre-filtering {len(fuzz_targets)} candidate target(s)")
            logger.info(
                "[job %s] fuzz_coverage -> starting pre-filter (%d candidate target(s))...",
                job_tag,
                len(fuzz_targets),
            )
            fc_res, cov_covered_lines, _fc_to = fuzz_deep_runner.run_fuzz_coverage(
                wt,
                fuzz_targets,
                changed_lines_by_file,
                self.config,
                job_id=job_id,
                deadline=deadline,
                corpora_lock=self._corpora_lock,
                reachability_files=reachability_files,
            )
            prefilter_cov_res = fc_res
            suite_results["fuzz_coverage"] = fc_res
            if fc_res.get("ran"):
                prefilter_ran_cov = True
                prefilter_cov_lines = {
                    _normalize_rel_path(k): set(v)
                    for k, v in cov_covered_lines.items()
                    if _normalize_rel_path(k)
                }
                raw_replay = fc_res.get("target_replay_s")
                if isinstance(raw_replay, Mapping):
                    cov_target_replay_s = {
                        str(k): float(v)
                        for k, v in raw_replay.items()
                        if isinstance(v, (int, float))
                    }
                if fc_res.get("prefilter_complete"):
                    checked_list = list(fc_res.get("targets_checked") or [])
                    checked_set = set(checked_list)
                    reachable_set = set(fc_res.get("targets_reaching_changed_files") or [])
                    selected_fuzz_targets = [
                        t
                        for t in fuzz_targets
                        if t in reachable_set
                        or (t in pinned_fuzz_targets and (not checked_set or t in checked_set))
                    ]
                    filtered_out_fuzz_targets = [
                        t
                        for t in fuzz_targets
                        if t not in selected_fuzz_targets
                        and (not checked_set or t in checked_set)
                    ]
                    pinned_kept = [
                        t
                        for t in selected_fuzz_targets
                        if t in pinned_fuzz_targets and t not in reachable_set
                    ]
                    fc_res["targets_filtered_out"] = list(filtered_out_fuzz_targets)
                    fc_res["targets_pinned"] = list(pinned_kept)
                    _log_suite_done(
                        "fuzz_coverage",
                        fc_res,
                        _format_fuzz_cov_detail(fc_res, selected_count=len(fuzz_targets)),
                    )
                    if filtered_out_fuzz_targets:
                        logger.info(
                            "[job %s] fuzz_coverage pre-filter: kept=%s filtered_out=%s pinned=%s",
                            job_tag,
                            selected_fuzz_targets,
                            filtered_out_fuzz_targets,
                            pinned_kept,
                        )
                else:
                    _log_suite_done(
                        "fuzz_coverage",
                        fc_res,
                        _format_fuzz_cov_detail(fc_res, selected_count=len(fuzz_targets)),
                    )

        # On wide 'full' PRs with > MAX_FUZZ_SMOKE_TARGETS reachable targets, prioritize
        # modified fuzzers -> direct #include-pinned targets -> highest diff-hit targets
        # so live fuzzing stays deep instead of starving across 25-30 targets.
        if (
            change_class == "full"
            and len(selected_fuzz_targets) > fuzz_deep_runner.MAX_FUZZ_SMOKE_TARGETS
        ):
            raw_hits = prefilter_cov_res.get("target_hits") if isinstance(prefilter_cov_res, Mapping) else None
            selected_fuzz_targets, deferred_fuzz_targets = fuzz_deep_runner.select_top_fuzz_smoke_targets(
                selected_fuzz_targets,
                modified_fuzz_targets=modified_fuzz_targets,
                pinned_targets=pinned_fuzz_targets,
                target_hits=raw_hits if isinstance(raw_hits, Mapping) else None,
                max_targets=fuzz_deep_runner.MAX_FUZZ_SMOKE_TARGETS,
            )
            if deferred_fuzz_targets:
                if isinstance(prefilter_cov_res, dict):
                    prefilter_cov_res["targets_deferred_by_cap"] = list(deferred_fuzz_targets)
                logger.info(
                    "[job %s] fuzz_smoke target cap: selected top %d/%d reachable target(s) (deferred=%d: %s)",
                    job_tag,
                    len(selected_fuzz_targets),
                    len(selected_fuzz_targets) + len(deferred_fuzz_targets),
                    len(deferred_fuzz_targets),
                    deferred_fuzz_targets,
                )

        valid_fuzz_targets = list(selected_fuzz_targets)

        if want_fuzz and not selected_fuzz_targets and filtered_out_fuzz_targets:
            skip_msg = (
                f"0/{len(fuzz_targets)} candidate fuzz target(s) reached any changed file "
                f"in coverage pre-filter"
            )
            suite_results["fuzz_smoke"] = {
                "ran": False,
                "ok": True,
                "seconds_per_target": fuzz_secs,
                "elapsed_s": 0.0,
                "timed_out": False,
                "nondeterminism_ok": True,
                "nondeterminism_timed_out": False,
                "filtered_out_targets": list(filtered_out_fuzz_targets),
                "skip_reason": skip_msg,
                "results": [],
            }
            logger.info(
                "[job %s] fuzz_smoke -> SKIP (%s; skipped=%s)",
                job_tag,
                skip_msg,
                filtered_out_fuzz_targets,
            )
            valid_fuzz_targets = []
        elif want_fuzz and selected_fuzz_targets and self._remaining_s(deadline) > 0:
            mem_ok, mem_reason = wait_for_host_memory(
                self.config.min_host_free_ram_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, self._remaining_s(deadline))),
                suite_name="fuzz_smoke",
            )
            if not mem_ok:
                fb_res = {"ran": False, "ok": True, "elapsed_s": 0.0, "diff_warnings": [], "error_tail": ""}
                fs_res = {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "oom_guarded": True,
                    "elapsed_s": 0.0,
                    "seconds_per_target": fuzz_secs,
                    "targets_requested": len(selected_fuzz_targets),
                    "targets_run": 0,
                    "crashes_found": 0,
                    "results": [],
                    "failure_tail": mem_reason,
                }
                fuzz_to = False
                valid_from_smoke: list[str] = []
            else:
                _notify("suite_start", "fuzz_smoke", f"{len(selected_fuzz_targets)} target(s)")
                logger.info(
                    "[job %s] fuzz_smoke -> starting (%d target(s), jobs=%d, rss=%dMB, %ds/target)...",
                    job_tag,
                    len(selected_fuzz_targets),
                    self.config.fuzz_jobs,
                    self.config.fuzz_rss_limit_mb,
                    fuzz_secs,
                )
                has_downstream = bool(
                    ("valgrind_fuzz" in requested_set and self.config.valgrind_fuzz_enabled)
                    or ("fuzz_coverage" in requested_set and self.config.fuzz_coverage_enabled and not prefilter_ran_cov)
                    or ("mutation_test" in requested_set and self.config.mutation_enabled and change_class == "full")
                )
                fb_res, fs_res, fuzz_to, valid_from_smoke = self._run_fuzz_smoke(
                    wt,
                    selected_fuzz_targets,
                    seconds_per_target=fuzz_secs,
                    head_sha=effective_head,
                    job_id=job_id,
                    deadline=deadline,
                    reserve_downstream=has_downstream,
                    changed_files=norm_changed,
                    target_replay_s=cov_target_replay_s or None,
                )
            if filtered_out_fuzz_targets:
                fs_res["filtered_out_targets"] = list(filtered_out_fuzz_targets)
            if deferred_fuzz_targets:
                fs_res["deferred_by_cap_targets"] = list(deferred_fuzz_targets)
            fuzz_build.update(fb_res)
            suite_results["fuzz_smoke"] = fs_res
            if valid_from_smoke:
                valid_fuzz_targets = valid_from_smoke
            elif fb_res.get("ran") and fb_res.get("ok") and fs_res.get("ok") and not fuzz_to:
                logger.info(
                    "[job %s] fuzz_smoke -> SKIP (0/%d candidate target(s) present in compiled fuzz binary)",
                    job_tag,
                    len(selected_fuzz_targets),
                )
                valid_fuzz_targets = []
            if fs_res.get("ran"):
                fs_results = fs_res.get("results")
                fs_count = len(fs_results) if isinstance(fs_results, list) else 0
                _log_suite_done("fuzz_smoke", fs_res, f"{fs_count} target(s)")
            if fuzz_to:
                any_timeout = True

        want_valgrind = (
            "valgrind_fuzz" in requested_set
            and self.config.valgrind_fuzz_enabled
            and bool(valid_fuzz_targets)
            and change_class in ("fuzz_only", "full")
            and not skip_fuzz_and_mutation
        )
        if want_valgrind and self._remaining_s(deadline) > 0:
            new_seeds_by_target: dict[str, list[str]] | None = None
            if self.config.valgrind_new_seeds_only and want_fuzz:
                new_seeds_by_target = {
                    str(r["target"]): list(r.get("new_seed_files") or ())
                    for r in (suite_results["fuzz_smoke"].get("results") or ())
                    if isinstance(r, Mapping) and r.get("target")
                }
            _notify("suite_start", "valgrind_fuzz", f"{len(valid_fuzz_targets)} target(s)")
            logger.info("[job %s] valgrind_fuzz -> starting (%d target(s))...", job_tag, len(valid_fuzz_targets))
            vg_kwargs: dict[str, Any] = {
                "job_id": job_id,
                "deadline": deadline,
                "corpora_lock": self._corpora_lock,
            }
            if new_seeds_by_target is not None:
                vg_kwargs["new_seeds_by_target"] = new_seeds_by_target
            vg_res, vg_to = fuzz_deep_runner.run_valgrind_fuzz(
                wt,
                valid_fuzz_targets,
                self.config,
                **vg_kwargs,
            )
            suite_results["valgrind_fuzz"] = vg_res
            if vg_res.get("ran"):
                _log_suite_done("valgrind_fuzz", vg_res, f"{len(vg_res.get('results', []))} target(s)")
            elif vg_res.get("skip_reason"):
                skip_reason = str(vg_res["skip_reason"])
                logger.info("[job %s] valgrind_fuzz -> SKIP (%s)", job_tag, skip_reason)
                _notify("suite_done", "valgrind_fuzz", skip_reason, {"status": "skipped", "elapsed_s": 0.0})
            if vg_to:
                any_timeout = True
        elif (
            "valgrind_fuzz" in requested_set
            and self.config.valgrind_fuzz_enabled
            and not valid_fuzz_targets
            and filtered_out_fuzz_targets
        ):
            logger.info(
                "[job %s] valgrind_fuzz -> SKIP (0/%d candidate target(s) reached any changed file)",
                job_tag,
                len(fuzz_targets),
            )

        # 7. fuzz_coverage:
        #    - For fuzz_only PRs (or if pre-filter did not run): run full fuzz_coverage now.
        #    - If pre-filter already ran AND fuzz_smoke merged new seeds into fuzz_discovered,
        #      refresh coverage ONLY on targets with new_seeds_merged > 0 (plus any target not
        #      covered during pre-filter) with skip_build=True, then union with pre-filter lines.
        targets_with_new_seeds = {
            str(r.get("target") or "")
            for r in (suite_results["fuzz_smoke"].get("results") or [])
            if isinstance(r, Mapping)
            and r.get("target")
            and int(r.get("new_seeds_merged", 0) or 0) > 0
        }
        merged_new_seeds = sum(
            int(r.get("new_seeds_merged", 0) or 0)
            for r in (suite_results["fuzz_smoke"].get("results") or [])
            if isinstance(r, Mapping)
        )
        is_refresh = prefilter_ran_cov
        if is_refresh:
            prefilter_covered_targets: set[str] = set()
            if prefilter_cov_lines or not prefilter_cov_res.get("error"):
                raw_hits = prefilter_cov_res.get("target_hits")
                if isinstance(raw_hits, Mapping) and (
                    raw_hits or bool(prefilter_cov_res.get("prefilter_complete"))
                ):
                    prefilter_covered_targets = {str(k) for k in raw_hits}
                else:
                    prefilter_covered_targets = {
                        str(t) for t in (prefilter_cov_res.get("targets_checked") or ())
                    }
            cov_targets = [
                t
                for t in valid_fuzz_targets
                if t in targets_with_new_seeds or t not in prefilter_covered_targets
            ]
        else:
            cov_targets = list(valid_fuzz_targets)

        want_post_fuzz_cov = (
            want_fuzz_cov_req
            and bool(cov_targets)
            and bool(changed_lines_by_file)
            and (
                not prefilter_ran_cov
                or (merged_new_seeds > 0 and self._remaining_s(deadline) > 60.0)
            )
        )
        if want_post_fuzz_cov and self._remaining_s(deadline) > 0:
            target_count_label = (
                f"{len(cov_targets)}/{len(valid_fuzz_targets)} target(s)"
                if is_refresh
                else f"{len(cov_targets)} target(s)"
            )
            _notify(
                "suite_start",
                "fuzz_coverage",
                f"{'refreshing' if is_refresh else 'measuring'} {target_count_label}",
            )
            logger.info(
                "[job %s] fuzz_coverage -> %s (%s%s)...",
                job_tag,
                "refreshing post-merge" if is_refresh else "starting",
                target_count_label,
                f", +{merged_new_seeds} new seed(s)" if is_refresh else "",
            )
            fc_res, post_cov_lines, _fc_to = fuzz_deep_runner.run_fuzz_coverage(
                wt,
                cov_targets,
                changed_lines_by_file,
                self.config,
                job_id=f"{job_id}_post" if is_refresh else job_id,
                deadline=deadline,
                corpora_lock=self._corpora_lock,
                skip_build=is_refresh,
            )
            if fc_res.get("ran"):
                if is_refresh and prefilter_cov_res:
                    fc_res, cov_covered_lines = _merge_fuzz_coverage_refresh(
                        prefilter_cov_res,
                        prefilter_cov_lines,
                        fc_res,
                        post_cov_lines,
                        changed_lines_by_file,
                        worktree_dir=wt,
                    )
                else:
                    cov_covered_lines = post_cov_lines
                suite_results["fuzz_coverage"] = fc_res
                _log_suite_done(
                    "fuzz_coverage",
                    fc_res,
                    _format_fuzz_cov_detail(fc_res, selected_count=len(valid_fuzz_targets)),
                )
            elif not prefilter_ran_cov:
                suite_results["fuzz_coverage"] = fc_res

        # 8. mutation_test (advisory; mutates all diff-changed production lines)
        if want_mutation and self._remaining_s(deadline) > 0:
            _notify("suite_start", "mutation_test", "running diff-scoped mutants")
            logger.info("[job %s] mutation_test -> starting...", job_tag)
            raw_skipped_func = suite_results["functional_all"].get("skipped_tests")
            observed_skipped_func: list[str] = []
            if isinstance(raw_skipped_func, Sequence) and not isinstance(raw_skipped_func, (str, bytes)):
                for raw_skip in raw_skipped_func:
                    s_txt = str(raw_skip or "").strip()
                    if s_txt.lower().endswith(" (gcc)"):
                        s_txt = s_txt[:-6].strip()
                    if s_txt and s_txt not in observed_skipped_func:
                        observed_skipped_func.append(s_txt)
            mut_res, _mut_to = call_with_supported_kwargs(
                mutation_runner.run_mutation_test,
                wt,
                optional_kwargs={
                    "skipped_functional_tests": observed_skipped_func if observed_skipped_func else None,
                },
                repo_url=repo_url,
                base_sha=base_sha,
                head_sha=head_sha,
                pr_number=pr_number,
                patch_text=patch_text,
                effective_head_sha=effective_head,
                candidate_unit_tests=_normalize_candidate_list(effective_candidates.get("unit")),
                candidate_functional_tests=list(
                    dict.fromkeys(
                        [
                            *_collect_deterministic_cli_functional_scripts(wt, norm_changed),
                            *_normalize_candidate_list(effective_candidates.get("functional")),
                        ]
                    )
                ),
                changed_files=norm_changed,
                cov_covered_lines=cov_covered_lines or None,
                config=self.config,
                git_manager=self.git_manager,
                job_id=job_id,
                deadline=deadline,
            )
            suite_results["mutation_test"] = mut_res
            if mut_res.get("ran"):
                untested_mut = int(mut_res.get("untested", 0) or 0)
                total_eval = int(mut_res.get("total_mutants", 0) or 0)
                untested_note = (
                    f" untested={untested_mut}/{total_eval + untested_mut}"
                    if untested_mut > 0
                    else ""
                )
                s2_untested = int(mut_res.get("stage2_untested", 0) or 0)
                s2_note = ""
                if s2_untested > 0:
                    s2_suffix = ", stage2_deadline_hit" if mut_res.get("stage2_timed_out") else ""
                    s2_note = f" (stage2_untested={s2_untested}{s2_suffix})"
                _log_suite_done(
                    "mutation_test",
                    mut_res,
                    f"killed={mut_res.get('killed', 0)}/{total_eval} "
                    f"survived={mut_res.get('survived', 0)}{s2_note}{untested_note} "
                    f"timeout={mut_res.get('timeout', 0)} unviable={mut_res.get('unviable', 0)}",
                )
            elif mut_res.get("error"):
                logger.warning("[job %s] mutation_test skipped: %s", job_tag, mut_res.get("error"))

        if any_timeout:
            return _finalize("timed_out")
        if fuzz_build["ran"] and not fuzz_build["ok"]:
            return _finalize("failed")
        for sname, sres in suite_results.items():
            if sname in ADVISORY_DYNAMIC_SUITES:
                continue
            if sres["ran"] and not sres["ok"]:
                return _finalize("failed")
        return _finalize("completed")


class DynamicJobManager:
    """2-tier priority queue, 7-stage warm-up coordinator, and idle-fuzzer supervisor."""

    def __init__(
        self,
        config: DynamicConfig,
        git_manager: GitCloneManager,
        runner: DynamicRunner | None = None,
        static_analyzer: StaticAnalyzer | None = None,
        webhook_notifier: Any | None = None,
        log_buffer: WorkerLogRingBuffer | None = None,
    ) -> None:
        self.config = config
        self.git_manager = git_manager
        self.webhook_notifier = webhook_notifier
        self.runner = runner or DynamicRunner(
            config,
            git_manager,
            static_analyzer=static_analyzer,
            log_buffer=log_buffer,
        )
        if log_buffer is not None and getattr(self.runner, "log_buffer", None) is None:
            self.runner.log_buffer = log_buffer
        self.log_buffer = log_buffer if log_buffer is not None else getattr(self.runner, "log_buffer", None)
        self.telemetry = self.runner.telemetry
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._state = "idle" if config.enabled else "disabled"
        self._warmed_sha = ""
        self._fuzz_warmed_sha = ""
        self._fuzz_nosan_warmed_sha = ""
        self._tsan_warmed_sha = ""
        self._nowallet_warmed_sha = ""
        self._gcc_warmed_sha = ""
        self._valgrind_warmed_sha = ""
        self._cov_warmed_sha = ""
        self._last_error = ""
        self._active_job_id = ""
        self._active_job_started = 0.0
        self._active_job_progress: dict[str, Any] | None = None
        self._last_completed_job: dict[str, Any] | None = None
        self._busy_or_warming = False
        self._warming_active = False
        self._warmup_in_progress = False
        self._clearing_cache = False
        self._high_queue: deque[tuple[str, dict[str, Any]]] = deque()
        self._low_queue: deque[tuple[str, dict[str, Any]]] = deque()
        self._jobs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._stop = False
        self._ccache_size_mb_cached = 0.0
        self._ccache_size_cached_at = 0.0
        self._ccache_refresh_in_flight = False
        self._ccache_cache_gen = 0

        self.idle_fuzzer = fuzz_deep_runner.IdleFuzzerController(
            config,
            corpora_lock=self.runner._corpora_lock,
            can_run_fn=self._can_run_idle_fuzzer,
        )

        self._worker_thread: threading.Thread | None = None
        if config.enabled:
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="dynamic-job-worker",
                daemon=True,
            )
            self._worker_thread.start()

    def _can_run_idle_fuzzer(self) -> tuple[bool, str, str]:
        with self._lock:
            can_run = (
                self.config.enabled
                and self.config.fuzz_enabled
                and self.config.idle_fuzz_enabled
                and self._state == "ready"
                and not self._warming_active
                and not self._warmup_in_progress
                and not self._clearing_cache
                and not self._active_job_id
                and not self._high_queue
                and not self._low_queue
                and bool(self._fuzz_warmed_sha)
                and bool(self._fuzz_nosan_warmed_sha)
            )
            return can_run, self._fuzz_warmed_sha, self._fuzz_nosan_warmed_sha

    def _refresh_ccache_size_async(self) -> None:
        with self._lock:
            if self._stop or self._ccache_refresh_in_flight:
                return
            self._ccache_refresh_in_flight = True
            gen = self._ccache_cache_gen
        ccache_dir = self.config.ccache_dir

        def _worker() -> None:
            try:
                size_mb = _ccache_size_mb(ccache_dir)
                with self._lock:
                    if self._ccache_cache_gen == gen:
                        self._ccache_size_mb_cached = size_mb
                        self._ccache_size_cached_at = time.monotonic()
            finally:
                with self._lock:
                    self._ccache_refresh_in_flight = False

        threading.Thread(target=_worker, name="ccache-size-refresh", daemon=True).start()

    def _get_ccache_size_mb_cached(self, *, ttl_s: float = 60.0) -> float:
        if not self.config.enabled:
            return 0.0
        now = time.monotonic()
        with self._lock:
            cached = self._ccache_size_mb_cached
            cached_at = self._ccache_size_cached_at
        if cached_at > 0.0:
            if (now - cached_at) >= ttl_s:
                self._refresh_ccache_size_async()
            return cached
        # First call (or after clear_cache): trigger non-blocking refresh so /v1/health stays fast
        self._refresh_ccache_size_async()
        return cached

    def status(self) -> dict[str, Any]:
        idle_st = self.idle_fuzzer.status()
        telemetry_st = self.telemetry.status_payload()
        ccache_mb = self._get_ccache_size_mb_cached()
        mem_info = read_host_memory_mb()
        with self._lock:
            active_prog: dict[str, Any] | None = None
            if self._active_job_progress is not None:
                active_prog = dict(self._active_job_progress)
                active_prog["completed_suites"] = dict(self._active_job_progress.get("completed_suites") or {})
                if self._active_job_started > 0.0:
                    active_prog["elapsed_s"] = round(max(0.0, time.monotonic() - self._active_job_started), 1)
            last_done = dict(self._last_completed_job) if self._last_completed_job is not None else None
            if last_done is not None and isinstance(last_done.get("suite_timings"), dict):
                last_done["suite_timings"] = dict(last_done["suite_timings"])
            ram_guard_info: dict[str, Any] = {
                "max_worker_ram_gb": self.config.max_worker_ram_gb,
                "min_host_free_ram_gb": self.config.min_host_free_ram_gb,
                "tsan_ctest_jobs": self.config.tsan_ctest_jobs,
                "tsan_functional_jobs": self.config.tsan_functional_jobs,
                "fuzz_jobs": self.config.fuzz_jobs,
                "fuzz_rss_limit_mb": self.config.fuzz_rss_limit_mb,
            }
            if mem_info is not None:
                ram_guard_info["host_mem_total_mb"] = mem_info[0]
                ram_guard_info["host_mem_available_mb"] = mem_info[1]
            return {
                "enabled": self.config.enabled,
                "repro_verify_enabled": self.config.repro_verify_enabled,
                "differential_repro_supported": True,
                "state": self._state,
                "warmed_sha": self._warmed_sha,
                "fuzz_warmed_sha": self._fuzz_warmed_sha,
                "fuzz_nosan_warmed_sha": self._fuzz_nosan_warmed_sha,
                "tsan_warmed_sha": self._tsan_warmed_sha,
                "nowallet_warmed_sha": self._nowallet_warmed_sha,
                "gcc_warmed_sha": self._gcc_warmed_sha,
                "cov_warmed_sha": self._cov_warmed_sha,
                "sanitizers": self.config.sanitizers,
                "ccache_size_mb": ccache_mb,
                "overall_timeout_s": self.config.overall_timeout_s,
                "functional_timeout_s": self.config.functional_timeout_s,
                "ram_guard": ram_guard_info,
                "telemetry": telemetry_st,
                "active_job_id": self._active_job_id,
                "active_job_progress": active_prog,
                "last_completed_job": last_done,
                "queued_jobs": len(self._high_queue) + len(self._low_queue),
                "idle_fuzzer": idle_st,
                "last_error": self._last_error,
            }

    def start_warmup(self, *, async_: bool = True, initial_delay_s: float = 0.0) -> dict[str, Any]:
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            if (
                self._busy_or_warming
                or self._warmup_in_progress
                or self._clearing_cache
                or self._active_job_id
                or self._high_queue
                or self._low_queue
            ):
                raise DynamicConflictError("Worker is already warming up or executing a dynamic job.")
            self._busy_or_warming = True
            self._warming_active = True
            self._warmup_in_progress = True
            self._state = "warming"
            self._last_error = ""

        delay_s = max(0.0, float(initial_delay_s))

        def _do_warmup() -> None:
            if delay_s > 0.0:
                logger.info(
                    "[warmup] Waiting %.0fs startup grace period before background warm-up...",
                    delay_s,
                )
                grace_deadline = time.monotonic() + delay_s
                with self._lock:
                    while not self._stop and time.monotonic() < grace_deadline:
                        rem_wait = max(0.05, grace_deadline - time.monotonic())
                        self._cond.wait(timeout=min(1.0, rem_wait))
                    if self._stop:
                        self._warming_active = False
                        self._warmup_in_progress = False
                        self._busy_or_warming = False
                        self._state = "idle"
                        return
            warmup_started = time.monotonic()
            self.idle_fuzzer.pause_and_wait()
            optional_stages: list[tuple[bool, str, Any, str]] = [
                (self.config.fuzz_enabled, "Fuzz", self.runner.warm_stage_fuzz, "_fuzz_warmed_sha"),
                (self.config.fuzz_enabled and self.config.idle_fuzz_enabled, "Fuzz-nosan", self.runner.warm_stage_fuzz_nosan, "_fuzz_nosan_warmed_sha"),
                (self.config.fuzz_coverage_enabled, "Cov", self.runner.warm_stage_cov, "_cov_warmed_sha"),
                (self.config.valgrind_fuzz_enabled, "Valgrind", self.runner.warm_stage_valgrind, "_valgrind_warmed_sha"),
                (self.config.tsan_enabled, "TSan", self.runner.warm_stage_tsan, "_tsan_warmed_sha"),
                (self.config.compile_matrix_enabled, "No-wallet", self.runner.warm_stage_nowallet, "_nowallet_warmed_sha"),
                (self.config.compile_matrix_enabled, "GCC", self.runner.warm_stage_gcc, "_gcc_warmed_sha"),
            ]
            enabled_optional = [(lbl, fn, attr) for flag, lbl, fn, attr in optional_stages if flag]
            total_stages = 1 + len(enabled_optional)
            try:
                mem_ok, mem_reason = wait_for_host_memory(
                    self.config.min_host_free_ram_gb,
                    max_wait_s=30.0,
                    suite_name="warmup:primary",
                )
                if not mem_ok:
                    raise RuntimeError(mem_reason)
                sha = self.git_manager.resolve_remote_head(
                    self.config.warmup_repo_url,
                    self.config.warmup_branch,
                )
                t0 = time.monotonic()
                logger.info("[warmup] Stage 1/%d: primary (ASan/UBSan) @ %s...", total_stages, sha[:12])
                self.telemetry.start_activity("warmup:primary", target=sha[:12])
                self.runner.warm_stage_primary(self.config.warmup_repo_url, sha)
                w1_tel = format_snapshot_inline(self.telemetry.record_sample("warmup:primary", target=sha[:12], event="done"))
                logger.info(
                    "[warmup] Stage 1/%d: primary DONE (%.1fs%s)",
                    total_stages,
                    time.monotonic() - t0,
                    f", {w1_tel}" if w1_tel else "",
                )
                with self._lock:
                    self._warmed_sha = sha
                    if not self._active_job_id:
                        self._state = "ready"
            except Exception as exc:
                self.telemetry.stop_activity(phase="warmup:primary", event="error")
                logger.exception("Dynamic primary warm-up failed: %s", exc)
                with self._lock:
                    self._state = "error"
                    self._last_error = str(exc)
                    self._warming_active = False
                    self._warmup_in_progress = False
                    self._busy_or_warming = bool(self._active_job_id or self._high_queue or self._low_queue)
                    self._cond.notify_all()
                self._notify_infra_error(
                    category="warmup_error",
                    summary="Dynamic primary warm-up failed",
                    details=str(exc),
                    dedup_key="warmup:primary",
                )
                return

            try:
                for idx, (label, fn, attr) in enumerate(enabled_optional, start=2):
                    yielded = False
                    with self._lock:
                        if self._stop:
                            break
                        # Allow queued high-priority PR jobs to run between optional warmup stages
                        if self._high_queue:
                            yielded = True
                            self._warming_active = False
                            self._cond.notify_all()
                            logger.info(
                                "[warmup] Yielding before Stage %d/%d (%s) to %d high-priority job(s)...",
                                idx,
                                total_stages,
                                label,
                                len(self._high_queue),
                            )
                            while not self._stop and (self._high_queue or self._active_job_id):
                                self._cond.wait(timeout=0.5)
                            if self._stop:
                                break
                            self._warming_active = True
                            self._busy_or_warming = True
                    if yielded:
                        self.idle_fuzzer.pause_and_wait()
                        try:
                            self.git_manager.prepare_worktree(
                                self.config.warmup_repo_url,
                                sha,
                                sha,
                                self.config.worktree_dir,
                            )
                        except Exception as exc:
                            logger.warning(
                                "[warmup] Failed to restore worktree to %s after PR yield: %s",
                                sha[:12],
                                exc,
                            )
                            break
                    mem_ok, mem_reason = wait_for_host_memory(
                        self.config.min_host_free_ram_gb,
                        max_wait_s=30.0,
                        suite_name=f"warmup:{label}",
                    )
                    if not mem_ok:
                        logger.warning("Skipping %s warm-up due to low host memory: %s", label, mem_reason)
                        with self._lock:
                            self._last_error = mem_reason
                        self._notify_infra_error(
                            category="oom_guard",
                            summary=f"Skipped {label} warm-up due to low host memory",
                            details=mem_reason,
                            dedup_key=f"warmup_oom:{label}",
                        )
                        continue
                    t_stage = time.monotonic()
                    logger.info("[warmup] Stage %d/%d: %s...", idx, total_stages, label)
                    self.telemetry.update_activity(f"warmup:{label}", target=sha[:12], event="start")
                    try:
                        fn()
                        st_tel = format_snapshot_inline(
                            self.telemetry.record_sample(f"warmup:{label}", target=sha[:12], event="done")
                        )
                        logger.info(
                            "[warmup] Stage %d/%d: %s DONE (%.1fs%s)",
                            idx,
                            total_stages,
                            label,
                            time.monotonic() - t_stage,
                            f", {st_tel}" if st_tel else "",
                        )
                        with self._lock:
                            setattr(self, attr, sha)
                    except Exception as exc:
                        logger.warning("Dynamic %s warm-up failed (primary remains ready): %s", label, exc)
                        with self._lock:
                            self._last_error = f"{label} warm-up failed: {exc}"
                        self._notify_infra_error(
                            category="warmup_error",
                            summary=f"Dynamic {label} warm-up failed (primary remains ready)",
                            details=str(exc),
                            dedup_key=f"warmup:{label}",
                        )
            finally:
                self.telemetry.stop_activity(phase="warmup", target=sha[:12], event="end")
                ccache_now_mb = _ccache_size_mb(self.config.ccache_dir)
                logger.info(
                    "[warmup] Finished %d-stage warm-up in %.1fs (ccache=%.1f MB)",
                    total_stages,
                    time.monotonic() - warmup_started,
                    ccache_now_mb,
                )
                can_resume_idle = False
                with self._lock:
                    self._ccache_size_mb_cached = ccache_now_mb
                    self._ccache_size_cached_at = time.monotonic()
                    self._warming_active = False
                    self._warmup_in_progress = False
                    self._busy_or_warming = bool(self._active_job_id or self._high_queue or self._low_queue)
                    can_resume_idle = (
                        self._state == "ready"
                        and not self._busy_or_warming
                        and bool(self._fuzz_warmed_sha)
                        and bool(self._fuzz_nosan_warmed_sha)
                    )
                    self._cond.notify_all()
                if can_resume_idle:
                    self.idle_fuzzer.resume()

        if async_:
            threading.Thread(target=_do_warmup, name="dynamic-warmup", daemon=True).start()
            return {"status": "warming", "message": "Dynamic build warm-up started in background."}
        _do_warmup()
        return {"status": "warming", "message": "Dynamic build warm-up completed."}

    def clear_cache(
        self,
        *,
        clear_build: bool = True,
        clear_fuzz_build: bool = True,
        clear_ccache: bool = True,
        clear_fuzz_corpora: bool = False,
        clear_tsan_build: bool = False,
        clear_nowallet_build: bool = False,
        clear_gcc_build: bool = False,
        clear_fuzz_nosan_build: bool = False,
        clear_valgrind_build: bool = False,
        clear_cov_build: bool = False,
        clear_fuzz_discovered: bool = False,
        clear_mutation: bool = False,
    ) -> dict[str, Any]:
        if not self.config.enabled:
            raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
        # Pause idle fuzzer first so idle fuzzing never causes a spurious 409 Conflict
        self.idle_fuzzer.pause_and_wait()
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            if (
                self._busy_or_warming
                or self._warmup_in_progress
                or self._clearing_cache
                or self._active_job_id
                or self._high_queue
                or self._low_queue
            ):
                raise DynamicConflictError("Cannot clear cache while warming up or running a dynamic job.")
            # Reserve exclusive access while releasing self._lock for potentially multi-GB rmtree calls
            self._clearing_cache = True
            self._busy_or_warming = True

        can_resume_idle = False
        cleared_targets: set[str] = set()
        try:
            dir_plan: list[tuple[bool, str, Path, bool]] = [
                (clear_build, "build", self.config.build_dir, False),
                (clear_fuzz_build, "fuzz_build", self.config.fuzz_build_dir, False),
                (clear_ccache, "ccache", self.config.ccache_dir, False),
                (clear_fuzz_corpora, "fuzz_corpora", self.config.fuzz_corpora_dir, True),
                (clear_tsan_build, "tsan_build", self.config.tsan_build_dir, False),
                (clear_nowallet_build, "nowallet_build", self.config.nowallet_build_dir, False),
                (clear_gcc_build, "gcc_build", self.config.gcc_build_dir, False),
                (clear_fuzz_nosan_build, "fuzz_nosan_build", self.config.fuzz_nosan_build_dir, False),
                (clear_valgrind_build, "valgrind_build", self.config.valgrind_build_dir, False),
                (clear_cov_build, "cov_build", self.config.cov_build_dir, False),
                (clear_fuzz_discovered, "fuzz_discovered", self.config.fuzz_discovered_dir, False),
                (clear_mutation, "mutation", self.config.mutation_dir, False),
            ]
            for should_clear, key, path, need_corpora_lock in dir_plan:
                if not should_clear:
                    continue
                if need_corpora_lock:
                    with self.runner._corpora_lock:
                        _remove_tree(path)
                        path.mkdir(parents=True, exist_ok=True)
                else:
                    _remove_tree(path)
                    path.mkdir(parents=True, exist_ok=True)
                cleared_targets.add(key)
        finally:
            with self._lock:
                if "build" in cleared_targets:
                    self._warmed_sha = ""
                if "fuzz_build" in cleared_targets:
                    self._fuzz_warmed_sha = ""
                if "ccache" in cleared_targets:
                    self._ccache_cache_gen += 1
                    self._ccache_size_mb_cached = 0.0
                    self._ccache_size_cached_at = 0.0
                if "tsan_build" in cleared_targets:
                    self._tsan_warmed_sha = ""
                if "nowallet_build" in cleared_targets:
                    self._nowallet_warmed_sha = ""
                if "gcc_build" in cleared_targets:
                    self._gcc_warmed_sha = ""
                if "fuzz_nosan_build" in cleared_targets:
                    self._fuzz_nosan_warmed_sha = ""
                if "valgrind_build" in cleared_targets:
                    self._valgrind_warmed_sha = ""
                if "cov_build" in cleared_targets:
                    self._cov_warmed_sha = ""
                if "build" in cleared_targets and not self._warmed_sha:
                    self._state = "idle"
                self._last_error = ""
                self._clearing_cache = False
                self._busy_or_warming = (
                    self._warming_active
                    or self._warmup_in_progress
                    or bool(self._active_job_id or self._high_queue or self._low_queue)
                )
                can_resume_idle = (
                    self._state == "ready"
                    and not self._busy_or_warming
                    and bool(self._fuzz_warmed_sha)
                    and bool(self._fuzz_nosan_warmed_sha)
                )
                self._cond.notify_all()

        if "fuzz_discovered" in cleared_targets:
            self.idle_fuzzer.invalidate_discovered_cache()
        if can_resume_idle:
            self.idle_fuzzer.resume()

        return {
            "status": "cleared",
            "cleared_build": bool(clear_build),
            "cleared_fuzz_build": bool(clear_fuzz_build),
            "cleared_ccache": bool(clear_ccache),
            "cleared_fuzz_corpora": bool(clear_fuzz_corpora),
            "cleared_tsan_build": bool(clear_tsan_build),
            "cleared_nowallet_build": bool(clear_nowallet_build),
            "cleared_gcc_build": bool(clear_gcc_build),
            "cleared_fuzz_nosan_build": bool(clear_fuzz_nosan_build),
            "cleared_valgrind_build": bool(clear_valgrind_build),
            "cleared_cov_build": bool(clear_cov_build),
            "cleared_fuzz_discovered": bool(clear_fuzz_discovered),
            "cleared_mutation": bool(clear_mutation),
        }

    def submit_job(self, params: dict[str, Any]) -> dict[str, Any]:
        priority = str(params.get("priority", "high") or "high").lower()
        if priority not in ("high", "low"):
            priority = "high"
        job_params = dict(params)
        job_params["priority"] = priority

        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            job_id = uuid.uuid4().hex
            initial_record: dict[str, Any] = {
                "job_id": job_id,
                "job_type": "pr_audit",
                "priority": priority,
                "status": "queued",
                "all_passed": False,
                "failure_summary": "",
                "repo_url": job_params["repo_url"],
                "base_sha": job_params["base_sha"],
                "head_sha": job_params["head_sha"],
                "suites_requested": list(job_params["suites"]),
                "patch_applied": False,
                "elapsed_s": 0.0,
                "error": "",
                "build": {
                    "ran": False,
                    "ok": True,
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": ["all"],
                    "elapsed_s": 0.0,
                    "ccache_hit_rate": "",
                    "diff_warnings": [],
                    "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
                    "error_tail": "",
                },
                "fuzz_build": {
                    "ran": False,
                    "ok": True,
                    "elapsed_s": 0.0,
                    "diff_warnings": [],
                    "error_tail": "",
                },
                "suites": _default_suites_payload(self.config),
            }
            self._store_job_locked(job_id, initial_record)
            if priority == "high":
                self._high_queue.append((job_id, job_params))
            else:
                self._low_queue.append((job_id, job_params))
            self._busy_or_warming = True
            self._cond.notify_all()
            return {"job_id": job_id, "status": "queued", "priority": priority}

    def submit_repro_job(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            if not self.config.repro_verify_enabled:
                raise DynamicDisabledError("Repro verification is disabled on this worker.")
            job_id = uuid.uuid4().hex
            repro_params = dict(params)
            repro_params["_job_kind"] = "verify_repro"
            repro_params["priority"] = "high"
            repro_params.setdefault("test_code", "")
            repro_params.setdefault("fuzz_target", "")
            repro_params.setdefault("input_b64", "")
            repro_params.setdefault("input_builder", "")
            repro_params.setdefault("differential", False)
            repro_params.setdefault("harvest_fuzz_seed", False)
            initial_record: dict[str, Any] = {
                "job_id": job_id,
                "job_type": "verify_repro",
                "priority": "high",
                "status": "queued",
                "all_passed": False,
                "failure_summary": "",
                "repo_url": repro_params["repo_url"],
                "base_sha": repro_params["base_sha"],
                "head_sha": repro_params["head_sha"],
                "suites_requested": [],
                "patch_applied": False,
                "elapsed_s": 0.0,
                "error": "",
                "repro_result": None,
            }
            self._store_job_locked(job_id, initial_record)
            self._high_queue.append((job_id, repro_params))
            self._busy_or_warming = True
            self._cond.notify_all()
            return {
                "job_id": job_id,
                "status": "queued",
                "priority": "high",
                "job_type": "verify_repro",
            }

    def submit_eval_job(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            job_id = uuid.uuid4().hex
            eval_params = dict(params)
            eval_params["_job_kind"] = "eval_harness"
            initial_record: dict[str, Any] = {
                "job_id": job_id,
                "job_type": "eval_harness",
                "priority": "low",
                "status": "queued",
                "all_passed": False,
                "failure_summary": "",
                "repo_url": eval_params["repo_url"],
                "base_sha": eval_params["head_sha"],
                "head_sha": eval_params["head_sha"],
                "suites_requested": [],
                "patch_applied": False,
                "elapsed_s": 0.0,
                "error": "",
                "eval_result": {
                    "mode": eval_params["mode"],
                    "target": eval_params["target"],
                    "ok": True,
                    "crashed": False,
                    "coverage_delta": {
                        "lines_added": 0,
                        "branches_added": 0,
                        "coverage_pct_before": 0.0,
                        "coverage_pct_after": 0.0,
                    },
                    "failure_tail": "",
                    "elapsed_s": 0.0,
                },
                "build": {
                    "ran": False,
                    "ok": True,
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": ["all"],
                    "elapsed_s": 0.0,
                    "ccache_hit_rate": "",
                    "diff_warnings": [],
                    "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
                    "error_tail": "",
                },
                "fuzz_build": {
                    "ran": False,
                    "ok": True,
                    "elapsed_s": 0.0,
                    "diff_warnings": [],
                    "error_tail": "",
                },
                "suites": _default_suites_payload(self.config),
            }
            self._store_job_locked(job_id, initial_record)
            self._low_queue.append((job_id, eval_params))
            self._busy_or_warming = True
            self._cond.notify_all()
            return {
                "job_id": job_id,
                "status": "queued",
                "priority": "low",
                "job_type": "eval_harness",
            }

    def _store_job_locked(self, job_id: str, record: dict[str, Any]) -> None:
        self._jobs[job_id] = record
        self._jobs.move_to_end(job_id)
        while len(self._jobs) > JOB_RING_BUFFER_SIZE:
            self._jobs.popitem(last=False)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job is not None else None

    def shutdown(self) -> None:
        self.idle_fuzzer.shutdown()
        self.telemetry.shutdown()
        with self._lock:
            self._stop = True
            self._cond.notify_all()
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)

    def submit_dry_run_job(
        self,
        *,
        repo_url: str = "",
        commit_sha: str = "",
        mode: str = "full",
        suites: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Resolve an upstream commit (or latest C++ merge) and enqueue a zero-LLM dry-run benchmark job."""
        if not self.config.enabled:
            raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
        explicit_suites: list[str] | None = None
        if suites is not None:
            if isinstance(suites, (str, bytes)):
                raise ValueError("suites must be a sequence of suite names")
            raw_list = [s.strip() if isinstance(s, str) else str(s).strip() for s in suites]
            if not raw_list:
                raise ValueError("suites must be non-empty when provided")
            unsupported = [s for s in raw_list if s not in DYNAMIC_SUITES]
            if unsupported:
                raise ValueError(f"Unsupported dynamic suite(s): {', '.join(unsupported)}")
            explicit_suites = list(dict.fromkeys(raw_list))
        target_repo = (repo_url or self.config.warmup_repo_url).strip()
        clean_mode = (mode or "full").strip().lower()
        if clean_mode not in ("full", "auto"):
            raise ValueError("mode must be 'full' or 'auto'")

        # Ensure upstream clone is present and synced with latest refs
        clone_dir = self.git_manager.clone_dir
        try:
            head_remote = self.git_manager.resolve_remote_head(target_repo, self.config.warmup_branch)
        except Exception:
            if not self.git_manager.has_clone():
                raise
            with self.git_manager.clone_lock():
                head_remote = run_git(["rev-parse", "HEAD"], cwd=clone_dir, timeout_s=30.0).stdout.strip().lower()

        cleaned_sha = commit_sha.strip()
        if cleaned_sha and not re.fullmatch(r"[0-9a-fA-F]{7,40}", cleaned_sha):
            raise ValueError("commit_sha must be a 7-40 character hexadecimal SHA")

        if cleaned_sha and len(cleaned_sha) == 40:
            self.git_manager.sync_and_checkout(target_repo, cleaned_sha.lower(), cleaned_sha.lower())
        else:
            self.git_manager.sync_and_checkout(target_repo, head_remote, head_remote)

        with self.git_manager.clone_lock():
            if cleaned_sha:
                res_proc = run_git(
                    ["rev-parse", f"{cleaned_sha}^{{commit}}"],
                    cwd=clone_dir,
                    timeout_s=30.0,
                    check=False,
                )
                if res_proc.returncode != 0:
                    raise ValueError(f"commit_sha {cleaned_sha!r} was not found in upstream repository")
                head_sha = res_proc.stdout.strip().lower()
            else:
                head_sha = head_remote
                if clean_mode == "full":
                    # Walk recent merge commits (or commits) to find one that touches C++ so full Row-6 runs realistically
                    log_proc = run_git(
                        ["log", "--first-parent", "--merges", "-n", "25", "--format=%H", head_remote],
                        cwd=clone_dir,
                        timeout_s=30.0,
                        check=False,
                    )
                    candidates_sha = [ln.strip().lower() for ln in (log_proc.stdout or "").splitlines() if ln.strip()]
                    if not candidates_sha:
                        log_proc2 = run_git(
                            ["log", "-n", "25", "--format=%H", head_remote],
                            cwd=clone_dir,
                            timeout_s=30.0,
                            check=False,
                        )
                        candidates_sha = [ln.strip().lower() for ln in (log_proc2.stdout or "").splitlines() if ln.strip()]
                    for cand in candidates_sha:
                        p_check = run_git(["rev-parse", f"{cand}^1"], cwd=clone_dir, timeout_s=15.0, check=False)
                        if p_check.returncode != 0:
                            continue
                        parent = p_check.stdout.strip().lower()
                        d_proc = run_git(["diff", "--name-only", f"{parent}..{cand}"], cwd=clone_dir, timeout_s=30.0, check=False)
                        files = [_normalize_rel_path(x) for x in (d_proc.stdout or "").splitlines() if _normalize_rel_path(x)]
                        if any(
                            p.startswith("src/")
                            and p.endswith((".cpp", ".h", ".hpp", ".cc", ".c"))
                            and "/test/" not in p
                            for p in files
                        ):
                            head_sha = cand
                            break

            parent_proc = run_git(["rev-parse", f"{head_sha}^1"], cwd=clone_dir, timeout_s=15.0, check=False)
            base_sha = parent_proc.stdout.strip().lower() if parent_proc.returncode == 0 else head_sha

            diff_proc = run_git(["diff", "--name-only", f"{base_sha}..{head_sha}"], cwd=clone_dir, timeout_s=30.0, check=False)
            changed_files = [_normalize_rel_path(x) for x in (diff_proc.stdout or "").splitlines() if _normalize_rel_path(x)]

            has_prod_cpp = any(
                p.startswith("src/")
                and p.endswith((".cpp", ".h", ".hpp", ".cc", ".c"))
                and "/test/" not in p
                for p in changed_files
            )
            candidate_tests: dict[str, list[str]] = {"unit": [], "functional": [], "fuzz": []}
            if self.runner.static_analyzer is not None and base_sha != head_sha:
                try:
                    sa = self.runner.static_analyzer.analyze(clone_dir, base_sha, head_sha)
                    if isinstance(sa.get("has_prod_cpp_changes"), bool):
                        has_prod_cpp = has_prod_cpp or sa["has_prod_cpp_changes"]
                    cands = sa.get("candidate_tests")
                    if isinstance(cands, Mapping):
                        for cat in ("unit", "functional", "fuzz"):
                            candidate_tests[cat] = _normalize_candidate_list(cands.get(cat))
                except Exception as exc:
                    logger.warning("Dry-run static analysis failed (continuing with diff files): %s", exc)

        if explicit_suites is not None:
            enabled_suites = explicit_suites
        else:
            enabled_suites = [
                "ctest_all",
                "unit_stress",
                "functional_all",
                "flake_stress",
                "lint_check",
            ]
            if self.config.bench_sanity_enabled:
                enabled_suites.append("bench_sanity")
            if self.config.fuzz_enabled:
                enabled_suites.append("fuzz_smoke")
            if self.config.valgrind_fuzz_enabled:
                enabled_suites.append("valgrind_fuzz")
            if self.config.fuzz_coverage_enabled:
                enabled_suites.append("fuzz_coverage")
            if self.config.tsan_enabled:
                enabled_suites.append("tsan_verify")
            if self.config.clang_tidy_enabled:
                enabled_suites.append("clang_tidy")
            if self.config.compile_matrix_enabled:
                enabled_suites.extend(("nowallet_compile", "gcc_compile"))
            if self.config.mutation_enabled:
                enabled_suites.append("mutation_test")

        if clean_mode == "full":
            has_prod_cpp = True

        queued = self.submit_job(
            {
                "repo_url": target_repo,
                "base_sha": base_sha,
                "head_sha": head_sha,
                "has_prod_cpp_changes": has_prod_cpp,
                "suites": enabled_suites,
                "changed_files": changed_files,
                "candidate_tests": candidate_tests,
                "priority": "high",
                "dry_run": True,
            }
        )
        return {
            **queued,
            "mode": clean_mode,
            "repo_url": target_repo,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "changed_files_count": len(changed_files),
            "suites": enabled_suites,
            "overall_timeout_s": self.config.overall_timeout_s,
            "functional_timeout_s": self.config.functional_timeout_s,
        }

    def _summarize_completed_job(self, result: Mapping[str, Any]) -> dict[str, Any]:
        timings: dict[str, dict[str, Any]] = {}
        b = result.get("build")
        if isinstance(b, Mapping):
            if b.get("ran"):
                timings["build"] = {
                    "status": "ok" if b.get("ok") else "fail",
                    "elapsed_s": round(float(b.get("elapsed_s", 0.0) or 0.0), 1),
                }
            elif b.get("skipped_no_cpp_changes"):
                timings["build"] = {"status": "skipped", "elapsed_s": 0.0}
        suites_map = result.get("suites")
        if isinstance(suites_map, Mapping):
            for sname, sres in suites_map.items():
                if not isinstance(sres, Mapping) or not sres.get("ran"):
                    continue
                st = "timeout" if sres.get("timed_out") else ("ok" if sres.get("ok") else "fail")
                entry: dict[str, Any] = {
                    "status": st,
                    "elapsed_s": round(float(sres.get("elapsed_s", 0.0) or 0.0), 1),
                }
                if sname == "ctest_all":
                    entry["passed"] = int(sres.get("passed", 0) or 0)
                    entry["total"] = int(sres.get("total", 0) or 0)
                elif sname == "functional_all":
                    entry["passed"] = int(sres.get("passed", 0) or 0)
                    entry["skipped"] = int(sres.get("skipped", 0) or 0)
                    entry["failed"] = int(sres.get("failed", 0) or 0)
                    entry["total"] = int(sres.get("total", 0) or 0)
                    f_scope = str(sres.get("scope") or "").strip()
                    if f_scope:
                        entry["scope"] = f_scope
                elif sname == "mutation_test":
                    entry["killed"] = int(sres.get("killed", 0) or 0)
                    entry["survived"] = int(sres.get("survived", 0) or 0)
                    entry["tested"] = int(sres.get("total_mutants", sres.get("mutants_tested", 0)) or 0)
                    mut_untested = int(sres.get("untested", 0) or 0)
                    if mut_untested > 0:
                        entry["untested"] = mut_untested
                timings[sname] = entry
        if str(result.get("job_type") or "") == "verify_repro":
            repro = result.get("repro_result")
            if isinstance(repro, Mapping):
                timings["verify_repro"] = {
                    "status": str(repro.get("outcome") or "unknown"),
                    "mode": str(repro.get("mode") or ""),
                    "elapsed_s": round(float(repro.get("elapsed_s", 0.0) or 0.0), 1),
                }
        job_tel = result.get("telemetry")
        tel_compact: dict[str, Any] | None = None
        if isinstance(job_tel, Mapping):
            tel_compact = {
                "samples_count": int(job_tel.get("samples_count", 0) or 0),
                "peak_cpu_temp_c": job_tel.get("peak_cpu_temp_c"),
                "avg_cpu_temp_c": job_tel.get("avg_cpu_temp_c"),
                "peak_nvme_temp_c": job_tel.get("peak_nvme_temp_c"),
                "peak_sys_temp_c": job_tel.get("peak_sys_temp_c"),
                "samples_above_85c": int(job_tel.get("samples_above_85c", 0) or 0),
                "max_load_1m": job_tel.get("max_load_1m"),
                "min_mem_avail_mb": job_tel.get("min_mem_avail_mb"),
            }
        summary: dict[str, Any] = {
            "job_id": str(result.get("job_id") or ""),
            "job_type": str(result.get("job_type") or "pr_audit"),
            "dry_run": bool(result.get("dry_run", False)),
            "head_sha": str(result.get("head_sha") or ""),
            "status": str(result.get("status") or ""),
            "all_passed": bool(result.get("all_passed", False)),
            "failure_summary": str(result.get("failure_summary") or ""),
            "elapsed_s": round(float(result.get("elapsed_s", 0.0) or 0.0), 1),
            "overall_timeout_s": self.config.overall_timeout_s,
            "suite_timings": timings,
        }
        if tel_compact is not None:
            summary["telemetry"] = tel_compact
        return summary

    def _notify_infra_error(
        self,
        *,
        category: str,
        summary: str,
        details: str = "",
        dedup_key: str = "",
    ) -> None:
        notifier = self.webhook_notifier
        if notifier is None:
            return
        try:
            notifier.notify_error(
                category=category,
                summary=summary,
                details=details,
                dedup_key=dedup_key,
            )
        except Exception:
            pass

    @staticmethod
    def _condense_oom_guard_text(text: str, max_chars: int = 800) -> str:
        """Keep [OOM-GUARD] diagnostic line(s) first plus final context lines so alerts never clip it."""
        lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
        oom_lines = [ln for ln in lines if "[OOM-GUARD]" in ln]
        if not oom_lines:
            return str(text or "")[:max_chars]
        context_lines = [ln for ln in lines if "[OOM-GUARD]" not in ln][-6:]
        head = "\n".join(oom_lines)
        if not context_lines:
            return head[:max_chars]
        tail_block = "Last output:\n" + "\n".join(context_lines)
        combined = f"{head}\n{tail_block}"
        if len(combined) <= max_chars:
            return combined
        # Keep the full [OOM-GUARD] reason up front and fit as many trailing context lines as possible.
        rem_budget = max_chars - len(head) - len("\nLast output:\n")
        if rem_budget <= 20:
            return head[:max_chars]
        kept: list[str] = []
        used = 0
        for ln in reversed(context_lines):
            need = len(ln) + (1 if kept else 0)
            if used + need > rem_budget:
                break
            kept.append(ln)
            used += need
        if not kept:
            return head[:max_chars]
        kept.reverse()
        return f"{head}\nLast output:\n" + "\n".join(kept)

    @classmethod
    def _extract_oom_guard_detail(cls, result: Mapping[str, Any]) -> str:
        """Return first detailed [OOM-GUARD] diagnostic found in job result, or '' if none."""
        err_val = str(result.get("error") or "")
        if "[OOM-GUARD]" in err_val:
            return cls._condense_oom_guard_text(err_val)
        for section_key in ("build", "fuzz_build"):
            sec = result.get(section_key)
            if isinstance(sec, Mapping):
                tail = str(sec.get("error_tail") or "")
                if "[OOM-GUARD]" in tail:
                    return f"{section_key}: {cls._condense_oom_guard_text(tail)}"
        suites = result.get("suites")
        if isinstance(suites, Mapping):
            for sname, sres in suites.items():
                if not isinstance(sres, Mapping):
                    continue
                for fld in ("failure_tail", "error_tail", "error", "details"):
                    txt = str(sres.get(fld) or "")
                    if "[OOM-GUARD]" in txt:
                        return f"{sname}: {cls._condense_oom_guard_text(txt)}"
                sub_results = sres.get("results")
                if isinstance(sub_results, Sequence) and not isinstance(sub_results, (str, bytes)):
                    for item in sub_results:
                        if not isinstance(item, Mapping):
                            continue
                        for fld in ("failure_tail", "error_tail", "error"):
                            txt = str(item.get(fld) or "")
                            if "[OOM-GUARD]" in txt:
                                label = str(item.get("target") or item.get("suite") or item.get("test") or "item")
                                return f"{sname}[{label}]: {cls._condense_oom_guard_text(txt)}"
        repro = result.get("repro_result")
        if isinstance(repro, Mapping):
            for phase_key in ("head_result", "base_result"):
                phase = repro.get(phase_key)
                if not isinstance(phase, Mapping):
                    continue
                for fld in ("error_tail", "output_tail"):
                    txt = str(phase.get(fld) or "")
                    if "[OOM-GUARD]" in txt:
                        return f"verify_repro.{phase_key}: {cls._condense_oom_guard_text(txt)}"
        summary_val = str(result.get("failure_summary") or "")
        if "[OOM-GUARD]" in summary_val:
            return cls._condense_oom_guard_text(summary_val)
        return ""

    def _notify_job_infra_outcome(
        self,
        job_id: str,
        result: Mapping[str, Any],
        *,
        unhandled_exc: Exception | None = None,
    ) -> None:
        """Fire infra error alerts ONLY for unhandled exceptions, OOM-GUARD kills, or job timeouts."""
        head_short = str(result.get("head_sha") or "")[:12]
        if unhandled_exc is not None:
            self._notify_infra_error(
                category="job_exception",
                summary=f"Unhandled exception in dynamic job {job_id[:8]} ({head_short})",
                details=str(unhandled_exc),
                dedup_key=f"job_exc:{job_id}",
            )
            return

        oom_detail = self._extract_oom_guard_detail(result)
        if oom_detail:
            self._notify_infra_error(
                category="oom_guard",
                summary=f"Dynamic job {job_id[:8]} ({head_short}) triggered OOM-GUARD",
                details=oom_detail,
                dedup_key=f"job_oom:{job_id}",
            )
            return

        if str(result.get("status") or "").strip().lower() == "timed_out":
            self._notify_infra_error(
                category="job_timeout",
                summary=f"Dynamic job {job_id[:8]} ({head_short}) timed out",
                details=str(result.get("failure_summary") or result.get("error") or ""),
                dedup_key=f"job_timeout:{job_id}",
            )

    def _worker_loop(self) -> None:
        while True:
            with self._lock:
                while not self._stop and (
                    self._warming_active
                    or self._clearing_cache
                    or (not self._high_queue and not self._low_queue)
                ):
                    self._cond.wait(timeout=0.5)
                if self._stop:
                    return
                if self._high_queue:
                    job_id, params = self._high_queue.popleft()
                else:
                    job_id, params = self._low_queue.popleft()
                self._active_job_id = job_id
                self._active_job_started = time.monotonic()
                self._active_job_progress = {
                    "job_id": job_id,
                    "head_sha": str(params.get("head_sha") or "")[:12],
                    "dry_run": bool(params.get("dry_run", False)),
                    "current_suite": "preparing_worktree",
                    "current_detail": "",
                    "elapsed_s": 0.0,
                    "overall_timeout_s": self.config.overall_timeout_s,
                    "completed_suites": {},
                }
                self._busy_or_warming = True
                self._state = "busy"
                existing = self._jobs.get(job_id)
                if existing is not None:
                    existing["status"] = "running"

            def _on_progress(
                event: str,
                suite_name: str,
                detail: str,
                meta: dict[str, Any] | None,
                *,
                _job_id: str = job_id,
            ) -> None:
                with self._lock:
                    if self._active_job_progress is None or self._active_job_id != _job_id:
                        return
                    if event == "suite_start":
                        self._active_job_progress["current_suite"] = suite_name
                        self._active_job_progress["current_detail"] = detail
                    elif event == "suite_progress":
                        self._active_job_progress["current_suite"] = suite_name
                        self._active_job_progress["current_detail"] = detail
                    elif event == "suite_done":
                        completed_map = self._active_job_progress.setdefault("completed_suites", {})
                        completed_map[suite_name] = dict(meta) if isinstance(meta, Mapping) else {"detail": detail}
                        if self._active_job_progress.get("current_suite") == suite_name:
                            self._active_job_progress["current_detail"] = detail

            self.idle_fuzzer.pause_and_wait()
            job_kind = params.get("_job_kind", "pr_audit")
            unhandled_exc: Exception | None = None
            try:
                if job_kind == "verify_repro":
                    result = repro_runner.run_repro_verification(
                        job_id=job_id,
                        repo_url=params["repo_url"],
                        base_sha=params["base_sha"],
                        head_sha=params["head_sha"],
                        pr_number=params.get("pr_number"),
                        patch_text=params.get("patch_text", ""),
                        mode=params["mode"],
                        target_file=params.get("target_file", ""),
                        test_case_name=params.get("test_case_name", ""),
                        includes=params.get("includes", ()),
                        test_code=params.get("test_code", ""),
                        fuzz_target=params.get("fuzz_target", ""),
                        input_b64=params.get("input_b64", ""),
                        input_builder=params.get("input_builder", ""),
                        changed_files=params.get("changed_files", ()),
                        timeout_s=params.get("timeout_s", repro_runner.DEFAULT_REPRO_TIMEOUT_S),
                        differential=bool(params.get("differential", False)),
                        harvest_fuzz_seed=bool(params.get("harvest_fuzz_seed", False)),
                        config=self.config,
                        git_manager=self.git_manager,
                    )
                    repro_res_obj = result.get("repro_result")
                    if isinstance(repro_res_obj, Mapping) and bool(repro_res_obj.get("seed_harvested", False)):
                        self.idle_fuzzer.invalidate_discovered_cache()
                    repro_stamp_path = self.config.fuzz_build_dir / ".repro_head_sha"
                    try:
                        repro_stamp_sha = repro_stamp_path.read_text(encoding="utf-8").strip().lower()
                    except OSError:
                        repro_stamp_sha = ""
                    if result.get("rebuilt_fuzz_at_base") or (
                        params.get("mode") == "fuzz_input"
                        and self._fuzz_warmed_sha
                        and repro_stamp_sha != self._fuzz_warmed_sha.lower()
                    ):
                        with self._lock:
                            self._fuzz_warmed_sha = ""
                    result.setdefault("build", {
                        "ran": False,
                        "ok": True,
                        "skipped_no_cpp_changes": False,
                        "sanitizers": self.config.sanitizers,
                        "targets": ["all"],
                        "elapsed_s": 0.0,
                        "ccache_hit_rate": "",
                        "diff_warnings": [],
                        "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
                        "error_tail": "",
                    })
                    result.setdefault("fuzz_build", {
                        "ran": False,
                        "ok": True,
                        "elapsed_s": 0.0,
                        "diff_warnings": [],
                        "error_tail": "",
                    })
                    result.setdefault("suites", _default_suites_payload(self.config))
                elif job_kind == "eval_harness":
                    result = fuzz_deep_runner.run_eval_harness(
                        job_id=job_id,
                        repo_url=params["repo_url"],
                        head_sha=params["head_sha"],
                        mode=params["mode"],
                        target=params["target"],
                        timeout_s=params["timeout_s"],
                        payload_bytes=params["payload_bytes"],
                        seed_blobs=params.get("seed_blobs"),
                        config=self.config,
                        git_manager=self.git_manager,
                    )
                    result.setdefault("build", {
                        "ran": False,
                        "ok": True,
                        "skipped_no_cpp_changes": False,
                        "sanitizers": self.config.sanitizers,
                        "targets": ["all"],
                        "elapsed_s": 0.0,
                        "ccache_hit_rate": "",
                        "diff_warnings": [],
                        "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
                        "error_tail": "",
                    })
                    result.setdefault("fuzz_build", {
                        "ran": False,
                        "ok": True,
                        "elapsed_s": 0.0,
                        "diff_warnings": [],
                        "error_tail": "",
                    })
                    result.setdefault("suites", _default_suites_payload(self.config))
                else:
                    run_params = {k: v for k, v in params.items() if k != "_job_kind"}
                    result = self.runner.run_job(job_id=job_id, progress_cb=_on_progress, **run_params)
            except Exception as exc:
                unhandled_exc = exc
                self.telemetry.stop_activity(phase="job:error", event="error")
                logger.exception("Unhandled error in dynamic job %s: %s", job_id, exc)
                result = {
                    "job_id": job_id,
                    "job_type": job_kind,
                    "priority": params.get("priority", "high"),
                    "status": "failed",
                    "all_passed": False,
                    "failure_summary": str(exc)[:200],
                    "repo_url": params["repo_url"],
                    "base_sha": params.get("base_sha", params.get("head_sha", "")),
                    "head_sha": params["head_sha"],
                    "suites_requested": list(params.get("suites", [])),
                    "patch_applied": False,
                    "elapsed_s": 0.0,
                    "error": str(exc),
                    "build": {
                        "ran": False,
                        "ok": False,
                        "skipped_no_cpp_changes": False,
                        "sanitizers": self.config.sanitizers,
                        "targets": ["all"],
                        "elapsed_s": 0.0,
                        "ccache_hit_rate": "",
                        "diff_warnings": [],
                        "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
                        "error_tail": _tail_utf8(str(exc), MAX_TAIL_BYTES),
                    },
                    "fuzz_build": {
                        "ran": False,
                        "ok": True,
                        "elapsed_s": 0.0,
                        "diff_warnings": [],
                        "error_tail": "",
                    },
                    "suites": _default_suites_payload(self.config),
                }
                if job_kind == "verify_repro":
                    result["repro_result"] = None

            can_resume_idle = False
            with self._lock:
                self._store_job_locked(job_id, result)
                self._last_completed_job = self._summarize_completed_job(result)
                self._active_job_id = ""
                self._active_job_started = 0.0
                self._active_job_progress = None
                if not result.get("all_passed") and result.get("error"):
                    self._last_error = str(result["error"])[:300]
                self._busy_or_warming = (
                    self._warming_active
                    or self._warmup_in_progress
                    or self._clearing_cache
                    or bool(self._high_queue or self._low_queue)
                )
                if not self._busy_or_warming:
                    self._state = (
                        "ready"
                        if (self._warmed_sha or self.runner._has_warm_binaries())
                        else "idle"
                    )
                    can_resume_idle = (
                        self._state == "ready"
                        and bool(self._fuzz_warmed_sha)
                        and bool(self._fuzz_nosan_warmed_sha)
                    )
                elif self._warmup_in_progress and not self._high_queue and not self._active_job_id:
                    self._state = (
                        "ready"
                        if (self._warmed_sha or self.runner._has_warm_binaries())
                        else "warming"
                    )
                self._cond.notify_all()
            self._notify_job_infra_outcome(job_id, result, unhandled_exc=unhandled_exc)
            if can_resume_idle:
                self.idle_fuzzer.resume()
