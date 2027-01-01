"""ThreadSanitizer verification, diff-scoped clang-tidy, and compile-matrix runners."""

from __future__ import annotations

import csv
import hashlib
import json
import logging
import math
import os
import re
import shutil
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.git_sync import _remove_tree, run_git
from bitcoin_audit_worker.proc_utils import (
    DEFAULT_ACTIVE_OOM_WAIT_S,
    DEFAULT_CCACHE_SLOPPINESS,
    DEFAULT_TEST_MAX_FILE_SIZE_MB,
    _effective_ram_limits_mb,
    call_with_supported_kwargs,
    is_host_memory_oom_guarded,
    is_oom_guarded_result,
    read_host_memory_mb,
    scrub_subprocess_env,
    short_job_tmp_dir,
    step_down_build_jobs,
    wait_for_host_memory,
)

logger = logging.getLogger("bitcoin_audit_worker.tsan_matrix")

MAX_TAIL_BYTES = 8_192
MAX_TIDY_DIAGNOSTICS = 50
_CLANG_TIDY_MEM_PER_WORKER_MB = 4608.0
_CLANG_TIDY_HOST_SAFETY_BUFFER_MB = 512.0
_CLANG_TIDY_WORKER_OVERHEAD_MB = 1024.0
_CLANG_TIDY_DEFAULT_BASE_TIMEOUT_S = 120.0
_CLANG_TIDY_MIN_SECONDS_PER_TU = 15.0
_CLANG_TIDY_SECONDS_PER_BATCH = 30.0
_CLANG_TIDY_MAX_SCALED_TIMEOUT_S = 360.0
_CLANG_TIDY_MAX_SEQUENTIAL_TIMEOUT_S = 900.0
_BITCOIN_TIDY_MAX_FILES = 128
_BITCOIN_TIDY_MAX_FILE_BYTES = 1_048_576
_BITCOIN_TIDY_MAX_SO_BYTES = 64 * 1024 * 1024
_BITCOIN_TIDY_BUILD_TIMEOUT_S = 180.0
_BITCOIN_TIDY_PROBE_TIMEOUT_S = 15.0
_BITCOIN_TIDY_MIN_BUILD_REM_S = 30.0
_BITCOIN_TIDY_RESERVED_TIDY_REM_S = 15.0
_BITCOIN_TIDY_STAMP_FILE = ".plugin_stamp"
_BITCOIN_TIDY_SO_NAME = "libbitcoin-tidy.so"
_BITCOIN_TIDY_BUILD_LOCK = threading.Lock()
DEFAULT_LLVM_SYMBOLIZER = "/usr/bin/llvm-symbolizer"

_CTEST_SUMMARY_RE = re.compile(
    r"(\d+)%\s+tests\s+passed,\s+(\d+)\s+tests\s+failed\s+out\s+of\s+(\d+)"
)
_CTEST_FAILED_LINE_RE = re.compile(r"^\s*\d+\s*-\s*([^\s(]+)")
_CTEST_PROGRESS_RE = re.compile(r"^\s*(\d+)/(\d+)\s+Test\s+#\d+:\s+(\S+)")
_FUNC_PROGRESS_RE = re.compile(
    r"^\s*(\d+)/(\d+)\s+-\s+(.+?)\s+(passed|skipped|failed)\b",
    re.IGNORECASE,
)
_DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")
_TIDY_DIAG_RE = re.compile(
    r"^(.*?):(\d+):(\d+):\s*(?:warning|error):\s*(.*?)\s*(?:\[([^\]]+)\])?\s*$"
)
_SAFE_FUNC_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.py$")
_CONCURRENCY_FUNC_PREFIXES = (
    "p2p_",
    "mempool_",
    "rpc_",
    "wallet_",
    "mining_",
    "rest_",
    "interface_http",
    "feature_reindex",
    "feature_block",
    "feature_init",
    "feature_shutdown",
    "feature_proxy",
    "feature_notifications",
)
_TSAN_EXCLUDED_FUNC_SUBSTRINGS = (
    "_ipc",
    "_zmq",
    "feature_dbcrash",
    "feature_txindex_compatibility",
    "migration",
    "backwards_compatibility",
)
_CPP_ALL_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh")
_CPP_TU_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c")
_CPP_HDR_EXTENSIONS = (".h", ".hpp", ".hh")


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _tail_utf8(text: str, max_bytes: int = MAX_TAIL_BYTES) -> str:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner._tail_utf8(text, max_bytes)


def _query_ccache_hit_rate(env: Mapping[str, str], cwd: Path) -> str:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner._query_ccache_hit_rate(env, cwd)


def _exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    on_line: Callable[[str], None] | None = None,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner._invoke_call_subprocess(
        cmd,
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
        on_line=on_line,
        max_file_size_mb=max_file_size_mb,
    )


def _invoke_exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    on_line: Callable[[str], None] | None = None,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    return call_with_supported_kwargs(
        _exec_subproc,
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


def _find_llvm_symbolizer() -> str:
    if Path(DEFAULT_LLVM_SYMBOLIZER).exists():
        return DEFAULT_LLVM_SYMBOLIZER
    which_sym = shutil.which("llvm-symbolizer")
    if which_sym:
        return which_sym
    return os.environ.get("LLVM_SYMBOLIZER_PATH", "")


def _base_ccache_env(config: Any) -> dict[str, str]:
    env = scrub_subprocess_env()
    env["CCACHE_DIR"] = str(config.ccache_dir)
    env["CCACHE_MAXSIZE"] = f"{config.ccache_max_gb}G"
    env["CCACHE_COMPILERCHECK"] = "content"
    env["CCACHE_SLOPPINESS"] = DEFAULT_CCACHE_SLOPPINESS
    return env


def build_tsan_cmake_configure_cmd(
    worktree_dir: Path,
    tsan_build_dir: Path,
    config: Any,
) -> list[str]:
    """Build CMake configure command for ThreadSanitizer with pre-built instrumented libc++."""
    libcxx_dir = str(config.tsan_libcxx_dir).replace("\\", "/")
    cxx_flags = (
        f"-fsanitize=thread -nostdinc++ -nostdlib++ "
        f"-isystem {libcxx_dir}/include/c++/v1 "
        f"-L{libcxx_dir}/lib -Wl,-rpath,{libcxx_dir}/lib "
        f"-lc++ -lc++abi -lpthread -Wno-unused-command-line-argument"
    )
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(tsan_build_dir),
        "-G",
        "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        f"-DCMAKE_CXX_FLAGS={cxx_flags}",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        # Keep full -g (never -g1/-gline-tables-only) so TSan suppression rules
        # match qualified ClassName::MethodName frames on inlined methods.
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DSANITIZERS=thread",
        "-DBUILD_GUI=OFF",
        "-DENABLE_WALLET=ON",
        "-DENABLE_IPC=OFF",
        "-DWITH_ZMQ=OFF",
        "-DBUILD_TESTS=ON",
        "-DBUILD_KERNEL_LIB=ON",
        "-DBUILD_KERNEL_TEST=ON",
        "-DAPPEND_CPPFLAGS=-DARENA_DEBUG -DDEBUG_LOCKCONTENTION -D_LIBCPP_REMOVE_TRANSITIVE_INCLUDES",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link=1",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def build_tsan_env(worktree_dir: Path, config: Any) -> dict[str, str]:
    """Build runtime environment with TSAN_OPTIONS, TSAN_SYMBOLIZER_PATH, and ccache."""
    env = _base_ccache_env(config)
    suppressions_path = worktree_dir / "test" / "sanitizer_suppressions" / "tsan"
    env["TSAN_OPTIONS"] = (
        f"suppressions={suppressions_path}:"
        "halt_on_error=1:"
        "second_deadlock_stack=1:"
        "enable_adaptive_delay=1"
    )
    symbolizer = _find_llvm_symbolizer()
    if symbolizer:
        env["TSAN_SYMBOLIZER_PATH"] = symbolizer
    return env


def _collect_concurrency_functional_scripts(
    worktree_dir: Path,
    tsan_build_dir: Path,
    changed_files: Sequence[str],
    candidate_tests: Mapping[str, Any] | None,
) -> list[str]:
    from bitcoin_audit_worker import dynamic_runner

    allowed_scripts: set[str] = set()
    tsan_runner = tsan_build_dir / "test" / "functional" / "test_runner.py"
    wt_runner = worktree_dir / "test" / "functional" / "test_runner.py"
    runner_ast = tsan_runner if tsan_runner.exists() else wt_runner
    if runner_ast.exists():
        try:
            base_s, ext_s = dynamic_runner.parse_test_runner_scripts(runner_ast)
            allowed_scripts = set(base_s) | set(ext_s)
        except Exception:
            allowed_scripts = set()

    candidates: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        short = _normalize_rel_path(name)
        if short.startswith("test/functional/"):
            short = short[len("test/functional/"):]
        if not _SAFE_FUNC_SCRIPT_RE.fullmatch(short) or ".." in short:
            return
        low_short = short.lower()
        if any(bad in low_short for bad in _TSAN_EXCLUDED_FUNC_SUBSTRINGS):
            return
        if not short.startswith(_CONCURRENCY_FUNC_PREFIXES):
            return
        if allowed_scripts and short not in allowed_scripts:
            return
        if short not in seen:
            seen.add(short)
            candidates.append(short)

    for rel in changed_files:
        norm = _normalize_rel_path(rel)
        if norm.startswith("test/functional/"):
            _add(norm)

    if isinstance(candidate_tests, Mapping):
        for item in dynamic_runner._normalize_candidate_list(candidate_tests.get("functional")):
            _add(item)

    return candidates


def _pr_touches_secp256k1(changed_files: Sequence[str]) -> bool:
    return any(_normalize_rel_path(rel).startswith("src/secp256k1/") for rel in changed_files)


def run_tsan_verify(
    worktree_dir: Path,
    changed_files: Sequence[str],
    candidate_tests: Mapping[str, Any] | None,
    config: Any,
    *,
    job_id: str,
    deadline: float,
    job_tag: str = "",
    progress_cb: Callable[[str], None] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Configure/build /data/build-tsan and run 100% ctest + concurrency functional tests."""
    from bitcoin_audit_worker import dynamic_runner

    started = time.monotonic()
    tag = job_tag or job_id[:8]
    tsan_build_dir = Path(config.tsan_build_dir)
    tsan_build_dir.mkdir(parents=True, exist_ok=True)
    Path(config.ccache_dir).mkdir(parents=True, exist_ok=True)
    env = build_tsan_env(worktree_dir, config)
    tsan_ctest_jobs = max(1, int(getattr(config, "tsan_ctest_jobs", 2)))
    tsan_func_jobs = max(1, int(getattr(config, "tsan_functional_jobs", 1)))
    tsan_timeout_factor = max(4, int(getattr(config, "functional_timeout_factor", 2)) * 2)

    def _emit_progress(detail: str) -> None:
        if progress_cb is not None:
            try:
                progress_cb(detail)
            except Exception:
                pass

    def _fail_build(
        elapsed_build: float,
        tail: str,
        timed_out: bool,
        oom_guarded: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        return (
            {
                "ran": True,
                "ok": False,
                "timed_out": timed_out,
                "oom_guarded": oom_guarded or ("[OOM-GUARD]" in tail),
                "elapsed_s": round(time.monotonic() - started, 3),
                "build_ok": False,
                "build_elapsed_s": elapsed_build,
                "ctest_total": 0,
                "ctest_passed": 0,
                "ctest_failed": 0,
                "functional_total": 0,
                "functional_passed": 0,
                "functional_failed": 0,
                "failed_tests": [],
                "failure_tail": _tail_utf8(tail, MAX_TAIL_BYTES),
            },
            timed_out,
        )

    rem = deadline - time.monotonic()
    if rem <= 0:
        return _fail_build(0.0, "overall timeout exceeded before TSan configure", True)

    build_started = time.monotonic()
    _emit_progress(f"building /data/build-tsan (compile={config.build_jobs}, link=1)")
    logger.info(
        "[job %s] tsan_verify: configuring & building /data/build-tsan (compile=%d, link=1)...",
        tag,
        int(config.build_jobs),
    )
    cfg_cmd = build_tsan_cmake_configure_cmd(worktree_dir, tsan_build_dir, config)
    rc, cfg_out, timed_out, _ = _exec_subproc(
        cfg_cmd,
        cwd=worktree_dir,
        env=env,
        timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem)),
        low_priority=True,
    )
    if timed_out or rc != 0:
        return _fail_build(
            round(time.monotonic() - build_started, 3),
            cfg_out or "TSan cmake configure failed",
            timed_out,
            oom_guarded=is_oom_guarded_result(rc, cfg_out, timed_out=timed_out),
        )

    rem = deadline - time.monotonic()
    if rem <= 0:
        return _fail_build(
            round(time.monotonic() - build_started, 3),
            "overall timeout exceeded before TSan build",
            True,
        )

    build_jobs = max(1, int(config.build_jobs))
    retry_jobs = step_down_build_jobs(build_jobs)
    rc, build_out, timed_out, _ = _exec_subproc(
        [
            "cmake",
            "--build",
            str(tsan_build_dir),
            "-j",
            str(build_jobs),
        ],
        cwd=worktree_dir,
        env=env,
        timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem)),
        low_priority=True,
    )
    is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
    if (
        is_oom
        and (retry_jobs < build_jobs or is_host_memory_oom_guarded(rc, build_out, timed_out=timed_out))
        and (deadline - time.monotonic()) > 15.0
    ):
        logger.warning(
            "[job %s] tsan_verify build hit OOM-GUARD at -j %d; retrying once with -j %d...",
            tag,
            build_jobs,
            retry_jobs,
        )
        min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
        mem_ok, _mem_reason = wait_for_host_memory(
            min_free_gb,
            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
            suite_name=f"tsan build (-j {retry_jobs} retry)",
        )
        rem_retry = deadline - time.monotonic()
        if mem_ok and rem_retry > 5.0:
            rc, build_out, timed_out, _ = _exec_subproc(
                [
                    "cmake",
                    "--build",
                    str(tsan_build_dir),
                    "-j",
                    str(retry_jobs),
                ],
                cwd=worktree_dir,
                env=env,
                timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem_retry)),
                low_priority=True,
            )
            is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
    build_elapsed_s = round(time.monotonic() - build_started, 3)
    if timed_out or rc != 0:
        return _fail_build(
            build_elapsed_s,
            build_out or "TSan cmake build failed",
            timed_out,
            oom_guarded=is_oom,
        )

    # 1. Run 100% ctest under TSan (bounded concurrency & low priority)
    rem = deadline - time.monotonic()
    if rem <= 0:
        return (
            {
                "ran": True,
                "ok": False,
                "timed_out": True,
                "oom_guarded": False,
                "elapsed_s": round(time.monotonic() - started, 3),
                "build_ok": True,
                "build_elapsed_s": build_elapsed_s,
                "ctest_total": 0,
                "ctest_passed": 0,
                "ctest_failed": 0,
                "functional_total": 0,
                "functional_passed": 0,
                "functional_failed": 0,
                "failed_tests": [],
                "failure_tail": "overall timeout exceeded before TSan ctest",
            },
            True,
        )

    exclude_secp = not _pr_touches_secp256k1(changed_files)

    def _build_tsan_ctest_cmd(jobs_n: int) -> list[str]:
        cmd = [
            "ctest",
            "--test-dir",
            str(tsan_build_dir),
            "--output-on-failure",
            "--no-tests=error",
            f"-j{jobs_n}",
        ]
        if exclude_secp:
            cmd.extend(["-E", r"^secp256k1\."])
        return cmd

    _emit_progress(f"ctest starting (jobs={tsan_ctest_jobs})")
    logger.info(
        "[job %s] tsan_verify: ctest starting (build=%.1fs, jobs=%d%s)...",
        tag,
        build_elapsed_s,
        tsan_ctest_jobs,
        ", excluding secp256k1.*" if exclude_secp else "",
    )
    ctest_started = time.monotonic()
    ctest_last_log = ctest_started
    ctest_stream_stats: dict[str, int] = {"total": 0, "passed": 0, "failed": 0}
    ctest_stream_failed_tests: list[str] = []

    def _reset_tsan_ctest_stream() -> None:
        ctest_stream_stats["total"] = 0
        ctest_stream_stats["passed"] = 0
        ctest_stream_stats["failed"] = 0
        ctest_stream_failed_tests.clear()

    def _on_ctest_line(raw_line: str) -> None:
        nonlocal ctest_last_log
        m_prog = _CTEST_PROGRESS_RE.match(raw_line)
        if not m_prog:
            return
        cur, tot, name = int(m_prog.group(1)), int(m_prog.group(2)), m_prog.group(3)
        now = time.monotonic()
        ctest_stream_stats["total"] = max(ctest_stream_stats["total"], tot)
        is_pass = " Passed " in raw_line
        is_fail = (not is_pass) and (
            "***Failed" in raw_line
            or "***Exception" in raw_line
            or "***Timeout" in raw_line
            or "***Not Run" in raw_line
        )
        if is_pass:
            ctest_stream_stats["passed"] += 1
        elif is_fail:
            ctest_stream_stats["failed"] += 1
            if name and name not in ctest_stream_failed_tests:
                ctest_stream_failed_tests.append(name)
        if is_fail or cur == tot or cur % 10 == 0 or (now - ctest_last_log) >= 30.0:
            ctest_last_log = now
            detail = f"ctest {cur}/{tot} ({name})"
            logger.info("[job %s] tsan_verify: %s (%.0fs)", tag, detail, now - ctest_started)
            _emit_progress(detail)

    def _parse_tsan_ctest(attempt_out: str, *, incomplete: bool) -> tuple[int, int, int, list[str]]:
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
            stream_done = ctest_stream_stats["passed"] + ctest_stream_stats["failed"]
            parsed_done = parsed_passed + parsed_failed
            if ctest_stream_stats["total"] > 0 and (
                stream_done >= parsed_done or ctest_stream_stats["failed"] > parsed_failed
            ):
                a_total = ctest_stream_stats["total"]
                a_passed = ctest_stream_stats["passed"]
                a_failed = ctest_stream_stats["failed"]
                for nm in ctest_stream_failed_tests:
                    if nm not in a_failed_tests:
                        a_failed_tests.append(nm)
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

    tsan_ctest_tmp_dir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "tc")
    ctest_env = dict(env)
    ctest_env["TMPDIR"] = str(tsan_ctest_tmp_dir)
    try:
        tsan_ctest_tmp_dir.mkdir(parents=True, exist_ok=True)
        c_rc, c_out, c_to, _ = _invoke_exec_subproc(
            _build_tsan_ctest_cmd(tsan_ctest_jobs),
            cwd=worktree_dir,
            env=ctest_env,
            timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem)),
            low_priority=True,
            on_line=_on_ctest_line,
            max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
        )
        ctest_oom = is_oom_guarded_result(c_rc, c_out, timed_out=c_to)
        ctest_total, ctest_passed, ctest_failed, failed_tests = _parse_tsan_ctest(
            c_out,
            incomplete=(c_to or c_rc != 0),
        )

        ctest_retry_jobs = max(1, tsan_ctest_jobs // 2)
        if (
            ctest_oom
            and ctest_failed == 0
            and ctest_stream_stats["failed"] == 0
            and not failed_tests
            and (ctest_retry_jobs < tsan_ctest_jobs or is_host_memory_oom_guarded(c_rc, c_out, timed_out=c_to))
            and (deadline - time.monotonic()) > 15.0
        ):
            logger.warning(
                "[job %s] tsan_verify ctest hit OOM-GUARD at -j%d (0 test failures); retrying once with -j%d...",
                tag,
                tsan_ctest_jobs,
                ctest_retry_jobs,
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                suite_name=f"tsan ctest (-j{ctest_retry_jobs} retry)",
            )
            rem_ctest_retry = deadline - time.monotonic()
            if mem_ok and rem_ctest_retry > 5.0:
                _reset_tsan_ctest_stream()
                c_rc, c_out, c_to, _ = _invoke_exec_subproc(
                    _build_tsan_ctest_cmd(ctest_retry_jobs),
                    cwd=worktree_dir,
                    env=ctest_env,
                    timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem_ctest_retry)),
                    low_priority=True,
                    on_line=_on_ctest_line,
                    max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                )
                ctest_oom = is_oom_guarded_result(c_rc, c_out, timed_out=c_to)
                ctest_total, ctest_passed, ctest_failed, failed_tests = _parse_tsan_ctest(
                    c_out,
                    incomplete=(c_to or c_rc != 0),
                )
    finally:
        _remove_tree(tsan_ctest_tmp_dir)

    ctest_ok = (not c_to) and (not ctest_oom) and (c_rc == 0) and (ctest_total > 0) and (ctest_failed == 0)

    # 2. Run concurrency functional tests via <tsan_build_dir>/test/functional/test_runner.py
    conc_scripts = _collect_concurrency_functional_scripts(
        worktree_dir,
        tsan_build_dir,
        changed_files,
        candidate_tests,
    )
    func_total = 0
    func_passed = 0
    func_failed = 0
    func_ok = True
    func_to = False
    func_oom = False
    func_out = ""

    if conc_scripts and not c_to and not ctest_oom:
        rem = deadline - time.monotonic()
        if rem <= 0:
            func_to = True
            func_ok = False
            func_out = "overall timeout exceeded before TSan functional tests"
        else:
            tmp_job_dir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "tf")
            csv_path = tmp_job_dir / "tsan_func_results.csv"
            tsan_runner = tsan_build_dir / "test" / "functional" / "test_runner.py"
            func_cmd = [
                sys.executable,
                str(tsan_runner),
                f"--jobs={tsan_func_jobs}",
                f"--timeout-factor={tsan_timeout_factor}",
                f"--tmpdirprefix={tmp_job_dir}",
                "--combinedlogslen=25",
                f"--resultsfile={csv_path}",
                *conc_scripts,
            ]
            func_env = dict(env)
            func_env["PYTHONUNBUFFERED"] = "1"
            func_env["TMPDIR"] = str(tmp_job_dir)
            _emit_progress(f"functional starting ({len(conc_scripts)} scripts, jobs={tsan_func_jobs})")
            logger.info(
                "[job %s] tsan_verify: functional starting (%d script(s), jobs=%d, timeout_factor=%d)...",
                tag,
                len(conc_scripts),
                tsan_func_jobs,
                tsan_timeout_factor,
            )
            func_started = time.monotonic()
            func_stream_stats: dict[str, int] = {"total": 0, "passed": 0, "skipped": 0, "failed": 0}
            func_stream_failed_tests: list[str] = []
            func_stream_completed: dict[str, str] = {}

            def _reset_func_stream() -> None:
                func_stream_stats["total"] = 0
                func_stream_stats["passed"] = 0
                func_stream_stats["skipped"] = 0
                func_stream_stats["failed"] = 0
                func_stream_failed_tests.clear()
                func_stream_completed.clear()

            def _on_func_line(raw_line: str) -> None:
                m_f = _FUNC_PROGRESS_RE.match(raw_line)
                if not m_f:
                    return
                cur, tot, name, st = int(m_f.group(1)), int(m_f.group(2)), m_f.group(3).strip(), m_f.group(4).lower()
                func_stream_stats["total"] = max(func_stream_stats["total"], tot)
                if st == "passed":
                    func_stream_stats["passed"] += 1
                    if name and func_stream_completed.get(name) != "failed":
                        func_stream_completed[name] = "passed"
                elif st == "skipped":
                    func_stream_stats["skipped"] += 1
                    if name and func_stream_completed.get(name) != "failed":
                        func_stream_completed[name] = "skipped"
                else:
                    func_stream_stats["failed"] += 1
                    if name:
                        func_stream_completed[name] = "failed"
                        if name not in func_stream_failed_tests:
                            func_stream_failed_tests.append(name)
                detail = f"func {cur}/{tot} ({name} {st})"
                logger.info(
                    "[job %s] tsan_verify: %s (%.0fs)",
                    tag,
                    detail,
                    time.monotonic() - func_started,
                )
                _emit_progress(detail)

            def _parse_tsan_func_attempt(
                attempt_csv: Path,
                attempt_out: str,
            ) -> tuple[int, int, int, int, list[str], dict[str, str]]:
                a_passed = 0
                a_skipped = 0
                a_failed = 0
                a_failed_names: list[str] = []
                a_completed: dict[str, str] = {}
                if attempt_csv.exists():
                    with attempt_csv.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                        reader = csv.reader(fh)
                        for row in reader:
                            if not row:
                                continue
                            tname = row[0].strip()
                            if not tname or tname.lower() == "test" or tname == "ALL":
                                continue
                            st = (row[1].strip() if len(row) > 1 else "").lower()
                            if st == "passed":
                                a_passed += 1
                                if a_completed.get(tname) != "failed":
                                    a_completed[tname] = "passed"
                            elif st == "skipped":
                                a_skipped += 1
                                if a_completed.get(tname) != "failed":
                                    a_completed[tname] = "skipped"
                            else:
                                a_failed += 1
                                a_failed_names.append(tname)
                                a_completed[tname] = "failed"
                a_total = a_passed + a_skipped + a_failed
                if a_total == 0:
                    out_passed = 0
                    out_skipped = 0
                    out_failed = 0
                    out_failed_names: list[str] = []
                    out_completed: dict[str, str] = {}
                    reported_total = 0
                    for raw_ln in (attempt_out or "").splitlines():
                        m_ln = _FUNC_PROGRESS_RE.match(raw_ln)
                        if not m_ln:
                            continue
                        reported_total = max(reported_total, int(m_ln.group(2)))
                        tname = m_ln.group(3).strip()
                        st = m_ln.group(4).lower()
                        if st == "passed":
                            out_passed += 1
                            if tname and out_completed.get(tname) != "failed":
                                out_completed[tname] = "passed"
                        elif st == "skipped":
                            out_skipped += 1
                            if tname and out_completed.get(tname) != "failed":
                                out_completed[tname] = "skipped"
                        else:
                            out_failed += 1
                            if tname:
                                out_failed_names.append(tname)
                                out_completed[tname] = "failed"
                    stream_done = (
                        func_stream_stats["passed"]
                        + func_stream_stats["skipped"]
                        + func_stream_stats["failed"]
                    )
                    out_done = out_passed + out_skipped + out_failed
                    if stream_done > out_done or func_stream_stats["failed"] > out_failed:
                        a_passed = func_stream_stats["passed"]
                        a_skipped = func_stream_stats["skipped"]
                        a_failed = func_stream_stats["failed"]
                        a_failed_names = list(func_stream_failed_tests)
                        a_completed = dict(func_stream_completed)
                        a_total = max(func_stream_stats["total"], stream_done)
                    else:
                        a_passed = out_passed
                        a_skipped = out_skipped
                        a_failed = out_failed
                        a_failed_names = out_failed_names
                        a_completed = out_completed
                        a_total = max(reported_total, out_done)
                return a_total, a_passed, a_skipped, a_failed, a_failed_names, a_completed

            try:
                tmp_job_dir.mkdir(parents=True, exist_ok=True)
                f_rc, func_out, func_to, _ = _invoke_exec_subproc(
                    func_cmd,
                    cwd=worktree_dir,
                    env=func_env,
                    timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem)),
                    low_priority=True,
                    on_line=_on_func_line,
                    max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                )
                func_oom = is_oom_guarded_result(f_rc, func_out, timed_out=func_to)
                (
                    func_total,
                    func_passed,
                    func_skipped,
                    func_failed,
                    func_failed_names,
                    completed_map,
                ) = _parse_tsan_func_attempt(csv_path, func_out)

                func_retry_jobs = max(1, tsan_func_jobs // 2)
                retry_ran_zero = False
                if (
                    func_oom
                    and func_failed == 0
                    and func_stream_stats["failed"] == 0
                    and (func_retry_jobs < tsan_func_jobs or is_host_memory_oom_guarded(f_rc, func_out, timed_out=func_to))
                    and (deadline - time.monotonic()) > 15.0
                ):
                    prev_total = func_total
                    carry_passed = 0
                    carry_skipped = 0
                    retry_scripts = list(conc_scripts)
                    wt_runner = worktree_dir / "test" / "functional" / "test_runner.py"
                    runner_for_ast = tsan_runner if tsan_runner.exists() else wt_runner
                    multi_variants = dynamic_runner._parse_multi_variant_scripts(runner_for_ast)
                    if multi_variants is not None:
                        for s_name in conc_scripts:
                            if any(k.startswith(f"{s_name} ") for k in completed_map):
                                multi_variants.add(s_name)
                        already_done = {
                            s_name
                            for s_name in conc_scripts
                            if s_name not in multi_variants
                            and completed_map.get(s_name) in ("passed", "skipped")
                        }
                        remaining_scripts = [s_name for s_name in conc_scripts if s_name not in already_done]
                        if remaining_scripts:
                            retry_scripts = remaining_scripts
                            carry_passed = sum(
                                1
                                for s_name in conc_scripts
                                if s_name in already_done and completed_map.get(s_name) == "passed"
                            )
                            carry_skipped = sum(
                                1
                                for s_name in conc_scripts
                                if s_name in already_done and completed_map.get(s_name) == "skipped"
                            )

                    logger.warning(
                        "[job %s] tsan_verify functional hit OOM-GUARD at jobs=%d (0 test failures); "
                        "retrying once with jobs=%d (%d/%d remaining script(s))...",
                        tag,
                        tsan_func_jobs,
                        func_retry_jobs,
                        len(retry_scripts),
                        len(conc_scripts),
                    )
                    min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
                    mem_ok, _mem_reason = wait_for_host_memory(
                        min_free_gb,
                        max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                        suite_name=f"tsan functional (jobs={func_retry_jobs} retry)",
                    )
                    rem_func_retry = deadline - time.monotonic()
                    if mem_ok and rem_func_retry > 5.0:
                        retry_tmp_dir = tmp_job_dir / "r"
                        retry_tmp_dir.mkdir(parents=True, exist_ok=True)
                        retry_csv_path = retry_tmp_dir / "tsan_func_results.csv"
                        retry_func_env = dict(func_env)
                        retry_func_env["TMPDIR"] = str(retry_tmp_dir)
                        retry_func_cmd = [
                            sys.executable,
                            str(tsan_runner),
                            f"--jobs={func_retry_jobs}",
                            f"--timeout-factor={tsan_timeout_factor}",
                            f"--tmpdirprefix={retry_tmp_dir}",
                            "--combinedlogslen=25",
                            f"--resultsfile={retry_csv_path}",
                            *retry_scripts,
                        ]
                        _reset_func_stream()
                        f_rc, func_out, func_to, _ = _invoke_exec_subproc(
                            retry_func_cmd,
                            cwd=worktree_dir,
                            env=retry_func_env,
                            timeout_s=min(float(config.tsan_timeout_s), max(1.0, rem_func_retry)),
                            low_priority=True,
                            on_line=_on_func_line,
                            max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                        )
                        func_oom = is_oom_guarded_result(f_rc, func_out, timed_out=func_to)
                        (
                            r_total,
                            r_passed,
                            r_skipped,
                            r_failed,
                            r_failed_names,
                            _r_completed,
                        ) = _parse_tsan_func_attempt(retry_csv_path, func_out)
                        retry_ran_zero = r_total == 0
                        func_passed = carry_passed + r_passed
                        func_skipped = carry_skipped + r_skipped
                        func_failed = r_failed
                        func_failed_names = list(r_failed_names)
                        carried_total = carry_passed + carry_skipped
                        preserve_prev = (
                            prev_total
                            if (carried_total > 0 and (func_to or f_rc != 0 or r_total == 0))
                            else 0
                        )
                        func_total = max(
                            carried_total + r_total,
                            func_passed + func_skipped + func_failed,
                            preserve_prev,
                        )

                failed_tests.extend(func_failed_names)
                func_ok = (
                    (not func_to)
                    and (not func_oom)
                    and (not retry_ran_zero)
                    and (f_rc == 0)
                    and (func_failed == 0)
                )
            finally:
                _remove_tree(tmp_job_dir)

    any_timeout = c_to or func_to
    any_oom = ctest_oom or func_oom
    all_ok = ctest_ok and func_ok and (not any_timeout) and (not any_oom)
    failure_tail = ""
    if not all_ok:
        tails = []
        if not ctest_ok:
            tails.append(c_out)
        if not func_ok and func_out:
            tails.append(func_out)
        failure_tail = _tail_utf8("\n".join(tails), MAX_TAIL_BYTES)

    return (
        {
            "ran": True,
            "ok": all_ok,
            "timed_out": any_timeout,
            "oom_guarded": any_oom,
            "elapsed_s": round(time.monotonic() - started, 3),
            "build_ok": True,
            "build_elapsed_s": build_elapsed_s,
            "ctest_total": ctest_total,
            "ctest_passed": ctest_passed,
            "ctest_failed": ctest_failed,
            "functional_total": func_total,
            "functional_passed": func_passed,
            "functional_failed": func_failed,
            "failed_tests": failed_tests,
            "failure_tail": failure_tail,
        },
        any_timeout,
    )


def _compute_clang_tidy_workers(config: Any, tu_count: int) -> int:
    """Select bounded parallel clang-tidy worker count respecting CPU jobs and available host RAM."""
    cpu_cap = min(4, max(1, int(getattr(config, "build_jobs", 1))), max(1, int(tu_count)))
    if cpu_cap <= 1:
        return 1

    max_ram_gb = max(0.0, float(getattr(config, "max_worker_ram_gb", 0.0) or 0.0))
    min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))

    mem = read_host_memory_mb()
    if mem is not None:
        mem_total_mb, mem_avail_mb = mem
        eff_max_mb, eff_min_free_mb = _effective_ram_limits_mb(max_ram_gb, min_free_gb, mem_total_mb)
        host_headroom_mb = max(0.0, mem_avail_mb - eff_min_free_mb - _CLANG_TIDY_HOST_SAFETY_BUFFER_MB)
        if eff_max_mb > 0.0:
            budget_mb = min(host_headroom_mb, max(0.0, eff_max_mb - _CLANG_TIDY_WORKER_OVERHEAD_MB))
        else:
            budget_mb = host_headroom_mb
    elif max_ram_gb > 0.0:
        budget_mb = max(0.0, max_ram_gb * 1024.0 - _CLANG_TIDY_WORKER_OVERHEAD_MB)
    else:
        return cpu_cap

    ram_cap = max(1, int(budget_mb // _CLANG_TIDY_MEM_PER_WORKER_MB))
    return max(1, min(cpu_cap, ram_cap))


def _is_clang_tidy_oom_killed(rc: int, output: str) -> bool:
    """Return True if a clang-tidy subprocess was terminated by OOM-GUARD or an OS signal."""
    if "[OOM-GUARD]" in output:
        return True
    return rc < 0 or rc == 137


def _default_clang_tidy_result() -> dict[str, Any]:
    return {
        "ran": False,
        "ok": True,
        "timed_out": False,
        "oom_guarded": False,
        "elapsed_s": 0.0,
        "files_checked": 0,
        "warning_count": 0,
        "diagnostics": [],
        "bitcoin_tidy_plugin": False,
        "error": "",
    }


def _is_clang_tidy_plugin_load_error(output: str) -> bool:
    """Return True if clang-tidy failed to dlopen/load a --load= plugin at runtime."""
    low = (output or "").lower()
    return "-load request ignored" in low or "unable to load plugin" in low


def _sha256_file(path: Path, *, max_bytes: int = _BITCOIN_TIDY_MAX_SO_BYTES) -> str | None:
    """Compute SHA-256 of a regular non-symlink file up to ``max_bytes``."""
    if path.is_symlink() or not path.is_file():
        return None
    hasher = hashlib.sha256()
    total = 0
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None
                hasher.update(chunk)
    except OSError:
        return None
    return hasher.hexdigest() if total > 0 else None


def _hash_bitcoin_tidy_tree(
    plugin_src_resolved: Path,
    llvm_cmakedir: str,
    tidy_version: str,
) -> str | None:
    """Compute a deterministic SHA-256 stamp over contrib/devtools/bitcoin-tidy and toolchain metadata."""
    hasher = hashlib.sha256()
    hasher.update(b"bitcoin-tidy-v1\x00")
    hasher.update(llvm_cmakedir.encode("utf-8", errors="replace") + b"\x00")
    hasher.update(tidy_version.encode("utf-8", errors="replace") + b"\x00")

    walk_errors: list[OSError] = []

    def _on_walk_error(exc: OSError) -> None:
        walk_errors.append(exc)

    file_count = 0
    for cur_dir, dirnames, filenames in os.walk(
        plugin_src_resolved,
        followlinks=False,
        onerror=_on_walk_error,
    ):
        if walk_errors:
            break
        cur_path = Path(cur_dir)
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            dpath = cur_path / dname
            if dpath.is_symlink():
                logger.warning("bitcoin-tidy contains symlink directory %r; skipping plugin build.", dname)
                return None
        for fname in filenames:
            fpath = cur_path / fname
            if fpath.is_symlink():
                logger.warning("bitcoin-tidy contains symlink file %r; skipping plugin build.", fname)
                return None
            if not fpath.is_file():
                logger.warning("bitcoin-tidy contains non-regular entry %r; skipping plugin build.", fname)
                return None
            try:
                resolved_file = fpath.resolve()
            except OSError as exc:
                logger.warning(
                    "bitcoin-tidy failed to resolve source file (%s); skipping plugin build.",
                    exc.strerror or type(exc).__name__,
                )
                return None
            if not resolved_file.is_relative_to(plugin_src_resolved):
                logger.warning("bitcoin-tidy source file %r escapes plugin directory; skipping.", fname)
                return None
            file_count += 1
            if file_count > _BITCOIN_TIDY_MAX_FILES:
                logger.warning(
                    "bitcoin-tidy exceeds %d source files; skipping plugin build.",
                    _BITCOIN_TIDY_MAX_FILES,
                )
                return None
            try:
                with fpath.open("rb") as fh:
                    data = fh.read(_BITCOIN_TIDY_MAX_FILE_BYTES + 1)
            except OSError as exc:
                logger.warning(
                    "bitcoin-tidy failed to read source file (%s); skipping plugin build.",
                    exc.strerror or type(exc).__name__,
                )
                return None
            if len(data) > _BITCOIN_TIDY_MAX_FILE_BYTES:
                logger.warning(
                    "bitcoin-tidy source file %r exceeds %d bytes; skipping plugin build.",
                    fname,
                    _BITCOIN_TIDY_MAX_FILE_BYTES,
                )
                return None
            rel_posix = resolved_file.relative_to(plugin_src_resolved).as_posix()
            hasher.update(rel_posix.encode("utf-8", errors="replace") + b"\x00")
            hasher.update(str(len(data)).encode("ascii") + b"\x00")
            hasher.update(data + b"\x00")

    if walk_errors:
        first_err = walk_errors[0]
        logger.warning(
            "bitcoin-tidy failed to traverse source tree (%s); skipping plugin build.",
            first_err.strerror or type(first_err).__name__,
        )
        return None

    return hasher.hexdigest()


def _clean_directory_contents(directory: Path) -> bool:
    """Remove all immediate children of ``directory`` without unlinking ``directory`` itself."""
    try:
        children = list(directory.iterdir())
    except OSError:
        return False
    for child in children:
        try:
            if child.is_symlink() or child.is_file():
                child.unlink()
            elif child.is_dir():
                _remove_tree(child)
            else:
                child.unlink()
        except OSError:
            return False
    return True


def _ensure_bitcoin_tidy_plugin(
    worktree_dir: Path,
    build_dir: Path,
    config: Any,
    *,
    deadline: float,
    env: Mapping[str, str],
) -> Path | None:
    """Build or reuse cached Bitcoin Core ``libbitcoin-tidy.so`` plugin; return None on fallback."""
    try:
        wt_resolved = worktree_dir.resolve()
    except OSError:
        return None

    cur_check = worktree_dir
    for part in ("contrib", "devtools", "bitcoin-tidy"):
        cur_check = cur_check / part
        if cur_check.is_symlink():
            logger.warning("bitcoin-tidy path contains symlink segment %r; falling back to -bitcoin-*.", part)
            return None
        if not cur_check.exists():
            return None

    plugin_src = cur_check
    if not plugin_src.is_dir():
        return None
    try:
        plugin_src_resolved = plugin_src.resolve()
    except OSError:
        return None
    if not plugin_src_resolved.is_relative_to(wt_resolved):
        logger.warning("bitcoin-tidy directory escapes worktree; falling back to -bitcoin-*.")
        return None

    cmake_lists = plugin_src_resolved / "CMakeLists.txt"
    if cmake_lists.is_symlink() or not cmake_lists.is_file():
        return None

    rem = deadline - time.monotonic()
    if rem < 5.0:
        logger.warning("Insufficient deadline remaining for bitcoin-tidy plugin; falling back to -bitcoin-*.")
        return None

    try:
        llvm_rc, llvm_out, llvm_to, _ = _exec_subproc(
            ["llvm-config", "--cmakedir"],
            cwd=worktree_dir,
            env=env,
            timeout_s=min(_BITCOIN_TIDY_PROBE_TIMEOUT_S, max(1.0, rem)),
            low_priority=True,
        )
    except OSError as exc:
        logger.warning(
            "llvm-config unavailable (%s); falling back to -bitcoin-*.",
            exc.strerror or type(exc).__name__,
        )
        return None
    if llvm_to or llvm_rc != 0:
        logger.warning("llvm-config --cmakedir failed (rc=%d, timeout=%s); falling back to -bitcoin-*.", llvm_rc, llvm_to)
        return None

    cmakedir_lines = [ln.strip() for ln in llvm_out.splitlines() if ln.strip()]
    if not cmakedir_lines:
        logger.warning("llvm-config --cmakedir returned empty output; falling back to -bitcoin-*.")
        return None
    llvm_cmakedir = cmakedir_lines[0]
    if llvm_cmakedir.startswith("-") or "\x00" in llvm_cmakedir or not Path(llvm_cmakedir).is_dir():
        logger.warning("LLVM CMake directory unavailable (%r); falling back to -bitcoin-*.", llvm_cmakedir)
        return None

    rem = deadline - time.monotonic()
    if rem < 5.0:
        return None
    try:
        ver_rc, ver_out, ver_to, _ = _exec_subproc(
            ["clang-tidy", "--version"],
            cwd=worktree_dir,
            env=env,
            timeout_s=min(_BITCOIN_TIDY_PROBE_TIMEOUT_S, max(1.0, rem)),
            low_priority=True,
        )
    except OSError as exc:
        logger.warning(
            "clang-tidy --version unavailable (%s); falling back to -bitcoin-*.",
            exc.strerror or type(exc).__name__,
        )
        return None
    if ver_to or ver_rc != 0 or not ver_out.strip():
        logger.warning("clang-tidy --version failed (rc=%d, timeout=%s); falling back to -bitcoin-*.", ver_rc, ver_to)
        return None
    tidy_version = " ".join(ver_out.strip().split())

    desired_stamp = _hash_bitcoin_tidy_tree(plugin_src_resolved, llvm_cmakedir, tidy_version)
    if not desired_stamp:
        return None

    try:
        build_dir_resolved = Path(build_dir).resolve()
    except OSError:
        return None
    tidy_build_dir = build_dir_resolved.parent / "build-tidy"
    if tidy_build_dir.is_symlink():
        logger.warning("build-tidy path is a symlink; falling back to -bitcoin-*.")
        return None

    with _BITCOIN_TIDY_BUILD_LOCK:
        if tidy_build_dir.is_symlink():
            logger.warning("build-tidy path is a symlink; falling back to -bitcoin-*.")
            return None
        try:
            tidy_build_dir.mkdir(parents=True, exist_ok=True)
            tidy_resolved = tidy_build_dir.resolve()
        except OSError as exc:
            logger.warning(
                "Failed to prepare build-tidy directory (%s); falling back to -bitcoin-*.",
                exc.strerror or type(exc).__name__,
            )
            return None

        stamp_path = tidy_resolved / _BITCOIN_TIDY_STAMP_FILE
        plugin_path = tidy_resolved / _BITCOIN_TIDY_SO_NAME
        if (
            stamp_path.is_file()
            and not stamp_path.is_symlink()
            and plugin_path.is_file()
            and not plugin_path.is_symlink()
        ):
            try:
                if plugin_path.resolve().is_relative_to(tidy_resolved):
                    cached_stamp = stamp_path.read_text(encoding="utf-8", errors="replace").strip()
                    actual_so_sha = _sha256_file(plugin_path)
                    if actual_so_sha and cached_stamp == f"{desired_stamp}|{actual_so_sha}":
                        return plugin_path
            except OSError:
                pass

        rem = deadline - time.monotonic()
        if rem < _BITCOIN_TIDY_MIN_BUILD_REM_S:
            logger.warning(
                "Insufficient deadline remaining (%.1fs) to cold-build bitcoin-tidy plugin; falling back to -bitcoin-*.",
                rem,
            )
            return None

        build_deadline = min(
            deadline - _BITCOIN_TIDY_RESERVED_TIDY_REM_S,
            time.monotonic() + _BITCOIN_TIDY_BUILD_TIMEOUT_S,
        )

        if not _clean_directory_contents(tidy_resolved):
            logger.warning("Failed to clean stale build-tidy directory; falling back to -bitcoin-*.")
            return None

        cfg_cmd = [
            "cmake",
            "-G",
            "Ninja",
            "-S",
            str(plugin_src_resolved),
            "-B",
            str(tidy_resolved),
            "-DCMAKE_C_COMPILER=clang",
            "-DCMAKE_CXX_COMPILER=clang++",
            f"-DLLVM_DIR={llvm_cmakedir}",
            "-DCMAKE_BUILD_TYPE=Release",
        ]
        cfg_rem = build_deadline - time.monotonic()
        if cfg_rem < 5.0:
            logger.warning("Insufficient budget remaining for bitcoin-tidy configure; falling back to -bitcoin-*.")
            return None
        try:
            cfg_rc, cfg_out, cfg_to, _ = _exec_subproc(
                cfg_cmd,
                cwd=worktree_dir,
                env=env,
                timeout_s=max(5.0, cfg_rem),
                low_priority=True,
            )
        except OSError as exc:
            logger.warning(
                "cmake configure for bitcoin-tidy failed (%s); falling back to -bitcoin-*.",
                exc.strerror or type(exc).__name__,
            )
            return None
        if cfg_to or cfg_rc != 0:
            logger.warning(
                "bitcoin-tidy cmake configure failed (rc=%d, timeout=%s): %s; falling back to -bitcoin-*.",
                cfg_rc,
                cfg_to,
                _tail_utf8(cfg_out, 512),
            )
            return None

        bld_rem = build_deadline - time.monotonic()
        if bld_rem < 5.0:
            logger.warning("Plugin build budget reached before bitcoin-tidy build; falling back to -bitcoin-*.")
            return None

        plugin_jobs = max(1, min(4, int(getattr(config, "build_jobs", 2))))
        build_cmd = [
            "cmake",
            "--build",
            str(tidy_resolved),
            "--target",
            "bitcoin-tidy",
            "-j",
            str(plugin_jobs),
        ]
        try:
            bld_rc, bld_out, bld_to, _ = _exec_subproc(
                build_cmd,
                cwd=worktree_dir,
                env=env,
                timeout_s=max(5.0, bld_rem),
                low_priority=True,
            )
        except OSError as exc:
            logger.warning(
                "cmake build for bitcoin-tidy failed (%s); falling back to -bitcoin-*.",
                exc.strerror or type(exc).__name__,
            )
            return None

        if (
            is_oom_guarded_result(bld_rc, bld_out, timed_out=bld_to)
            and (plugin_jobs > 1 or is_host_memory_oom_guarded(bld_rc, bld_out, timed_out=bld_to))
            and (build_deadline - time.monotonic()) > 10.0
        ):
            logger.warning(
                "bitcoin-tidy build hit OOM-GUARD at -j %d; retrying once with -j 1...",
                plugin_jobs,
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, build_deadline - time.monotonic() - 5.0)),
                suite_name="bitcoin_tidy (-j 1 retry)",
            )
            retry_rem = build_deadline - time.monotonic()
            if mem_ok and retry_rem > 5.0:
                retry_cmd = [
                    "cmake",
                    "--build",
                    str(tidy_resolved),
                    "--target",
                    "bitcoin-tidy",
                    "-j",
                    "1",
                ]
                try:
                    bld_rc, bld_out, bld_to, _ = _exec_subproc(
                        retry_cmd,
                        cwd=worktree_dir,
                        env=env,
                        timeout_s=max(5.0, retry_rem),
                        low_priority=True,
                    )
                except OSError as exc:
                    logger.warning(
                        "cmake retry build for bitcoin-tidy failed (%s); falling back to -bitcoin-*.",
                        exc.strerror or type(exc).__name__,
                    )
                    return None

        if bld_to or bld_rc != 0:
            logger.warning(
                "bitcoin-tidy build failed (rc=%d, timeout=%s): %s; falling back to -bitcoin-*.",
                bld_rc,
                bld_to,
                _tail_utf8(bld_out, 512),
            )
            return None

        if plugin_path.is_symlink() or not plugin_path.is_file():
            logger.warning("bitcoin-tidy build did not produce %s; falling back to -bitcoin-*.", _BITCOIN_TIDY_SO_NAME)
            return None
        try:
            if not plugin_path.resolve().is_relative_to(tidy_resolved):
                logger.warning("Built bitcoin-tidy plugin escapes build-tidy; falling back to -bitcoin-*.")
                return None
        except OSError:
            return None

        built_so_sha = _sha256_file(plugin_path)
        if not built_so_sha:
            logger.warning("Built bitcoin-tidy plugin is empty or unreadable; falling back to -bitcoin-*.")
            return None

        tmp_stamp = tidy_resolved / f"{_BITCOIN_TIDY_STAMP_FILE}.{uuid.uuid4().hex}.tmp"
        try:
            tmp_stamp.write_text(f"{desired_stamp}|{built_so_sha}\n", encoding="utf-8")
            os.replace(tmp_stamp, stamp_path)
        except OSError as exc:
            logger.warning(
                "Failed to persist bitcoin-tidy stamp (%s); falling back to -bitcoin-*.",
                exc.strerror or type(exc).__name__,
            )
            try:
                tmp_stamp.unlink(missing_ok=True)
            except OSError:
                pass
            return None

        logger.info("Built and cached bitcoin-tidy plugin (%s)", desired_stamp[:12])
        return plugin_path


def _compute_clang_tidy_timeout_s(
    base_tidy_timeout_s: float,
    tu_count: int,
    workers: int,
) -> float:
    """Compute clang-tidy wall-clock timeout accounting for WORKER_TIMEOUT_SCALE and workers=1."""
    base_s = max(1.0, float(base_tidy_timeout_s))
    eff_workers = max(1, int(workers))
    eff_tus = max(1, int(tu_count))
    scale = max(0.5, min(5.0, base_s / _CLANG_TIDY_DEFAULT_BASE_TIMEOUT_S))
    batches = math.ceil(eff_tus / eff_workers)
    per_batch_s = _CLANG_TIDY_SECONDS_PER_BATCH * scale
    cap_s = (
        min(_CLANG_TIDY_MAX_SEQUENTIAL_TIMEOUT_S, _CLANG_TIDY_MAX_SCALED_TIMEOUT_S * 2.0 * scale)
        if eff_workers == 1
        else _CLANG_TIDY_MAX_SCALED_TIMEOUT_S * scale
    )
    return max(base_s, min(cap_s, per_batch_s * batches))


def _extract_diff_line_ranges(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
) -> dict[str, list[list[int]]]:
    if not base_sha or not head_sha or base_sha == head_sha:
        return {}
    proc = run_git(
        ["-c", "core.quotePath=false", "diff", "-U0", f"{base_sha}..{head_sha}", "--", "src/"],
        cwd=worktree_dir,
        timeout_s=60.0,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return {}

    ranges: dict[str, list[list[int]]] = {}
    current_file: str | None = None
    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            norm = _normalize_rel_path(target)
            current_file = norm if norm.lower().endswith(_CPP_ALL_EXTENSIONS) else None
            continue
        if current_file is None:
            continue
        m = _DIFF_HUNK_RE.match(raw_line)
        if not m:
            continue
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        if count <= 0:
            continue
        ranges.setdefault(current_file, []).append([start, start + count - 1])
    return ranges


def _normalize_compile_db_path(raw_file: str, directory: str, worktree_dir: Path) -> str:
    norm = raw_file.replace("\\", "/")
    wt_prefix = str(worktree_dir).replace("\\", "/").rstrip("/") + "/"
    if norm.startswith(wt_prefix):
        return _normalize_rel_path(norm[len(wt_prefix):])
    if directory:
        dir_norm = directory.replace("\\", "/").rstrip("/")
        if not Path(norm).is_absolute():
            joined = f"{dir_norm}/{norm}".replace("\\", "/")
            if joined.startswith(wt_prefix):
                return _normalize_rel_path(joined[len(wt_prefix):])
    idx = norm.find("/src/")
    if idx != -1:
        return _normalize_rel_path(norm[idx + 1:])
    return _normalize_rel_path(norm)


def run_clang_tidy(
    worktree_dir: Path,
    changed_files: Sequence[str],
    base_sha: str,
    head_sha: str,
    config: Any,
    *,
    deadline: float,
) -> tuple[dict[str, Any], bool]:
    """Run diff-scoped clang-tidy using compile_commands.json and --line-filter (advisory)."""
    build_dir = Path(config.build_dir)
    compile_db_path = build_dir / "compile_commands.json"
    if not compile_db_path.is_file():
        return _default_clang_tidy_result(), False

    try:
        raw_db = json.loads(compile_db_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return _default_clang_tidy_result(), False

    if not isinstance(raw_db, list) or not raw_db:
        return _default_clang_tidy_result(), False

    wt_resolved = worktree_dir.resolve()
    tu_by_rel: dict[str, str] = {}
    tu_by_dir: dict[str, list[str]] = {}
    for entry in raw_db:
        if not isinstance(entry, Mapping):
            continue
        raw_file = str(entry.get("file") or "").strip()
        if not raw_file or raw_file.startswith("-") or "\x00" in raw_file:
            continue
        raw_dir = str(entry.get("directory") or "").strip()
        # Verify the compile_commands.json path resolves inside worktree_dir and has no '..'
        try:
            candidate_tu = Path(raw_file)
            if not candidate_tu.is_absolute():
                candidate_tu = (Path(raw_dir) / candidate_tu) if raw_dir else (worktree_dir / candidate_tu)
            if ".." in candidate_tu.parts:
                continue
            resolved_tu = candidate_tu.resolve()
            if not resolved_tu.is_relative_to(wt_resolved):
                continue
        except OSError:
            continue
        rel = _normalize_compile_db_path(raw_file, raw_dir, worktree_dir)
        if not rel or rel.startswith("-") or ".." in rel.split("/"):
            continue
        tu_by_rel[rel] = raw_file
        parent = str(Path(rel).parent).replace("\\", "/")
        tu_by_dir.setdefault(parent, []).append(rel)

    if not tu_by_rel:
        return _default_clang_tidy_result(), False

    norm_changed = [
        _normalize_rel_path(p)
        for p in changed_files
        if _normalize_rel_path(p).lower().endswith(_CPP_ALL_EXTENSIONS)
    ]
    if not norm_changed:
        return _default_clang_tidy_result(), False

    selected_tus: list[str] = []
    seen_tus: set[str] = set()
    changed_headers: list[str] = []

    for rel in norm_changed:
        low = rel.lower()
        if low.endswith(_CPP_TU_EXTENSIONS):
            if rel in tu_by_rel and rel not in seen_tus:
                seen_tus.add(rel)
                selected_tus.append(rel)
        elif low.endswith(_CPP_HDR_EXTENSIONS):
            changed_headers.append(rel)
            parent = str(Path(rel).parent).replace("\\", "/")
            stem = Path(rel).stem
            siblings = tu_by_dir.get(parent, [])
            matched_same_stem = [s for s in siblings if Path(s).stem == stem]
            picks = matched_same_stem if matched_same_stem else siblings[:3]
            for tu in picks:
                if tu not in seen_tus:
                    seen_tus.add(tu)
                    selected_tus.append(tu)

    if not selected_tus:
        return _default_clang_tidy_result(), False

    line_ranges = _extract_diff_line_ranges(worktree_dir, base_sha, head_sha)
    line_filter_entries: list[dict[str, Any]] = []
    for rel in selected_tus:
        ranges = line_ranges.get(rel)
        if ranges:
            line_filter_entries.append({"name": rel, "lines": ranges})
    for hdr in changed_headers:
        ranges = line_ranges.get(hdr)
        if ranges:
            line_filter_entries.append({"name": hdr, "lines": ranges})
    if not line_filter_entries:
        for rel in selected_tus:
            line_filter_entries.append({"name": rel})

    rem = deadline - time.monotonic()
    if rem <= 0:
        res = _default_clang_tidy_result()
        res["ran"] = True
        res["timed_out"] = True
        res["error"] = "overall timeout exceeded before clang-tidy"
        return res, True

    tidy_started = time.monotonic()
    tidy_env = _base_ccache_env(config)
    plugin_path = _ensure_bitcoin_tidy_plugin(
        worktree_dir,
        build_dir,
        config,
        deadline=deadline,
        env=tidy_env,
    )

    tu_args = [tu_by_rel[rel] for rel in selected_tus]
    bitcoin_tidy_plugin_used = plugin_path is not None

    def _build_tidy_cmd(use_plugin: bool) -> list[str]:
        cmd = [
            "clang-tidy",
            "-p",
            str(build_dir),
        ]
        if use_plugin and plugin_path is not None:
            cmd.append(f"--load={plugin_path}")
        else:
            cmd.append("--checks=-bitcoin-*")
        cmd.extend(
            [
                "--warnings-as-errors=-*",
                f"--line-filter={json.dumps(line_filter_entries)}",
            ]
        )
        if changed_headers:
            basenames = sorted({re.escape(Path(h).name) for h in changed_headers})
            cmd.append(f"--header-filter=({'|'.join(basenames)})$")
        return cmd

    base_cmd = _build_tidy_cmd(bitcoin_tidy_plugin_used)

    tidy_workers = _compute_clang_tidy_workers(config, len(tu_args))
    scaled_tidy_timeout = _compute_clang_tidy_timeout_s(
        float(config.clang_tidy_timeout_s),
        len(tu_args),
        tidy_workers,
    )
    tidy_deadline = min(deadline, time.monotonic() + scaled_tidy_timeout)
    stop_event = threading.Event()
    os_err_holder: list[OSError] = []

    def _run_single_tu_with_cmd(cmd_prefix: Sequence[str], tu_path: str) -> tuple[str, str, bool, bool, bool]:
        if stop_event.is_set():
            return tu_path, "", True, False, False
        tu_rem = tidy_deadline - time.monotonic()
        if tu_rem <= 0:
            stop_event.set()
            return tu_path, "", True, False, False
        try:
            rc, tu_out, tu_to, _tu_el = _exec_subproc(
                [*cmd_prefix, tu_path],
                cwd=worktree_dir,
                env=tidy_env,
                timeout_s=max(1.0, tu_rem),
                low_priority=True,
            )
        except OSError as exc:
            stop_event.set()
            os_err_holder.append(exc)
            return tu_path, "", False, False, False
        if tu_to:
            stop_event.set()
            return tu_path, tu_out, True, False, False
        if _is_clang_tidy_oom_killed(rc, tu_out):
            return tu_path, tu_out, False, False, True
        return tu_path, tu_out, False, True, False

    def _run_single_tu(tu_path: str) -> tuple[str, str, bool, bool, bool]:
        return _run_single_tu_with_cmd(base_cmd, tu_path)

    ran_tidy_parallel = len(tu_args) > 1 and tidy_workers > 1
    if not ran_tidy_parallel:
        tu_outcomes = [_run_single_tu(tu) for tu in tu_args]
    else:
        with ThreadPoolExecutor(max_workers=tidy_workers) as pool:
            tu_outcomes = list(pool.map(_run_single_tu, tu_args))

    oom_indices = [
        idx
        for idx, item in enumerate(tu_outcomes)
        if item[4] and (ran_tidy_parallel or "dropped below reserve=" in (item[1] or ""))
    ]
    if oom_indices and not stop_event.is_set() and (tidy_deadline - time.monotonic()) > 5.0:
        logger.warning(
            "clang_tidy: %d/%d TU(s) hit OOM-GUARD at workers=%d; retrying sequentially (workers=1)...",
            len(oom_indices),
            len(tu_args),
            tidy_workers if ran_tidy_parallel else 1,
        )
        min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
        mem_ok, _mem_reason = wait_for_host_memory(
            min_free_gb,
            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, tidy_deadline - time.monotonic() - 5.0)),
            suite_name="clang_tidy (workers=1 retry)",
        )
        if mem_ok:
            for idx in oom_indices:
                if stop_event.is_set() or (tidy_deadline - time.monotonic()) <= 1.0:
                    break
                tu_outcomes[idx] = _run_single_tu(tu_outcomes[idx][0])

    if bitcoin_tidy_plugin_used:
        plugin_err_indices = [
            p_idx
            for p_idx, p_outcome in enumerate(tu_outcomes)
            if _is_clang_tidy_plugin_load_error(p_outcome[1])
        ]
        if plugin_err_indices:
            logger.warning(
                "clang_tidy: bitcoin-tidy plugin failed to load at runtime on %d/%d TU(s); "
                "retrying with --checks=-bitcoin-*.",
                len(plugin_err_indices),
                len(tu_args),
            )
            bitcoin_tidy_plugin_used = False
            fallback_cmd = _build_tidy_cmd(False)
            for p_idx in plugin_err_indices:
                if stop_event.is_set() or (tidy_deadline - time.monotonic()) <= 1.0:
                    break
                tu_outcomes[p_idx] = _run_single_tu_with_cmd(fallback_cmd, tu_outcomes[p_idx][0])

    if os_err_holder and not any(done for _p, _o, _t, done, _oom in tu_outcomes):
        res = _default_clang_tidy_result()
        res["error"] = f"clang-tidy unavailable: {os_err_holder[0]}"
        return res, False

    timed_out = any(to for _p, _o, to, _done, _oom in tu_outcomes)
    oom_guarded = any(oom for _p, _o, _to, _done, oom in tu_outcomes)
    files_checked = sum(1 for _p, _o, _to, done, _oom in tu_outcomes if done)
    elapsed = round(time.monotonic() - tidy_started, 3)

    diagnostics: list[dict[str, Any]] = []
    seen_diags: set[tuple[str, int, int, str]] = set()
    wt_prefix = str(worktree_dir).replace("\\", "/").rstrip("/") + "/"
    for _tu_path, tu_out, _tu_to, _tu_done, _tu_oom in tu_outcomes:
        if not tu_out:
            continue
        for line in tu_out.splitlines():
            m = _TIDY_DIAG_RE.match(line.strip())
            if not m:
                continue
            raw_path, line_s, col_s, msg, check = m.groups()
            norm_p = raw_path.replace("\\", "/")
            if norm_p.startswith(wt_prefix):
                norm_p = norm_p[len(wt_prefix):]
            elif "/src/" in norm_p:
                norm_p = norm_p[norm_p.find("/src/") + 1:]
            norm_p = _normalize_rel_path(norm_p)
            ln = int(line_s)
            col = int(col_s)
            chk = (check or "").strip()
            key = (norm_p, ln, col, chk)
            if key in seen_diags:
                continue
            seen_diags.add(key)
            diagnostics.append(
                {
                    "file": norm_p,
                    "line": ln,
                    "column": col,
                    "check": chk,
                    "message": msg.strip(),
                }
            )
            if len(diagnostics) >= MAX_TIDY_DIAGNOSTICS:
                break
        if len(diagnostics) >= MAX_TIDY_DIAGNOSTICS:
            break

    err_msg = ""
    if timed_out:
        err_msg = f"clang-tidy timed out ({files_checked}/{len(selected_tus)} files checked)"
    elif oom_guarded:
        err_msg = f"clang-tidy OOM-guarded ({files_checked}/{len(selected_tus)} files checked)"

    return (
        {
            "ran": True,
            "ok": True,  # Advisory suite: tidy diagnostics never fail all_passed
            "timed_out": timed_out,
            "oom_guarded": oom_guarded,
            "elapsed_s": elapsed,
            "files_checked": files_checked,
            "warning_count": len(diagnostics),
            "diagnostics": diagnostics,
            "bitcoin_tidy_plugin": bitcoin_tidy_plugin_used,
            "error": err_msg,
        },
        timed_out,
    )


def build_nowallet_cmake_configure_cmd(
    worktree_dir: Path,
    nowallet_build_dir: Path,
    config: Any,
) -> list[str]:
    """Build CMake configure command for ENABLE_WALLET=OFF compile-matrix verification."""
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(nowallet_build_dir),
        "-G",
        "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g0",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g0",
        "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
        "-DENABLE_WALLET=OFF",
        "-DENABLE_IPC=OFF",
        "-DBUILD_GUI=ON",
        "-DBUILD_GUI_TESTS=ON",
        "-DWITH_QRENCODE=ON",
        "-DBUILD_TESTS=ON",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def build_gcc_cmake_configure_cmd(
    worktree_dir: Path,
    gcc_build_dir: Path,
    config: Any,
) -> list[str]:
    """Build CMake configure command for GCC/g++ native-linker compile-matrix verification."""
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(gcc_build_dir),
        "-G",
        "Ninja",
        "-DCMAKE_C_COMPILER=gcc",
        "-DCMAKE_CXX_COMPILER=g++",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g0",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g0",
        "-DENABLE_WALLET=ON",
        "-DENABLE_IPC=ON",
        "-DBUILD_GUI=ON",
        "-DBUILD_GUI_TESTS=ON",
        "-DWITH_QRENCODE=ON",
        "-DBUILD_TESTS=ON",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def _run_compile_matrix_tree(
    worktree_dir: Path,
    build_dir: Path,
    cfg_cmd: list[str],
    config: Any,
    *,
    label: str,
    deadline: float,
    changed_files: Sequence[str] = (),
) -> tuple[dict[str, Any], bool]:
    from bitcoin_audit_worker import dynamic_runner

    started = time.monotonic()
    build_dir.mkdir(parents=True, exist_ok=True)
    Path(config.ccache_dir).mkdir(parents=True, exist_ok=True)
    env = _base_ccache_env(config)

    rem = deadline - time.monotonic()
    if rem <= 0:
        return (
            {
                "ran": True,
                "ok": False,
                "timed_out": True,
                "oom_guarded": False,
                "elapsed_s": 0.0,
                "ccache_hit_rate": "",
                "diff_warnings": [],
                "error_tail": f"overall timeout exceeded before {label} configure",
            },
            True,
        )

    rc, cfg_out, timed_out, _ = _exec_subproc(
        cfg_cmd,
        cwd=worktree_dir,
        env=env,
        timeout_s=min(float(config.compile_matrix_timeout_s), max(1.0, rem)),
        low_priority=True,
    )
    cfg_warnings = dynamic_runner.extract_diff_warnings(
        cfg_out,
        changed_files,
        worktree_dir=worktree_dir,
        build_dir=build_dir,
    )
    if timed_out or rc != 0:
        cfg_oom = is_oom_guarded_result(rc, cfg_out, timed_out=timed_out)
        return (
            {
                "ran": True,
                "ok": False,
                "timed_out": timed_out,
                "oom_guarded": cfg_oom,
                "elapsed_s": round(time.monotonic() - started, 3),
                "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                "diff_warnings": cfg_warnings,
                "error_tail": _tail_utf8(cfg_out or f"{label} cmake configure failed", MAX_TAIL_BYTES),
            },
            timed_out,
        )

    rem = deadline - time.monotonic()
    if rem <= 0:
        return (
            {
                "ran": True,
                "ok": False,
                "timed_out": True,
                "oom_guarded": False,
                "elapsed_s": round(time.monotonic() - started, 3),
                "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                "diff_warnings": cfg_warnings,
                "error_tail": f"overall timeout exceeded before {label} build",
            },
            True,
        )

    build_jobs = max(1, int(config.build_jobs))
    retry_jobs = step_down_build_jobs(build_jobs)
    rc, build_out, timed_out, _ = _exec_subproc(
        [
            "cmake",
            "--build",
            str(build_dir),
            "-j",
            str(build_jobs),
        ],
        cwd=worktree_dir,
        env=env,
        timeout_s=min(float(config.compile_matrix_timeout_s), max(1.0, rem)),
        low_priority=True,
    )
    build_warnings = dynamic_runner.extract_diff_warnings(
        build_out,
        changed_files,
        worktree_dir=worktree_dir,
        build_dir=build_dir,
    )
    diff_warnings = list(dict.fromkeys([*cfg_warnings, *build_warnings]))[: dynamic_runner.MAX_DIFF_WARNINGS]
    build_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
    if (
        build_oom
        and (retry_jobs < build_jobs or is_host_memory_oom_guarded(rc, build_out, timed_out=timed_out))
        and (deadline - time.monotonic()) > 15.0
    ):
        logger.warning(
            "%s hit OOM-GUARD at -j %d; retrying once with -j %d...",
            label,
            build_jobs,
            retry_jobs,
        )
        min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
        mem_ok, _mem_reason = wait_for_host_memory(
            min_free_gb,
            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
            suite_name=f"{label} (-j {retry_jobs} retry)",
        )
        rem_retry = deadline - time.monotonic()
        if mem_ok and rem_retry > 5.0:
            rc, retry_out, timed_out, _ = _exec_subproc(
                [
                    "cmake",
                    "--build",
                    str(build_dir),
                    "-j",
                    str(retry_jobs),
                ],
                cwd=worktree_dir,
                env=env,
                timeout_s=min(float(config.compile_matrix_timeout_s), max(1.0, rem_retry)),
                low_priority=True,
            )
            retry_warnings = dynamic_runner.extract_diff_warnings(
                retry_out,
                changed_files,
                worktree_dir=worktree_dir,
                build_dir=build_dir,
            )
            diff_warnings = list(dict.fromkeys([*diff_warnings, *retry_warnings]))[
                : dynamic_runner.MAX_DIFF_WARNINGS
            ]
            build_out = retry_out
            build_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
    ok = (not timed_out) and (rc == 0)
    return (
        {
            "ran": True,
            "ok": ok,
            "timed_out": timed_out,
            "oom_guarded": bool(build_oom and not ok),
            "elapsed_s": round(time.monotonic() - started, 3),
            "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
            "diff_warnings": diff_warnings,
            "error_tail": "" if ok else _tail_utf8(build_out or f"{label} build failed", MAX_TAIL_BYTES),
        },
        timed_out,
    )


def run_nowallet_compile(
    worktree_dir: Path,
    config: Any,
    *,
    deadline: float,
    run_qt_tests: bool = False,
    changed_files: Sequence[str] = (),
) -> tuple[dict[str, Any], bool]:
    """Configure and build /data/build-nowallet (-DENABLE_WALLET=OFF), optionally running test_bitcoin-qt."""
    started = time.monotonic()
    nowallet_dir = Path(config.nowallet_build_dir)
    cmd = build_nowallet_cmake_configure_cmd(worktree_dir, nowallet_dir, config)
    res, timed_out = _run_compile_matrix_tree(
        worktree_dir,
        nowallet_dir,
        cmd,
        config,
        label="nowallet_compile",
        deadline=deadline,
        changed_files=changed_files,
    )
    if not run_qt_tests or timed_out or not res.get("ok"):
        return res, timed_out

    qt_started = time.monotonic()
    rem = deadline - time.monotonic()
    if rem <= 0:
        res["ok"] = False
        res["timed_out"] = True
        res["qt_test_ran"] = True
        res["qt_test_ok"] = False
        res["qt_test_elapsed_s"] = 0.0
        res["elapsed_s"] = round(time.monotonic() - started, 3)
        res["error_tail"] = _tail_utf8(
            "[nowallet test_bitcoin-qt]\noverall timeout exceeded before nowallet test_bitcoin-qt",
            MAX_TAIL_BYTES,
        )
        return res, True

    from bitcoin_audit_worker import dynamic_runner

    qt_prefix = "[nowallet test_bitcoin-qt]\n"
    qt_tail_budget = max(1, MAX_TAIL_BYTES - len(qt_prefix.encode("utf-8")))

    qt_bin = dynamic_runner._resolve_binary(nowallet_dir / "bin" / "test_bitcoin-qt")
    if not qt_bin.is_file():
        res["ok"] = False
        res["qt_test_ran"] = True
        res["qt_test_ok"] = False
        res["qt_test_elapsed_s"] = round(time.monotonic() - qt_started, 3)
        res["elapsed_s"] = round(time.monotonic() - started, 3)
        res["error_tail"] = qt_prefix + _tail_utf8(
            f"binary not found: {qt_bin.name}",
            qt_tail_budget,
        )
        return res, False

    qt_tmp_dir = short_job_tmp_dir(Path(config.tmp_dir), "", "nw")
    qt_env = scrub_subprocess_env()
    qt_env["QT_QPA_PLATFORM"] = "minimal"
    qt_env["TMPDIR"] = str(qt_tmp_dir)
    unit_timeout_s = float(getattr(config, "unit_timeout_s", 300.0) or 300.0)
    try:
        qt_tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            qt_rc, qt_out, qt_to, _ = _invoke_exec_subproc(
                [str(qt_bin)],
                cwd=worktree_dir,
                env=qt_env,
                timeout_s=min(unit_timeout_s, max(1.0, rem)),
                low_priority=True,
                max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
            )
        except OSError as exc:
            res["ok"] = False
            res["qt_test_ran"] = True
            res["qt_test_ok"] = False
            res["qt_test_elapsed_s"] = round(time.monotonic() - qt_started, 3)
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            res["error_tail"] = qt_prefix + _tail_utf8(
                f"failed to launch {qt_bin.name}: {exc.strerror or type(exc).__name__}",
                qt_tail_budget,
            )
            return res, False
        qt_oom = is_oom_guarded_result(qt_rc, qt_out, timed_out=qt_to)
        if (
            qt_oom
            and is_host_memory_oom_guarded(qt_rc, qt_out, timed_out=qt_to)
            and (deadline - time.monotonic()) > 15.0
        ):
            logger.warning(
                "nowallet test_bitcoin-qt hit host-memory OOM-GUARD; waiting for host RAM and retrying once...",
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                suite_name="nowallet_compile:test_bitcoin-qt (host-mem retry)",
            )
            rem_retry = deadline - time.monotonic()
            if mem_ok and rem_retry > 5.0:
                try:
                    qt_rc, qt_out, qt_to, _ = _invoke_exec_subproc(
                        [str(qt_bin)],
                        cwd=worktree_dir,
                        env=qt_env,
                        timeout_s=min(unit_timeout_s, max(1.0, rem_retry)),
                        low_priority=True,
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                except OSError as exc:
                    qt_rc = -1
                    qt_out = f"failed to launch {qt_bin.name}: {exc.strerror or type(exc).__name__}"
                    qt_to = False
                qt_oom = is_oom_guarded_result(qt_rc, qt_out, timed_out=qt_to)
    finally:
        _remove_tree(qt_tmp_dir)

    qt_ok = (not qt_to) and (qt_rc == 0)
    qt_elapsed = round(time.monotonic() - qt_started, 3)
    res["qt_test_ran"] = True
    res["qt_test_ok"] = qt_ok
    res["qt_test_elapsed_s"] = qt_elapsed
    res["elapsed_s"] = round(time.monotonic() - started, 3)
    if not qt_ok:
        res["ok"] = False
        if qt_to:
            res["timed_out"] = True
        if qt_oom:
            res["oom_guarded"] = True
        detail = (
            qt_out
            if (qt_out and qt_out.strip())
            else (
                "nowallet test_bitcoin-qt timed out"
                if qt_to
                else f"nowallet test_bitcoin-qt failed (rc={qt_rc})"
            )
        )
        res["error_tail"] = qt_prefix + _tail_utf8(detail, qt_tail_budget)
    return res, bool(qt_to)


def run_gcc_compile(
    worktree_dir: Path,
    config: Any,
    *,
    deadline: float,
    changed_files: Sequence[str] = (),
) -> tuple[dict[str, Any], bool]:
    """Configure and build /data/build-gcc (gcc/g++ native linker)."""
    gcc_dir = Path(config.gcc_build_dir)
    cmd = build_gcc_cmake_configure_cmd(worktree_dir, gcc_dir, config)
    return _run_compile_matrix_tree(
        worktree_dir,
        gcc_dir,
        cmd,
        config,
        label="gcc_compile",
        deadline=deadline,
        changed_files=changed_files,
    )
