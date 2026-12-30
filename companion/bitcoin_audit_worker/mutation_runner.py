"""Diff-scoped C++ mutation testing runner powered by brunoerg/bcore-mutation."""

from __future__ import annotations

import logging
import math
import os
import re
import shlex
import shutil
import sqlite3
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.git_sync import (
    GitCloneManager,
    apply_patch_index,
    run_git,
)
from bitcoin_audit_worker.proc_utils import (
    DEFAULT_ACTIVE_OOM_WAIT_S,
    DEFAULT_CCACHE_SLOPPINESS,
    DEFAULT_TEST_MAX_FILE_SIZE_MB,
    call_with_supported_kwargs,
    is_host_memory_oom_guarded,
    is_oom_guarded_result,
    scrub_subprocess_env,
    short_job_tmp_dir,
    step_down_build_jobs,
    wait_for_host_memory,
)

logger = logging.getLogger("bitcoin_audit_worker.mutation")

MAX_MUTATION_SURVIVORS = 25
MAX_UNMAPPED_MUTANTS = 25
MAX_FUNCTIONAL_MUTATION_SCRIPTS = 2
MAX_STAGE2_RPC_SURVIVORS = 20
MAX_STAGE2_FUNC_SURVIVORS = 25
MAX_STAGE2_FUNC_SCRIPTS = 2
_OOM_GUARD_RETURN_CODE = -9
_MAX_TAIL_BYTES = 8_192
_MUTATION_KILL_FSIZE_BLOCKS_512 = 524_288  # 256 MiB in 512-byte POSIX ulimit -f blocks
_MUTATION_MIN_VMEM_MB = 2048
_MUTATION_MAX_VMEM_MB = 4096
_MUTATION_SAFETY_TIMEOUT_PAD_S = 10
_SLOW_OR_SKIPPED_FUNC_SUBSTRINGS = (
    "feature_dbcrash",
    "feature_fee_estimation",
    "feature_txindex_compatibility",
    "migration",
    "backwards_compatibility",
    "feature_pruning",
    "feature_reindex",
    "interface_usdt_",
)
_UNBUILT_MUTATION_PREFIXES = (
    "src/qt/",
    "src/zmq/",
    "src/ipc/",
    "src/bench/",
)
_UNBUILT_MUTATION_EXACT = frozenset(
    {
        "src/bitcoin-chainstate.cpp",
        "src/bitcoin-tx.cpp",
        "src/bitcoin-util.cpp",
        "src/bitcoin-wallet.cpp",
        "src/bitcoin.cpp",
        # libbitcoinkernel API surface (BUILD_KERNEL_LIB defaults OFF in mutation builds;
        # shared kernel modules like src/kernel/chain.cpp remain compiled into test_bitcoin).
        "src/kernel/bitcoinkernel.cpp",
        "src/kernel/bitcoinkernel.h",
        "src/kernel/bitcoinkernel_wrapper.h",
    }
)
_UNBUILT_MUTATION_FUNC_SCRIPTS = frozenset(
    {
        "tool_wallet.py",
        "tool_utils.py",
        "tool_bitcoin.py",
        "tool_bench_sanity_check.py",
        "tool_bitcoin_chainstate.py",
        "tool_signet_miner.py",
        "interface_gui.py",
        "interface_ipc.py",
        "interface_ipc_cli.py",
        "interface_ipc_init.py",
        "interface_ipc_mining.py",
        "interface_zmq.py",
    }
)

_PURE_FUZZ_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/fuzz/[^/]+\.cpp$")
_PURE_UNIT_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/[^/]+_tests\.cpp$")
_SAFE_FUNC_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.py$")
_SAFE_UNIT_SUITE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_/-]{0,127}$")
_BOOST_LIST_LINE_RE = re.compile(r"^([ \t]*)([A-Za-z_][A-Za-z0-9_-]*)\*?:?\s*$")
_BOOST_SUITE_RE = re.compile(
    r"\bBOOST_(?:FIXTURE_TEST_SUITE|AUTO_TEST_SUITE)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")
_STANDALONE_PROCESS_EXIT_RE = re.compile(
    r"^\s*(?:(?:std)?::)?(?:exit|_Exit|_exit|abort|quick_exit|terminate)"
    r"\s*\(\s*(?:[+-]?\d+|[A-Za-z_][A-Za-z0-9_:]*)?\s*\)\s*;\s*(?://.*|/\*.*\*/\s*)?$"
)

_CPP_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh")
_HIGH_RISK_PREFIXES = (
    "src/consensus/",
    "src/script/",
    "src/validation",
    "src/txmempool",
    "src/cluster_linearize",
    "src/txgraph",
    "src/policy/",
    "src/net",
    "src/wallet/",
    "src/kernel/",
    "src/ipc/",
    "src/crypto/",
    "src/coins",
    "src/node/",
    "src/primitives/",
    "src/addrman",
    "src/secp256k1/",
    "src/psbt",
    "src/pow",
    "src/serialize.h",
    "src/streams.h",
)


def _is_safe_unit_suite(name: str) -> bool:
    s = (name or "").strip()
    if not s or not _SAFE_UNIT_SUITE_RE.fullmatch(s):
        return False
    if ".." in s or "//" in s or s.endswith("/"):
        return False
    return True


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_unbuilt_mutation_path(path: str) -> bool:
    """Return True if path belongs to a target disabled in build_mutation_cmake_configure_cmd."""
    norm = _normalize_rel_path(path).lower()
    if not norm:
        return False
    return norm in _UNBUILT_MUTATION_EXACT or norm.startswith(_UNBUILT_MUTATION_PREFIXES)


def _is_rpc_cpp_path(path: str) -> bool:
    """Return True if path is an RPC source/header under src/rpc/* or src/*/rpc/*."""
    norm = _normalize_rel_path(path).lower()
    if not norm.startswith("src/"):
        return False
    return norm.startswith("src/rpc/") or "/rpc/" in norm


def is_production_cpp_path(path: str) -> bool:
    """Return True if path is a production C/C++ source/header path (excluding tests/fuzz/bench)."""
    norm = _normalize_rel_path(path)
    if not norm:
        return False
    lowered = norm.lower()
    if not lowered.endswith(_CPP_EXTENSIONS):
        return False
    if _PURE_FUZZ_CPP_RE.fullmatch(norm) or _PURE_UNIT_CPP_RE.fullmatch(norm):
        return False
    wrapped = f"/{lowered}"
    if any(seg in wrapped for seg in ("/test/", "/tests/", "/fuzz/", "/bench/")):
        return False
    if lowered.endswith(("_test.cpp", "_tests.cpp", "_test.h", "_tests.h")):
        return False
    if lowered.startswith(("doc/", "contrib/", "ci/", "cmake/", "build_msvc/")):
        return False
    return True


def is_high_risk_cpp_path(path: str) -> bool:
    """Return True if path is a security-critical Bitcoin Core subsystem path."""
    norm = _normalize_rel_path(path)
    if not is_production_cpp_path(norm):
        return False
    return norm.startswith(_HIGH_RISK_PREFIXES)


def extract_diff_changed_lines(
    worktree_dir: Path,
    base_sha: str,
    head_sha: str,
) -> dict[str, set[int]]:
    """Extract added/modified 1-based line numbers per production C++ file from git diff -U0."""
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

    changed: dict[str, set[int]] = {}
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
            current_file = norm if is_production_cpp_path(norm) else None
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
        bucket = changed.setdefault(current_file, set())
        for ln in range(start, start + count):
            if ln > 0:
                bucket.add(ln)
    return {k: v for k, v in changed.items() if v}


def _read_worktree_lines(worktree_dir: Path | None, rel: str) -> list[str] | None:
    if worktree_dir is None:
        return None
    try:
        wt_resolved = worktree_dir.resolve()
        cand = (worktree_dir / rel).resolve()
        if not cand.is_relative_to(wt_resolved) or not cand.is_file():
            return None
        return cand.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def write_diff_filtered_lcov(
    lcov_path: Path,
    changed_lines_by_file: Mapping[str, set[int] | Sequence[int]],
    cov_covered_lines: Mapping[str, set[int] | Sequence[int]] | None = None,
    *,
    worktree_dir: Path | None = None,
) -> Path:
    """Write a synthetic LCOV .info file restricted strictly to changed PR lines (and covered lines if known)."""
    lcov_path.parent.mkdir(parents=True, exist_ok=True)
    lines_out: list[str] = []
    for raw_file in sorted(changed_lines_by_file):
        rel = _normalize_rel_path(raw_file)
        if not rel:
            continue
        changed_set = {int(ln) for ln in changed_lines_by_file[raw_file] if int(ln) > 0}
        if not changed_set:
            continue
        if cov_covered_lines and cov_covered_lines.get(rel):
            cov_set = {int(ln) for ln in cov_covered_lines[rel] if int(ln) > 0}
            target_lines = sorted(changed_set & cov_set)
        else:
            target_lines = sorted(changed_set)
        if worktree_dir is not None and target_lines:
            src_lines = _read_worktree_lines(worktree_dir, rel)
            if src_lines is not None:
                target_lines = [
                    ln
                    for ln in target_lines
                    if not (
                        1 <= ln <= len(src_lines)
                        and _STANDALONE_PROCESS_EXIT_RE.match(src_lines[ln - 1])
                    )
                ]
        if not target_lines:
            continue
        lines_out.append(f"SF:{rel}")
        for ln in target_lines:
            lines_out.append(f"DA:{ln},1")
        lines_out.append("end_of_record")

    lcov_path.write_text(
        ("\n".join(lines_out) + "\n") if lines_out else "",
        encoding="utf-8",
    )
    return lcov_path


def build_mutation_cmake_configure_cmd(
    worktree_dir: Path,
    mutation_build_dir: Path,
    config: Any,
    *,
    enable_daemon: bool = False,
) -> list[str]:
    """Build lightweight non-sanitizer CMake configure command for mutation testing."""
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(mutation_build_dir),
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
        f"-DBUILD_DAEMON={'ON' if enable_daemon else 'OFF'}",
        "-DBUILD_GUI=OFF",
        f"-DBUILD_CLI={'ON' if enable_daemon else 'OFF'}",
        "-DBUILD_TX=OFF",
        "-DBUILD_UTIL=OFF",
        "-DBUILD_WALLET_TOOL=OFF",
        "-DBUILD_BITCOIN_BIN=OFF",
        "-DBUILD_BENCH=OFF",
        "-DBUILD_FUZZ_BINARY=OFF",
        "-DENABLE_IPC=OFF",
        "-DWITH_ZMQ=OFF",
        "-DBUILD_TESTS=ON",
        "-DBUILD_SHARED_LIBS=ON",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def _preferred_functional_prefixes(changed_files: Sequence[str] | None) -> tuple[str, ...]:
    """Return functional-test filename prefixes corresponding to changed production subsystems."""
    prefixes: list[str] = []
    seen: set[str] = set()

    def _add(pref: str) -> None:
        if pref not in seen:
            seen.add(pref)
            prefixes.append(pref)

    for raw in changed_files or ():
        rel = _normalize_rel_path(str(raw or "")).lower()
        if not rel:
            continue
        if rel.startswith("src/wallet/"):
            _add("wallet_")
            if rel in ("src/wallet/wallettool.cpp", "src/wallet/wallettool.h"):
                _add("tool_")
        if rel.startswith(("src/txmempool", "src/policy/", "src/cluster_linearize", "src/txgraph")):
            _add("mempool_")
        if rel.startswith(("src/net", "src/addrman")):
            _add("p2p_")
        if rel.startswith(("src/rpc/", "src/httprpc")):
            _add("rpc_")
        if rel in ("src/bitcoin-tx.cpp", "src/bitcoin-util.cpp", "src/bitcoin-wallet.cpp") or rel.startswith(
            "test/functional/data/util/"
        ):
            _add("tool_")
        if rel in ("src/bitcoin-cli.cpp", "src/bitcoin-cli-stdin.cpp"):
            _add("interface_bitcoin_cli")
        if rel.startswith(("src/node/miner", "src/mining/")):
            _add("mining_")
    return tuple(prefixes)


def prioritize_candidate_functional_scripts(
    candidates: Sequence[str],
    changed_files: Sequence[str] | None,
) -> list[str]:
    """Stably boost candidate functional scripts whose prefix matches changed subsystems."""
    items = [c for c in candidates if isinstance(c, str)]
    if len(items) <= 1:
        return items
    preferred = _preferred_functional_prefixes(changed_files)
    if not preferred:
        return items

    def _sort_key(raw: str) -> int:
        norm = _normalize_rel_path(raw)
        short = norm[len("test/functional/"):] if norm.startswith("test/functional/") else norm
        low = short.split()[0].lower() if short.strip() else ""
        return 0 if any(low.startswith(pref) for pref in preferred) else 1

    return sorted(items, key=_sort_key)


def _normalize_skipped_func_scripts(skipped_functional_tests: Sequence[str] | None) -> set[str]:
    """Normalize observed whole-script skips from functional_all (stripping trailing ' (gcc)')."""
    skipped: set[str] = set()
    for raw in skipped_functional_tests or ():
        text = str(raw or "").strip()
        if text.lower().endswith(" (gcc)"):
            text = text[:-6].strip()
        if not text or " " in text:
            continue
        norm = _normalize_rel_path(text)
        if norm.startswith("test/functional/"):
            norm = norm[len("test/functional/"):]
        if norm:
            skipped.add(norm.lower())
    return skipped


def _select_mutation_functional_scripts(
    mutation_wt: Path,
    changed_files: Sequence[str],
    candidate_functional_tests: Sequence[str],
    *,
    max_scripts: int = MAX_FUNCTIONAL_MUTATION_SCRIPTS,
    skipped_functional_tests: Sequence[str] = (),
) -> list[str]:
    """Pick up to max_scripts fast functional tests for killing mutants when no unit suites map."""
    selected: list[str] = []
    seen: set[str] = set()
    skipped_set = _normalize_skipped_func_scripts(skipped_functional_tests)

    def _try_add(raw: str) -> None:
        if len(selected) >= max_scripts:
            return
        norm = _normalize_rel_path(raw)
        if norm.startswith("test/functional/"):
            short = norm[len("test/functional/"):]
        else:
            short = norm
        if (
            not _SAFE_FUNC_SCRIPT_RE.fullmatch(short)
            or ".." in short
            or short == "test_runner.py"
        ):
            return
        low = short.lower()
        if low in skipped_set or low in _UNBUILT_MUTATION_FUNC_SCRIPTS:
            return
        if any(bad in low for bad in _SLOW_OR_SKIPPED_FUNC_SUBSTRINGS):
            return
        if not (mutation_wt / "test" / "functional" / short).is_file():
            return
        if short not in seen:
            seen.add(short)
            selected.append(short)

    for rel in changed_files:
        norm = _normalize_rel_path(rel)
        if norm.startswith("test/functional/"):
            _try_add(norm)
    for cand in prioritize_candidate_functional_scripts(candidate_functional_tests, changed_files):
        _try_add(cand)
    return selected


def _default_mutation_result(*, coverage_guided: bool = False) -> dict[str, Any]:
    return {
        "ran": False,
        "ok": True,
        "timed_out": False,
        "oom_guarded": False,
        "elapsed_s": 0.0,
        "total_mutants": 0,
        "killed": 0,
        "killed_by_unit": 0,
        "killed_by_functional": 0,
        "survived": 0,
        "timeout": 0,
        "unviable": 0,
        "untested": 0,
        "mutation_score": 1.0,
        "coverage_guided": coverage_guided,
        "survivors": [],
        "functional_only_kills": [],
        "stage2_tested": 0,
        "stage2_untested": 0,
        "stage2_timed_out": False,
        "error": "",
    }


def _mutation_vmem_cap_mb(config: Any) -> int:
    """Compute bounded per-process virtual memory cap (MiB) for post-build mutant test runs."""
    raw = getattr(config, "max_worker_ram_gb", 0.0)
    if isinstance(raw, bool):
        return _MUTATION_MAX_VMEM_MB
    try:
        raw_max_gb = float(raw or 0.0)
    except (TypeError, ValueError):
        return _MUTATION_MAX_VMEM_MB
    if not math.isfinite(raw_max_gb) or raw_max_gb <= 0.0:
        return _MUTATION_MAX_VMEM_MB
    return max(
        _MUTATION_MIN_VMEM_MB,
        min(_MUTATION_MAX_VMEM_MB, int(raw_max_gb * 1024.0 // 2)),
    )


def _is_oom_guard(rc: int, out: str) -> bool:
    return rc == _OOM_GUARD_RETURN_CODE or "[OOM-GUARD]" in (out or "")


def _build_mutation_targets_with_oom_retry(
    mutation_build_dir: Path,
    targets: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    config: Any,
    deadline: float,
    label: str,
) -> tuple[int, str, bool]:
    """Run cmake --build for mutation targets with a single post-OOM-GUARD step-down retry."""
    rem = deadline - time.monotonic()
    if rem <= 0:
        return 1, f"overall timeout exceeded before {label}", True

    build_jobs = max(1, int(config.build_jobs))
    retry_jobs = step_down_build_jobs(build_jobs)
    rc, build_out, timed_out, _ = _exec_subproc(
        [
            "cmake",
            "--build",
            str(mutation_build_dir),
            "--target",
            *targets,
            "-j",
            str(build_jobs),
        ],
        cwd=cwd,
        env=env,
        timeout_s=min(float(config.mutation_timeout_s), max(1.0, rem)),
        low_priority=True,
    )
    is_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
    if (
        is_oom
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
            rc, build_out, timed_out, _ = _exec_subproc(
                [
                    "cmake",
                    "--build",
                    str(mutation_build_dir),
                    "--target",
                    *targets,
                    "-j",
                    str(retry_jobs),
                ],
                cwd=cwd,
                env=env,
                timeout_s=min(float(config.mutation_timeout_s), max(1.0, rem_retry)),
                low_priority=True,
            )
    return rc, build_out, timed_out


def _mutation_env(config: Any) -> dict[str, str]:
    env = scrub_subprocess_env()
    env["CCACHE_DIR"] = str(config.ccache_dir)
    env["CCACHE_MAXSIZE"] = f"{config.ccache_max_gb}G"
    env["CCACHE_COMPILERCHECK"] = "content"
    env["CCACHE_SLOPPINESS"] = DEFAULT_CCACHE_SLOPPINESS
    return env


def _parse_boost_list_content(output: str) -> set[str]:
    """Parse `test_bitcoin --list_content` indented output into valid suite and suite/case names."""
    valid: set[str] = set()
    stack: list[tuple[int, str]] = []
    for raw_line in (output or "").splitlines():
        if not raw_line.strip():
            continue
        m = _BOOST_LIST_LINE_RE.match(raw_line)
        if not m:
            # Skip non-tree startup log / diagnostic lines
            continue
        indent = len(m.group(1))
        token = m.group(2)
        if not token:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if stack:
            full = "/".join([*(name for _, name in stack), token])
            valid.add(full)
        else:
            valid.add(token)
        stack.append((indent, token))
    return valid


def _filter_and_format_boost_run_tests(
    mapped_suites: Sequence[str],
    valid_names: set[str] | None,
) -> list[str]:
    """Filter candidate Boost.Test filters against --list_content and drop redundant suite/case entries."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in mapped_suites:
        item = str(raw or "").strip()
        if not _is_safe_unit_suite(item) or item in seen:
            continue
        if valid_names is not None and item not in valid_names:
            continue
        seen.add(item)
        cleaned.append(item)

    # Drop suite/case entries when the entire parent suite is already selected
    top_suites = {item for item in cleaned if "/" not in item}
    deduped = [
        item
        for item in cleaned
        if ("/" not in item) or (item.split("/", 1)[0] not in top_suites)
    ]
    return deduped


def _fallback_unit_suites(mutation_wt: Path, changed_files: Sequence[str]) -> list[str]:
    suites: list[str] = []
    seen: set[str] = set()
    for rel in changed_files:
        stem = Path(rel).stem
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,120}", stem) or ".." in stem:
            continue
        candidates = (
            mutation_wt / "src" / "test" / f"{stem}_tests.cpp",
            mutation_wt / "src" / "wallet" / "test" / f"{stem}_tests.cpp",
            mutation_wt / "src" / "kernel" / "test" / f"{stem}_tests.cpp",
            mutation_wt / "src" / "ipc" / "test" / f"{stem}_tests.cpp",
        )
        for cand in candidates:
            if not cand.is_file():
                continue
            text = cand.read_text(encoding="utf-8", errors="replace")
            found = _BOOST_SUITE_RE.findall(text)
            if found:
                for name in found:
                    if _is_safe_unit_suite(name) and name not in seen:
                        seen.add(name)
                        suites.append(name)
            else:
                fallback = f"{stem}_tests"
                if _is_safe_unit_suite(fallback) and fallback not in seen:
                    seen.add(fallback)
                    suites.append(fallback)
    return suites


def _exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    max_file_size_mb: int | None = None,
    max_vmem_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    from bitcoin_audit_worker import dynamic_runner

    return call_with_supported_kwargs(
        dynamic_runner._run_subprocess,
        cmd,
        optional_kwargs={
            "max_file_size_mb": max_file_size_mb,
            "max_vmem_mb": max_vmem_mb,
        },
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


def _invoke_exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    max_file_size_mb: int | None = None,
    max_vmem_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    return call_with_supported_kwargs(
        _exec_subproc,
        cmd,
        optional_kwargs={
            "max_file_size_mb": max_file_size_mb,
            "max_vmem_mb": max_vmem_mb,
        },
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


def _remove_tree_safe(path: Path) -> None:
    if not path.exists():
        return
    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def run_mutation_test(
    worktree_dir: Path,
    *,
    repo_url: str,
    base_sha: str,
    head_sha: str,
    pr_number: int | None = None,
    patch_text: str = "",
    effective_head_sha: str = "",
    candidate_unit_tests: Sequence[str] = (),
    candidate_functional_tests: Sequence[str] = (),
    skipped_functional_tests: Sequence[str] = (),
    changed_files: Sequence[str] = (),
    cov_covered_lines: Mapping[str, set[int]] | None = None,
    config: Any,
    git_manager: GitCloneManager,
    job_id: str,
    deadline: float,
) -> tuple[dict[str, Any], bool]:
    """Run diff-scoped mutation testing via bcore-mutation across all changed production lines."""
    started = time.monotonic()
    # Fuzz-only llvm-cov coverage must NOT be intersected with diff-changed lines:
    # fuzz harnesses only reach a subset of unit/functional-tested lines, so filtering
    # would starve mutation testing on fuzz-uncovered lines. Deterministic SQLite caps
    # (mutation_max_high_risk / mutation_max_normal) bound per-run cost instead.
    _ = cov_covered_lines
    coverage_guided = False

    diff_head = effective_head_sha or head_sha
    changed_lines_by_file: dict[str, set[int]] = {}
    if not patch_text or (effective_head_sha and effective_head_sha != base_sha):
        changed_lines_by_file = {
            k: v
            for k, v in extract_diff_changed_lines(worktree_dir, base_sha, diff_head).items()
            if not _is_unbuilt_mutation_path(k)
        }
        if not changed_lines_by_file:
            return _default_mutation_result(coverage_guided=coverage_guided), False

    mutation_dir = Path(config.mutation_dir)
    mutation_wt = mutation_dir / "worktree"
    mutation_build_dir = mutation_dir / "build"
    tmp_job_dir = Path(config.tmp_dir) / f"{job_id}_mutation"
    mut_tmpdir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "mut")
    tmp_db = tmp_job_dir / "mutants.sqlite"
    lcov_path = tmp_job_dir / "diff_cov.info"

    try:
        tmp_job_dir.mkdir(parents=True, exist_ok=True)
        mut_tmpdir.mkdir(parents=True, exist_ok=True)
        rem = deadline - time.monotonic()
        if rem <= 0:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = True
            res["error"] = "overall timeout exceeded before mutation_test"
            return res, True

        try:
            git_manager.prepare_worktree(
                repo_url,
                base_sha,
                head_sha,
                mutation_wt,
                pr_number=pr_number,
            )
        except Exception as exc:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["error"] = f"mutation worktree preparation failed: {exc}"
            return res, False

        mutation_head = head_sha
        if patch_text:
            try:
                apply_proc = apply_patch_index(mutation_wt, patch_text, timeout_s=60.0)
                if apply_proc.returncode != 0:
                    res = _default_mutation_result(coverage_guided=coverage_guided)
                    res["error"] = "mutation patch apply failed"
                    return res, False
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
                        "mutation-base",
                    ],
                    cwd=mutation_wt,
                    timeout_s=60.0,
                )
                mutation_head = run_git(["rev-parse", "HEAD"], cwd=mutation_wt, timeout_s=30.0).stdout.strip().lower()
            except Exception as exc:
                res = _default_mutation_result(coverage_guided=coverage_guided)
                res["error"] = f"mutation patch commit failed: {exc}"
                return res, False

        if mutation_head != diff_head:
            recomputed = extract_diff_changed_lines(mutation_wt, base_sha, mutation_head)
            if recomputed:
                changed_lines_by_file = recomputed

        changed_lines_by_file = {
            k: v
            for k, v in changed_lines_by_file.items()
            if not _is_unbuilt_mutation_path(k)
        }

        if not changed_lines_by_file:
            return _default_mutation_result(coverage_guided=coverage_guided), False

        write_diff_filtered_lcov(
            lcov_path,
            changed_lines_by_file,
            None,
            worktree_dir=mutation_wt,
        )
        if not lcov_path.read_text(encoding="utf-8").strip():
            # Zero covered changed lines (or empty LCOV) -> no mutants to generate.
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            return res, False

        ordered_files = sorted(
            changed_lines_by_file.keys(),
            key=lambda p: (0 if is_high_risk_cpp_path(p) else 1, p),
        )

        # Resolve unit tests (or targeted functional test fallback) BEFORE configure so we know whether to build bitcoind
        mapped_suites = [
            s.strip()
            for s in candidate_unit_tests
            if isinstance(s, str) and _is_safe_unit_suite(s.strip())
        ]
        if not mapped_suites:
            mapped_suites = _fallback_unit_suites(mutation_wt, ordered_files)
        func_scripts = _select_mutation_functional_scripts(
            mutation_wt,
            changed_files,
            candidate_functional_tests,
            max_scripts=MAX_STAGE2_FUNC_SCRIPTS,
            skipped_functional_tests=skipped_functional_tests,
        )
        use_functional_kill = (not mapped_suites) and bool(func_scripts)
        unmapped = not bool(mapped_suites)

        env = _mutation_env(config)
        env["TMPDIR"] = str(mut_tmpdir)
        Path(config.ccache_dir).mkdir(parents=True, exist_ok=True)

        # Step 1: Mutate changed files BEFORE CMake configure / baseline build.
        # `bcore-mutation mutate` inspects only source files + diff LCOV in the worktree,
        # so zero-mutant diffs (e.g., comments, stray semicolons, preprocessor pragmas)
        # short-circuit without paying for CMake configure or test_bitcoin/bitcoind build.
        any_timeout = False
        for rel in ordered_files:
            rem = deadline - time.monotonic()
            if rem <= 0:
                any_timeout = True
                break
            mutate_cmd = [
                "bcore-mutation",
                "mutate",
                "--sqlite",
                str(tmp_db),
                "--file",
                rel,
                "--cov",
                str(lcov_path),
            ]
            if not is_high_risk_cpp_path(rel):
                mutate_cmd.append("--one-mutant")
            try:
                m_rc, m_out, m_to, _ = _exec_subproc(
                    mutate_cmd,
                    cwd=mutation_wt,
                    env=env,
                    timeout_s=min(float(config.mutation_timeout_s), max(1.0, rem)),
                    low_priority=True,
                )
            except FileNotFoundError:
                logger.warning("mutation_test skipped: bcore-mutation binary not found on PATH")
                res = _default_mutation_result(coverage_guided=coverage_guided)
                res["elapsed_s"] = round(time.monotonic() - started, 3)
                return res, False
            except OSError as exc:
                logger.warning("mutation_test bcore-mutation unavailable: %s", exc)
                res = _default_mutation_result(coverage_guided=coverage_guided)
                res["elapsed_s"] = round(time.monotonic() - started, 3)
                res["error"] = f"bcore-mutation unavailable: {exc}"
                return res, False

            if m_to:
                any_timeout = True
                break
            if is_oom_guarded_result(m_rc, m_out, timed_out=m_to):
                err_tail = (m_out or "").strip()[-800:]
                logger.warning(
                    "bcore-mutation mutate hit OOM-GUARD (rc=%d) for %s: %s",
                    m_rc,
                    rel,
                    err_tail,
                )
                res = _default_mutation_result(coverage_guided=coverage_guided)
                res["ran"] = True
                res["ok"] = False
                res["oom_guarded"] = True
                res["elapsed_s"] = round(time.monotonic() - started, 3)
                res["error"] = (
                    f"bcore-mutation mutate exited {m_rc} ({rel}): {err_tail}"
                    if "[OOM-GUARD]" in err_tail
                    else f"bcore-mutation mutate terminated by [OOM-GUARD] (rc={m_rc}, {rel}): {err_tail}"
                )
                return res, False
            if m_rc != 0:
                logger.warning(
                    "bcore-mutation mutate exited %d for %s: %s",
                    m_rc,
                    rel,
                    (m_out or "").strip()[-400:],
                )

        if any_timeout:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = True
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            res["error"] = "mutation generation timed out"
            return res, True

        if not tmp_db.exists():
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            return res, False

        # Step 2: Enforce deterministic mutant cap in SQLite and short-circuit on 0 mutants
        run_ids: list[int] = []
        scheduled_mutants = 0
        try:
            conn = sqlite3.connect(str(tmp_db))
            try:
                has_table = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='mutants'"
                ).fetchone()
                if not has_table:
                    res = _default_mutation_result(coverage_guided=coverage_guided)
                    res["elapsed_s"] = round(time.monotonic() - started, 3)
                    return res, False

                run_rows = conn.execute(
                    "SELECT DISTINCT run_id FROM mutants WHERE status != 'skipped' ORDER BY run_id"
                ).fetchall()
                run_ids = [int(r[0]) for r in run_rows if r[0] is not None]
                if not run_ids:
                    logger.info("mutation_test: 0 eligible mutants generated; skipping configure and baseline build")
                    res = _default_mutation_result(coverage_guided=coverage_guided)
                    res["ran"] = True
                    res["ok"] = True
                    res["elapsed_s"] = round(time.monotonic() - started, 3)
                    return res, False

                for rid in run_ids:
                    file_rows = conn.execute(
                        "SELECT DISTINCT file_path FROM mutants WHERE run_id = ?",
                        (rid,),
                    ).fetchall()
                    high_risk = any(is_high_risk_cpp_path(str(fr[0] or "")) for fr in file_rows)
                    cap = int(config.mutation_max_high_risk if high_risk else config.mutation_max_normal)
                    if unmapped:
                        cap = min(cap, MAX_UNMAPPED_MUTANTS)
                    conn.execute(
                        "UPDATE mutants SET status = 'skipped' "
                        "WHERE run_id = ? AND id NOT IN "
                        "(SELECT id FROM mutants WHERE run_id = ? AND status != 'skipped' ORDER BY id LIMIT ?)",
                        (rid, rid, max(1, cap)),
                    )
                conn.commit()
                cnt_row = conn.execute(
                    "SELECT COUNT(*) FROM mutants WHERE status != 'skipped'"
                ).fetchone()
                scheduled_mutants = int(cnt_row[0]) if cnt_row else 0
            finally:
                conn.close()
        except sqlite3.Error as exc:
            logger.warning("Mutation SQLite unavailable/incompatible: %s", exc)
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            return res, False

        # Step 3: Configure and build baseline mutation targets (only when >=1 mutant exists)
        mutation_build_dir.mkdir(parents=True, exist_ok=True)
        rem = deadline - time.monotonic()
        if rem <= 0:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = True
            res["untested"] = scheduled_mutants
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            res["error"] = "overall timeout exceeded before mutation build"
            return res, True

        cfg_cmd = build_mutation_cmake_configure_cmd(
            mutation_wt,
            mutation_build_dir,
            config,
            enable_daemon=use_functional_kill,
        )
        try:
            rc, cfg_out, timed_out, _ = _exec_subproc(
                cfg_cmd,
                cwd=mutation_wt,
                env=env,
                timeout_s=min(float(config.mutation_timeout_s), max(1.0, rem)),
                low_priority=True,
            )
        except OSError as exc:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["error"] = f"mutation configure unavailable: {exc}"
            logger.warning("mutation_test configure unavailable: %s", exc)
            return res, False

        if timed_out or rc != 0:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = timed_out
            cfg_oom = is_oom_guarded_result(rc, cfg_out, timed_out=timed_out)
            res["oom_guarded"] = cfg_oom
            res["untested"] = scheduled_mutants
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            cfg_err = (cfg_out or "mutation cmake configure failed")[-1000:]
            if cfg_oom and "[OOM-GUARD]" not in cfg_err:
                cfg_err = f"mutation cmake configure terminated by [OOM-GUARD] (rc={rc}): {cfg_err}"
            res["error"] = cfg_err
            logger.warning("mutation_test cmake configure failed (rc=%d, timeout=%s)", rc, timed_out)
            return res, timed_out

        rem = deadline - time.monotonic()
        if rem <= 0:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = True
            res["untested"] = scheduled_mutants
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            res["error"] = "overall timeout exceeded before mutation build"
            return res, True

        build_targets = ["bitcoind", "bitcoin-cli"] if use_functional_kill else ["test_bitcoin"]
        try:
            rc, build_out, timed_out = _build_mutation_targets_with_oom_retry(
                mutation_build_dir,
                build_targets,
                cwd=mutation_wt,
                env=env,
                config=config,
                deadline=deadline,
                label="mutation_test baseline build",
            )
        except OSError as exc:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["error"] = f"mutation build unavailable: {exc}"
            logger.warning("mutation_test build unavailable: %s", exc)
            return res, False

        if timed_out or rc != 0:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = timed_out
            build_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
            res["oom_guarded"] = build_oom
            res["untested"] = scheduled_mutants
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            build_err = (build_out or "mutation target build failed")[-1000:]
            if build_oom and "[OOM-GUARD]" not in build_err:
                build_err = f"mutation target build terminated by [OOM-GUARD] (rc={rc}): {build_err}"
            res["error"] = build_err
            logger.warning("mutation_test target build failed (targets=%s, rc=%d, timeout=%s)", build_targets, rc, timed_out)
            return res, timed_out

        vmem_cap_mb = _mutation_vmem_cap_mb(config)
        vmem_cap_kib = vmem_cap_mb * 1024
        guard_prefix = (
            f"ulimit -f {_MUTATION_KILL_FSIZE_BLOCKS_512} 2>/dev/null || true; "
            f"ulimit -v {vmem_cap_kib} 2>/dev/null || true; "
            "export MALLOC_ARENA_MAX=2; "
        )

        if use_functional_kill:
            runner_path = mutation_build_dir / "test" / "functional" / "test_runner.py"
            func_tmp_prefix = tmp_job_dir / "fm"
            func_cmd_parts = [
                sys.executable,
                str(runner_path),
                "--jobs=1",
                "--timeout-factor=2",
                f"--tmpdirprefix={func_tmp_prefix}",
                *func_scripts,
            ]
            mutant_timeout_s = max(60.0, float(config.mutation_mutant_timeout_s))
            mutant_timeout_int = max(1, int(round(mutant_timeout_s)))
            safety_timeout_s = mutant_timeout_int + _MUTATION_SAFETY_TIMEOUT_PAD_S
            func_cmd_str = " ".join(shlex.quote(part) for part in func_cmd_parts)
            kill_cmd = (
                f"cmake --build {shlex.quote(str(mutation_build_dir))} --target bitcoind bitcoin-cli -j{config.build_jobs} "
                f"&& ({guard_prefix}"
                f"timeout --kill-after=5 {safety_timeout_s} {func_cmd_str})"
            )
            logger.info(
                "mutation_test: no mapped unit suites; using functional kill scripts=%s (timeout=%.0fs/mutant)",
                func_scripts,
                mutant_timeout_s,
            )
        else:
            test_bitcoin_bin = mutation_build_dir / "bin" / "test_bitcoin"
            if os.name == "nt" and not test_bitcoin_bin.exists():
                win_bin = Path(str(test_bitcoin_bin) + ".exe")
                if win_bin.exists():
                    test_bitcoin_bin = win_bin

            filtered_suites: list[str] = []
            if mapped_suites:
                valid_boost_names: set[str] | None = None
                try:
                    lc_rc, lc_out, lc_to, _ = _exec_subproc(
                        [str(test_bitcoin_bin), "--list_content"],
                        cwd=mutation_wt,
                        env=env,
                        timeout_s=min(30.0, max(1.0, deadline - time.monotonic())),
                        low_priority=True,
                    )
                    if not lc_to and lc_rc == 0 and lc_out.strip():
                        parsed_names = _parse_boost_list_content(lc_out)
                        if parsed_names:
                            valid_boost_names = parsed_names
                except OSError:
                    valid_boost_names = None

                filtered_suites = _filter_and_format_boost_run_tests(mapped_suites, valid_boost_names)
                if not filtered_suites and valid_boost_names is not None:
                    logger.warning(
                        "mutation_test skipped: none of mapped unit suites %s exist in %s",
                        mapped_suites,
                        test_bitcoin_bin,
                    )
                    res = _default_mutation_result(coverage_guided=coverage_guided)
                    res["elapsed_s"] = round(time.monotonic() - started, 3)
                    return res, False

            mutant_timeout_s = float(config.mutation_mutant_timeout_s)
            mutant_timeout_int = max(1, int(round(mutant_timeout_s)))
            safety_timeout_s = mutant_timeout_int + _MUTATION_SAFETY_TIMEOUT_PAD_S
            if filtered_suites:
                suite_cmds = " && ".join(
                    f"timeout --kill-after=5 {safety_timeout_s} "
                    f"{shlex.quote(str(test_bitcoin_bin))} --catch_system_error=no --run_test={shlex.quote(suite)}"
                    for suite in filtered_suites
                )
                kill_cmd = (
                    f"cmake --build {shlex.quote(str(mutation_build_dir))} --target test_bitcoin -j{config.build_jobs} "
                    f"&& ({guard_prefix}{suite_cmds})"
                )
            else:
                test_cmd_parts = [str(test_bitcoin_bin), "--catch_system_error=no"]
                test_cmd_str = " ".join(shlex.quote(part) for part in test_cmd_parts)
                kill_cmd = (
                    f"cmake --build {shlex.quote(str(mutation_build_dir))} --target test_bitcoin -j{config.build_jobs} "
                    f"&& ({guard_prefix}"
                    f"timeout --kill-after=5 {safety_timeout_s} {test_cmd_str})"
                )

        # Step 4: Analyze mutants per run_id
        mutant_timeout_int = max(1, int(round(mutant_timeout_s)))
        analyze_errors: list[str] = []
        analyze_oom = False
        analyze_oom_error = ""
        for rid in run_ids:
            rem = deadline - time.monotonic()
            if rem <= 0:
                any_timeout = True
                break
            analyze_cmd = [
                "bcore-mutation",
                "analyze",
                "--sqlite",
                str(tmp_db),
                "--run-id",
                str(rid),
                "--parallel",
                "1",
                "--jobs",
                str(config.build_jobs),
                "--timeout",
                str(mutant_timeout_int),
                "--survival-threshold",
                "1.0",
                "-c",
                kill_cmd,
            ]
            try:
                a_rc, a_out, a_to, _ = _exec_subproc(
                    analyze_cmd,
                    cwd=mutation_wt,
                    env=env,
                    timeout_s=min(float(config.mutation_timeout_s), max(1.0, rem)),
                    low_priority=True,
                )
            except OSError as exc:
                logger.warning("bcore-mutation analyze failed: %s", exc)
                analyze_errors.append(f"bcore-mutation analyze failed: {exc}")
                break
            if is_oom_guarded_result(a_rc, a_out, timed_out=a_to):
                analyze_oom = True
                err_tail = (a_out or "").strip()[-800:]
                logger.warning(
                    "bcore-mutation analyze hit OOM-GUARD (rc=%d) for run_id=%d: %s",
                    a_rc,
                    rid,
                    err_tail,
                )
                analyze_oom_error = (
                    f"bcore-mutation analyze exited {a_rc} (run_id={rid}): {err_tail}"
                    if "[OOM-GUARD]" in err_tail
                    else f"bcore-mutation analyze terminated by [OOM-GUARD] (rc={a_rc}, run_id={rid}): {err_tail}"
                )
                analyze_errors.append(analyze_oom_error)
                break
            if a_rc != 0 and not a_to:
                err_tail = (a_out or "").strip()[-800:]
                logger.warning(
                    "bcore-mutation analyze exited %d for run_id=%d: %s",
                    a_rc,
                    rid,
                    err_tail,
                )
                analyze_errors.append(f"bcore-mutation analyze exited {a_rc} (run_id={rid}): {err_tail}")
            if a_to:
                any_timeout = True
                break

        # Step 5: Query results from SQLite
        killed = 0
        survived = 0
        timeout_cnt = 0
        unviable = 0
        untested = 0
        survivors: list[dict[str, Any]] = []
        try:
            conn = sqlite3.connect(str(tmp_db))
            try:
                rows = conn.execute(
                    "SELECT id, file_path, operator, diff, command_to_test, status "
                    "FROM mutants WHERE status != 'skipped' ORDER BY id"
                ).fetchall()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            res = _default_mutation_result(coverage_guided=coverage_guided)
            res["ran"] = True
            res["ok"] = False
            res["timed_out"] = any_timeout
            res["oom_guarded"] = analyze_oom
            res["untested"] = scheduled_mutants
            res["error"] = (
                analyze_oom_error
                or (analyze_errors[0] if analyze_errors else f"mutation SQLite read failed: {exc}")
            )
            res["elapsed_s"] = round(time.monotonic() - started, 3)
            return res, any_timeout

        for row in rows:
            mid, fpath, operator, diff, cmd_to_test, status_val = row
            st = str(status_val or "").strip().lower()
            if st == "killed":
                killed += 1
            elif st == "survived":
                survived += 1
                survivors.append(
                    {
                        "id": int(mid),
                        "file_path": str(fpath or ""),
                        "operator": str(operator or ""),
                        "diff": str(diff or ""),
                        "command_to_test": str(cmd_to_test or ""),
                    }
                )
            elif st == "timeout":
                timeout_cnt += 1
            elif st in ("unviable", "unproductive", "error", "equivalent"):
                unviable += 1
            elif st in ("pending", "running"):
                untested += 1

        # Stage 2: Re-test unit-surviving mutants against fast functional scripts, prioritizing
        # RPC-path survivors (up to MAX_STAGE2_RPC_SURVIVORS) plus up to MAX_STAGE2_FUNC_SURVIVORS
        # non-RPC survivors (capped at MAX_MUTATION_SURVIVORS) under an explicit wall-clock deadline.
        stage2_killed = 0
        functional_only_kills: list[dict[str, Any]] = []
        stage2_tested_ids: set[int] = set()
        stage2_timed_out = False
        stage2_applicable = (
            (not use_functional_kill)
            and bool(survivors)
            and bool(func_scripts)
            and (not any_timeout)
            and (not analyze_oom)
        )
        if stage2_applicable and (deadline - time.monotonic()) <= 45.0:
            stage2_timed_out = True
        elif stage2_applicable:
            stage2_deadline = min(
                deadline - 20.0,
                time.monotonic() + float(config.mutation_timeout_s),
            )
            rpc_survivors = [
                m for m in survivors if _is_rpc_cpp_path(str(m.get("file_path") or ""))
            ]
            non_rpc_survivors = [
                m for m in survivors if not _is_rpc_cpp_path(str(m.get("file_path") or ""))
            ]
            stage2_candidates = (
                rpc_survivors[:MAX_STAGE2_RPC_SURVIVORS]
                + non_rpc_survivors[:MAX_STAGE2_FUNC_SURVIVORS]
            )[:MAX_MUTATION_SURVIVORS]

            stage2_ready = False
            cfg2_cmd = build_mutation_cmake_configure_cmd(
                mutation_wt,
                mutation_build_dir,
                config,
                enable_daemon=True,
            )
            try:
                rem2 = stage2_deadline - time.monotonic()
                if rem2 > 1.0:
                    c2_rc, _c2_out, c2_to, _ = _exec_subproc(
                        cfg2_cmd,
                        cwd=mutation_wt,
                        env=env,
                        timeout_s=min(float(config.mutation_timeout_s), max(1.0, rem2)),
                        low_priority=True,
                    )
                else:
                    c2_rc, c2_to = 1, True
            except OSError as exc:
                logger.warning("mutation_test Stage-2 configure unavailable: %s", exc)
                c2_rc, c2_to = 1, False
            if c2_to:
                stage2_timed_out = True

            if not c2_to and c2_rc == 0:
                rem2 = stage2_deadline - time.monotonic()
                if rem2 > 1.0:
                    try:
                        b2_rc, _b2_out, b2_to = _build_mutation_targets_with_oom_retry(
                            mutation_build_dir,
                            ("bitcoind", "bitcoin-cli"),
                            cwd=mutation_wt,
                            env=env,
                            config=config,
                            deadline=stage2_deadline,
                            label="mutation_test Stage-2 daemon build",
                        )
                        if b2_to:
                            stage2_timed_out = True
                        stage2_ready = (not b2_to) and (b2_rc == 0)
                    except OSError as exc:
                        logger.warning("mutation_test Stage-2 daemon build unavailable: %s", exc)
                else:
                    stage2_timed_out = True

            if stage2_ready:
                run_git(["reset", "--hard", "HEAD"], cwd=mutation_wt, timeout_s=60.0, check=False)
                test_runner_path = mutation_build_dir / "test" / "functional" / "test_runner.py"
                for mutant in stage2_candidates:
                    rem2 = stage2_deadline - time.monotonic()
                    if rem2 <= 1.0:
                        stage2_timed_out = True
                        break
                    diff_text = str(mutant.get("diff") or "")
                    if not diff_text:
                        continue
                    mut_id = mutant["id"]
                    mut_tmp = tmp_job_dir / f"mut_func_{mut_id}"
                    patch_file = tmp_job_dir / f"mut_{mut_id}.patch"
                    try:
                        patch_file.write_text(diff_text, encoding="utf-8")
                        ap_proc = run_git(
                            ["apply", "--whitespace=nowarn", str(patch_file)],
                            cwd=mutation_wt,
                            timeout_s=30.0,
                            check=False,
                        )
                        if ap_proc.returncode != 0:
                            logger.warning(
                                "mutation_test Stage-2 git apply failed for mutant %s (rc=%d)",
                                mut_id,
                                ap_proc.returncode,
                            )
                            continue
                        rem2 = stage2_deadline - time.monotonic()
                        if rem2 <= 1.0:
                            stage2_timed_out = True
                            break
                        try:
                            rb_rc, _rb_out, rb_to = _build_mutation_targets_with_oom_retry(
                                mutation_build_dir,
                                ("bitcoind", "bitcoin-cli"),
                                cwd=mutation_wt,
                                env=env,
                                config=config,
                                deadline=stage2_deadline,
                                label=f"mutation_test Stage-2 mutant {mut_id} rebuild",
                            )
                        except OSError as exc:
                            logger.warning("mutation_test Stage-2 rebuild error for mutant %s: %s", mut_id, exc)
                            continue
                        if rb_to:
                            stage2_timed_out = True
                            break
                        if rb_rc != 0:
                            continue

                        mut_tmp.mkdir(parents=True, exist_ok=True)
                        rem2 = stage2_deadline - time.monotonic()
                        if rem2 <= 1.0:
                            stage2_timed_out = True
                            break
                        try:
                            t_rc, t_out, t_to, _ = _invoke_exec_subproc(
                                [
                                    sys.executable,
                                    str(test_runner_path),
                                    "--jobs=1",
                                    "--timeout-factor=2",
                                    f"--tmpdirprefix={mut_tmp}",
                                    *func_scripts,
                                ],
                                cwd=mutation_wt,
                                env=env,
                                timeout_s=min(
                                    max(60.0, float(config.mutation_mutant_timeout_s)),
                                    max(1.0, rem2),
                                ),
                                low_priority=True,
                                max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                                max_vmem_mb=vmem_cap_mb,
                            )
                        except OSError as exc:
                            logger.warning("mutation_test Stage-2 functional run error for mutant %s: %s", mut_id, exc)
                            continue

                        if (not t_to) and (not _is_oom_guard(t_rc, t_out)):
                            stage2_tested_ids.add(mut_id)
                            if t_rc != 0:
                                functional_only_kills.append(
                                    {
                                        "id": mutant["id"],
                                        "file_path": mutant["file_path"],
                                        "operator": mutant["operator"],
                                        "diff": mutant["diff"],
                                        "killed_by_scripts": list(func_scripts),
                                    }
                                )
                                survivors.remove(mutant)
                                stage2_killed += 1
                                survived = max(0, survived - 1)
                        elif t_to and (stage2_deadline - time.monotonic()) <= 1.0:
                            stage2_timed_out = True
                    finally:
                        run_git(["reset", "--hard", "HEAD"], cwd=mutation_wt, timeout_s=60.0, check=False)
                        _remove_tree_safe(mut_tmp)
                        try:
                            patch_file.unlink(missing_ok=True)
                        except OSError:
                            pass

        stage2_tested = len(stage2_tested_ids)
        stage2_untested = 0
        if stage2_applicable:
            for m in survivors:
                is_tested = m["id"] in stage2_tested_ids
                m["stage2_status"] = "survived" if is_tested else "untested"
                if not is_tested:
                    stage2_untested += 1
            if stage2_untested > 0:
                # Prioritize Stage-2-confirmed survivors ahead of untested tail mutants
                # before truncating to MAX_MUTATION_SURVIVORS so confirmed gaps are never dropped.
                survivors.sort(key=lambda m: 0 if m.get("stage2_status") == "survived" else 1)
                logger.info(
                    "mutation_test Stage-2: evaluated=%d killed=%d untested=%d (deadline_hit=%s)",
                    stage2_tested,
                    stage2_killed,
                    stage2_untested,
                    stage2_timed_out,
                )

        survivors = survivors[:MAX_MUTATION_SURVIVORS]

        if use_functional_kill:
            killed_by_unit = 0
            killed_by_functional = killed
            killed = killed_by_functional
        else:
            killed_by_unit = killed
            killed_by_functional = stage2_killed
            killed = killed_by_unit + killed_by_functional

        total_mutants = killed + survived + timeout_cnt + unviable
        denom = killed + survived
        mutation_score = round(killed / denom, 3) if denom > 0 else 1.0
        aborted = bool(analyze_errors) or analyze_oom or (untested > 0)
        error_msg = ""
        if any_timeout:
            error_msg = "mutation analysis timed out"
        elif analyze_oom_error:
            error_msg = analyze_oom_error
        elif analyze_errors:
            error_msg = analyze_errors[0]
        elif untested > 0:
            error_msg = f"mutation analysis incomplete ({untested} mutant(s) untested)"

        return (
            {
                "ran": True,
                "ok": not (any_timeout or aborted),
                "timed_out": any_timeout,
                "oom_guarded": analyze_oom,
                "elapsed_s": round(time.monotonic() - started, 3),
                "total_mutants": total_mutants,
                "killed": killed,
                "killed_by_unit": killed_by_unit,
                "killed_by_functional": killed_by_functional,
                "survived": survived,
                "timeout": timeout_cnt,
                "unviable": unviable,
                "untested": untested,
                "mutation_score": mutation_score,
                "coverage_guided": coverage_guided,
                "survivors": survivors,
                "functional_only_kills": functional_only_kills,
                "stage2_tested": stage2_tested,
                "stage2_untested": stage2_untested,
                "stage2_timed_out": stage2_timed_out,
                "error": error_msg,
            },
            any_timeout,
        )
    finally:
        if mutation_wt.exists() and (mutation_wt / ".git").exists():
            try:
                run_git(["reset", "--hard", "HEAD"], cwd=mutation_wt, timeout_s=60.0, check=False)
                run_git(["clean", "-ffdx"], cwd=mutation_wt, timeout_s=60.0, check=False)
            except Exception:
                pass
        _remove_tree_safe(tmp_job_dir)
        _remove_tree_safe(mut_tmpdir)
