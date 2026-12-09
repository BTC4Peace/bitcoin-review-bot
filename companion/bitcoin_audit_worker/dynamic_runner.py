"""Dynamic build, sanitizer test, and parallel libFuzzer runner for bitcoin-audit-worker."""

from __future__ import annotations

import ast
import csv
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.git_sync import GitCloneManager, _remove_tree, isolated_git_env, run_git
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer

logger = logging.getLogger("bitcoin_audit_worker.dynamic")

DYNAMIC_SUITES = (
    "ctest_all",
    "unit_stress",
    "functional_all",
    "flake_stress",
    "fuzz_smoke",
    "draft_compile_check",
)
MAX_TAIL_BYTES = 8_192
MAX_DIFF_WARNINGS = 50
MAX_PATCH_BYTES = 1_048_576
JOB_RING_BUFFER_SIZE = 32
DEFAULT_SANITIZERS = "address,float-divide-by-zero,integer,undefined"
DEFAULT_LLVM_SYMBOLIZER = "/usr/bin/llvm-symbolizer"

_BOOST_SUITE_RE = re.compile(
    r"\bBOOST_(?:FIXTURE_TEST_SUITE|AUTO_TEST_SUITE)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_FUZZ_TARGET_RE = re.compile(
    r"\bFUZZ_TARGET(?:_INIT)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_CTEST_SUMMARY_RE = re.compile(
    r"(\d+)%\s+tests\s+passed,\s+(\d+)\s+tests\s+failed\s+out\s+of\s+(\d+)"
)
_CTEST_FAILED_LINE_RE = re.compile(r"^\s*\d+\s*-\s*([^\s(]+)")
_DIAG_LINE_RE = re.compile(r"^(.*?):(\d+):(?:\d+:)?\s*warning:\s*(.*)$", re.IGNORECASE)
_LIBFUZZER_DONE_RE = re.compile(r"Done\s+(\d+)\s+runs")
_LIBFUZZER_STAT_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")
_PURE_FUZZ_CPP_RE = re.compile(r"^src/test/fuzz/[^/]+\.cpp$")
_PURE_UNIT_CPP_RE = re.compile(r"^src/(?:test|wallet/test|qt/test)/[^/]+_tests\.cpp$")
_QT_UNIT_CPP_RE = re.compile(r"^src/qt/test/[^/]+_tests\.cpp$")
_QT_LOCALE_TS_RE = re.compile(r"^src/qt/locale/.+\.ts$")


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
    ccache_max_gb: int = 50
    build_jobs: int = 8
    link_jobs: int = 2
    sanitizers: str = DEFAULT_SANITIZERS
    ctest_jobs: int = 8
    ctest_timeout_s: float = 600.0
    unit_runs: int = 5
    unit_timeout_s: float = 300.0
    functional_jobs: int = 6
    functional_timeout_factor: int = 2
    functional_timeout_s: float = 1800.0
    flake_runs: int = 10
    flake_jobs: int = 4
    flake_timeout_s: float = 600.0
    fuzz_enabled: bool = True
    fuzz_jobs: int = 4
    fuzz_seconds_per_target: int = 30
    fuzz_pure_seconds_per_target: int = 60
    fuzz_rss_limit_mb: int = 8000
    fuzz_timeout_s: float = 600.0
    qa_assets_url: str = "https://github.com/bitcoin-core/qa-assets.git"
    overall_timeout_s: float = 2400.0
    warmup_repo_url: str = "https://github.com/bitcoin/bitcoin.git"
    warmup_branch: str = "master"


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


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


def build_sanitizer_env(worktree_dir: Path, config: DynamicConfig) -> dict[str, str]:
    """Build runtime environment with ASan/UBSan options, symbolizer, Qt minimal, and ccache."""
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = (
        "detect_leaks=0:"
        "detect_stack_use_after_return=1:"
        "check_initialization_order=1:"
        "strict_init_order=1:"
        "abort_on_error=1"
    )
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

    env["QT_QPA_PLATFORM"] = "minimal"
    env["CCACHE_DIR"] = str(config.ccache_dir)
    env["CCACHE_MAXSIZE"] = f"{config.ccache_max_gb}G"
    return env


def _wrap_low_priority(cmd: Sequence[str]) -> list[str]:
    """Wrap command with nice/ionice on POSIX when those binaries are available."""
    if os.name == "nt":
        return list(cmd)
    prefix: list[str] = []
    if shutil.which("nice"):
        prefix.extend(["nice", "-n", "10"])
    if shutil.which("ionice"):
        prefix.extend(["ionice", "-c", "3"])
    return [*prefix, *cmd]


def _run_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = False,
) -> tuple[int, str, bool, float]:
    """Run a subprocess with cross-platform process-group timeout termination."""
    actual_cmd = _wrap_low_priority(cmd) if low_priority else list(cmd)
    started = time.monotonic()
    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": dict(env) if env is not None else None,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(actual_cmd, **popen_kwargs)
    try:
        stdout, _ = proc.communicate(timeout=max(0.1, timeout_s))
        elapsed = round(time.monotonic() - started, 3)
        rc = proc.returncode if proc.returncode is not None else 0
        return rc, stdout or "", False, elapsed
    except subprocess.TimeoutExpired as exc:
        chunks: list[str] = []
        partial = getattr(exc, "stdout", None) or getattr(exc, "output", None)
        if isinstance(partial, bytes):
            chunks.append(partial.decode("utf-8", errors="replace"))
        elif isinstance(partial, str):
            chunks.append(partial)

        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                tail_out, _ = proc.communicate(timeout=3.0)
                if tail_out:
                    chunks.append(tail_out)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    tail_out, _ = proc.communicate(timeout=3.0)
                    if tail_out:
                        chunks.append(tail_out)
                except (subprocess.TimeoutExpired, OSError):
                    pass
        else:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                tail_out, _ = proc.communicate(timeout=3.0)
                if tail_out:
                    chunks.append(tail_out)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    tail_out, _ = proc.communicate(timeout=3.0)
                    if tail_out:
                        chunks.append(tail_out)
                except (subprocess.TimeoutExpired, OSError):
                    pass

        elapsed = round(time.monotonic() - started, 3)
        return -1, "".join(chunks), True, elapsed


def parse_test_runner_scripts(test_runner_path: Path) -> tuple[list[str], list[str]]:
    """Safely parse BASE_SCRIPTS and EXTENDED_SCRIPTS from test_runner.py using ast.parse."""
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

    def _resolve_scripts(node: ast.AST | None) -> list[str]:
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
            raw_items.extend(_resolve_scripts(node.left))
            raw_items.extend(_resolve_scripts(node.right))

        out: list[str] = []
        seen: set[str] = set()
        for item in raw_items:
            parts = item.strip().split()
            if not parts:
                continue
            script = parts[0]
            if script not in seen:
                seen.add(script)
                out.append(script)
        return out

    return (
        _resolve_scripts(list_nodes.get("BASE_SCRIPTS")),
        _resolve_scripts(list_nodes.get("EXTENDED_SCRIPTS")),
    )


def extract_boost_test_suites(cpp_path: Path) -> list[str]:
    """Extract all BOOST_FIXTURE_TEST_SUITE and BOOST_AUTO_TEST_SUITE names from a C++ file."""
    text = cpp_path.read_text(encoding="utf-8", errors="replace")
    return list(dict.fromkeys(_BOOST_SUITE_RE.findall(text)))


def extract_fuzz_targets(cpp_path: Path) -> list[str]:
    """Extract all FUZZ_TARGET and FUZZ_TARGET_INIT names from a C++ fuzz file."""
    text = cpp_path.read_text(encoding="utf-8", errors="replace")
    return list(dict.fromkeys(_FUZZ_TARGET_RE.findall(text)))


def _is_doc_or_non_code_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if path.startswith(("doc/", ".github/")):
        return True
    if path.lower().endswith(".md"):
        return True
    if name.startswith(("README", "COPYING", "SECURITY")):
        return True
    if _QT_LOCALE_TS_RE.fullmatch(path):
        return True
    return False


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
                "share/",
            )
        )
    )


def _touches_build_or_prod(path: str) -> bool:
    if path == "CMakeLists.txt" or path.endswith("/CMakeLists.txt"):
        return True
    if path.startswith(("cmake/", "depends/", "contrib/")):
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
      "empty", "docs", "functional_only", "framework_or_util",
      "fuzz_only", "unit_only", "full".
    """
    if draft_compile_check or has_patch:
        return "full"

    norm_files = list(dict.fromkeys(_normalize_rel_path(p) for p in changed_files if _normalize_rel_path(p)))
    if not norm_files:
        return "full" if has_prod_cpp_changes else "empty"

    if has_prod_cpp_changes:
        return "full"

    code_files = [p for p in norm_files if not _is_doc_or_non_code_path(p)]
    if not code_files:
        return "docs"

    if all(_PURE_FUZZ_CPP_RE.fullmatch(p) for p in code_files):
        return "fuzz_only"

    if all(_PURE_UNIT_CPP_RE.fullmatch(p) for p in code_files):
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
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g1",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g1",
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
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g1",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g1",
        "-DBUILD_FOR_FUZZING=ON",
        "-DSANITIZERS=fuzzer,address,undefined,float-divide-by-zero,integer",
        "-DAPPEND_CPPFLAGS=-DARENA_DEBUG -DDEBUG_LOCKORDER -DABORT_ON_FAILED_ASSUME",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def extract_diff_warnings(output: str, changed_files: Sequence[str]) -> list[str]:
    """Filter Clang/Ninja warning lines strictly matching paths in changed_files."""
    norm_changed = [_normalize_rel_path(p) for p in changed_files if _normalize_rel_path(p)]
    if not output or not norm_changed:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or "warning:" not in line.lower():
            continue
        norm_line = line.replace("\\", "/")
        match = _DIAG_LINE_RE.match(norm_line)
        if not match:
            continue
        diag_path = _normalize_rel_path(match.group(1))
        if any(diag_path == cf or diag_path.endswith("/" + cf) for cf in norm_changed):
            if line not in seen:
                seen.add(line)
                out.append(line)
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
            env=dict(env),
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
    # ccache 4.x: "Hits: 123 / 130 (94.62 %)" or older "cache hit rate ... 94.62%"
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


def _normalize_candidate_list(items: Any) -> list[str]:
    if not items or not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, str):
            val = item.strip()
        elif isinstance(item, Mapping):
            raw = item.get("test_id") or item.get("id") or item.get("name") or item.get("target") or ""
            val = str(raw).strip()
        else:
            val = str(item).strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _default_suites_payload(config: DynamicConfig, *, is_pure_fuzz: bool = False) -> dict[str, dict[str, Any]]:
    fuzz_secs = config.fuzz_pure_seconds_per_target if is_pure_fuzz else config.fuzz_seconds_per_target
    return {
        "ctest_all": {
            "ran": False,
            "ok": True,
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
            "runs_per_file": config.flake_runs,
            "elapsed_s": 0.0,
            "timed_out": False,
            "results": [],
        },
        "fuzz_smoke": {
            "ran": False,
            "ok": True,
            "seconds_per_target": fuzz_secs,
            "elapsed_s": 0.0,
            "timed_out": False,
            "results": [],
        },
    }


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
    for suite_res in suites.values():
        if suite_res.get("ran"):
            if not bool(suite_res.get("ok", False)) or bool(suite_res.get("timed_out", False)):
                return False
    return True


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
        parts.append("primary build failed")
    if fuzz_build.get("ran") and not fuzz_build.get("ok", True):
        parts.append("fuzz build failed")
    for name, res in suites.items():
        if not res.get("ran"):
            continue
        if res.get("timed_out"):
            parts.append(f"{name} timed out")
        elif not res.get("ok", True):
            parts.append(f"{name} failed")
    if status == "timed_out" and not any("timed out" in p for p in parts):
        parts.append("overall dynamic verification timeout exceeded")
    if not parts and error:
        return error.splitlines()[0][:200]
    return "; ".join(parts)


class DynamicRunner:
    """Executes dynamic CMake builds, sanitizer suites, and libFuzzer smoke tests."""

    def __init__(
        self,
        config: DynamicConfig,
        git_manager: GitCloneManager,
        static_analyzer: StaticAnalyzer | None = None,
    ) -> None:
        self.config = config
        self.git_manager = git_manager
        self.static_analyzer = static_analyzer
        self._corpora_lock = threading.Lock()

    def _has_warm_binaries(self) -> bool:
        bdir = self.config.build_dir
        has_bitcoind = (bdir / "bin" / "bitcoind").exists() or (bdir / "bin" / "bitcoind.exe").exists()
        has_runner = (bdir / "test" / "functional" / "test_runner.py").exists()
        has_cfg = (bdir / "test" / "config.ini").exists()
        return has_bitcoind and has_runner and has_cfg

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
        if timed_out or rc != 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": list(targets),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                    "diff_warnings": extract_diff_warnings(cfg_out, changed_files),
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
                    "skipped_no_cpp_changes": False,
                    "sanitizers": self.config.sanitizers,
                    "targets": list(targets),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                    "diff_warnings": [],
                    "error_tail": "overall timeout exceeded before primary build",
                },
                True,
            )

        build_cmd = ["cmake", "--build", str(self.config.build_dir)]
        if list(targets) == ["fuzz"]:
            build_cmd.extend(["--target", "fuzz"])
        rc, build_out, timed_out, _ = _run_subprocess(
            build_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        ok = (not timed_out) and (rc == 0)
        return (
            {
                "ran": True,
                "ok": ok,
                "skipped_no_cpp_changes": False,
                "sanitizers": self.config.sanitizers,
                "targets": list(targets),
                "elapsed_s": round(time.monotonic() - started, 3),
                "ccache_hit_rate": _query_ccache_hit_rate(env, worktree_dir),
                "diff_warnings": extract_diff_warnings(build_out, changed_files),
                "error_tail": "" if ok else _tail_utf8(build_out, MAX_TAIL_BYTES),
            },
            timed_out,
        )

    def _run_fuzz_build(
        self,
        worktree_dir: Path,
        *,
        deadline: float,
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
                    "elapsed_s": 0.0,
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
        if timed_out or rc != 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "elapsed_s": round(time.monotonic() - started, 3),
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
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "error_tail": "overall timeout exceeded before fuzz build",
                },
                True,
            )

        rc, build_out, timed_out, _ = _run_subprocess(
            ["cmake", "--build", str(self.config.fuzz_build_dir)],
            cwd=worktree_dir,
            env=env,
            timeout_s=max(1.0, rem),
            low_priority=True,
        )
        ok = (not timed_out) and (rc == 0)
        return (
            {
                "ran": True,
                "ok": ok,
                "elapsed_s": round(time.monotonic() - started, 3),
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
        fuzz_res, timed_out = self._run_fuzz_build(self.config.worktree_dir, deadline=deadline)
        if timed_out or not fuzz_res["ok"]:
            raise RuntimeError(fuzz_res.get("error_tail") or "Fuzz warm-up build failed")

    def _run_ctest_all(self, worktree_dir: Path, deadline: float) -> tuple[dict[str, Any], bool]:
        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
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
        env = build_sanitizer_env(worktree_dir, self.config)
        cmd = [
            "ctest",
            "--test-dir",
            str(self.config.build_dir),
            "--output-on-failure",
            "--no-tests=error",
            f"-j{self.config.ctest_jobs}",
        ]
        rc, out, timed_out, elapsed = _run_subprocess(
            cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=min(self.config.ctest_timeout_s, max(1.0, rem)),
        )
        total = 0
        passed = 0
        failed = 0
        m = _CTEST_SUMMARY_RE.search(out)
        if m:
            failed = int(m.group(2))
            total = int(m.group(3))
            passed = max(0, total - failed)

        failed_tests: list[str] = []
        in_failed_section = False
        for line in out.splitlines():
            if "The following tests FAILED:" in line:
                in_failed_section = True
                continue
            if in_failed_section:
                fm = _CTEST_FAILED_LINE_RE.match(line)
                if fm:
                    failed_tests.append(fm.group(1))
                elif not line.strip():
                    in_failed_section = False

        ok = (not timed_out) and (rc == 0) and (total > 0) and (failed == 0)
        return (
            {
                "ran": True,
                "ok": ok,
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

    def _run_unit_stress(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        deadline: float,
    ) -> tuple[dict[str, Any], bool]:
        boost_suites: list[str] = []
        seen_suites: set[str] = set()
        run_qt_tests = False

        for rel in changed_files:
            if _QT_UNIT_CPP_RE.fullmatch(rel):
                if (worktree_dir / rel).exists():
                    run_qt_tests = True
                continue
            if _PURE_UNIT_CPP_RE.fullmatch(rel):
                cpp_path = worktree_dir / rel
                if cpp_path.exists():
                    for suite_name in extract_boost_test_suites(cpp_path):
                        if suite_name not in seen_suites:
                            seen_suites.add(suite_name)
                            boost_suites.append(suite_name)

        if not boost_suites and not run_qt_tests:
            return (
                {
                    "ran": False,
                    "ok": True,
                    "runs_per_suite": self.config.unit_runs,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "results": [],
                },
                False,
            )

        started = time.monotonic()
        env = build_sanitizer_env(worktree_dir, self.config)
        results: list[dict[str, Any]] = []
        any_timeout = False

        test_bitcoin_bin = _resolve_binary(self.config.build_dir / "bin" / "test_bitcoin")
        for suite in boost_suites:
            s_started = time.monotonic()
            runs_done = 0
            passed_cnt = 0
            failed_cnt = 0
            tail = ""
            for _ in range(self.config.unit_runs):
                rem = self._remaining_s(deadline)
                if rem <= 0:
                    any_timeout = True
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
                rc, out, timed_out, _ = _run_subprocess(
                    cmd,
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(self.config.unit_timeout_s, max(1.0, rem)),
                )
                runs_done += 1
                if timed_out:
                    any_timeout = True
                    failed_cnt += 1
                    tail = _tail_utf8(out or "unit_stress run timed out", MAX_TAIL_BYTES)
                    break
                if rc == 0:
                    passed_cnt += 1
                else:
                    failed_cnt += 1
                    tail = _tail_utf8(out, MAX_TAIL_BYTES)
            results.append(
                {
                    "suite": suite,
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
            tail = ""
            for _ in range(self.config.unit_runs):
                rem = self._remaining_s(deadline)
                if rem <= 0:
                    any_timeout = True
                    failed_cnt += 1
                    runs_done += 1
                    tail = _tail_utf8("overall timeout exceeded during test_bitcoin-qt", MAX_TAIL_BYTES)
                    break
                rc, out, timed_out, _ = _run_subprocess(
                    [str(test_qt_bin)],
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(self.config.unit_timeout_s, max(1.0, rem)),
                )
                runs_done += 1
                if timed_out:
                    any_timeout = True
                    failed_cnt += 1
                    tail = _tail_utf8(out or "test_bitcoin-qt run timed out", MAX_TAIL_BYTES)
                    break
                if rc == 0:
                    passed_cnt += 1
                else:
                    failed_cnt += 1
                    tail = _tail_utf8(out, MAX_TAIL_BYTES)
            results.append(
                {
                    "suite": "test_bitcoin-qt",
                    "runs": runs_done,
                    "passed": passed_cnt,
                    "failed": failed_cnt,
                    "elapsed_s": round(time.monotonic() - qt_started, 3),
                    "failure_tail": tail,
                }
            )

        ok = (
            (not any_timeout)
            and bool(results)
            and all(r["failed"] == 0 and r["runs"] == self.config.unit_runs for r in results)
        )
        return (
            {
                "ran": True,
                "ok": ok,
                "runs_per_suite": self.config.unit_runs,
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
    ) -> tuple[dict[str, Any], bool]:
        rem = self._remaining_s(deadline)
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "total": 0,
                    "passed": 0,
                    "skipped": 0,
                    "failed": 0,
                    "elapsed_s": 0.0,
                    "timed_out": True,
                    "skipped_tests": [],
                    "failed_results": [],
                    "failure_tail": "overall timeout exceeded before functional_all",
                },
                True,
            )

        tmp_job_dir = self.config.tmp_dir / f"{job_id}_func"
        tmp_job_dir.mkdir(parents=True, exist_ok=True)
        csv_path = tmp_job_dir / "results.csv"
        runner_path = self.config.build_dir / "test" / "functional" / "test_runner.py"
        env = build_sanitizer_env(worktree_dir, self.config)
        cmd = [
            sys.executable,
            str(runner_path),
            "--extended",
            f"--jobs={self.config.functional_jobs}",
            f"--timeout-factor={self.config.functional_timeout_factor}",
            f"--tmpdirprefix={tmp_job_dir}",
            "--combinedlogslen=25",
            f"--resultsfile={csv_path}",
        ]
        try:
            rc, out, timed_out, elapsed = _run_subprocess(
                cmd,
                cwd=worktree_dir,
                env=env,
                timeout_s=min(self.config.functional_timeout_s, max(1.0, rem)),
            )
            passed = 0
            skipped = 0
            failed = 0
            skipped_tests: list[str] = []
            failed_results: list[dict[str, str]] = []

            if csv_path.exists():
                with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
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
                            passed += 1
                        elif low == "skipped":
                            skipped += 1
                            skipped_tests.append(test_name)
                        else:
                            failed += 1
                            failed_results.append({"test": test_name, "status": status_val})

            total = passed + skipped + failed
            ok = (not timed_out) and (rc == 0) and (total > 0) and (failed == 0)
            return (
                {
                    "ran": True,
                    "ok": ok,
                    "total": total,
                    "passed": passed,
                    "skipped": skipped,
                    "failed": failed,
                    "elapsed_s": elapsed,
                    "timed_out": timed_out,
                    "skipped_tests": skipped_tests,
                    "failed_results": failed_results,
                    "failure_tail": "" if ok else _tail_utf8(out, MAX_TAIL_BYTES),
                },
                timed_out,
            )
        finally:
            _remove_tree(tmp_job_dir)

    def _run_flake_stress(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        job_id: str,
        deadline: float,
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
        for rel in changed_files:
            if not _is_standalone_functional_py(rel):
                continue
            short_name = rel[len("test/functional/"):]
            if allowed_scripts and short_name not in allowed_scripts:
                continue
            if short_name not in seen_scripts:
                seen_scripts.add(short_name)
                scripts.append(short_name)

        if not scripts:
            return (
                {
                    "ran": False,
                    "ok": True,
                    "runs_per_file": self.config.flake_runs,
                    "elapsed_s": 0.0,
                    "timed_out": False,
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
                    "runs_per_file": self.config.flake_runs,
                    "elapsed_s": 0.0,
                    "timed_out": True,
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

        tmp_job_dir = self.config.tmp_dir / f"{job_id}_flake"
        tmp_job_dir.mkdir(parents=True, exist_ok=True)
        csv_path = tmp_job_dir / "flake_results.csv"
        env = build_sanitizer_env(worktree_dir, self.config)
        repeated_scripts = [s for s in scripts for _ in range(self.config.flake_runs)]
        cmd = [
            sys.executable,
            str(build_runner),
            f"--jobs={self.config.flake_jobs}",
            "--timeout-factor=2",
            f"--tmpdirprefix={tmp_job_dir}",
            "--combinedlogslen=25",
            f"--resultsfile={csv_path}",
            *repeated_scripts,
        ]
        try:
            rc, out, timed_out, elapsed = _run_subprocess(
                cmd,
                cwd=worktree_dir,
                env=env,
                timeout_s=min(self.config.flake_timeout_s, max(1.0, rem)),
            )
            agg: dict[str, dict[str, Any]] = {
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
                        entry = agg.setdefault(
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
                        entry["elapsed_s"] = round(entry["elapsed_s"] + dur, 3)
                        if status_val == "passed":
                            entry["passed"] += 1
                        elif status_val == "skipped":
                            entry["skipped"] += 1
                        else:
                            entry["failed"] += 1

            tail = _tail_utf8(out, MAX_TAIL_BYTES)
            results: list[dict[str, Any]] = []
            total_runs = 0
            for entry in agg.values():
                entry["skipped_all"] = entry["passed"] == 0 and entry["skipped"] > 0
                if entry["failed"] > 0 or ((timed_out or rc != 0) and entry["runs"] == 0):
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
                    "runs_per_file": self.config.flake_runs,
                    "elapsed_s": elapsed,
                    "timed_out": timed_out,
                    "results": results,
                },
                timed_out,
            )
        finally:
            _remove_tree(tmp_job_dir)

    def _ensure_seed_corpus(self, target: str) -> Path | None:
        nested_dir = self.config.fuzz_corpora_dir / "fuzz_corpora" / target
        direct_dir = self.config.fuzz_corpora_dir / target
        if nested_dir.is_dir() and any(nested_dir.iterdir()):
            return nested_dir
        if direct_dir.is_dir() and any(direct_dir.iterdir()):
            return direct_dir

        with self._corpora_lock:
            if nested_dir.is_dir() and any(nested_dir.iterdir()):
                return nested_dir
            if direct_dir.is_dir() and any(direct_dir.iterdir()):
                return direct_dir
            try:
                self.config.fuzz_corpora_dir.mkdir(parents=True, exist_ok=True)
                if not (self.config.fuzz_corpora_dir / ".git").exists():
                    run_git(
                        [
                            "clone",
                            "--depth=1",
                            "--filter=blob:none",
                            "--sparse",
                            "--",
                            self.config.qa_assets_url,
                            str(self.config.fuzz_corpora_dir),
                        ],
                        cwd=self.config.fuzz_corpora_dir.parent,
                        timeout_s=60.0,
                    )
                    run_git(
                        ["sparse-checkout", "init", "--cone"],
                        cwd=self.config.fuzz_corpora_dir,
                        timeout_s=30.0,
                    )
                run_git(
                    ["sparse-checkout", "add", f"fuzz_corpora/{target}"],
                    cwd=self.config.fuzz_corpora_dir,
                    timeout_s=60.0,
                )
            except Exception as exc:
                logger.debug("qa-assets sparse fetch failed for %s (using offline fallback): %s", target, exc)
                return None

            if nested_dir.is_dir() and any(nested_dir.iterdir()):
                return nested_dir
            return None

    def _collect_fuzz_targets(
        self,
        worktree_dir: Path,
        changed_files: Sequence[str],
        candidate_tests: Mapping[str, Any] | None,
    ) -> list[str]:
        targets: list[str] = []
        seen: set[str] = set()
        for rel in changed_files:
            if _PURE_FUZZ_CPP_RE.fullmatch(rel):
                cpp_path = worktree_dir / rel
                if cpp_path.exists():
                    for t in extract_fuzz_targets(cpp_path):
                        if t not in seen:
                            seen.add(t)
                            targets.append(t)
        if isinstance(candidate_tests, Mapping):
            for t in _normalize_candidate_list(candidate_tests.get("fuzz")):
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
        job_id: str,
        deadline: float,
    ) -> tuple[dict[str, Any], dict[str, Any], bool]:
        if not self.config.fuzz_enabled or not targets:
            return (
                {"ran": False, "ok": True, "elapsed_s": 0.0, "error_tail": ""},
                {
                    "ran": False,
                    "ok": True,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "results": [],
                },
                False,
            )

        fuzz_build, build_timed_out = self._run_fuzz_build(worktree_dir, deadline=deadline)
        if build_timed_out or not fuzz_build["ok"]:
            return (
                fuzz_build,
                {
                    "ran": False,
                    "ok": True,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "results": [],
                },
                build_timed_out,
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
                    "results": [],
                },
                True,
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
                    "results": [
                        {
                            "target": t,
                            "ok": False,
                            "seeded_corpus": False,
                            "runs": 0,
                            "elapsed_s": 0.0,
                            "failure_tail": _tail_utf8(list_out or "PRINT_ALL_FUZZ_TARGETS_AND_ABORT timed out", MAX_TAIL_BYTES),
                        }
                        for t in targets
                    ],
                },
                True,
            )
        if rc != 0:
            return (
                fuzz_build,
                {
                    "ran": True,
                    "ok": False,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "results": [
                        {
                            "target": targets[0],
                            "ok": False,
                            "seeded_corpus": False,
                            "runs": 0,
                            "elapsed_s": 0.0,
                            "failure_tail": _tail_utf8(list_out, MAX_TAIL_BYTES),
                        }
                    ],
                },
                False,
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
                    "results": [],
                },
                False,
            )

        tmp_job_dir = self.config.tmp_dir / f"{job_id}_fuzz"
        tmp_job_dir.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()

        def _exec_target(target: str) -> tuple[dict[str, Any], bool]:
            t_rem = self._remaining_s(deadline)
            if t_rem <= 0:
                return (
                    {
                        "target": target,
                        "ok": False,
                        "seeded_corpus": False,
                        "runs": 0,
                        "elapsed_s": 0.0,
                        "failure_tail": "overall timeout exceeded before fuzz target",
                    },
                    True,
                )
            seed_dir = self._ensure_seed_corpus(target)
            work_corpus = tmp_job_dir / "work" / target
            work_corpus.mkdir(parents=True, exist_ok=True)
            art_dir = tmp_job_dir / "artifacts" / target
            art_dir.mkdir(parents=True, exist_ok=True)
            t_env = dict(env)
            t_env["FUZZ"] = target
            cmd = [
                str(fuzz_bin),
                f"-max_total_time={seconds_per_target}",
                f"-rss_limit_mb={self.config.fuzz_rss_limit_mb}",
                "-reload=0",
                f"-artifact_prefix={art_dir}/",
                str(work_corpus),
            ]
            if seed_dir is not None:
                cmd.append(str(seed_dir))

            t_rc, t_out, t_timed_out, t_elapsed = _run_subprocess(
                cmd,
                cwd=worktree_dir,
                env=t_env,
                timeout_s=min(self.config.fuzz_timeout_s, max(1.0, t_rem)),
            )
            runs = 0
            done_matches = _LIBFUZZER_DONE_RE.findall(t_out)
            if done_matches:
                runs = int(done_matches[-1])
            else:
                stat_m = _LIBFUZZER_STAT_RE.search(t_out)
                if stat_m:
                    runs = int(stat_m.group(1))
            t_ok = (not t_timed_out) and (t_rc == 0)
            return (
                {
                    "target": target,
                    "ok": t_ok,
                    "seeded_corpus": seed_dir is not None,
                    "runs": runs,
                    "elapsed_s": t_elapsed,
                    "failure_tail": "" if t_ok else _tail_utf8(t_out, MAX_TAIL_BYTES),
                },
                t_timed_out,
            )

        try:
            with ThreadPoolExecutor(max_workers=max(1, self.config.fuzz_jobs)) as pool:
                outcomes = list(pool.map(_exec_target, valid_targets))
            results = [item[0] for item in outcomes]
            any_timeout = any(item[1] for item in outcomes)
            ok = (not any_timeout) and all(r["ok"] for r in results)
            return (
                fuzz_build,
                {
                    "ran": True,
                    "ok": ok,
                    "seconds_per_target": seconds_per_target,
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "timed_out": any_timeout,
                    "results": results,
                },
                any_timeout,
            )
        finally:
            _remove_tree(tmp_job_dir)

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
    ) -> dict[str, Any]:
        started = time.monotonic()
        deadline = started + self.config.overall_timeout_s
        suites_requested = list(dict.fromkeys(suites))
        is_draft_compile = "draft_compile_check" in suites_requested or bool(patch_text)

        build: dict[str, Any] = {
            "ran": False,
            "ok": True,
            "skipped_no_cpp_changes": False,
            "sanitizers": self.config.sanitizers,
            "targets": ["all"],
            "elapsed_s": 0.0,
            "ccache_hit_rate": "",
            "diff_warnings": [],
            "error_tail": "",
        }
        fuzz_build: dict[str, Any] = {
            "ran": False,
            "ok": True,
            "elapsed_s": 0.0,
            "error_tail": "",
        }
        suite_results = _default_suites_payload(self.config)
        patch_applied = False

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
            return {
                "job_id": job_id,
                "status": status,
                "all_passed": all_passed,
                "failure_summary": failure_summary,
                "repo_url": repo_url,
                "base_sha": base_sha,
                "head_sha": head_sha,
                "suites_requested": suites_requested,
                "patch_applied": patch_applied,
                "elapsed_s": round(time.monotonic() - started, 3),
                "error": error,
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
                apply_proc = subprocess.run(
                    [
                        "git",
                        "-c",
                        "core.fsmonitor=false",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "apply",
                        "--index",
                        "--whitespace=nowarn",
                        "-",
                    ],
                    cwd=str(wt),
                    input=patch_text,
                    env=isolated_git_env(),
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60.0,
                    check=False,
                )
            except subprocess.SubprocessError as exc:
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
                        merged_fuzz = list(
                            dict.fromkeys(
                                [
                                    *_normalize_candidate_list(effective_candidates.get("fuzz")),
                                    *_normalize_candidate_list(sa_cands.get("fuzz")),
                                ]
                            )
                        )
                        effective_candidates["fuzz"] = merged_fuzz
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

        # Effective classification for skip matrix (for draft_compile_check, compile is forced first,
        # then post-compile suite dispatch follows the patched diff class).
        change_class = classify_changed_files(
            norm_changed,
            has_prod_cpp_changes=has_prod_cpp_changes,
            draft_compile_check=False,
            has_patch=False,
        )
        suite_results["fuzz_smoke"]["seconds_per_target"] = (
            self.config.fuzz_pure_seconds_per_target
            if change_class == "fuzz_only" and not is_draft_compile
            else self.config.fuzz_seconds_per_target
        )

        if not is_draft_compile and change_class in ("empty", "docs"):
            build["skipped_no_cpp_changes"] = True
            return _finalize("completed")

        # 1. Primary Build / Fast-path Symlink Guard
        warm_ready = self._has_warm_binaries()
        if not is_draft_compile and change_class in ("functional_only", "framework_or_util") and warm_ready:
            build["ran"] = False
            build["ok"] = True
            build["skipped_no_cpp_changes"] = True
            ref_ok, ref_timed_out, ref_err = self._symlink_refresh_if_needed(wt, norm_changed, deadline)
            if not ref_ok:
                build["ok"] = False
                build["error_tail"] = ref_err
                return _finalize("timed_out" if ref_timed_out else "failed")
        else:
            targets = ["fuzz"] if (not is_draft_compile and change_class == "fuzz_only") else ["all"]
            build_res, build_timed_out = self._run_primary_build(
                wt,
                norm_changed,
                targets=targets,
                deadline=deadline,
            )
            build.update(build_res)
            if build_timed_out:
                return _finalize("timed_out")
            if not build["ok"]:
                return _finalize("failed")

        # Determine which suites are enabled by request + skip matrix.
        if suites_requested == ["draft_compile_check"]:
            requested_set = {"ctest_all", "unit_stress", "functional_all", "flake_stress", "fuzz_smoke"}
        else:
            requested_set = set(suites_requested)

        want_ctest = "ctest_all" in requested_set and (
            change_class in ("unit_only", "full")
            or (change_class == "framework_or_util" and any(p.startswith("test/util/") for p in norm_changed))
            or (is_draft_compile and change_class in ("empty", "docs") and has_prod_cpp_changes)
        )
        want_unit = "unit_stress" in requested_set and change_class in ("unit_only", "full")
        want_func = "functional_all" in requested_set and change_class in ("framework_or_util", "full")
        want_flake = "flake_stress" in requested_set and change_class in (
            "functional_only",
            "framework_or_util",
            "full",
        )
        want_fuzz = "fuzz_smoke" in requested_set and change_class in ("fuzz_only", "full")

        any_timeout = False

        if want_ctest:
            ctest_res, ctest_to = self._run_ctest_all(wt, deadline)
            suite_results["ctest_all"] = ctest_res
            if ctest_to:
                any_timeout = True

        if want_unit and not any_timeout:
            unit_res, unit_to = self._run_unit_stress(wt, norm_changed, deadline)
            suite_results["unit_stress"] = unit_res
            if unit_to:
                any_timeout = True

        if want_func and not any_timeout:
            func_res, func_to = self._run_functional_all(wt, job_id, deadline)
            suite_results["functional_all"] = func_res
            if func_to:
                any_timeout = True

        if want_flake and not any_timeout:
            flake_res, flake_to = self._run_flake_stress(wt, norm_changed, job_id, deadline)
            suite_results["flake_stress"] = flake_res
            if flake_to:
                any_timeout = True

        if want_fuzz and not any_timeout:
            targets = self._collect_fuzz_targets(wt, norm_changed, effective_candidates)
            secs = (
                self.config.fuzz_pure_seconds_per_target
                if change_class == "fuzz_only" and not is_draft_compile
                else self.config.fuzz_seconds_per_target
            )
            fb_res, fs_res, fuzz_to = self._run_fuzz_smoke(
                wt,
                targets,
                seconds_per_target=secs,
                job_id=job_id,
                deadline=deadline,
            )
            fuzz_build.update(fb_res)
            suite_results["fuzz_smoke"] = fs_res
            if fuzz_to:
                any_timeout = True

        if any_timeout:
            return _finalize("timed_out")
        if fuzz_build["ran"] and not fuzz_build["ok"]:
            return _finalize("failed")
        for sres in suite_results.values():
            if sres["ran"] and not sres["ok"]:
                return _finalize("failed")
        return _finalize("completed")


class DynamicJobManager:
    """Single-slot FIFO dynamic job queue and two-stage warm-up coordinator."""

    def __init__(
        self,
        config: DynamicConfig,
        git_manager: GitCloneManager,
        runner: DynamicRunner | None = None,
        static_analyzer: StaticAnalyzer | None = None,
    ) -> None:
        self.config = config
        self.git_manager = git_manager
        self.runner = runner or DynamicRunner(
            config,
            git_manager,
            static_analyzer=static_analyzer,
        )
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._state = "idle" if config.enabled else "disabled"
        self._warmed_sha = ""
        self._fuzz_warmed_sha = ""
        self._last_error = ""
        self._active_job_id = ""
        self._busy_or_warming = False
        self._warming_active = False
        self._queue: deque[tuple[str, dict[str, Any]]] = deque()
        self._jobs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._stop = False
        self._worker_thread: threading.Thread | None = None
        if config.enabled:
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="dynamic-job-worker",
                daemon=True,
            )
            self._worker_thread.start()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.config.enabled,
                "state": self._state,
                "warmed_sha": self._warmed_sha,
                "fuzz_warmed_sha": self._fuzz_warmed_sha,
                "sanitizers": self.config.sanitizers,
                "ccache_size_mb": _ccache_size_mb(self.config.ccache_dir) if self.config.enabled else 0.0,
                "active_job_id": self._active_job_id,
                "queued_jobs": len(self._queue),
                "last_error": self._last_error,
            }

    def start_warmup(self, *, async_: bool = True) -> dict[str, Any]:
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            if self._busy_or_warming or self._active_job_id or self._queue:
                raise DynamicConflictError("Worker is already warming up or executing a dynamic job.")
            self._busy_or_warming = True
            self._warming_active = True
            self._state = "warming"
            self._last_error = ""

        def _do_warmup() -> None:
            try:
                sha = self.git_manager.resolve_remote_head(
                    self.config.warmup_repo_url,
                    self.config.warmup_branch,
                )
                self.runner.warm_stage_primary(self.config.warmup_repo_url, sha)
                with self._lock:
                    self._warmed_sha = sha
                    if not self._active_job_id:
                        self._state = "ready"
            except Exception as exc:
                logger.exception("Dynamic primary warm-up failed: %s", exc)
                with self._lock:
                    self._state = "error"
                    self._last_error = str(exc)
                    self._warming_active = False
                    self._busy_or_warming = bool(self._active_job_id or self._queue)
                    self._cond.notify_all()
                return

            if self.config.fuzz_enabled:
                try:
                    self.runner.warm_stage_fuzz()
                    with self._lock:
                        self._fuzz_warmed_sha = sha
                except Exception as exc:
                    logger.warning("Dynamic fuzz warm-up failed (primary remains ready): %s", exc)
                    with self._lock:
                        self._last_error = f"Fuzz warm-up failed: {exc}"

            with self._lock:
                self._warming_active = False
                self._busy_or_warming = bool(self._active_job_id or self._queue)
                self._cond.notify_all()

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
    ) -> dict[str, Any]:
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            if self._busy_or_warming or self._active_job_id or self._queue:
                raise DynamicConflictError("Cannot clear cache while warming up or running a dynamic job.")

            if clear_build:
                _remove_tree(self.config.build_dir)
                self.config.build_dir.mkdir(parents=True, exist_ok=True)
                self._warmed_sha = ""
            if clear_fuzz_build:
                _remove_tree(self.config.fuzz_build_dir)
                self.config.fuzz_build_dir.mkdir(parents=True, exist_ok=True)
                self._fuzz_warmed_sha = ""
            if clear_ccache:
                _remove_tree(self.config.ccache_dir)
                self.config.ccache_dir.mkdir(parents=True, exist_ok=True)
            if clear_fuzz_corpora:
                _remove_tree(self.config.fuzz_corpora_dir)
                self.config.fuzz_corpora_dir.mkdir(parents=True, exist_ok=True)

            if clear_build and not self._warmed_sha:
                self._state = "idle"
            self._last_error = ""

        return {
            "status": "cleared",
            "cleared_build": bool(clear_build),
            "cleared_fuzz_build": bool(clear_fuzz_build),
            "cleared_ccache": bool(clear_ccache),
            "cleared_fuzz_corpora": bool(clear_fuzz_corpora),
        }

    def submit_job(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not self.config.enabled:
                raise DynamicDisabledError("Dynamic verification is disabled on this worker.")
            job_id = uuid.uuid4().hex
            initial_record: dict[str, Any] = {
                "job_id": job_id,
                "status": "queued",
                "all_passed": False,
                "failure_summary": "",
                "repo_url": params["repo_url"],
                "base_sha": params["base_sha"],
                "head_sha": params["head_sha"],
                "suites_requested": list(params["suites"]),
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
                    "error_tail": "",
                },
                "fuzz_build": {
                    "ran": False,
                    "ok": True,
                    "elapsed_s": 0.0,
                    "error_tail": "",
                },
                "suites": _default_suites_payload(self.config),
            }
            self._store_job_locked(job_id, initial_record)
            self._queue.append((job_id, params))
            self._busy_or_warming = True
            self._cond.notify_all()
            return {"job_id": job_id, "status": "queued"}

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
        with self._lock:
            self._stop = True
            self._cond.notify_all()
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)

    def _worker_loop(self) -> None:
        while True:
            with self._lock:
                while not self._stop and (self._warming_active or not self._queue):
                    self._cond.wait(timeout=0.5)
                if self._stop:
                    return
                job_id, params = self._queue.popleft()
                self._active_job_id = job_id
                self._busy_or_warming = True
                self._state = "busy"
                existing = self._jobs.get(job_id)
                if existing is not None:
                    existing["status"] = "running"

            try:
                result = self.runner.run_job(job_id=job_id, **params)
            except Exception as exc:
                logger.exception("Unhandled error in dynamic job %s: %s", job_id, exc)
                result = {
                    "job_id": job_id,
                    "status": "failed",
                    "all_passed": False,
                    "failure_summary": str(exc)[:200],
                    "repo_url": params["repo_url"],
                    "base_sha": params["base_sha"],
                    "head_sha": params["head_sha"],
                    "suites_requested": list(params["suites"]),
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
                        "error_tail": _tail_utf8(str(exc), MAX_TAIL_BYTES),
                    },
                    "fuzz_build": {
                        "ran": False,
                        "ok": True,
                        "elapsed_s": 0.0,
                        "error_tail": "",
                    },
                    "suites": _default_suites_payload(self.config),
                }

            with self._lock:
                self._store_job_locked(job_id, result)
                self._active_job_id = ""
                if not result.get("all_passed") and result.get("error"):
                    self._last_error = str(result["error"])[:300]
                self._busy_or_warming = self._warming_active or bool(self._queue)
                if not self._busy_or_warming:
                    self._state = (
                        "ready"
                        if (self._warmed_sha or self.runner._has_warm_binaries())
                        else "idle"
                    )
                self._cond.notify_all()
