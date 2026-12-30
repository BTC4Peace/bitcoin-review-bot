"""Deep 2-stage fuzzing, Valgrind replay, LLVM diff coverage, idle fuzzer, and eval sandbox."""

from __future__ import annotations

import base64
import datetime
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.git_sync import GitCloneManager, _remove_tree, run_git
from bitcoin_audit_worker.proc_utils import (
    DEFAULT_ACTIVE_OOM_WAIT_S,
    DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_TEST_MAX_FILE_SIZE_MB,
    OOM_GUARD_RETURN_CODE,
    _BoundedTailBuffer,
    _kill_process_group,
    call_with_supported_kwargs,
    is_host_memory_oom_guarded,
    is_oom_guarded_result,
    register_active_child_pid,
    scrub_subprocess_env,
    short_job_tmp_dir,
    step_down_build_jobs,
    unregister_active_child_pid,
)

logger = logging.getLogger("bitcoin_audit_worker.fuzz_deep")

MAX_TAIL_BYTES = 8_192
MAX_MINIMIZED_B64_BYTES = 2048
MAX_VALGRIND_SEEDS_PER_TARGET = 64
MIN_VALGRIND_SEEDS_PER_TARGET = 16
VALGRIND_TOTAL_SEED_BUDGET = 640
MIN_FUZZ_LIVE_SECONDS_PER_TARGET = 15
FUZZ_SMOKE_TOTAL_BUDGET_S = 1500.0
FUZZ_DOWNSTREAM_RESERVE_MAX_S = 1800.0
FUZZ_DOWNSTREAM_RESERVE_FRAC = 0.35
FUZZ_PER_TARGET_OVERHEAD_S = 15.0
MAX_INLINE_CORPUS_SEEDS = 1000
MAX_INLINE_DISCOVERED_SEEDS = 1000
DISCOVERED_COMPACT_MAX_FILES = 1000
DISCOVERED_COMPACT_MAX_BYTES = 8 * 1024 * 1024
SLOW_INLINE_CORPUS_SEEDS = 200
SLOW_FUZZ_REPLAY_THRESHOLD_S = 30.0
SLOW_FUZZ_REPLAY_MIN_S = 3.0
SLOW_FUZZ_MS_PER_SEED_THRESHOLD = 2.5
MAX_FUZZ_SMOKE_TARGETS = 12
MAX_INLINE_CORPUS_BYTES = 4 * 1024 * 1024
MAX_NONDET_SEEDS_PER_TARGET = 128
MIN_NONDET_SEEDS_PER_TARGET = 16
NONDET_REPLAY_TARGET_S = 30.0
NONDET_REPLAY_TIMEOUT_S = 120.0
NONDET_STAGE_B_SPEED_FACTOR = 6.0
NONDET_COV_SPEED_FACTOR = 15.0
_LLVM_COV_EXPORT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_FUZZ_COVERAGE_TARGET_TIMEOUT_S = 300.0
_SAFE_FUZZ_TARGET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_EVAL_TARGET_RE = _SAFE_FUZZ_TARGET_RE
_EVAL_CRASH_MARKER_RE = re.compile(
    r"(?:==\d+==[ \t]*ERROR:(?![ \t]*libFuzzer:(?:[ \t]*(?i:timeout\b)|[ \t]*(?:[\r\n\v\f]|$)))[ \t]*\S"
    r"|SUMMARY:[ \t]*libFuzzer:(?![ \t]*(?i:timeout\b))[ \t]*\S"
    r"|(?:Address|UndefinedBehavior|Thread|Memory|Leak|HWAddress)Sanitizer(?::|[ \t]+CHECK failed\b)"
    r"|runtime error:|DEADLYSIGNAL|\bSIGSEGV\b|\bSIGABRT\b"
    r"|Assertion .* failed|Check failed"
    r"|(?:(?:^|[\r\n])[ \t]*|:[ \t]+)`(?=[ \t]*[^`\s])[^`\r\n]+`[ \t]+check failed\b"
    r"|(?:^|\s|[/\\])(?:src|test)[/\\][^\s:]{1,256}\.(?:cpp|cc|cxx|c|h|hpp|hh):\d+[ \t]+\S[^\r\n]{0,1023}:[ \t]+unreachable\."
    r"|stack-overflow|heap-use-after-free|heap-buffer-overflow)"
)
_LIBFUZZER_DONE_RE = re.compile(r"Done\s+(\d+)\s+runs")
_LIBFUZZER_STAT_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")
_COV_IGNORE_REGEX = r"(^|/)(src/crc32c/|src/leveldb/|src/minisketch/|src/secp256k1/|src/test/)"
_CPP_COMMENT_STRIP_SUFFIXES: tuple[str, ...] = (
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
_RAW_STRING_PREFIXES: tuple[str, ...] = ("u8R\"", "uR\"", "UR\"", "LR\"", "R\"")
_NORMAL_STRING_PREFIXES: tuple[str, ...] = ("u8\"", "u\"", "U\"", "L\"")
_CHAR_LITERAL_PREFIXES: tuple[str, ...] = ("u8'", "u'", "U'", "L'")
_RAW_DELIM_FORBIDDEN = frozenset(" ()\\\t\v\f\n")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_NUMBER_BODY_CHARS = frozenset("0123456789abcdefABCDEFxXbBeEpPuUlL.")


def _is_cpp_line_continuation(src: str, pos: int) -> bool:
    """Return True if src[pos] == '\\\\' followed only by optional spaces/tabs before newline."""
    j = pos + 1
    n_src = len(src)
    while j < n_src and src[j] in (" ", "\t"):
        j += 1
    return j < n_src and src[j] == "\n"


def _is_cpp_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _strip_cpp_comments_core(
    text: str,
) -> tuple[list[str], set[int], set[int], str] | None:
    """Core single-pass C/C++ comment stripper preserving literals and 1-based line alignment.

    Returns (stripped_lines, literal_lines, phase3_continued_literal_lines, phase3_text):
      - stripped_lines: 1-based line-aligned lines with comments removed.
      - literal_lines: 1-based line numbers (in stripped_lines) touched by any string/char/raw-string literal.
      - phase3_continued_literal_lines: 1-based line numbers (in phase3_text) that begin inside an
        open multi-line raw string or backslash-continued string/char literal.
      - phase3_text: ISO C++ [lex.phases] phase-3 comment-stripped text where every
        /* ... */ comment (including multi-line) is replaced by a single space (no newline),
        while real newlines outside comments are preserved.
    Returns None (fail-safe) on unclosed comments/literals or backslash continuations
    touching comments.
    """
    if not text:
        return [], set(), set(), ""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    n = len(norm)
    lines: list[str] = []
    cur: list[str] = []
    phase3: list[str] = []
    literal_lines: set[int] = set()
    phase3_continued_literal_lines: set[int] = set()
    line_no = 1
    phase3_line_no = 1
    in_number = False
    i = 0

    def _scan_quoted(prefix: str, quote_ch: str) -> bool:
        nonlocal i, line_no, phase3_line_no, in_number, cur
        in_number = False
        cur.append(prefix)
        phase3.append(prefix)
        literal_lines.add(line_no)
        i += len(prefix)
        while i < n:
            c = norm[i]
            if c == "\\":
                if i + 1 >= n:
                    return False
                c2 = norm[i + 1]
                if c2 == "\n":
                    cur.append("\\")
                    phase3.append("\\\n")
                    literal_lines.add(line_no)
                    lines.append("".join(cur))
                    cur = []
                    line_no += 1
                    phase3_line_no += 1
                    literal_lines.add(line_no)
                    phase3_continued_literal_lines.add(phase3_line_no)
                else:
                    cur.append("\\")
                    cur.append(c2)
                    phase3.append("\\")
                    phase3.append(c2)
                    literal_lines.add(line_no)
                i += 2
                continue
            if c == "\n":
                return False
            cur.append(c)
            phase3.append(c)
            literal_lines.add(line_no)
            i += 1
            if c == quote_ch:
                return True
        return False

    while i < n:
        ch = norm[i]

        if ch == "\n":
            lines.append("".join(cur))
            cur = []
            phase3.append("\n")
            line_no += 1
            phase3_line_no += 1
            in_number = False
            i += 1
            continue

        if ch == "/":
            in_number = False
            if i + 1 < n and norm[i + 1] == "/":
                i += 2
                while i < n and norm[i] != "\n":
                    if norm[i] == "\\" and _is_cpp_line_continuation(norm, i):
                        return None
                    i += 1
                continue
            if i + 1 < n and norm[i + 1] == "*":
                cur.append(" ")
                phase3.append(" ")
                i += 2
                closed = False
                while i < n:
                    if norm[i] == "\\" and _is_cpp_line_continuation(norm, i):
                        return None
                    if norm[i] == "*" and i + 1 < n and norm[i + 1] == "/":
                        i += 2
                        closed = True
                        break
                    if norm[i] == "\n":
                        lines.append("".join(cur))
                        cur = []
                        line_no += 1
                    i += 1
                if not closed:
                    return None
                continue
            if i + 1 < n and norm[i + 1] == "\\" and _is_cpp_line_continuation(norm, i + 1):
                return None
            cur.append(ch)
            phase3.append(ch)
            i += 1
            continue

        prev_is_ident = i > 0 and _is_cpp_ident_char(norm[i - 1])
        if not prev_is_ident and ch in ("R", "u", "U", "L"):
            matched_raw = ""
            for pref in _RAW_STRING_PREFIXES:
                if norm.startswith(pref, i):
                    matched_raw = pref
                    break
            if matched_raw:
                in_number = False
                delim_start = i + len(matched_raw)
                paren_idx = norm.find("(", delim_start)
                if paren_idx == -1:
                    return None
                delim = norm[delim_start:paren_idx]
                if len(delim) > 16 or any(c in _RAW_DELIM_FORBIDDEN for c in delim):
                    return None
                close_seq = f"){delim}\""
                close_idx = norm.find(close_seq, paren_idx + 1)
                if close_idx == -1:
                    return None
                end_idx = close_idx + len(close_seq)
                raw_chunk = norm[i:end_idx]
                phase3.append(raw_chunk)
                parts = raw_chunk.split("\n")
                for p_idx, part in enumerate(parts):
                    if p_idx > 0:
                        lines.append("".join(cur))
                        cur = []
                        line_no += 1
                        phase3_line_no += 1
                        phase3_continued_literal_lines.add(phase3_line_no)
                    cur.append(part)
                    literal_lines.add(line_no)
                i = end_idx
                continue

            matched_str = ""
            for pref in _NORMAL_STRING_PREFIXES:
                if norm.startswith(pref, i):
                    matched_str = pref
                    break
            if matched_str:
                if not _scan_quoted(matched_str, "\""):
                    return None
                continue

            matched_chr = ""
            for pref in _CHAR_LITERAL_PREFIXES:
                if norm.startswith(pref, i):
                    matched_chr = pref
                    break
            if matched_chr:
                if not _scan_quoted(matched_chr, "'"):
                    return None
                continue

        if ch == "\"":
            if not _scan_quoted("\"", "\""):
                return None
            continue

        if ch == "'":
            if in_number and i + 1 < n and norm[i + 1] in _HEX_DIGITS:
                cur.append(ch)
                phase3.append(ch)
                i += 1
                continue
            if not _scan_quoted("'", "'"):
                return None
            continue

        if not in_number:
            if ch.isdigit() and not prev_is_ident:
                in_number = True
        else:
            if ch not in _NUMBER_BODY_CHARS:
                in_number = False

        cur.append(ch)
        phase3.append(ch)
        i += 1

    if not norm.endswith("\n"):
        lines.append("".join(cur))
    return lines, literal_lines, phase3_continued_literal_lines, "".join(phase3)


def strip_cpp_comments_with_lines(text: str) -> tuple[list[str], set[int]] | None:
    """Strip C/C++ // and /* ... */ comments while preserving 1-based line alignment and literals.

    Returns (stripped_lines, literal_lines) where `stripped_lines` aligns 1-to-1 with original
    lines and `literal_lines` holds 1-based line numbers touched by string/char/raw-string
    literals. Returns None (fail-safe) on unclosed comments/literals or backslash line
    continuations touching comments.
    """
    core = _strip_cpp_comments_core(text)
    if core is None:
        return None
    return core[0], core[1]


def filter_cpp_comment_and_blank_lines(
    worktree_dir: Path | None,
    norm_rel: str,
    chg_set: set[int],
) -> set[int]:
    """Exclude pure C/C++ comment and blank lines when `worktree_dir / norm_rel` exists on disk.

    Leaves `chg_set` untouched when the file is absent (e.g. unit-test mock fixtures), non-C++,
    or fails safe during comment lexing.
    """
    if worktree_dir is None or not norm_rel or not chg_set:
        return set(chg_set)
    if not norm_rel.lower().endswith(_CPP_COMMENT_STRIP_SUFFIXES):
        return set(chg_set)
    try:
        wt_resolved = _strip_win_extended_prefix(worktree_dir.resolve())
        cand = _strip_win_extended_prefix((worktree_dir / norm_rel).resolve())
        if not cand.is_relative_to(wt_resolved) or not cand.is_file():
            return set(chg_set)
        text = cand.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set(chg_set)

    stripped = strip_cpp_comments_with_lines(text)
    if stripped is None:
        return set(chg_set)
    stripped_lines, literal_lines = stripped
    line_count = len(stripped_lines)
    return {
        ln
        for ln in chg_set
        if ln > line_count or ln in literal_lines or bool(stripped_lines[ln - 1].strip())
    }


def is_safe_fuzz_target(target: str) -> bool:
    """Return True if target is a strict single-segment fuzz target name (no traversal or leading '-')."""
    if not isinstance(target, str) or not target:
        return False
    if ".." in target or "/" in target or "\\" in target:
        return False
    return _SAFE_FUZZ_TARGET_RE.fullmatch(target) is not None


def _strip_win_extended_prefix(path: Path) -> Path:
    """Strip Windows extended-length \\\\?\\ prefix so resolve() comparisons stay consistent."""
    if os.name == "nt":
        raw = str(path)
        if raw.startswith(("\\\\?\\", "//?/")):
            return Path(raw[4:])
    return path


def _safe_child_path(base_dir: Path, *parts: str) -> Path:
    """Resolve base_dir / parts and verify the result stays strictly inside base_dir."""
    base_resolved = _strip_win_extended_prefix(base_dir.resolve())
    child = base_dir.joinpath(*parts)
    child_resolved = _strip_win_extended_prefix(child.resolve())
    if child_resolved == base_resolved or not child_resolved.is_relative_to(base_resolved):
        raise ValueError(f"Path {child!r} escapes base directory {base_dir!r}")
    return child


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def normalize_cov_path(raw_path: str, worktree_dir: Path | None = None) -> str:
    """Normalize an llvm-cov exported filename to repo-relative POSIX path (e.g. src/...)."""
    norm = (raw_path or "").replace("\\", "/").strip()
    if worktree_dir is not None:
        wt_prefix = str(worktree_dir).replace("\\", "/").rstrip("/") + "/"
        if norm.startswith(wt_prefix):
            return _normalize_rel_path(norm[len(wt_prefix):])
        if os.name == "nt" or (len(wt_prefix) >= 2 and wt_prefix[1] == ":"):
            if norm.lower().startswith(wt_prefix.lower()):
                return _normalize_rel_path(norm[len(wt_prefix):])
    idx = norm.find("/src/")
    if idx != -1:
        return _normalize_rel_path(norm[idx + 1:])
    if norm.startswith("src/"):
        return _normalize_rel_path(norm)
    return _normalize_rel_path(norm)


def _tail_utf8(text: str, max_bytes: int = MAX_TAIL_BYTES) -> str:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner._tail_utf8(text, max_bytes)


def _resolve_binary(base_path: Path) -> Path:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner._resolve_binary(base_path)


def _build_sanitizer_env(
    worktree_dir: Path,
    config: Any,
    *,
    detect_leaks: bool = False,
) -> dict[str, str]:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner.build_sanitizer_env(worktree_dir, config, detect_leaks=detect_leaks)


def _probe_lsan_supported(probe_binary: Path, worktree_dir: Path, config: Any) -> bool:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner.probe_lsan_supported(probe_binary, worktree_dir, config)


def wait_for_host_memory(
    min_host_free_ram_gb: float,
    *,
    max_wait_s: float = 30.0,
    suite_name: str = "",
) -> tuple[bool, str]:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner.wait_for_host_memory(
        min_host_free_ram_gb,
        max_wait_s=max_wait_s,
        suite_name=suite_name,
    )


_SEED_CORPUS_FILES_RE = re.compile(r"INFO:\s+seed corpus:\s+files:\s+(\d+)")


def _parse_libfuzzer_seed_count(output: str) -> int:
    m = _SEED_CORPUS_FILES_RE.search(output or "")
    if not m:
        return 0
    try:
        return int(m.group(1))
    except ValueError:
        return 0


def _exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    max_capture_bytes: int | None = None,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    from bitcoin_audit_worker import dynamic_runner

    return call_with_supported_kwargs(
        dynamic_runner._run_subprocess,
        cmd,
        optional_kwargs={
            "max_capture_bytes": max_capture_bytes,
            "max_file_size_mb": max_file_size_mb,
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
    max_capture_bytes: int | None = None,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    return call_with_supported_kwargs(
        _exec_subproc,
        cmd,
        optional_kwargs={
            "max_capture_bytes": max_capture_bytes,
            "max_file_size_mb": max_file_size_mb,
        },
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


def build_fuzz_nosan_cmake_configure_cmd(
    worktree_dir: Path,
    fuzz_nosan_build_dir: Path,
    config: Any,
) -> list[str]:
    """Build CMake configure command for fast libFuzzer-nosan idle exploration."""
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(fuzz_nosan_build_dir),
        "-G",
        "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DBUILD_FOR_FUZZING=ON",
        "-DSANITIZERS=fuzzer",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def build_valgrind_cmake_configure_cmd(
    worktree_dir: Path,
    valgrind_build_dir: Path,
    config: Any,
) -> list[str]:
    """Build CMake configure command for non-sanitizer fuzz binary replayed under Valgrind."""
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(valgrind_build_dir),
        "-G",
        "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DBUILD_FOR_FUZZING=ON",
        "-DBUILD_GUI=OFF",
        "-DWITH_USDT=OFF",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def build_cov_cmake_configure_cmd(
    worktree_dir: Path,
    cov_build_dir: Path,
    config: Any,
) -> list[str]:
    """Build CMake configure command for LLVM source-based coverage fuzz binary."""
    return [
        "cmake",
        "-S",
        str(worktree_dir),
        "-B",
        str(cov_build_dir),
        "-G",
        "Ninja",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
        "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
        "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS=-fprofile-instr-generate -fcoverage-mapping",
        "-DCMAKE_CXX_FLAGS=-fprofile-instr-generate -fcoverage-mapping",
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
        "-DBUILD_FOR_FUZZING=ON",
        f"-DCMAKE_JOB_POOLS=compile={config.build_jobs};link={config.link_jobs}",
        "-DCMAKE_JOB_POOL_COMPILE=compile",
        "-DCMAKE_JOB_POOL_LINK=link",
    ]


def _find_dict_file(corpora_dir: Path, target: str) -> Path | None:
    if not is_safe_fuzz_target(target):
        return None
    dicts_dir = corpora_dir / "fuzz_dicts"
    if not dicts_dir.is_dir():
        return None
    for name in (f"{target}.dict", target):
        try:
            cand = _safe_child_path(dicts_dir, name)
        except ValueError:
            continue
        if cand.is_file():
            return cand
    return None


def _find_seed_dir(corpora_dir: Path, target: str) -> Path | None:
    if not is_safe_fuzz_target(target):
        return None
    try:
        nested = _safe_child_path(corpora_dir, "fuzz_corpora", target)
        if nested.is_dir() and any(nested.iterdir()):
            return nested
    except ValueError:
        pass
    try:
        direct = _safe_child_path(corpora_dir, target)
        if direct.is_dir() and any(direct.iterdir()):
            return direct
    except ValueError:
        pass
    return None


def ensure_fuzz_corpus_and_dicts(
    target: str,
    config: Any,
    corpora_lock: threading.Lock,
) -> tuple[Path | None, Path | None]:
    """Ensure qa-assets fuzz_corpora/<target> and fuzz_dicts/ are fetched lazily under lock."""
    if not is_safe_fuzz_target(target):
        logger.warning("Refusing fuzz corpus fetch for unsafe target name: %r", target)
        return None, None
    corpora_dir = Path(config.fuzz_corpora_dir)
    seed_dir = _find_seed_dir(corpora_dir, target)
    dict_file = _find_dict_file(corpora_dir, target)
    if seed_dir is not None and (corpora_dir / "fuzz_dicts").is_dir():
        return seed_dir, dict_file

    with corpora_lock:
        seed_dir = _find_seed_dir(corpora_dir, target)
        dict_file = _find_dict_file(corpora_dir, target)
        if seed_dir is not None and (corpora_dir / "fuzz_dicts").is_dir():
            return seed_dir, dict_file
        try:
            corpora_dir.mkdir(parents=True, exist_ok=True)
            if not (corpora_dir / ".git").exists():
                run_git(
                    [
                        "clone",
                        "--depth=1",
                        "--filter=blob:none",
                        "--sparse",
                        "--",
                        config.qa_assets_url,
                        str(corpora_dir),
                    ],
                    cwd=corpora_dir.parent,
                    timeout_s=60.0,
                )
                run_git(
                    ["sparse-checkout", "init", "--cone"],
                    cwd=corpora_dir,
                    timeout_s=30.0,
                )
            run_git(
                ["sparse-checkout", "add", "--", f"fuzz_corpora/{target}", "fuzz_dicts"],
                cwd=corpora_dir,
                timeout_s=60.0,
            )
        except Exception as exc:
            logger.debug("qa-assets sparse fetch failed for %s: %s", target, exc)

        return _find_seed_dir(corpora_dir, target), _find_dict_file(corpora_dir, target)


def _parse_libfuzzer_runs(output: str) -> int:
    done_matches = _LIBFUZZER_DONE_RE.findall(output or "")
    if done_matches:
        return int(done_matches[-1])
    stat_m = _LIBFUZZER_STAT_RE.search(output or "")
    if stat_m:
        return int(stat_m.group(1))
    return 0


def _is_addrman_target(target: str) -> bool:
    return "addrman" in target or target.startswith("address_")


def _pr_touches_addrman(changed_files: Sequence[str] | None) -> bool:
    """Return True if changed_files is unspecified (default) or touches addrman/address files."""
    if changed_files is None:
        return True
    for raw in changed_files:
        low = str(raw or "").replace("\\", "/").lower()
        if "addrman" in low or "/address_" in low or low.endswith("/netaddress.cpp") or low.endswith("/netaddress.h"):
            return True
    return False


def _save_private_crash(
    *,
    fuzz_crashes_dir: Path,
    target: str,
    commit_sha: str,
    reproduced: bool,
    artifact_path: Path,
    repro_command: str,
    stack_tail: str,
) -> dict[str, Any]:
    if not is_safe_fuzz_target(target):
        raise ValueError(f"Unsafe fuzz target name for crash persistence: {target!r}")
    fuzz_crashes_dir.mkdir(parents=True, exist_ok=True)
    crash_id = f"{target}_{uuid.uuid4().hex[:12]}"
    raw_bytes = artifact_path.read_bytes()
    size_bytes = len(raw_bytes)
    b64_payload = (
        base64.b64encode(raw_bytes).decode("ascii")
        if size_bytes <= MAX_MINIMIZED_B64_BYTES
        else ""
    )
    bin_dest = _safe_child_path(fuzz_crashes_dir, f"{crash_id}.bin")
    bin_dest.write_bytes(raw_bytes)

    found_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {
        "crash_id": crash_id,
        "target": target,
        "commit_sha": commit_sha,
        "found_at": found_at,
        "reproduced": reproduced,
        "size_bytes": size_bytes,
        "repro_command": repro_command,
        "stack_tail": _tail_utf8(stack_tail, MAX_TAIL_BYTES),
        "base64_payload": b64_payload,
    }
    json_dest = _safe_child_path(fuzz_crashes_dir, f"{crash_id}.json")
    json_dest.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def list_private_crashes(fuzz_crashes_dir: Path) -> dict[str, Any]:
    """List locally persisted private fuzz crashes sorted newest-first."""
    crashes: list[dict[str, Any]] = []
    if fuzz_crashes_dir.is_dir():
        for entry in fuzz_crashes_dir.glob("*.json"):
            try:
                parsed = json.loads(entry.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(parsed, dict):
                crashes.append(parsed)
    crashes.sort(key=lambda c: (str(c.get("found_at") or ""), str(c.get("crash_id") or "")), reverse=True)
    return {
        "crashes_dir": str(fuzz_crashes_dir),
        "count": len(crashes),
        "crashes": crashes,
    }


def _count_discovered_seeds(fuzz_discovered_dir: Path) -> int:
    if not fuzz_discovered_dir.is_dir():
        return 0
    total = 0
    stack: list[str] = [str(fuzz_discovered_dir)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _crashes_dir_signature(fuzz_crashes_dir: Path) -> tuple[tuple[str, int, int], ...]:
    """Return a cheap metadata signature of *.json files in fuzz_crashes_dir."""
    if not fuzz_crashes_dir.is_dir():
        return ()
    entries: list[tuple[str, int, int]] = []
    try:
        with os.scandir(fuzz_crashes_dir) as it:
            for entry in it:
                if not entry.name.endswith(".json"):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                entries.append((entry.name, st.st_mtime_ns, st.st_size))
    except OSError:
        return ()
    entries.sort()
    return tuple(entries)


def _default_minimized_reproducer() -> dict[str, Any]:
    return {
        "reproduced": False,
        "artifact_path": "",
        "size_bytes": 0,
        "repro_command": "",
        "base64_payload": "",
    }


def compute_effective_fuzz_seconds(
    requested_seconds: int,
    num_targets: int,
    *,
    workers: int = 1,
    remaining_s: float = 3600.0,
    reserve_downstream: bool = True,
    max_total_budget_s: float = FUZZ_SMOKE_TOTAL_BUDGET_S,
) -> int:
    """Auto-budget live fuzz time across all valid targets without dropping coverage.

    Normal PRs (1-5 targets) keep their full requested_seconds (e.g. 60s or 180s).
    Wide header PRs (e.g. 25+ targets) stay bounded within max_total_budget_s (~25 min)
    regardless of overall_timeout_s, scaling evenly so every target still runs while
    preserving budget for downstream valgrind_fuzz / fuzz_coverage / mutation_test.
    """
    req = max(1, int(requested_seconds))
    if num_targets <= 0:
        return req
    eff_workers = max(1, int(workers))
    rem = max(0.0, float(remaining_s))
    reserve_s = min(FUZZ_DOWNSTREAM_RESERVE_MAX_S, rem * FUZZ_DOWNSTREAM_RESERVE_FRAC) if reserve_downstream else 0.0
    overhead_s = (float(num_targets) * FUZZ_PER_TARGET_OVERHEAD_S) / float(eff_workers)
    available_wall_s = rem - reserve_s
    if max_total_budget_s > 0.0:
        available_wall_s = min(available_wall_s, float(max_total_budget_s))
    live_budget_s = available_wall_s - overhead_s
    per_target_cap = int((live_budget_s * float(eff_workers)) // float(num_targets))
    if per_target_cap >= req:
        return req
    floor_s = MIN_FUZZ_LIVE_SECONDS_PER_TARGET if rem >= 60.0 else 5
    return max(min(req, floor_s), min(req, per_target_cap))


def _count_corpus_files_and_bytes(
    corpus_dir: Path | None,
    *,
    skip_crash_prefix: bool = False,
) -> tuple[int, int]:
    """Count regular non-symlink files and total bytes in a corpus directory."""
    if corpus_dir is None or not corpus_dir.is_dir():
        return 0, 0
    count = 0
    total_bytes = 0
    try:
        for entry in corpus_dir.iterdir():
            if not entry.is_file() or entry.is_symlink():
                continue
            if skip_crash_prefix and entry.name.startswith("crash_"):
                continue
            try:
                total_bytes += entry.stat().st_size
            except OSError:
                continue
            count += 1
    except OSError:
        return count, total_bytes
    return count, total_bytes


def _estimate_cov_replayed_seeds(
    seed_dir: Path | None,
    discovered_dir: Path | None,
) -> int:
    """Estimate how many seeds fuzz_coverage replayed for this target."""
    qa_count, _ = _count_corpus_files_and_bytes(seed_dir)
    disc_count, _ = _count_corpus_files_and_bytes(discovered_dir, skip_crash_prefix=True)
    return min(qa_count, MAX_INLINE_CORPUS_SEEDS) + min(disc_count, MAX_INLINE_DISCOVERED_SEEDS)


def _compute_eff_inline_seed_cap(
    cov_replay_s: float,
    estimated_cov_seeds: int,
) -> tuple[int, float]:
    """Return (eff_max_seeds, cov_ms_per_seed) for adaptive inline seed capping."""
    ms_per_seed = (
        (cov_replay_s * 1000.0 / float(estimated_cov_seeds))
        if (cov_replay_s > 0.0 and estimated_cov_seeds > 0)
        else 0.0
    )
    is_slow = cov_replay_s >= SLOW_FUZZ_REPLAY_THRESHOLD_S or (
        cov_replay_s >= SLOW_FUZZ_REPLAY_MIN_S
        and ms_per_seed >= SLOW_FUZZ_MS_PER_SEED_THRESHOLD
    )
    return (SLOW_INLINE_CORPUS_SEEDS if is_slow else MAX_INLINE_CORPUS_SEEDS), ms_per_seed


def _compute_eff_nondet_seed_cap(
    stage_b_elapsed_s: float,
    live_runs: int,
    cov_ms_per_seed: float = 0.0,
) -> tuple[int, float]:
    """Return (eff_max_nondet_seeds, est_standalone_ms_per_seed) for standalone primary replay.

    Sizes the standalone ``/data/build/bin/fuzz`` (ASan + CheckGlobals + DEBUG_LOCKCONTENTION)
    replay seed list to target ~30s based on observed Stage B ASan run rate (with a fallback
    to pre-filter coverage ms/seed), clamped to [MIN_NONDET_SEEDS_PER_TARGET, MAX_NONDET_SEEDS_PER_TARGET].
    Fast targets keep the full 128 seeds; heavy full-node harnesses scale down so they finish
    CheckGlobals reliably inside the 120s ceiling instead of timing out.
    """
    stage_b_ms_per_run = (
        (float(stage_b_elapsed_s) * 1000.0 / float(live_runs))
        if (stage_b_elapsed_s > 0.0 and live_runs > 0)
        else 0.0
    )
    cov_ms = max(0.0, float(cov_ms_per_seed))
    est_standalone_ms = max(
        stage_b_ms_per_run * NONDET_STAGE_B_SPEED_FACTOR,
        cov_ms * NONDET_COV_SPEED_FACTOR,
    )
    if est_standalone_ms <= 0.0:
        return MAX_NONDET_SEEDS_PER_TARGET, 0.0
    computed = int((NONDET_REPLAY_TARGET_S * 1000.0) // est_standalone_ms)
    clamped = max(MIN_NONDET_SEEDS_PER_TARGET, min(MAX_NONDET_SEEDS_PER_TARGET, computed))
    return clamped, est_standalone_ms


def _compact_discovered_corpus(
    fuzz_bin: Path,
    discovered_dir: Path,
    worktree_dir: Path,
    env: Mapping[str, str],
    *,
    target: str,
    tmp_parent: Path,
    timeout_s: float = 60.0,
    max_files: int = DISCOVERED_COMPACT_MAX_FILES,
    max_bytes: int = DISCOVERED_COMPACT_MAX_BYTES,
    run_fn: Callable[[list[str], Path, Mapping[str, str], float], tuple[int, str, bool]] | None = None,
) -> tuple[int, int]:
    """Compact an overgrown discovered corpus with exact libFuzzer set-cover merge.

    Preserves all crash_* artifacts untouched and only removes redundant non-crash seeds
    when -merge=1 -set_cover_merge=1 exits 0 cleanly with a smaller non-empty covering set.
    Returns (before_count, after_count) for non-crash files.
    """
    if not discovered_dir.is_dir():
        return 0, 0
    non_crash_files: list[Path] = []
    before_bytes = 0
    try:
        for entry in discovered_dir.iterdir():
            if not entry.is_file() or entry.is_symlink():
                continue
            if entry.name.startswith("crash_"):
                continue
            try:
                before_bytes += entry.stat().st_size
            except OSError:
                continue
            non_crash_files.append(entry)
    except OSError:
        return 0, 0

    before_count = len(non_crash_files)
    if before_count <= max_files and before_bytes <= max_bytes:
        return before_count, before_count

    compact_root = _safe_child_path(tmp_parent, f"compact_{target}_{uuid.uuid4().hex[:8]}")
    compact_in = compact_root / "in"
    compact_out = compact_root / "out"
    compact_in.mkdir(parents=True, exist_ok=True)
    compact_out.mkdir(parents=True, exist_ok=True)
    try:
        staged_in = 0
        for src in non_crash_files:
            dst = compact_in / src.name
            try:
                dst.symlink_to(src)
            except OSError:
                try:
                    shutil.copy2(src, dst)
                except OSError:
                    continue
            staged_in += 1
        if staged_in == 0:
            return before_count, before_count

        compact_cmd = [
            str(fuzz_bin),
            "-merge=1",
            "-set_cover_merge=1",
            "-prefer_small=1",
            str(compact_out),
            str(compact_in),
        ]
        if run_fn is not None:
            rc, _out, aborted = run_fn(compact_cmd, worktree_dir, env, timeout_s)
        else:
            rc, _out, aborted, _elapsed = _invoke_exec_subproc(
                compact_cmd,
                cwd=worktree_dir,
                env=env,
                timeout_s=timeout_s,
                max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
            )
        if aborted or rc != 0:
            return before_count, before_count

        kept_files = [
            p for p in compact_out.iterdir() if p.is_file() and not p.is_symlink()
        ]
        if not kept_files or len(kept_files) >= before_count:
            return before_count, before_count

        kept_names: set[str] = set()
        after_bytes = 0
        for kept in kept_files:
            dest = discovered_dir / kept.name
            if not dest.is_file():
                try:
                    shutil.copy2(kept, dest)
                except OSError:
                    return before_count, before_count
            kept_names.add(kept.name)
            try:
                after_bytes += dest.stat().st_size
            except OSError:
                pass

        for old_path in non_crash_files:
            if old_path.name not in kept_names:
                try:
                    old_path.unlink()
                except OSError:
                    pass

        after_count = len(kept_names)
        logger.info(
            "fuzz_discovered: compacted [%s] via set-cover merge: %d -> %d files (%.1f MB -> %.1f MB)",
            target,
            before_count,
            after_count,
            before_bytes / (1024 * 1024),
            after_bytes / (1024 * 1024),
        )
        return before_count, after_count
    finally:
        _remove_tree(compact_root)


def _prepare_inline_seed_dir(
    seed_dir: Path | None,
    stage_dir: Path,
    *,
    target: str,
    suite_label: str = "fuzz_smoke",
    max_seeds: int = MAX_INLINE_CORPUS_SEEDS,
    max_bytes: int = MAX_INLINE_CORPUS_BYTES,
    skip_crash_prefix: bool = False,
) -> Path | None:
    """Cap oversized qa-assets corpora (e.g. cmpctblock 3189 seeds / 20MB) for inline PR checks.

    Returns seed_dir directly when within limits (most Bitcoin Core targets); otherwise stages
    the smallest seeds up to max_seeds and max_bytes via symlink (with copy fallback) so
    libFuzzer finishes replay quickly and actually reaches live mutation instead of timing out.
    """
    if seed_dir is None or not seed_dir.is_dir():
        return seed_dir
    sized: list[tuple[int, str, Path]] = []
    total_bytes = 0
    has_skipped_crash = False
    for entry in seed_dir.iterdir():
        if not entry.is_file() or entry.is_symlink():
            continue
        if skip_crash_prefix and entry.name.startswith("crash_"):
            has_skipped_crash = True
            continue
        try:
            st_size = entry.stat().st_size
        except OSError:
            continue
        sized.append((st_size, entry.name, entry))
        total_bytes += st_size
    if not sized:
        return None if has_skipped_crash else seed_dir
    if len(sized) <= max_seeds and total_bytes <= max_bytes and not has_skipped_crash:
        return seed_dir

    sized.sort(key=lambda item: (item[0], item[1]))
    _remove_tree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    kept_count = 0
    kept_bytes = 0
    for st_size, name, src in sized:
        if kept_count >= max_seeds:
            break
        if kept_count > 0 and (kept_bytes + st_size) > max_bytes:
            break
        dst = stage_dir / name
        try:
            dst.symlink_to(src)
        except OSError:
            try:
                shutil.copy2(src, dst)
            except OSError:
                continue
        kept_count += 1
        kept_bytes += st_size
    if kept_count == 0:
        return seed_dir
    logger.info(
        "%s: [%s] capped inline seed corpus from %d files (%.1f MB) -> %d smallest files (%.1f MB)",
        suite_label,
        target,
        len(sized),
        total_bytes / (1024 * 1024),
        kept_count,
        kept_bytes / (1024 * 1024),
    )
    return stage_dir


def compute_valgrind_seeds_per_target(num_targets: int) -> int:
    """Scale Valgrind seeds per target smoothly when a wide PR maps >10 fuzz targets."""
    if num_targets <= 10:
        return MAX_VALGRIND_SEEDS_PER_TARGET
    return max(
        MIN_VALGRIND_SEEDS_PER_TARGET,
        min(MAX_VALGRIND_SEEDS_PER_TARGET, VALGRIND_TOTAL_SEED_BUDGET // num_targets),
    )


def select_top_fuzz_smoke_targets(
    targets: Sequence[str],
    *,
    modified_fuzz_targets: set[str] | frozenset[str] = frozenset(),
    pinned_targets: set[str] | frozenset[str] = frozenset(),
    target_hits: Mapping[str, int] | None = None,
    max_targets: int = MAX_FUZZ_SMOKE_TARGETS,
) -> tuple[list[str], list[str]]:
    """Cap reachable fuzz_smoke targets on wide PRs while prioritizing highest-impact targets.

    Priority order:
    1. Targets defined in directly modified fuzz .cpp files (never dropped even if > max_targets).
    2. Targets pinned by direct #include of a changed header.
    3. Coverage-reachable targets sorted by descending covered line hits in changed files.

    When len(targets) <= max_targets, returns targets unchanged in original order.
    """
    ordered = list(dict.fromkeys(targets))
    if max_targets <= 0 or len(ordered) <= max_targets:
        return ordered, []

    hits_map = target_hits or {}
    ranked = sorted(
        enumerate(ordered),
        key=lambda item: (
            0 if item[1] in modified_fuzz_targets else (1 if item[1] in pinned_targets else 2),
            -int(hits_map.get(item[1], 0)),
            item[0],
        ),
    )
    keep_set = {tgt for _idx, tgt in ranked[:max_targets]}
    # Never drop directly modified fuzz targets even if a PR edits > max_targets fuzzers
    keep_set.update(t for t in ordered if t in modified_fuzz_targets)
    kept = [t for t in ordered if t in keep_set]
    deferred = [t for t in ordered if t not in keep_set]
    return kept, deferred


def run_deep_fuzz(
    worktree_dir: Path,
    targets: Sequence[str],
    *,
    seconds_per_target: int,
    head_sha: str,
    fuzz_bin: Path,
    config: Any,
    job_id: str,
    deadline: float,
    corpora_lock: threading.Lock,
    reserve_downstream: bool = True,
    changed_files: Sequence[str] | None = None,
    target_replay_s: Mapping[str, float] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Execute 2-stage PR fuzzing (Stage A -runs=1 replay + Stage B live burst + merge + crash minimization)."""
    job_tag = (job_id or "")[:8] or "unknown"
    safe_targets: list[str] = []
    for t in targets:
        if is_safe_fuzz_target(t):
            safe_targets.append(t)
        else:
            logger.warning("[job %s] fuzz_smoke: skipping unsafe fuzz target name %r", job_tag, t)
    if not safe_targets:
        return (
            {
                "ran": False,
                "ok": True,
                "seconds_per_target": int(seconds_per_target),
                "elapsed_s": 0.0,
                "timed_out": False,
                "oom_guarded": False,
                "nondeterminism_ok": True,
                "nondeterminism_timed_out": False,
                "nondeterminism_tail": "",
                "results": [],
            },
            False,
        )
    targets = safe_targets

    tmp_job_dir = Path(config.tmp_dir) / f"{job_id}_fuzz"
    fuzz_tmpdir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "fz")
    started = time.monotonic()
    lsan_ok = _probe_lsan_supported(fuzz_bin, worktree_dir, config)
    env = _build_sanitizer_env(worktree_dir, config, detect_leaks=lsan_ok)
    env["TMPDIR"] = str(fuzz_tmpdir)
    primary_fuzz_bin = _resolve_binary(Path(config.build_dir) / "bin" / "fuzz")
    nondeterminism_ok = True
    nondeterminism_timed_out = False
    nondeterminism_tails: list[str] = []
    nondet_lock = threading.Lock()
    progress_lock = threading.Lock()
    completed_count = 0
    total_targets = len(targets)
    check_addrman_enabled = _pr_touches_addrman(changed_files)

    workers = max(1, int(config.fuzz_jobs))
    rem_at_start = max(0.0, deadline - time.monotonic())
    effective_seconds = compute_effective_fuzz_seconds(
        seconds_per_target,
        len(targets),
        workers=workers,
        remaining_s=rem_at_start,
        reserve_downstream=reserve_downstream,
    )
    if effective_seconds < int(seconds_per_target):
        res_s = (
            min(FUZZ_DOWNSTREAM_RESERVE_MAX_S, rem_at_start * FUZZ_DOWNSTREAM_RESERVE_FRAC)
            if reserve_downstream
            else 0.0
        )
        logger.info(
            "fuzz_smoke: auto-budgeted Stage B from %ds -> %ds/target across %d target(s) "
            "(jobs=%d, rem=%.0fs, downstream_reserve=%.0fs)",
            int(seconds_per_target),
            effective_seconds,
            len(targets),
            workers,
            rem_at_start,
            res_s,
        )

    def _collect_nondet_seeds(
        work_corpus: Path,
        replay_dirs: Sequence[str],
        fallback_dir: Path,
        limit: int = MAX_NONDET_SEEDS_PER_TARGET,
    ) -> list[Path]:
        eff_limit = max(1, int(limit))
        chosen: list[Path] = []
        seen_paths: set[Path] = set()
        tmp_job_resolved = _strip_win_extended_prefix(tmp_job_dir.resolve())
        trusted_roots = (
            tmp_job_resolved,
            _strip_win_extended_prefix(Path(config.fuzz_corpora_dir).resolve()),
            _strip_win_extended_prefix(Path(config.fuzz_discovered_dir).resolve()),
        )

        def _add_from_dir(d: Path, cap: int, *, allow_trusted_symlinks: bool = False) -> None:
            if len(chosen) >= cap or not d.is_dir():
                return
            files: list[tuple[int, str, Path]] = []
            try:
                for entry in d.iterdir():
                    if entry.is_symlink():
                        if not allow_trusted_symlinks:
                            continue
                        try:
                            resolved_target = _strip_win_extended_prefix(entry.resolve())
                        except OSError:
                            continue
                        if not resolved_target.is_file() or not any(
                            resolved_target.is_relative_to(root_p) for root_p in trusted_roots
                        ):
                            continue
                        p_use = resolved_target
                    else:
                        if not entry.is_file():
                            continue
                        p_use = entry
                    try:
                        sz = p_use.stat().st_size
                    except OSError:
                        continue
                    files.append((sz, entry.name, p_use))
            except OSError:
                return
            files.sort(key=lambda item: (item[0], item[1]))
            for _sz, _nm, p in files:
                if len(chosen) >= cap:
                    break
                if p not in seen_paths:
                    seen_paths.add(p)
                    chosen.append(p)

        # Mix fresh Stage B seeds (at most half initially) with smallest baseline corpus seeds,
        # then top up from remaining work_corpus seeds if replay_dirs had fewer seeds.
        work_cap = max(1, eff_limit // 2)
        _add_from_dir(work_corpus, work_cap)
        for d_str in replay_dirs:
            d_path = Path(d_str)
            try:
                is_staged = _strip_win_extended_prefix(d_path.resolve()).is_relative_to(tmp_job_resolved)
            except OSError:
                is_staged = False
            _add_from_dir(d_path, eff_limit, allow_trusted_symlinks=is_staged)
        if len(chosen) < eff_limit:
            _add_from_dir(work_corpus, eff_limit)

        if not chosen:
            fallback_dir.mkdir(parents=True, exist_ok=True)
            seed0 = fallback_dir / "seed0"
            seed0.write_bytes(b"\x00" * 16)
            chosen.append(seed0)
        return chosen

    def _exec_target(target: str, *, retry_label: str = "") -> tuple[dict[str, Any], bool]:
        nonlocal nondeterminism_ok, nondeterminism_timed_out
        t_started = time.monotonic()
        t_rem = deadline - time.monotonic()
        if t_rem <= 0:
            return (
                {
                    "target": target,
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
                    "failure_tail": "overall timeout exceeded before fuzz target",
                    "minimized_reproducer": _default_minimized_reproducer(),
                },
                True,
            )

        seed_dir, dict_file = ensure_fuzz_corpus_and_dicts(target, config, corpora_lock)
        discovered_root = Path(config.fuzz_discovered_dir)
        discovered_root.mkdir(parents=True, exist_ok=True)
        discovered_dir = _safe_child_path(discovered_root, target)
        discovered_dir.mkdir(parents=True, exist_ok=True)
        cov_replay_s = float((target_replay_s or {}).get(target, 0.0) or 0.0)
        est_cov_seeds = _estimate_cov_replayed_seeds(seed_dir, discovered_dir)
        eff_max_seeds, cov_ms_per_seed = _compute_eff_inline_seed_cap(cov_replay_s, est_cov_seeds)
        if eff_max_seeds < MAX_INLINE_CORPUS_SEEDS:
            logger.info(
                "[job %s] fuzz_smoke: [%s] slow coverage replay (%.1fs, %.2f ms/seed across %d seed(s)) "
                "-> adaptive seed cap %d -> %d",
                job_tag,
                target,
                cov_replay_s,
                cov_ms_per_seed,
                est_cov_seeds,
                MAX_INLINE_CORPUS_SEEDS,
                eff_max_seeds,
            )
        inline_seed_dir = _prepare_inline_seed_dir(
            seed_dir,
            _safe_child_path(tmp_job_dir, "staged_corpus", target),
            target=target,
            suite_label="fuzz_smoke",
            max_seeds=eff_max_seeds,
        )
        work_corpus = _safe_child_path(tmp_job_dir, "work", target)
        _remove_tree(work_corpus)
        work_corpus.mkdir(parents=True, exist_ok=True)
        art_dir = _safe_child_path(tmp_job_dir, "artifacts", target)
        _remove_tree(art_dir)
        art_dir.mkdir(parents=True, exist_ok=True)
        nondet_fallback_dir = _safe_child_path(tmp_job_dir, "nondet_fallback", target)
        _remove_tree(nondet_fallback_dir)

        t_env = dict(env)
        t_env["FUZZ"] = target
        extra_target_args = (
            ["--", "--checkaddrman=5"]
            if (_is_addrman_target(target) and check_addrman_enabled)
            else []
        )

        replay_dirs: list[str] = []
        if inline_seed_dir is not None:
            replay_dirs.append(str(inline_seed_dir))
        if any(discovered_dir.iterdir()):
            staged_discovered_dir = _prepare_inline_seed_dir(
                discovered_dir,
                _safe_child_path(tmp_job_dir, "staged_discovered", target),
                target=target,
                suite_label="fuzz_smoke (discovered)",
                max_seeds=MAX_INLINE_DISCOVERED_SEEDS,
                skip_crash_prefix=True,
            )
            if staged_discovered_dir is not None:
                replay_dirs.append(str(staged_discovered_dir))

        replay_runs = 0
        live_runs = 0
        b_elapsed = 0.0
        fuzz_failed = False
        fuzz_timed_out = False
        fuzz_oom = False
        new_seeds_merged = 0
        new_seed_files: list[str] = []
        failure_out = ""

        # Single-pass libFuzzer run: replays 100% of qa-assets + fuzz_discovered once,
        # then immediately mutates for effective_seconds with dict & -max_len=65536
        # (avoids re-loading slow multi-thousand-seed corpora twice back-to-back).
        t_rem = deadline - time.monotonic()
        if t_rem <= 0:
            fuzz_failed = True
            fuzz_timed_out = True
            failure_out = "overall timeout exceeded before live fuzz burst"
        else:
            target_live_secs = (
                min(effective_seconds, max(5, int(t_rem - 20.0)))
                if t_rem > 25.0
                else min(effective_seconds, max(1, int(t_rem - 2.0)))
            )
            fuzz_cmd = [
                str(fuzz_bin),
                f"-max_total_time={target_live_secs}",
                "-max_len=65536",
                f"-rss_limit_mb={config.fuzz_rss_limit_mb}",
                "-reload=0",
                f"-artifact_prefix={art_dir}/",
            ]
            if dict_file is not None:
                fuzz_cmd.append(f"-dict={dict_file}")
            fuzz_cmd.append(str(work_corpus))
            fuzz_cmd.extend(replay_dirs)
            fuzz_cmd.extend(extra_target_args)

            b_rc, b_out, b_to, b_elapsed = _invoke_exec_subproc(
                fuzz_cmd,
                cwd=worktree_dir,
                env=t_env,
                timeout_s=min(float(config.fuzz_timeout_s), max(1.0, t_rem)),
                max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
            )
            live_runs = _parse_libfuzzer_runs(b_out)
            parsed_seeds = _parse_libfuzzer_seed_count(b_out)
            if parsed_seeds > 0:
                replay_runs = parsed_seeds
            elif replay_dirs and (not b_to and b_rc == 0):
                replay_runs = sum(
                    1
                    for d_str in replay_dirs
                    if Path(d_str).is_dir()
                    for p in Path(d_str).iterdir()
                    if p.is_file()
                )
            b_oom = is_oom_guarded_result(b_rc, b_out, timed_out=b_to)
            if b_oom:
                fuzz_failed = True
                fuzz_oom = True
                failure_out = b_out or "[OOM-GUARD] Fuzz target terminated by RAM guard"
            elif b_to or b_rc != 0:
                fuzz_failed = True
                fuzz_timed_out = b_to
                failure_out = b_out
            elif any(work_corpus.iterdir()):
                # Merge newly discovered coverage inputs permanently into /data/fuzz_discovered/<target>
                before_names = {p.name for p in discovered_dir.iterdir() if p.is_file()}
                merge_cmd = [
                    str(fuzz_bin),
                    "-merge=1",
                    "-set_cover_merge=1",
                    "-prefer_small=1",
                    str(discovered_dir),
                    str(work_corpus),
                ]
                m_rem = deadline - time.monotonic()
                if m_rem > 1.0:
                    _invoke_exec_subproc(
                        merge_cmd,
                        cwd=worktree_dir,
                        env=t_env,
                        timeout_s=min(60.0, m_rem),
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                after_names = {p.name for p in discovered_dir.iterdir() if p.is_file()}
                new_seed_files = sorted(after_names - before_names)
                new_seeds_merged = len(new_seed_files)

            if not fuzz_failed:
                c_rem = deadline - time.monotonic()
                if c_rem >= 30.0:
                    _compact_discovered_corpus(
                        fuzz_bin,
                        discovered_dir,
                        worktree_dir,
                        t_env,
                        target=target,
                        tmp_parent=tmp_job_dir,
                        timeout_s=min(60.0, c_rem),
                    )
                    if new_seed_files:
                        new_seed_files = [
                            name for name in new_seed_files if (discovered_dir / name).is_file()
                        ]
                        new_seeds_merged = len(new_seed_files)

        # Standalone primary /data/build/bin/fuzz replay (non-BUILD_FOR_FUZZING binary with
        # Bitcoin Core's dynamic fuzz determinism + CheckGlobals active).
        # Note: Do NOT set FUZZ_NONDETERMINISM=1 (that disables g_enable_dynamic_fuzz_determinism
        # and causes CheckGlobals to abort with -6 on clean upstream targets like i2p/rpc), and
        # pass explicit seed file paths (never libFuzzer -runs=1/-runs=10 flags).
        if not fuzz_failed and primary_fuzz_bin.exists():
            n_rem = deadline - time.monotonic()
            if n_rem > 1.0:
                nd_limit, est_nd_ms = _compute_eff_nondet_seed_cap(
                    b_elapsed,
                    live_runs,
                    cov_ms_per_seed=cov_ms_per_seed,
                )
                if nd_limit < MAX_NONDET_SEEDS_PER_TARGET:
                    logger.info(
                        "[job %s] fuzz_smoke: [%s] slow target (est %.0f ms/seed standalone) "
                        "-> adaptive standalone replay cap %d -> %d",
                        job_tag,
                        target,
                        est_nd_ms,
                        MAX_NONDET_SEEDS_PER_TARGET,
                        nd_limit,
                    )
                nd_env = dict(t_env)
                nd_env.pop("FUZZ_NONDETERMINISM", None)
                nd_seeds = _collect_nondet_seeds(
                    work_corpus,
                    replay_dirs,
                    nondet_fallback_dir,
                    limit=nd_limit,
                )
                nd_cmd = [str(primary_fuzz_bin), *(str(p) for p in nd_seeds)]
                nd_rc, nd_out, nd_to, _ = _invoke_exec_subproc(
                    nd_cmd,
                    cwd=worktree_dir,
                    env=nd_env,
                    timeout_s=min(NONDET_REPLAY_TIMEOUT_S, n_rem),
                    max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                )
                nd_oom = is_oom_guarded_result(nd_rc, nd_out, timed_out=nd_to)
                if nd_oom:
                    fuzz_failed = True
                    fuzz_oom = True
                    failure_out = (
                        nd_out
                        or "[OOM-GUARD] Standalone primary fuzz replay terminated by RAM guard"
                    )
                elif nd_to:
                    snippet = _tail_utf8((nd_out or "").strip(), 1024)
                    msg = f"[{target}] standalone primary fuzz replay timed out ({len(nd_seeds)} seed(s))" + (
                        f": {snippet}" if snippet else ""
                    )
                    logger.warning("[job %s] fuzz_smoke standalone replay timed out: %s", job_tag, msg)
                    with nondet_lock:
                        nondeterminism_timed_out = True
                        nondeterminism_tails.append(msg)
                elif nd_rc != 0:
                    snippet = _tail_utf8((nd_out or "").strip(), 1024)
                    msg = f"[{target}] standalone primary fuzz replay exited {nd_rc}" + (
                        f": {snippet}" if snippet else ""
                    )
                    logger.warning("[job %s] fuzz_smoke standalone replay failed: %s", job_tag, msg)
                    with nondet_lock:
                        nondeterminism_ok = False
                        nondeterminism_tails.append(msg)

        # Crash reproduction & minimization (never record OOM-guard kills as fuzz crashes)
        minimized_reproducer = _default_minimized_reproducer()
        if fuzz_failed and not fuzz_oom:
            artifacts = sorted(p for p in art_dir.iterdir() if p.is_file()) if art_dir.is_dir() else []
            if artifacts:
                raw_art = artifacts[0]
                r_rem = deadline - time.monotonic()
                reproduced = False
                if r_rem > 1.0:
                    r_rc, r_out, r_to, _ = _invoke_exec_subproc(
                        [str(fuzz_bin), str(raw_art)],
                        cwd=worktree_dir,
                        env=t_env,
                        timeout_s=min(30.0, r_rem),
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                    r_oom = r_rc == OOM_GUARD_RETURN_CODE or "[OOM-GUARD]" in (r_out or "")
                    reproduced = (not r_to) and (not r_oom) and (r_rc != 0)

                min_art = art_dir / f"min_{raw_art.name}"
                m_rem = deadline - time.monotonic()
                if reproduced and m_rem > 1.0:
                    _invoke_exec_subproc(
                        [
                            str(fuzz_bin),
                            "-minimize_crash=1",
                            "-max_total_time=30",
                            f"-exact_artifact_path={min_art}",
                            str(raw_art),
                        ],
                        cwd=worktree_dir,
                        env=t_env,
                        timeout_s=min(35.0, m_rem),
                        max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                    )
                final_art = min_art if (min_art.is_file() and min_art.stat().st_size > 0) else raw_art
                saved_in_discovered = discovered_dir / f"crash_{final_art.name}"
                try:
                    shutil.copy2(final_art, saved_in_discovered)
                except OSError:
                    saved_in_discovered = final_art

                repro_cmd = f"FUZZ={target} {fuzz_bin} {saved_in_discovered}"
                crash_rec = _save_private_crash(
                    fuzz_crashes_dir=Path(config.fuzz_crashes_dir),
                    target=target,
                    commit_sha=head_sha,
                    reproduced=reproduced,
                    artifact_path=final_art,
                    repro_command=repro_cmd,
                    stack_tail=failure_out,
                )
                minimized_reproducer = {
                    "reproduced": reproduced,
                    "artifact_path": str(saved_in_discovered),
                    "size_bytes": crash_rec["size_bytes"],
                    "repro_command": repro_cmd,
                    "base64_payload": crash_rec["base64_payload"],
                }

        any_to = fuzz_timed_out
        t_ok = (not fuzz_failed) and (not any_to)
        t_elapsed = round(time.monotonic() - t_started, 3)
        if retry_label:
            progress_tag = retry_label
        else:
            with progress_lock:
                nonlocal completed_count
                completed_count += 1
                done_idx = completed_count
            progress_tag = f"{done_idx}/{total_targets}"
        logger.info(
            "[job %s] fuzz_smoke: [%s] %s -> %s (seeds=%d, runs=%d, merged=%d, %.1fs)",
            job_tag,
            progress_tag,
            target,
            "OOM-GUARD" if fuzz_oom else ("TIMEOUT" if any_to else ("OK" if t_ok else "FAIL")),
            replay_runs,
            live_runs,
            new_seeds_merged,
            t_elapsed,
        )
        return (
            {
                "target": target,
                "ok": t_ok,
                "timed_out": any_to,
                "oom_guarded": fuzz_oom,
                "seeded_corpus": seed_dir is not None,
                "used_dict": dict_file is not None,
                "replay_runs": replay_runs,
                "runs": live_runs,
                "new_seeds_merged": new_seeds_merged,
                "new_seed_files": new_seed_files,
                "elapsed_s": t_elapsed,
                "failure_tail": "" if t_ok else _tail_utf8(failure_out, MAX_TAIL_BYTES),
                "minimized_reproducer": minimized_reproducer,
            },
            any_to,
        )

    try:
        tmp_job_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("work", "artifacts", "staged_corpus", "staged_discovered", "nondet_fallback"):
            (tmp_job_dir / sub).mkdir(parents=True, exist_ok=True)
        fuzz_tmpdir.mkdir(parents=True, exist_ok=True)
        ran_fuzz_parallel = workers > 1 and len(targets) > 1
        if not ran_fuzz_parallel:
            outcomes = [_exec_target(t) for t in targets]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                outcomes = list(pool.map(_exec_target, targets))

        oom_indices = [
            idx
            for idx, (res_item, to_item) in enumerate(outcomes)
            if bool(res_item.get("oom_guarded"))
            and not to_item
            and (
                ran_fuzz_parallel
                or "dropped below reserve=" in str(res_item.get("failure_tail") or "")
            )
        ]
        if oom_indices and (deadline - time.monotonic()) > 15.0:
            logger.warning(
                "[job %s] fuzz_smoke: %d/%d target(s) hit OOM-GUARD at workers=%d; "
                "retrying sequentially (workers=1)...",
                job_tag,
                len(oom_indices),
                len(targets),
                workers if ran_fuzz_parallel else 1,
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                suite_name="fuzz_smoke (workers=1 retry)",
            )
            if mem_ok:
                retry_total = len(oom_indices)
                for retry_pos, idx in enumerate(oom_indices, start=1):
                    if (deadline - time.monotonic()) <= 5.0:
                        break
                    retry_target = targets[idx]
                    prev_res = outcomes[idx][0]
                    prev_new_files = list(prev_res.get("new_seed_files") or ())
                    retry_res, retry_to = _exec_target(
                        retry_target,
                        retry_label=f"retry {retry_pos}/{retry_total}",
                    )
                    if prev_new_files:
                        disc_dir = _safe_child_path(Path(config.fuzz_discovered_dir), retry_target)
                        merged_files = sorted(
                            {
                                str(fname)
                                for fname in (
                                    *prev_new_files,
                                    *(retry_res.get("new_seed_files") or ()),
                                )
                                if (disc_dir / str(fname)).is_file()
                            }
                        )
                        retry_res["new_seed_files"] = merged_files
                        retry_res["new_seeds_merged"] = len(merged_files)
                    outcomes[idx] = (retry_res, retry_to)

        results = [item[0] for item in outcomes]
        any_timeout = any(item[1] for item in outcomes) or nondeterminism_timed_out
        any_oom = any(bool(r.get("oom_guarded")) for r in results)
        ok = (not any_timeout) and (not any_oom) and all(r["ok"] for r in results) and nondeterminism_ok
        return (
            {
                "ran": True,
                "ok": ok,
                "seconds_per_target": effective_seconds,
                "elapsed_s": round(time.monotonic() - started, 3),
                "timed_out": any_timeout,
                "oom_guarded": any_oom,
                "nondeterminism_ok": nondeterminism_ok,
                "nondeterminism_timed_out": nondeterminism_timed_out,
                "nondeterminism_tail": _tail_utf8("\n".join(nondeterminism_tails), MAX_TAIL_BYTES),
                "results": results,
            },
            any_timeout,
        )
    finally:
        _remove_tree(tmp_job_dir)
        _remove_tree(fuzz_tmpdir)


def run_valgrind_fuzz(
    worktree_dir: Path,
    targets: Sequence[str],
    config: Any,
    *,
    job_id: str,
    deadline: float,
    corpora_lock: threading.Lock,
    new_seeds_by_target: Mapping[str, Sequence[str]] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Build /data/build-valgrind and replay up to 64 smallest seeds (or only new seeds) per target under Valgrind."""
    new_seeds_only = bool(new_seeds_by_target is not None)
    default_res = {
        "ran": False,
        "ok": True,
        "timed_out": False,
        "oom_guarded": False,
        "elapsed_s": 0.0,
        "new_seeds_only": new_seeds_only,
        "results": [],
    }
    if not targets or not config.valgrind_fuzz_enabled:
        return default_res, False

    effective_targets = [t for t in targets if is_safe_fuzz_target(t)]
    if not effective_targets:
        return default_res, False
    if new_seeds_by_target is not None:
        effective_targets = [
            t
            for t in effective_targets
            if any(str(f).strip() for f in (new_seeds_by_target.get(t) or ()))
        ]
        if not effective_targets:
            return (
                {
                    **default_res,
                    "new_seeds_only": True,
                    "skip_reason": "0 new seeds discovered in fuzz_smoke; static qa-assets covered by CI MSan, fuzz",
                },
                False,
            )

    started = time.monotonic()
    vg_build_dir = Path(config.valgrind_build_dir)
    vg_build_dir.mkdir(parents=True, exist_ok=True)
    Path(config.ccache_dir).mkdir(parents=True, exist_ok=True)
    env = _build_sanitizer_env(worktree_dir, config)

    rem = deadline - time.monotonic()
    if rem <= 0:
        return (
            {
                "ran": True,
                "ok": False,
                "timed_out": True,
                "elapsed_s": 0.0,
                "new_seeds_only": new_seeds_only,
                "results": [],
            },
            True,
        )

    vg_tmpdir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "vgt")
    tmp_vg_dir = Path(config.tmp_dir) / f"{job_id}_vg"
    env["TMPDIR"] = str(vg_tmpdir)
    try:
        vg_tmpdir.mkdir(parents=True, exist_ok=True)
        build_cap_s = max(float(config.fuzz_timeout_s), float(config.valgrind_timeout_s))
        cfg_cmd = build_valgrind_cmake_configure_cmd(worktree_dir, vg_build_dir, config)
        rc, cfg_out, timed_out, _ = _exec_subproc(
            cfg_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=min(build_cap_s, max(1.0, rem)),
            low_priority=True,
        )
        if timed_out or rc != 0:
            cfg_oom = is_oom_guarded_result(rc, cfg_out, timed_out=timed_out)
            return (
                {
                    "ran": True,
                    "ok": False,
                    "timed_out": timed_out,
                    "oom_guarded": bool(cfg_oom),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "new_seeds_only": new_seeds_only,
                    "results": [
                        {
                            "target": effective_targets[0],
                            "ok": False,
                            "timed_out": timed_out,
                            "oom_guarded": bool(cfg_oom),
                            "seeds_checked": 0,
                            "elapsed_s": round(time.monotonic() - started, 3),
                            "failure_tail": _tail_utf8(cfg_out or "valgrind cmake configure failed", MAX_TAIL_BYTES),
                        }
                    ],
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
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "new_seeds_only": new_seeds_only,
                    "results": [],
                },
                True,
            )

        build_jobs = max(1, int(config.build_jobs))
        retry_jobs = step_down_build_jobs(build_jobs)
        rc, build_out, timed_out, _ = _exec_subproc(
            [
                "cmake",
                "--build",
                str(vg_build_dir),
                "-j",
                str(build_jobs),
            ],
            cwd=worktree_dir,
            env=env,
            timeout_s=min(build_cap_s, max(1.0, rem)),
            low_priority=True,
        )
        build_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
        if (
            build_oom
            and (retry_jobs < build_jobs or is_host_memory_oom_guarded(rc, build_out, timed_out=timed_out))
            and (deadline - time.monotonic()) > 15.0
        ):
            logger.warning(
                "valgrind build hit OOM-GUARD at -j %d; retrying once with -j %d...",
                build_jobs,
                retry_jobs,
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                suite_name=f"valgrind build (-j {retry_jobs} retry)",
            )
            rem_retry = deadline - time.monotonic()
            if mem_ok and rem_retry > 5.0:
                rc, build_out, timed_out, _ = _exec_subproc(
                    [
                        "cmake",
                        "--build",
                        str(vg_build_dir),
                        "-j",
                        str(retry_jobs),
                    ],
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(build_cap_s, max(1.0, rem_retry)),
                    low_priority=True,
                )
                build_oom = is_oom_guarded_result(rc, build_out, timed_out=timed_out)
        if timed_out or rc != 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "timed_out": timed_out,
                    "oom_guarded": bool(build_oom),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "new_seeds_only": new_seeds_only,
                    "results": [
                        {
                            "target": effective_targets[0],
                            "ok": False,
                            "timed_out": timed_out,
                            "oom_guarded": bool(build_oom),
                            "seeds_checked": 0,
                            "elapsed_s": round(time.monotonic() - started, 3),
                            "failure_tail": _tail_utf8(build_out or "valgrind cmake build failed", MAX_TAIL_BYTES),
                        }
                    ],
                },
                timed_out,
            )

        vg_fuzz_bin = _resolve_binary(vg_build_dir / "bin" / "fuzz")
        list_env = dict(env)
        list_env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"
        rem = deadline - time.monotonic()
        if rem <= 0:
            return (
                {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "new_seeds_only": new_seeds_only,
                    "results": [],
                },
                True,
            )

        l_rc, l_out, l_to, _ = _exec_subproc(
            [str(vg_fuzz_bin)],
            cwd=worktree_dir,
            env=list_env,
            timeout_s=min(60.0, max(1.0, rem)),
        )
        if l_to or l_rc != 0:
            list_oom = is_oom_guarded_result(l_rc, l_out, timed_out=l_to)
            return (
                {
                    "ran": True,
                    "ok": False,
                    "timed_out": l_to,
                    "oom_guarded": bool(list_oom),
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "new_seeds_only": new_seeds_only,
                    "results": [
                        {
                            "target": effective_targets[0],
                            "ok": False,
                            "timed_out": l_to,
                            "oom_guarded": bool(list_oom),
                            "seeds_checked": 0,
                            "elapsed_s": round(time.monotonic() - started, 3),
                            "failure_tail": _tail_utf8(l_out, MAX_TAIL_BYTES),
                        }
                    ],
                },
                l_to,
            )

        available = {ln.strip() for ln in l_out.splitlines() if ln.strip()}
        valid_targets = [t for t in effective_targets if t in available] if available else list(effective_targets)
        if not valid_targets:
            return default_res, False

        tmp_vg_dir.mkdir(parents=True, exist_ok=True)
        seeds_per_target = compute_valgrind_seeds_per_target(len(valid_targets))
        if seeds_per_target < MAX_VALGRIND_SEEDS_PER_TARGET:
            logger.info(
                "valgrind_fuzz: scaling seeds/target from %d -> %d across %d target(s) (timeout=%.0fs)",
                MAX_VALGRIND_SEEDS_PER_TARGET,
                seeds_per_target,
                len(valid_targets),
                float(config.valgrind_timeout_s),
            )
        # Start the Valgrind replay budget AFTER configure/build so cold header rebuilds
        # do not starve seed replay (still bounded by the overall job deadline).
        vg_deadline = min(deadline, time.monotonic() + float(config.valgrind_timeout_s))
        vg_workers = min(2, max(1, int(getattr(config, "fuzz_jobs", 1))), len(valid_targets))
        stop_event = threading.Event()

        def _run_vg_target(target: str) -> tuple[dict[str, Any] | None, bool]:
            if stop_event.is_set():
                return None, False
            rem = min(deadline, vg_deadline) - time.monotonic()
            if rem <= 0:
                stop_event.set()
                return (
                    {
                        "target": target,
                        "ok": False,
                        "timed_out": True,
                        "oom_guarded": False,
                        "seeds_checked": 0,
                        "elapsed_s": 0.0,
                        "failure_tail": "valgrind_fuzz timeout exceeded",
                    },
                    True,
                )

            discovered_root = Path(config.fuzz_discovered_dir)
            discovered_dir = _safe_child_path(discovered_root, target)
            all_seeds: list[Path] = []
            if new_seeds_by_target is not None:
                seen_names: set[str] = set()
                for fname in (new_seeds_by_target.get(target) or ()):
                    raw_name = str(fname)
                    if not raw_name.strip():
                        continue
                    safe_name = Path(raw_name).name
                    if not safe_name or safe_name in (".", "..") or safe_name in seen_names:
                        continue
                    seen_names.add(safe_name)
                    cand_path = _safe_child_path(discovered_dir, safe_name)
                    if cand_path.is_file():
                        all_seeds.append(cand_path)
            else:
                seed_dir, _ = ensure_fuzz_corpus_and_dicts(target, config, corpora_lock)
                for d in (seed_dir, discovered_dir):
                    if d is not None and d.is_dir():
                        for f in d.iterdir():
                            if f.is_file():
                                all_seeds.append(f)
            all_seeds.sort(key=lambda p: (p.stat().st_size, p.name))
            subset = all_seeds[:seeds_per_target]

            if new_seeds_by_target is not None and not subset:
                return (
                    {
                        "target": target,
                        "ok": True,
                        "seeds_checked": 0,
                        "elapsed_s": 0.0,
                        "failure_tail": "",
                    },
                    False,
                )

            subset_dir = _safe_child_path(tmp_vg_dir, target)
            _remove_tree(subset_dir)
            subset_dir.mkdir(parents=True, exist_ok=True)
            for idx, src_seed in enumerate(subset):
                shutil.copy2(src_seed, subset_dir / f"{idx:03d}_{src_seed.name}")

            t_env = dict(env)
            t_env["FUZZ"] = target
            vg_cmd = [
                "valgrind",
                "--quiet",
                "--error-exitcode=1",
                "--leak-check=no",
                str(vg_fuzz_bin),
                str(subset_dir),
            ]
            try:
                v_rc, v_out, v_to, v_elapsed = _invoke_exec_subproc(
                    vg_cmd,
                    cwd=worktree_dir,
                    env=t_env,
                    timeout_s=max(1.0, rem),
                    max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
                )
            except OSError as exc:
                return (
                    {
                        "target": target,
                        "ok": False,
                        "oom_guarded": False,
                        "seeds_checked": 0,
                        "elapsed_s": 0.0,
                        "failure_tail": f"valgrind unavailable: {exc}",
                    },
                    False,
                )

            if v_to:
                stop_event.set()
            v_oom = is_oom_guarded_result(v_rc, v_out, timed_out=v_to)
            v_ok = (not v_to) and (not v_oom) and (v_rc == 0)
            return (
                {
                    "target": target,
                    "ok": v_ok,
                    "timed_out": bool(v_to),
                    "oom_guarded": bool(v_oom),
                    "seeds_checked": len(subset),
                    "elapsed_s": v_elapsed,
                    "failure_tail": "" if v_ok else _tail_utf8(v_out, MAX_TAIL_BYTES),
                },
                v_to,
            )

        ran_vg_parallel = vg_workers > 1 and len(valid_targets) > 1
        if not ran_vg_parallel:
            outcomes = [_run_vg_target(t) for t in valid_targets]
        else:
            with ThreadPoolExecutor(max_workers=vg_workers) as pool:
                outcomes = list(pool.map(_run_vg_target, valid_targets))

        vg_oom_indices = [
            idx
            for idx, (res_item, to_item) in enumerate(outcomes)
            if res_item is not None
            and bool(res_item.get("oom_guarded"))
            and not to_item
            and (
                ran_vg_parallel
                or "dropped below reserve=" in str(res_item.get("failure_tail") or "")
            )
        ]
        if (
            vg_oom_indices
            and not stop_event.is_set()
            and (min(deadline, vg_deadline) - time.monotonic()) > 15.0
        ):
            logger.warning(
                "valgrind_fuzz: %d/%d target(s) hit OOM-GUARD at workers=%d; "
                "retrying sequentially (workers=1)...",
                len(vg_oom_indices),
                len(valid_targets),
                vg_workers if ran_vg_parallel else 1,
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, min(deadline, vg_deadline) - time.monotonic() - 10.0)),
                suite_name="valgrind_fuzz (workers=1 retry)",
            )
            if mem_ok:
                for idx in vg_oom_indices:
                    if stop_event.is_set() or (min(deadline, vg_deadline) - time.monotonic()) <= 5.0:
                        break
                    outcomes[idx] = _run_vg_target(valid_targets[idx])

        results = [item[0] for item in outcomes if item[0] is not None]
        any_timeout = any(item[1] for item in outcomes)
        any_oom = any(bool(r.get("oom_guarded")) for r in results)

        ok = (not any_timeout) and (not any_oom) and bool(results) and all(r["ok"] for r in results)
        return (
            {
                "ran": True,
                "ok": ok,
                "timed_out": any_timeout,
                "oom_guarded": any_oom,
                "elapsed_s": round(time.monotonic() - started, 3),
                "new_seeds_only": new_seeds_only,
                "results": results,
            },
            any_timeout,
        )
    finally:
        _remove_tree(tmp_vg_dir)
        _remove_tree(vg_tmpdir)


def _parse_llvm_cov_json(raw_output: str) -> Mapping[str, Any]:
    """Parse llvm-cov export JSON, tolerating stderr warning lines merged into output."""
    text = (raw_output or "").strip()
    if not text:
        raise json.JSONDecodeError("Empty llvm-cov output", "", 0)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as first_exc:
        decoder = json.JSONDecoder()
        for match in re.finditer(r"(?m)^\{", text):
            try:
                obj, _end = decoder.raw_decode(text, match.start())
            except json.JSONDecodeError:
                continue
            if isinstance(obj, Mapping) and isinstance(obj.get("data"), list):
                return obj
        raise first_exc
    if not isinstance(parsed, Mapping):
        raise ValueError("llvm-cov export returned non-object JSON")
    return parsed


def _extract_covered_lines_from_llvm_cov_json(
    cov_json: Mapping[str, Any],
    worktree_dir: Path,
) -> dict[str, set[int]]:
    covered: dict[str, set[int]] = {}
    data_list = cov_json.get("data")
    if not isinstance(data_list, list):
        return covered
    for datum in data_list:
        if not isinstance(datum, Mapping):
            continue
        files = datum.get("files")
        if not isinstance(files, list):
            continue
        for fentry in files:
            if not isinstance(fentry, Mapping):
                continue
            raw_fname = str(fentry.get("filename") or "").strip()
            if not raw_fname:
                continue
            rel = normalize_cov_path(raw_fname, worktree_dir)
            if not rel:
                continue
            line_set = covered.setdefault(rel, set())

            # Standard llvm-cov export segments: [line, col, count, has_count, is_region_entry, is_gap_region?]
            segments = fentry.get("segments")
            if isinstance(segments, list):
                active_count = 0
                prev_line = 0
                for seg in segments:
                    if not isinstance(seg, (list, tuple)) or len(seg) < 4:
                        continue
                    ln = int(seg[0])
                    col = int(seg[1])
                    count = int(seg[2])
                    has_count = bool(seg[3])
                    is_gap = bool(seg[5]) if len(seg) >= 6 else False
                    if ln <= 0:
                        continue
                    if active_count > 0 and prev_line > 0 and ln > prev_line:
                        # Fill interior lines covered by the active region up to ln - 1,
                        # and include ln itself when the new segment begins mid-line (col > 1).
                        end_ln = ln if col > 1 else (ln - 1)
                        if end_ln - prev_line <= 50_000:
                            for fill_ln in range(prev_line + 1, end_ln + 1):
                                line_set.add(fill_ln)
                    if has_count and not is_gap and count > 0:
                        line_set.add(ln)
                        active_count = count
                    elif is_gap or not has_count:
                        active_count = 0
                    else:
                        # has_count=True, count==0
                        active_count = 0
                    prev_line = ln

            # Optional explicit lines array (for simplified test fixtures)
            lines_arr = fentry.get("lines")
            if isinstance(lines_arr, list):
                for lentry in lines_arr:
                    if isinstance(lentry, Mapping):
                        ln = int(lentry.get("line", 0))
                        cnt = int(lentry.get("count", 0))
                        if ln > 0 and cnt > 0:
                            line_set.add(ln)
    return {k: v for k, v in covered.items() if v}


_HEADER_EXTENSIONS = (".h", ".hpp", ".hh")
_SOURCE_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c")
_FUZZ_SOURCE_RE = re.compile(r"^src/(?:wallet/)?test/fuzz/.+\.cpp$")
_INCLUDE_LINE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')


def expand_reachability_files(
    changed_files: Sequence[str],
    worktree_dir: Path | None = None,
) -> set[str]:
    """Expand changed files with sibling .cpp/.cc/.c files for any changed headers.

    When a PR edits only non-executable items in a header (struct layout, enum,
    constexpr, macro), llvm-cov has 0 executable lines in the header itself;
    counting hits in the paired translation unit avoids falsely filtering out
    fuzz targets that exercise that module.
    """
    out: set[str] = set()
    for raw in changed_files:
        norm = _normalize_rel_path(str(raw))
        if not norm:
            continue
        out.add(norm)
        lowered = norm.lower()
        for ext in _HEADER_EXTENSIONS:
            if lowered.endswith(ext):
                stem = norm[: -len(ext)]
                for src_ext in _SOURCE_EXTENSIONS:
                    sibling = f"{stem}{src_ext}"
                    if worktree_dir is None or (worktree_dir / sibling).is_file():
                        out.add(sibling)
                break
    return out


def find_directly_relevant_fuzz_targets(
    worktree_dir: Path,
    changed_files: Sequence[str],
    candidate_targets: Sequence[str],
) -> set[str]:
    """Return candidate targets that must never be pre-filtered out.

    Always pins:
    1. Targets defined in any fuzz .cpp file directly modified in the PR.
    2. Candidate targets defined in a fuzz .cpp file that directly #includes
       a changed header.
    """
    from bitcoin_audit_worker import dynamic_runner

    cand_set = {t for t in candidate_targets if t}
    if not cand_set:
        return set()

    pinned: set[str] = set()
    changed_headers: set[str] = set()
    for raw in changed_files:
        norm = _normalize_rel_path(str(raw))
        if not norm:
            continue
        if _FUZZ_SOURCE_RE.fullmatch(norm):
            cpp_path = worktree_dir / norm
            if cpp_path.is_file():
                for t in dynamic_runner.extract_fuzz_targets(cpp_path):
                    if t in cand_set:
                        pinned.add(t)
        lowered = norm.lower()
        if any(lowered.endswith(ext) for ext in _HEADER_EXTENSIONS):
            inc = norm[4:] if norm.startswith("src/") else norm
            changed_headers.add(inc)
            changed_headers.add(norm)

    if not changed_headers or len(pinned) == len(cand_set):
        return pinned

    fuzz_dirs = (
        worktree_dir / "src" / "test" / "fuzz",
        worktree_dir / "src" / "wallet" / "test" / "fuzz",
    )
    for fdir in fuzz_dirs:
        if not fdir.is_dir():
            continue
        for cpp_path in sorted(fdir.rglob("*.cpp")):
            try:
                text = cpp_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            matched_header = False
            for line in text.splitlines():
                m = _INCLUDE_LINE_RE.match(line)
                if not m:
                    continue
                inc_path = _normalize_rel_path(m.group(1))
                if inc_path in changed_headers:
                    matched_header = True
                    break
            if not matched_header:
                continue
            for t in dynamic_runner.extract_fuzz_targets(cpp_path):
                if t in cand_set:
                    pinned.add(t)
    return pinned


def _count_covered_lines_in_files(
    cov_json: Mapping[str, Any],
    worktree_dir: Path,
    target_files: set[str],
) -> tuple[int, bool]:
    """Count covered lines across target_files from an llvm-cov export JSON.

    Returns (covered_line_count, has_file_table). Handles both --summary-only
    exports (summary.lines.covered) and full segment/line exports.
    """
    data = cov_json.get("data")
    if not isinstance(data, list):
        return 0, False

    has_file_table = False
    total_hits = 0
    for entry in data:
        if not isinstance(entry, Mapping):
            continue
        files = entry.get("files")
        if not isinstance(files, list):
            continue
        for fentry in files:
            if not isinstance(fentry, Mapping):
                continue
            raw_fname = str(fentry.get("filename") or "").strip()
            if not raw_fname:
                continue
            has_file_table = True
            rel = normalize_cov_path(raw_fname, worktree_dir)
            if rel not in target_files:
                continue
            summary = fentry.get("summary")
            if isinstance(summary, Mapping):
                lines_sum = summary.get("lines")
                if isinstance(lines_sum, Mapping) and "covered" in lines_sum:
                    try:
                        total_hits += max(0, int(lines_sum["covered"]))
                        continue
                    except (TypeError, ValueError):
                        pass
            file_lines = _extract_covered_lines_from_llvm_cov_json(
                {"data": [{"files": [fentry]}]},
                worktree_dir,
            )
            total_hits += len(file_lines.get(rel, set()))
    return total_hits, has_file_table


def _effective_fuzz_coverage_timeouts(config: Any) -> tuple[float, float, float]:
    """Return (target_timeout_s, per_target_helper_timeout_s, merged_helper_timeout_s).

    Per-target replay honors `config.fuzz_coverage_target_timeout_s` (default 300.0s),
    while `llvm-profdata` / `llvm-cov` helper timeouts scale upward via
    `max(1.0, target_timeout_s / 300.0)` so sub-1x scale never shrinks helper budgets.
    """
    raw = getattr(
        config,
        "fuzz_coverage_target_timeout_s",
        DEFAULT_FUZZ_COVERAGE_TARGET_TIMEOUT_S,
    )
    if isinstance(raw, bool):
        parsed = DEFAULT_FUZZ_COVERAGE_TARGET_TIMEOUT_S
    else:
        try:
            parsed = float(raw)
        except (TypeError, ValueError):
            parsed = DEFAULT_FUZZ_COVERAGE_TARGET_TIMEOUT_S
    if not math.isfinite(parsed) or parsed <= 0.0:
        parsed = DEFAULT_FUZZ_COVERAGE_TARGET_TIMEOUT_S
    target_timeout_s = max(1.0, parsed)
    helper_scale = max(1.0, target_timeout_s / DEFAULT_FUZZ_COVERAGE_TARGET_TIMEOUT_S)
    return (
        target_timeout_s,
        round(30.0 * helper_scale, 1),
        round(60.0 * helper_scale, 1),
    )


def run_fuzz_coverage(
    worktree_dir: Path,
    targets: Sequence[str],
    changed_lines_by_file: Mapping[str, set[int]],
    config: Any,
    *,
    job_id: str,
    deadline: float,
    corpora_lock: threading.Lock | None = None,
    reachability_files: Sequence[str] | None = None,
    skip_build: bool = False,
) -> tuple[dict[str, Any], dict[str, set[int]], bool]:
    """Measure LLVM source-based diff-line fuzz coverage via /data/build-cov + llvm-cov export (advisory).

    When reachability_files is provided, also measures per-target line hits
    across those files so callers can pre-filter unreachable fuzz targets
    before spending budget on fuzz_smoke / valgrind_fuzz.
    """
    default_res: dict[str, Any] = {
        "ran": False,
        "ok": True,
        "timed_out": False,
        "elapsed_s": 0.0,
        "changed_lines_total": 0,
        "changed_lines_covered": 0,
        "coverage_pct": 0.0,
        "uncovered_hunks": [],
        "targets_checked": [],
        "targets_reaching_changed_files": [],
        "targets_filtered_out": [],
        "target_hits": {},
        "target_replay_s": {},
        "prefilter_complete": False,
        "error": "",
    }
    job_tag = (job_id or "")[:8] or "unknown"
    if not targets or not changed_lines_by_file or not config.fuzz_coverage_enabled:
        return default_res, {}, False

    targets = [t for t in targets if is_safe_fuzz_target(t)]
    if not targets:
        logger.warning("[job %s] fuzz_coverage aborted: no safe fuzz targets remained after filtering", job_tag)
        return default_res, {}, False

    started = time.monotonic()
    cov_build_dir = Path(config.cov_build_dir)
    cov_build_dir.mkdir(parents=True, exist_ok=True)
    Path(config.ccache_dir).mkdir(parents=True, exist_ok=True)
    env = _build_sanitizer_env(worktree_dir, config)
    lock = corpora_lock or threading.Lock()

    rem = deadline - time.monotonic()
    if rem <= 0:
        logger.warning("[job %s] fuzz_coverage aborted: overall deadline exceeded before start", job_tag)
        res = dict(default_res)
        res["ran"] = True
        res["timed_out"] = True
        res["error"] = "overall timeout exceeded before fuzz_coverage"
        return res, {}, True

    cov_tmpdir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "cv")
    tmp_cov_dir = Path(config.tmp_dir) / f"{job_id}_cov"
    env["TMPDIR"] = str(cov_tmpdir)
    try:
        cov_tmpdir.mkdir(parents=True, exist_ok=True)
        if not skip_build:
            cfg_cmd = build_cov_cmake_configure_cmd(worktree_dir, cov_build_dir, config)
            try:
                rc, _out, timed_out, _ = _exec_subproc(
                    cfg_cmd,
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(float(config.fuzz_timeout_s), max(1.0, rem)),
                    low_priority=True,
                )
            except OSError as exc:
                logger.warning("[job %s] fuzz_coverage aborted: cmake configure failed to launch: %s", job_tag, exc)
                return default_res, {}, False
            if timed_out or rc != 0:
                logger.warning(
                    "[job %s] fuzz_coverage aborted: cmake configure %s (rc=%d): %s",
                    job_tag,
                    "timed out" if timed_out else "failed",
                    rc,
                    _tail_utf8(_out, 300).strip(),
                )
                return default_res, {}, timed_out

            rem = deadline - time.monotonic()
            if rem <= 0:
                logger.warning("[job %s] fuzz_coverage aborted: overall deadline exceeded before coverage build", job_tag)
                return default_res, {}, True

            cov_build_jobs = max(1, int(config.build_jobs))
            cov_retry_jobs = step_down_build_jobs(cov_build_jobs)
            try:
                rc, _out, timed_out, _ = _exec_subproc(
                    [
                        "cmake",
                        "--build",
                        str(cov_build_dir),
                        "-j",
                        str(cov_build_jobs),
                    ],
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(float(config.fuzz_timeout_s), max(1.0, rem)),
                    low_priority=True,
                )
            except OSError as exc:
                logger.warning("[job %s] fuzz_coverage aborted: cmake build failed to launch: %s", job_tag, exc)
                return default_res, {}, False
            cov_build_oom = is_oom_guarded_result(rc, _out, timed_out=timed_out)
            if (
                cov_build_oom
                and (cov_retry_jobs < cov_build_jobs or is_host_memory_oom_guarded(rc, _out, timed_out=timed_out))
                and (deadline - time.monotonic()) > 15.0
            ):
                logger.warning(
                    "[job %s] fuzz_coverage build hit OOM-GUARD at -j %d; retrying once with -j %d...",
                    job_tag,
                    cov_build_jobs,
                    cov_retry_jobs,
                )
                min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
                mem_ok, _mem_reason = wait_for_host_memory(
                    min_free_gb,
                    max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                    suite_name=f"fuzz_coverage build (-j {cov_retry_jobs} retry)",
                )
                rem_retry = deadline - time.monotonic()
                if mem_ok and rem_retry > 5.0:
                    try:
                        rc, _out, timed_out, _ = _exec_subproc(
                            [
                                "cmake",
                                "--build",
                                str(cov_build_dir),
                                "-j",
                                str(cov_retry_jobs),
                            ],
                            cwd=worktree_dir,
                            env=env,
                            timeout_s=min(float(config.fuzz_timeout_s), max(1.0, rem_retry)),
                            low_priority=True,
                        )
                    except OSError as exc:
                        logger.warning("[job %s] fuzz_coverage aborted: cmake build retry failed to launch: %s", job_tag, exc)
                        return default_res, {}, False
            if timed_out or rc != 0:
                logger.warning(
                    "[job %s] fuzz_coverage aborted: cmake build %s (rc=%d): %s",
                    job_tag,
                    "timed out" if timed_out else "failed",
                    rc,
                    _tail_utf8(_out, 300).strip(),
                )
                return default_res, {}, timed_out

        cov_fuzz_bin = _resolve_binary(cov_build_dir / "bin" / "fuzz")
        valid_targets = list(targets)
        rem = deadline - time.monotonic()
        if rem > 0:
            list_env = dict(env)
            list_env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"
            try:
                l_rc, l_out, l_to, _ = _exec_subproc(
                    [str(cov_fuzz_bin)],
                    cwd=worktree_dir,
                    env=list_env,
                    timeout_s=min(60.0, max(1.0, rem)),
                )
            except OSError as exc:
                logger.warning("[job %s] fuzz_coverage: fuzz binary target probe failed (%s)", job_tag, exc)
                l_rc, l_out, l_to = 0, "", False
            if l_to:
                logger.warning("[job %s] fuzz_coverage aborted: PRINT_ALL_FUZZ_TARGETS_AND_ABORT timed out", job_tag)
                return default_res, {}, True
            if l_rc == 0:
                available = {ln.strip() for ln in l_out.splitlines() if ln.strip()}
                if available:
                    valid_targets = [t for t in targets if t in available]
                    if not valid_targets:
                        logger.warning(
                            "[job %s] fuzz_coverage aborted: 0/%d target(s) present in coverage fuzz binary",
                            job_tag,
                            len(targets),
                        )
                        return default_res, {}, False

        reach_set: set[str] = (
            {_normalize_rel_path(f) for f in reachability_files if _normalize_rel_path(f)}
            if reachability_files
            else set()
        )

        tmp_cov_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("staged_corpus", "staged_discovered"):
            (tmp_cov_dir / sub).mkdir(parents=True, exist_ok=True)
        profraw_files: list[Path] = []
        any_timeout = False

        target_timeout_s, per_target_helper_timeout_s, merged_helper_timeout_s = (
            _effective_fuzz_coverage_timeouts(config)
        )
        cov_workers = min(max(1, int(getattr(config, "fuzz_jobs", 1))), len(valid_targets))
        cov_stop = threading.Event()

        def _run_cov_target(target: str) -> tuple[str, list[Path], bool, bool, float, bool, bool]:
            if cov_stop.is_set():
                return target, [], False, False, 0.0, False, False
            rem = deadline - time.monotonic()
            if rem <= 0:
                cov_stop.set()
                return target, [], True, False, 0.0, False, False
            seed_dir, _ = ensure_fuzz_corpus_and_dicts(target, config, lock)
            inline_seed_dir = _prepare_inline_seed_dir(
                seed_dir,
                _safe_child_path(tmp_cov_dir, "staged_corpus", target),
                target=target,
                suite_label="fuzz_coverage",
            )
            discovered_dir = _safe_child_path(Path(config.fuzz_discovered_dir), target)
            corpus_dirs: list[str] = []
            if inline_seed_dir is not None:
                corpus_dirs.append(str(inline_seed_dir))
            if discovered_dir.is_dir() and any(discovered_dir.iterdir()):
                staged_discovered_dir = _prepare_inline_seed_dir(
                    discovered_dir,
                    _safe_child_path(tmp_cov_dir, "staged_discovered", target),
                    target=target,
                    suite_label="fuzz_coverage (discovered)",
                    max_seeds=MAX_INLINE_DISCOVERED_SEEDS,
                    skip_crash_prefix=True,
                )
                if staged_discovered_dir is not None:
                    corpus_dirs.append(str(staged_discovered_dir))
            if not corpus_dirs:
                empty_c = _safe_child_path(tmp_cov_dir, f"empty_{target}")
                empty_c.mkdir(parents=True, exist_ok=True)
                corpus_dirs.append(str(empty_c))

            profraw = _safe_child_path(tmp_cov_dir, f"{target}.profraw")
            try:
                profraw.unlink(missing_ok=True)
            except OSError:
                pass
            t_env = dict(env)
            t_env["FUZZ"] = target
            t_env["LLVM_PROFILE_FILE"] = str(profraw)
            target_cap_s = min(target_timeout_s, max(1.0, rem))
            try:
                f_rc, f_out, t_to, f_elapsed = _exec_subproc(
                    [str(cov_fuzz_bin), *corpus_dirs],
                    cwd=worktree_dir,
                    env=t_env,
                    timeout_s=target_cap_s,
                )
            except OSError:
                cov_stop.set()
                return target, [], False, True, 0.0, False, False
            if t_to:
                logger.warning(
                    "[job %s] fuzz_coverage target %s timed out (cap=%.0fs); continuing with remaining targets",
                    job_tag,
                    target,
                    target_cap_s,
                )
                if deadline - time.monotonic() <= 5.0:
                    cov_stop.set()
                return target, [], True, False, round(float(f_elapsed), 2), False, False
            t_oom = is_oom_guarded_result(f_rc, f_out, timed_out=t_to)
            t_host_oom = is_host_memory_oom_guarded(f_rc, f_out, timed_out=t_to)
            if f_rc != 0:
                logger.warning(
                    "[job %s] fuzz_coverage target %s exited %d: %s",
                    job_tag,
                    target,
                    f_rc,
                    _tail_utf8(f_out, 400).strip(),
                )
            found: list[Path] = []
            if not t_oom:
                if profraw.is_file():
                    found.append(profraw)
                else:
                    found.extend(sorted(tmp_cov_dir.glob(f"{target}*.profraw")))
            return target, found, False, False, round(float(f_elapsed), 2), t_oom, t_host_oom

        def _measure_target_reachability(
            target: str,
            t_profraws: list[Path],
            t_timed_out: bool,
        ) -> tuple[str, int | None]:
            """Measure covered line count in reach_set for a single target.

            Returns (target, hits) where hits=None means uncertain (fail-open).
            """
            if t_timed_out or not t_profraws:
                return target, None
            rem_t = deadline - time.monotonic()
            if rem_t <= 0:
                return target, None
            t_profdata = tmp_cov_dir / f"{target}.profdata"
            try:
                m_rc, _m_out, m_to, _ = _exec_subproc(
                    ["llvm-profdata", "merge", "-sparse", *[str(p) for p in t_profraws], "-o", str(t_profdata)],
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(per_target_helper_timeout_s, max(1.0, rem_t)),
                )
            except OSError:
                return target, None
            if m_to or m_rc != 0 or not t_profdata.is_file():
                return target, None

            rem_t = deadline - time.monotonic()
            if rem_t <= 0:
                return target, None
            try:
                e_rc, e_out, e_to, _ = _exec_subproc(
                    [
                        "llvm-cov",
                        "export",
                        "-summary-only",
                        str(cov_fuzz_bin),
                        f"-instr-profile={t_profdata}",
                        f"-ignore-filename-regex={_COV_IGNORE_REGEX}",
                    ],
                    cwd=worktree_dir,
                    env=env,
                    timeout_s=min(per_target_helper_timeout_s, max(1.0, rem_t)),
                    max_capture_bytes=_LLVM_COV_EXPORT_MAX_BYTES,
                )
            except OSError:
                return target, None
            if e_to or e_rc != 0 or not e_out.strip():
                return target, None
            try:
                t_json = _parse_llvm_cov_json(e_out)
            except (json.JSONDecodeError, ValueError):
                return target, None
            hits, has_table = _count_covered_lines_in_files(t_json, worktree_dir, reach_set)
            if not has_table:
                return target, None
            return target, hits

        ran_cov_parallel = cov_workers > 1 and len(valid_targets) > 1
        if not ran_cov_parallel:
            cov_outcomes = [_run_cov_target(t) for t in valid_targets]
        else:
            with ThreadPoolExecutor(max_workers=cov_workers) as pool:
                cov_outcomes = list(pool.map(_run_cov_target, valid_targets))

        cov_oom_indices = [
            idx
            for idx, (_tgt, found_files, t_to, os_err, _el, t_oom, t_host_oom) in enumerate(cov_outcomes)
            if t_oom
            and not t_to
            and not os_err
            and not found_files
            and (ran_cov_parallel or t_host_oom)
        ]
        if cov_oom_indices and not cov_stop.is_set() and (deadline - time.monotonic()) > 15.0:
            logger.warning(
                "[job %s] fuzz_coverage: %d/%d target(s) hit OOM-GUARD at workers=%d; "
                "retrying sequentially (workers=1)...",
                job_tag,
                len(cov_oom_indices),
                len(valid_targets),
                cov_workers if ran_cov_parallel else 1,
            )
            min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
            mem_ok, _mem_reason = wait_for_host_memory(
                min_free_gb,
                max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, deadline - time.monotonic() - 10.0)),
                suite_name="fuzz_coverage (workers=1 retry)",
            )
            if mem_ok:
                for idx in cov_oom_indices:
                    if cov_stop.is_set() or (deadline - time.monotonic()) <= 5.0:
                        break
                    cov_outcomes[idx] = _run_cov_target(valid_targets[idx])

        if any(item[3] for item in cov_outcomes):
            logger.warning(
                "[job %s] fuzz_coverage aborted: coverage fuzz binary failed to launch (OSError; cov_bin=%s)",
                job_tag,
                cov_fuzz_bin,
            )
            return default_res, {}, False
        target_replay_s: dict[str, float] = {}
        for _tgt, found_files, t_to, _, t_elapsed, _, _ in cov_outcomes:
            target_replay_s[_tgt] = t_elapsed
            profraw_files.extend(found_files)
            if t_to:
                any_timeout = True

        if not profraw_files:
            # Graceful degradation under mocked _run_subprocess
            logger.warning(
                "[job %s] fuzz_coverage aborted: 0 profraw files produced across %d target(s) (timed_out=%s)",
                job_tag,
                len(valid_targets),
                any_timeout,
            )
            return default_res, {}, any_timeout

        targets_reaching: list[str] = []
        targets_filtered: list[str] = []
        target_hits: dict[str, int] = {}
        prefilter_complete = False
        if reach_set:
            if cov_workers <= 1:
                reach_outcomes = [
                    _measure_target_reachability(tgt, found_files, t_to)
                    for tgt, found_files, t_to, _, _, _, _ in cov_outcomes
                ]
            else:
                with ThreadPoolExecutor(max_workers=cov_workers) as pool:
                    reach_outcomes = list(
                        pool.map(
                            lambda item: _measure_target_reachability(item[0], item[1], item[2]),
                            cov_outcomes,
                        )
                    )
            prefilter_complete = True
            for tgt, hits in reach_outcomes:
                if hits is None:
                    # Uncertain reachability (timeout or llvm-cov error): fail-open and keep target.
                    targets_reaching.append(tgt)
                elif hits > 0:
                    target_hits[tgt] = hits
                    targets_reaching.append(tgt)
                else:
                    target_hits[tgt] = 0
                    targets_filtered.append(tgt)

        def _export_abort_result(err_msg: str, *, timed_out_flag: bool) -> tuple[dict[str, Any], dict[str, set[int]], bool]:
            if not prefilter_complete:
                return default_res, {}, timed_out_flag
            # Preserve completed per-target reachability pre-filter results even if merged export fails.
            return (
                {
                    "ran": True,
                    "ok": True,
                    "timed_out": any_timeout or timed_out_flag,
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "changed_lines_total": 0,
                    "changed_lines_covered": 0,
                    "coverage_pct": 0.0,
                    "uncovered_hunks": [],
                    "targets_checked": list(valid_targets),
                    "targets_reaching_changed_files": list(targets_reaching),
                    "targets_filtered_out": list(targets_filtered),
                    "target_hits": dict(target_hits),
                    "target_replay_s": dict(target_replay_s),
                    "prefilter_complete": True,
                    "error": err_msg,
                },
                {},
                any_timeout or timed_out_flag,
            )

        merged_profdata = tmp_cov_dir / "merged.profdata"
        rem = deadline - time.monotonic()
        if rem <= 0:
            logger.warning("[job %s] fuzz_coverage aborted: overall deadline exceeded before llvm-profdata merge", job_tag)
            return _export_abort_result("overall deadline exceeded before llvm-profdata merge", timed_out_flag=True)
        try:
            m_rc, _m_out, m_to, _ = _exec_subproc(
                ["llvm-profdata", "merge", "-sparse", *[str(p) for p in profraw_files], "-o", str(merged_profdata)],
                cwd=worktree_dir,
                env=env,
                timeout_s=min(merged_helper_timeout_s, max(1.0, rem)),
            )
        except OSError as exc:
            logger.warning("[job %s] fuzz_coverage aborted: llvm-profdata unavailable or failed to launch: %s", job_tag, exc)
            return _export_abort_result(f"llvm-profdata failed to launch: {exc}", timed_out_flag=False)
        if m_to or m_rc != 0 or not merged_profdata.is_file():
            logger.warning(
                "[job %s] fuzz_coverage aborted: llvm-profdata merge %s (rc=%d, profdata_exists=%s): %s",
                job_tag,
                "timed out" if m_to else "failed",
                m_rc,
                merged_profdata.is_file(),
                _tail_utf8(_m_out, 300).strip(),
            )
            return _export_abort_result(
                f"llvm-profdata merge {'timed out' if m_to else 'failed'} (rc={m_rc})",
                timed_out_flag=m_to,
            )

        rem = deadline - time.monotonic()
        if rem <= 0:
            logger.warning("[job %s] fuzz_coverage aborted: overall deadline exceeded before llvm-cov export", job_tag)
            return _export_abort_result("overall deadline exceeded before llvm-cov export", timed_out_flag=True)

        # Scope llvm-cov export strictly to changed repo files and strip expansions/functions so
        # full Bitcoin Core coverage JSON stays tiny (~KB instead of 100+ MB exceeding capture caps).
        export_sources: list[str] = []
        try:
            wt_resolved = worktree_dir.resolve()
        except OSError:
            wt_resolved = worktree_dir
        for rel in sorted(changed_lines_by_file):
            norm_rel = _normalize_rel_path(rel)
            if not norm_rel:
                continue
            cand_path = worktree_dir / norm_rel
            try:
                if cand_path.resolve().is_relative_to(wt_resolved) and cand_path.is_file():
                    export_sources.append(str(cand_path))
            except OSError:
                continue

        base_export_cmd: list[str] = [
            "llvm-cov",
            "export",
            "-skip-expansions",
            "-skip-functions",
            f"-instr-profile={merged_profdata}",
            f"-ignore-filename-regex={_COV_IGNORE_REGEX}",
            str(cov_fuzz_bin),
        ]
        export_cmd = [*base_export_cmd, *export_sources]
        try:
            e_rc, e_out, e_to, _ = _exec_subproc(
                export_cmd,
                cwd=worktree_dir,
                env=env,
                timeout_s=min(merged_helper_timeout_s, max(1.0, rem)),
                max_capture_bytes=_LLVM_COV_EXPORT_MAX_BYTES,
            )
            if export_sources and not e_to and e_rc != 0:
                # Fallback once without source filter if llvm-cov rejects an unmapped file path.
                rem_fb = deadline - time.monotonic()
                if rem_fb > 1.0:
                    e_rc, e_out, e_to, _ = _exec_subproc(
                        base_export_cmd,
                        cwd=worktree_dir,
                        env=env,
                        timeout_s=min(merged_helper_timeout_s, max(1.0, rem_fb)),
                        max_capture_bytes=_LLVM_COV_EXPORT_MAX_BYTES,
                    )
        except OSError as exc:
            logger.warning("[job %s] fuzz_coverage aborted: llvm-cov unavailable or failed to launch: %s", job_tag, exc)
            return _export_abort_result(f"llvm-cov failed to launch: {exc}", timed_out_flag=False)
        if e_to or e_rc != 0 or not e_out.strip():
            logger.warning(
                "[job %s] fuzz_coverage aborted: llvm-cov export %s (rc=%d, empty=%s): %s",
                job_tag,
                "timed out" if e_to else "failed",
                e_rc,
                not e_out.strip(),
                _tail_utf8(e_out, 300).strip(),
            )
            return _export_abort_result(
                f"llvm-cov export {'timed out' if e_to else 'failed'} (rc={e_rc})",
                timed_out_flag=e_to,
            )

        try:
            cov_json = _parse_llvm_cov_json(e_out)
        except json.JSONDecodeError as exc:
            logger.warning("[job %s] fuzz_coverage aborted: llvm-cov export JSON parse error: %s", job_tag, exc)
            return _export_abort_result(f"llvm-cov export JSON parse error: {exc}", timed_out_flag=False)
        except ValueError:
            logger.warning("[job %s] fuzz_coverage aborted: llvm-cov export returned non-object JSON", job_tag)
            return _export_abort_result("llvm-cov export returned non-object JSON", timed_out_flag=False)

        cov_covered_lines = _extract_covered_lines_from_llvm_cov_json(cov_json, worktree_dir)

        total_lines = 0
        covered_lines = 0
        uncovered_hunks: list[dict[str, Any]] = []
        for rel in sorted(changed_lines_by_file):
            norm_rel = _normalize_rel_path(rel)
            chg_set = {int(ln) for ln in changed_lines_by_file[rel] if int(ln) > 0}
            if not chg_set:
                continue
            chg_set = filter_cpp_comment_and_blank_lines(worktree_dir, norm_rel, chg_set)
            if not chg_set:
                continue
            cov_set = cov_covered_lines.get(norm_rel, set())
            hit_set = chg_set & cov_set
            miss_lines = sorted(chg_set - cov_set)
            total_lines += len(chg_set)
            covered_lines += len(hit_set)
            if miss_lines:
                uncovered_hunks.append({"file": norm_rel, "lines": miss_lines})

        coverage_pct = round(100.0 * covered_lines / total_lines, 1) if total_lines > 0 else 0.0
        return (
            {
                "ran": True,
                "ok": True,
                "timed_out": any_timeout,
                "elapsed_s": round(time.monotonic() - started, 3),
                "changed_lines_total": total_lines,
                "changed_lines_covered": covered_lines,
                "coverage_pct": coverage_pct,
                "uncovered_hunks": uncovered_hunks,
                "targets_checked": list(valid_targets),
                "targets_reaching_changed_files": list(targets_reaching),
                "targets_filtered_out": list(targets_filtered),
                "target_hits": dict(target_hits),
                "target_replay_s": dict(target_replay_s),
                "prefilter_complete": prefilter_complete,
                "error": "",
            },
            cov_covered_lines,
            any_timeout,
        )
    finally:
        _remove_tree(tmp_cov_dir)
        _remove_tree(cov_tmpdir)


class IdleFuzzerController:
    """Preemptible low-priority idle-time master fuzzer (libfuzzer-nosan + ASan replay)."""

    def __init__(
        self,
        config: Any,
        *,
        corpora_lock: threading.Lock | None = None,
        can_run_fn: Callable[[], tuple[bool, str, str]] | None = None,
    ) -> None:
        self.config = config
        self._corpora_lock = corpora_lock or threading.Lock()
        self._can_run_fn = can_run_fn or (lambda: (False, "", ""))
        self._lock = threading.Lock()
        self._wake_cond = threading.Condition(self._lock)
        self._preempt_event = threading.Event()
        self._stop_event = threading.Event()
        self._parked_event = threading.Event()
        self._parked_event.set()
        self._manual_paused = False
        self._active_proc: subprocess.Popen[str] | None = None

        enabled = bool(
            getattr(config, "enabled", True)
            and getattr(config, "fuzz_enabled", True)
            and getattr(config, "idle_fuzz_enabled", True)
        )
        self._state = "idle" if enabled else "disabled"
        self._current_target = ""
        self._targets_fuzzed_count = 0
        self._crashes_found = 0
        self._last_crash_at = ""
        self._last_error = ""
        self._discovered_seeds_cached = 0
        self._discovered_seeds_cached_at = 0.0
        self._discovered_refresh_in_flight = False
        self._discovered_cache_gen = 0
        self._crashes_sig_cached: tuple[tuple[str, int, int], ...] | None = None
        self._crashes_count_cached = 0
        self._crashes_last_at_cached = ""
        self._thread: threading.Thread | None = None
        if enabled:
            self._thread = threading.Thread(
                target=self._loop,
                name="idle-fuzzer",
                daemon=True,
            )
            self._thread.start()

    def invalidate_discovered_cache(self) -> None:
        with self._lock:
            self._discovered_cache_gen += 1
            self._discovered_seeds_cached = 0
            self._discovered_seeds_cached_at = 0.0

    def _refresh_discovered_seeds_async(self) -> None:
        with self._lock:
            if self._stop_event.is_set() or self._discovered_refresh_in_flight:
                return
            self._discovered_refresh_in_flight = True
            gen = self._discovered_cache_gen
        discovered_dir = Path(self.config.fuzz_discovered_dir)

        def _worker() -> None:
            try:
                count = _count_discovered_seeds(discovered_dir)
                with self._lock:
                    if self._discovered_cache_gen == gen:
                        self._discovered_seeds_cached = count
                        self._discovered_seeds_cached_at = time.monotonic()
            finally:
                with self._lock:
                    self._discovered_refresh_in_flight = False

        threading.Thread(
            target=_worker,
            name="discovered-seeds-refresh",
            daemon=True,
        ).start()

    def _get_discovered_seeds_cached(self, *, ttl_s: float = 60.0) -> int:
        now = time.monotonic()
        with self._lock:
            cached = self._discovered_seeds_cached
            cached_at = self._discovered_seeds_cached_at
        if cached_at > 0.0:
            if (now - cached_at) >= ttl_s:
                self._refresh_discovered_seeds_async()
            return cached
        # First call (or after clear_cache): trigger non-blocking refresh so /v1/health stays fast
        self._refresh_discovered_seeds_async()
        return cached

    def _get_crashes_summary_cached(self) -> tuple[int, str]:
        crashes_dir = Path(self.config.fuzz_crashes_dir)
        sig = _crashes_dir_signature(crashes_dir)
        with self._lock:
            if self._crashes_sig_cached == sig:
                return self._crashes_count_cached, self._crashes_last_at_cached
        if not sig:
            count, last_at = 0, ""
        else:
            crash_info = list_private_crashes(crashes_dir)
            count = int(crash_info["count"])
            last_at = (
                str(crash_info["crashes"][0].get("found_at") or "")
                if crash_info["crashes"]
                else ""
            )
        with self._lock:
            self._crashes_sig_cached = sig
            self._crashes_count_cached = count
            self._crashes_last_at_cached = last_at
        return count, last_at

    def status(self) -> dict[str, Any]:
        crashes_count, last_crash_at = self._get_crashes_summary_cached()
        discovered_total = self._get_discovered_seeds_cached()
        with self._lock:
            return {
                "enabled": bool(
                    self.config.enabled
                    and self.config.fuzz_enabled
                    and self.config.idle_fuzz_enabled
                ),
                "state": self._state,
                "current_target": self._current_target,
                "targets_fuzzed_count": self._targets_fuzzed_count,
                "discovered_seeds_total": discovered_total,
                "crashes_found": max(self._crashes_found, crashes_count),
                "last_crash_at": self._last_crash_at or last_crash_at,
            }

    def _terminate_active_proc(self) -> None:
        with self._lock:
            proc = self._active_proc
        if proc is None or proc.poll() is not None:
            return
        try:
            _kill_process_group(proc)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def pause_and_wait(self, timeout_s: float = 10.0, *, manual: bool = False) -> dict[str, Any]:
        """Preempt any running idle fuzzing subprocess and block until parked (< 5s)."""
        with self._lock:
            if manual:
                self._manual_paused = True
            self._preempt_event.set()
            if self._state == "running":
                self._state = "idle" if manual else "preempted"
            self._wake_cond.notify_all()
        self._terminate_active_proc()
        self._parked_event.wait(timeout=max(0.1, timeout_s))
        with self._lock:
            if self._state not in ("disabled", "error"):
                self._state = "idle" if manual else "preempted"
            self._current_target = ""
        return self.status()

    def resume(self, *, clear_manual: bool = False) -> dict[str, Any]:
        """Allow idle fuzzing to run again when ready and queues are empty."""
        with self._lock:
            if clear_manual:
                self._manual_paused = False
            if (
                not self.config.enabled
                or not self.config.fuzz_enabled
                or not self.config.idle_fuzz_enabled
            ):
                self._state = "disabled"
            elif not self._manual_paused:
                self._preempt_event.clear()
                if self._state in ("preempted", "error"):
                    self._state = "idle"
                self._wake_cond.notify_all()
        return self.status()

    def shutdown(self) -> None:
        with self._lock:
            self._stop_event.set()
            self._preempt_event.set()
            self._wake_cond.notify_all()
        self._terminate_active_proc()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=5.0)

    def _run_preemptible(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
    ) -> tuple[int, str, bool]:
        from bitcoin_audit_worker import dynamic_runner

        if self._stop_event.is_set() or self._preempt_event.is_set():
            return -1, "", True

        actual_cmd = dynamic_runner._wrap_low_priority(cmd)
        if os.name != "nt" and shutil.which("nice"):
            if len(actual_cmd) >= 3 and actual_cmd[0] == "nice" and actual_cmd[1] == "-n":
                actual_cmd = actual_cmd[3:]
            actual_cmd = ["nice", "-n", "19", *actual_cmd]

        popen_kwargs: dict[str, Any] = {
            "cwd": str(cwd),
            "env": scrub_subprocess_env(env),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(actual_cmd, **popen_kwargs)
        register_active_child_pid(proc.pid)
        if os.name != "nt":
            try:
                Path(f"/proc/{proc.pid}/oom_score_adj").write_text(
                    f"{dynamic_runner.DEFAULT_CHILD_OOM_SCORE_ADJ}\n",
                    encoding="ascii",
                )
            except OSError:
                pass

        should_kill_immediately = False
        with self._lock:
            self._active_proc = proc
            if self._stop_event.is_set() or self._preempt_event.is_set():
                should_kill_immediately = True

        # Drain stdout continuously in a bounded reader thread to prevent 64 KiB pipe deadlock
        buf = _BoundedTailBuffer(DEFAULT_MAX_CAPTURE_BYTES)
        stream = getattr(proc, "stdout", None)
        reader_thread: threading.Thread | None = None
        if stream is not None:
            def _drain() -> None:
                try:
                    for line in stream:
                        buf.append(line)
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        stream.close()
                    except OSError:
                        pass

            reader_thread = threading.Thread(
                target=_drain,
                name="idle-fuzzer-stdout",
                daemon=True,
            )
            reader_thread.start()

        deadline = time.monotonic() + max(1.0, timeout_s)
        next_ram_check = time.monotonic() + dynamic_runner.RAM_WATCHDOG_POLL_S
        max_ram_gb = float(getattr(self.config, "max_worker_ram_gb", 28))
        min_free_gb = float(getattr(self.config, "min_host_free_ram_gb", 12))
        oom_killed = False
        oom_reason = ""
        try:
            if should_kill_immediately:
                self._terminate_active_proc()
            else:
                while proc.poll() is None:
                    now = time.monotonic()
                    if self._stop_event.is_set() or self._preempt_event.is_set() or now >= deadline:
                        self._terminate_active_proc()
                        break
                    if now >= next_ram_check:
                        next_ram_check = now + dynamic_runner.RAM_WATCHDOG_POLL_S
                        breached, reason = dynamic_runner.check_ram_guard(
                            proc.pid,
                            max_ram_gb=max_ram_gb,
                            min_host_free_ram_gb=min_free_gb,
                        )
                        if breached:
                            logger.warning("[idle-fuzzer] %s", reason)
                            oom_killed = True
                            oom_reason = reason
                            self._terminate_active_proc()
                            break
                    time.sleep(0.1)

            if reader_thread is not None:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._terminate_active_proc()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
                reader_thread.join(timeout=2.0)
                out = buf.getvalue()
            else:
                out = ""
                try:
                    comm_out, _ = proc.communicate(timeout=2.0)
                    out = comm_out or ""
                except subprocess.TimeoutExpired:
                    self._terminate_active_proc()
                    try:
                        comm_out, _ = proc.communicate(timeout=2.0)
                        out = comm_out or ""
                    except subprocess.TimeoutExpired:
                        out = ""

            if oom_killed:
                notice = f"[OOM-GUARD] {oom_reason}\n" if oom_reason else "[OOM-GUARD] Terminated idle fuzzer\n"
                return OOM_GUARD_RETURN_CODE, (out + "\n" + notice if out else notice), False

            rc = proc.returncode if proc.returncode is not None else -1
            return rc, out, self._preempt_event.is_set() or self._stop_event.is_set()
        finally:
            unregister_active_child_pid(proc.pid)
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None

    def _run_idle_iteration(self, commit_sha: str) -> None:
        nosan_bin = _resolve_binary(Path(self.config.fuzz_nosan_build_dir) / "bin" / "fuzz")
        asan_bin = _resolve_binary(Path(self.config.fuzz_build_dir) / "bin" / "fuzz")
        if not nosan_bin.exists() or not asan_bin.exists():
            self._preempt_event.wait(timeout=1.0)
            return

        tmp_root = Path(self.config.tmp_dir)
        tmp_root.mkdir(parents=True, exist_ok=True)
        env = _build_sanitizer_env(Path(self.config.worktree_dir), self.config)
        idle_list_tmpdir = short_job_tmp_dir(tmp_root, "", "idl")
        try:
            idle_list_tmpdir.mkdir(parents=True, exist_ok=True)
            list_env = dict(env)
            list_env["TMPDIR"] = str(idle_list_tmpdir)
            list_env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"
            rc, list_out, preempted = self._run_preemptible(
                [str(nosan_bin)],
                cwd=Path(self.config.worktree_dir),
                env=list_env,
                timeout_s=30.0,
            )
        finally:
            _remove_tree(idle_list_tmpdir)
        if preempted or rc != 0:
            return
        targets = [ln.strip() for ln in list_out.splitlines() if is_safe_fuzz_target(ln.strip())]
        if not targets:
            self._preempt_event.wait(timeout=1.0)
            return

        discovered_root = Path(self.config.fuzz_discovered_dir)
        discovered_root.mkdir(parents=True, exist_ok=True)

        for target in targets:
            if self._stop_event.is_set() or self._preempt_event.is_set():
                return
            ready, _s1, _s2 = self._can_run_fn()
            if not ready:
                return
            if not is_safe_fuzz_target(target):
                continue
            try:
                discovered_dir = _safe_child_path(discovered_root, target)
                tmp_idle_dir = _safe_child_path(tmp_root, f"idle_{target}")
            except ValueError:
                continue

            with self._lock:
                self._current_target = target
                self._state = "running"

            target_tmpdir = short_job_tmp_dir(tmp_root, "", "id")
            try:
                target_tmpdir.mkdir(parents=True, exist_ok=True)
                seed_dir, dict_file = ensure_fuzz_corpus_and_dicts(target, self.config, self._corpora_lock)
                discovered_dir.mkdir(parents=True, exist_ok=True)
                tmp_idle_dir.mkdir(parents=True, exist_ok=True)
                work_corpus = tmp_idle_dir / "work"
                art_dir = tmp_idle_dir / "artifacts"
                work_corpus.mkdir(parents=True, exist_ok=True)
                art_dir.mkdir(parents=True, exist_ok=True)

                t_env = dict(env)
                t_env["FUZZ"] = target
                t_env["TMPDIR"] = str(target_tmpdir)
                cmd = [
                    str(nosan_bin),
                    "-max_total_time=60",
                    "-max_len=65536",
                    f"-rss_limit_mb={self.config.fuzz_rss_limit_mb}",
                    "-reload=0",
                    f"-artifact_prefix={art_dir}/",
                ]
                if dict_file is not None:
                    cmd.append(f"-dict={dict_file}")
                cmd.append(str(work_corpus))
                if seed_dir is not None:
                    cmd.append(str(seed_dir))
                if any(discovered_dir.iterdir()):
                    cmd.append(str(discovered_dir))

                f_rc, f_out, preempted = self._run_preemptible(
                    cmd,
                    cwd=Path(self.config.worktree_dir),
                    env=t_env,
                    timeout_s=90.0,
                )
                if preempted:
                    return
                if f_rc == OOM_GUARD_RETURN_CODE or "[OOM-GUARD]" in (f_out or ""):
                    logger.warning("[idle-fuzzer] target %s terminated by OOM guard; skipping crash save", target)
                    continue

                if f_rc == 0 and any(work_corpus.iterdir()):
                    # ASan/UBSan replay of newly discovered seeds before merging
                    a_rc, a_out, preempted = self._run_preemptible(
                        [str(asan_bin), "-runs=1", f"-artifact_prefix={art_dir}/", str(work_corpus)],
                        cwd=Path(self.config.worktree_dir),
                        env=t_env,
                        timeout_s=60.0,
                    )
                    if preempted:
                        return
                    if a_rc == OOM_GUARD_RETURN_CODE or "[OOM-GUARD]" in (a_out or ""):
                        logger.warning("[idle-fuzzer] ASan replay of %s terminated by OOM guard", target)
                        continue
                    if a_rc == 0:
                        self._run_preemptible(
                            [str(asan_bin), "-merge=1", "-set_cover_merge=1", "-prefer_small=1", str(discovered_dir), str(work_corpus)],
                            cwd=Path(self.config.worktree_dir),
                            env=t_env,
                            timeout_s=60.0,
                        )
                        if not self._preempt_event.is_set() and not self._stop_event.is_set():
                            _compact_discovered_corpus(
                                asan_bin,
                                discovered_dir,
                                Path(self.config.worktree_dir),
                                t_env,
                                target=target,
                                tmp_parent=tmp_idle_dir,
                                timeout_s=60.0,
                                run_fn=lambda cmd_arg, cwd_arg, env_arg, to_arg: self._run_preemptible(
                                    cmd_arg,
                                    cwd=cwd_arg,
                                    env=env_arg,
                                    timeout_s=to_arg,
                                ),
                            )
                    else:
                        f_rc = a_rc
                        f_out = a_out

                if f_rc != 0 and f_rc != OOM_GUARD_RETURN_CODE and "[OOM-GUARD]" not in (f_out or ""):
                    artifacts = sorted(p for p in art_dir.iterdir() if p.is_file())
                    if artifacts:
                        rec = _save_private_crash(
                            fuzz_crashes_dir=Path(self.config.fuzz_crashes_dir),
                            target=target,
                            commit_sha=commit_sha,
                            reproduced=True,
                            artifact_path=artifacts[0],
                            repro_command=f"FUZZ={target} {asan_bin} {artifacts[0]}",
                            stack_tail=f_out,
                        )
                        with self._lock:
                            self._crashes_found += 1
                            self._last_crash_at = rec["found_at"]

                with self._lock:
                    self._targets_fuzzed_count += 1
            finally:
                _remove_tree(tmp_idle_dir)
                _remove_tree(target_tmpdir)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                can_check = (not self._manual_paused) and (not self._preempt_event.is_set())
            if can_check:
                ready, fuzz_sha, nosan_sha = self._can_run_fn()
            else:
                ready, fuzz_sha, nosan_sha = False, "", ""

            # Atomically re-check preemption under lock before clearing _parked_event
            with self._lock:
                if (
                    self._stop_event.is_set()
                    or self._manual_paused
                    or self._preempt_event.is_set()
                    or not ready
                    or not fuzz_sha
                    or not nosan_sha
                ):
                    if self._state == "running":
                        self._state = "preempted" if self._preempt_event.is_set() else "idle"
                    self._current_target = ""
                    self._parked_event.set()
                    self._wake_cond.wait(timeout=0.5)
                    continue
                self._parked_event.clear()

            try:
                self._run_idle_iteration(nosan_sha)
            except Exception as exc:
                logger.warning("Idle fuzzer iteration failed: %s", exc)
                with self._lock:
                    self._state = "error"
                    self._last_error = str(exc)
            finally:
                with self._lock:
                    self._current_target = ""
                    if self._state == "running":
                        self._state = "preempted" if self._preempt_event.is_set() else "idle"
                    self._parked_event.set()


def run_eval_harness(
    *,
    job_id: str,
    repo_url: str,
    head_sha: str,
    mode: str,
    target: str,
    timeout_s: float,
    payload_bytes: bytes,
    seed_blobs: Sequence[bytes] | None = None,
    config: Any,
    git_manager: GitCloneManager,
) -> dict[str, Any]:
    """Run an isolated Ephyra evaluation harness (functional_script or fuzz_inputs) under timeout."""
    started = time.monotonic()
    if not is_safe_fuzz_target(target):
        raise ValueError("Invalid eval target name")
    if mode not in ("functional_script", "fuzz_inputs"):
        raise ValueError(f"Unsupported eval mode: {mode}")

    if mode == "functional_script":
        from bitcoin_audit_worker.repro_runner import validate_python_test_code

        try:
            script_text = payload_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("functional_script payload must be valid UTF-8") from exc
        validate_python_test_code(script_text)

    eval_root = Path(config.tmp_dir) / f"{job_id}_eval"
    eval_tmpdir = short_job_tmp_dir(Path(config.tmp_dir), job_id, "ev")
    eval_wt = eval_root / "wt"

    coverage_delta = {
        "lines_added": 0,
        "branches_added": 0,
        "coverage_pct_before": 0.0,
        "coverage_pct_after": 0.0,
    }
    failure_tail = ""
    crashed = False
    ok = False
    status = "completed"

    try:
        eval_root.mkdir(parents=True, exist_ok=True)
        eval_tmpdir.mkdir(parents=True, exist_ok=True)
        if mode == "functional_script":
            git_manager.prepare_worktree(
                repo_url,
                head_sha,
                head_sha,
                eval_wt,
            )
            script_path = eval_root / "eval_script.py"
            script_path.write_bytes(payload_bytes)
            env = _build_sanitizer_env(eval_wt, config)
            env["TMPDIR"] = str(eval_tmpdir)
            existing_pp = env.get("PYTHONPATH", "")
            func_pp = str(eval_wt / "test" / "functional")
            env["PYTHONPATH"] = f"{func_pp}{os.pathsep}{existing_pp}" if existing_pp else func_pp
            env["BUILD_DIR"] = str(config.build_dir)

            rc, out, timed_out, _ = _exec_subproc(
                [sys.executable, str(script_path)],
                cwd=eval_root,
                env=env,
                timeout_s=min(float(timeout_s), 120.0),
            )
            has_crash_marker = _EVAL_CRASH_MARKER_RE.search(out or "") is not None
            crashed = bool(timed_out or rc != 0 or has_crash_marker)
            ok = (not timed_out) and (rc == 0) and (not crashed)
            status = "timed_out" if timed_out else "completed"
            failure_tail = "" if ok else _tail_utf8(out, MAX_TAIL_BYTES)

        elif mode == "fuzz_inputs":
            corpus_dir = eval_root / "corpus"
            corpus_dir.mkdir(parents=True, exist_ok=True)
            blobs = list(seed_blobs) if seed_blobs is not None else [payload_bytes]
            for idx, blob in enumerate(blobs):
                (corpus_dir / f"seed_{idx}").write_bytes(blob)

            cov_bin = _resolve_binary(Path(config.cov_build_dir) / "bin" / "fuzz")
            fuzz_bin = _resolve_binary(Path(config.fuzz_build_dir) / "bin" / "fuzz")
            use_cov = cov_bin.exists()
            run_bin = cov_bin if use_cov else fuzz_bin

            env = _build_sanitizer_env(Path(config.worktree_dir), config)
            env["TMPDIR"] = str(eval_tmpdir)
            env["FUZZ"] = target
            profraw = eval_root / "eval.profraw"
            if use_cov:
                env["LLVM_PROFILE_FILE"] = str(profraw)

            art_dir = eval_root / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            rc, out, timed_out, _ = _exec_subproc(
                [
                    str(run_bin),
                    "-runs=1",
                    f"-rss_limit_mb={config.fuzz_rss_limit_mb}",
                    f"-artifact_prefix={art_dir}/",
                    str(corpus_dir),
                ],
                cwd=eval_root,
                env=env,
                timeout_s=min(float(timeout_s), 120.0),
            )
            has_crash_marker = _EVAL_CRASH_MARKER_RE.search(out or "") is not None
            crashed = bool(timed_out or rc != 0 or has_crash_marker)
            ok = (not timed_out) and (rc == 0) and (not crashed)
            status = "timed_out" if timed_out else "completed"
            failure_tail = "" if ok else _tail_utf8(out, MAX_TAIL_BYTES)

            # Attempt coverage_delta computation when profraw + tools exist
            if use_cov and profraw.is_file():
                try:
                    merged = eval_root / "eval.profdata"
                    m_rc, _mo, m_to, _ = _exec_subproc(
                        ["llvm-profdata", "merge", "-sparse", str(profraw), "-o", str(merged)],
                        cwd=eval_root,
                        env=env,
                        timeout_s=20.0,
                    )
                    if not m_to and m_rc == 0 and merged.is_file():
                        e_rc, e_out, e_to, _ = _exec_subproc(
                            ["llvm-cov", "export", "-summary-only", f"-instr-profile={merged}", str(run_bin)],
                            cwd=eval_root,
                            env=env,
                            timeout_s=20.0,
                            max_capture_bytes=_LLVM_COV_EXPORT_MAX_BYTES,
                        )
                        if not e_to and e_rc == 0 and e_out.strip():
                            cov_data = _parse_llvm_cov_json(e_out)
                            data_items = cov_data.get("data")
                            first_item = (
                                data_items[0]
                                if isinstance(data_items, list) and data_items and isinstance(data_items[0], Mapping)
                                else {}
                            )
                            totals_raw = first_item.get("totals")
                            totals: Mapping[str, Any] = totals_raw if isinstance(totals_raw, Mapping) else {}
                            lines_raw = totals.get("lines")
                            lines_info: Mapping[str, Any] = lines_raw if isinstance(lines_raw, Mapping) else {}
                            branches_raw = totals.get("branches")
                            branches_info: Mapping[str, Any] = branches_raw if isinstance(branches_raw, Mapping) else {}
                            lines_cov = int(lines_info.get("covered", 0))
                            branches_cov = int(branches_info.get("covered", 0))
                            pct_after = round(float(lines_info.get("percent", 0.0)), 2)
                            coverage_delta = {
                                "lines_added": lines_cov,
                                "branches_added": branches_cov,
                                "coverage_pct_before": 0.0,
                                "coverage_pct_after": pct_after,
                            }
                except Exception:
                    pass
        else:
            raise ValueError(f"Unsupported eval mode: {mode}")
    except Exception as exc:
        crashed = True
        ok = False
        status = "failed"
        failure_tail = _tail_utf8(str(exc), MAX_TAIL_BYTES)
    finally:
        if eval_wt.exists():
            try:
                with git_manager.clone_lock():
                    run_git(
                        ["worktree", "remove", "--force", str(eval_wt)],
                        cwd=git_manager.clone_dir,
                        timeout_s=30.0,
                        check=False,
                    )
                    run_git(["worktree", "prune"], cwd=git_manager.clone_dir, timeout_s=30.0, check=False)
            except Exception:
                pass
        _remove_tree(eval_root)
        _remove_tree(eval_tmpdir)

    elapsed_s = round(time.monotonic() - started, 3)
    eval_result = {
        "mode": mode,
        "target": target,
        "ok": ok,
        "crashed": crashed,
        "coverage_delta": coverage_delta,
        "failure_tail": failure_tail,
        "elapsed_s": elapsed_s,
    }
    all_passed = (status == "completed") and ok
    return {
        "job_id": job_id,
        "job_type": "eval_harness",
        "priority": "low",
        "status": status,
        "all_passed": all_passed,
        "failure_summary": "" if all_passed else (failure_tail.splitlines()[0][:200] if failure_tail else "eval_harness failed"),
        "repo_url": repo_url,
        "base_sha": head_sha,
        "head_sha": head_sha,
        "suites_requested": [],
        "patch_applied": False,
        "elapsed_s": elapsed_s,
        "error": "" if ok else failure_tail,
        "eval_result": eval_result,
    }
