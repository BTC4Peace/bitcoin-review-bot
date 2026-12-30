"""Bounded, sandboxed PoC repro verification with head-vs-base calibration."""

from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import inspect
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.git_sync import (
    GitCloneManager,
    _remove_tree,
    apply_patch_index,
    run_git,
    validate_repo_url,
    validate_sha,
)
from bitcoin_audit_worker.mutation_runner import (
    _HIGH_RISK_PREFIXES,
    _normalize_rel_path,
    is_high_risk_cpp_path,
    is_production_cpp_path,
)
from bitcoin_audit_worker.proc_utils import (
    DEFAULT_TEST_MAX_FILE_SIZE_MB,
    call_with_supported_kwargs,
    short_job_tmp_dir,
    strip_boost_disabled_lines,
)

logger = logging.getLogger("bitcoin_audit_worker.repro")

MAX_REPRO_CODE_BYTES = 32_768
MAX_REPRO_INCLUDES = 16
DEFAULT_REPRO_TIMEOUT_S = 180.0
MAX_REPRO_TIMEOUT_S = 300.0
MAX_TAIL_BYTES = 8_192
_OOM_GUARD_RETURN_CODE = -9

MAX_FUZZ_INPUT_BYTES = 65_536
MAX_FUZZ_BUILDER_BYTES = 8_192
FUZZ_BUILDER_TIMEOUT_S = 2.0
FUZZ_BUILDER_MEM_LIMIT_BYTES = 256 * 1024 * 1024

BOOST_TARGET_PATH_RE = re.compile(
    r"^src/(?:[A-Za-z0-9_.-]+/)*test/[A-Za-z0-9_.-]+_tests\.cpp$"
)
TEST_CASE_NAME_RE = re.compile(r"^audit_repro_[a-z0-9_]{1,48}$")
SAFE_INCLUDE_RE = re.compile(
    r'^#include\s+(?:"[A-Za-z0-9_./-]+\.(?:h|hpp|hh)"|<[A-Za-z0-9_./-]+(?:\.(?:h|hpp))?>)$'
)
FUNCTIONAL_TMP_REL = "test/functional/audit_repro_tmp.py"

_BOOST_SUITE_RE = re.compile(
    r"\bBOOST_(?:FIXTURE_TEST_SUITE|AUTO_TEST_SUITE)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_BOOST_SUITE_MACRO_RE = re.compile(
    r"\bBOOST_(?:AUTO_TEST_SUITE_END|FIXTURE_TEST_SUITE|AUTO_TEST_SUITE)\b"
)
_BOOST_SUITE_END_RE = re.compile(r"\bBOOST_AUTO_TEST_SUITE_END\s*\(\s*\)")
_BOOST_CASE_DEF_RE = re.compile(
    r"\bBOOST_(?:AUTO|FIXTURE)_TEST_CASE\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_INCLUDE_LINE_RE = re.compile(r"^[ \t]*#\s*include\b[^\n]*", re.MULTILINE)

_CPP_BLOCKED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("system() call", re.compile(r"\bsystem\s*\(")),
    ("popen() call", re.compile(r"\bpopen\s*\(")),
    ("exec*() call", re.compile(r"\b(?:exec[lv][a-z]*|fexecve)\s*\(")),
    ("fork()/vfork() call", re.compile(r"\bv?fork\s*\(")),
    ("posix_spawn*() call", re.compile(r"\bposix_spawn[a-z_]*\s*\(")),
    ("syscall() call", re.compile(r"\bsyscall\s*\(")),
    ("dlopen()/dlsym() call", re.compile(r"\bdl(?:open|sym|mopen)\s*\(")),
    ("inline assembly", re.compile(r"\b(?:__asm__|__asm|asm)\b")),
    ("fstream/filesystem access", re.compile(r"\b(?:std\s*::\s*)?(?:(?:i|o)?fstream|filesystem)\b")),
    ("fopen()/freopen() call", re.compile(r"\bf(?:re)?open\s*\(")),
    ("<sys/socket.h> include", re.compile(r'<\s*sys/socket\.h\s*>|"\s*sys/socket\.h\s*"', re.IGNORECASE)),
    ("<netdb.h> include", re.compile(r'<\s*netdb\.h\s*>|"\s*netdb\.h\s*"', re.IGNORECASE)),
    ("curl/curl.h include", re.compile(r"curl/curl\.h", re.IGNORECASE)),
    ("absolute #include path", re.compile(r'#\s*include\s*["<]/')),
    ("parent-traversal #include path", re.compile(r'#\s*include\s*["<][^">]*\.\.')),
)

_CPP_RAW_BLOCKED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("trigraph sequence", re.compile(r"\?\?[=/'()!<>-]")),
    ("line continuation", re.compile(r"\\\r?\n")),
)

_CPP_STRIPPED_BLOCKED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("preprocessor directive in test_code", re.compile(r"#")),
    ("C++ digraph token", re.compile(r"%:|<%|%>")),
)

_BLOCKED_INCLUDE_EXACT = frozenset(
    {
        "sys/socket.h",
        "netdb.h",
        "curl/curl.h",
        "spawn.h",
        "dlfcn.h",
        "sys/syscall.h",
        "syscall.h",
        "fstream",
        "filesystem",
        "util/sock.h",
        "util/subprocess.h",
        "netbase.h",
    }
)
_BLOCKED_INCLUDE_PREFIXES = (
    "netinet/",
    "arpa/",
    "curl/",
)

_PY_BLOCKED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("urllib usage", re.compile(r"\burllib\b")),
    ("http.client usage", re.compile(r"\bhttp\.client\b")),
    ("requests usage", re.compile(r"\brequests\b")),
    ("httpx usage", re.compile(r"\bhttpx\b")),
    ("subprocess usage", re.compile(r"\bsubprocess\b")),
    ("os.system usage", re.compile(r"\bos\.system\b")),
    ("os.popen usage", re.compile(r"\bos\.popen\b")),
    ("os.exec* usage", re.compile(r"\bos\.exec")),
    ("os.spawn*/posix_spawn* usage", re.compile(r"\bos\.(?:posix_)?spawn")),
    ("os.fork* usage", re.compile(r"\bos\.fork")),
    ("pty usage", re.compile(r"\bpty\b")),
    ("shutil.rmtree on absolute path", re.compile(r"""shutil\.rmtree\s*\(\s*["']/""")),
    ("socket.create_connection usage", re.compile(r"\bsocket\.create_connection\b")),
    ("socket.socket usage", re.compile(r"\bsocket\.socket\b")),
    (
        "direct socket import",
        re.compile(r"(?:^|[;\n])\s*(?:import\s+[^\n]*\bsocket\b|from\s+socket\b)", re.MULTILINE),
    ),
    (
        "from os import system/popen/exec*/spawn*/fork*",
        re.compile(
            r"(?:^|[;\n])\s*from\s+os\s+import\s+[^\n]*\b(?:system|popen|exec[a-z]*|(?:posix_)?spawn[a-z]*|fork[a-z]*)\b",
            re.MULTILINE,
        ),
    ),
)

_PY_BLOCKED_MODULES = (
    "urllib",
    "http.client",
    "requests",
    "httpx",
    "subprocess",
    "pty",
    "socket",
    "importlib",
    "ctypes",
    "runpy",
    "code",
    "codeop",
    "asyncio",
    "multiprocessing",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "webbrowser",
    "builtins",
    "posix",
    "nt",
    "_posixsubprocess",
)

_PY_BLOCKED_BUILTINS = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})

_FUZZ_BUILDER_BANNED_NAMES = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "open",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "input",
        "breakpoint",
        "memoryview",
        "type",
        "object",
        "os",
        "sys",
        "subprocess",
        "socket",
        "pathlib",
        "ctypes",
        "importlib",
        "builtins",
        "__builtins__",
        "help",
        "exit",
        "quit",
    }
)

_CRASH_SIGNATURE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AddressSanitizer(?::|[ \t]+CHECK failed\b)"),
    re.compile(r"UndefinedBehaviorSanitizer(?::|[ \t]+CHECK failed\b)"),
    re.compile(r"ThreadSanitizer(?::|[ \t]+CHECK failed\b)"),
    re.compile(r"MemorySanitizer(?::|[ \t]+CHECK failed\b)"),
    re.compile(r"LeakSanitizer(?::|[ \t]+CHECK failed\b)"),
    re.compile(r"HWAddressSanitizer(?::|[ \t]+CHECK failed\b)"),
    re.compile(r"runtime error:"),
    re.compile(r"DEADLYSIGNAL"),
    re.compile(r"SEGV on unknown address"),
    re.compile(r"Assertion .* failed"),
    re.compile(r"Check failed"),
    re.compile(r"(?:(?:^|[\r\n])[ \t]*|:[ \t]+)`(?=[ \t]*[^`\s])[^`\r\n]+`[ \t]+check failed\b"),
    re.compile(
        r"(?:^|\s|[/\\])(?:src|test)[/\\][^\s:]{1,256}\.(?:cpp|cc|cxx|c|h|hpp|hh):\d+[ \t]+"
        r"\S[^\r\n]{0,1023}:[ \t]+unreachable\."
    ),
    re.compile(r"Fatal internal error", re.IGNORECASE),
    re.compile(r"Internal bug detected", re.IGNORECASE),
    re.compile(r"std::terminate"),
    re.compile(r"std::bad_alloc"),
    re.compile(r"stack-overflow"),
    re.compile(r"heap-use-after-free"),
    re.compile(r"heap-buffer-overflow"),
    re.compile(r"stack-buffer-overflow"),
    re.compile(r"global-buffer-overflow"),
    re.compile(r"use-after-poison"),
    re.compile(r"use-after-return"),
    re.compile(r"stack-use-after-scope"),
    re.compile(r"memory access violation", re.IGNORECASE),
    re.compile(
        r'^[ \t]*(?:unknown location(?:\(0\)|:0):[ \t]+)?'
        r'fatal error:?[ \t]+in[ \t]+"[^"\r\n]+":[ \t]*signal:[ \t]*'
        r'(?!(?-i:SIG(?!(?:ABRT|BUS|FPE|ILL|SEGV|SYS|TRAP)\b)[A-Z0-9_]+\b))'
        r'(?!SIG(?:ALRM|CHLD|CLD|CONT|HUP|INT|IO|KILL|PIPE|POLL|PROF|PWR|QUIT|STOP|TERM|TSTP|TTIN|TTOU|URG|USR1|USR2|VTALRM|WINCH|XCPU|XFSZ)\b)\S',
        re.IGNORECASE,
    ),
    re.compile(
        r'^[ \t]*(?:unknown location(?:\(0\)|:0):[ \t]+)?'
        r'fatal error:?[ \t]+in[ \t]+"[^"\r\n]+":[ \t]*'
        r'(?:integer divide by zero|integer overflow|floating point divide by zero|'
        r'illegal opcode|illegal instruction|privileged instruction|'
        r'stack overflow|data misalignment|array bounds exceeded)\b',
        re.IGNORECASE,
    ),
)

_CRASH_SIGNATURE_FALLBACK_TIERS: tuple[tuple[re.Pattern[str], ...], ...] = (
    (re.compile(r"(?:==\d+==[ \t]*)?ERROR:[ \t]*libFuzzer:(?![ \t]*(?i:timeout\b))[ \t]*\S"),),
    (re.compile(r"SUMMARY:[ \t]*libFuzzer:(?![ \t]*(?i:timeout\b))[ \t]*\S"),),
    (re.compile(r"Process terminated by signal"),),
    (re.compile(r"\b(?:SIGSEGV|SIGABRT|SIGBUS|SIGFPE|SIGILL|SIGTRAP|SIGSYS)\b"),),
)

_NEW_API_PY_RE = re.compile(
    r"(?:\bAttributeError\b|\bImportError\b|\bModuleNotFoundError\b|Method not found|-32601)",
    re.IGNORECASE,
)

_DIFF_OUT_RE = re.compile(r"^[ \t]*DIFF_OUT:(.*)$")
_MAX_DIFF_OUT_LINES = 64
_MAX_DIFF_OUT_BYTES = 16_384
_CONSENSUS_SCRIPT_CRYPTO_PREFIXES = (
    "src/consensus/",
    "src/script/",
    "src/crypto/",
    "src/secp256k1/",
)

FUNCTIONAL_MISMATCH_ERROR_PREFIX = "functional_py head/base failure mismatch"
_TRACEBACK_HEADER_RE = re.compile(r"^Traceback \(most recent call last\):[ \t]*\r?$", re.MULTILINE)
_FUNC_TMP_FRAME_RE = re.compile(
    r'^[ \t]+File\s+"(?:[^"\r\n]*[/\\])?audit_repro_tmp\.py",\s*line\s+(\d+)\b'
)
_PY_EXC_LINE_RE = re.compile(
    r"^("
    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*"
    r"(?:"
    r"(?:BaseException|BaseExceptionGroup|Exception|ExceptionGroup|"
    r"StopIteration|StopAsyncIteration|SystemExit|KeyboardInterrupt|"
    r"GeneratorExit|Warning|SkipTest|TimeoutExpired|RemoteDisconnected|"
    r"BadStatusLine|IncompleteRead|CannotSendRequest|ResponseNotReady)"
    r"|[A-Za-z_][A-Za-z0-9_]*(?:ExceptionGroup|Error|Exception|Warning|Exit|Interrupt)"
    r")"
    r"|(?:[A-Za-z_][A-Za-z0-9_]*\.)+(?:Error|error)"
    r")(?::(?:\s|$)|\s*$)"
)
_NODE_STDERR_SECTION_RE = re.compile(
    r"(?im)^\[(?:node[^\]]*|[^\]]*bitcoind[^\]]*)/stderr\][ \t]*\r?$"
)


def _derive_functional_random_seed(head_sha: str, base_sha: str, test_code: str) -> int:
    """Derive a deterministic positive 63-bit PRNG seed shared across functional_py Head and Base runs."""
    digest = hashlib.sha256(
        f"{head_sha}\n{base_sha}\n{test_code}".encode("utf-8", errors="replace")
    ).digest()
    # Positive 63-bit integer matching BitcoinTestFramework --randomseed range
    return (int.from_bytes(digest[:8], "big") & ((1 << 63) - 1)) or 1


def _extract_functional_failure_signature(
    output: str,
    *,
    strip_node_stderr: bool = True,
) -> tuple[tuple[int, ...], str]:
    """Extract (audit_repro_tmp.py line-number tuple, exception class) from the last matching traceback."""
    if not output:
        return (), ""
    cleaned = strip_functional_test_boilerplate(output)
    if strip_node_stderr:
        stderr_match = _NODE_STDERR_SECTION_RE.search(cleaned)
        if stderr_match:
            cleaned = cleaned[: stderr_match.start()]
    matches = list(_TRACEBACK_HEADER_RE.finditer(cleaned))
    if not matches:
        return (), ""

    last_sig: tuple[tuple[int, ...], str] = ((), "")
    for idx, hdr in enumerate(matches):
        seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(cleaned)
        segment = cleaned[hdr.end() : seg_end]
        if segment.startswith("\r\n"):
            segment = segment[2:]
        elif segment.startswith(("\n", "\r")):
            segment = segment[1:]
        frames: list[int] = []
        exc_type = ""
        for line in segment.splitlines():
            if not line:
                break
            if line[0] in (" ", "\t"):
                m_frame = _FUNC_TMP_FRAME_RE.match(line)
                if m_frame:
                    frames.append(int(m_frame.group(1)))
                continue
            m_exc = _PY_EXC_LINE_RE.match(line)
            if m_exc:
                raw_exc = m_exc.group(1)
                tail_exc = raw_exc.rsplit(".", 1)[-1]
                exc_type = raw_exc if tail_exc in ("Error", "error") else tail_exc
            break
        if frames:
            last_sig = (tuple(frames), exc_type)
    return last_sig


def _format_functional_failure_site(frames: Sequence[int], exc_type: str) -> str:
    """Format an extracted audit_repro_tmp.py frame tuple and exception class concisely."""
    if len(frames) > 8:
        loc = (
            "->".join(str(ln) for ln in frames[:3])
            + "->...->"
            + "->".join(str(ln) for ln in frames[-4:])
        )
    else:
        loc = "->".join(str(ln) for ln in frames)
    site = f"audit_repro_tmp.py:{loc}" if loc else "audit_repro_tmp.py"
    return f"{site} ({exc_type})" if exc_type else site


def _is_functional_setup_crash(output: str) -> bool:
    """Return True if functional_py crashed inside BitcoinTestFramework setup before run_test()."""
    text = output or ""
    if "test_framework.py" not in text:
        return False
    if re.search(r"AttributeError:\s*'[^']*'\s*object\s+has\s+no\s+attribute\s+'log'", text):
        return True
    return "FileExistsError" in text and "os.makedirs" in text

_CPP_OR_CMAKE_SUFFIXES = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".cmake",
    ".in",
)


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


def _build_primary_cmake_configure_cmd(
    worktree_dir: Path,
    build_dir: Path,
    config: Any,
) -> list[str]:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner.build_primary_cmake_configure_cmd(worktree_dir, build_dir, config)


def _exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 600.0,
    low_priority: bool = True,
    max_file_size_mb: int | None = None,
) -> tuple[int, str, bool, float]:
    from bitcoin_audit_worker import dynamic_runner

    return call_with_supported_kwargs(
        dynamic_runner._run_subprocess,
        cmd,
        optional_kwargs={"max_file_size_mb": max_file_size_mb},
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
) -> tuple[int, str, bool, float]:
    return call_with_supported_kwargs(
        _exec_subproc,
        cmd,
        optional_kwargs={"max_file_size_mb": max_file_size_mb},
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


def _has_symlink_component(path: Path, root: Path) -> bool:
    """Return True if path or any intermediate parent below root is a symlink."""
    cur = path
    while True:
        if cur.is_symlink():
            return True
        if cur == root:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _extract_include_inner(include_line: str) -> str:
    m = re.match(r'^#include\s+(?:"([^"]+)"|<([^>]+)>)$', include_line.strip())
    if not m:
        return ""
    return m.group(1) or m.group(2) or ""


_RAW_STRING_PREFIXES = ("u8R\"", "uR\"", "UR\"", "LR\"", "R\"")


def _match_raw_string_end(code: str, start: int) -> int | None:
    """If code[start:] starts a C++ raw string literal, return the end index after closing quote."""
    if start > 0 and (code[start - 1].isalnum() or code[start - 1] == "_"):
        return None
    prefix_len = 0
    for pref in _RAW_STRING_PREFIXES:
        if code.startswith(pref, start):
            prefix_len = len(pref)
            break
    if prefix_len == 0:
        return None

    delim_start = start + prefix_len
    n = len(code)
    max_delim_end = min(n, delim_start + 17)
    paren_idx = -1
    for j in range(delim_start, max_delim_end):
        ch = code[j]
        if ch == "(":
            paren_idx = j
            break
        if ch in (")", "\\") or ch.isspace():
            return None
    if paren_idx == -1:
        return None

    delim = code[delim_start:paren_idx]
    closing = f"){delim}\""
    close_idx = code.find(closing, paren_idx + 1)
    if close_idx == -1:
        return n
    return close_idx + len(closing)


def _mask_cpp_comments_and_literals(code: str) -> str:
    """Replace C/C++ comment & string/char literal interiors with spaces while preserving length & newlines.

    Handles C++14 numeric digit separators (e.g. `1'000'000`, `0x1'000`) so `'` inside numbers
    never desynchronizes character-literal lexing.
    """
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        raw_end = _match_raw_string_end(code, i)
        if raw_end is not None:
            # Preserve exact character count & newlines while masking content
            out.append('"')
            for ch_inner in code[i + 1 : raw_end - 1]:
                out.append("\n" if ch_inner == "\n" else " ")
            if raw_end - i >= 2:
                out.append('"')
            i = raw_end
            continue

        ch = code[i]
        # C++ preprocessing number (handles C++14 digit separator `'` inside literals like 1'000)
        if (
            (ch.isdigit() or (ch == "." and i + 1 < n and code[i + 1].isdigit()))
            and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_"))
        ):
            out.append(ch)
            i += 1
            while i < n:
                c = code[i]
                if c.isalnum() or c in ("_", "."):
                    out.append(c)
                    i += 1
                    if c in ("e", "E", "p", "P") and i < n and code[i] in ("+", "-"):
                        out.append(code[i])
                        i += 1
                elif c == "'" and i + 1 < n and (code[i + 1].isalnum() or code[i + 1] == "_"):
                    out.append(c)
                    i += 1
                else:
                    break
            continue

        if ch in ('"', "'"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = code[i]
                if c == "\n" and quote == "'":
                    # Unterminated char literal cannot cross a newline in C++
                    out.append("\n")
                    i += 1
                    break
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    nxt_c = code[i + 1]
                    out.append("\n" if nxt_c == "\n" else " ")
                    i += 2
                    continue
                if c == quote:
                    out.append(quote)
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = code[i + 1]
            if nxt == "/":
                out.append(" ")
                out.append(" ")
                i += 2
                while i < n and code[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
            if nxt == "*":
                out.append(" ")
                out.append(" ")
                i += 2
                while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                    out.append("\n" if code[i] == "\n" else " ")
                    i += 1
                if i + 1 < n:
                    out.append(" ")
                    out.append(" ")
                    i += 2
                else:
                    while i < n:
                        out.append("\n" if code[i] == "\n" else " ")
                        i += 1
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def _strip_cpp_comments_and_literals(code: str) -> str:
    """Strip C/C++ comments and mask string/char literal contents for macro scanning."""
    return _mask_cpp_comments_and_literals(code)


def _check_balanced_braces(stripped: str) -> None:
    """Verify curly braces in comment/literal-stripped C++ code are balanced and never dip below 0."""
    depth = 0
    for c in stripped:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth < 0:
                raise ValueError("test_code has unbalanced closing '}' that escapes test case scope")
    if depth != 0:
        raise ValueError("test_code has unbalanced curly braces")


def _validate_boost_test_code_structure(test_code: str, test_case_name: str) -> bool:
    """Validate Boost test_code against suite/macro spoofing and brace escape.

    Returns True if test_code already defines a complete single BOOST_*_TEST_CASE
    matching test_case_name; False if test_code is a bare body to wrap.
    Raises ValueError on any suite macro, brace escape, or test-case spoofing.
    """
    stripped = _strip_cpp_comments_and_literals(test_code)
    if _BOOST_SUITE_MACRO_RE.search(stripped):
        raise ValueError("test_code must not contain BOOST_*_TEST_SUITE or BOOST_AUTO_TEST_SUITE_END macros")

    case_matches = list(_BOOST_CASE_DEF_RE.finditer(stripped))
    if not case_matches:
        _check_balanced_braces(stripped)
        return False
    if len(case_matches) > 1:
        raise ValueError("test_code must not define multiple BOOST_*_TEST_CASE blocks")

    m_case = case_matches[0]
    if m_case.group(1) != test_case_name:
        raise ValueError(
            f"Embedded BOOST_*_TEST_CASE name does not match {test_case_name!r}"
        )
    if stripped[: m_case.start()].strip():
        raise ValueError("test_code must not contain statements before BOOST_*_TEST_CASE")

    # Verify single balanced {...} body with no trailing statements at suite scope.
    idx = m_case.end()
    n = len(stripped)
    while idx < n and stripped[idx] != "{":
        idx += 1
    if idx >= n:
        raise ValueError("Embedded BOOST_*_TEST_CASE is missing opening '{'")
    depth = 0
    while idx < n:
        c = stripped[idx]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                if stripped[idx + 1 :].strip():
                    raise ValueError("test_code must not contain trailing code outside BOOST_*_TEST_CASE")
                return True
        idx += 1
    raise ValueError("Embedded BOOST_*_TEST_CASE has unbalanced braces")


def _is_blocked_py_module(name: str) -> bool:
    clean = (name or "").strip()
    return any(clean == mod or clean.startswith(f"{mod}.") for mod in _PY_BLOCKED_MODULES)


def _is_blocked_os_attr(attr: str) -> bool:
    return (
        attr in ("system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "*")
        or attr.startswith(("exec", "spawn", "posix_spawn", "fork"))
    )


def _validate_python_ast(test_code: str) -> None:
    """AST-based validation blocking dangerous imports, aliases, and dynamic escapes (fail-closed)."""
    try:
        tree = ast.parse(test_code)
    except SyntaxError as exc:
        raise ValueError(f"Invalid Python syntax in test_code: {exc.msg}") from exc

    os_aliases: set[str] = {"os"}
    sys_aliases: set[str] = {"sys"}
    shutil_aliases: set[str] = {"shutil"}
    socket_aliases: set[str] = {"socket"}
    builtins_aliases: set[str] = {"builtins", "__builtins__"}
    rmtree_aliases: set[str] = set()
    blocked_name_aliases: set[str] = set(_PY_BLOCKED_BUILTINS)

    # First pass: collect import aliases & block dangerous imports directly
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_blocked_py_module(alias.name):
                    raise ValueError(f"Blocked Python import: {alias.name!r}")
                local = alias.asname or alias.name.split(".", 1)[0]
                if alias.name == "os":
                    os_aliases.add(local)
                elif alias.name == "sys":
                    sys_aliases.add(local)
                elif alias.name == "shutil":
                    shutil_aliases.add(local)
                elif alias.name == "socket":
                    socket_aliases.add(local)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if _is_blocked_py_module(mod):
                raise ValueError(f"Blocked Python import from {mod!r}")
            if mod == "http":
                for alias in node.names:
                    if alias.name in ("client", "*"):
                        raise ValueError("Blocked Python import from 'http'")
            if mod == "os":
                for alias in node.names:
                    if _is_blocked_os_attr(alias.name):
                        raise ValueError(f"Blocked Python import from 'os': {alias.name!r}")
            if mod == "sys":
                for alias in node.names:
                    if alias.name in ("modules", "*"):
                        raise ValueError("Blocked Python import of 'sys.modules'")
            if mod == "shutil":
                for alias in node.names:
                    if alias.name == "rmtree":
                        rmtree_aliases.add(alias.asname or alias.name)
            if mod == "operator":
                for alias in node.names:
                    if alias.name in ("attrgetter", "*"):
                        raise ValueError("Blocked Python import from 'operator'")

    # Second pass: inspect names, attribute accesses, subscripts, and calls
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id == "__builtins__":
                raise ValueError("Blocked Python construct in test_code (__builtins__ access)")
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name):
                base = node.value.id
                if base in os_aliases and _is_blocked_os_attr(node.attr):
                    raise ValueError(f"Blocked Python construct in test_code ({base}.{node.attr})")
                if base in socket_aliases and node.attr in ("socket", "create_connection"):
                    raise ValueError(f"Blocked Python construct in test_code ({base}.{node.attr})")
                if base in sys_aliases and node.attr == "modules":
                    raise ValueError(f"Blocked Python construct in test_code ({base}.modules)")
                if base in builtins_aliases:
                    raise ValueError(f"Blocked Python construct in test_code ({base}.{node.attr})")
            if node.attr in ("__builtins__", "__subclasses__", "__globals__", "__import__"):
                raise ValueError(f"Blocked Python reflection construct ({node.attr})")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in blocked_name_aliases:
                    raise ValueError(f"Blocked Python builtin call: {node.func.id}()")
                if node.func.id == "getattr" and node.args:
                    target_arg = node.args[0]
                    if isinstance(target_arg, ast.Name) and target_arg.id in (
                        builtins_aliases | os_aliases | sys_aliases | socket_aliases
                    ):
                        raise ValueError(
                            f"Blocked dynamic getattr() on restricted object {target_arg.id!r}"
                        )
                    if (
                        len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and isinstance(node.args[1].value, str)
                        and (
                            node.args[1].value in blocked_name_aliases
                            or _is_blocked_os_attr(node.args[1].value)
                            or node.args[1].value == "modules"
                        )
                    ):
                        raise ValueError(
                            f"Blocked dynamic getattr() for attribute {node.args[1].value!r}"
                        )
                if node.func.id in rmtree_aliases and node.args:
                    if (
                        isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)
                        and node.args[0].value.startswith("/")
                    ):
                        raise ValueError("Blocked Python construct in test_code (shutil.rmtree on absolute path)")
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in shutil_aliases
                and node.func.attr == "rmtree"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value.startswith("/")
            ):
                raise ValueError("Blocked Python construct in test_code (shutil.rmtree on absolute path)")


def validate_python_test_code(test_code: str) -> None:
    """Validate untrusted Python test code using both pattern checks and fail-closed AST analysis."""
    if not isinstance(test_code, str) or not test_code.strip():
        raise ValueError("test_code must be a non-empty string")
    if "\x00" in test_code:
        raise ValueError("test_code must not contain NUL bytes")
    if len(test_code.encode("utf-8")) > MAX_REPRO_CODE_BYTES:
        raise ValueError(f"test_code exceeds {MAX_REPRO_CODE_BYTES} byte limit")
    normalized_py = re.sub(r"\\\r?\n", " ", test_code)
    for label, pat in _PY_BLOCKED_PATTERNS:
        if pat.search(test_code) or pat.search(normalized_py):
            raise ValueError(f"Blocked Python construct in test_code ({label})")
    _validate_python_ast(test_code)


def validate_fuzz_input_builder_ast(code: str) -> None:
    """Validate untrusted Python fuzz input builder code via fail-closed AST checks."""
    if not isinstance(code, str) or not code.strip():
        raise ValueError("input_builder must be a non-empty string")
    if "\x00" in code:
        raise ValueError("input_builder must not contain NUL bytes")
    if len(code.encode("utf-8")) > MAX_FUZZ_BUILDER_BYTES:
        raise ValueError(f"input_builder exceeds {MAX_FUZZ_BUILDER_BYTES} byte limit")
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        raise ValueError(f"Invalid Python syntax in input_builder: {exc.msg}") from exc

    top_builders = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "build_input"
    ]
    if len(top_builders) != 1:
        raise ValueError(
            "input_builder must define a single top-level 'def build_input(fdp):' function"
        )
    fn_args = top_builders[0].args
    total_pos = len(fn_args.posonlyargs) + len(fn_args.args)
    if (
        total_pos != 1
        or fn_args.vararg is not None
        or fn_args.kwarg is not None
        or bool(fn_args.kwonlyargs)
    ):
        raise ValueError("build_input must accept exactly 1 positional parameter (fdp)")

    for node in ast.walk(tree):
        if isinstance(node, (ast.AsyncFunctionDef, ast.ClassDef, ast.Global, ast.Nonlocal)):
            raise ValueError(
                f"Blocked Python construct in input_builder: {type(node).__name__}"
            )
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name != "struct":
                    raise ValueError(
                        f"Blocked import in input_builder: {alias.name!r} (only 'import struct' allowed)"
                    )
                if alias.asname and (
                    alias.asname.startswith("__") or alias.asname in _FUZZ_BUILDER_BANNED_NAMES
                ):
                    raise ValueError(f"Blocked import alias in input_builder: {alias.asname!r}")
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or node.module != "struct":
                raise ValueError(
                    f"Blocked import from {node.module!r} in input_builder (only 'from struct import pack' allowed)"
                )
            for alias in node.names:
                if alias.name != "pack":
                    raise ValueError(
                        f"Blocked import from 'struct' in input_builder: {alias.name!r} (only 'pack' allowed)"
                    )
                if alias.asname and (
                    alias.asname.startswith("__") or alias.asname in _FUZZ_BUILDER_BANNED_NAMES
                ):
                    raise ValueError(f"Blocked import alias in input_builder: {alias.asname!r}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise ValueError(
                    f"Blocked underscore attribute access in input_builder: {node.attr!r}"
                )
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") or node.id in _FUZZ_BUILDER_BANNED_NAMES:
                raise ValueError(f"Blocked identifier in input_builder: {node.id!r}")
        elif isinstance(node, ast.arg):
            if node.arg.startswith("__") or node.arg in _FUZZ_BUILDER_BANNED_NAMES:
                raise ValueError(f"Blocked parameter name in input_builder: {node.arg!r}")
        elif isinstance(node, ast.FunctionDef):
            if node.name.startswith("__") or node.name in _FUZZ_BUILDER_BANNED_NAMES:
                raise ValueError(f"Blocked function name in input_builder: {node.name!r}")


class FuzzedDataProviderBuilder:
    """Packs bytes matching LLVM FuzzedDataProvider (front=bytes, back=integrals/bools in reverse)."""

    def __init__(self) -> None:
        self._front = bytearray()
        self._remaining = bytearray()
        self._back_chunks: list[bytes] = []

    def add_bool(self, val: bool) -> None:
        self._back_chunks.append(b"\x01" if bool(val) else b"\x00")

    def add_integral(self, val: int, lo: int, hi: int) -> None:
        if isinstance(lo, bool) or not isinstance(lo, int):
            raise TypeError("lo must be an int")
        if isinstance(hi, bool) or not isinstance(hi, int):
            raise TypeError("hi must be an int")
        if isinstance(val, bool) or not isinstance(val, int):
            raise TypeError("val must be an int")
        if hi < lo:
            raise ValueError(f"Invalid range [{lo}, {hi}]")
        if val < lo or val > hi:
            raise ValueError(f"Value {val} out of range [{lo}, {hi}]")
        rng = hi - lo
        if rng == 0:
            return
        nbytes = (rng.bit_length() + 7) // 8
        self._back_chunks.append((val - lo).to_bytes(nbytes, "little"))

    def add_bytes(self, data: bytes | bytearray) -> None:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes or bytearray")
        self._front.extend(bytes(data))

    def add_bytes_with_length(self, data: bytes | bytearray, max_len: int) -> None:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes or bytearray")
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("max_len must be a non-negative int")
        b = bytes(data)
        self.add_integral(len(b), 0, max_len)
        self._front.extend(b)

    def add_remaining_bytes(self, data: bytes | bytearray) -> None:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes or bytearray")
        self._remaining.extend(bytes(data))

    def finish(self) -> bytes:
        return bytes(self._front) + bytes(self._remaining) + b"".join(reversed(self._back_chunks))


def materialize_fuzz_input_bytes(
    *,
    input_b64: str = "",
    input_builder: str = "",
    tmp_dir: Path,
) -> bytes:
    """Decode raw base64 fuzz input or execute AST-validated builder in a scrubbed child Python."""
    clean_b64 = input_b64.strip() if isinstance(input_b64, str) else ""
    has_b64 = bool(clean_b64)
    has_builder = isinstance(input_builder, str) and bool(input_builder.strip())
    if has_b64 == has_builder:
        raise ValueError("Exactly one of input_b64 or input_builder must be non-empty")

    if has_b64:
        if "\x00" in clean_b64:
            raise ValueError("input_b64 must not contain NUL bytes")
        try:
            raw = base64.b64decode(clean_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"input_b64 is not valid base64: {exc}") from exc
        if len(raw) < 1 or len(raw) > MAX_FUZZ_INPUT_BYTES:
            raise ValueError(
                f"Decoded fuzz input length {len(raw)} must be between 1 and {MAX_FUZZ_INPUT_BYTES} bytes"
            )
        return raw

    validate_fuzz_input_builder_ast(input_builder)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fdp_src = inspect.getsource(FuzzedDataProviderBuilder)
    builder_b64 = base64.b64encode(input_builder.encode("utf-8")).decode("ascii")
    harness_src = "\n".join(
        [
            "from __future__ import annotations",
            "import base64",
            "import struct as _real_struct",
            "import sys",
            "",
            fdp_src,
            "",
            "def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):",
            "    if level != 0 or name != 'struct':",
            "        raise ImportError(f'Import of {name!r} is not allowed')",
            "    if fromlist:",
            "        for item in fromlist:",
            "            if item != 'pack':",
            "                raise ImportError(f'Import of {item!r} from struct is not allowed')",
            "    return _real_struct",
            "",
            "_SAFE_BUILTINS = {",
            "    'int': int,",
            "    'bool': bool,",
            "    'bytes': bytes,",
            "    'bytearray': bytearray,",
            "    'str': str,",
            "    'len': len,",
            "    'range': range,",
            "    'enumerate': enumerate,",
            "    'zip': zip,",
            "    'min': min,",
            "    'max': max,",
            "    'sum': sum,",
            "    'abs': abs,",
            "    'isinstance': isinstance,",
            "    'list': list,",
            "    'tuple': tuple,",
            "    'dict': dict,",
            "    'set': set,",
            "    'ValueError': ValueError,",
            "    'TypeError': TypeError,",
            "    'RuntimeError': RuntimeError,",
            "    '__import__': _safe_import,",
            "}",
            "",
            "def _apply_limits() -> None:",
            "    try:",
            "        import resource",
            "        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))",
            f"        resource.setrlimit(resource.RLIMIT_AS, ({FUZZ_BUILDER_MEM_LIMIT_BYTES}, {FUZZ_BUILDER_MEM_LIMIT_BYTES}))",
            "    except (ImportError, ValueError, OSError):",
            "        pass",
            "",
            f"_src = base64.b64decode({builder_b64!r}).decode('utf-8')",
            "_code = compile(_src, '<fuzz_builder>', 'exec')",
            "_apply_limits()",
            "_globals = {'__builtins__': _SAFE_BUILTINS}",
            "exec(_code, _globals)",
            "_fdp = FuzzedDataProviderBuilder()",
            "_res = _globals['build_input'](_fdp)",
            "if _res is None:",
            "    _out = _fdp.finish()",
            "elif isinstance(_res, (bytes, bytearray)):",
            "    _out = bytes(_res)",
            "else:",
            "    raise TypeError(f'build_input(fdp) must return bytes, bytearray, or None, got {type(_res).__name__}')",
            f"if not (1 <= len(_out) <= {MAX_FUZZ_INPUT_BYTES}):",
            f"    raise ValueError(f'fuzz input length {{len(_out)}} must be between 1 and {MAX_FUZZ_INPUT_BYTES} bytes')",
            "sys.stdout.buffer.write(_out)",
            "sys.stdout.buffer.flush()",
        ]
    )
    harness_path = tmp_dir / f"fuzz_builder_{os.getpid()}_{time.monotonic_ns()}.py"
    child_env: dict[str, str] = {"PATH": os.environ.get("PATH", "")}
    if os.name == "nt":
        for win_key in ("SYSTEMROOT", "WINDIR"):
            if os.environ.get(win_key):
                child_env[win_key] = os.environ[win_key]
    try:
        harness_path.write_text(harness_src, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", "-S", str(harness_path)],
            cwd=str(tmp_dir),
            env=child_env,
            capture_output=True,
            timeout=FUZZ_BUILDER_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(
            f"fuzz input builder timed out after {FUZZ_BUILDER_TIMEOUT_S}s"
        ) from exc
    except OSError as exc:
        raise ValueError(f"fuzz input builder failed to execute: {exc}") from exc
    finally:
        try:
            harness_path.unlink(missing_ok=True)
        except OSError:
            pass

    if proc.returncode != 0:
        err_txt = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        raise ValueError(
            f"fuzz input builder failed (rc={proc.returncode}): {err_txt[:500]}"
        )

    out = proc.stdout or b""
    if len(out) < 1 or len(out) > MAX_FUZZ_INPUT_BYTES:
        raise ValueError(
            f"fuzz input builder output length {len(out)} must be between 1 and {MAX_FUZZ_INPUT_BYTES} bytes"
        )
    return out


def validate_repro_spec(
    spec: Mapping[str, Any],
    *,
    worktree_dir: Path | None = None,
) -> dict[str, Any]:
    """Validate and normalize a repro verification specification."""
    if not isinstance(spec, Mapping):
        raise ValueError("Repro specification must be an object")

    mode = spec.get("mode")
    if not isinstance(mode, str) or mode not in ("boost_unit", "functional_py", "fuzz_input"):
        raise ValueError("mode must be 'boost_unit', 'functional_py', or 'fuzz_input'")

    raw_differential = spec.get("differential", False)
    if not isinstance(raw_differential, bool):
        raise ValueError("differential must be a boolean")
    raw_harvest = spec.get("harvest_fuzz_seed", False)
    if not isinstance(raw_harvest, bool):
        raise ValueError("harvest_fuzz_seed must be a boolean")
    if raw_differential and mode == "fuzz_input":
        raise ValueError(
            "differential=True is not supported for mode 'fuzz_input' (use 'boost_unit' or 'functional_py')"
        )

    test_code = ""
    if mode in ("boost_unit", "functional_py"):
        raw_tc = spec.get("test_code")
        if not isinstance(raw_tc, str) or not raw_tc.strip():
            raise ValueError("test_code must be a non-empty string")
        if "\x00" in raw_tc:
            raise ValueError("test_code must not contain NUL bytes")
        if len(raw_tc.encode("utf-8")) > MAX_REPRO_CODE_BYTES:
            raise ValueError(f"test_code exceeds {MAX_REPRO_CODE_BYTES} byte limit")
        test_code = raw_tc

    raw_timeout = DEFAULT_REPRO_TIMEOUT_S if "timeout_s" not in spec else spec["timeout_s"]
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
        raise ValueError("timeout_s must be a finite positive number")
    timeout_val = float(raw_timeout)
    if not math.isfinite(timeout_val) or timeout_val <= 0.0:
        raise ValueError("timeout_s must be a finite positive number")
    timeout_val = max(1.0, min(MAX_REPRO_TIMEOUT_S, timeout_val))

    raw_includes = spec.get("includes")
    includes_list: list[str] = []
    if raw_includes is not None:
        if isinstance(raw_includes, (str, bytes)) or not isinstance(raw_includes, Sequence):
            raise ValueError("includes must be a list of strings")
        if len(raw_includes) > MAX_REPRO_INCLUDES:
            raise ValueError(f"includes exceeds maximum of {MAX_REPRO_INCLUDES} entries")
        for item in raw_includes:
            if not isinstance(item, str):
                raise ValueError("Every includes entry must be a string")
            if "\x00" in item:
                raise ValueError("includes entry must not contain NUL bytes")
            line = item.strip()
            if not line or not SAFE_INCLUDE_RE.fullmatch(line):
                raise ValueError(f"Invalid #include directive: {item!r}")
            inner = _extract_include_inner(line)
            if not inner or ".." in inner or inner.startswith("/"):
                raise ValueError(f"Unsafe #include path: {item!r}")
            inner_norm = inner.replace("\\", "/").lstrip("./").lower()
            if inner_norm in _BLOCKED_INCLUDE_EXACT or inner_norm.startswith(_BLOCKED_INCLUDE_PREFIXES):
                raise ValueError(f"Blocked header in include: {item!r}")
            for label, pat in _CPP_BLOCKED_PATTERNS:
                if pat.search(line):
                    raise ValueError(f"Blocked C++ construct in include ({label}): {item!r}")
            includes_list.append(line)

    if mode == "boost_unit":
        raw_target = spec.get("target_file")
        if not isinstance(raw_target, str) or not raw_target.strip() or "\x00" in raw_target:
            raise ValueError("target_file must be a non-empty string for boost_unit")
        target_str = raw_target.strip()
        if target_str.startswith(("/", "\\")) or ":" in target_str or "\\" in target_str:
            raise ValueError(f"target_file must be a relative POSIX path: {raw_target!r}")
        while target_str.startswith("./"):
            target_str = target_str[2:]
        if ".." in target_str.split("/") or not BOOST_TARGET_PATH_RE.fullmatch(target_str):
            raise ValueError(
                f"target_file must match src/**/test/*_tests.cpp: {raw_target!r}"
            )

        test_case_name = spec.get("test_case_name")
        if not isinstance(test_case_name, str) or not TEST_CASE_NAME_RE.fullmatch(test_case_name):
            raise ValueError(
                "test_case_name must match ^audit_repro_[a-z0-9_]{1,48}$ for boost_unit"
            )

        for label, pat in _CPP_RAW_BLOCKED_PATTERNS:
            if pat.search(test_code):
                raise ValueError(f"Blocked C++ construct in test_code ({label})")
        stripped_cpp = _strip_cpp_comments_and_literals(test_code)
        for label, pat in _CPP_STRIPPED_BLOCKED_PATTERNS:
            if pat.search(stripped_cpp):
                raise ValueError(f"Blocked C++ construct in test_code ({label})")
        for label, pat in _CPP_BLOCKED_PATTERNS:
            if pat.search(test_code) or pat.search(stripped_cpp):
                raise ValueError(f"Blocked C++ construct in test_code ({label})")
        _validate_boost_test_code_structure(test_code, test_case_name)

        if worktree_dir is not None:
            wt_root = worktree_dir.resolve()
            candidate = worktree_dir / target_str
            if _has_symlink_component(candidate, worktree_dir):
                raise ValueError(f"target_file or parent directory is a symlink: {target_str!r}")
            resolved = candidate.resolve()
            if resolved == wt_root or not resolved.is_relative_to(wt_root):
                raise ValueError(f"target_file escapes worktree root: {target_str!r}")
            if not resolved.is_file():
                raise ValueError(f"target_file does not exist in worktree: {target_str!r}")
            content = resolved.read_text(encoding="utf-8", errors="replace")
            _find_boost_suite_injection_point(content, label=target_str)

        return {
            "mode": "boost_unit",
            "target_file": target_str,
            "test_case_name": test_case_name,
            "includes": includes_list,
            "test_code": test_code,
            "timeout_s": timeout_val,
            "differential": raw_differential,
            "harvest_fuzz_seed": raw_harvest,
        }

    if mode == "functional_py":
        validate_python_test_code(test_code)

        raw_case = spec.get("test_case_name")
        case_name = raw_case.strip() if isinstance(raw_case, str) else ""
        return {
            "mode": "functional_py",
            "target_file": FUNCTIONAL_TMP_REL,
            "test_case_name": case_name,
            "includes": includes_list,
            "test_code": test_code,
            "timeout_s": timeout_val,
            "differential": raw_differential,
            "harvest_fuzz_seed": raw_harvest,
        }

    # mode == "fuzz_input"
    from bitcoin_audit_worker import fuzz_deep_runner

    raw_fuzz_target = spec.get("fuzz_target")
    if not isinstance(raw_fuzz_target, str):
        raise ValueError("fuzz_target must be a non-empty string for fuzz_input")
    fuzz_target = raw_fuzz_target.strip()
    if not fuzz_deep_runner.is_safe_fuzz_target(fuzz_target):
        raise ValueError(f"Invalid fuzz_target identifier: {raw_fuzz_target!r}")

    raw_b64 = spec.get("input_b64")
    if raw_b64 is not None and not isinstance(raw_b64, str):
        raise ValueError("input_b64 must be a string")
    raw_builder = spec.get("input_builder")
    if raw_builder is not None and not isinstance(raw_builder, str):
        raise ValueError("input_builder must be a string")

    input_b64 = (raw_b64 or "").strip()
    input_builder = raw_builder or ""
    if not input_b64 and not input_builder.strip():
        raw_tc_alias = spec.get("test_code")
        if raw_tc_alias is not None and not isinstance(raw_tc_alias, str):
            raise ValueError("test_code alias for input_builder must be a string")
        if isinstance(raw_tc_alias, str) and raw_tc_alias.strip():
            input_builder = raw_tc_alias

    if bool(input_b64) == bool(input_builder.strip()):
        raise ValueError("fuzz_input mode requires exactly one of input_b64 or input_builder")

    if input_b64:
        if "\x00" in input_b64:
            raise ValueError("input_b64 must not contain NUL bytes")
        try:
            raw_bytes = base64.b64decode(input_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"input_b64 is not valid base64: {exc}") from exc
        if len(raw_bytes) < 1 or len(raw_bytes) > MAX_FUZZ_INPUT_BYTES:
            raise ValueError(
                f"Decoded input_b64 length {len(raw_bytes)} must be between 1 and {MAX_FUZZ_INPUT_BYTES} bytes"
            )
    else:
        validate_fuzz_input_builder_ast(input_builder)

    return {
        "mode": "fuzz_input",
        "target_file": "",
        "test_case_name": fuzz_target,
        "includes": includes_list,
        "test_code": "",
        "timeout_s": timeout_val,
        "fuzz_target": fuzz_target,
        "input_b64": input_b64,
        "input_builder": input_builder,
        "differential": raw_differential,
        "harvest_fuzz_seed": raw_harvest,
    }


_PP_COND_RE = re.compile(r"^[ \t]*#\s*(if|ifdef|ifndef|endif)\b", re.MULTILINE)
_SUITE_SCAN_TOKEN_RE = re.compile(
    r"(?m)^[ \t]*#\s*(?P<pp>if|ifdef|ifndef|endif)\b"
    r"|\bBOOST_(?:FIXTURE_TEST_SUITE|AUTO_TEST_SUITE)\s*\(\s*(?P<suite>[A-Za-z_][A-Za-z0-9_]*)"
    r"|\b(?P<end>BOOST_AUTO_TEST_SUITE_END)\s*\(\s*\)"
)


def _find_boost_suite_injection_point(text: str, *, label: str = "target_file") -> tuple[int, str]:
    """Locate the final active BOOST_AUTO_TEST_SUITE_END() and its matching suite name.

    Strips comments/string literals and tracks `#if`/`#endif` depth + nested suite stack.
    """
    masked = _mask_cpp_comments_and_literals(text)
    pp_depth = 0
    suite_stack: list[tuple[str, int]] = []
    candidates: list[tuple[int, str, int]] = []

    for m in _SUITE_SCAN_TOKEN_RE.finditer(masked):
        pp = m.group("pp")
        if pp is not None:
            if pp == "endif":
                pp_depth = max(0, pp_depth - 1)
            else:
                pp_depth += 1
            continue
        suite_name = m.group("suite")
        if suite_name is not None:
            suite_stack.append((suite_name, pp_depth))
            continue
        if m.group("end") is not None:
            if suite_stack:
                top_suite, open_pp = suite_stack[-1]
                # A SUITE_END inside a conditional preprocessor block (#if 0 / #ifdef)
                # must not pop an outer suite opened at a shallower preprocessor depth.
                if pp_depth > open_pp:
                    continue
                suite_stack.pop()
                candidates.append((m.start(), top_suite, max(pp_depth, open_pp)))

    if not candidates:
        raise ValueError(
            f"No active BOOST_*_TEST_SUITE / BOOST_AUTO_TEST_SUITE_END() pair found in {label}"
        )
    top_level = [c for c in candidates if c[2] == 0]
    chosen = top_level[-1] if top_level else candidates[-1]
    return chosen[0], chosen[1]


def _inject_boost_test_case(
    file_path: Path,
    *,
    test_case_name: str,
    test_code: str,
    includes: Sequence[str] = (),
) -> str:
    """Inject a single BOOST_AUTO_TEST_CASE before the final active BOOST_AUTO_TEST_SUITE_END()."""
    text = file_path.read_text(encoding="utf-8", errors="replace")
    _find_boost_suite_injection_point(text, label=str(file_path))

    existing_lines = {ln.strip() for ln in text.splitlines()}
    missing_includes = [inc.strip() for inc in includes if inc.strip() and inc.strip() not in existing_lines]
    if missing_includes:
        include_block = "\n".join(missing_includes)
        masked_inc = _mask_cpp_comments_and_literals(text)
        inc_matches = list(_INCLUDE_LINE_RE.finditer(masked_inc))
        if inc_matches:
            pos = inc_matches[-1].end()
            text = text[:pos] + "\n" + include_block + text[pos:]
        else:
            text = include_block + "\n" + text

    end_offset, suite_name = _find_boost_suite_injection_point(text, label=str(file_path))

    is_full_case = _validate_boost_test_code_structure(test_code, test_case_name)
    if is_full_case:
        case_block = f"\n{test_code.strip()}\n\n"
    else:
        case_block = f"\nBOOST_AUTO_TEST_CASE({test_case_name})\n{{\n{test_code.rstrip()}\n}}\n\n"

    updated = text[:end_offset] + case_block + text[end_offset:]
    file_path.write_text(updated, encoding="utf-8")
    return suite_name


def _extract_crash_signature(text: str) -> str:
    if not text:
        return ""
    lines = text.splitlines()
    for patterns in (_CRASH_SIGNATURE_PATTERNS, *_CRASH_SIGNATURE_FALLBACK_TIERS):
        for line in lines:
            for pat in patterns:
                if pat.search(line):
                    return line.strip()[:300]
    return ""


def _is_prod_src_path(path: str) -> bool:
    norm = _normalize_rel_path(path)
    if not norm:
        return False
    if is_production_cpp_path(norm):
        return True
    if norm.startswith("src/"):
        wrapped = f"/{norm.lower()}"
        if not any(seg in wrapped for seg in ("/test/", "/tests/", "/fuzz/", "/bench/")):
            return True
    return False


_HIGH_RISK_TEST_STEM_MAP: tuple[tuple[str, str], ...] = (
    ("mempool", "src/txmempool"),
    ("miniscript", "src/script/"),
    ("coins", "src/coins"),
    ("addrman", "src/addrman"),
    ("peerman", "src/net"),
    ("netbase", "src/net"),
    ("net_", "src/net"),
    ("txvalidation", "src/validation"),
    ("validation", "src/validation"),
    ("denialofservice", "src/net"),
    ("sighash", "src/script/"),
    ("script", "src/script/"),
    ("multisig", "src/script/"),
    ("key", "src/crypto/"),
    ("bip32", "src/crypto/"),
    ("crypto", "src/crypto/"),
    ("psbt", "src/psbt"),
    ("pow", "src/pow"),
    ("merkle", "src/consensus/"),
    ("transaction", "src/primitives/"),
    ("blockencodings", "src/node/"),
    ("serialize", "src/serialize.h"),
    ("streams", "src/streams.h"),
    ("policy", "src/policy/"),
    ("rbf", "src/policy/"),
    ("feefrac", "src/policy/"),
    ("truc", "src/policy/"),
    ("cluster_linearize", "src/cluster_linearize"),
    ("txgraph", "src/txgraph"),
)


def _target_maps_to_high_risk(target_file: str) -> str:
    norm = _normalize_rel_path(target_file)
    if not norm.startswith("src/"):
        return ""
    if is_high_risk_cpp_path(norm):
        return norm
    if "/test/" in norm:
        pkg_prefix = norm.split("/test/", 1)[0] + "/"
        if pkg_prefix != "src/" and pkg_prefix.startswith(_HIGH_RISK_PREFIXES):
            return pkg_prefix
    m_stem = re.search(r"/test/([A-Za-z0-9_.-]+)_tests\.cpp$", norm)
    if m_stem:
        stem = m_stem.group(1)
        cand = f"src/{stem}"
        cand_slash = f"{cand}/"
        if any(cand_slash.startswith(p) or cand.startswith(p) for p in _HIGH_RISK_PREFIXES):
            return cand
        stem_low = stem.lower()
        for prefix, mapped_subsys in _HIGH_RISK_TEST_STEM_MAP:
            if stem_low == prefix or stem_low.startswith(prefix):
                return mapped_subsys
    return ""


def _collect_node_stderrs(tmp_dir: Path, *, max_files: int = 16, max_bytes_per_file: int = 65_536) -> str:
    """Collect bounded node*/stderr logs from functional test tmpdir for sanitizer/crash scanning."""
    if not tmp_dir.is_dir():
        return ""
    chunks: list[str] = []
    seen = 0
    try:
        candidates = sorted(tmp_dir.rglob("stderr"))
    except OSError:
        return ""
    for err_path in candidates:
        if seen >= max_files:
            break
        try:
            if err_path.is_symlink() or not err_path.is_file():
                continue
            parent_name = err_path.parent.name.lower()
            if not (parent_name.startswith("node") or "bitcoind" in parent_name):
                continue
            with err_path.open("rb") as fh:
                raw = fh.read(max_bytes_per_file)
            if not raw:
                continue
            text = raw.decode("utf-8", errors="replace").strip()
            if text:
                chunks.append(f"[{err_path.parent.name}/stderr]\n{text}")
                seen += 1
        except OSError:
            continue
    return "\n".join(chunks)


_POSIX_SIGNAL_NAMES: dict[int, str] = {
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    11: "SIGSEGV",
    31: "SIGSYS",
}


def _signal_crash_note(rc: int) -> str:
    """Return a crash signature line if returncode indicates termination by a fatal crash signal."""
    if rc == _OOM_GUARD_RETURN_CODE:
        return ""
    sig: int | None = None
    if rc < 0:
        sig = -rc
    elif 128 < rc <= 192:
        sig = rc - 128
    if sig is None:
        return ""
    sig_name = _POSIX_SIGNAL_NAMES.get(sig)
    if not sig_name:
        return ""
    return f"Process terminated by signal {sig_name} ({sig}, exit {rc})"


_FUNCTIONAL_FILE_BUG_RE = re.compile(
    r"TestFramework\s+\(ERROR\):\s*If this failure happened unexpectedly or intermittently,\s*please file a bug\b",
    re.IGNORECASE,
)
_FUNCTIONAL_BOILERPLATE_LINE_RE = re.compile(
    r"^(?:"
    r".*TestFramework\s+\((?:INFO|WARNING|ERROR|DEBUG)\):\s*(?:"
    r"Closing down network thread\b"
    r"|Not stopping nodes as test failed\."
    r"|Not cleaning up dir\b"
    r"|Test failed\. Test logging available at\b"
    r"|Hint:\s*Call\s+.*combine_logs\.py\b"
    r"|If this failure happened unexpectedly or intermittently,\s*please file a bug\b"
    r"|https?://\S+/issues\b"
    r")|"
    r".*TestFramework\s+\(ERROR\):\s*$|"
    r"as test failed\. The dangling processes will be cleaned up later\.$"
    r")",
    re.IGNORECASE,
)
_FUNCTIONAL_BUG_URL_LINE_RE = re.compile(
    r"^.*TestFramework\s+\(ERROR\):\s*https?://\S+\s*$",
    re.IGNORECASE,
)


def strip_functional_test_boilerplate(text: str) -> str:
    """Strip BitcoinTestFramework post-failure footer boilerplate while preserving tracebacks and node stderr."""
    if not text:
        return ""
    lines = text.splitlines()
    kept: list[str] = []
    prev_was_file_bug = False
    for line in lines:
        if _FUNCTIONAL_FILE_BUG_RE.search(line):
            prev_was_file_bug = True
            continue
        if prev_was_file_bug and _FUNCTIONAL_BUG_URL_LINE_RE.match(line):
            prev_was_file_bug = False
            continue
        prev_was_file_bug = False
        if _FUNCTIONAL_BOILERPLATE_LINE_RE.match(line):
            continue
        kept.append(line)
    cleaned = "\n".join(kept).strip()
    return cleaned if cleaned else text.strip()


def _format_path_list(paths: Sequence[str], *, max_items: int = 3) -> str:
    unique = list(dict.fromkeys(paths))
    if len(unique) <= max_items:
        return ", ".join(unique)
    shown = ", ".join(unique[:max_items])
    return f"{shown} (+{len(unique) - max_items} more)"


def _extract_diff_out_lines(text: str) -> list[str]:
    """Extract deterministic stripped DIFF_OUT: lines bounded to 64 lines / 16 KiB."""
    if not text:
        return []
    out: list[str] = []
    total_bytes = 0
    for raw_line in text.splitlines():
        m = _DIFF_OUT_RE.match(raw_line)
        if not m:
            continue
        val = m.group(1).strip()
        val_bytes = len(val.encode("utf-8", errors="replace"))
        if total_bytes + val_bytes > _MAX_DIFF_OUT_BYTES:
            rem_bytes = _MAX_DIFF_OUT_BYTES - total_bytes
            if rem_bytes > 0:
                clipped = val.encode("utf-8", errors="replace")[:rem_bytes].decode(
                    "utf-8", errors="ignore"
                )
                out.append(clipped)
            break
        out.append(val)
        total_bytes += val_bytes
        if len(out) >= _MAX_DIFF_OUT_LINES:
            break
    return out


def _format_diff_out_summary(
    label: str,
    own_lines: Sequence[str],
    other_label: str,
    other_lines: Sequence[str],
    *,
    max_bytes: int = 2048,
) -> str:
    """Build a bounded human-readable summary of DIFF_OUT mismatch between Head and Base."""
    parts: list[str] = [
        f"[DIFF_OUT mismatch: {label} ({len(own_lines)} line(s)) != {other_label} ({len(other_lines)} line(s))]",
    ]
    max_len = max(len(own_lines), len(other_lines))
    shown_diffs = 0
    for idx in range(max_len):
        a = own_lines[idx] if idx < len(own_lines) else "<missing>"
        b = other_lines[idx] if idx < len(other_lines) else "<missing>"
        if a != b:
            parts.append(f"  line {idx + 1}: {label}={a!r} vs {other_label}={b!r}")
            shown_diffs += 1
            if shown_diffs >= 8:
                break
    return _tail_utf8("\n".join(parts), max_bytes)


def _harvest_clean_fuzz_seed(
    *,
    ftarget: str,
    fuzz_bin: Path,
    input_file: Path,
    wt: Path,
    head_env: Mapping[str, str],
    job_tmp_dir: Path,
    config: Any,
    deadline: float,
    rss_limit_mb: int,
) -> bool:
    """Harvest a clean fuzz_input probe into fuzz_discovered/<ftarget> via 1-seed -merge=1 (fail-open)."""
    from bitcoin_audit_worker import fuzz_deep_runner

    if not fuzz_deep_runner.is_safe_fuzz_target(ftarget):
        return False
    if not input_file.is_file() or input_file.is_symlink():
        return False
    rem = deadline - time.monotonic()
    if rem <= 1.0:
        return False

    raw_disc = getattr(config, "fuzz_discovered_dir", None)
    if not raw_disc or not str(raw_disc).strip():
        return False
    discovered_root = Path(raw_disc)
    harvest_in = job_tmp_dir / "harvest_in"
    try:
        if discovered_root.is_symlink():
            return False
        discovered_root.mkdir(parents=True, exist_ok=True)
        target_dir = fuzz_deep_runner._safe_child_path(discovered_root, ftarget)
        if target_dir.is_symlink():
            return False
        target_dir.mkdir(parents=True, exist_ok=True)
        before_names = {
            p.name for p in target_dir.iterdir() if p.is_file() and not p.is_symlink()
        }
        if harvest_in.exists():
            _remove_tree(harvest_in)
        harvest_in.mkdir(parents=True, exist_ok=True)
        shutil.copy2(input_file, harvest_in / "probe_seed.bin")

        merge_cmd = [
            str(fuzz_bin),
            "-merge=1",
            "-set_cover_merge=1",
            "-prefer_small=1",
            f"-rss_limit_mb={rss_limit_mb}",
            str(target_dir),
            str(harvest_in),
        ]
        m_rc, _m_out, m_to, _ = _invoke_exec_subproc(
            merge_cmd,
            cwd=wt,
            env=head_env,
            timeout_s=min(30.0, max(1.0, rem)),
            low_priority=True,
            max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
        )
        if m_to or m_rc != 0:
            return False
        after_names = {
            p.name for p in target_dir.iterdir() if p.is_file() and not p.is_symlink()
        }
        return bool(after_names - before_names)
    except Exception as exc:
        err_detail = (exc.strerror or type(exc).__name__) if isinstance(exc, OSError) else str(exc)
        logger.warning("Failed to harvest clean fuzz seed for %s (fail-open): %s", ftarget, err_detail)
        return False
    finally:
        if harvest_in.exists():
            _remove_tree(harvest_in)


def classify_repro_security_floor(
    outcome: str,
    head_output: str = "",
    base_output: str = "",
    changed_files: Sequence[str] = (),
    target_file: str = "",
) -> tuple[bool, str, str]:
    """Deterministically classify crash signatures and security-sensitive floor holds."""
    head_crash_sig = _extract_crash_signature(head_output)
    base_crash_sig = _extract_crash_signature(base_output)
    crash_sig = head_crash_sig or base_crash_sig

    if outcome == "DIFFERENTIAL_DIVERGENCE":
        if base_crash_sig:
            if _is_prod_src_path(target_file):
                norm_target = _normalize_rel_path(target_file)
                return (
                    True,
                    f"Differential probe crashed Base on production source {norm_target}: {base_crash_sig[:120]}",
                    crash_sig,
                )
            prod_paths = list(
                dict.fromkeys(
                    norm
                    for raw_path in changed_files
                    if (norm := _normalize_rel_path(raw_path)) and _is_prod_src_path(norm)
                )
            )
            if len(prod_paths) == 1:
                return (
                    True,
                    f"Differential probe crashed Base on production source {prod_paths[0]}: {base_crash_sig[:120]}",
                    crash_sig,
                )
            if prod_paths:
                return (
                    True,
                    f"Differential probe crashed Base on PR touching production sources ({_format_path_list(prod_paths)}): {base_crash_sig[:120]}",
                    crash_sig,
                )
        if head_crash_sig:
            high_risk_paths = list(
                dict.fromkeys(
                    norm
                    for raw_path in changed_files
                    if (norm := _normalize_rel_path(raw_path)) and is_high_risk_cpp_path(norm)
                )
            )
            mapped = _target_maps_to_high_risk(target_file)
            if mapped:
                matched_hr = [
                    p for p in high_risk_paths if p == mapped or p.startswith(mapped)
                ]
                if len(matched_hr) == 1:
                    return (
                        True,
                        f"Crash/sanitizer signature in high-risk subsystem {matched_hr[0]}: {head_crash_sig[:120]}",
                        crash_sig,
                    )
                if not high_risk_paths:
                    return (
                        True,
                        f"Crash/sanitizer signature in high-risk subsystem {mapped}: {head_crash_sig[:120]}",
                        crash_sig,
                    )
            if len(high_risk_paths) == 1:
                return (
                    True,
                    f"Crash/sanitizer signature in high-risk subsystem {high_risk_paths[0]}: {head_crash_sig[:120]}",
                    crash_sig,
                )
            if high_risk_paths:
                return (
                    True,
                    f"Crash/sanitizer signature on PR touching high-risk subsystems ({_format_path_list(high_risk_paths)}): {head_crash_sig[:120]}",
                    crash_sig,
                )
        csc_paths = list(
            dict.fromkeys(
                norm
                for raw_path in changed_files
                if (norm := _normalize_rel_path(raw_path))
                and _is_prod_src_path(norm)
                and norm.lower().startswith(_CONSENSUS_SCRIPT_CRYPTO_PREFIXES)
            )
        )
        if csc_paths:
            return (
                True,
                f"Consensus/script/crypto differential divergence on {_format_path_list(csc_paths)}",
                crash_sig,
            )
        mapped_csc = _target_maps_to_high_risk(target_file)
        if (
            not changed_files
            and mapped_csc
            and mapped_csc.lower().startswith(_CONSENSUS_SCRIPT_CRYPTO_PREFIXES)
        ):
            return (
                True,
                f"Consensus/script/crypto differential divergence on {mapped_csc}",
                crash_sig,
            )
        return False, "", crash_sig

    if outcome == "PRE_EXISTING":
        if _is_prod_src_path(target_file):
            norm_target = _normalize_rel_path(target_file)
            return (
                True,
                f"Pre-existing failure reproduced in production source {norm_target}",
                crash_sig,
            )
        prod_paths = list(
            dict.fromkeys(
                norm
                for raw_path in changed_files
                if (norm := _normalize_rel_path(raw_path)) and _is_prod_src_path(norm)
            )
        )
        if len(prod_paths) == 1:
            return (
                True,
                f"Pre-existing failure reproduced in production source {prod_paths[0]}",
                crash_sig,
            )
        if prod_paths:
            return (
                True,
                f"Pre-existing failure reproduced on PR touching production sources: {_format_path_list(prod_paths)}",
                crash_sig,
            )
        return False, "", crash_sig

    if outcome in ("REPRODUCED_REGRESSION", "REPRODUCED_NEW_API") and crash_sig:
        high_risk_paths = list(
            dict.fromkeys(
                norm
                for raw_path in changed_files
                if (norm := _normalize_rel_path(raw_path)) and is_high_risk_cpp_path(norm)
            )
        )
        mapped = _target_maps_to_high_risk(target_file)
        if mapped:
            matched_hr = [
                p for p in high_risk_paths if p == mapped or p.startswith(mapped)
            ]
            if len(matched_hr) == 1:
                return (
                    True,
                    f"Crash/sanitizer signature in high-risk subsystem {matched_hr[0]}: {crash_sig[:120]}",
                    crash_sig,
                )
            if not high_risk_paths:
                return (
                    True,
                    f"Crash/sanitizer signature in high-risk subsystem {mapped}: {crash_sig[:120]}",
                    crash_sig,
                )
        if len(high_risk_paths) == 1:
            return (
                True,
                f"Crash/sanitizer signature in high-risk subsystem {high_risk_paths[0]}: {crash_sig[:120]}",
                crash_sig,
            )
        if high_risk_paths:
            return (
                True,
                f"Crash/sanitizer signature on PR touching high-risk subsystems ({_format_path_list(high_risk_paths)}): {crash_sig[:120]}",
                crash_sig,
            )

    return False, "", crash_sig


def _touches_cpp_or_cmake(paths: Sequence[str]) -> bool:
    for raw in paths:
        norm = _normalize_rel_path(raw).lower()
        if not norm:
            continue
        name = norm.rsplit("/", 1)[-1]
        if name in ("cmakelists.txt", "cmakepresets.json") or norm.startswith("cmake/"):
            return True
        if norm.endswith(_CPP_OR_CMAKE_SUFFIXES):
            return True
    return False


def _empty_phase_result() -> dict[str, Any]:
    return {
        "ran": False,
        "compile_ok": True,
        "passed": False,
        "timed_out": False,
        "returncode": 0,
        "output_tail": "",
        "error_tail": "",
        "elapsed_s": 0.0,
    }


def _is_oom_guard(rc: int, out: str) -> bool:
    return rc == _OOM_GUARD_RETURN_CODE or "[OOM-GUARD]" in (out or "")


def _write_functional_script_safe(wt: Path, code: str) -> Path:
    """Safely write test/functional/audit_repro_tmp.py inside wt without following symlinks."""
    wt_root = wt.resolve()
    script_path = wt / FUNCTIONAL_TMP_REL
    if _has_symlink_component(script_path.parent, wt) or script_path.is_symlink():
        raise ValueError(f"Functional repro path or parent is a symlink: {FUNCTIONAL_TMP_REL!r}")
    script_path.parent.mkdir(parents=True, exist_ok=True)
    if _has_symlink_component(script_path, wt):
        raise ValueError(f"Functional repro path or parent is a symlink: {FUNCTIONAL_TMP_REL!r}")
    resolved = script_path.resolve()
    if resolved == wt_root or not resolved.is_relative_to(wt_root):
        raise ValueError(f"Functional repro path escapes worktree root: {FUNCTIONAL_TMP_REL!r}")
    resolved.write_text(code, encoding="utf-8")
    return resolved


def _invalidate_built_tree_marker(build_dir: Path) -> None:
    try:
        (build_dir / ".built_cpp_tree_sha").unlink(missing_ok=True)
    except OSError:
        pass


def _ensure_configured_and_built(
    *,
    wt: Path,
    build_dir: Path,
    targets: Sequence[str],
    config: Any,
    env: Mapping[str, str],
    deadline: float,
) -> tuple[bool, bool, bool, str, float]:
    """Configure build_dir if needed and build requested targets.

    Returns (ok, timed_out, oom_guarded, error_tail, elapsed_s).
    """
    started = time.monotonic()
    # Unconditionally invalidate main dynamic runner's build marker before repro modifies /data/build
    _invalidate_built_tree_marker(build_dir)
    needs_configure = not ((build_dir / "build.ninja").exists() or (build_dir / "CMakeCache.txt").exists())
    if needs_configure:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False, True, False, "overall repro job deadline exceeded before configure", 0.0
        build_dir.mkdir(parents=True, exist_ok=True)
        cfg_cmd = _build_primary_cmake_configure_cmd(wt, build_dir, config)
        rc, cfg_out, cfg_to, _ = _exec_subproc(
            cfg_cmd,
            cwd=wt,
            env=env,
            timeout_s=min(600.0, max(1.0, rem)),
            low_priority=True,
        )
        if _is_oom_guard(rc, cfg_out):
            return False, False, True, _tail_utf8(cfg_out), round(time.monotonic() - started, 3)
        if cfg_to or rc != 0:
            return False, cfg_to, False, _tail_utf8(cfg_out), round(time.monotonic() - started, 3)

    rem = deadline - time.monotonic()
    if rem <= 0:
        return False, True, False, "overall repro job deadline exceeded before build", round(time.monotonic() - started, 3)

    build_jobs = max(1, int(getattr(config, "build_jobs", 4)))
    build_cmd = [
        "cmake",
        "--build",
        str(build_dir),
        "--target",
        *targets,
        "-j",
        str(build_jobs),
    ]
    rc, build_out, build_to, _ = _exec_subproc(
        build_cmd,
        cwd=wt,
        env=env,
        timeout_s=min(600.0, max(1.0, rem)),
        low_priority=True,
    )
    elapsed = round(time.monotonic() - started, 3)
    if _is_oom_guard(rc, build_out):
        return False, False, True, _tail_utf8(build_out), elapsed
    if build_to or rc != 0:
        return False, build_to, False, _tail_utf8(build_out), elapsed
    return True, False, False, "", elapsed


def _build_fuzz_cmake_configure_cmd(
    worktree_dir: Path,
    fuzz_build_dir: Path,
    config: Any,
) -> list[str]:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner.build_fuzz_cmake_configure_cmd(worktree_dir, fuzz_build_dir, config)


def _ensure_fuzz_configured_and_built(
    *,
    wt: Path,
    fuzz_build_dir: Path,
    config: Any,
    env: Mapping[str, str],
    deadline: float,
) -> tuple[bool, bool, bool, str, float]:
    """Configure fuzz_build_dir if needed and build the fuzz target.

    Returns (ok, timed_out, oom_guarded, error_tail, elapsed_s).
    """
    started = time.monotonic()
    needs_configure = not (
        (fuzz_build_dir / "build.ninja").exists()
        or (fuzz_build_dir / "CMakeCache.txt").exists()
    )
    if needs_configure:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False, True, False, "overall repro job deadline exceeded before fuzz configure", 0.0
        fuzz_build_dir.mkdir(parents=True, exist_ok=True)
        cfg_cmd = _build_fuzz_cmake_configure_cmd(wt, fuzz_build_dir, config)
        rc, cfg_out, cfg_to, _ = _exec_subproc(
            cfg_cmd,
            cwd=wt,
            env=env,
            timeout_s=min(600.0, max(1.0, rem)),
            low_priority=True,
        )
        if _is_oom_guard(rc, cfg_out):
            return False, False, True, _tail_utf8(cfg_out), round(time.monotonic() - started, 3)
        if cfg_to or rc != 0:
            return False, cfg_to, False, _tail_utf8(cfg_out), round(time.monotonic() - started, 3)

    rem = deadline - time.monotonic()
    if rem <= 0:
        return (
            False,
            True,
            False,
            "overall repro job deadline exceeded before fuzz build",
            round(time.monotonic() - started, 3),
        )

    build_jobs = max(1, int(getattr(config, "build_jobs", 4)))
    build_cmd = [
        "cmake",
        "--build",
        str(fuzz_build_dir),
        "--target",
        "fuzz",
        "-j",
        str(build_jobs),
    ]
    rc, build_out, build_to, _ = _exec_subproc(
        build_cmd,
        cwd=wt,
        env=env,
        timeout_s=min(600.0, max(1.0, rem)),
        low_priority=True,
    )
    elapsed = round(time.monotonic() - started, 3)
    if _is_oom_guard(rc, build_out):
        return False, False, True, _tail_utf8(build_out), elapsed
    if build_to or rc != 0:
        return False, build_to, False, _tail_utf8(build_out), elapsed
    return True, False, False, "", elapsed


def _build_functional_env(wt: Path, build_dir: Path, base_env: Mapping[str, str]) -> dict[str, str]:
    env = dict(base_env)
    func_pp = str(wt / "test" / "functional")
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{func_pp}{os.pathsep}{existing_pp}" if existing_pp else func_pp
    env["BUILD_DIR"] = str(build_dir)
    return env


def _build_repro_job_record(
    *,
    job_id: str,
    status: str,
    repo_url: str,
    base_sha: str,
    head_sha: str,
    patch_applied: bool,
    elapsed_s: float,
    error: str,
    repro_result: dict[str, Any] | None,
    rebuilt_fuzz_at_base: bool = False,
) -> dict[str, Any]:
    outcome = (
        str(repro_result.get("outcome") or "").strip()
        if isinstance(repro_result, Mapping)
        else ""
    )
    all_passed = bool(
        status == "completed"
        and outcome in ("NOT_REPRODUCED", "DIFFERENTIAL_EQUIVALENT")
    )
    failure_summary = ""
    if status != "completed":
        failure_summary = error.splitlines()[0][:200] if error else f"verify_repro {status}"
    elif outcome == "DIFFERENTIAL_DIVERGENCE":
        failure_summary = "verify_repro DIFFERENTIAL_DIVERGENCE"
    return {
        "job_id": job_id,
        "job_type": "verify_repro",
        "priority": "high",
        "status": status,
        "all_passed": all_passed,
        "failure_summary": failure_summary,
        "repo_url": repo_url,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "suites_requested": [],
        "patch_applied": patch_applied,
        "rebuilt_fuzz_at_base": bool(rebuilt_fuzz_at_base),
        "elapsed_s": round(elapsed_s, 3),
        "error": error,
        "repro_result": repro_result,
    }


def run_repro_verification(
    *,
    job_id: str,
    repo_url: str,
    base_sha: str,
    head_sha: str,
    pr_number: int | None = None,
    patch_text: str = "",
    mode: str,
    target_file: str = "",
    test_case_name: str = "",
    includes: Sequence[str] = (),
    test_code: str = "",
    fuzz_target: str = "",
    input_b64: str = "",
    input_builder: str = "",
    changed_files: Sequence[str] = (),
    timeout_s: float = DEFAULT_REPRO_TIMEOUT_S,
    differential: bool = False,
    harvest_fuzz_seed: bool = False,
    config: Any,
    git_manager: GitCloneManager,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Execute bounded head-first then base-calibrated PoC repro verification."""
    started = time.monotonic()
    validated_url = validate_repo_url(repo_url, allow_local_repos=git_manager.allow_local_repos)
    validated_base = validate_sha(base_sha, "base_sha")
    validated_head = validate_sha(head_sha, "head_sha")
    if pr_number is not None and (isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0):
        raise ValueError(f"pr_number must be a positive integer or None, got {pr_number!r}")

    spec = {
        "mode": mode,
        "target_file": target_file,
        "test_case_name": test_case_name,
        "includes": list(includes),
        "test_code": test_code,
        "fuzz_target": fuzz_target,
        "input_b64": input_b64,
        "input_builder": input_builder,
        "timeout_s": timeout_s,
        "differential": differential,
        "harvest_fuzz_seed": harvest_fuzz_seed,
    }
    validated = validate_repro_spec(spec)
    single_timeout_s = validated["timeout_s"]

    overall_budget = max(60.0, float(getattr(config, "overall_timeout_s", 3600.0)))
    eff_deadline = deadline if deadline is not None else (started + overall_budget)

    wt = Path(config.worktree_dir)
    build_dir = Path(config.build_dir)
    tmp_root = Path(config.tmp_dir)
    repro_cache_dir = tmp_root / "repro_cache"
    job_tmp_dir = short_job_tmp_dir(tmp_root, job_id, "r")
    repro_cache_dir.mkdir(parents=True, exist_ok=True)
    job_tmp_dir.mkdir(parents=True, exist_ok=True)
    Path(config.ccache_dir).mkdir(parents=True, exist_ok=True)

    head_result = _empty_phase_result()
    base_result = _empty_phase_result()
    patch_applied = False
    base_checked_out = False
    rebuilt_fuzz_at_base = False
    seed_harvested = False
    repro_command = ""

    def _finish_normal(
        outcome: str,
        *,
        head_out_full: str = "",
        base_out_full: str = "",
        effective_changed: Sequence[str] = (),
        top_status: str = "completed",
        top_error: str = "",
    ) -> dict[str, Any]:
        total_elapsed = round(time.monotonic() - started, 3)
        det_sec, det_reason, crash_sig = classify_repro_security_floor(
            outcome=outcome,
            head_output=head_out_full,
            base_output=base_out_full,
            changed_files=effective_changed,
            target_file=validated["target_file"],
        )
        repro_payload = {
            "mode": validated["mode"],
            "target_file": validated["target_file"],
            "test_case_name": validated["test_case_name"],
            "fuzz_target": validated.get("fuzz_target", ""),
            "outcome": outcome,
            "differential": bool(validated.get("differential", False)),
            "seed_harvested": bool(seed_harvested),
            "repro_command": repro_command,
            "crash_signature": crash_sig,
            "deterministic_security_sensitive": det_sec,
            "deterministic_security_reason": det_reason,
            "elapsed_s": total_elapsed,
            "head_result": head_result,
            "base_result": base_result,
        }
        return _build_repro_job_record(
            job_id=job_id,
            status=top_status,
            repo_url=validated_url,
            base_sha=validated_base,
            head_sha=validated_head,
            patch_applied=patch_applied,
            elapsed_s=total_elapsed,
            error=top_error,
            repro_result=repro_payload,
            rebuilt_fuzz_at_base=rebuilt_fuzz_at_base,
        )

    try:
        try:
            wt = git_manager.prepare_worktree(
                validated_url,
                validated_base,
                validated_head,
                wt,
                pr_number=pr_number,
            )
        except Exception as exc:
            return _build_repro_job_record(
                job_id=job_id,
                status="failed",
                repo_url=validated_url,
                base_sha=validated_base,
                head_sha=validated_head,
                patch_applied=False,
                elapsed_s=time.monotonic() - started,
                error=f"Worktree preparation failed: {exc}",
                repro_result=None,
            )

        effective_head = validated_head
        if patch_text:
            try:
                apply_proc = apply_patch_index(wt, patch_text, timeout_s=60.0)
            except (ValueError, subprocess.SubprocessError) as exc:
                return _build_repro_job_record(
                    job_id=job_id,
                    status="failed",
                    repo_url=validated_url,
                    base_sha=validated_base,
                    head_sha=validated_head,
                    patch_applied=False,
                    elapsed_s=time.monotonic() - started,
                    error=f"Patch apply failed: {exc}",
                    repro_result=None,
                )
            if apply_proc.returncode != 0:
                detail = (apply_proc.stderr or apply_proc.stdout or "git apply failed").strip()
                return _build_repro_job_record(
                    job_id=job_id,
                    status="failed",
                    repo_url=validated_url,
                    base_sha=validated_base,
                    head_sha=validated_head,
                    patch_applied=False,
                    elapsed_s=time.monotonic() - started,
                    error=f"Patch failed to apply cleanly: {detail[:500]}",
                    repro_result=None,
                )
            run_git(
                [
                    "-c", "user.name=bitcoin-audit-worker",
                    "-c", "user.email=worker@local",
                    "commit",
                    "--no-gpg-sign",
                    "--no-verify",
                    "--allow-empty",
                    "-m", "repro_head",
                ],
                cwd=wt,
                timeout_s=60.0,
            )
            effective_head = run_git(["rev-parse", "HEAD"], cwd=wt, timeout_s=30.0).stdout.strip().lower()
            patch_applied = True

        # Re-validate against actual checked-out worktree (target existence, no symlinks, suite end)
        try:
            validated = validate_repro_spec(spec, worktree_dir=wt)
        except ValueError as exc:
            head_result["compile_ok"] = False
            head_result["error_tail"] = _tail_utf8(str(exc))
            return _finish_normal("COMPILE_ERROR")

        # Always derive effective_changed from git diff when base != head so callers cannot spoof it
        effective_changed: list[str] = []
        if validated_base != effective_head:
            diff_proc = run_git(
                ["-c", "core.quotePath=false", "diff", "--name-only", f"{validated_base}..{effective_head}"],
                cwd=wt,
                timeout_s=60.0,
                check=False,
            )
            if diff_proc.returncode == 0 and diff_proc.stdout:
                effective_changed = [
                    _normalize_rel_path(ln)
                    for ln in diff_proc.stdout.splitlines()
                    if _normalize_rel_path(ln)
                ]
        if not effective_changed:
            effective_changed = [
                _normalize_rel_path(p)
                for p in (changed_files or ())
                if _normalize_rel_path(p)
            ]

        env = _build_sanitizer_env(wt, config)
        env["TMPDIR"] = str(job_tmp_dir)
        if validated["mode"] != "fuzz_input":
            _invalidate_built_tree_marker(build_dir)

        func_random_seed = (
            _derive_functional_random_seed(effective_head, validated_base, validated["test_code"])
            if validated["mode"] == "functional_py"
            else 1
        )

        # ------------------------------------------------------------------
        # Step 1: Head Run
        # ------------------------------------------------------------------
        head_started = time.monotonic()
        head_tmp: Path | None = None
        if validated["mode"] == "fuzz_input":
            ftarget = validated["fuzz_target"]
            repro_command = f"FUZZ={ftarget} build_fuzz/bin/fuzz -runs=1 repro_input.bin"
            input_file = job_tmp_dir / "repro_input.bin"
            try:
                raw_input = materialize_fuzz_input_bytes(
                    input_b64=validated["input_b64"],
                    input_builder=validated["input_builder"],
                    tmp_dir=job_tmp_dir,
                )
                input_file.write_bytes(raw_input)
            except (ValueError, subprocess.TimeoutExpired, OSError) as exc:
                head_result["compile_ok"] = False
                head_result["error_tail"] = _tail_utf8(str(exc))
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal("COMPILE_ERROR", effective_changed=effective_changed)

            fuzz_build_dir = Path(config.fuzz_build_dir)
            fuzz_bin = _resolve_binary(fuzz_build_dir / "bin" / "fuzz")
            fuzz_stamp_path = fuzz_build_dir / ".repro_head_sha"
            try:
                saved_fuzz_sha = fuzz_stamp_path.read_text(encoding="utf-8").strip().lower()
            except OSError:
                saved_fuzz_sha = ""

            need_head_fuzz_build = (
                patch_applied
                or (not fuzz_bin.is_file())
                or (saved_fuzz_sha != effective_head.lower())
            )
            if need_head_fuzz_build:
                if patch_applied:
                    try:
                        fuzz_stamp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                b_ok, b_to, b_oom, b_err, _ = _ensure_fuzz_configured_and_built(
                    wt=wt,
                    fuzz_build_dir=fuzz_build_dir,
                    config=config,
                    env=env,
                    deadline=eff_deadline,
                )
                if b_oom:
                    head_result["compile_ok"] = False
                    head_result["error_tail"] = b_err
                    head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                    return _finish_normal(
                        "INCONCLUSIVE",
                        effective_changed=effective_changed,
                        top_status="failed",
                        top_error=b_err,
                    )
                if b_to and eff_deadline - time.monotonic() <= 0:
                    head_result["compile_ok"] = False
                    head_result["timed_out"] = True
                    head_result["error_tail"] = b_err
                    head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                    return _finish_normal(
                        "TIMEOUT",
                        effective_changed=effective_changed,
                        top_status="timed_out",
                        top_error=b_err or "overall repro job deadline exceeded",
                    )
                if not b_ok:
                    head_result["compile_ok"] = False
                    head_result["timed_out"] = b_to
                    head_result["error_tail"] = b_err
                    head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                    return _finish_normal(
                        "TIMEOUT" if b_to else "COMPILE_ERROR",
                        effective_changed=effective_changed,
                    )
                fuzz_bin = _resolve_binary(fuzz_build_dir / "bin" / "fuzz")
                if not patch_applied:
                    try:
                        fuzz_stamp_path.parent.mkdir(parents=True, exist_ok=True)
                        fuzz_stamp_path.write_text(effective_head.lower() + "\n", encoding="utf-8")
                    except OSError:
                        pass

            rem = eff_deadline - time.monotonic()
            if rem <= 0:
                head_result["timed_out"] = True
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "TIMEOUT",
                    effective_changed=effective_changed,
                    top_status="timed_out",
                    top_error="overall repro job deadline exceeded before fuzz target probe",
                )
            list_env = dict(env)
            list_env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"
            l_rc, l_out, l_to, _ = _exec_subproc(
                [str(fuzz_bin)],
                cwd=wt,
                env=list_env,
                timeout_s=min(60.0, max(1.0, rem)),
                low_priority=True,
            )
            if _is_oom_guard(l_rc, l_out):
                head_result["compile_ok"] = False
                head_result["error_tail"] = _tail_utf8(l_out)
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    effective_changed=effective_changed,
                    top_status="failed",
                    top_error=_tail_utf8(l_out),
                )
            if l_to:
                head_result["compile_ok"] = False
                head_result["timed_out"] = True
                head_result["error_tail"] = _tail_utf8(
                    l_out or "PRINT_ALL_FUZZ_TARGETS_AND_ABORT timed out"
                )
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal("TIMEOUT", effective_changed=effective_changed)
            head_available = {ln.strip() for ln in (l_out or "").splitlines() if ln.strip()}
            if l_rc != 0 or ftarget not in head_available:
                sample = ", ".join(sorted(head_available)[:15])
                err_msg = f"Fuzz target {ftarget!r} not found in head fuzz binary"
                if sample:
                    err_msg += f" (available sample: {sample})"
                if l_out:
                    err_msg += f"\n{l_out}"
                head_result["compile_ok"] = False
                head_result["error_tail"] = _tail_utf8(err_msg)
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal("COMPILE_ERROR", effective_changed=effective_changed)

            rss_limit_mb = max(128, int(getattr(config, "fuzz_rss_limit_mb", 4096)))
            head_cmd = [
                str(fuzz_bin),
                "-runs=1",
                f"-rss_limit_mb={rss_limit_mb}",
                str(input_file),
            ]
            head_env = dict(env)
            head_env["FUZZ"] = ftarget
        elif validated["mode"] == "boost_unit":
            try:
                suite_name = _inject_boost_test_case(
                    wt / validated["target_file"],
                    test_case_name=validated["test_case_name"],
                    test_code=validated["test_code"],
                    includes=validated["includes"],
                )
            except ValueError as exc:
                head_result["compile_ok"] = False
                head_result["error_tail"] = _tail_utf8(str(exc))
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal("COMPILE_ERROR", effective_changed=effective_changed)

            repro_command = (
                f"bin/test_bitcoin --run_test={suite_name}/{validated['test_case_name']} "
                "--log_level=message"
            )
            b_ok, b_to, b_oom, b_err, _ = _ensure_configured_and_built(
                wt=wt,
                build_dir=build_dir,
                targets=("test_bitcoin",),
                config=config,
                env=env,
                deadline=eff_deadline,
            )
            if b_oom:
                head_result["compile_ok"] = False
                head_result["error_tail"] = b_err
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    effective_changed=effective_changed,
                    top_status="failed",
                    top_error=b_err,
                )
            if b_to and eff_deadline - time.monotonic() <= 0:
                head_result["compile_ok"] = False
                head_result["timed_out"] = True
                head_result["error_tail"] = b_err
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "TIMEOUT",
                    effective_changed=effective_changed,
                    top_status="timed_out",
                    top_error=b_err or "overall repro job deadline exceeded",
                )
            if not b_ok:
                head_result["compile_ok"] = False
                head_result["timed_out"] = b_to
                head_result["error_tail"] = b_err
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "TIMEOUT" if b_to else "COMPILE_ERROR",
                    effective_changed=effective_changed,
                )

            test_bin = _resolve_binary(build_dir / "bin" / "test_bitcoin")
            head_cmd = [
                str(test_bin),
                f"--run_test={suite_name}/{validated['test_case_name']}",
                "--log_level=message",
            ]
            head_env = env
        else:
            repro_command = f"python3 {FUNCTIONAL_TMP_REL} --randomseed={func_random_seed}"
            # Always incrementally build bitcoind/bitcoin-cli at head so stale base binaries are never tested
            b_ok, b_to, b_oom, b_err, _ = _ensure_configured_and_built(
                wt=wt,
                build_dir=build_dir,
                targets=("bitcoind", "bitcoin-cli"),
                config=config,
                env=env,
                deadline=eff_deadline,
            )
            if b_oom:
                head_result["compile_ok"] = False
                head_result["error_tail"] = b_err
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    effective_changed=effective_changed,
                    top_status="failed",
                    top_error=b_err,
                )
            if b_to and eff_deadline - time.monotonic() <= 0:
                head_result["compile_ok"] = False
                head_result["timed_out"] = True
                head_result["error_tail"] = b_err
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "TIMEOUT",
                    effective_changed=effective_changed,
                    top_status="timed_out",
                    top_error=b_err or "overall repro job deadline exceeded",
                )
            if not b_ok:
                head_result["compile_ok"] = False
                head_result["timed_out"] = b_to
                head_result["error_tail"] = b_err
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal(
                    "TIMEOUT" if b_to else "COMPILE_ERROR",
                    effective_changed=effective_changed,
                )

            try:
                script_path = _write_functional_script_safe(wt, validated["test_code"])
            except ValueError as exc:
                head_result["compile_ok"] = False
                head_result["error_tail"] = _tail_utf8(str(exc))
                head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
                return _finish_normal("COMPILE_ERROR", effective_changed=effective_changed)
            # BitcoinTestFramework.setup() calls os.makedirs(tmpdir, exist_ok=False),
            # so pass a non-existent child path under job_tmp_dir instead of pre-creating it.
            head_tmp = job_tmp_dir / "head"
            if head_tmp.exists():
                _remove_tree(head_tmp)
            head_cmd = [
                sys.executable,
                str(script_path),
                f"--cachedir={repro_cache_dir}",
                f"--tmpdir={head_tmp}",
                f"--randomseed={func_random_seed}",
            ]
            cfg_ini = build_dir / "test" / "config.ini"
            if cfg_ini.is_file():
                head_cmd.append(f"--configfile={cfg_ini}")
            head_env = _build_functional_env(wt, build_dir, env)

        rem = eff_deadline - time.monotonic()
        if rem <= 0:
            head_result["timed_out"] = True
            head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)
            return _finish_normal(
                "TIMEOUT",
                effective_changed=effective_changed,
                top_status="timed_out",
                top_error="overall repro job deadline exceeded before head test run",
            )

        rc, head_out, timed_out, _ = _invoke_exec_subproc(
            head_cmd,
            cwd=wt,
            env=head_env,
            timeout_s=min(single_timeout_s, max(1.0, rem)),
            low_priority=True,
            max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
        )
        head_out_scan = (
            strip_boost_disabled_lines(head_out)
            if validated["mode"] == "boost_unit"
            else head_out
        )
        if head_tmp is not None:
            node_stderr = _collect_node_stderrs(head_tmp)
            if node_stderr:
                head_out_scan = f"{head_out_scan}\n{node_stderr}" if head_out_scan else node_stderr
        sig_note = _signal_crash_note(int(rc))
        if sig_note and not _extract_crash_signature(head_out_scan):
            head_out_scan = f"{head_out_scan}\n{sig_note}" if head_out_scan else sig_note
        head_crash = _extract_crash_signature(head_out_scan) or sig_note
        head_result["ran"] = True
        head_result["compile_ok"] = True
        head_result["timed_out"] = bool(timed_out)
        head_result["returncode"] = int(rc)
        head_tail_src = (
            strip_functional_test_boilerplate(head_out_scan)
            if validated["mode"] == "functional_py"
            else head_out_scan
        )
        head_result["output_tail"] = _tail_utf8(head_tail_src)
        head_result["passed"] = (not timed_out) and (rc == 0) and (not head_crash)
        head_result["elapsed_s"] = round(time.monotonic() - head_started, 3)

        if _is_oom_guard(rc, head_out):
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                effective_changed=effective_changed,
                top_status="failed",
                top_error=_tail_utf8(head_out_scan),
            )
        if timed_out:
            return _finish_normal(
                "TIMEOUT",
                head_out_full=head_out_scan,
                effective_changed=effective_changed,
            )
        if validated["mode"] == "functional_py" and int(rc) == 77 and not head_crash:
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                effective_changed=effective_changed,
                top_error="functional_py probe skipped (SkipTest exit 77)",
            )
        head_diff_lines: list[str] = []
        head_passed_for_diff = False
        if head_result["passed"]:
            if validated["mode"] == "fuzz_input" and validated.get("harvest_fuzz_seed", False):
                seed_harvested = _harvest_clean_fuzz_seed(
                    ftarget=validated["fuzz_target"],
                    fuzz_bin=_resolve_binary(Path(config.fuzz_build_dir) / "bin" / "fuzz"),
                    input_file=job_tmp_dir / "repro_input.bin",
                    wt=wt,
                    head_env=head_env,
                    job_tmp_dir=job_tmp_dir,
                    config=config,
                    deadline=eff_deadline,
                    rss_limit_mb=max(128, int(getattr(config, "fuzz_rss_limit_mb", 4096))),
                )
            if not validated.get("differential", False):
                return _finish_normal(
                    "NOT_REPRODUCED",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            head_diff_lines = _extract_diff_out_lines(head_out_scan)
            if not head_diff_lines:
                missing_diff_msg = (
                    "Differential probe exited 0 without emitting any DIFF_OUT: lines"
                )
                head_result["error_tail"] = missing_diff_msg
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                    top_error=missing_diff_msg,
                )
            head_passed_for_diff = True
        if not head_passed_for_diff and validated["mode"] == "functional_py" and _is_functional_setup_crash(head_out_scan):
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                effective_changed=effective_changed,
                top_error="functional_py harness aborted during BitcoinTestFramework setup before run_test()",
            )

        # ------------------------------------------------------------------
        # Step 2: Base Calibration Run (Head reproduced failure/crash)
        # ------------------------------------------------------------------
        base_started = time.monotonic()
        rem = eff_deadline - time.monotonic()
        if rem <= 0:
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                effective_changed=effective_changed,
                top_status="timed_out",
                top_error="overall repro job deadline exceeded before base calibration",
            )

        func_tmp_path = wt / FUNCTIONAL_TMP_REL
        if func_tmp_path.exists() and not func_tmp_path.is_symlink():
            func_tmp_path.unlink(missing_ok=True)
        if validated["mode"] == "fuzz_input":
            try:
                (Path(config.fuzz_build_dir) / ".repro_head_sha").unlink(missing_ok=True)
            except OSError:
                pass
        run_git(["reset", "--hard", "--quiet"], cwd=wt, timeout_s=60.0)
        run_git(["clean", "-ffdx"], cwd=wt, timeout_s=60.0)
        run_git(["checkout", "--force", "--detach", validated_base], cwd=wt, timeout_s=120.0)
        base_checked_out = True

        base_env = _build_sanitizer_env(wt, config)
        base_env["TMPDIR"] = str(job_tmp_dir)
        base_tmp: Path | None = None
        if validated["mode"] == "fuzz_input":
            ftarget = validated["fuzz_target"]
            fuzz_build_dir = Path(config.fuzz_build_dir)
            rebuilt_fuzz_at_base = True
            b_ok, b_to, b_oom, b_err, _ = _ensure_fuzz_configured_and_built(
                wt=wt,
                fuzz_build_dir=fuzz_build_dir,
                config=config,
                env=base_env,
                deadline=eff_deadline,
            )
            if b_oom:
                base_result["compile_ok"] = False
                base_result["error_tail"] = b_err
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                    top_status="failed",
                    top_error=b_err,
                )
            if b_to:
                base_result["compile_ok"] = False
                base_result["timed_out"] = True
                base_result["error_tail"] = b_err
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            if not b_ok:
                base_result["compile_ok"] = False
                base_result["error_tail"] = b_err
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "REPRODUCED_NEW_API",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )

            fuzz_bin = _resolve_binary(fuzz_build_dir / "bin" / "fuzz")
            rem = eff_deadline - time.monotonic()
            if rem <= 0:
                base_result["timed_out"] = True
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                    top_status="timed_out",
                    top_error="overall repro job deadline exceeded before base fuzz target probe",
                )
            list_env = dict(base_env)
            list_env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"
            l_rc, l_out, l_to, _ = _exec_subproc(
                [str(fuzz_bin)],
                cwd=wt,
                env=list_env,
                timeout_s=min(60.0, max(1.0, rem)),
                low_priority=True,
            )
            if _is_oom_guard(l_rc, l_out):
                base_result["compile_ok"] = False
                base_result["error_tail"] = _tail_utf8(l_out)
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                    top_status="failed",
                    top_error=_tail_utf8(l_out),
                )
            if l_to:
                base_result["compile_ok"] = False
                base_result["timed_out"] = True
                base_result["error_tail"] = _tail_utf8(
                    l_out or "PRINT_ALL_FUZZ_TARGETS_AND_ABORT timed out"
                )
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            base_available = {ln.strip() for ln in (l_out or "").splitlines() if ln.strip()}
            if l_rc != 0 or ftarget not in base_available:
                base_result["compile_ok"] = False
                base_result["error_tail"] = _tail_utf8(
                    f"Fuzz target {ftarget!r} does not exist at base_sha {validated_base[:12]}"
                )
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "REPRODUCED_NEW_API",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )

            rss_limit_mb = max(128, int(getattr(config, "fuzz_rss_limit_mb", 4096)))
            base_cmd = [
                str(fuzz_bin),
                "-runs=1",
                f"-rss_limit_mb={rss_limit_mb}",
                str(job_tmp_dir / "repro_input.bin"),
            ]
            base_run_env = dict(base_env)
            base_run_env["FUZZ"] = ftarget
        elif validated["mode"] == "boost_unit":
            wt_root = wt.resolve()
            base_target_path = wt / validated["target_file"]
            if _has_symlink_component(base_target_path, wt):
                base_result["compile_ok"] = False
                base_result["error_tail"] = (
                    f"Target file {validated['target_file']} or parent is a symlink at base_sha"
                )
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            base_resolved = base_target_path.resolve()
            if base_resolved == wt_root or not base_resolved.is_relative_to(wt_root):
                base_result["compile_ok"] = False
                base_result["error_tail"] = (
                    f"Target file {validated['target_file']} escapes worktree at base_sha"
                )
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            if not base_resolved.is_file():
                base_result["compile_ok"] = False
                base_result["error_tail"] = (
                    f"Target file {validated['target_file']} does not exist at base_sha {validated_base[:12]}"
                )
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE" if head_passed_for_diff else "REPRODUCED_NEW_API",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            try:
                base_suite = _inject_boost_test_case(
                    base_resolved,
                    test_case_name=validated["test_case_name"],
                    test_code=validated["test_code"],
                    includes=validated["includes"],
                )
            except ValueError as exc:
                base_result["compile_ok"] = False
                base_result["error_tail"] = _tail_utf8(str(exc))
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE" if head_passed_for_diff else "REPRODUCED_NEW_API",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )

            b_ok, b_to, b_oom, b_err, _ = _ensure_configured_and_built(
                wt=wt,
                build_dir=build_dir,
                targets=("test_bitcoin",),
                config=config,
                env=base_env,
                deadline=eff_deadline,
            )
            if b_oom:
                base_result["compile_ok"] = False
                base_result["error_tail"] = b_err
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                    top_status="failed",
                    top_error=b_err,
                )
            if b_to:
                base_result["compile_ok"] = False
                base_result["timed_out"] = True
                base_result["error_tail"] = b_err
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            if not b_ok:
                base_result["compile_ok"] = False
                base_result["error_tail"] = b_err
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE" if head_passed_for_diff else "REPRODUCED_NEW_API",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )

            test_bin = _resolve_binary(build_dir / "bin" / "test_bitcoin")
            base_cmd = [
                str(test_bin),
                f"--run_test={base_suite}/{validated['test_case_name']}",
                "--log_level=message",
            ]
            base_run_env = base_env
        else:
            try:
                base_script_path = _write_functional_script_safe(wt, validated["test_code"])
            except ValueError as exc:
                base_result["compile_ok"] = False
                base_result["error_tail"] = _tail_utf8(str(exc))
                base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    effective_changed=effective_changed,
                )
            should_rebuild_daemon = (not effective_changed) or _touches_cpp_or_cmake(effective_changed)
            if should_rebuild_daemon:
                b_ok, b_to, b_oom, b_err, _ = _ensure_configured_and_built(
                    wt=wt,
                    build_dir=build_dir,
                    targets=("bitcoind", "bitcoin-cli"),
                    config=config,
                    env=base_env,
                    deadline=eff_deadline,
                )
                if b_oom:
                    base_result["compile_ok"] = False
                    base_result["error_tail"] = b_err
                    base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                    return _finish_normal(
                        "INCONCLUSIVE",
                        head_out_full=head_out_scan,
                        effective_changed=effective_changed,
                        top_status="failed",
                        top_error=b_err,
                    )
                if b_to:
                    base_result["compile_ok"] = False
                    base_result["timed_out"] = True
                    base_result["error_tail"] = b_err
                    base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                    return _finish_normal(
                        "INCONCLUSIVE",
                        head_out_full=head_out_scan,
                        effective_changed=effective_changed,
                    )
                if not b_ok:
                    base_result["compile_ok"] = False
                    base_result["error_tail"] = b_err
                    base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
                    return _finish_normal(
                        "INCONCLUSIVE" if head_passed_for_diff else "REPRODUCED_NEW_API",
                        head_out_full=head_out_scan,
                        effective_changed=effective_changed,
                    )

            base_tmp = job_tmp_dir / "base"
            if base_tmp.exists():
                _remove_tree(base_tmp)
            base_cmd = [
                sys.executable,
                str(base_script_path),
                f"--cachedir={repro_cache_dir}",
                f"--tmpdir={base_tmp}",
                f"--randomseed={func_random_seed}",
            ]
            cfg_ini = build_dir / "test" / "config.ini"
            if cfg_ini.is_file():
                base_cmd.append(f"--configfile={cfg_ini}")
            base_run_env = _build_functional_env(wt, build_dir, base_env)

        rem = eff_deadline - time.monotonic()
        if rem <= 0:
            base_result["timed_out"] = True
            base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                effective_changed=effective_changed,
                top_status="timed_out",
                top_error="overall repro job deadline exceeded before base test run",
            )

        b_rc, base_out, b_timed_out, _ = _invoke_exec_subproc(
            base_cmd,
            cwd=wt,
            env=base_run_env,
            timeout_s=min(single_timeout_s, max(1.0, rem)),
            low_priority=True,
            max_file_size_mb=DEFAULT_TEST_MAX_FILE_SIZE_MB,
        )
        base_out_scan = (
            strip_boost_disabled_lines(base_out)
            if validated["mode"] == "boost_unit"
            else base_out
        )
        if base_tmp is not None:
            base_node_stderr = _collect_node_stderrs(base_tmp)
            if base_node_stderr:
                base_out_scan = f"{base_out_scan}\n{base_node_stderr}" if base_out_scan else base_node_stderr
        base_sig_note = _signal_crash_note(int(b_rc))
        if base_sig_note and not _extract_crash_signature(base_out_scan):
            base_out_scan = f"{base_out_scan}\n{base_sig_note}" if base_out_scan else base_sig_note
        base_crash = _extract_crash_signature(base_out_scan) or base_sig_note
        base_result["ran"] = True
        base_result["compile_ok"] = True
        base_result["timed_out"] = bool(b_timed_out)
        base_result["returncode"] = int(b_rc)
        base_tail_src = (
            strip_functional_test_boilerplate(base_out_scan)
            if validated["mode"] == "functional_py"
            else base_out_scan
        )
        base_result["output_tail"] = _tail_utf8(base_tail_src)
        base_result["passed"] = (not b_timed_out) and (b_rc == 0) and (not base_crash)
        base_result["elapsed_s"] = round(time.monotonic() - base_started, 3)

        if _is_oom_guard(b_rc, base_out):
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                base_out_full=base_out_scan,
                effective_changed=effective_changed,
                top_status="failed",
                top_error=_tail_utf8(base_out_scan),
            )
        if b_timed_out:
            return _finish_normal(
                "INCONCLUSIVE",
                head_out_full=head_out_scan,
                base_out_full=base_out_scan,
                effective_changed=effective_changed,
            )
        if head_passed_for_diff:
            if validated["mode"] == "functional_py":
                if int(b_rc) == 77 and not base_crash:
                    return _finish_normal(
                        "INCONCLUSIVE",
                        head_out_full=head_out_scan,
                        base_out_full=base_out_scan,
                        effective_changed=effective_changed,
                        top_error="functional_py base calibration skipped (SkipTest exit 77)",
                    )
                if _is_functional_setup_crash(base_out_scan):
                    return _finish_normal(
                        "INCONCLUSIVE",
                        head_out_full=head_out_scan,
                        base_out_full=base_out_scan,
                        effective_changed=effective_changed,
                        top_error="functional_py base calibration aborted during BitcoinTestFramework setup",
                    )
                if (
                    not base_result["passed"]
                    and _NEW_API_PY_RE.search(base_out_scan)
                    and not _NEW_API_PY_RE.search(head_out_scan)
                ):
                    return _finish_normal(
                        "INCONCLUSIVE",
                        head_out_full=head_out_scan,
                        base_out_full=base_out_scan,
                        effective_changed=effective_changed,
                    )
            if not base_result["passed"]:
                return _finish_normal(
                    "DIFFERENTIAL_DIVERGENCE",
                    head_out_full=head_out_scan,
                    base_out_full=base_out_scan,
                    effective_changed=effective_changed,
                )
            base_diff_lines = _extract_diff_out_lines(base_out_scan)
            if head_diff_lines == base_diff_lines:
                return _finish_normal(
                    "DIFFERENTIAL_EQUIVALENT",
                    head_out_full=head_out_scan,
                    base_out_full=base_out_scan,
                    effective_changed=effective_changed,
                )
            head_diff_note = _format_diff_out_summary(
                "head", head_diff_lines, "base", base_diff_lines
            )
            base_diff_note = _format_diff_out_summary(
                "base", base_diff_lines, "head", head_diff_lines
            )
            head_result["output_tail"] = _tail_utf8(
                f"{head_result['output_tail']}\n{head_diff_note}".strip()
            )
            base_result["output_tail"] = _tail_utf8(
                f"{base_result['output_tail']}\n{base_diff_note}".strip()
            )
            return _finish_normal(
                "DIFFERENTIAL_DIVERGENCE",
                head_out_full=head_out_scan,
                base_out_full=base_out_scan,
                effective_changed=effective_changed,
            )

        if base_result["passed"]:
            return _finish_normal(
                "REPRODUCED_REGRESSION",
                head_out_full=head_out_scan,
                base_out_full=base_out_scan,
                effective_changed=effective_changed,
            )
        if validated["mode"] == "functional_py":
            if _is_functional_setup_crash(base_out_scan):
                return _finish_normal(
                    "INCONCLUSIVE",
                    head_out_full=head_out_scan,
                    base_out_full=base_out_scan,
                    effective_changed=effective_changed,
                    top_error="functional_py base calibration aborted during BitcoinTestFramework setup",
                )
            if _NEW_API_PY_RE.search(base_out_scan) and not _NEW_API_PY_RE.search(head_out_scan):
                return _finish_normal(
                    "REPRODUCED_NEW_API",
                    head_out_full=head_out_scan,
                    base_out_full=base_out_scan,
                    effective_changed=effective_changed,
                )
            if not validated.get("differential", False) and not head_crash and not base_crash:
                head_frames, head_exc = _extract_functional_failure_signature(
                    head_out,
                    strip_node_stderr=False,
                )
                base_frames, base_exc = _extract_functional_failure_signature(
                    base_out,
                    strip_node_stderr=False,
                )
                if head_frames and base_frames and (
                    head_frames != base_frames
                    or (bool(head_exc) and bool(base_exc) and head_exc != base_exc)
                ):
                    head_desc = _format_functional_failure_site(head_frames, head_exc)
                    base_desc = _format_functional_failure_site(base_frames, base_exc)
                    mismatch_msg = (
                        f"{FUNCTIONAL_MISMATCH_ERROR_PREFIX}: "
                        f"head={head_desc} vs base={base_desc}"
                    )
                    head_result["output_tail"] = _tail_utf8(
                        f"{head_result['output_tail']}\n[{mismatch_msg}]".strip()
                    )
                    return _finish_normal(
                        "INCONCLUSIVE",
                        head_out_full=head_out_scan,
                        base_out_full=base_out_scan,
                        effective_changed=effective_changed,
                        top_error=mismatch_msg,
                    )
        return _finish_normal(
            "PRE_EXISTING",
            head_out_full=head_out_scan,
            base_out_full=base_out_scan,
            effective_changed=effective_changed,
        )
    finally:
        if validated["mode"] != "fuzz_input":
            _invalidate_built_tree_marker(build_dir)
        if wt.exists() and (wt / ".git").exists():
            try:
                func_p = wt / FUNCTIONAL_TMP_REL
                if func_p.exists() and not func_p.is_symlink():
                    func_p.unlink(missing_ok=True)
            except OSError:
                pass
            run_git(["reset", "--hard", "--quiet"], cwd=wt, timeout_s=60.0, check=False)
            run_git(["clean", "-ffdx"], cwd=wt, timeout_s=60.0, check=False)
            if base_checked_out:
                run_git(
                    ["checkout", "--force", "--detach", validated_head],
                    cwd=wt,
                    timeout_s=60.0,
                    check=False,
                )
        _remove_tree(job_tmp_dir)
