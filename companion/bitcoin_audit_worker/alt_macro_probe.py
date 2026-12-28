"""Single-TU alternate-macro Clang -fsyntax-only probes with lazy Head-vs-Base diffing."""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from bitcoin_audit_worker.git_sync import _remove_tree, run_git
from bitcoin_audit_worker.proc_utils import (
    DEFAULT_ACTIVE_OOM_WAIT_S,
    _effective_ram_limits_mb,
    is_host_memory_oom_guarded,
    is_oom_guarded_result,
    read_host_memory_mb,
    scrub_subprocess_env,
    short_job_tmp_dir,
    wait_for_host_memory,
)

logger = logging.getLogger("bitcoin_audit_worker.alt_macro_probe")

DEFAULT_ALT_MACRO_PROBE_TIMEOUT_S = 300.0
MAX_ALT_MACRO_DIAGNOSTICS = 30
_PROBE_MEM_PER_WORKER_MB = 1536.0
_PROBE_HOST_SAFETY_BUFFER_MB = 512.0
_PROBE_WORKER_OVERHEAD_MB = 1024.0
_MAX_PROBE_WORKERS = 2

_USDT_PROBE_LOCK = threading.Lock()
_USDT_PROBE_CACHE: dict[str, tuple[bool, str]] = {}

_USDT_PROBE_SOURCE = """\
#define SDT_USE_VARIADIC 1
#define _SDT_HAS_SEMAPHORES 1
#include <sys/sdt.h>

extern "C" unsigned short probe_ctx_ev_semaphore;

void _alt_macro_usdt_probe(int a) {
    STAP_PROBEV(probe_ctx, ev);
    STAP_PROBEV(probe_ctx, ev, a);
}
"""

_DIAG_RE = re.compile(
    r"^(.*?):(\d+):(?:\d+:)?\s*(warning|(?:fatal\s+)?error):\s*(.*?)(?:\s*\[(-[A-Za-z][^\]\s]*)\])?\s*$",
    re.IGNORECASE,
)
_PREPROC_LINE_RE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|elifdef|elifndef)\b(.*)$")
_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:/")
_GENERATED_TU_NAMES = ("mocs_compilation.cpp",)
_GENERATED_TU_PREFIXES = ("qrc_", "moc_")
_CPP_TU_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c")
_FLAGS_WITH_SEPARATE_ARG = frozenset({"-o", "-MF", "-MT", "-MQ", "-MJ"})
_FLAGS_WITH_FUSED_PREFIX = ("-o", "-MF", "-MT", "-MQ", "-MJ")


@dataclass(frozen=True, slots=True)
class AltMacroProfile:
    name: str
    canonical_tus: tuple[str, ...]
    strip_defines: tuple[str, ...] = ()
    extra_args: tuple[str, ...] = ()
    config_header_patches: tuple[tuple[str, str], ...] = ()  # (macro_name, "define" | "undef")
    stub_files: tuple[str, ...] = ()
    macro_triggers: tuple[str, ...] = ()
    token_triggers: tuple[str, ...] = ()
    exclude_prefixes: tuple[str, ...] = ()
    requires_usdt: bool = False
    skip_if_nowallet_ran: bool = False


ALT_MACRO_PROFILES: tuple[AltMacroProfile, ...] = (
    AltMacroProfile(
        name="afl_persistent",
        canonical_tus=("src/test/fuzz/fuzz.cpp",),
        extra_args=(
            "-D__AFL_FUZZ_INIT()="
            "extern int __afl_persistent_loop(unsigned int); "
            "static unsigned char __afl_dummy_buf[1]; "
            "static unsigned char *__afl_fuzz_ptr = __afl_dummy_buf; "
            "static unsigned int __afl_dummy_len = 0; "
            "static unsigned int *__afl_fuzz_len = &__afl_dummy_len;",
            "-D__AFL_LOOP(x)=__afl_persistent_loop(x)",
            "-D__AFL_FUZZ_TESTCASE_BUF=__afl_fuzz_ptr",
            "-D__AFL_FUZZ_TESTCASE_LEN=(*__afl_fuzz_len)",
        ),
        macro_triggers=(
            "__AFL_FUZZ_INIT",
            "__AFL_LOOP",
            "__AFL_FUZZ_TESTCASE_BUF",
            "__AFL_FUZZ_TESTCASE_LEN",
            "__AFL_COMPILER",
        ),
        token_triggers=("__AFL_FUZZ_INIT", "__AFL_LOOP"),
    ),
    AltMacroProfile(
        name="debug_macros_off",
        canonical_tus=(
            "src/init/common.cpp",
            "src/sync.cpp",
            "src/validation.cpp",
            "src/support/lockedpool.cpp",
            "src/logging.cpp",
            "src/kernel/bitcoinkernel.cpp",
            "src/test/allocator_tests.cpp",
            "src/test/checkqueue_tests.cpp",
            "src/test/reverselock_tests.cpp",
            "src/test/sync_tests.cpp",
            "src/rpc/util.cpp",
            "src/util/check.cpp",
            "src/test/util_check_tests.cpp",
            "src/test/fuzz/fuzz.cpp",
        ),
        # Never pass -DNDEBUG: Bitcoin Core src/util/check.h rejects -DNDEBUG via #error.
        strip_defines=(
            "DEBUG",
            "ARENA_DEBUG",
            "DEBUG_LOCKORDER",
            "DEBUG_LOCKCONTENTION",
            "RPC_DOC_CHECK",
            "ABORT_ON_FAILED_ASSUME",
        ),
        extra_args=(
            "-UDEBUG",
            "-UARENA_DEBUG",
            "-UDEBUG_LOCKORDER",
            "-UDEBUG_LOCKCONTENTION",
            "-URPC_DOC_CHECK",
            "-UABORT_ON_FAILED_ASSUME",
        ),
        macro_triggers=(
            "DEBUG",
            "ARENA_DEBUG",
            "DEBUG_LOCKORDER",
            "DEBUG_LOCKCONTENTION",
            "RPC_DOC_CHECK",
            "ABORT_ON_FAILED_ASSUME",
        ),
    ),
    AltMacroProfile(
        name="no_zmq",
        canonical_tus=("src/init.cpp",),
        strip_defines=("ENABLE_ZMQ",),
        extra_args=("-UENABLE_ZMQ",),
        macro_triggers=("ENABLE_ZMQ",),
        exclude_prefixes=("src/zmq/",),
    ),
    AltMacroProfile(
        name="usdt_tracing",
        canonical_tus=(
            "src/coins.cpp",
            "src/net.cpp",
            "src/net_processing.cpp",
            "src/txmempool.cpp",
            "src/validation.cpp",
            "src/wallet/spend.cpp",
            "src/test/util_trace_tests.cpp",
        ),
        config_header_patches=(("ENABLE_TRACING", "define"),),
        macro_triggers=("ENABLE_TRACING",),
        token_triggers=("TRACEPOINT", "TRACEPOINT_SEMAPHORE"),
        requires_usdt=True,
    ),
    AltMacroProfile(
        name="no_wallet",
        canonical_tus=(
            "src/qt/bitcoin.cpp",
            "src/qt/bitcoingui.cpp",
            "src/qt/optionsmodel.cpp",
            "src/qt/rpcconsole.cpp",
            "src/qt/splashscreen.cpp",
            "src/qt/test/test_main.cpp",
        ),
        config_header_patches=(("ENABLE_WALLET", "undef"),),
        stub_files=("moc_bitcoingui.cpp",),
        macro_triggers=("ENABLE_WALLET",),
        exclude_prefixes=("src/wallet/",),
        skip_if_nowallet_ran=True,
    ),
    AltMacroProfile(
        name="no_dbus",
        canonical_tus=("src/qt/notificator.cpp",),
        config_header_patches=(("USE_DBUS", "undef"),),
        macro_triggers=("USE_DBUS",),
    ),
    AltMacroProfile(
        name="no_qrcode",
        canonical_tus=(
            "src/qt/qrimagewidget.cpp",
            "src/qt/receiverequestdialog.cpp",
        ),
        config_header_patches=(("USE_QRCODE", "undef"),),
        macro_triggers=("USE_QRCODE",),
    ),
)

PROFILES_BY_NAME: Mapping[str, AltMacroProfile] = {p.name: p for p in ALT_MACRO_PROFILES}

HEADER_TO_PROFILE_TUS: Mapping[str, tuple[tuple[str, str], ...]] = {
    "src/util/trace.h": tuple(
        ("usdt_tracing", tu) for tu in PROFILES_BY_NAME["usdt_tracing"].canonical_tus
    ),
    "src/sync.h": (
        ("debug_macros_off", "src/sync.cpp"),
        ("debug_macros_off", "src/test/sync_tests.cpp"),
    ),
    "src/util/check.h": (
        ("debug_macros_off", "src/util/check.cpp"),
        ("debug_macros_off", "src/test/util_check_tests.cpp"),
    ),
    "src/qt/bitcoingui.h": (("no_wallet", "src/qt/bitcoingui.cpp"),),
    "src/qt/notificator.h": (("no_dbus", "src/qt/notificator.cpp"),),
    "src/qt/qrimagewidget.h": (("no_qrcode", "src/qt/qrimagewidget.cpp"),),
    "src/qt/receiverequestdialog.h": (("no_qrcode", "src/qt/receiverequestdialog.cpp"),),
    "src/test/fuzz/fuzz.h": (
        ("afl_persistent", "src/test/fuzz/fuzz.cpp"),
        ("debug_macros_off", "src/test/fuzz/fuzz.cpp"),
    ),
}


@dataclass(frozen=True, slots=True)
class CompileDbEntry:
    rel_path: str
    directory: str
    argv: tuple[str, ...]
    macro_signature: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProbeDiagnostic:
    file: str
    line: int
    severity: str  # "warning" | "error"
    flag: str
    message: str
    text: str

    def delta_key(self) -> tuple[str, str, str, str]:
        norm_msg = " ".join(self.message.split())
        return (self.file, self.severity, self.flag, norm_msg)


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _touches_cmake_build_files(changed_files: Sequence[str] | None) -> bool:
    for raw in changed_files or ():
        norm = _normalize_rel_path(raw).lower()
        if not norm:
            continue
        if norm == "cmakelists.txt" or norm.endswith("/cmakelists.txt") or norm.startswith("cmake/"):
            return True
    return False


def default_alt_macro_probes_result() -> dict[str, Any]:
    return {
        "ran": False,
        "ok": True,
        "timed_out": False,
        "oom_guarded": False,
        "elapsed_s": 0.0,
        "probed_count": 0,
        "profiles_run": [],
        "skipped_profiles": {},
        "base_diff_ran": False,
        "base_diff_skipped_reason": "",
        "new_diagnostics": [],
        "preexisting_count": 0,
    }


def reset_usdt_probe_cache() -> None:
    """Clear cached USDT header probe results (used by unit tests)."""
    with _USDT_PROBE_LOCK:
        _USDT_PROBE_CACHE.clear()


def probe_usdt_headers_available(compiler: str = "clang++") -> tuple[bool, str]:
    """Cached Clang C++20 compile probe checking real <sys/sdt.h> + STAP_PROBEV support."""
    key = str(compiler or "clang++").strip() or "clang++"
    with _USDT_PROBE_LOCK:
        cached = _USDT_PROBE_CACHE.get(key)
    if cached is not None:
        return cached

    try:
        proc = subprocess.run(
            [key, "-std=c++20", "-fsyntax-only", "-x", "c++", "-"],
            input=_USDT_PROBE_SOURCE,
            env=scrub_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
    except OSError as exc:
        result = (False, f"compiler probe unavailable: {exc.strerror or type(exc).__name__}")
    except subprocess.TimeoutExpired:
        result = (False, "USDT header probe timed out")
    else:
        if proc.returncode == 0:
            result = (True, "")
        else:
            err_line = next(
                (ln.strip() for ln in (proc.stderr or proc.stdout or "").splitlines() if ln.strip()),
                f"rc={proc.returncode}",
            )
            result = (False, f"<sys/sdt.h> / STAP_PROBEV unavailable ({err_line[:120]})")

    with _USDT_PROBE_LOCK:
        _USDT_PROBE_CACHE[key] = result
    logger.info(
        "USDT header probe (%s): %s",
        key,
        "available" if result[0] else f"unavailable ({result[1]})",
    )
    return result


def _exec_subproc(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_s: float = 120.0,
    low_priority: bool = True,
) -> tuple[int, str, bool, float]:
    from bitcoin_audit_worker import dynamic_runner

    return dynamic_runner._invoke_call_subprocess(
        cmd,
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        low_priority=low_priority,
    )


def _base_probe_env(config: Any) -> dict[str, str]:
    env = scrub_subprocess_env()
    env.setdefault("LC_ALL", "C")
    env["TMPDIR"] = str(getattr(config, "tmp_dir", Path("/data/tmp")))
    return env


def _resolve_in_tree_path(
    raw_path: str,
    worktree_dir: Path,
    wt_resolved: Path,
    *,
    base_dir: str = "",
) -> str | None:
    """Validate that raw_path lies strictly within worktree_dir and return repo-relative POSIX path."""
    cleaned = (raw_path or "").strip()
    if not cleaned or cleaned.startswith("-") or "\x00" in cleaned:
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

    # Relative path (possibly relative to compile_commands.json directory)
    if base_dir:
        try:
            cand_from_base = (Path(base_dir) / cleaned).resolve()
            if cand_from_base.is_relative_to(wt_resolved):
                rel = cand_from_base.relative_to(wt_resolved).as_posix()
                if ".." not in PurePosixPath(rel).parts:
                    return _normalize_rel_path(rel)
        except OSError:
            pass
        dir_norm = base_dir.replace("\\", "/").rstrip("/")
        joined = f"{dir_norm}/{p_norm}"
        for prefix in (wt_norm + "/", wt_res_norm + "/"):
            if prefix != "/" and joined.startswith(prefix):
                rel_part = joined[len(prefix) :]
                if ".." in PurePosixPath(rel_part).parts:
                    return None
                return _normalize_rel_path(rel_part)

    if ".." in PurePosixPath(p_norm).parts:
        return None
    try:
        cand = (wt_resolved / p_norm).resolve()
        if not cand.is_relative_to(wt_resolved):
            return None
        if base_dir:
            cand_base = (Path(base_dir) / p_norm).resolve()
            if cand_base.is_file() and not cand.is_file():
                return None
    except OSError:
        return None
    return _normalize_rel_path(p_norm)


def _is_generated_tu(rel_path: str) -> bool:
    name = PurePosixPath(rel_path).name
    if name in _GENERATED_TU_NAMES:
        return True
    return any(name.startswith(pref) for pref in _GENERATED_TU_PREFIXES)


def _macro_relevant_signature(argv: Sequence[str]) -> tuple[str, ...]:
    sig: list[str] = []
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok in ("-D", "-U") and idx + 1 < len(argv):
            sig.append(f"{tok}{argv[idx + 1]}")
            idx += 2
            continue
        if tok.startswith(("-D", "-U", "-W", "-std=")):
            sig.append(tok)
        idx += 1
    return tuple(sorted(set(sig)))


def load_compile_commands(
    compile_db_path: Path,
    worktree_dir: Path,
) -> dict[str, CompileDbEntry]:
    """Parse compile_commands.json safely, validating in-tree paths and deduplicating targets."""
    if not compile_db_path.is_file():
        return {}
    try:
        raw_db = json.loads(compile_db_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw_db, list) or not raw_db:
        return {}

    wt_resolved = worktree_dir.resolve()
    entries_by_rel: dict[str, CompileDbEntry] = {}
    seen_dedup_keys: set[tuple[str, tuple[str, ...]]] = set()

    for raw_item in raw_db:
        if not isinstance(raw_item, Mapping):
            continue
        raw_file = str(raw_item.get("file") or "").strip()
        raw_dir = str(raw_item.get("directory") or "").strip()
        rel = _resolve_in_tree_path(raw_file, worktree_dir, wt_resolved, base_dir=raw_dir)
        if not rel or _is_generated_tu(rel):
            continue
        if not rel.lower().endswith(_CPP_TU_EXTENSIONS):
            continue

        raw_args = raw_item.get("arguments")
        argv_list: list[str] = []
        if isinstance(raw_args, Sequence) and not isinstance(raw_args, (str, bytes)):
            argv_list = [str(a) for a in raw_args if a is not None]
        else:
            cmd_str = str(raw_item.get("command") or "").strip()
            if not cmd_str:
                continue
            try:
                argv_list = shlex.split(cmd_str, posix=True)
            except ValueError:
                continue

        if not argv_list or any("\x00" in tok for tok in argv_list):
            continue

        sig = _macro_relevant_signature(argv_list)
        dedup_key = (rel, sig)
        if dedup_key in seen_dedup_keys:
            continue
        seen_dedup_keys.add(dedup_key)

        entry = CompileDbEntry(
            rel_path=rel,
            directory=raw_dir,
            argv=tuple(argv_list),
            macro_signature=sig,
        )
        existing = entries_by_rel.get(rel)
        if existing is None:
            entries_by_rel[rel] = entry
        elif rel == "src/test/fuzz/fuzz.cpp":
            has_fuzz_main = any("PROVIDE_FUZZ_MAIN_FUNCTION" in s for s in sig)
            prev_fuzz_main = any("PROVIDE_FUZZ_MAIN_FUNCTION" in s for s in existing.macro_signature)
            if has_fuzz_main and not prev_fuzz_main:
                entries_by_rel[rel] = entry

    return entries_by_rel


def _define_name_from_arg(val: str) -> str:
    body = val.strip()
    eq = body.find("=")
    if eq != -1:
        body = body[:eq]
    paren = body.find("(")
    if paren != -1:
        body = body[:paren]
    return body.strip()


def _replace_path_prefix(token: str, old_prefixes: Sequence[str], new_prefix: str) -> str:
    norm_tok = token.replace("\\", "/")
    new_clean = new_prefix.replace("\\", "/").rstrip("/")
    if not new_clean:
        return token
    for raw_old in old_prefixes:
        old_clean = raw_old.replace("\\", "/").rstrip("/")
        if not old_clean or old_clean == new_clean:
            continue
        if norm_tok == old_clean:
            return new_clean
        if norm_tok.startswith(old_clean + "/"):
            return new_clean + norm_tok[len(old_clean) :]
        for flag_pref in ("-I", "-isystem", "-iquote"):
            if norm_tok.startswith(flag_pref + old_clean + "/") or norm_tok == flag_pref + old_clean:
                rest = norm_tok[len(flag_pref) :]
                return flag_pref + new_clean + rest[len(old_clean) :]
    return token


def extract_build_include_dirs(
    argv: Sequence[str],
    build_dir: Path,
) -> list[str]:
    """Extract -I / -isystem include dirs pointing inside build_dir for CMake-PR Base fallback."""
    bd_norm = str(build_dir).replace("\\", "/").rstrip("/")
    bd_res = str(build_dir.resolve()).replace("\\", "/").rstrip("/")
    prefixes = tuple(dict.fromkeys(p for p in (bd_norm, bd_res) if p))

    def _is_under_build(path_str: str) -> bool:
        p = path_str.replace("\\", "/").rstrip("/")
        return any(p == pref or p.startswith(pref + "/") for pref in prefixes)

    out: list[str] = []
    seen: set[str] = set()
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        cand = ""
        if tok in ("-I", "-isystem", "-iquote") and idx + 1 < len(argv):
            cand = argv[idx + 1]
            idx += 2
        elif tok.startswith("-I") and len(tok) > 2:
            cand = tok[2:]
            idx += 1
        elif tok.startswith("-isystem") and len(tok) > 8:
            cand = tok[8:]
            idx += 1
        else:
            idx += 1
            continue
        if cand and _is_under_build(cand) and cand not in seen:
            seen.add(cand)
            out.append(cand)
    return out


def rewrite_compile_command(
    raw_argv: Sequence[str],
    profile: AltMacroProfile,
    *,
    override_include_dir: Path | None = None,
    extra_fallback_include_dirs: Sequence[str] = (),
    remap_worktree_from: Path | None = None,
    remap_worktree_to: Path | None = None,
) -> list[str]:
    """Rewrite a compile_commands.json command into a single-TU Clang -fsyntax-only probe."""
    args = list(raw_argv)
    if not args:
        return []
    # Drop ccache launcher prefix if present
    if Path(args[0]).name.lower() in ("ccache", "ccache.exe") and len(args) >= 2:
        args = args[1:]

    compiler = args[0]
    strip_set = set(profile.strip_defines)
    old_wt_prefixes: tuple[str, ...] = ()
    new_wt = ""
    if remap_worktree_from is not None and remap_worktree_to is not None:
        old_wt_prefixes = tuple(
            dict.fromkeys([str(remap_worktree_from), str(remap_worktree_from.resolve())])
        )
        new_wt = str(remap_worktree_to)

    rewritten: list[str] = [compiler]
    if override_include_dir is not None:
        rewritten.extend(["-I", str(override_include_dir)])

    idx = 1
    while idx < len(args):
        tok = args[idx]
        if tok in ("-c", "-MD", "-MMD", "-MP"):
            idx += 1
            continue
        if tok in _FLAGS_WITH_SEPARATE_ARG:
            idx += 2
            continue
        if any(tok.startswith(pref) and len(tok) > len(pref) for pref in _FLAGS_WITH_FUSED_PREFIX):
            idx += 1
            continue
        if tok == "-Werror" or tok.startswith("-Werror="):
            idx += 1
            continue
        if tok == "-D" and idx + 1 < len(args):
            dname = _define_name_from_arg(args[idx + 1])
            if dname in strip_set:
                idx += 2
                continue
        if tok.startswith("-D") and len(tok) > 2:
            dname = _define_name_from_arg(tok[2:])
            if dname in strip_set:
                idx += 1
                continue

        if old_wt_prefixes and new_wt:
            tok = _replace_path_prefix(tok, old_wt_prefixes, new_wt)
        rewritten.append(tok)
        idx += 1

    for fb_dir in extra_fallback_include_dirs:
        if fb_dir and "\x00" not in fb_dir:
            rewritten.extend(["-I", fb_dir])

    # Place -fsyntax-only, -Wno-error, and profile -U/-D overrides at the VERY END
    # so they override Bitcoin Core's trailing ${APPEND_CPPFLAGS} / ${APPEND_CXXFLAGS}.
    rewritten.extend(
        [
            "-fsyntax-only",
            "-Wno-unused-command-line-argument",
            "-Wno-error",
            "-ferror-limit=0",
        ]
    )
    rewritten.extend(profile.extra_args)
    return rewritten


def patch_build_config_header(
    content: str,
    patches: Sequence[tuple[str, str]],
) -> str:
    """Patch bitcoin-build-config.h lines to define or undefine target macros."""
    lines = content.splitlines()
    for macro, action in patches:
        pat = re.compile(
            rf"^\s*(?:/\*\s*#undef\s+{re.escape(macro)}\s*\*/|#\s*(?:define|undef)\s+{re.escape(macro)}\b.*)$"
        )
        replacement = f"#define {macro} 1" if action == "define" else f"/* #undef {macro} */"
        matched = False
        new_lines: list[str] = []
        for ln in lines:
            if pat.match(ln):
                new_lines.append(replacement)
                matched = True
            else:
                new_lines.append(ln)
        if not matched:
            new_lines.append(replacement)
        lines = new_lines
    return "\n".join(lines) + "\n"


def _prepare_profile_override_dir(
    profile: AltMacroProfile,
    override_root: Path,
    *,
    primary_build_dir: Path,
    fallback_build_dir: Path | None = None,
) -> tuple[Path | None, str]:
    """Create a temp include override directory for profiles patching bitcoin-build-config.h or stubs."""
    if not profile.config_header_patches and not profile.stub_files:
        return None, ""

    prof_dir = override_root / profile.name
    prof_dir.mkdir(parents=True, exist_ok=True)

    if profile.config_header_patches:
        cfg_hdr = primary_build_dir / "src" / "bitcoin-build-config.h"
        if not cfg_hdr.is_file() and fallback_build_dir is not None:
            cfg_hdr = fallback_build_dir / "src" / "bitcoin-build-config.h"
        if not cfg_hdr.is_file():
            return None, "bitcoin-build-config.h not found"
        try:
            raw_hdr = cfg_hdr.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return None, f"cannot read bitcoin-build-config.h ({exc.strerror or type(exc).__name__})"
        patched = patch_build_config_header(raw_hdr, profile.config_header_patches)
        (prof_dir / "bitcoin-build-config.h").write_text(patched, encoding="utf-8")

    for stub_name in profile.stub_files:
        (prof_dir / stub_name).write_text("// empty stub for alt_macro_probe\n", encoding="utf-8")

    return prof_dir, ""


def _file_mentions_profile_macros(file_path: Path, profile: AltMacroProfile) -> bool:
    if not file_path.is_file():
        return False
    try:
        if file_path.stat().st_size > 2 * 1024 * 1024:
            return False
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False

    if profile.token_triggers:
        for tok in profile.token_triggers:
            if re.search(rf"\b{re.escape(tok)}\b", text):
                return True

    if profile.macro_triggers:
        macro_re = re.compile(
            r"\b(?:" + "|".join(re.escape(m) for m in profile.macro_triggers) + r")\b"
        )
        spliced_text = re.sub(r"\\\r?\n", "", text)
        for line in spliced_text.splitlines():
            m = _PREPROC_LINE_RE.match(line)
            if m and macro_re.search(m.group(1)):
                return True
    return False


def select_alt_macro_probes(
    changed_files: Sequence[str],
    compile_db: Mapping[str, CompileDbEntry],
    worktree_dir: Path,
    *,
    nowallet_ran: bool = False,
    usdt_available: bool = True,
    usdt_skip_reason: str = "",
) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Select (profile_name, tu_rel_path) probes and record any skipped profiles with reasons."""
    norm_changed = list(
        dict.fromkeys(_normalize_rel_path(p) for p in changed_files if _normalize_rel_path(p))
    )
    is_cmake = _touches_cmake_build_files(norm_changed)

    raw_candidates: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(prof_name: str, tu_rel: str) -> None:
        if tu_rel not in compile_db:
            return
        pair = (prof_name, tu_rel)
        if pair not in seen:
            seen.add(pair)
            raw_candidates.append(pair)

    if is_cmake:
        for profile in ALT_MACRO_PROFILES:
            for tu in profile.canonical_tus:
                _add(profile.name, tu)
    else:
        for rel in norm_changed:
            if rel in HEADER_TO_PROFILE_TUS:
                for prof_name, tu in HEADER_TO_PROFILE_TUS[rel]:
                    _add(prof_name, tu)

            if rel not in compile_db:
                continue

            tu_path = worktree_dir / rel
            for profile in ALT_MACRO_PROFILES:
                if any(rel.startswith(pref) for pref in profile.exclude_prefixes):
                    continue
                if rel in profile.canonical_tus:
                    _add(profile.name, rel)
                    continue
                # For no_wallet outside canonical Qt TUs, avoid probing Qt wallet-only files
                # that CMake only compiles inside if(ENABLE_WALLET).
                if profile.name == "no_wallet" and rel.startswith("src/qt/"):
                    continue
                if _file_mentions_profile_macros(tu_path, profile):
                    _add(profile.name, rel)

    selected: list[tuple[str, str]] = []
    skipped_profiles: dict[str, str] = {}
    for prof_name, tu in raw_candidates:
        profile = PROFILES_BY_NAME[prof_name]
        if profile.skip_if_nowallet_ran and nowallet_ran:
            skipped_profiles.setdefault(prof_name, "covered by nowallet_compile")
            continue
        if profile.requires_usdt and not usdt_available:
            skipped_profiles.setdefault(
                prof_name,
                usdt_skip_reason or "<sys/sdt.h> / STAP_PROBEV unavailable",
            )
            continue
        selected.append((prof_name, tu))

    return selected, skipped_profiles


def parse_probe_diagnostics(
    output: str,
    worktree_dir: Path,
    *,
    base_dir: str = "",
) -> list[ProbeDiagnostic]:
    """Extract in-tree Clang warning/error diagnostics, rejecting out-of-tree/system headers."""
    if not output:
        return []
    wt_resolved = worktree_dir.resolve()
    diags: list[ProbeDiagnostic] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _DIAG_RE.match(line)
        if not m:
            continue
        raw_path, line_s, raw_sev, raw_msg, raw_flag = m.groups()
        rel = _resolve_in_tree_path(raw_path, worktree_dir, wt_resolved, base_dir=base_dir)
        if not rel:
            continue
        try:
            line_no = int(line_s)
        except ValueError:
            continue
        if line_no <= 0:
            continue
        sev = "error" if "error" in raw_sev.lower() else "warning"
        flag = (raw_flag or "").strip()
        msg = raw_msg.strip()
        flag_part = f" [{flag}]" if flag else ""
        norm_text = f"{rel}:{line_no}: {sev}: {msg}{flag_part}"
        diags.append(
            ProbeDiagnostic(
                file=rel,
                line=line_no,
                severity=sev,
                flag=flag,
                message=msg,
                text=norm_text,
            )
        )
    return diags


def compute_alt_macro_probe_workers(config: Any, task_count: int) -> int:
    """Select bounded parallel probe workers: min(2, ram_workers) using 1.5 GiB per worker."""
    cpu_cap = min(
        _MAX_PROBE_WORKERS,
        max(1, int(getattr(config, "build_jobs", 1))),
        max(1, int(task_count)),
    )
    if cpu_cap <= 1:
        return 1

    max_ram_gb = max(0.0, float(getattr(config, "max_worker_ram_gb", 0.0) or 0.0))
    min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))

    mem = read_host_memory_mb()
    if mem is not None:
        mem_total_mb, mem_avail_mb = mem
        eff_max_mb, eff_min_free_mb = _effective_ram_limits_mb(max_ram_gb, min_free_gb, mem_total_mb)
        host_headroom_mb = max(0.0, mem_avail_mb - eff_min_free_mb - _PROBE_HOST_SAFETY_BUFFER_MB)
        if eff_max_mb > 0.0:
            budget_mb = min(host_headroom_mb, max(0.0, eff_max_mb - _PROBE_WORKER_OVERHEAD_MB))
        else:
            budget_mb = host_headroom_mb
    elif max_ram_gb > 0.0:
        budget_mb = max(0.0, max_ram_gb * 1024.0 - _PROBE_WORKER_OVERHEAD_MB)
    else:
        return cpu_cap

    ram_workers = max(1, int(budget_mb // _PROBE_MEM_PER_WORKER_MB))
    return max(1, min(cpu_cap, ram_workers))


def _is_probe_oom(rc: int, output: str, *, timed_out: bool) -> bool:
    if timed_out:
        return False
    return is_oom_guarded_result(rc, output, timed_out=False) or rc == 137


@dataclass(frozen=True, slots=True)
class _ProbeTask:
    profile_name: str
    tu: str
    cmd: list[str]
    cwd: Path
    worktree_dir: Path


@dataclass(slots=True)
class _ProbeOutcome:
    profile_name: str
    tu: str
    diags: list[ProbeDiagnostic]
    timed_out: bool
    oom_guarded: bool
    host_oom: bool
    ran: bool
    os_error: str = ""


def _execute_probe_batch(
    tasks: Sequence[_ProbeTask],
    config: Any,
    env: Mapping[str, str],
    *,
    probe_deadline: float,
    label: str,
) -> list[_ProbeOutcome]:
    if not tasks:
        return []
    workers = compute_alt_macro_probe_workers(config, len(tasks))
    stop_event = threading.Event()

    def _run_one(task: _ProbeTask) -> _ProbeOutcome:
        if stop_event.is_set():
            return _ProbeOutcome(
                profile_name=task.profile_name,
                tu=task.tu,
                diags=[],
                timed_out=True,
                oom_guarded=False,
                host_oom=False,
                ran=False,
            )
        rem = probe_deadline - time.monotonic()
        if rem <= 0:
            stop_event.set()
            return _ProbeOutcome(
                profile_name=task.profile_name,
                tu=task.tu,
                diags=[],
                timed_out=True,
                oom_guarded=False,
                host_oom=False,
                ran=False,
            )
        try:
            rc, out, to, _el = _exec_subproc(
                task.cmd,
                cwd=task.cwd,
                env=env,
                timeout_s=max(1.0, rem),
                low_priority=True,
            )
        except OSError as exc:
            return _ProbeOutcome(
                profile_name=task.profile_name,
                tu=task.tu,
                diags=[],
                timed_out=False,
                oom_guarded=False,
                host_oom=False,
                ran=False,
                os_error=exc.strerror or type(exc).__name__,
            )
        if to:
            stop_event.set()
            return _ProbeOutcome(
                profile_name=task.profile_name,
                tu=task.tu,
                diags=[],
                timed_out=True,
                oom_guarded=False,
                host_oom=False,
                ran=True,
            )
        oom = _is_probe_oom(rc, out, timed_out=False)
        host_oom = is_host_memory_oom_guarded(rc, out, timed_out=False)
        if oom:
            return _ProbeOutcome(
                profile_name=task.profile_name,
                tu=task.tu,
                diags=[],
                timed_out=False,
                oom_guarded=True,
                host_oom=host_oom,
                ran=True,
            )
        return _ProbeOutcome(
            profile_name=task.profile_name,
            tu=task.tu,
            diags=parse_probe_diagnostics(out, task.worktree_dir, base_dir=str(task.cwd)),
            timed_out=False,
            oom_guarded=False,
            host_oom=False,
            ran=True,
        )

    ran_parallel = len(tasks) > 1 and workers > 1
    if ran_parallel:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(_run_one, tasks))
    else:
        outcomes = [_run_one(t) for t in tasks]

    # Mandatory OOM-GUARD sequential retry resilience (workers=1)
    retry_indices = [
        idx
        for idx, res in enumerate(outcomes)
        if res.oom_guarded and (ran_parallel or res.host_oom)
    ]
    if retry_indices and not stop_event.is_set() and (probe_deadline - time.monotonic()) > 5.0:
        logger.warning(
            "%s: %d/%d probe(s) hit OOM-GUARD at workers=%d; retrying sequentially (workers=1)...",
            label,
            len(retry_indices),
            len(tasks),
            workers if ran_parallel else 1,
        )
        min_free_gb = max(0.0, float(getattr(config, "min_host_free_ram_gb", 0.0) or 0.0))
        mem_ok, _mem_reason = wait_for_host_memory(
            min_free_gb,
            max_wait_s=min(DEFAULT_ACTIVE_OOM_WAIT_S, max(1.0, probe_deadline - time.monotonic() - 5.0)),
            suite_name=f"{label} (workers=1 retry)",
        )
        if mem_ok:
            for idx in retry_indices:
                if stop_event.is_set() or (probe_deadline - time.monotonic()) <= 1.0:
                    break
                outcomes[idx] = _run_one(tasks[idx])

    return outcomes


def diff_head_vs_base_diagnostics(
    head_diags: Sequence[ProbeDiagnostic],
    base_diags: Sequence[ProbeDiagnostic],
) -> tuple[list[ProbeDiagnostic], int]:
    """Compute multiset Counter(head) - Counter(base) ignoring shifted line numbers."""
    base_counts = Counter(d.delta_key() for d in base_diags)
    new_diags: list[ProbeDiagnostic] = []
    preexisting = 0
    for diag in head_diags:
        key = diag.delta_key()
        if base_counts[key] > 0:
            base_counts[key] -= 1
            preexisting += 1
        else:
            new_diags.append(diag)
    return new_diags, preexisting


def _run_lazy_base_diff(
    noisy_outcomes: Sequence[_ProbeOutcome],
    *,
    head_worktree_dir: Path,
    head_compile_db: Mapping[str, CompileDbEntry],
    is_cmake_pr: bool,
    base_sha: str,
    config: Any,
    git_manager: Any,
    job_id: str,
    probe_deadline: float,
    env: Mapping[str, str],
) -> tuple[dict[tuple[str, str], list[ProbeDiagnostic]], bool, str, bool, bool]:
    """Run lazy Base worktree probes ONLY for noisy (profile, tu) pairs.

    Returns (base_diags_by_pair, base_diff_ran, skip_reason, timed_out, oom_guarded).
    """
    if git_manager is None or not base_sha:
        return {}, False, "base commit or git manager unavailable", False, False
    if (probe_deadline - time.monotonic()) <= 5.0:
        return {}, False, "insufficient probe budget for base diff", True, False

    tmp_root = short_job_tmp_dir(Path(config.tmp_dir), job_id, "bp")
    wt_base = tmp_root / "wt"
    base_build = tmp_root / "build"
    override_root = tmp_root / "overrides"
    wt_created = False

    try:
        tmp_root.mkdir(parents=True, exist_ok=True)
        with git_manager.clone_lock():
            run_git(
                ["worktree", "prune"],
                cwd=git_manager.clone_dir,
                timeout_s=30.0,
                check=False,
            )
            add_proc = run_git(
                ["worktree", "add", "--detach", "--force", str(wt_base), base_sha],
                cwd=git_manager.clone_dir,
                timeout_s=60.0,
                check=False,
            )
        if add_proc.returncode != 0 or not wt_base.is_dir():
            detail = (add_proc.stderr or add_proc.stdout or f"rc={add_proc.returncode}").strip()[:160]
            return {}, False, f"base worktree checkout failed ({detail})", False, False
        wt_created = True

        base_compile_db: Mapping[str, CompileDbEntry] = {}
        if is_cmake_pr:
            from bitcoin_audit_worker import dynamic_runner

            rem = probe_deadline - time.monotonic()
            if rem <= 5.0:
                return {}, False, "probe budget exhausted before base CMake configure", True, False
            base_build.mkdir(parents=True, exist_ok=True)
            cfg_cmd = dynamic_runner.build_primary_cmake_configure_cmd(wt_base, base_build, config)
            cfg_env = dynamic_runner.build_sanitizer_env(wt_base, config)
            rc, cfg_out, cfg_to, _ = _exec_subproc(
                cfg_cmd,
                cwd=wt_base,
                env=cfg_env,
                timeout_s=max(1.0, rem),
                low_priority=True,
            )
            if cfg_to:
                return {}, False, "base CMake configure timed out", True, False
            if _is_probe_oom(rc, cfg_out, timed_out=False):
                return {}, False, "base CMake configure hit OOM-GUARD", False, True
            if rc != 0:
                return {}, False, f"base CMake configure failed (rc={rc})", False, False
            base_compile_db = load_compile_commands(base_build / "compile_commands.json", wt_base)
            if not base_compile_db:
                return {}, False, "base compile_commands.json missing or empty", False, False

        head_build_dir = Path(config.build_dir)
        base_tasks: list[_ProbeTask] = []
        base_diags_by_pair: dict[tuple[str, str], list[ProbeDiagnostic]] = {}
        prepared_overrides: dict[str, Path | None] = {}
        failed_override_profiles: set[str] = set()

        for item in noisy_outcomes:
            pair = (item.profile_name, item.tu)
            # If file did not exist in BASE, BASE has 0 diagnostics -> all HEAD diagnostics are new.
            if not (wt_base / item.tu).is_file():
                base_diags_by_pair[pair] = []
                continue

            profile = PROFILES_BY_NAME[item.profile_name]
            if item.profile_name in failed_override_profiles:
                continue
            if item.profile_name not in prepared_overrides:
                ov_dir, ov_err = _prepare_profile_override_dir(
                    profile,
                    override_root,
                    primary_build_dir=base_build if is_cmake_pr else head_build_dir,
                    fallback_build_dir=head_build_dir,
                )
                if ov_err:
                    failed_override_profiles.add(item.profile_name)
                    continue
                prepared_overrides[item.profile_name] = ov_dir

            ov_dir = prepared_overrides[item.profile_name]
            if is_cmake_pr:
                base_entry = base_compile_db.get(item.tu)
                if base_entry is None:
                    base_diags_by_pair[pair] = []
                    continue
                head_entry = head_compile_db.get(item.tu)
                fallback_includes = (
                    extract_build_include_dirs(head_entry.argv, head_build_dir)
                    if head_entry is not None
                    else []
                )
                base_cmd = rewrite_compile_command(
                    base_entry.argv,
                    profile,
                    override_include_dir=ov_dir,
                    extra_fallback_include_dirs=fallback_includes,
                )
                base_cwd = Path(base_entry.directory) if base_entry.directory and Path(base_entry.directory).is_dir() else base_build
            else:
                head_entry = head_compile_db.get(item.tu)
                if head_entry is None:
                    base_diags_by_pair[pair] = []
                    continue
                base_cmd = rewrite_compile_command(
                    head_entry.argv,
                    profile,
                    override_include_dir=ov_dir,
                    remap_worktree_from=head_worktree_dir,
                    remap_worktree_to=wt_base,
                )
                base_cwd = Path(head_entry.directory) if head_entry.directory and Path(head_entry.directory).is_dir() else head_build_dir

            if base_cmd:
                base_tasks.append(
                    _ProbeTask(
                        profile_name=item.profile_name,
                        tu=item.tu,
                        cmd=base_cmd,
                        cwd=base_cwd,
                        worktree_dir=wt_base,
                    )
                )

        if not base_tasks:
            if failed_override_profiles and not base_diags_by_pair:
                return (
                    base_diags_by_pair,
                    False,
                    "base config header override unavailable for profile(s): "
                    + ", ".join(sorted(failed_override_profiles)),
                    False,
                    False,
                )
            skip_note = (
                "base config header override unavailable for profile(s): "
                + ", ".join(sorted(failed_override_profiles))
                if failed_override_profiles
                else ""
            )
            return base_diags_by_pair, bool(base_diags_by_pair), skip_note, False, False

        base_outcomes = _execute_probe_batch(
            base_tasks,
            config,
            env,
            probe_deadline=probe_deadline,
            label="alt_macro_probes (base diff)",
        )
        base_to = any(o.timed_out for o in base_outcomes)
        base_oom = any(o.oom_guarded for o in base_outcomes)
        base_os_errs = [o.os_error for o in base_outcomes if o.os_error]
        for o in base_outcomes:
            if not o.timed_out and not o.oom_guarded and not o.os_error:
                base_diags_by_pair[(o.profile_name, o.tu)] = o.diags

        skip_notes: list[str] = []
        if failed_override_profiles:
            skip_notes.append(
                "base config header override unavailable ("
                + ", ".join(sorted(failed_override_profiles))
                + ")"
            )
        if base_to:
            skip_notes.append("base probe timed out")
        if base_oom:
            skip_notes.append("base probe hit OOM-GUARD")
        if base_os_errs:
            skip_notes.append(f"base probe execution error ({base_os_errs[0][:80]})")

        return (
            base_diags_by_pair,
            bool(base_diags_by_pair),
            "; ".join(skip_notes),
            base_to,
            base_oom,
        )
    finally:
        if wt_created or wt_base.exists():
            try:
                with git_manager.clone_lock():
                    run_git(
                        ["worktree", "remove", "--force", str(wt_base)],
                        cwd=git_manager.clone_dir,
                        timeout_s=30.0,
                        check=False,
                    )
                    run_git(
                        ["worktree", "prune"],
                        cwd=git_manager.clone_dir,
                        timeout_s=30.0,
                        check=False,
                    )
            except Exception:
                pass
        _remove_tree(tmp_root)


def run_alt_macro_probes(
    worktree_dir: Path,
    changed_files: Sequence[str],
    *,
    base_sha: str,
    head_sha: str,
    config: Any,
    git_manager: Any = None,
    job_id: str = "",
    deadline: float,
    nowallet_ran: bool = False,
) -> dict[str, Any]:
    """Run advisory single-TU alternate-macro Clang -fsyntax-only probes with lazy Base diffing."""
    started = time.monotonic()
    res = default_alt_macro_probes_result()

    build_dir = Path(config.build_dir)
    compile_db_path = build_dir / "compile_commands.json"
    compile_db = load_compile_commands(compile_db_path, worktree_dir)
    if not compile_db:
        return res

    # Detect compiler for USDT probe from first compile_commands entry or default clang++
    usdt_compiler = "clang++"
    for entry in compile_db.values():
        if entry.argv:
            cand = entry.argv[1] if Path(entry.argv[0]).name.lower() in ("ccache", "ccache.exe") and len(entry.argv) >= 2 else entry.argv[0]
            if "clang++" in Path(cand).name.lower():
                usdt_compiler = cand
                break

    norm_changed = [
        _normalize_rel_path(p) for p in changed_files if _normalize_rel_path(p)
    ]
    is_cmake_pr = _touches_cmake_build_files(norm_changed)

    # First select assuming USDT is available; only run the cached Clang USDT compile probe
    # when usdt_tracing is actually among the selected profiles.
    prelim_selected, _ = select_alt_macro_probes(
        norm_changed,
        compile_db,
        worktree_dir,
        nowallet_ran=nowallet_ran,
        usdt_available=True,
    )
    if any(prof_name == "usdt_tracing" for prof_name, _tu in prelim_selected):
        usdt_avail, usdt_reason = probe_usdt_headers_available(usdt_compiler)
    else:
        usdt_avail, usdt_reason = True, ""

    selected, skipped_profiles = select_alt_macro_probes(
        norm_changed,
        compile_db,
        worktree_dir,
        nowallet_ran=nowallet_ran,
        usdt_available=usdt_avail,
        usdt_skip_reason=usdt_reason,
    )
    res["skipped_profiles"] = skipped_profiles
    if not selected:
        return res

    rem_job = deadline - time.monotonic()
    if rem_job <= 1.0:
        res["ran"] = True
        res["ok"] = False
        res["timed_out"] = True
        return res

    budget_s = max(
        1.0,
        float(getattr(config, "alt_macro_probe_timeout_s", DEFAULT_ALT_MACRO_PROBE_TIMEOUT_S) or DEFAULT_ALT_MACRO_PROBE_TIMEOUT_S),
    )
    probe_deadline = min(deadline, started + budget_s)
    env = _base_probe_env(config)

    override_tmp_parent = Path(getattr(config, "tmp_dir", Path(tempfile.gettempdir())))
    override_root = short_job_tmp_dir(override_tmp_parent, job_id or f"p{os.getpid()}", "am")
    try:
        override_root.mkdir(parents=True, exist_ok=True)
        prepared_overrides: dict[str, Path | None] = {}
        tasks: list[_ProbeTask] = []

        for prof_name, tu in selected:
            profile = PROFILES_BY_NAME[prof_name]
            if prof_name not in prepared_overrides:
                ov_dir, ov_err = _prepare_profile_override_dir(
                    profile,
                    override_root,
                    primary_build_dir=build_dir,
                )
                if ov_err:
                    skipped_profiles.setdefault(prof_name, ov_err)
                    prepared_overrides[prof_name] = None
                    continue
                prepared_overrides[prof_name] = ov_dir

            if prof_name in skipped_profiles:
                continue

            entry = compile_db[tu]
            cmd = rewrite_compile_command(
                entry.argv,
                profile,
                override_include_dir=prepared_overrides[prof_name],
            )
            if not cmd:
                continue
            cwd = Path(entry.directory) if entry.directory and Path(entry.directory).is_dir() else build_dir
            tasks.append(
                _ProbeTask(
                    profile_name=prof_name,
                    tu=tu,
                    cmd=cmd,
                    cwd=cwd,
                    worktree_dir=worktree_dir,
                )
            )

        if not tasks:
            return res

        head_outcomes = _execute_probe_batch(
            tasks,
            config,
            env,
            probe_deadline=probe_deadline,
            label="alt_macro_probes",
        )

        timed_out = any(o.timed_out for o in head_outcomes)
        oom_guarded = any(o.oom_guarded for o in head_outcomes)
        all_os_err = bool(head_outcomes) and all(bool(o.os_error) for o in head_outcomes)
        profiles_run = list(dict.fromkeys(o.profile_name for o in head_outcomes if o.ran))
        probed_count = sum(1 for o in head_outcomes if o.ran)
        noisy = [o for o in head_outcomes if o.diags]

        new_diag_dicts: list[dict[str, Any]] = []
        preexisting_count = 0
        base_diff_ran = False
        base_diff_skipped_reason = ""

        if noisy:
            if base_sha and head_sha and base_sha != head_sha and git_manager is not None:
                (
                    base_diags_by_pair,
                    base_diff_ran,
                    base_diff_skipped_reason,
                    base_to,
                    base_oom,
                ) = _run_lazy_base_diff(
                    noisy,
                    head_worktree_dir=worktree_dir,
                    head_compile_db=compile_db,
                    is_cmake_pr=is_cmake_pr,
                    base_sha=base_sha,
                    config=config,
                    git_manager=git_manager,
                    job_id=job_id,
                    probe_deadline=probe_deadline,
                    env=env,
                )
                if base_to:
                    timed_out = True
                if base_oom:
                    oom_guarded = True
            else:
                base_diags_by_pair = {}
                if not base_sha or base_sha == head_sha:
                    base_diff_skipped_reason = "no distinct base commit"
                else:
                    base_diff_skipped_reason = "git manager unavailable"

            for item in noisy:
                pair = (item.profile_name, item.tu)
                if base_diff_ran and pair in base_diags_by_pair:
                    delta_diags, pre_n = diff_head_vs_base_diagnostics(
                        item.diags,
                        base_diags_by_pair[pair],
                    )
                    preexisting_count += pre_n
                    unattributed = False
                else:
                    delta_diags = list(item.diags)
                    unattributed = True

                for d in delta_diags:
                    if len(new_diag_dicts) >= MAX_ALT_MACRO_DIAGNOSTICS:
                        break
                    new_diag_dicts.append(
                        {
                            "profile": item.profile_name,
                            "tu": item.tu,
                            "file": d.file,
                            "line": d.line,
                            "severity": d.severity,
                            "flag": d.flag,
                            "text": d.text,
                            "unattributed": unattributed,
                        }
                    )
                if len(new_diag_dicts) >= MAX_ALT_MACRO_DIAGNOSTICS:
                    break

        res.update(
            {
                "ran": True,
                "ok": not (timed_out or oom_guarded or all_os_err),
                "timed_out": timed_out,
                "oom_guarded": oom_guarded,
                "elapsed_s": round(time.monotonic() - started, 3),
                "probed_count": probed_count,
                "profiles_run": profiles_run,
                "skipped_profiles": skipped_profiles,
                "base_diff_ran": base_diff_ran,
                "base_diff_skipped_reason": base_diff_skipped_reason,
                "new_diagnostics": new_diag_dicts,
                "preexisting_count": preexisting_count,
            }
        )
        return res
    finally:
        _remove_tree(override_root)
