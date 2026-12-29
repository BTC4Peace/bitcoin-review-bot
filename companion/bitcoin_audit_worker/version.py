"""Build identity and deterministic source fingerprinting for bitcoin-audit-worker."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any

from bitcoin_audit_worker import __version__

_PACKAGE_DIR = Path(__file__).resolve().parent
_BUILD_INFO_FILENAME = "_build_info.json"
_MAX_BUILD_INFO_BYTES = 4096
_FINGERPRINT_SUFFIXES: frozenset[str] = frozenset({".py", ".md"})
_SKIP_DIR_NAMES: frozenset[str] = frozenset({"__pycache__"})

_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}(?:-dirty)?$")
_SRC_SHA_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_BUILT_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@dataclass(frozen=True, slots=True)
class BuildInfo:
    """Immutable runtime build identity metadata."""

    version: str
    git_sha: str = ""
    src_sha: str = ""
    built_at: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "version": self.version,
            "git_sha": self.git_sha,
            "src_sha": self.src_sha,
            "built_at": self.built_at,
        }


def _is_reparse_point(st: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if not reparse_flag:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _sanitize_git_sha(raw: object) -> str:
    """Return normalized lowercase hex git SHA (with optional -dirty), or empty string."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not _GIT_SHA_RE.fullmatch(cleaned):
        return ""
    return cleaned.lower()


def _sanitize_src_sha(raw: object) -> str:
    """Return normalized 12-char lowercase hex source fingerprint, or empty string."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not _SRC_SHA_RE.fullmatch(cleaned):
        return ""
    return cleaned.lower()


def _sanitize_built_at(raw: object) -> str:
    """Return validated UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ), or empty string."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not _BUILT_AT_RE.fullmatch(cleaned):
        return ""
    try:
        datetime.strptime(cleaned, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ""
    return cleaned


def compute_source_fingerprint(package_dir: Path) -> str:
    """Compute a deterministic 12-char SHA-256 fingerprint over package .py and .md files.

    Normalizes CRLF to LF so Windows host and Linux container hashes match identically.
    """
    root = Path(package_dir)
    if not root.is_dir():
        return ""

    collected: list[tuple[str, Path]] = []

    def _walk(current: Path) -> None:
        try:
            entries = list(current.iterdir())
        except OSError:
            return
        for entry in entries:
            name = entry.name
            if name == _BUILD_INFO_FILENAME:
                continue
            if entry.is_symlink():
                continue
            try:
                st = entry.lstat()
            except OSError:
                continue
            if _is_reparse_point(st):
                continue
            if stat.S_ISDIR(st.st_mode):
                if name in _SKIP_DIR_NAMES or name.endswith(".egg-info"):
                    continue
                _walk(entry)
            elif stat.S_ISREG(st.st_mode):
                if entry.suffix.lower() in _FINGERPRINT_SUFFIXES:
                    rel_posix = entry.relative_to(root).as_posix()
                    collected.append((rel_posix, entry))

    _walk(root)
    if not collected:
        return ""

    collected.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    for rel_posix, file_path in collected:
        content = file_path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(rel_posix.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(content)
        digest.update(b"\x00")
    return digest.hexdigest()[:12]


def _detect_local_git_sha(package_dir: Path) -> str:
    """Detect short git SHA (plus -dirty) when running directly from a local git checkout."""
    try:
        resolved_pkg = Path(package_dir).resolve()
    except OSError:
        return ""

    repo_root: Path | None = None
    candidate = resolved_pkg
    for _ in range(4):
        if (candidate / ".git").exists():
            repo_root = candidate
            break
        parent = candidate.parent
        if parent == candidate:
            break
        candidate = parent

    if repo_root is None:
        return ""

    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short=7", "HEAD"],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""

    if proc.returncode != 0:
        return ""
    sha = _sanitize_git_sha(proc.stdout)
    if not sha:
        return ""

    try:
        pkg_rel = resolved_pkg.relative_to(repo_root).as_posix()
        status_cmd = ["git", "-C", str(repo_root), "status", "--porcelain"]
        if pkg_rel and pkg_rel != ".":
            status_cmd.extend(["--", pkg_rel])
        status_proc = subprocess.run(
            status_cmd,
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
        if status_proc.returncode == 0 and status_proc.stdout.strip():
            if not sha.endswith("-dirty"):
                sha = f"{sha}-dirty"
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    return sha


def read_baked_build_info(package_dir: Path) -> dict[str, str]:
    """Read and sanitize baked _build_info.json from package_dir, failing open to {}."""
    info_path = Path(package_dir) / _BUILD_INFO_FILENAME
    try:
        if info_path.is_symlink():
            return {}
        st = info_path.lstat()
        if _is_reparse_point(st):
            return {}
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_BUILD_INFO_BYTES:
            return {}
        raw = json.loads(info_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}

    if not isinstance(raw, dict):
        return {}

    raw_ver = raw.get("version")
    clean_ver = ""
    if isinstance(raw_ver, str):
        ver_str = raw_ver.strip()
        if ver_str and len(ver_str) <= 32 and not any(ord(ch) < 32 or ord(ch) == 127 for ch in ver_str):
            clean_ver = ver_str

    return {
        "version": clean_ver,
        "git_sha": _sanitize_git_sha(raw.get("git_sha", "")),
        "src_sha": _sanitize_src_sha(raw.get("src_sha", "")),
        "built_at": _sanitize_built_at(raw.get("built_at", "")),
    }


def write_build_info(
    *,
    package_dir: Path | None = None,
    git_sha: str = "",
    built_at: str = "",
) -> BuildInfo:
    """Compute and atomically write _build_info.json (mode 0644) at build time."""
    pkg_dir = Path(package_dir) if package_dir is not None else _PACKAGE_DIR
    info_path = pkg_dir / _BUILD_INFO_FILENAME
    if info_path.is_symlink():
        raise OSError(f"Refusing to overwrite symlink: {info_path}")
    try:
        st_existing = info_path.lstat()
        if _is_reparse_point(st_existing):
            raise OSError(f"Refusing to overwrite reparse point: {info_path}")
    except FileNotFoundError:
        pass

    src_sha = compute_source_fingerprint(pkg_dir)
    clean_git = _sanitize_git_sha(git_sha)
    clean_built = _sanitize_built_at(built_at) or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    info = BuildInfo(
        version=__version__,
        git_sha=clean_git,
        src_sha=src_sha,
        built_at=clean_built,
    )
    payload = json.dumps(info.to_dict(), indent=2, sort_keys=True) + "\n"

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(pkg_dir),
            prefix="._build_info.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(payload)
            tmp_file.flush()
        if os.name == "posix":
            os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, info_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        if pkg_dir.resolve() == _PACKAGE_DIR.resolve():
            clear_build_info_cache()
    except OSError:
        clear_build_info_cache()
    return info


@lru_cache(maxsize=1)
def get_build_info() -> BuildInfo:
    """Return cached runtime BuildInfo combining live src_sha with baked or local git metadata."""
    baked = read_baked_build_info(_PACKAGE_DIR)
    try:
        src_sha = compute_source_fingerprint(_PACKAGE_DIR)
    except OSError:
        src_sha = ""
    if not src_sha:
        src_sha = baked.get("src_sha", "")

    git_sha = baked.get("git_sha", "") if baked else _detect_local_git_sha(_PACKAGE_DIR)
    built_at = baked.get("built_at", "")
    return BuildInfo(
        version=__version__,
        git_sha=git_sha,
        src_sha=src_sha,
        built_at=built_at,
    )


def clear_build_info_cache() -> None:
    """Clear the cached get_build_info() result (used after writing build info or in tests)."""
    get_build_info.cache_clear()


def format_build_info(info: BuildInfo | None = None) -> str:
    """Format BuildInfo as '<version> (git=..., src=..., built=...)' omitting empty fields."""
    eff = info if info is not None else get_build_info()
    parts: list[str] = []
    if eff.git_sha:
        parts.append(f"git={eff.git_sha}")
    if eff.src_sha:
        parts.append(f"src={eff.src_sha}")
    if eff.built_at:
        parts.append(f"built={eff.built_at}")
    if parts:
        return f"{eff.version} ({', '.join(parts)})"
    return eff.version


def format_version_banner(prog: str, info: BuildInfo | None = None) -> str:
    """Format '<prog> <version> (...)' banner for CLI --version and startup logs."""
    return f"{prog} {format_build_info(info)}"


class SingleLineVersionAction(argparse.Action):
    """Print an unwrapped single-line version banner and exit 0 regardless of terminal width."""

    def __init__(
        self,
        option_strings: Sequence[str],
        version: str = "",
        version_factory: Callable[[], str] | None = None,
        dest: str = argparse.SUPPRESS,
        default: str = argparse.SUPPRESS,
        help: str = "show program's version number and exit",
    ) -> None:
        super().__init__(
            option_strings=option_strings,
            dest=dest,
            default=default,
            nargs=0,
            help=help,
        )
        self.version = version
        self.version_factory = version_factory

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        del namespace, values, option_string
        resolved = self.version_factory() if self.version_factory is not None else self.version
        text = resolved or parser.prog
        print(text, file=sys.stdout, flush=True)
        parser.exit(0)


__all__ = [
    "BuildInfo",
    "SingleLineVersionAction",
    "clear_build_info_cache",
    "compute_source_fingerprint",
    "format_build_info",
    "format_version_banner",
    "get_build_info",
    "read_baked_build_info",
    "write_build_info",
]
