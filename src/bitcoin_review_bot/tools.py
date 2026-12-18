"""Strictly jailed, cross-platform read-only repository tools shared across AI providers."""

from __future__ import annotations

import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from bitcoin_review_bot.fs_utils import is_symlink_or_reparse, truncate_utf8

if os.name == "nt":
    import ctypes
    import ctypes.wintypes as _wintypes

MAX_TOOL_OUTPUT_BYTES = 16_000
MAX_READ_LINES = 300
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_GREP_PATTERN_LEN = 200
MAX_GREP_MATCHES_PER_FILE = 30
MAX_GREP_TOTAL_MATCHES = 120
MAX_LIST_DIR_ENTRIES = 200
GREP_TIMEOUT_SECONDS = 5.0

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "read_file",
        "description": (
            "Read a range of lines from a text file in the repository "
            "(max 300 lines per call). Use this to inspect headers, callers, "
            "mutex definitions, or surrounding code."
        ),
        "properties": {
            "path": {
                "type": "string",
                "description": "Repository-relative file path (e.g. 'src/validation.h').",
            },
            "start_line": {
                "type": "integer",
                "description": "1-based starting line number (default 1).",
            },
            "end_line": {
                "type": "integer",
                "description": "1-based inclusive ending line number (default start_line + 199).",
            },
        },
        "required": ["path"],
    },
    {
        "name": "grep_code",
        "description": (
            "Search repository text files using fixed-string or regex search "
            "to find callers, symbol definitions, or lock annotations."
        ),
        "properties": {
            "pattern": {
                "type": "string",
                "description": "Search pattern (fixed string by default, max 200 chars).",
            },
            "path": {
                "type": "string",
                "description": "Optional repository-relative subdirectory or file to restrict search (default '.').",
            },
            "regex": {
                "type": "boolean",
                "description": "If true, treat pattern as a regular expression; otherwise fixed string.",
            },
        },
        "required": ["pattern"],
    },
    {
        "name": "list_dir",
        "description": "List files and subdirectories inside a repository-relative directory.",
        "properties": {
            "path": {
                "type": "string",
                "description": "Repository-relative directory path (default '.').",
            },
        },
        "required": [],
    },
]


def truncate_bytes(text: str, limit: int = MAX_TOOL_OUTPUT_BYTES) -> str:
    """Truncate text so its UTF-8 encoding fits strictly within limit bytes."""
    return truncate_utf8(text, limit)


def _is_symlink_or_reparse(path: Path) -> bool:
    """Detect POSIX symlinks and Windows symlinks/junctions (reparse points)."""
    return is_symlink_or_reparse(path)


def resolve_repo_path(repo_root: Path, rel_path: str) -> Path:
    """Resolve a repository-relative path safely within repo_root without following symlinks."""
    if not isinstance(rel_path, str):
        raise ValueError("Path must be a non-empty string.")
    cleaned = rel_path.strip()
    if not cleaned:
        raise ValueError("Path must be a non-empty string.")
    if "\x00" in rel_path or cleaned.startswith("-"):
        raise ValueError("Invalid path.")
    if cleaned.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(cleaned) or Path(cleaned).is_absolute():
        raise ValueError("Absolute or drive-prefixed paths are not permitted.")
    if ":" in cleaned:
        raise ValueError("Colons / NTFS alternate data streams are not permitted.")

    root = Path(repo_root).resolve()
    current = root
    for part in re.split(r"[/\\]+", cleaned):
        if not part or part == ".":
            continue
        if part == "..":
            if current == root:
                raise ValueError("Path escapes repository root.")
            current = current.parent
            continue
        if part.lower() == ".git":
            raise ValueError("Access to .git is not permitted.")
        nxt = current / part
        if _is_symlink_or_reparse(nxt):
            raise ValueError("Symlinks are not permitted.")
        current = nxt

    if current.exists():
        resolved = current.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError("Path escapes repository root.")
        rel = resolved.relative_to(root)
        if any(p.lower() == ".git" for p in rel.parts):
            raise ValueError("Access to .git is not permitted.")
        return resolved

    if not current.is_relative_to(root):
        raise ValueError("Path escapes repository root.")
    return current


def tool_read_file(repo_root: Path, args: dict[str, Any]) -> str:
    """Read a line range from a text file inside repo_root."""
    root = Path(repo_root).resolve()
    target = resolve_repo_path(root, args.get("path", ""))
    if _is_symlink_or_reparse(target):
        raise ValueError("Symlinks are not permitted.")
    if target.is_dir():
        return f"Error: path is a directory, not a file: {args.get('path')}"
    if not target.is_file():
        return f"Error: file not found: {args.get('path')}"

    try:
        file_size = target.stat().st_size
    except OSError as exc:
        return f"Error stating file: {exc}"

    if file_size > MAX_FILE_BYTES:
        return (
            f"Error: file exceeds {MAX_FILE_BYTES // (1024 * 1024)} MB read limit "
            f"({file_size:,} bytes)."
        )

    raw_start = args.get("start_line")
    raw_end = args.get("end_line")
    if isinstance(raw_start, bool) or isinstance(raw_end, bool):
        raise TypeError("start_line and end_line must be integers, not booleans.")
    if (raw_start is not None and not isinstance(raw_start, int)) or (
        raw_end is not None and not isinstance(raw_end, int)
    ):
        return "Error: start_line/end_line must be integers."
    start = max(1, raw_start) if raw_start is not None else 1
    end = raw_end if raw_end is not None else (start + 199)
    if end < start:
        end = start
    if end - start + 1 > MAX_READ_LINES:
        end = start + MAX_READ_LINES - 1

    try:
        with target.open("rb") as fh:
            head_chunk = fh.read(8192)
            if b"\x00" in head_chunk:
                return "Error: binary file cannot be read."
            raw = head_chunk + fh.read()
    except OSError as exc:
        return f"Error reading file: {exc}"

    lines = raw.decode("utf-8", errors="replace").splitlines()
    total = len(lines)
    if start > total:
        return f"File has {total} lines; requested start_line {start} is past EOF."

    selected = [
        f"{idx}: {lines[idx - 1]}"
        for idx in range(start, min(end, total) + 1)
    ]
    rel_posix = target.relative_to(root).as_posix()
    header = f"# {rel_posix} (lines {start}-{min(end, total)} of {total})\n"
    return truncate_bytes(header + "\n".join(selected))


def _iter_grep_files(target: Path, *, deadline: float | None = None) -> list[Path]:
    if deadline is not None and time.monotonic() > deadline:
        raise TimeoutError("grep directory walk timed out.")
    if target.is_file():
        return [] if _is_symlink_or_reparse(target) else [target]
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("grep directory walk timed out.")
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() != ".git" and not _is_symlink_or_reparse(dp / d)
        )
        for fname in sorted(filenames):
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("grep directory walk timed out.")
            fpath = dp / fname
            if not _is_symlink_or_reparse(fpath):
                files.append(fpath)
    return files


_REGEX_GREP_SCRIPT = """
import json, re, sys
from pathlib import Path

req = json.loads(sys.stdin.read())
compiled = re.compile(req["pattern"])
max_bytes = int(req["max_file_bytes"])
max_per_file = int(req["max_per_file"])
max_total = int(req["max_total"])
matches = []
omitted = False

for rel_posix, abs_path in req["files"]:
    try:
        with Path(abs_path).open("rb") as fh:
            head = fh.read(8192)
            if b"\\x00" in head:
                continue
            raw = head + fh.read(max_bytes - len(head) + 1)
    except OSError:
        continue
    if len(raw) > max_bytes:
        continue
    file_matches = 0
    for line_no, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
        if compiled.search(line) is None:
            continue
        if len(matches) >= max_total:
            omitted = True
            break
        matches.append(f"{rel_posix}:{line_no}:{line}")
        file_matches += 1
        if file_matches >= max_per_file:
            break
    if omitted:
        break

sys.stdout.write(json.dumps({"matches": matches, "omitted": omitted}, ensure_ascii=True))
""".strip()

_SAFE_GREP_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
)


def _reject_nonfinite(constant: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not permitted: {constant}")


def _terminate_grep_proc(proc: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    try:
        proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except (OSError, ValueError):
                    pass


def _run_regex_grep_subprocess(
    pattern: str,
    candidates: list[tuple[str, str]],
    deadline: float,
) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "Error: grep timed out."

    child_env = {k: os.environ[k] for k in _SAFE_GREP_ENV_KEYS if k in os.environ}
    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    payload = json.dumps(
        {
            "pattern": pattern,
            "files": candidates,
            "max_file_bytes": MAX_FILE_BYTES,
            "max_per_file": MAX_GREP_MATCHES_PER_FILE,
            "max_total": MAX_GREP_TOTAL_MATCHES,
        },
        ensure_ascii=True,
    )

    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _REGEX_GREP_SCRIPT],
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            **popen_kwargs,
        )
    except OSError as exc:
        return f"Error running regex grep: {exc}"

    try:
        stdout_text, stderr_text = proc.communicate(
            input=payload,
            timeout=max(0.1, remaining),
        )
    except subprocess.TimeoutExpired:
        _terminate_grep_proc(proc)
        return "Error: grep timed out."

    if proc.returncode != 0:
        detail = truncate_bytes(stderr_text.strip(), 1024) or f"exit code {proc.returncode}"
        return f"Error running regex grep: {detail}"

    try:
        data = json.loads(stdout_text)
    except json.JSONDecodeError:
        return "Error running regex grep: invalid output."

    matches = data.get("matches") if isinstance(data, dict) else None
    omitted = bool(data.get("omitted")) if isinstance(data, dict) else False
    if not isinstance(matches, list) or not matches:
        return "No matches found."
    out_lines = [str(m) for m in matches]
    if omitted:
        out_lines.append("... [more matches omitted]")
    return truncate_bytes("\n".join(out_lines))


def tool_grep_code(repo_root: Path, args: dict[str, Any]) -> str:
    """Search repository text files using pure-Python fixed-string or regex matching."""
    pattern = args.get("pattern", "")
    if not isinstance(pattern, str) or not pattern or "\x00" in pattern:
        return "Error: pattern must be a non-empty string."
    if len(pattern) > MAX_GREP_PATTERN_LEN:
        return f"Error: pattern exceeds {MAX_GREP_PATTERN_LEN} characters."

    raw_regex = args.get("regex")
    if raw_regex is not None and not isinstance(raw_regex, bool):
        return "Error: regex must be a boolean."
    use_regex = bool(raw_regex)

    if use_regex:
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"Error: invalid regex pattern: {exc}"

    root = Path(repo_root).resolve()
    rel_path = args.get("path") or "."
    target = resolve_repo_path(root, rel_path)
    if not target.exists():
        return f"Error: path not found: {rel_path}"

    deadline = time.monotonic() + GREP_TIMEOUT_SECONDS
    matches: list[str] = []
    omitted = False
    regex_candidates: list[tuple[str, str]] = []

    try:
        walk_files = _iter_grep_files(target, deadline=deadline)
    except TimeoutError:
        return "Error: grep timed out."

    for fpath in walk_files:
        if time.monotonic() > deadline:
            return "Error: grep timed out."
        try:
            st = fpath.stat()
        except OSError:
            continue
        if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
            continue
        try:
            with fpath.open("rb") as fh:
                head_chunk = fh.read(8192)
                if b"\x00" in head_chunk:
                    continue
                if not use_regex:
                    raw = head_chunk + fh.read()
        except OSError:
            continue

        rel_posix = fpath.relative_to(root).as_posix()
        if use_regex:
            regex_candidates.append((rel_posix, str(fpath)))
            continue

        file_matches = 0
        for line_no, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
            if time.monotonic() > deadline:
                return "Error: grep timed out."
            if pattern not in line:
                continue
            if len(matches) >= MAX_GREP_TOTAL_MATCHES:
                omitted = True
                break
            matches.append(f"{rel_posix}:{line_no}:{line}")
            file_matches += 1
            if file_matches >= MAX_GREP_MATCHES_PER_FILE:
                break
        if omitted:
            break

    if use_regex:
        if not regex_candidates:
            return "No matches found."
        return _run_regex_grep_subprocess(pattern, regex_candidates, deadline)

    if not matches:
        return "No matches found."
    if omitted:
        matches.append("... [more matches omitted]")
    return truncate_bytes("\n".join(matches))


def tool_list_dir(repo_root: Path, args: dict[str, Any]) -> str:
    """List directory entries inside repo_root, excluding .git and symlinks."""
    root = Path(repo_root).resolve()
    rel_path = args.get("path") or "."
    target = resolve_repo_path(root, rel_path)
    if not target.is_dir():
        return f"Error: directory not found: {rel_path}"

    try:
        children = sorted(target.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        return f"Error listing directory: {exc}"

    entries: list[str] = []
    for item in children:
        if item.name.lower() == ".git" or _is_symlink_or_reparse(item):
            continue
        if len(entries) >= MAX_LIST_DIR_ENTRIES:
            entries.append(f"... [truncated at {MAX_LIST_DIR_ENTRIES} entries]")
            break
        suffix = "/" if item.is_dir() else ""
        entries.append(f"{item.name}{suffix}")

    return "\n".join(entries) if entries else "(empty directory)"


def execute_tool(repo_root: Path, name: str, raw_args: Any) -> str:
    """Dispatch a read-only tool call with validated JSON arguments."""
    if isinstance(raw_args, dict):
        parsed = raw_args
    elif isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args, parse_constant=_reject_nonfinite) if raw_args.strip() else {}
        except (json.JSONDecodeError, ValueError) as exc:
            return f"Error: invalid tool JSON arguments: {exc}"
    elif raw_args is None:
        parsed = {}
    else:
        return "Error: tool arguments must be a JSON object."

    if not isinstance(parsed, dict):
        return "Error: tool arguments must be a JSON object."

    try:
        if name == "read_file":
            return tool_read_file(repo_root, parsed)
        if name == "grep_code":
            return tool_grep_code(repo_root, parsed)
        if name == "list_dir":
            return tool_list_dir(repo_root, parsed)
        return f"Error: unknown tool '{name}'."
    except (ValueError, TypeError, OverflowError) as exc:
        return f"Error: {exc}"
