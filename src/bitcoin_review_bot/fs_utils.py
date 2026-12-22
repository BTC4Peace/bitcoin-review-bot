"""Shared filesystem, atomic JSON/text persistence, UTF-8 truncation, and Markdown <details> utilities."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

_BLOCKQUOTE_FENCE_RE = re.compile(r"^([ \t]*(?:>[ \t]?)*)[ \t]*(`{3,}|~{3,})")
_DETAILS_TAG_RE = re.compile(r"<(/?)details(?=[ \t\r\n/>])[^>]*>", re.IGNORECASE)


def is_symlink_or_reparse(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows symlink/junction (reparse point)."""
    try:
        if path.is_symlink():
            return True
        st = path.lstat()
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag):
            return True
    except OSError:
        return False
    return False


def match_parent_owner_if_root(fd: int, parent: Path) -> None:
    """When running as POSIX root, inherit a non-root parent directory's UID/GID on `fd`.

    Prevents ad-hoc `docker exec` commands run without `-u bot` from leaving
    root-owned `0600` queue or lock files inside a non-root daemon's `/data/work`.
    """
    if os.name != "posix":
        return
    geteuid = getattr(os, "geteuid", None)
    fchown = getattr(os, "fchown", None)
    if geteuid is None or fchown is None or geteuid() != 0:
        return
    if is_symlink_or_reparse(parent):
        return
    try:
        parent_st = parent.lstat()
        if parent_st.st_uid != 0:
            fchown(fd, parent_st.st_uid, parent_st.st_gid)
    except OSError:
        pass


def atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text to `path` with fsync, restrictive POSIX mode, and symlink rejection."""
    target = Path(path)
    if is_symlink_or_reparse(target):
        raise ValueError(f"Refusing to write through symlink: {target}")
    parent = target.parent
    if is_symlink_or_reparse(parent):
        raise ValueError(f"Refusing to write into symlink directory: {parent}")
    parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
            match_parent_owner_if_root(fd, parent)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if is_symlink_or_reparse(target):
            raise ValueError(f"Refusing to replace symlink: {target}")
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(
    path: Path,
    data: Any,
    *,
    mode: int = 0o600,
    indent: int = 2,
    sort_keys: bool = False,
    ensure_ascii: bool = False,
) -> None:
    """Atomically serialize JSON to `path` with fsync, 0o600 permissions on POSIX, and symlink rejection."""
    payload = json.dumps(data, indent=indent, sort_keys=sort_keys, ensure_ascii=ensure_ascii) + "\n"
    atomic_write_text(path, payload, mode=mode)


def truncate_utf8(
    text: str,
    max_bytes: int,
    suffix: str = "\n... [truncated]",
) -> str:
    """Truncate text to at most `max_bytes` UTF-8 bytes without splitting multibyte codepoints."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = len(suffix.encode("utf-8"))
    if max_bytes <= suffix_bytes:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    head = encoded[: max_bytes - suffix_bytes].decode("utf-8", errors="ignore").rstrip()
    if not head:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    return head + suffix


def truncate_utf8_tail(
    text: str,
    max_bytes: int,
    prefix: str = "[truncated]...\n",
) -> str:
    """Keep the last <= `max_bytes` UTF-8 bytes of `text` without splitting multibyte codepoints."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    prefix_bytes = len(prefix.encode("utf-8"))
    if max_bytes <= prefix_bytes:
        tail = encoded[-max_bytes:]
        start = 0
        while start < len(tail) and (tail[start] & 0xC0) == 0x80:
            start += 1
        return tail[start:].decode("utf-8", errors="replace")
    budget = max_bytes - prefix_bytes
    tail = encoded[-budget:]
    start = 0
    while start < len(tail) and (tail[start] & 0xC0) == 0x80:
        start += 1
    body = tail[start:].decode("utf-8", errors="replace").lstrip()
    if not body:
        tail_full = encoded[-max_bytes:]
        start_full = 0
        while start_full < len(tail_full) and (tail_full[start_full] & 0xC0) == 0x80:
            start_full += 1
        return tail_full[start_full:].decode("utf-8", errors="replace")
    return prefix + body


def _find_closing_backticks(line: str, start: int, tick_len: int) -> int:
    """Return index immediately after the next exact-length backtick run, or -1 if unclosed."""
    i = start
    n = len(line)
    while i < n:
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            if j - i == tick_len:
                return j
            i = j
        else:
            i += 1
    return -1


def strip_code_fences(text: str) -> str:
    """Remove fenced code blocks (respecting blockquote prefixes), leaving prose intact."""
    if not text:
        return ""
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_quote_depth = 0

    for line in text.splitlines(keepends=True):
        if in_fence:
            if fence_quote_depth > 0:
                leading_quotes = re.match(r"^[ \t]*(?:>[ \t]?)*", line)
                cur_depth = leading_quotes.group(0).count(">") if leading_quotes else 0
                if cur_depth < fence_quote_depth:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_depth = 0
            if in_fence:
                m_close = _BLOCKQUOTE_FENCE_RE.match(line)
                if (
                    m_close
                    and m_close.group(1).count(">") == fence_quote_depth
                    and m_close.group(2)[0] == fence_char
                    and len(m_close.group(2)) >= fence_len
                    and line[m_close.end() :].strip() == ""
                ):
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_depth = 0
                continue

        m_open = _BLOCKQUOTE_FENCE_RE.match(line)
        if m_open:
            marker = m_open.group(2)
            trailing = line[m_open.end() :]
            if not (marker[0] == "`" and "`" in trailing):
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fence_quote_depth = m_open.group(1).count(">")
                continue

        out_lines.append(line)

    return "".join(out_lines)


def strip_details_blocks(text: str) -> str:
    """Remove matched <details>...</details> blocks outside fenced code blocks and inline code spans.

    Never drops trailing content to EOF on an unmatched opening <details> tag.
    """
    if not text:
        return ""

    open_stack: list[int] = []
    removals: list[tuple[int, int]] = []

    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_quote_depth = 0
    offset = 0

    for line in text.splitlines(keepends=True):
        line_len = len(line)
        if in_fence:
            if fence_quote_depth > 0:
                leading_quotes = re.match(r"^[ \t]*(?:>[ \t]?)*", line)
                cur_depth = leading_quotes.group(0).count(">") if leading_quotes else 0
                if cur_depth < fence_quote_depth:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_depth = 0
            if in_fence:
                m_close = _BLOCKQUOTE_FENCE_RE.match(line)
                if (
                    m_close
                    and m_close.group(1).count(">") == fence_quote_depth
                    and m_close.group(2)[0] == fence_char
                    and len(m_close.group(2)) >= fence_len
                    and line[m_close.end() :].strip() == ""
                ):
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_depth = 0
                offset += line_len
                continue

        m_open = _BLOCKQUOTE_FENCE_RE.match(line)
        if m_open:
            marker = m_open.group(2)
            trailing = line[m_open.end() :]
            if not (marker[0] == "`" and "`" in trailing):
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fence_quote_depth = m_open.group(1).count(">")
                offset += line_len
                continue

        # Scan non-fenced line skipping inline code spans.
        i = 0
        n = line_len
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                close_end = _find_closing_backticks(line, j, j - i)
                i = close_end if close_end != -1 else j
                continue
            if ch == "<":
                tag_match = _DETAILS_TAG_RE.match(line, i)
                if tag_match is not None:
                    raw_tag = tag_match.group(0)
                    is_close = bool(tag_match.group(1))
                    abs_start = offset + tag_match.start()
                    abs_end = offset + tag_match.end()
                    if not is_close:
                        if not raw_tag.rstrip().endswith("/>"):
                            open_stack.append(abs_start)
                    elif open_stack:
                        start_pos = open_stack.pop()
                        removals.append((start_pos, abs_end))
                    i = tag_match.end()
                    continue
            i += 1

        offset += line_len

    if not removals:
        return text

    # Merge overlapping/nested matched intervals.
    removals.sort(key=lambda span: (span[0], span[1]))
    merged: list[tuple[int, int]] = []
    for start, end in removals:
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        cursor = max(cursor, end)
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def balance_markdown_closures(markdown: str) -> str:
    """Escape unmatched </details> tags and close unclosed code fences/<details> outside code."""
    if not markdown:
        return ""

    out_lines: list[str] = []
    depth = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_quote_prefix = ""
    fence_quote_depth = 0

    for line in markdown.splitlines(keepends=True):
        if in_fence:
            if fence_quote_depth > 0:
                leading_quotes = re.match(r"^[ \t]*(?:>[ \t]?)*", line)
                cur_depth = leading_quotes.group(0).count(">") if leading_quotes else 0
                if cur_depth < fence_quote_depth:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_prefix = ""
                    fence_quote_depth = 0
            if in_fence:
                m_close = _BLOCKQUOTE_FENCE_RE.match(line)
                if (
                    m_close
                    and m_close.group(1).count(">") == fence_quote_depth
                    and m_close.group(2)[0] == fence_char
                    and len(m_close.group(2)) >= fence_len
                    and line[m_close.end() :].strip() == ""
                ):
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                    fence_quote_prefix = ""
                    fence_quote_depth = 0
                out_lines.append(line)
                continue

        m_open = _BLOCKQUOTE_FENCE_RE.match(line)
        if m_open:
            marker = m_open.group(2)
            trailing = line[m_open.end() :]
            if not (marker[0] == "`" and "`" in trailing):
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fence_quote_prefix = m_open.group(1)
                fence_quote_depth = fence_quote_prefix.count(">")
                out_lines.append(line)
                continue

        # Rewrite unmatched </details> outside inline code spans on this line.
        parts: list[str] = []
        i = 0
        n = len(line)
        chunk_start = 0
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                close_end = _find_closing_backticks(line, j, j - i)
                i = close_end if close_end != -1 else j
                continue
            if ch == "<":
                m_tag = _DETAILS_TAG_RE.match(line, i)
                if m_tag is not None:
                    raw_tag = m_tag.group(0)
                    is_close = bool(m_tag.group(1))
                    if is_close:
                        if depth > 0:
                            depth -= 1
                        else:
                            parts.append(line[chunk_start : m_tag.start()])
                            parts.append("&lt;/details>")
                            chunk_start = m_tag.end()
                    elif not raw_tag.rstrip().endswith("/>"):
                        depth += 1
                    i = m_tag.end()
                    continue
            i += 1
        parts.append(line[chunk_start:])
        out_lines.append("".join(parts))

    result = "".join(out_lines)
    if in_fence:
        if result and not result.endswith("\n"):
            result += "\n"
        result += f"{fence_quote_prefix}{fence_char * fence_len}"
    if depth > 0:
        if result and not result.endswith("\n"):
            result += "\n"
        result += "\n".join("</details>" for _ in range(depth))
    return result


__all__ = [
    "atomic_write_json",
    "atomic_write_text",
    "balance_markdown_closures",
    "is_symlink_or_reparse",
    "strip_code_fences",
    "strip_details_blocks",
    "truncate_utf8",
    "truncate_utf8_tail",
]
