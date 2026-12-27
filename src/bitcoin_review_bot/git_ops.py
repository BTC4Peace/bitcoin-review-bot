"""Isolated git execution, detached clone synchronization, diff strategy, and XML boundary escaping."""

from __future__ import annotations

import html
import os
import re
import subprocess
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from bitcoin_review_bot.backends.base import STRIPPED_SECRET_ENV_KEYS
from bitcoin_review_bot.fs_utils import strip_details_blocks, truncate_utf8
from bitcoin_review_bot.models import DiffPayload

_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_REVIEWED_PR_REF_PREFIX = "refs/audit-reviewed/"
_REVIEWED_PR_REF_RE = re.compile(r"^refs/audit-reviewed/pr-(\d+)(?:-base)?$")
_ESCAPE_TAGS_RE = re.compile(
    r"<\s*(/?\s*(?:commit_metadata|diff_stat|diff|audit_a|audit_b|subsystem_checklists|checklist_audit|test_audit|judge_pass1|challenger_audit|repro_verification|target_finding|previous_repro_spec|already_tested_findings|staged_context_files|static_analysis|historical_bugs|ci_status|conflict_resolution|overlapping_open_prs|dynamic_verification|mutation_testing|fuzz_coverage|compile_error|upstream_commit|upstream_patch|conflict_hunks|hunk|posted_review|post_review_hygiene|worker_logs|bot_stats|previous_review_delta|draft_review|citation_mismatches)\b)",
    re.IGNORECASE,
)
_UNIFIED_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
MAX_PR_BODY_BYTES = 16_000
MAX_W_FILE_CONTEXT_BYTES = 12_000
MAX_W_FILE_CONTEXT_LINES = 250
LARGE_CONTEXT_FALLBACK_LINES = 15
_DIFF_SECTION_SPLIT_RE = re.compile(r"(?m)(?=^diff --git )")
_EXCESS_NEWLINES_RE = re.compile(r"\n{3,}")
_PR_BODY_TRUNCATED_SUFFIX = "\n... [PR description truncated]"
_STRIPPED_GIT_ENV_KEYS = (
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_LITERAL_PATHSPECS",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
)
_GIT_OPTS_WITH_VALUE = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--exec-path",
        "--attr-source",
    }
)
_GIT_DIFF_SUBCOMMANDS = frozenset(
    {"diff", "show", "log", "diff-tree", "diff-index", "diff-files"}
)
_ALLOWED_CLONE_SCHEMES = frozenset({"http", "https", "file", "ssh", "git"})
_DOS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_REMOTE_HELPER_PREFIX_RE = re.compile(r"^[^/\\]*::")


def isolated_git_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a clean git environment isolated from global/system/env git config and ambient secrets.

    Preserves SSL_CERT_FILE, SSL_CERT_DIR, GIT_SSL_CAINFO, and GIT_CONFIG_COUNT
    (while run_git's CLI flags still override GIT_CONFIG_COUNT with highest precedence).
    """
    env = dict(os.environ if base_env is None else base_env)
    for key in _STRIPPED_GIT_ENV_KEYS:
        env.pop(key, None)
    for key in STRIPPED_SECRET_ENV_KEYS:
        env.pop(key, None)
    for key in list(env.keys()):
        upper = key.upper()
        if upper.startswith("GIT_TRACE") or upper == "GIT_CURL_VERBOSE":
            env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _inject_diff_safety_flags(args: Sequence[str]) -> list[str]:
    """Inject --no-ext-diff and --no-textconv after diff-capable git subcommands."""
    out = list(args)
    idx = 0
    while idx < len(out):
        arg = out[idx]
        if arg == "--":
            return out
        if arg in _GIT_OPTS_WITH_VALUE:
            idx += 2
            continue
        if arg.startswith("-"):
            idx += 1
            continue
        if arg in _GIT_DIFF_SUBCOMMANDS:
            try:
                end_opts = out.index("--", idx + 1)
            except ValueError:
                end_opts = len(out)
            existing_opts = out[idx + 1 : end_opts]
            to_insert = [
                flag
                for flag in ("--no-ext-diff", "--no-textconv")
                if flag not in existing_opts
            ]
            if to_insert:
                out[idx + 1 : idx + 1] = to_insert
        return out
    return out


_inject_no_ext_diff = _inject_diff_safety_flags


def run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_s: float = 120.0,
    env: Mapping[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute git with fsmonitor, hooks, external diff, and textconv disabled inside an isolated environment."""
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "protocol.ext.allow=never",
        *_inject_diff_safety_flags(args),
    ]
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=isolated_git_env(env),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=check,
    )


def _validate_sha(sha: str, label: str = "sha") -> str:
    if not isinstance(sha, str) or not _GIT_SHA_RE.fullmatch(sha):
        raise ValueError(f"Invalid git {label}: {sha!r}")
    return sha


def _validate_pr_number(pr_number: int) -> int:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"Invalid pr_number: {pr_number!r}")
    return pr_number


def _validate_repo_url(repo_url: str) -> str:
    if not isinstance(repo_url, str):
        raise ValueError("repo_url must be a string.")
    cleaned = repo_url.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise ValueError(f"Invalid repository URL/path: {repo_url!r}")
    lowered = cleaned.lower()
    if _REMOTE_HELPER_PREFIX_RE.match(cleaned) or lowered.startswith(("ext:", "fd:")):
        raise ValueError(f"Repository URL must not use git remote-helper transport: {repo_url!r}")
    if "://" in cleaned:
        if any(ch.isspace() for ch in cleaned):
            raise ValueError(f"Repository URL must not contain whitespace: {repo_url!r}")
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in _ALLOWED_CLONE_SCHEMES:
            raise ValueError(f"Unsupported repository URL scheme {parsed.scheme!r}: {repo_url!r}")
        if scheme != "file":
            if (
                not parsed.netloc
                or not parsed.hostname
                or parsed.netloc.startswith("-")
                or parsed.hostname.startswith("-")
            ):
                raise ValueError(f"Repository URL must include a valid host: {repo_url!r}")
    elif not _DOS_DRIVE_RE.match(cleaned):
        first_sep = min(
            (idx for idx in (cleaned.find("/"), cleaned.find("\\")) if idx != -1),
            default=len(cleaned),
        )
        colon_idx = cleaned.find(":")
        if colon_idx != -1 and colon_idx < first_sep:
            if any(ch.isspace() for ch in cleaned):
                raise ValueError(f"Repository URL must not contain whitespace: {repo_url!r}")
            target = cleaned[:colon_idx]
            path_part = cleaned[colon_idx + 1 :]
            if not target or not path_part:
                raise ValueError(f"Invalid SCP-style repository URL: {repo_url!r}")
            if "@" in target:
                user, host = target.rsplit("@", 1)
                if not user or user.startswith("-") or not host or host.startswith("-"):
                    raise ValueError(f"Invalid SCP-style repository URL: {repo_url!r}")
            elif target.startswith("-"):
                raise ValueError(f"Invalid SCP-style repository URL: {repo_url!r}")
    return cleaned


def _truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool, int]:
    if max_bytes < 0:
        raise ValueError(f"max_bytes must be >= 0 (got {max_bytes}).")
    encoded = text.encode("utf-8", errors="replace")
    orig_bytes = len(encoded)
    if orig_bytes <= max_bytes:
        return text, False, orig_bytes
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True, orig_bytes


def ensure_detached_clone(
    repo_url: str,
    clone_dir: Path,
    base_sha: str,
    merge_sha: str,
) -> Path:
    """Ensure clone_dir exists, has both base_sha and merge_sha, and is cleanly checked out at merge_sha."""
    validated_url = _validate_repo_url(repo_url)
    validated_base = _validate_sha(base_sha, "base_sha")
    validated_merge = _validate_sha(merge_sha, "merge_sha")
    target_dir = Path(clone_dir)

    if (target_dir / ".git").exists():
        current_url = run_git(
            ["remote", "get-url", "origin"],
            cwd=target_dir,
            check=False,
        )
        if current_url.returncode != 0:
            run_git(["remote", "add", "origin", "--", validated_url], cwd=target_dir)
        elif current_url.stdout.strip() != validated_url:
            run_git(["remote", "set-url", "origin", "--", validated_url], cwd=target_dir)
        run_git(["fetch", "--prune", "origin"], cwd=target_dir, timeout_s=600.0)
    else:
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        run_git(
            ["clone", "--no-checkout", "--", validated_url, str(target_dir)],
            cwd=target_dir.parent,
            timeout_s=600.0,
        )

    for sha in (validated_base, validated_merge):
        probe = run_git(
            ["cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=target_dir,
            check=False,
        )
        if probe.returncode != 0:
            run_git(["fetch", "origin", sha], cwd=target_dir, timeout_s=600.0)
            run_git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=target_dir, check=True)

    run_git(["checkout", "--detach", "--force", validated_merge], cwd=target_dir)
    run_git(["clean", "-fdx"], cwd=target_dir)
    return target_dir


def _strip_html_comments_linear(text: str) -> str:
    """Strip HTML comments (including unclosed <!-- to EOF) in strictly O(n) time."""
    if "<!--" not in text:
        return text
    out: list[str] = []
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        end = text.find("-->", start + 4)
        if end < 0:
            break
        pos = end + 3
    return "".join(out)


def sanitize_pr_body(pr_body: str, *, max_bytes: int = MAX_PR_BODY_BYTES) -> str:
    """Strip hidden HTML comments and safely cap a GitHub PR description to max_bytes UTF-8 bytes."""
    if max_bytes < 0:
        raise ValueError(f"max_bytes must be >= 0 (got {max_bytes}).")
    if not pr_body or max_bytes == 0:
        return ""
    text = pr_body.replace("\r\n", "\n").replace("\r", "\n")
    text = _strip_html_comments_linear(text)
    text = _EXCESS_NEWLINES_RE.sub("\n\n", text).strip()
    if not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = len(_PR_BODY_TRUNCATED_SUFFIX.encode("utf-8"))
    if max_bytes <= suffix_bytes:
        truncated_text, _, _ = _truncate_utf8_bytes(text, max_bytes)
        return truncated_text
    head_text, _, _ = _truncate_utf8_bytes(text, max_bytes - suffix_bytes)
    return head_text.rstrip() + _PR_BODY_TRUNCATED_SUFFIX


def _cap_large_function_context_sections(
    repo_dir: Path,
    rev_range: str,
    diff_w: str,
    changed_files: Sequence[str],
    *,
    max_w_file_bytes: int = MAX_W_FILE_CONTEXT_BYTES,
    max_w_file_lines: int = MAX_W_FILE_CONTEXT_LINES,
    fallback_context_lines: int = LARGE_CONTEXT_FALLBACK_LINES,
) -> tuple[str, list[str]]:
    """Downgrade individual files with oversized unchanged -W function context to -U<N>.

    Preserves full -W function context for normal functions and genuinely large diffs,
    while preventing a small edit inside a giant function (e.g. AppInitMain()) from
    repeating ~1,000 lines of unrelated context across every review stage and tool round.
    """
    if not diff_w or not changed_files or max_w_file_bytes <= 0 or max_w_file_lines <= 0:
        return diff_w, []

    header_to_path = {f"diff --git a/{p} b/{p}": p for p in changed_files}
    sections = _DIFF_SECTION_SPLIT_RE.split(diff_w)
    out_sections: list[str] = []
    demoted_files: list[str] = []

    for section in sections:
        if not section:
            continue
        first_nl = section.find("\n")
        first_line = (section[:first_nl] if first_nl != -1 else section).rstrip("\r")
        rel_path = header_to_path.get(first_line)
        if rel_path is None:
            out_sections.append(section)
            continue

        section_bytes = len(section.encode("utf-8", errors="replace"))
        context_lines = 0
        changed_lines = 0
        in_hunk = False
        for ln in section.splitlines():
            if ln.startswith("@@ "):
                in_hunk = True
                continue
            if not in_hunk:
                continue
            if ln.startswith(" "):
                context_lines += 1
            elif ln.startswith(("+", "-")):
                changed_lines += 1

        oversized = section_bytes > max_w_file_bytes or context_lines > max_w_file_lines
        context_dominated = (
            context_lines > 2 * max(1, fallback_context_lines)
            and context_lines > 3 * max(1, changed_lines)
        )
        if not (oversized and context_dominated):
            out_sections.append(section)
            continue

        u_proc = run_git(
            [
                "-c",
                "core.quotePath=false",
                "diff",
                f"-U{max(1, fallback_context_lines)}",
                rev_range,
                "--",
                rel_path,
            ],
            cwd=repo_dir,
            check=False,
        )
        u_text = u_proc.stdout if u_proc.returncode == 0 else ""
        if u_text:
            if section.endswith("\n") and not u_text.endswith("\n"):
                u_text += "\n"
            if len(u_text.encode("utf-8", errors="replace")) < section_bytes:
                out_sections.append(u_text)
                demoted_files.append(rel_path)
                continue

        out_sections.append(section)

    return "".join(out_sections), demoted_files


def build_diff_context(
    clone_dir: Path,
    base_sha: str,
    merge_sha: str,
    *,
    max_diff_bytes: int = 200_000,
    exclude_paths: Sequence[str] = (":!src/qt/locale/*.ts",),
    pr_title: str = "",
    pr_body: str = "",
    max_pr_body_bytes: int = MAX_PR_BODY_BYTES,
    max_w_file_bytes: int = MAX_W_FILE_CONTEXT_BYTES,
    max_w_file_lines: int = MAX_W_FILE_CONTEXT_LINES,
    large_context_fallback_lines: int = LARGE_CONTEXT_FALLBACK_LINES,
) -> DiffPayload:
    """Extract commit metadata and -W (with per-file -U15 cap) -> -U3 diff context for base_sha..merge_sha."""
    validated_base = _validate_sha(base_sha, "base_sha")
    validated_merge = _validate_sha(merge_sha, "merge_sha")
    if max_diff_bytes < 0:
        raise ValueError(f"max_diff_bytes must be >= 0 (got {max_diff_bytes}).")
    repo_dir = Path(clone_dir)
    rev_range = f"{validated_base}..{validated_merge}"

    title = run_git(["log", "-1", "--format=%s", validated_merge], cwd=repo_dir).stdout.rstrip("\r\n")
    body = run_git(["log", "-1", "--format=%b", validated_merge], cwd=repo_dir).stdout.rstrip("\r\n")
    commit_subjects: list[str] = []
    log_range = run_git(
        ["log", "--reverse", "--format=%h %s", "-n", "26", rev_range],
        cwd=repo_dir,
        check=False,
    )
    if log_range.returncode == 0 and log_range.stdout.strip():
        raw_subjects = [ln.strip() for ln in log_range.stdout.splitlines() if ln.strip()]
        if len(raw_subjects) > 1:
            if len(raw_subjects) > 25:
                commit_subjects = [*raw_subjects[:25], "... (+more commits)"]
            else:
                commit_subjects = raw_subjects

    pathspecs = [".", *exclude_paths]
    name_only = run_git(
        ["-c", "core.quotePath=false", "diff", "--name-only", rev_range, "--", *pathspecs],
        cwd=repo_dir,
    ).stdout
    changed_files = tuple(line for line in name_only.splitlines() if line)

    diff_stat = run_git(
        ["-c", "core.quotePath=false", "diff", "--stat", rev_range, "--", *pathspecs],
        cwd=repo_dir,
    ).stdout.rstrip("\r\n")

    diff_w = run_git(
        ["-c", "core.quotePath=false", "diff", "-W", rev_range, "--", *pathspecs],
        cwd=repo_dir,
    ).stdout
    diff_w, demoted_files = _cap_large_function_context_sections(
        repo_dir,
        rev_range,
        diff_w,
        changed_files,
        max_w_file_bytes=max_w_file_bytes,
        max_w_file_lines=max_w_file_lines,
        fallback_context_lines=large_context_fallback_lines,
    )
    diff_w_bytes = len(diff_w.encode("utf-8", errors="replace"))
    if diff_w_bytes <= max_diff_bytes:
        diff_text = diff_w
        if demoted_files:
            shown = ", ".join(demoted_files[:5])
            extra = f" (+{len(demoted_files) - 5} more)" if len(demoted_files) > 5 else ""
            diff_mode = (
                f"full function context (-W) with -U{max(1, large_context_fallback_lines)} "
                f"for oversized function context ({shown}{extra}), complete"
            )
        else:
            diff_mode = "full function context (-W), complete"
        truncated = False
        original_diff_bytes = diff_w_bytes
    else:
        diff_u3 = run_git(
            ["-c", "core.quotePath=false", "diff", "-U3", rev_range, "--", *pathspecs],
            cwd=repo_dir,
        ).stdout
        diff_u3_bytes = len(diff_u3.encode("utf-8", errors="replace"))
        if diff_u3_bytes <= max_diff_bytes:
            diff_text = diff_u3
            diff_mode = "compact unified diff (-U3), complete"
            truncated = False
            original_diff_bytes = diff_u3_bytes
        else:
            diff_text, truncated, original_diff_bytes = _truncate_utf8_bytes(diff_u3, max_diff_bytes)
            diff_mode = (
                f"compact unified diff (-U3), TRUNCATED from {original_diff_bytes} to {max_diff_bytes} bytes"
            )

    return DiffPayload(
        base_sha=validated_base,
        merge_sha=validated_merge,
        title=title,
        body=body,
        diff_stat=diff_stat,
        diff=diff_text,
        diff_mode=diff_mode,
        changed_files=changed_files,
        truncated=truncated,
        original_diff_bytes=original_diff_bytes,
        pr_title=(pr_title or "").strip(),
        pr_body=sanitize_pr_body(pr_body, max_bytes=max_pr_body_bytes),
        commit_subjects=tuple(commit_subjects),
    )


def escape_tags(text: str) -> str:
    """Escape XML boundary tags in untrusted commit metadata, diffs, and draft audits."""
    return _ESCAPE_TAGS_RE.sub(r"&lt;\1", text)


def annotate_diff_with_line_numbers(diff_text: str) -> str:
    """Prefix unified diff hunk lines with exact 1-based HEAD line numbers.

    Context (' ') and added ('+') lines inside standard `@@ -a,b +c,d @@` hunks are
    prefixed with `<new_line>: ` (matching `read_file`), while removed ('-') lines are
    prefixed with `  -: ` so models cannot confuse deleted base line numbers with HEAD
    line numbers. Non-hunk headers and raw snippets without hunk headers pass through
    unchanged.
    """
    if not diff_text or "@@ -" not in diff_text:
        return diff_text

    out_lines: list[str] = []
    in_hunk = False
    old_rem = 0
    new_rem = 0
    new_line = 0

    for raw_line in diff_text.splitlines(keepends=True):
        line_no_nl = raw_line.rstrip("\r\n")
        eol = raw_line[len(line_no_nl) :]

        if not in_hunk:
            m_hunk = _UNIFIED_HUNK_HEADER_RE.match(line_no_nl)
            if m_hunk is not None:
                old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
                new_line = int(m_hunk.group(3))
                new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
                in_hunk = old_rem > 0 or new_rem > 0
            out_lines.append(raw_line)
            continue

        if line_no_nl.startswith(" ") and old_rem > 0 and new_rem > 0:
            out_lines.append(f"{new_line}: {line_no_nl}{eol}")
            new_line += 1
            old_rem -= 1
            new_rem -= 1
        elif line_no_nl.startswith("+") and new_rem > 0:
            out_lines.append(f"{new_line}: {line_no_nl}{eol}")
            new_line += 1
            new_rem -= 1
        elif line_no_nl.startswith("-") and old_rem > 0:
            out_lines.append(f"  -: {line_no_nl}{eol}")
            old_rem -= 1
        elif line_no_nl.startswith("\\"):
            out_lines.append(raw_line)
        else:
            in_hunk = False
            m_hunk = _UNIFIED_HUNK_HEADER_RE.match(line_no_nl)
            if m_hunk is not None:
                old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
                new_line = int(m_hunk.group(3))
                new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
                in_hunk = old_rem > 0 or new_rem > 0
            out_lines.append(raw_line)
            continue

        if old_rem <= 0 and new_rem <= 0:
            in_hunk = False

    return "".join(out_lines)


def format_audit_user_content(payload: DiffPayload) -> str:
    """Render untrusted commit metadata, diff stat, and diff wrapped in XML boundaries."""
    cleaned_pr_body = sanitize_pr_body(payload.pr_body)
    normalized_commit_body = payload.body.replace("\r\n", "\n").replace("\r", "\n").strip()
    pr_title_line = ""
    cleaned_pr_title = (payload.pr_title or "").strip()
    if cleaned_pr_title and cleaned_pr_title != payload.title.strip():
        pr_title_line = f"PR title: {escape_tags(cleaned_pr_title)}\n"
    commits_block = ""
    if len(payload.commit_subjects) > 1:
        bullet_lines = "\n".join(f"- {escape_tags(item)}" for item in payload.commit_subjects)
        commits_block = f"\nCommits in range:\n{bullet_lines}\n"
    pr_desc_block = ""
    if cleaned_pr_body and cleaned_pr_body != normalized_commit_body:
        pr_desc_block = f"\nPR description:\n{escape_tags(cleaned_pr_body)}\n"
    commit_msg_label = "Top commit message:" if len(payload.commit_subjects) > 1 else "Commit message:"
    numbered_diff = annotate_diff_with_line_numbers(payload.diff)
    if payload.truncated and payload.diff:
        raw_cap = len(payload.diff.encode("utf-8", errors="replace"))
        numbered_diff, _, _ = _truncate_utf8_bytes(numbered_diff, raw_cap)
    out = (
        "<commit_metadata>\n"
        f"{pr_title_line}"
        f"Commit: {payload.merge_sha}\n"
        f"Title: {escape_tags(payload.title)}\n"
        f"{commits_block}\n"
        f"{commit_msg_label}\n"
        f"{escape_tags(payload.body)}\n"
        f"{pr_desc_block}"
        "</commit_metadata>\n\n"
        "<diff_stat>\n"
        f"{escape_tags(payload.diff_stat)}\n"
        "</diff_stat>\n\n"
        f'<diff mode="{html.escape(payload.diff_mode, quote=True)}">\n'
        f"{escape_tags(numbered_diff)}\n"
        "</diff>\n"
    )
    if payload.ci_status:
        out += f"\n<ci_status>\n{escape_tags(payload.ci_status)}\n</ci_status>\n"
    if payload.static_analysis:
        out += f"\n<static_analysis>\n{escape_tags(payload.static_analysis)}\n</static_analysis>\n"
    if payload.historical_bugs:
        out += f"\n<historical_bugs>\n{escape_tags(payload.historical_bugs)}\n</historical_bugs>\n"
    if payload.conflict_resolution:
        out += f"\n<conflict_resolution>\n{escape_tags(payload.conflict_resolution)}\n</conflict_resolution>\n"
    if payload.overlapping_open_prs:
        out += f"\n<overlapping_open_prs>\n{escape_tags(payload.overlapping_open_prs)}\n</overlapping_open_prs>\n"
    if payload.dynamic_verification:
        out += f"\n<dynamic_verification>\n{escape_tags(payload.dynamic_verification)}\n</dynamic_verification>\n"
    if payload.mutation_testing:
        out += f"\n<mutation_testing>\n{escape_tags(payload.mutation_testing)}\n</mutation_testing>\n"
    if payload.fuzz_coverage:
        out += f"\n<fuzz_coverage>\n{escape_tags(payload.fuzz_coverage)}\n</fuzz_coverage>\n"
    return out


def _format_audit_attrs(provider: str, model: str) -> str:
    parts: list[str] = []
    if provider:
        parts.append(f'provider="{html.escape(provider, quote=True)}"')
    if model:
        parts.append(f'model="{html.escape(model, quote=True)}"')
    return (" " + " ".join(parts)) if parts else ""


def format_checklist_audit_user_content(
    payload: DiffPayload,
    checklists_markdown: str,
) -> str:
    """Render Audit C (Checklist Auditor) user content with <subsystem_checklists> wrapped safely."""
    base_content = format_audit_user_content(payload)
    cleaned = (checklists_markdown or "").strip()
    if not cleaned:
        return base_content
    return (
        f"{base_content}\n"
        "<subsystem_checklists>\n"
        f"{escape_tags(cleaned)}\n"
        "</subsystem_checklists>\n"
    )


def format_synthesizer_user_content(
    payload: DiffPayload,
    audit_a: str,
    audit_b: str,
    *,
    max_draft_bytes: int = 60_000,
    audit_a_provider: str = "",
    audit_a_model: str = "",
    audit_b_provider: str = "",
    audit_b_model: str = "",
    checklist_audit: str = "",
    checklist_audit_provider: str = "",
    checklist_audit_model: str = "",
    test_audit: str = "",
    test_audit_provider: str = "",
    test_audit_model: str = "",
) -> str:
    """Render synthesizer user content with UTF-8-safe draft truncation before XML tag escaping."""
    base_content = format_audit_user_content(payload)
    draft_a, _, _ = _truncate_utf8_bytes(audit_a, max_draft_bytes)
    draft_b, _, _ = _truncate_utf8_bytes(audit_b, max_draft_bytes)
    attrs_a = _format_audit_attrs(audit_a_provider, audit_a_model)
    attrs_b = _format_audit_attrs(audit_b_provider, audit_b_model)
    out = (
        f"{base_content}\n"
        f"<audit_a{attrs_a}>\n"
        f"{escape_tags(draft_a)}\n"
        "</audit_a>\n\n"
        f"<audit_b{attrs_b}>\n"
        f"{escape_tags(draft_b)}\n"
        "</audit_b>\n"
    )
    if checklist_audit:
        draft_checklist, _, _ = _truncate_utf8_bytes(checklist_audit, max_draft_bytes)
        attrs_checklist = _format_audit_attrs(checklist_audit_provider, checklist_audit_model)
        out += (
            f"\n<checklist_audit{attrs_checklist}>\n"
            f"{escape_tags(draft_checklist)}\n"
            "</checklist_audit>\n"
        )
    if test_audit:
        draft_test, _, _ = _truncate_utf8_bytes(test_audit, max_draft_bytes)
        attrs_test = _format_audit_attrs(test_audit_provider, test_audit_model)
        out += (
            f"\n<test_audit{attrs_test}>\n"
            f"{escape_tags(draft_test)}\n"
            "</test_audit>\n"
        )
    return out


def format_challenger_user_content(
    payload: DiffPayload,
    judge_pass1: str,
    *,
    max_draft_bytes: int = 60_000,
    audit_a: str = "",
    audit_a_provider: str = "",
    audit_a_model: str = "",
    audit_b: str = "",
    audit_b_provider: str = "",
    audit_b_model: str = "",
    checklist_audit: str = "",
    checklist_audit_provider: str = "",
    checklist_audit_model: str = "",
    test_audit: str = "",
    test_audit_provider: str = "",
    test_audit_model: str = "",
    previous_review_delta: str = "",
) -> str:
    """Render post-Judge Challenger user content bundling diff/worker context, drafts, and <judge_pass1>."""
    out = format_audit_user_content(payload)
    for tag, body, provider, model in (
        ("audit_a", audit_a, audit_a_provider, audit_a_model),
        ("audit_b", audit_b, audit_b_provider, audit_b_model),
        ("checklist_audit", checklist_audit, checklist_audit_provider, checklist_audit_model),
        ("test_audit", test_audit, test_audit_provider, test_audit_model),
    ):
        if not body:
            continue
        draft, _, _ = _truncate_utf8_bytes(body, max_draft_bytes)
        attrs = _format_audit_attrs(provider, model)
        out += f"\n<{tag}{attrs}>\n{escape_tags(draft)}\n</{tag}>\n"

    judge_cap = max(max_draft_bytes, 65_000)
    draft_judge, _, _ = _truncate_utf8_bytes(judge_pass1, judge_cap)
    out += f"\n<judge_pass1>\n{escape_tags(draft_judge)}\n</judge_pass1>\n"
    if previous_review_delta and previous_review_delta.strip():
        out += (
            "\n<previous_review_delta>\n"
            f"{escape_tags(previous_review_delta.strip())}\n"
            "</previous_review_delta>\n"
        )
    return out


def format_challenge_reconcile_user_content(
    payload: DiffPayload,
    judge_pass1: str,
    challenger_audit: str,
    *,
    max_draft_bytes: int = 60_000,
    challenger_provider: str = "",
    challenger_model: str = "",
    previous_review_delta: str = "",
) -> str:
    """Render bounded Judge Pass 1b (Challenge Reconcile) user content with <judge_pass1> and <challenger_audit>."""
    out = format_audit_user_content(payload)
    judge_cap = max(max_draft_bytes, 65_000)
    draft_judge, _, _ = _truncate_utf8_bytes(judge_pass1, judge_cap)
    draft_challenger, _, _ = _truncate_utf8_bytes(challenger_audit, max_draft_bytes)
    attrs_challenger = _format_audit_attrs(challenger_provider, challenger_model)
    out += (
        f"\n<judge_pass1>\n{escape_tags(draft_judge)}\n</judge_pass1>\n\n"
        f"<challenger_audit{attrs_challenger}>\n"
        f"{escape_tags(draft_challenger)}\n"
        "</challenger_audit>\n"
    )
    if previous_review_delta and previous_review_delta.strip():
        out += (
            "\n<previous_review_delta>\n"
            f"{escape_tags(previous_review_delta.strip())}\n"
            "</previous_review_delta>\n"
        )
    return out


def pin_reviewed_pr_refs(
    repo_dir: Path,
    pr_number: int,
    head_sha: str,
    base_sha: str = "",
) -> bool:
    """Pin local-only refs/audit-reviewed/pr-<N> (and optional -base) so range-diff survives rebases."""
    pr_num = _validate_pr_number(pr_number)
    validated_head = _validate_sha(head_sha, "head_sha")
    validated_base = _validate_sha(base_sha, "base_sha") if base_sha else ""
    repo = Path(repo_dir)
    if not (repo / ".git").exists():
        return False
    try:
        head_proc = run_git(
            ["update-ref", f"{_REVIEWED_PR_REF_PREFIX}pr-{pr_num}", validated_head],
            cwd=repo,
            check=False,
        )
        if head_proc.returncode != 0:
            return False
        if validated_base:
            base_proc = run_git(
                ["update-ref", f"{_REVIEWED_PR_REF_PREFIX}pr-{pr_num}-base", validated_base],
                cwd=repo,
                check=False,
            )
            if base_proc.returncode != 0:
                return False
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def read_reviewed_pr_refs(repo_dir: Path, pr_number: int) -> dict[str, str | None]:
    """Read previously pinned refs/audit-reviewed/pr-<N> head and base SHAs (fail-open)."""
    pr_num = _validate_pr_number(pr_number)
    repo = Path(repo_dir)
    result: dict[str, str | None] = {"head": None, "base": None}
    if not (repo / ".git").exists():
        return result
    for key, ref_name in (
        ("head", f"{_REVIEWED_PR_REF_PREFIX}pr-{pr_num}"),
        ("base", f"{_REVIEWED_PR_REF_PREFIX}pr-{pr_num}-base"),
    ):
        try:
            proc = run_git(
                ["rev-parse", "--verify", "--quiet", ref_name],
                cwd=repo,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            sha = proc.stdout.strip()
            if _GIT_SHA_RE.fullmatch(sha):
                result[key] = sha
    return result


def prune_closed_reviewed_pr_refs(repo_dir: Path, open_pr_numbers: Collection[int]) -> int:
    """Delete local refs/audit-reviewed/pr-<N>* refs whose PR numbers are no longer open."""
    repo = Path(repo_dir)
    if not (repo / ".git").exists():
        return 0
    open_set = {
        n
        for n in open_pr_numbers
        if isinstance(n, int) and not isinstance(n, bool) and n > 0
    }
    try:
        proc = run_git(
            ["for-each-ref", "--format=%(refname)", _REVIEWED_PR_REF_PREFIX],
            cwd=repo,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    if proc.returncode != 0 or not proc.stdout:
        return 0

    pruned = 0
    for raw_line in proc.stdout.splitlines():
        refname = raw_line.strip()
        if not refname:
            continue
        m = _REVIEWED_PR_REF_RE.fullmatch(refname)
        if m is None:
            continue
        ref_pr_num = int(m.group(1))
        if ref_pr_num in open_set:
            continue
        try:
            del_proc = run_git(["update-ref", "-d", refname], cwd=repo, check=False)
            if del_proc.returncode == 0:
                pruned += 1
        except (OSError, subprocess.SubprocessError):
            continue
    return pruned


def _commit_exists_locally(repo_dir: Path, sha: str) -> bool:
    cleaned = sha.strip()
    if not _GIT_SHA_RE.fullmatch(cleaned) or not (repo_dir / ".git").exists():
        return False
    try:
        proc = run_git(["cat-file", "-e", f"{cleaned}^{{commit}}"], cwd=repo_dir, check=False)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def build_previous_review_delta(
    repo_dir: Path,
    *,
    prev_head_sha: str = "",
    prev_base_sha: str = "",
    new_head_sha: str = "",
    new_base_sha: str = "",
    prior_review_body: str = "",
    max_diff_bytes: int = 8_000,
    max_review_bytes: int = 6_000,
) -> str:
    """Build a bounded Judge-only delta combining git range-diff/diff and prior bot review summary."""
    repo = Path(repo_dir)
    p_head = prev_head_sha.strip() if _GIT_SHA_RE.fullmatch((prev_head_sha or "").strip()) else ""
    p_base = prev_base_sha.strip() if _GIT_SHA_RE.fullmatch((prev_base_sha or "").strip()) else ""
    n_head = new_head_sha.strip() if _GIT_SHA_RE.fullmatch((new_head_sha or "").strip()) else ""
    n_base = new_base_sha.strip() if _GIT_SHA_RE.fullmatch((new_base_sha or "").strip()) else ""

    review_block = ""
    if prior_review_body and max_review_bytes > 0:
        stripped_review = strip_details_blocks(prior_review_body)
        stripped_review = _strip_html_comments_linear(stripped_review)
        stripped_review = _EXCESS_NEWLINES_RE.sub("\n\n", stripped_review).strip()
        if stripped_review:
            review_block = truncate_utf8(stripped_review, max_review_bytes)

    diff_block = ""
    missing_prev_note = ""
    if max_diff_bytes > 0 and p_head and n_head:
        has_p_head = _commit_exists_locally(repo, p_head)
        has_n_head = _commit_exists_locally(repo, n_head)
        if has_p_head and has_n_head:
            has_range_bases = (
                bool(p_base)
                and bool(n_base)
                and _commit_exists_locally(repo, p_base)
                and _commit_exists_locally(repo, n_base)
            )
            if p_head.lower() == n_head.lower() and (not has_range_bases or p_base.lower() == n_base.lower()):
                if review_block:
                    diff_block = f"No code changes since previously reviewed commit ({p_head[:12]})."
            else:
                if has_range_bases:
                    try:
                        rd_proc = run_git(
                            ["range-diff", f"{p_base}..{p_head}", f"{n_base}..{n_head}"],
                            cwd=repo,
                            check=False,
                        )
                    except (OSError, subprocess.SubprocessError):
                        rd_proc = None
                    if rd_proc is not None and rd_proc.returncode == 0:
                        rd_out = rd_proc.stdout.strip()
                        if rd_out:
                            diff_block = truncate_utf8(
                                f"git range-diff {p_base[:12]}..{p_head[:12]} {n_base[:12]}..{n_head[:12]}:\n{rd_out}",
                                max_diff_bytes,
                            )
                        else:
                            diff_block = (
                                f"git range-diff {p_base[:12]}..{p_head[:12]} {n_base[:12]}..{n_head[:12]}: "
                                "rebased cleanly with identical patch."
                            )

                if not diff_block and p_head.lower() != n_head.lower():
                    stat_proc: subprocess.CompletedProcess[str] | None = None
                    patch_proc: subprocess.CompletedProcess[str] | None = None
                    try:
                        stat_proc = run_git(
                            ["-c", "core.quotePath=false", "diff", "--stat", f"{p_head}..{n_head}"],
                            cwd=repo,
                            check=False,
                        )
                        patch_proc = run_git(
                            ["-c", "core.quotePath=false", "diff", f"{p_head}..{n_head}"],
                            cwd=repo,
                            check=False,
                        )
                    except (OSError, subprocess.SubprocessError):
                        stat_proc = patch_proc = None
                    stat_txt = stat_proc.stdout.strip() if stat_proc is not None and stat_proc.returncode == 0 else ""
                    patch_txt = patch_proc.stdout.strip() if patch_proc is not None and patch_proc.returncode == 0 else ""
                    combined = "\n\n".join(part for part in (stat_txt, patch_txt) if part)
                    if combined:
                        diff_block = truncate_utf8(
                            f"git diff {p_head[:12]}..{n_head[:12]}:\n{combined}",
                            max_diff_bytes,
                        )
        elif review_block:
            missing_prev_note = "Previous head SHA unavailable locally; showing prior review summary only."
    elif review_block and not p_head:
        missing_prev_note = "Previous head SHA unavailable locally; showing prior review summary only."

    if not diff_block and not review_block:
        return ""

    parts: list[str] = []
    if p_head or n_head:
        parts.append(
            f"Previous reviewed head: {p_head[:12] or '(unknown)'} -> Current head: {n_head[:12] or '(unknown)'}"
        )
    if diff_block:
        parts.append(f"### Code Delta\n{diff_block}")
    elif missing_prev_note:
        parts.append(missing_prev_note)
    if review_block:
        parts.append(f"### Previous Bot Review Summary\n{review_block}")
    return "\n\n".join(parts)
