"""Direct upstream Bitcoin Core sync -> local AI audit -> GitHub App PR publishing."""

from __future__ import annotations

import base64
import copy
import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from bitcoin_review_bot.audit_worker import AuditWorkerClient
from bitcoin_review_bot.backends import ReviewerBackend, create_backend
from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import (
    BotConfig,
    ConfigError,
    DirectSyncConfig,
    resolve_post_review_webhook_url,
    resolve_secret,
    resolve_webhook_url,
)
from bitcoin_review_bot.conflict_auditor import (
    extract_compiler_diagnostic_files,
    extract_upstream_sha_from_pr,
    find_upstream_ancestor_prs,
    run_conflict_audit,
)
from bitcoin_review_bot.conflict_resolver import (
    ConflictResolution,
    _cleanup_clone,
    cherry_pick_with_auto_resolve,
    commit_subtree_merge,
    is_subtree_merge_range,
    resolve_subtree_squash_for_replay,
    select_replay_commits,
)
from bitcoin_review_bot.fs_utils import (
    atomic_write_json,
    balance_markdown_closures,
    is_symlink_or_reparse,
    truncate_utf8,
)
from bitcoin_review_bot.git_ops import (
    build_previous_review_delta,
    isolated_git_env,
    pin_reviewed_pr_refs,
    prune_closed_reviewed_pr_refs,
    read_reviewed_pr_refs,
    run_git,
)
from bitcoin_review_bot.github_app import mint_installation_token, revoke_installation_token
from bitcoin_review_bot.github_client import (
    GitHubClient,
    GitHubClientError,
    is_github_http_status,
    is_retryable_github_error,
)
from bitcoin_review_bot.lock import FileLock
from bitcoin_review_bot.models import (
    DynamicVerificationResult,
    PipelineResult,
    PostReviewReport,
    PullRequestInfo,
    ReproVerificationSummary,
    TokenUsage,
)
from bitcoin_review_bot.pipeline import run_preflight_checks, run_review_pipeline
from bitcoin_review_bot.post_review import extract_worker_health_summary, run_post_review_audit
from bitcoin_review_bot.repro_verify import (
    HOLD_ID_RE,
    collect_security_hold_reasons,
    deserialize_dynamic_summary,
    generate_hold_id,
    load_private_repro_bundle,
    persist_private_repro_bundle,
)
from bitcoin_review_bot.webhook import DiscordWebhookNotifier
from bitcoin_review_bot.prompt import (
    PRE_MERGE_SYNTHESIZER_PROMPT,
    PRE_MERGE_SYSTEM_PROMPT,
    PRE_MERGE_TEST_HARNESS_SYSTEM_PROMPT,
    TEST_HARNESS_SYSTEM_PROMPT,
    _TRIAGE_RE,
    neutralize_github_refs,
)

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_str(value: Any) -> str:
    return value if isinstance(value, str) else ""
_MERGE_PR_RE = re.compile(r"^Merge\s+(?:bitcoin/bitcoin)?#(\d+)(?:[^0-9]|$)")
_NEEDS_BACKPORT_RE = re.compile(r"^needs[ -]+backport", re.IGNORECASE)
_HEX6_RE = re.compile(r"^[0-9a-fA-F]{6}$")
_UPSTREAM_GH_PR_URL_RE = re.compile(
    r"https?://(?:www\.)?github\.com/bitcoin/bitcoin/(?:pull|issues|discussions)/(\d+)(?:[/?#][^\s<>)\]`\"']*)?",
    re.IGNORECASE,
)
_OTHER_GH_PR_URL_RE = re.compile(
    r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:pull|issues|discussions)/(\d+)(?:[/?#][^\s<>)\]`\"']*)?",
    re.IGNORECASE,
)
_BITCOIN_CROSS_REF_RE = re.compile(r"\bbitcoin/bitcoin#(\d+)\b", re.IGNORECASE)
_OTHER_CROSS_REF_RE = re.compile(r"\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(\d+)\b")
_BARE_TITLE_REF_RE = re.compile(r"(?<![A-Za-z0-9_/&])(?:#|GH-)(\d+)\b", re.IGNORECASE)
_KEYWORD_PR_REF_RE = re.compile(
    r"(?i)\b(merge|fixes|fix|closes|close|resolves|resolve|reverts|revert|follow-up to|followup to|pr|issue)(\s+)(?:#|GH-)(\d+)\b"
)
_PAREN_PR_REF_RE = re.compile(r"\(\s*(?:#|GH-)(\d+)\s*\)", re.IGNORECASE)
_LARGE_BARE_PR_REF_RE = re.compile(r"(?<![A-Za-z0-9_/&])(?:#|GH-)(\d{4,})\b", re.IGNORECASE)
_COMMIT_MENTION_RE = re.compile(
    r"(?<![A-Za-z0-9_.%+:/-@])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:/[A-Za-z0-9_-]+(?:[._-][A-Za-z0-9_-]+)*)?)(?![A-Za-z0-9_-])"
)
_REVIEW_MARKER_RE = re.compile(
    r"<!--\s*[a-z0-9_-]+-review\s+pr=(\d+)\s+head=([0-9a-fA-F]{7,40})\s*-->"
)
_SUPERSEDED_MARKER = "<!-- review-bot-superseded -->"
_SUPERSEDED_MARKER_RE = re.compile(r"^\s*<!--\s*[a-z0-9_-]+-superseded\b")
_LEGACY_REVIEW_MARKER = "<summary>📊 Token Usage & Review Stats</summary>"
_DETAILS_TAG_RE = re.compile(r"<(/?)details(?:\s[^>]*)?>", re.IGNORECASE)
_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_MAX_SUPERSEDED_COLLAPSES_PER_CYCLE = 10
_MAX_COMMENT_SCAN_PAGES = 2
_MAX_DEDUP_COMMENT_SCAN_PAGES = 5
_COMMENT_DEDUP_SINCE_SKEW_S = 300
_GITHUB_HARD_COMMENT_CHARS = 65_000
_PENDING_AUDITS_DIRNAME = "pending_audits"
_PENDING_AUDIT_TTL_DAYS = 7
_MAX_PENDING_AUDIT_BYTES = 512 * 1024
_CI_FAILURE_CONCLUSIONS = frozenset({"failure", "timed_out", "action_required", "cancelled", "stale"})


def _truncate_utf8_text(text: str, max_bytes: int) -> str:
    return truncate_utf8(text, max_bytes)


def _fetch_pr_ci_status(
    gh_token: str,
    target_repo: str,
    head_sha: str,
    *,
    rest_client: GitHubClient | None = None,
    max_bytes: int = 4096,
) -> str:
    """Best-effort single non-blocking fetch of GitHub Check Runs for head_sha."""
    cleaned_sha = head_sha.strip()
    if not target_repo or not _SHA40_RE.fullmatch(cleaned_sha):
        return ""
    client = rest_client if rest_client is not None else GitHubClient(target_repo)
    secret_list = [gh_token] if gh_token else ()
    try:
        status, raw = client._rest_request(
            "GET",
            f"/repos/{target_repo}/commits/{cleaned_sha}/check-runs?per_page=100",
            gh_token,
            retry=False,
            accept_statuses=(403, 404, 422),
        )
    except Exception as exc:
        _log_err(
            f"Warning: failed to fetch CI check-runs for {target_repo}@{cleaned_sha[:12]}: {exc}",
            secret_list,
        )
        return ""

    if status != 200 or not raw:
        return ""

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        _log_err(
            f"Warning: invalid JSON from CI check-runs for {target_repo}@{cleaned_sha[:12]}: {exc}",
            secret_list,
        )
        return ""

    if not isinstance(data, Mapping):
        return ""
    check_runs = data.get("check_runs")
    if not isinstance(check_runs, list) or not check_runs:
        return ""

    passed = 0
    pending = 0
    failed_items: list[tuple[str, str, str, str]] = []
    total = 0

    for run in check_runs:
        if not isinstance(run, Mapping):
            continue
        total += 1
        name = str(run.get("name") or "unnamed").strip()
        run_status = str(run.get("status") or "").strip().lower()
        conclusion = str(run.get("conclusion") or "").strip().lower()
        if run_status != "completed" or not conclusion:
            pending += 1
            continue
        if conclusion in _CI_FAILURE_CONCLUSIONS:
            output = _as_mapping(run.get("output"))
            out_title = str(output.get("title") or "").strip()
            out_summary = str(output.get("summary") or "").strip()
            failed_items.append((name, conclusion, out_title, out_summary))
        else:
            passed += 1

    if total == 0:
        return ""

    if failed_items:
        lines = [
            (
                f"CI check-runs for {cleaned_sha[:12]}: "
                f"{len(failed_items)} failed, {passed} passed, {pending} pending (total {total})."
            ),
            "",
            "Failed checks:",
        ]
        for name, conclusion, out_title, out_summary in failed_items:
            detail_parts: list[str] = []
            if out_title:
                detail_parts.append(out_title[:200])
            if out_summary:
                clean_summary = " ".join(out_summary.splitlines()).strip()
                if clean_summary:
                    detail_parts.append(clean_summary[:400])
            detail = (" — " + ": ".join(detail_parts)) if detail_parts else ""
            lines.append(f"- **{name}** (`{conclusion}`){detail}")
        text = "\n".join(lines)
    else:
        text = (
            f"CI check-runs for {cleaned_sha[:12]}: "
            f"{passed} passed, {pending} pending, 0 failed (total {total})."
        )

    return _truncate_utf8_text(text, max_bytes)


def _call_pipeline_runner(
    pipeline_runner: Callable[..., PipelineResult],
    cfg: BotConfig,
    pr: PullRequestInfo,
    **kwargs: Any,
) -> PipelineResult:
    """Invoke pipeline_runner while filtering optional kwargs unsupported by legacy test doubles."""
    try:
        sig = inspect.signature(pipeline_runner)
    except (TypeError, ValueError):
        return pipeline_runner(cfg, pr, **kwargs)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return pipeline_runner(cfg, pr, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in params}
    return pipeline_runner(cfg, pr, **filtered)


def _sanitize_upstream_pr_title(raw_title: str) -> str:
    """Neutralize GitHub PR/issue autolinks in PR titles to avoid upstream timeline noise."""
    text = _UPSTREAM_GH_PR_URL_RE.sub(r"upstream PR \1", raw_title)
    text = _OTHER_GH_PR_URL_RE.sub(r"\1 PR \2", text)
    text = _BITCOIN_CROSS_REF_RE.sub(r"upstream PR \1", text)
    text = _OTHER_CROSS_REF_RE.sub(r"\1 PR \2", text)
    text = _BARE_TITLE_REF_RE.sub(r"PR \1", text)
    return text


def _sanitize_commit_message_refs(msg: str) -> str:
    """Neutralize GitHub PR/issue references and @mentions in pushed commit messages."""
    text = _UPSTREAM_GH_PR_URL_RE.sub(r"upstream PR \1", msg)
    text = _OTHER_GH_PR_URL_RE.sub(r"\1 PR \2", text)
    text = _BITCOIN_CROSS_REF_RE.sub(r"upstream PR \1", text)
    text = _OTHER_CROSS_REF_RE.sub(r"\1 PR \2", text)
    text = _KEYWORD_PR_REF_RE.sub(r"\1\2PR \3", text)
    text = _PAREN_PR_REF_RE.sub(r"(PR \1)", text)
    text = _LARGE_BARE_PR_REF_RE.sub(r"PR \1", text)
    text = _COMMIT_MENTION_RE.sub(r"\1", text)
    return text


def _commits_need_ref_sanitization(clone_dir: Path, base_sha: str, tip_sha: str) -> bool:
    """Return True if any commit in base_sha..tip_sha has GitHub refs/mentions that require rewriting."""
    raw = run_git(["log", "--format=%B%x00", f"{base_sha}..{tip_sha}"], cwd=clone_dir).stdout
    for msg in raw.split("\x00"):
        if msg and _sanitize_commit_message_refs(msg) != msg:
            return True
    return False

_DEFAULT_LABEL_STYLES: dict[str, tuple[str, str]] = {
    "help wanted": ("008672", "AI audit flagged a bug, risk, or concrete follow-up fix"),
    "audited": ("0e8a16", "Automated review completed"),
}


def _ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _log_info(msg: str, secrets: Sequence[str] = ()) -> None:
    print(f"[{_ts()}] {redact_secrets(msg, secrets)}", file=sys.stdout, flush=True)


def _log_err(msg: str, secrets: Sequence[str] = ()) -> None:
    print(f"[{_ts()}] {redact_secrets(msg, secrets)}", file=sys.stderr, flush=True)


def _format_exc(exc: Exception) -> str:
    """Include subprocess stderr/stdout details for CalledProcessError so git rejection messages stay visible."""
    if isinstance(exc, subprocess.CalledProcessError):
        raw_detail = exc.stderr or exc.stdout or ""
        if isinstance(raw_detail, bytes):
            detail = raw_detail.decode("utf-8", errors="replace").strip()
        else:
            detail = str(raw_detail).strip()
        if detail:
            if len(detail) > 2000:
                detail = detail[:1997] + "..."
            return f"{exc} | {detail}"
    return str(exc)


def state_file_path(work_dir: Path) -> Path:
    return Path(work_dir) / "direct_sync_state.json"


def manual_rereview_queue_path(work_dir: Path) -> Path:
    return Path(work_dir) / "manual_rereview_queue.json"


def publish_held_queue_path(work_dir: Path) -> Path:
    return Path(work_dir) / "publish_held_queue.json"


def dismiss_held_queue_path(work_dir: Path) -> Path:
    return Path(work_dir) / "dismiss_held_queue.json"


def _queues_lock(work_dir: Path) -> FileLock:
    return FileLock(Path(work_dir) / "queues.lock", blocking=True, timeout_s=10.0)


def _load_manual_rereview_queue_unlocked(work_dir: Path) -> list[dict[str, Any]]:
    qpath = manual_rereview_queue_path(work_dir)
    if is_symlink_or_reparse(qpath) or not qpath.is_file():
        return []
    try:
        raw = json.loads(qpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    items = raw.get("requests") if isinstance(raw, Mapping) else raw
    if not isinstance(items, list):
        return []
    result: list[dict[str, Any]] = []
    seen: set[int] = set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        pr_num = item.get("pr_number")
        if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0:
            continue
        if pr_num in seen:
            continue
        seen.add(pr_num)
        raw_sha = str(item.get("head_sha") or "").strip()
        pinned_sha = raw_sha if _SHA40_RE.fullmatch(raw_sha) else ""
        entry: dict[str, Any] = {
            "pr_number": pr_num,
            "allow_dynamic": bool(item.get("allow_dynamic", True)),
            "collapse_prior": bool(item.get("collapse_prior", True)),
            "allow_security_publish": bool(item.get("allow_security_publish", False)),
            "requested_at": str(item.get("requested_at") or ""),
        }
        if pinned_sha:
            entry["head_sha"] = pinned_sha
        result.append(entry)
    return result


def _save_manual_rereview_queue_unlocked(work_dir: Path, requests: Sequence[Mapping[str, Any]]) -> None:
    qpath = manual_rereview_queue_path(work_dir)
    normalized: list[dict[str, Any]] = []
    seen: set[int] = set()
    for item in requests:
        pr_num = item.get("pr_number")
        if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0 or pr_num in seen:
            continue
        seen.add(pr_num)
        raw_sha = str(item.get("head_sha") or "").strip()
        pinned_sha = raw_sha if _SHA40_RE.fullmatch(raw_sha) else ""
        entry: dict[str, Any] = {
            "pr_number": pr_num,
            "allow_dynamic": bool(item.get("allow_dynamic", True)),
            "collapse_prior": bool(item.get("collapse_prior", True)),
            "allow_security_publish": bool(item.get("allow_security_publish", False)),
            "requested_at": str(item.get("requested_at") or ""),
        }
        if pinned_sha:
            entry["head_sha"] = pinned_sha
        normalized.append(entry)
    if not normalized:
        if is_symlink_or_reparse(qpath):
            raise OSError(f"Refusing to unlink symlink queue file: {qpath}")
        try:
            qpath.unlink(missing_ok=True)
        except OSError:
            pass
        return
    atomic_write_json(qpath, {"requests": normalized}, mode=0o600)


def load_manual_rereview_queue(work_dir: Path) -> list[dict[str, Any]]:
    """Load manually queued PR re-review requests (resilient to missing/corrupt files)."""
    with _queues_lock(work_dir):
        return _load_manual_rereview_queue_unlocked(work_dir)


def save_manual_rereview_queue(work_dir: Path, requests: Sequence[Mapping[str, Any]]) -> None:
    """Atomically persist the manual re-review queue (removing file when empty)."""
    with _queues_lock(work_dir):
        _save_manual_rereview_queue_unlocked(work_dir, requests)


def enqueue_manual_rereview(
    work_dir: Path,
    pr_number: int,
    *,
    allow_dynamic: bool = True,
    collapse_prior: bool = True,
    allow_security_publish: bool = False,
    head_sha: str = "",
) -> dict[str, Any]:
    """Queue a specific target-repo PR number for Priority-0 re-review without label changes."""
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"pr_number must be a positive integer (got {pr_number!r}).")
    cleaned_sha = str(head_sha or "").strip()
    if cleaned_sha and not _SHA40_RE.fullmatch(cleaned_sha):
        raise ValueError(f"head_sha must be a 40-char hex commit SHA (got {head_sha!r}).")
    with _queues_lock(work_dir):
        existing = [req for req in _load_manual_rereview_queue_unlocked(work_dir) if req["pr_number"] != pr_number]
        entry: dict[str, Any] = {
            "pr_number": pr_number,
            "allow_dynamic": bool(allow_dynamic),
            "collapse_prior": bool(collapse_prior),
            "allow_security_publish": bool(allow_security_publish),
            "requested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if cleaned_sha:
            entry["head_sha"] = cleaned_sha
        existing.append(entry)
        _save_manual_rereview_queue_unlocked(work_dir, existing)
        return entry


def _load_publish_held_queue_unlocked(work_dir: Path) -> list[dict[str, Any]]:
    qpath = publish_held_queue_path(work_dir)
    if is_symlink_or_reparse(qpath) or not qpath.is_file():
        return []
    try:
        raw = json.loads(qpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    items = raw.get("requests") if isinstance(raw, Mapping) else raw
    if not isinstance(items, list):
        return []
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        hold_id = str(item.get("hold_id") or "").strip()
        if not hold_id or not HOLD_ID_RE.fullmatch(hold_id) or hold_id in seen:
            continue
        seen.add(hold_id)
        result.append(
            {
                "hold_id": hold_id,
                "include_repro": bool(item.get("include_repro", False)),
                "requested_at": str(item.get("requested_at") or ""),
            }
        )
    return result


def _save_publish_held_queue_unlocked(work_dir: Path, requests: Sequence[Mapping[str, Any]]) -> None:
    qpath = publish_held_queue_path(work_dir)
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in requests:
        if not isinstance(item, Mapping):
            continue
        hold_id = str(item.get("hold_id") or "").strip()
        if not hold_id or not HOLD_ID_RE.fullmatch(hold_id) or hold_id in seen:
            continue
        seen.add(hold_id)
        normalized.append(
            {
                "hold_id": hold_id,
                "include_repro": bool(item.get("include_repro", False)),
                "requested_at": str(item.get("requested_at") or ""),
            }
        )
    if not normalized:
        if is_symlink_or_reparse(qpath):
            raise OSError(f"Refusing to unlink symlink queue file: {qpath}")
        try:
            qpath.unlink(missing_ok=True)
        except OSError:
            pass
        return
    atomic_write_json(qpath, {"requests": normalized}, mode=0o600)


def load_publish_held_queue(work_dir: Path) -> list[dict[str, Any]]:
    """Load Priority-0 operator requests to publish held security reviews."""
    with _queues_lock(work_dir):
        return _load_publish_held_queue_unlocked(work_dir)


def save_publish_held_queue(work_dir: Path, requests: Sequence[Mapping[str, Any]]) -> None:
    """Atomically persist the Priority-0 publish-held queue (removing file when empty)."""
    with _queues_lock(work_dir):
        _save_publish_held_queue_unlocked(work_dir, requests)


def enqueue_publish_held(
    work_dir: Path,
    hold_id: str,
    *,
    include_repro: bool = False,
) -> dict[str, Any]:
    """Validate `hold_id` and private bundle existence (and undismissed status), then enqueue Priority-0 release."""
    cleaned = str(hold_id or "").strip()
    if not HOLD_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid hold_id {hold_id!r}.")
    # Ensure the private repro bundle exists and is valid JSON before queueing.
    bundle = load_private_repro_bundle(work_dir, cleaned)
    if bool(bundle.get("dismissed", False)):
        raise ValueError(
            f"Held review {cleaned!r} was already dismissed and cannot be published."
        )
    st_path = state_file_path(work_dir)
    if st_path.exists() or is_symlink_or_reparse(st_path):
        cur_state = load_direct_sync_state(st_path)
        for pub_st_item in cur_state.get("held_security_reviews") or []:
            if (
                isinstance(pub_st_item, dict)
                and pub_st_item.get("hold_id") == cleaned
                and bool(pub_st_item.get("dismissed", False))
            ):
                raise ValueError(
                    f"Held review {cleaned!r} was already dismissed and cannot be published."
                )
    with _queues_lock(work_dir):
        existing = [req for req in _load_publish_held_queue_unlocked(work_dir) if req["hold_id"] != cleaned]
        entry: dict[str, Any] = {
            "hold_id": cleaned,
            "include_repro": bool(include_repro),
            "requested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        existing.append(entry)
        _save_publish_held_queue_unlocked(work_dir, existing)
        return entry


def _load_dismiss_held_queue_unlocked(work_dir: Path) -> list[dict[str, Any]]:
    qpath = dismiss_held_queue_path(work_dir)
    if is_symlink_or_reparse(qpath) or not qpath.is_file():
        return []
    try:
        raw = json.loads(qpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    items = raw.get("requests") if isinstance(raw, Mapping) else raw
    if not isinstance(items, list):
        return []
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for d_item in items:
        if not isinstance(d_item, Mapping):
            continue
        hold_id = str(d_item.get("hold_id") or "").strip()
        if not hold_id or not HOLD_ID_RE.fullmatch(hold_id) or hold_id in seen:
            continue
        seen.add(hold_id)
        result.append(
            {
                "hold_id": hold_id,
                "delete_bundle": bool(d_item.get("delete_bundle", False)),
                "reason": str(d_item.get("reason") or "").strip()[:800],
                "requested_at": str(d_item.get("requested_at") or ""),
            }
        )
    return result


def _save_dismiss_held_queue_unlocked(
    work_dir: Path,
    requests: Sequence[Mapping[str, Any]],
) -> None:
    qpath = dismiss_held_queue_path(work_dir)
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for d_item in requests:
        if not isinstance(d_item, Mapping):
            continue
        hold_id = str(d_item.get("hold_id") or "").strip()
        if not hold_id or not HOLD_ID_RE.fullmatch(hold_id) or hold_id in seen:
            continue
        seen.add(hold_id)
        normalized.append(
            {
                "hold_id": hold_id,
                "delete_bundle": bool(d_item.get("delete_bundle", False)),
                "reason": str(d_item.get("reason") or "").strip()[:800],
                "requested_at": str(d_item.get("requested_at") or ""),
            }
        )
    if not normalized:
        if is_symlink_or_reparse(qpath):
            raise OSError(f"Refusing to unlink symlink queue file: {qpath}")
        try:
            qpath.unlink(missing_ok=True)
        except OSError:
            pass
        return
    atomic_write_json(qpath, {"requests": normalized}, mode=0o600)


def load_dismiss_held_queue(work_dir: Path) -> list[dict[str, Any]]:
    """Load Priority-0a operator requests to dismiss held security reviews."""
    with _queues_lock(work_dir):
        return _load_dismiss_held_queue_unlocked(work_dir)


def save_dismiss_held_queue(
    work_dir: Path,
    requests: Sequence[Mapping[str, Any]],
) -> None:
    """Atomically persist the Priority-0a dismiss-held queue (removing file when empty)."""
    with _queues_lock(work_dir):
        _save_dismiss_held_queue_unlocked(work_dir, requests)


def _load_cli_held_reviews_readonly(work_dir: Path) -> dict[str, dict[str, Any]]:
    """Read cli_held_reviews.json strictly read-only without acquiring locks or mutating files."""
    cli_path = Path(work_dir) / "cli_held_reviews.json"
    if is_symlink_or_reparse(cli_path):
        raise ValueError(f"Refusing symlink cli_held_reviews.json at {cli_path}")
    if not cli_path.is_file():
        return {}
    try:
        raw = json.loads(cli_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, Mapping):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not key.isdigit() or not isinstance(val, Mapping):
            continue
        cleaned[key] = {
            "pr_number": int(key),
            "head_sha": str(val.get("head_sha") or "").strip(),
            "hold_id": str(val.get("hold_id") or "").strip(),
            "created_at_utc": str(val.get("created_at_utc") or "").strip(),
        }
    return cleaned


def enqueue_dismiss_held(
    work_dir: Path,
    hold_id: str,
    *,
    delete_bundle: bool = False,
    reason: str = "",
) -> dict[str, Any]:
    """Validate `hold_id` existence and unpublished status, enqueue Priority-0a dismissal, and cancel pending publish."""
    cleaned = str(hold_id or "").strip()
    if not HOLD_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid hold_id {hold_id!r}.")

    bundle: dict[str, Any] | None = None
    try:
        bundle = load_private_repro_bundle(work_dir, cleaned)
    except FileNotFoundError:
        bundle = None

    state_entry: dict[str, Any] | None = None
    st_path = state_file_path(work_dir)
    if st_path.exists() or is_symlink_or_reparse(st_path):
        cur_state = load_direct_sync_state(st_path)
        for st_item in cur_state.get("held_security_reviews") or []:
            if isinstance(st_item, dict) and st_item.get("hold_id") == cleaned:
                state_entry = st_item
                break

    cli_entry: dict[str, Any] | None = None
    cli_held_map = _load_cli_held_reviews_readonly(work_dir)
    for cli_rec in cli_held_map.values():
        if cli_rec.get("hold_id") == cleaned:
            cli_entry = cli_rec
            break

    if bundle is None and state_entry is None and cli_entry is None:
        raise FileNotFoundError(
            f"Held review {cleaned!r} not found in private_repros or direct_sync_state.json."
        )

    if (bundle is not None and bool(bundle.get("published", False))) or (
        state_entry is not None and bool(state_entry.get("published", False))
    ):
        raise ValueError(
            f"Held review {cleaned!r} was already published and cannot be dismissed."
        )

    clean_reason = str(reason or "").strip()[:800]
    with _queues_lock(work_dir):
        existing = [
            req
            for req in _load_dismiss_held_queue_unlocked(work_dir)
            if req["hold_id"] != cleaned
        ]
        entry: dict[str, Any] = {
            "hold_id": cleaned,
            "delete_bundle": bool(delete_bundle),
            "reason": clean_reason,
            "requested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        existing.append(entry)
        _save_dismiss_held_queue_unlocked(work_dir, existing)

        pub_queue = _load_publish_held_queue_unlocked(work_dir)
        filtered_pub = [req for req in pub_queue if req["hold_id"] != cleaned]
        if len(filtered_pub) != len(pub_queue):
            _save_publish_held_queue_unlocked(work_dir, filtered_pub)
        return entry


def cancel_manual_rereview(
    work_dir: Path,
    pr_number: int | None = None,
    *,
    cancel_all: bool = False,
) -> tuple[list[int], list[int]]:
    """Immediately remove one PR or all PRs from manual_rereview_queue.json under queues.lock.

    Returns (removed_prs, remaining_prs).
    """
    if cancel_all and pr_number is not None:
        raise ValueError("Specify either pr_number or cancel_all=True, not both.")
    if not cancel_all:
        if (
            pr_number is None
            or isinstance(pr_number, bool)
            or not isinstance(pr_number, int)
            or pr_number <= 0
        ):
            raise ValueError(f"pr_number must be a positive integer (got {pr_number!r}).")

    with _queues_lock(work_dir):
        existing = _load_manual_rereview_queue_unlocked(work_dir)
        if cancel_all:
            removed = [int(req["pr_number"]) for req in existing]
            remaining_entries: list[dict[str, Any]] = []
        else:
            removed = [
                int(req["pr_number"])
                for req in existing
                if int(req["pr_number"]) == pr_number
            ]
            remaining_entries = [
                req for req in existing if int(req["pr_number"]) != pr_number
            ]
        if removed:
            _save_manual_rereview_queue_unlocked(work_dir, remaining_entries)
        remaining = [int(req["pr_number"]) for req in remaining_entries]
        return removed, remaining


def collect_held_and_queues_snapshot(
    work_dir: Path,
    *,
    include_all: bool = False,
) -> dict[str, Any]:
    """Read-only inspection of active/historical security holds and pending operator queues."""
    base_work = Path(work_dir)
    if is_symlink_or_reparse(base_work):
        raise ValueError(f"Refusing symlink work_dir: {base_work}")

    st_path = state_file_path(base_work)
    state_data: dict[str, Any]
    if st_path.exists() or is_symlink_or_reparse(st_path):
        state_data = load_direct_sync_state(st_path)
    else:
        state_data = {
            "held_security_reviews": [],
            "pr_reviews": {},
        }

    cli_held_map = _load_cli_held_reviews_readonly(base_work)
    dismiss_queue = _load_dismiss_held_queue_unlocked(base_work)
    publish_queue = _load_publish_held_queue_unlocked(base_work)
    manual_queue = _load_manual_rereview_queue_unlocked(base_work)

    pending_dismiss_ids = {str(d_req["hold_id"]) for d_req in dismiss_queue}
    pending_publish_ids = {str(p_req["hold_id"]) for p_req in publish_queue}

    merged: dict[str, dict[str, Any]] = {}

    def _ensure_record(hid: str) -> dict[str, Any]:
        rec = merged.get(hid)
        if rec is None:
            rec = {
                "hold_id": hid,
                "status": "active",
                "source_kind": "",
                "pr_number": None,
                "head_sha": "",
                "created_at_utc": "",
                "title": "",
                "security_hold_reason": "",
                "published": False,
                "published_at_utc": "",
                "dismissed": False,
                "dismissed_at_utc": "",
                "dismiss_reason": "",
                "post_review_completed": False,
                "post_review_report_path": "",
                "bundle_exists": False,
                "in_state": False,
                "in_cli_held": False,
                "pending_action": "",
            }
            merged[hid] = rec
        return rec

    for st_hold in state_data.get("held_security_reviews") or []:
        if not isinstance(st_hold, Mapping):
            continue
        hid = str(st_hold.get("hold_id") or "").strip()
        if not hid or not HOLD_ID_RE.fullmatch(hid):
            continue
        rec = _ensure_record(hid)
        rec["in_state"] = True
        rec["source_kind"] = str(st_hold.get("source_kind") or rec["source_kind"])
        raw_pr = st_hold.get("pr_number")
        if isinstance(raw_pr, int) and not isinstance(raw_pr, bool) and raw_pr > 0:
            rec["pr_number"] = raw_pr
        rec["head_sha"] = str(st_hold.get("head_sha") or rec["head_sha"])
        rec["created_at_utc"] = str(st_hold.get("created_at_utc") or rec["created_at_utc"])
        rec["title"] = str(st_hold.get("title") or rec["title"])
        rec["security_hold_reason"] = str(
            st_hold.get("security_hold_reason") or rec["security_hold_reason"]
        )
        if bool(st_hold.get("published", False)):
            rec["published"] = True
            rec["published_at_utc"] = str(
                st_hold.get("published_at_utc") or rec["published_at_utc"]
            )
        if bool(st_hold.get("dismissed", False)):
            rec["dismissed"] = True
            rec["dismissed_at_utc"] = str(
                st_hold.get("dismissed_at_utc") or rec["dismissed_at_utc"]
            )
            rec["dismiss_reason"] = str(
                st_hold.get("dismiss_reason") or rec["dismiss_reason"]
            )

    repros_dir = base_work / "private_repros"
    if is_symlink_or_reparse(repros_dir):
        raise ValueError(f"Refusing symlink private_repros directory: {repros_dir}")
    if repros_dir.is_dir():
        resolved_repros = repros_dir.resolve()
        try:
            repro_children = sorted(repros_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            repro_children = []
        for child in repro_children:
            if not child.name.endswith(".json"):
                continue
            stem = child.name[:-5]
            if not HOLD_ID_RE.fullmatch(stem):
                continue
            if is_symlink_or_reparse(child) or not child.is_file():
                continue
            try:
                if not child.resolve().is_relative_to(resolved_repros):
                    continue
                b_raw = json.loads(child.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(b_raw, Mapping):
                continue
            rec = _ensure_record(stem)
            rec["bundle_exists"] = True
            if not rec["source_kind"]:
                rec["source_kind"] = str(b_raw.get("source_kind") or "")
            if rec["pr_number"] is None:
                b_pr = b_raw.get("pr_number")
                if isinstance(b_pr, int) and not isinstance(b_pr, bool) and b_pr > 0:
                    rec["pr_number"] = b_pr
            if not rec["head_sha"]:
                rec["head_sha"] = str(b_raw.get("head_sha") or "")
            if not rec["created_at_utc"]:
                rec["created_at_utc"] = str(b_raw.get("created_at_utc") or "")
            if not rec["title"]:
                rec["title"] = str(b_raw.get("title") or "")[:300]
            if not rec["security_hold_reason"]:
                b_reasons = b_raw.get("security_hold_reasons")
                if isinstance(b_reasons, list):
                    rec["security_hold_reason"] = "; ".join(
                        str(r).strip() for r in b_reasons if isinstance(r, str) and str(r).strip()
                    )[:800]
            if bool(b_raw.get("published", False)):
                rec["published"] = True
                if not rec["published_at_utc"]:
                    rec["published_at_utc"] = str(b_raw.get("published_at_utc") or "")
            if bool(b_raw.get("dismissed", False)):
                rec["dismissed"] = True
                if not rec["dismissed_at_utc"]:
                    rec["dismissed_at_utc"] = str(b_raw.get("dismissed_at_utc") or "")
                if not rec["dismiss_reason"]:
                    rec["dismiss_reason"] = str(b_raw.get("dismiss_reason") or "")[:800]
            if bool(b_raw.get("post_review_completed", False)):
                rec["post_review_completed"] = True
            b_qa_path = str(b_raw.get("post_review_report_path") or "").strip()
            if b_qa_path:
                rec["post_review_report_path"] = b_qa_path

    cli_held_prs: list[int] = []
    for cli_key, cli_val in cli_held_map.items():
        cli_pr = int(cli_key)
        cli_held_prs.append(cli_pr)
        cli_hid = str(cli_val.get("hold_id") or "").strip()
        if cli_hid and HOLD_ID_RE.fullmatch(cli_hid):
            rec = _ensure_record(cli_hid)
            rec["in_cli_held"] = True
            if rec["pr_number"] is None:
                rec["pr_number"] = cli_pr
            if not rec["head_sha"]:
                rec["head_sha"] = str(cli_val.get("head_sha") or "")
            if not rec["created_at_utc"]:
                rec["created_at_utc"] = str(cli_val.get("created_at_utc") or "")
            if not rec["source_kind"]:
                rec["source_kind"] = "cli_review_pr"
    cli_held_prs.sort()

    all_holds: list[dict[str, Any]] = []
    for hid, rec in merged.items():
        if rec["published"]:
            rec["status"] = "published"
        elif rec["dismissed"]:
            rec["status"] = "dismissed"
        else:
            rec["status"] = "active"
        if hid in pending_dismiss_ids:
            rec["pending_action"] = "dismiss"
        elif hid in pending_publish_ids:
            rec["pending_action"] = "publish"
        all_holds.append(rec)

    all_holds.sort(
        key=lambda r: (str(r.get("created_at_utc") or ""), str(r.get("hold_id") or "")),
        reverse=True,
    )
    active_holds = [h for h in all_holds if h["status"] == "active"]
    shown_holds = all_holds if include_all else active_holds

    pr_reviews_map = state_data.get("pr_reviews")
    pr_hold_flags: list[int] = []
    if isinstance(pr_reviews_map, Mapping):
        for pr_k, pr_v in pr_reviews_map.items():
            if (
                isinstance(pr_k, str)
                and pr_k.isdigit()
                and isinstance(pr_v, Mapping)
                and bool(pr_v.get("security_hold", False))
            ):
                pr_hold_flags.append(int(pr_k))
    pr_hold_flags.sort()

    return {
        "holds": shown_holds,
        "active_holds_count": len(active_holds),
        "total_holds_count": len(all_holds),
        "pr_security_hold_flags": pr_hold_flags,
        "cli_held_prs": cli_held_prs,
        "queues": {
            "dismiss_held": dismiss_queue,
            "publish_held": publish_queue,
            "manual_rereview": manual_queue,
        },
    }


def format_held_and_queues_report(
    snapshot: Mapping[str, Any],
    *,
    include_all: bool = False,
) -> str:
    """Format a read-only snapshot of security holds and operator queues as plain text."""
    holds = snapshot.get("holds")
    hold_items = list(holds) if isinstance(holds, list) else []
    active_cnt = int(snapshot.get("active_holds_count") or 0)
    total_cnt = int(snapshot.get("total_holds_count") or 0)
    scope_label = "all" if include_all else "active"

    lines: list[str] = [
        f"Held Security Reviews ({scope_label}: {len(hold_items)}; active={active_cnt}, total={total_cnt}):",
    ]
    if not hold_items:
        lines.append("  (none)")
    else:
        for h_rec in hold_items:
            if not isinstance(h_rec, Mapping):
                continue
            hid = str(h_rec.get("hold_id") or "")
            status = str(h_rec.get("status") or "active")
            pr_num = h_rec.get("pr_number")
            head_sha = str(h_rec.get("head_sha") or "")
            ref_str = (
                f"PR #{pr_num}"
                if isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0
                else (f"commit {head_sha[:12]}" if head_sha else "N/A")
            )
            src_kind = str(h_rec.get("source_kind") or "unknown")
            qa_done = "yes" if bool(h_rec.get("post_review_completed", False)) else "no"
            pending = str(h_rec.get("pending_action") or "")
            pending_part = f" | pending={pending}" if pending else ""
            bundle_part = "" if bool(h_rec.get("bundle_exists", False)) else " | bundle=missing"
            title_txt = str(h_rec.get("title") or "").strip()
            lines.append(
                f"  - {hid} [{status}] | {ref_str} | {src_kind} | post_review_qa={qa_done}"
                f"{pending_part}{bundle_part}"
            )
            if title_txt:
                lines.append(f"      title: {title_txt}")
            reason_txt = str(h_rec.get("security_hold_reason") or "").strip()
            if reason_txt:
                lines.append(f"      reason: {reason_txt}")
            dismiss_txt = str(h_rec.get("dismiss_reason") or "").strip()
            if dismiss_txt:
                lines.append(f"      dismiss_reason: {dismiss_txt}")

    pr_flags = snapshot.get("pr_security_hold_flags")
    if isinstance(pr_flags, list) and pr_flags:
        lines.append(
            "Active PR security_hold flags (direct_sync_state.json): "
            + ", ".join(f"#{n}" for n in pr_flags)
        )
    cli_prs = snapshot.get("cli_held_prs")
    if isinstance(cli_prs, list) and cli_prs:
        lines.append(
            "Active CLI held PRs (cli_held_reviews.json): "
            + ", ".join(f"#{n}" for n in cli_prs)
        )

    queues = _as_mapping(snapshot.get("queues"))
    dismiss_q = _as_list(queues.get("dismiss_held"))
    publish_q = _as_list(queues.get("publish_held"))
    manual_q = _as_list(queues.get("manual_rereview"))

    lines.append("")
    lines.append("Pending Operator Queues:")
    if dismiss_q:
        d_bits = [
            f"{d.get('hold_id')} (delete_bundle={bool(d.get('delete_bundle', False))})"
            for d in dismiss_q
            if isinstance(d, Mapping)
        ]
        lines.append(f"  - dismiss_held ({len(d_bits)}): " + ", ".join(d_bits))
    else:
        lines.append("  - dismiss_held (0): (empty)")

    if publish_q:
        p_bits = [
            f"{p.get('hold_id')} (include_repro={bool(p.get('include_repro', False))})"
            for p in publish_q
            if isinstance(p, Mapping)
        ]
        lines.append(f"  - publish_held ({len(p_bits)}): " + ", ".join(p_bits))
    else:
        lines.append("  - publish_held (0): (empty)")

    if manual_q:
        m_bits: list[str] = []
        for m_item in manual_q:
            if not isinstance(m_item, Mapping):
                continue
            sha_part = (
                f", head={str(m_item['head_sha'])[:12]}"
                if str(m_item.get("head_sha") or "").strip()
                else ""
            )
            m_bits.append(
                f"PR #{m_item.get('pr_number')} "
                f"(dynamic={bool(m_item.get('allow_dynamic', True))}, "
                f"allow_security_publish={bool(m_item.get('allow_security_publish', False))}{sha_part})"
            )
        lines.append(f"  - manual_rereview ({len(m_bits)}): " + ", ".join(m_bits))
    else:
        lines.append("  - manual_rereview (0): (empty)")

    return "\n".join(lines) + "\n"


def pending_audits_dir(work_dir: Path) -> Path:
    return Path(work_dir) / _PENDING_AUDITS_DIRNAME


def _pending_upstream_cache_path(work_dir: Path, head_sha: str) -> Path:
    cleaned = head_sha.strip().lower()
    if not _SHA40_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid upstream head_sha for pending audit cache: {head_sha!r}")
    return pending_audits_dir(work_dir) / f"upstream_{cleaned}.json"


def _pending_target_pr_cache_path(work_dir: Path, pr_number: int, head_sha: str) -> Path:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"Invalid pr_number for pending audit cache: {pr_number!r}")
    cleaned = head_sha.strip().lower()
    if not _SHA40_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid PR head_sha for pending audit cache: {head_sha!r}")
    return pending_audits_dir(work_dir) / f"pr_{pr_number}_{cleaned}.json"


def _delete_pending_audit(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _delete_stale_target_pr_caches(work_dir: Path, pr_number: int) -> None:
    cache_dir = pending_audits_dir(work_dir)
    if not cache_dir.is_dir():
        return
    prefix = f"pr_{pr_number}_"
    try:
        for child in cache_dir.iterdir():
            if child.name.startswith(prefix) and child.name.endswith(".json"):
                _delete_pending_audit(child)
    except OSError:
        pass


def _save_pending_audit(path: Path, record: Mapping[str, Any]) -> None:
    atomic_write_json(path, dict(record), mode=0o600)


def _load_pending_audit(
    path: Path,
    *,
    expected_target_repo: str,
    expected_head_sha: str,
    expected_base_sha: str = "",
    expected_pr_number: int = 0,
    now_utc: datetime | None = None,
) -> dict[str, Any] | None:
    """Load and strictly validate a cached pending audit; delete and return None if corrupt or expired."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _MAX_PENDING_AUDIT_BYTES:
            _delete_pending_audit(path)
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _delete_pending_audit(path)
        return None

    if not isinstance(raw, Mapping):
        _delete_pending_audit(path)
        return None

    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    created_dt = _parse_github_iso_utc(raw.get("created_at"))
    if created_dt is None or (now - created_dt) > timedelta(days=_PENDING_AUDIT_TTL_DAYS):
        _delete_pending_audit(path)
        return None

    target_repo = str(raw.get("target_repo") or "").strip()
    head_sha = str(raw.get("head_sha") or "").strip()
    base_sha = str(raw.get("base_sha") or "").strip()
    pr_number = raw.get("pr_number")
    final_markdown = raw.get("final_markdown")
    help_wanted = raw.get("help_wanted")
    degraded = raw.get("degraded")

    if (
        target_repo.lower() != expected_target_repo.strip().lower()
        or head_sha.lower() != expected_head_sha.strip().lower()
        or (expected_base_sha and base_sha.lower() != expected_base_sha.strip().lower())
        or isinstance(pr_number, bool)
        or not isinstance(pr_number, int)
        or pr_number != expected_pr_number
        or not isinstance(final_markdown, str)
        or not final_markdown.strip()
        or not isinstance(help_wanted, bool)
        or not isinstance(degraded, bool)
    ):
        return None

    raw_created_pr = raw.get("created_pr_number")
    created_pr_number: int | None = None
    if isinstance(raw_created_pr, int) and not isinstance(raw_created_pr, bool) and raw_created_pr > 0:
        created_pr_number = raw_created_pr
    created_pr_url = str(raw.get("created_pr_url") or "").strip()

    auto_resolved = bool(raw.get("auto_resolved", False))
    draft = bool(raw.get("draft", False))
    resolved_head_sha = str(raw.get("resolved_head_sha") or "").strip()
    if resolved_head_sha and not _SHA40_RE.fullmatch(resolved_head_sha):
        resolved_head_sha = ""
    raw_cfiles = raw.get("conflict_files")
    conflict_files = (
        [str(f).strip() for f in raw_cfiles if isinstance(f, str) and str(f).strip()]
        if isinstance(raw_cfiles, list)
        else []
    )
    conflict_pr_body_note = str(raw.get("conflict_pr_body_note") or "")

    return {
        "target_repo": target_repo,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "final_markdown": final_markdown,
        "help_wanted": help_wanted,
        "degraded": degraded,
        "created_at": str(raw.get("created_at") or "").strip(),
        "created_pr_number": created_pr_number,
        "created_pr_url": created_pr_url,
        "auto_resolved": auto_resolved,
        "draft": draft,
        "resolved_head_sha": resolved_head_sha,
        "conflict_files": conflict_files,
        "conflict_pr_body_note": conflict_pr_body_note,
    }


def _has_pending_audits(work_dir: Path) -> bool:
    cache_dir = pending_audits_dir(work_dir)
    if not cache_dir.is_dir():
        return False
    try:
        return any(
            child.name.endswith(".json") and not child.is_symlink() and child.is_file()
            for child in cache_dir.iterdir()
        )
    except OSError:
        return False


def _prune_expired_pending_audits(work_dir: Path, *, now_utc: datetime | None = None) -> int:
    """Remove expired or corrupt pending audit files older than _PENDING_AUDIT_TTL_DAYS."""
    cache_dir = pending_audits_dir(work_dir)
    if not cache_dir.is_dir():
        return 0
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cutoff = now - timedelta(days=_PENDING_AUDIT_TTL_DAYS)
    removed = 0
    try:
        entries = list(cache_dir.iterdir())
    except OSError:
        return 0
    for child in entries:
        if not child.name.endswith(".json"):
            continue
        try:
            if child.is_symlink() or not child.is_file():
                continue
            if child.stat().st_size > _MAX_PENDING_AUDIT_BYTES:
                _delete_pending_audit(child)
                removed += 1
                continue
            raw = json.loads(child.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _delete_pending_audit(child)
            removed += 1
            continue
        created_dt = _parse_github_iso_utc(raw.get("created_at")) if isinstance(raw, Mapping) else None
        if created_dt is None or created_dt < cutoff:
            _delete_pending_audit(child)
            removed += 1
    return removed


def _utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _normalize_daily_reviews(raw_daily: Any, *, today: str | None = None) -> dict[str, Any]:
    day = today or _utc_today()
    if isinstance(raw_daily, Mapping) and str(raw_daily.get("date") or "") == day:
        raw_cnt = raw_daily.get("count")
        cnt = int(raw_cnt) if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt >= 0 else 0
        return {"date": day, "count": cnt}
    return {"date": day, "count": 0}


def _normalize_pr_reviews(raw_prs: Any) -> dict[str, dict[str, Any]]:
    cleaned: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_prs, Mapping):
        return cleaned
    for key, val in raw_prs.items():
        if not isinstance(key, str) or not key.isdigit() or not isinstance(val, Mapping):
            continue
        raw_cnt = val.get("count")
        cnt = int(raw_cnt) if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt >= 0 else 0
        last_head = str(val.get("last_head_sha") or "").strip()
        if last_head and not _SHA40_RE.fullmatch(last_head):
            last_head = ""
        entry: dict[str, Any] = {"count": cnt, "last_head_sha": last_head}
        raw_rev_head = str(val.get("last_reviewed_head_sha") or "").strip()
        if raw_rev_head and _SHA40_RE.fullmatch(raw_rev_head):
            entry["last_reviewed_head_sha"] = raw_rev_head
        raw_rev_base = str(val.get("last_reviewed_base_sha") or "").strip()
        if raw_rev_base and _SHA40_RE.fullmatch(raw_rev_base):
            entry["last_reviewed_base_sha"] = raw_rev_base
        raw_cid = val.get("last_comment_id")
        if isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid > 0:
            entry["last_comment_id"] = raw_cid
        if bool(val.get("security_hold", False)):
            entry["security_hold"] = True
        cleaned[key] = entry
    return cleaned


def _normalize_held_security_reviews(raw_list: Any) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    if not isinstance(raw_list, list):
        return cleaned
    seen_ids: set[str] = set()
    for item in raw_list:
        if not isinstance(item, Mapping):
            continue
        hold_id = str(item.get("hold_id") or "").strip()
        if not hold_id or not HOLD_ID_RE.fullmatch(hold_id) or hold_id in seen_ids:
            continue
        seen_ids.add(hold_id)
        raw_pr = item.get("pr_number")
        pr_num = raw_pr if (isinstance(raw_pr, int) and not isinstance(raw_pr, bool) and raw_pr > 0) else None
        cleaned.append(
            {
                "hold_id": hold_id,
                "created_at_utc": str(item.get("created_at_utc") or "").strip(),
                "source_kind": str(item.get("source_kind") or "").strip(),
                "pr_number": pr_num,
                "base_sha": str(item.get("base_sha") or "").strip(),
                "head_sha": str(item.get("head_sha") or "").strip(),
                "title": str(item.get("title") or "").strip()[:300],
                "security_hold_reason": str(item.get("security_hold_reason") or "").strip()[:800],
                "private_repro_path": str(item.get("private_repro_path") or "").strip(),
                "published": bool(item.get("published", False)),
                "published_at_utc": str(item.get("published_at_utc") or "").strip(),
                "dismissed": bool(item.get("dismissed", False)),
                "dismissed_at_utc": str(item.get("dismissed_at_utc") or "").strip(),
                "dismiss_reason": str(item.get("dismiss_reason") or "").strip()[:800],
            }
        )
    return cleaned


def _normalize_auto_resolved_prs(raw_map: Any) -> dict[str, dict[str, Any]]:
    cleaned: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_map, Mapping):
        return cleaned
    for key, val in raw_map.items():
        if not isinstance(key, str) or not key.isdigit() or not isinstance(val, Mapping):
            continue
        up_base = str(val.get("upstream_base_sha") or "").strip()
        up_head = str(val.get("upstream_head_sha") or "").strip()
        bot_sha = str(val.get("bot_pushed_sha") or "").strip()
        branch = str(val.get("mirror_branch") or "").strip()
        if (
            not _SHA40_RE.fullmatch(up_base)
            or not _SHA40_RE.fullmatch(up_head)
            or not _SHA40_RE.fullmatch(bot_sha)
            or not branch
        ):
            continue
        raw_files = val.get("conflict_files")
        cfiles = (
            sorted({str(f).strip() for f in raw_files if isinstance(f, str) and str(f).strip()})
            if isinstance(raw_files, list)
            else []
        )
        entry: dict[str, Any] = {
            "upstream_base_sha": up_base,
            "upstream_head_sha": up_head,
            "mirror_branch": branch,
            "bot_pushed_sha": bot_sha,
            "conflict_files": cfiles,
            "pr_title": str(val.get("pr_title") or "").strip(),
        }
        raw_cid = val.get("last_comment_id")
        if isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid > 0:
            entry["last_comment_id"] = raw_cid
        last_checked = str(val.get("last_checked_base_sha") or "").strip()
        if last_checked and _SHA40_RE.fullmatch(last_checked):
            entry["last_checked_base_sha"] = last_checked
        if bool(val.get("needs_recheck", False)):
            entry["needs_recheck"] = True
        if bool(val.get("compile_failed", False)):
            entry["compile_failed"] = True
        compile_err_files = _normalize_repo_rel_paths(val.get("compile_error_files"), max_items=20)
        if compile_err_files:
            entry["compile_error_files"] = compile_err_files
        cleaned[key] = entry
    return cleaned


def _normalize_auto_resolved_ignored_prs(raw_items: Any) -> list[str]:
    if not isinstance(raw_items, (list, tuple, set, frozenset)):
        return []
    found: set[int] = set()
    for item in raw_items:
        if isinstance(item, int) and not isinstance(item, bool) and item > 0:
            found.add(item)
        elif isinstance(item, str):
            s = item.strip()
            if s.isdigit() and int(s) > 0:
                found.add(int(s))
    return [str(n) for n in sorted(found)[:500]]


_CONFLICT_TRACKER_MARKER = "<!-- review-bot-conflict-tracker -->"
_CONFLICT_TRACKER_TITLE = "[Sync] Upstream merges awaiting manual rebase"
_MAX_DRAFT_PATCH_BYTES = 1_048_576
_CONFLICT_AUDIT_FALLBACK_COOLDOWN_S = 3600
_MAX_DISCORD_ROLLING_LINE_CHARS = 180


def _resolve_worker_client(
    cfg: BotConfig,
    worker_client: AuditWorkerClient | None,
) -> AuditWorkerClient | None:
    if worker_client is not None:
        return worker_client
    if cfg.audit_worker is not None and cfg.audit_worker.url and cfg.audit_worker.dynamic_enabled:
        return AuditWorkerClient(cfg.audit_worker)
    return None


def _resolve_and_compile_check(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    base_sha: str,
    head_sha: str,
    target_base_sha: str,
    resolver_backend: ReviewerBackend,
    worker_client: AuditWorkerClient | None = None,
    secrets: Sequence[str] = (),
    pr_number: int | None = None,
    overlapping_open_prs: str = "",
) -> tuple[ConflictResolution, DynamicVerificationResult | None]:
    """Auto-resolve cherry-pick conflicts and run Draft PR compile gate (+1 bounded retry) when enabled."""
    resolution = cherry_pick_with_auto_resolve(
        cfg.repository.clone_dir,
        base_sha=base_sha,
        head_sha=head_sha,
        target_base_sha=target_base_sha,
        backend=resolver_backend,
        work_dir=cfg.repository.work_dir,
        max_files=ds.conflict_max_files,
        max_hunks=ds.conflict_max_hunks,
        protected_paths=ds.conflict_protected_paths,
        sanitize_msg_fn=_sanitize_commit_message_refs,
        overlapping_open_prs=overlapping_open_prs,
    )
    if (
        not resolution.ok
        or resolution.empty
        or not resolution.resolved_head_sha
        or cfg.audit_worker is None
        or not cfg.audit_worker.url
        or not cfg.audit_worker.dynamic_enabled
        or "draft_compile_check" not in cfg.audit_worker.dynamic_suites
    ):
        return resolution, None

    effective_worker = _resolve_worker_client(cfg, worker_client)
    if effective_worker is None:
        return resolution, None

    aw_cfg = cfg.audit_worker
    compile_suites = tuple(dict.fromkeys(["draft_compile_check", *aw_cfg.dynamic_suites]))
    target_repo_url = ds.target_url or f"https://github.com/{ds.target_repo}.git"

    def _run_draft_compile(
        res_obj: ConflictResolution,
    ) -> tuple[DynamicVerificationResult | None, ConflictResolution | None]:
        changed_out = run_git(
            [
                "-c",
                "core.quotePath=false",
                "diff",
                "--name-only",
                f"{target_base_sha}..{res_obj.resolved_head_sha}",
            ],
            cwd=cfg.repository.clone_dir,
        ).stdout
        changed_files = [ln.strip() for ln in changed_out.splitlines() if ln.strip()]
        patch_text = run_git(
            [
                "-c",
                "core.quotePath=false",
                "diff",
                f"{target_base_sha}..{res_obj.resolved_head_sha}",
            ],
            cwd=cfg.repository.clone_dir,
        ).stdout
        if len(patch_text.encode("utf-8", errors="replace")) > _MAX_DRAFT_PATCH_BYTES:
            _cleanup_clone(cfg.repository.clone_dir)
            return None, ConflictResolution(
                ok=False,
                conflict_files=res_obj.conflict_files,
                error=(
                    "Auto-resolved Draft PR patch exceeds 1 MB draft_compile_check limit; "
                    "refusing without truncation."
                ),
                usage=res_obj.usage,
                elapsed_s=res_obj.elapsed_s,
            )

        has_prod_cpp = any(
            f.startswith("src/")
            and f.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"))
            and not f.startswith(("src/test/", "src/wallet/test/", "src/qt/test/"))
            and "/test/" not in f
            for f in changed_files
        )
        try:
            dyn_res = effective_worker.run_dynamic_job(
                repo_url=target_repo_url,
                base_sha=target_base_sha,
                head_sha=target_base_sha,
                pr_number=pr_number,
                has_prod_cpp_changes=has_prod_cpp,
                suites=compile_suites,
                changed_files=changed_files,
                patch_text=patch_text,
            )
        except Exception as exc:
            dyn_res = DynamicVerificationResult(
                ok=False,
                ran=False,
                all_passed=False,
                build_ok=True,
                error=redact_secrets(str(exc), secrets),
            )
        return dyn_res, None

    dyn_res, oversize_err = _run_draft_compile(resolution)
    if oversize_err is not None:
        return oversize_err, None
    if dyn_res is None:
        raise RuntimeError("_run_draft_compile returned neither a result nor an oversize error")

    if dyn_res.ran and not dyn_res.build_ok:
        feedback = dyn_res.compile_error or dyn_res.failure_summary or "Compilation failed on Draft PR patch."
        _log_info(
            f"[Draft Compile Gate] {head_sha[:12]} failed compilation; retrying conflict resolution once with compiler feedback...",
            secrets,
        )
        retry_res = cherry_pick_with_auto_resolve(
            cfg.repository.clone_dir,
            base_sha=base_sha,
            head_sha=head_sha,
            target_base_sha=target_base_sha,
            backend=resolver_backend,
            work_dir=cfg.repository.work_dir,
            max_files=ds.conflict_max_files,
            max_hunks=ds.conflict_max_hunks,
            protected_paths=ds.conflict_protected_paths,
            sanitize_msg_fn=_sanitize_commit_message_refs,
            compile_feedback=feedback,
            overlapping_open_prs=overlapping_open_prs,
        )
        if retry_res.ok and retry_res.empty:
            return retry_res, None
        if not retry_res.ok or not retry_res.resolved_head_sha:
            _cleanup_clone(cfg.repository.clone_dir)
            return (
                ConflictResolution(
                    ok=False,
                    conflict_files=retry_res.conflict_files or resolution.conflict_files,
                    error=retry_res.error or f"Draft PR compile-feedback retry failed: {feedback[:400]}",
                    usage=retry_res.usage,
                    elapsed_s=retry_res.elapsed_s,
                ),
                dyn_res,
            )

        dyn_res_retry, oversize_retry_err = _run_draft_compile(retry_res)
        if oversize_retry_err is not None:
            return oversize_retry_err, None
        if dyn_res_retry is None:
            raise RuntimeError("_run_draft_compile retry returned neither a result nor an oversize error")
        if dyn_res_retry.ran and not dyn_res_retry.build_ok:
            _cleanup_clone(cfg.repository.clone_dir)
            err_tail = (
                dyn_res_retry.compile_error
                or dyn_res_retry.failure_summary
                or "Compilation failed after 1 retry."
            )[:600]
            return (
                ConflictResolution(
                    ok=False,
                    conflict_files=retry_res.conflict_files,
                    error=f"Draft PR failed compilation after 1 retry: {err_tail}",
                    usage=retry_res.usage,
                    elapsed_s=retry_res.elapsed_s,
                ),
                dyn_res_retry,
            )
        return retry_res, dyn_res_retry

    return resolution, dyn_res


_MAX_DYNAMIC_PATCH_BYTES = 1_048_576
_CPP_OR_BUILD_FILE_RE = re.compile(
    r"(?:^cmake/|CMakeLists\.txt$|\.cmake$|\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|ipp|tpp|inl)$)",
    re.IGNORECASE,
)
_COMPILER_ERROR_LINE_RE = re.compile(
    r"^\s*([^\s:]+\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)):(\d+):(?:\d+:)?\s*(?:fatal\s+)?error:\s*(.+)$",
    re.IGNORECASE,
)


def _extract_target_dynamic_patch(
    clone_dir: Path,
    *,
    target_base_sha: str,
    cherry_commit_sha: str,
    secrets: Sequence[str],
) -> tuple[str, list[str]]:
    """Export target_base_sha..cherry_commit_sha binary diff for worker target-base verification."""
    if not target_base_sha or not cherry_commit_sha or target_base_sha == cherry_commit_sha:
        return "", []
    names_proc = run_git(
        ["-c", "core.quotePath=false", "diff", "--name-only", f"{target_base_sha}..{cherry_commit_sha}"],
        cwd=clone_dir,
        check=False,
    )
    changed_files = [
        ln.strip() for ln in (names_proc.stdout or "").splitlines() if ln.strip()
    ]
    diff_proc = run_git(
        ["diff", "--binary", f"{target_base_sha}..{cherry_commit_sha}"],
        cwd=clone_dir,
        check=False,
    )
    if diff_proc.returncode != 0:
        return "", changed_files
    patch_text = diff_proc.stdout or ""
    if not patch_text.strip():
        return "", changed_files
    if len(patch_text.encode("utf-8")) > _MAX_DYNAMIC_PATCH_BYTES:
        _log_info(
            f"Target patch {target_base_sha[:12]}..{cherry_commit_sha[:12]} exceeds "
            f"{_MAX_DYNAMIC_PATCH_BYTES} bytes; falling back to upstream SHA for dynamic worker.",
            secrets,
        )
        return "", changed_files
    return patch_text, changed_files


def _summarize_semantic_compile_error(
    compile_error: str,
    changed_files: Sequence[str],
) -> tuple[str, list[str]]:
    """Extract concise compiler error reason and affected files for the conflict tracking issue."""
    error_snippets: list[str] = []
    affected: set[str] = {str(f).strip() for f in changed_files if isinstance(f, str) and str(f).strip()}
    for raw_line in (compile_error or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _COMPILER_ERROR_LINE_RE.match(line)
        if m:
            path_part = m.group(1).replace("\\", "/")
            idx = path_part.find("/src/")
            if idx != -1:
                path_part = path_part[idx + 1 :]
            elif path_part.startswith("./"):
                path_part = path_part[2:]
            affected.add(path_part)
            snippet = f"{path_part}:{m.group(2)}: error: {m.group(3).strip()}"
            if snippet not in error_snippets and len(error_snippets) < 2:
                error_snippets.append(snippet)

    if error_snippets:
        detail = "; ".join(error_snippets)
    else:
        fallback_lines = [ln.strip() for ln in (compile_error or "").splitlines() if ln.strip()]
        detail = fallback_lines[-1] if fallback_lines else "Compilation failed on target base."

    reason = (
        f"Semantic conflict (clean cherry-pick failed to compile on target base — "
        f"likely missing prerequisite PR): {detail}"
    )
    return reason[:800], sorted(affected)


def _normalize_repo_rel_paths(raw_paths: Any, *, max_items: int = 20) -> list[str]:
    if not isinstance(raw_paths, list):
        return []
    found: set[str] = set()
    for item in raw_paths:
        if not isinstance(item, str):
            continue
        norm = item.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm.startswith("/") or ".." in norm.split("/"):
            continue
        found.add(norm)
    return sorted(found)[:max_items]


def _normalize_pending_conflicts(raw_map: Any) -> dict[str, dict[str, Any]]:
    cleaned: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_map, Mapping):
        return cleaned
    for sha, val in raw_map.items():
        if not isinstance(sha, str) or not _SHA40_RE.fullmatch(sha.strip()) or not isinstance(val, Mapping):
            continue
        norm_sha = sha.strip().lower()
        up_base = str(val.get("upstream_base_sha") or "").strip()
        if not _SHA40_RE.fullmatch(up_base):
            continue
        raw_files = val.get("conflict_files")
        cfiles = (
            sorted({str(f).strip() for f in raw_files if isinstance(f, str) and str(f).strip()})
            if isinstance(raw_files, list)
            else []
        )
        entry: dict[str, Any] = {
            "upstream_base_sha": up_base,
            "pr_title": str(val.get("pr_title") or "").strip()[:300],
            "conflict_files": cfiles,
            "reason": str(val.get("reason") or "").strip()[:800],
            "recorded_at": str(val.get("recorded_at") or "").strip(),
        }
        kind_val = str(val.get("kind") or "").strip().lower()
        if kind_val == "semantic_compile":
            entry["kind"] = "semantic_compile"
        last_att = str(val.get("last_attempted_base_sha") or "").strip()
        if last_att and _SHA40_RE.fullmatch(last_att):
            entry["last_attempted_base_sha"] = last_att
        if bool(val.get("subtree_checked", False)):
            entry["subtree_checked"] = True

        compile_error_files = _normalize_repo_rel_paths(val.get("compile_error_files"), max_items=20)
        if compile_error_files:
            entry["compile_error_files"] = compile_error_files

        if isinstance(val.get("blocking_prs"), list):
            bprs = sorted(
                {
                    item
                    for item in val["blocking_prs"]
                    if isinstance(item, int) and not isinstance(item, bool) and item > 0
                }
            )[:10]
            entry["blocking_prs"] = bprs

        if isinstance(val.get("blocking_pending_shas"), list):
            bps = sorted(
                {
                    str(item).strip().lower()
                    for item in val["blocking_pending_shas"]
                    if isinstance(item, str) and _SHA40_RE.fullmatch(item.strip())
                }
            )[:10]
            entry["blocking_pending_shas"] = bps

        bsum = str(val.get("blocker_summary") or "").strip()[:300]
        if bsum:
            entry["blocker_summary"] = bsum

        bconf = str(val.get("blocker_confidence") or "").strip().lower()
        if bconf in ("high", "medium", "low"):
            entry["blocker_confidence"] = bconf

        bat_dt = _parse_github_iso_utc(val.get("blocker_analyzed_at"))
        if bat_dt is not None:
            entry["blocker_analyzed_at"] = bat_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        bsrc = str(val.get("blocker_analysis_source") or "").strip().lower()
        if bsrc in ("llm", "deterministic", "fallback"):
            entry["blocker_analysis_source"] = bsrc

        if entry.get("blocker_analysis_source") == "fallback":
            bra_dt = _parse_github_iso_utc(val.get("blocker_retry_after"))
            if bra_dt is not None:
                entry["blocker_retry_after"] = bra_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        if isinstance(val.get("analyzed_ancestor_prs"), list):
            anc_prs = sorted(
                {
                    item
                    for item in val["analyzed_ancestor_prs"]
                    if isinstance(item, int) and not isinstance(item, bool) and item > 0
                }
            )
            entry["analyzed_ancestor_prs"] = anc_prs

        cleaned[norm_sha] = entry
    return cleaned


def _has_active_security_hold(
    state: Mapping[str, Any],
    *,
    pr_number: int | None = None,
    upstream_sha: str = "",
) -> bool:
    """Return True if an active (unpublished and undismissed) security hold covers pr_number or upstream_sha."""
    valid_pr = (
        isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0
    )
    norm_sha = (upstream_sha or "").strip().lower()
    if valid_pr:
        pr_reviews = state.get("pr_reviews")
        if isinstance(pr_reviews, Mapping):
            rec = pr_reviews.get(str(pr_number))
            if isinstance(rec, Mapping) and bool(rec.get("security_hold")):
                return True
    held_list = state.get("held_security_reviews")
    if isinstance(held_list, list):
        for item in held_list:
            if not isinstance(item, Mapping):
                continue
            if bool(item.get("published", False)) or bool(item.get("dismissed", False)):
                continue
            if valid_pr:
                item_pr = item.get("pr_number")
                if isinstance(item_pr, int) and not isinstance(item_pr, bool) and item_pr == pr_number:
                    return True
            if norm_sha:
                for field in ("head_sha", "base_sha", "upstream_head_sha"):
                    val = str(item.get(field) or "").strip().lower()
                    if val and val == norm_sha:
                        return True
    return False


def _normalize_issue_number(raw_val: Any) -> int | None:
    if isinstance(raw_val, int) and not isinstance(raw_val, bool) and raw_val > 0:
        return raw_val
    return None


def load_direct_sync_state(path: Path) -> dict[str, Any]:
    if is_symlink_or_reparse(path):
        raise RuntimeError(f"Refusing symlink direct sync state file: {path}")
    if not path.is_file():
        return {
            "last_seen_sha": "",
            "updated_at": "",
            "conflicts": [],
            "daily_reviews": _normalize_daily_reviews(None),
            "pr_reviews": {},
            "last_branch_cleanup_date": "",
            "last_target_base_sha": "",
            "auto_resolved_prs": {},
            "pending_conflicts": {},
            "conflict_tracking_issue_number": None,
            "conflict_tracking_issue_hash": "",
            "webhook_quota_alert_active": False,
            "webhook_last_detected_ref": "",
            "held_security_reviews": [],
        }
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Failed to read direct sync state {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise RuntimeError(f"Invalid direct sync state file (expected JSON object): {path}")
    last_sha = str(raw.get("last_seen_sha") or "").strip()
    if last_sha and not _SHA40_RE.fullmatch(last_sha):
        raise RuntimeError(f"Invalid last_seen_sha in {path}: {last_sha!r}")
    last_target_base = str(raw.get("last_target_base_sha") or "").strip()
    if last_target_base and not _SHA40_RE.fullmatch(last_target_base):
        last_target_base = ""
    conflicts = [str(c) for c in raw.get("conflicts", []) if isinstance(c, str)]
    result_state: dict[str, Any] = {
        "last_seen_sha": last_sha,
        "updated_at": str(raw.get("updated_at") or ""),
        "conflicts": conflicts,
        "daily_reviews": _normalize_daily_reviews(raw.get("daily_reviews")),
        "pr_reviews": _normalize_pr_reviews(raw.get("pr_reviews")),
        "last_branch_cleanup_date": str(raw.get("last_branch_cleanup_date") or "").strip(),
        "last_target_base_sha": last_target_base,
        "auto_resolved_prs": _normalize_auto_resolved_prs(raw.get("auto_resolved_prs")),
        "pending_conflicts": _normalize_pending_conflicts(raw.get("pending_conflicts")),
        "conflict_tracking_issue_number": _normalize_issue_number(
            raw.get("conflict_tracking_issue_number")
        ),
        "conflict_tracking_issue_hash": str(raw.get("conflict_tracking_issue_hash") or "").strip(),
        "webhook_quota_alert_active": bool(raw.get("webhook_quota_alert_active", False)),
        "webhook_last_detected_ref": str(raw.get("webhook_last_detected_ref") or "").strip(),
        "held_security_reviews": _normalize_held_security_reviews(raw.get("held_security_reviews")),
    }
    raw_bot_uid = raw.get("bot_user_id")
    if isinstance(raw_bot_uid, int) and not isinstance(raw_bot_uid, bool) and raw_bot_uid > 0:
        result_state["bot_user_id"] = raw_bot_uid
    raw_bot_login = str(raw.get("bot_login") or "").strip()
    if raw_bot_login:
        result_state["bot_login"] = raw_bot_login
    ignored_auto = _normalize_auto_resolved_ignored_prs(raw.get("auto_resolved_ignored_prs"))
    if ignored_auto:
        result_state["auto_resolved_ignored_prs"] = ignored_auto
    if bool(raw.get("auto_resolved_backfill_done", False)):
        result_state["auto_resolved_backfill_done"] = True
    return result_state


def save_direct_sync_state(path: Path, state: Mapping[str, Any]) -> None:
    last_target_base = str(state.get("last_target_base_sha") or "").strip()
    if last_target_base and not _SHA40_RE.fullmatch(last_target_base):
        last_target_base = ""
    payload: dict[str, Any] = {
        "last_seen_sha": str(state.get("last_seen_sha") or ""),
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "conflicts": list(state.get("conflicts") or []),
        "daily_reviews": _normalize_daily_reviews(state.get("daily_reviews")),
        "pr_reviews": _normalize_pr_reviews(state.get("pr_reviews")),
        "last_branch_cleanup_date": str(state.get("last_branch_cleanup_date") or "").strip(),
        "last_target_base_sha": last_target_base,
        "auto_resolved_prs": _normalize_auto_resolved_prs(state.get("auto_resolved_prs")),
        "pending_conflicts": _normalize_pending_conflicts(state.get("pending_conflicts")),
        "conflict_tracking_issue_number": _normalize_issue_number(
            state.get("conflict_tracking_issue_number")
        ),
        "conflict_tracking_issue_hash": str(state.get("conflict_tracking_issue_hash") or "").strip(),
        "webhook_quota_alert_active": bool(state.get("webhook_quota_alert_active", False)),
        "webhook_last_detected_ref": str(state.get("webhook_last_detected_ref") or "").strip(),
        "held_security_reviews": _normalize_held_security_reviews(state.get("held_security_reviews")),
    }
    raw_bot_uid = state.get("bot_user_id")
    if isinstance(raw_bot_uid, int) and not isinstance(raw_bot_uid, bool) and raw_bot_uid > 0:
        payload["bot_user_id"] = raw_bot_uid
    raw_bot_login = str(state.get("bot_login") or "").strip()
    if raw_bot_login:
        payload["bot_login"] = raw_bot_login
    ignored_auto = _normalize_auto_resolved_ignored_prs(state.get("auto_resolved_ignored_prs"))
    if ignored_auto:
        payload["auto_resolved_ignored_prs"] = ignored_auto
    if bool(state.get("auto_resolved_backfill_done", False)):
        payload["auto_resolved_backfill_done"] = True
    atomic_write_json(path, payload, mode=0o600)


def _git_auth_env_for_url(repo_url: str, token: str) -> dict[str, str]:
    env = isolated_git_env()
    parsed = urlsplit(repo_url)
    if parsed.scheme.lower() == "https" and parsed.netloc and token:
        basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = f"http.https://{parsed.netloc}/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
    return env


def _ensure_sync_clone(cfg: BotConfig, ds: DirectSyncConfig) -> tuple[str, str]:
    """Ensure clone_dir exists and fetch upstream/master + target/target_base.

    Returns (upstream_tip_sha, target_base_sha).
    """
    clone_dir = cfg.repository.clone_dir
    fork_url = cfg.repository.clone_url or f"https://github.com/{ds.fork_repo}.git"
    if not (clone_dir / ".git").exists():
        clone_dir.parent.mkdir(parents=True, exist_ok=True)
        run_git(
            ["clone", "--no-checkout", "--", fork_url, str(clone_dir)],
            cwd=clone_dir.parent,
            timeout_s=3600.0,
        )

    run_git(
        [
            "fetch",
            "--",
            ds.upstream_url,
            f"refs/heads/{ds.upstream_branch}:refs/remotes/upstream/{ds.upstream_branch}",
        ],
        cwd=clone_dir,
        timeout_s=3600.0,
    )
    run_git(
        [
            "fetch",
            "--",
            ds.target_url,
            f"refs/heads/{ds.target_base}:refs/remotes/target/{ds.target_base}",
        ],
        cwd=clone_dir,
        timeout_s=3600.0,
    )

    upstream_sha = run_git(
        ["rev-parse", f"refs/remotes/upstream/{ds.upstream_branch}"],
        cwd=clone_dir,
    ).stdout.strip()
    target_base_sha = run_git(
        ["rev-parse", f"refs/remotes/target/{ds.target_base}"],
        cwd=clone_dir,
    ).stdout.strip()
    return upstream_sha, target_base_sha


def _prepare_mirror_commit(
    clone_dir: Path,
    *,
    base_sha: str,
    head_sha: str,
    target_base_sha: str,
) -> tuple[str, str, str, str]:
    """Prepare the commit(s) for target_base_sha while preserving original commits and authors.

    Returns (status, commit_sha, tree_sha, commit_msg) where status is one of:
    - "fast_path": target_base_sha == base_sha (preserve original upstream merge commit & PGP signature)
    - "original_commits": target_base_sha already contains the PR's merge-base and the original PR tip
      merges cleanly onto target_base_sha with zero extra commits (preserves original SHAs, authors & signatures)
    - "cherry_picked": individual upstream PR commits replayed onto target_base_sha preserving each
      original commit's author, author date, and commit message
    - "empty": changes already present on target_base_sha
    - "conflict": merge conflict against target_base_sha
    """
    if target_base_sha == base_sha and not _commits_need_ref_sanitization(clone_dir, base_sha, head_sha):
        return "fast_path", head_sha, "", ""

    parents_line = run_git(["rev-list", "--parents", "-n", "1", head_sha], cwd=clone_dir).stdout.strip()
    parents = parents_line.split()[1:]

    # Case 2: If head_sha is a 2-parent merge commit, check whether its original PR branch tip (head_sha^2)
    # introduces the exact same commit set on top of target_base_sha as on base_sha, and merges cleanly.
    if len(parents) == 2:
        pr_tip_sha = parents[1]
        orig_set = set(
            ln.strip()
            for ln in run_git(["rev-list", f"{base_sha}..{pr_tip_sha}"], cwd=clone_dir).stdout.splitlines()
            if ln.strip()
        )
        target_set = set(
            ln.strip()
            for ln in run_git(["rev-list", f"{target_base_sha}..{pr_tip_sha}"], cwd=clone_dir).stdout.splitlines()
            if ln.strip()
        )
        if orig_set and orig_set == target_set:
            # Verify the upstream merge commit didn't have manual conflict edits differing from a clean merge.
            mt = run_git(["merge-tree", "--write-tree", base_sha, pr_tip_sha], cwd=clone_dir, check=False)
            merge_tree_ok = (
                mt.returncode == 0
                and mt.stdout.splitlines()
                and mt.stdout.splitlines()[0].strip()
                == run_git(["rev-parse", f"{head_sha}^{{tree}}"], cwd=clone_dir).stdout.strip()
            )
            if merge_tree_ok:
                run_git(["checkout", "--detach", "--force", target_base_sha], cwd=clone_dir)
                run_git(["clean", "-fdx"], cwd=clone_dir)
                mg = run_git(
                    [
                        "-c",
                        "user.name=bitcoin-review-bot",
                        "-c",
                        "user.email=bitcoin-review-bot@users.noreply.github.com",
                        "merge",
                        "--no-commit",
                        "--no-ff",
                        pr_tip_sha,
                    ],
                    cwd=clone_dir,
                    check=False,
                )
                if mg.returncode == 0:
                    has_diff = (
                        run_git(["diff", "--cached", "--quiet"], cwd=clone_dir, check=False).returncode != 0
                    )
                    run_git(["merge", "--abort"], cwd=clone_dir, check=False)
                    run_git(["reset", "--hard", "HEAD"], cwd=clone_dir, check=False)
                    run_git(["clean", "-fdx"], cwd=clone_dir, check=False)
                    if not has_diff:
                        return "empty", "", "", ""
                    pr_touches_workflows = bool(
                        run_git(
                            ["diff", "--name-only", f"{base_sha}..{head_sha}", "--", ".github/workflows"],
                            cwd=clone_dir,
                        ).stdout.strip()
                    )
                    tip_differs_workflows = bool(
                        run_git(
                            ["diff", "--name-only", target_base_sha, pr_tip_sha, "--", ".github/workflows"],
                            cwd=clone_dir,
                        ).stdout.strip()
                    )
                    if not (tip_differs_workflows and not pr_touches_workflows) and not _commits_need_ref_sanitization(
                        clone_dir, target_base_sha, pr_tip_sha
                    ):
                        return "original_commits", pr_tip_sha, "", ""
                else:
                    run_git(["merge", "--abort"], cwd=clone_dir, check=False)
                    run_git(["reset", "--hard", "HEAD"], cwd=clone_dir, check=False)
                    run_git(["clean", "-fdx"], cwd=clone_dir, check=False)

    # Case 3: Replay upstream commit(s) onto target_base_sha, preserving 2-parent subtree merges.
    run_git(["checkout", "--detach", "--force", target_base_sha], cwd=clone_dir)
    run_git(["clean", "-fdx"], cwd=clone_dir)

    replay_shas = select_replay_commits(clone_dir, base_sha, head_sha)

    applied_count = 0
    for orig_sha in replay_shas:
        squash_info = resolve_subtree_squash_for_replay(
            clone_dir,
            base_sha=base_sha,
            head_sha=head_sha,
            orig_sha=orig_sha,
            replay_count=len(replay_shas),
        )
        orig_parents = run_git(["rev-list", "--parents", "-n", "1", orig_sha], cwd=clone_dir).stdout.strip().split()[1:]
        cp_args = [
            "-c",
            "user.name=bitcoin-review-bot",
            "-c",
            "user.email=bitcoin-review-bot@users.noreply.github.com",
            "cherry-pick",
        ]
        if squash_info is not None:
            cp_args.append("--no-commit")
        else:
            cp_args.append("-x")
        if len(orig_parents) >= 2:
            cp_args.extend(["-m", "1"])
        cp_args.append(orig_sha)

        cp = run_git(cp_args, cwd=clone_dir, check=False)
        if cp.returncode != 0:
            unmerged = run_git(
                ["-c", "core.quotePath=false", "diff", "--name-only", "--diff-filter=U"],
                cwd=clone_dir,
                check=False,
            ).stdout.strip()
            if not unmerged:
                if squash_info is not None:
                    _cleanup_clone(clone_dir)
                else:
                    run_git(["cherry-pick", "--skip"], cwd=clone_dir, check=False)
                continue
            _cleanup_clone(clone_dir)
            return "conflict", "", "", unmerged

        if squash_info is not None:
            if run_git(["diff", "--cached", "--quiet"], cwd=clone_dir, check=False).returncode == 0:
                _cleanup_clone(clone_dir)
                continue
            commit_subtree_merge(
                clone_dir,
                orig_sha=orig_sha,
                squash_info=squash_info,
                sanitize_msg_fn=_sanitize_commit_message_refs,
            )
            applied_count += 1
            continue

        cur_msg = run_git(["log", "-1", "--format=%B", "HEAD"], cwd=clone_dir).stdout
        clean_msg = _sanitize_commit_message_refs(cur_msg)
        if clean_msg != cur_msg:
            fd, msg_tmp = tempfile.mkstemp(prefix="btc_commit_msg_", suffix=".txt")
            msg_path = Path(msg_tmp)
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(clean_msg)
                run_git(
                    [
                        "-c",
                        "user.name=bitcoin-review-bot",
                        "-c",
                        "user.email=bitcoin-review-bot@users.noreply.github.com",
                        "commit",
                        "--amend",
                        "--allow-empty",
                        "-F",
                        str(msg_path),
                    ],
                    cwd=clone_dir,
                )
            finally:
                msg_path.unlink(missing_ok=True)
        applied_count += 1

    if applied_count == 0:
        return "empty", "", "", ""

    commit_sha = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
    tree_sha = run_git(["rev-parse", "HEAD^{tree}"], cwd=clone_dir).stdout.strip()
    return "cherry_picked", commit_sha, tree_sha, ""


def _extract_upstream_pr_labels(
    rest_client: GitHubClient,
    fork_token: str,
    sha: str,
    title: str,
) -> list[dict[str, str]]:
    """Best-effort fetch of upstream bitcoin/bitcoin PR labels (excluding help wanted & Needs backport*)."""
    upstream_pr = ""
    match = _MERGE_PR_RE.match(title)
    if match:
        upstream_pr = match.group(1)
    else:
        try:
            status, body = rest_client._rest_request(
                "GET",
                f"/repos/bitcoin/bitcoin/commits/{sha}/pulls",
                fork_token,
                retry=False,
                accept_statuses=frozenset({404, 422}),
            )
            if status == 200:
                pulls = json.loads(body)
                if isinstance(pulls, list):
                    for item in pulls:
                        if isinstance(item, dict):
                            base_repo = (item.get("base") or {}).get("repo") or {}
                            if base_repo.get("full_name") == "bitcoin/bitcoin" and isinstance(item.get("number"), int):
                                upstream_pr = str(item["number"])
                                break
        except (GitHubClientError, json.JSONDecodeError):
            return []

    if not upstream_pr:
        return []

    try:
        status, body = rest_client._rest_request(
            "GET",
            f"/repos/bitcoin/bitcoin/issues/{upstream_pr}",
            fork_token,
            retry=False,
            accept_statuses=frozenset({404}),
        )
        if status != 200:
            return []
        issue = json.loads(body)
    except (GitHubClientError, json.JSONDecodeError):
        return []

    raw_labels = issue.get("labels") if isinstance(issue, dict) else None
    if not isinstance(raw_labels, list):
        return []

    result: list[dict[str, str]] = []
    for lbl in raw_labels:
        if not isinstance(lbl, dict):
            continue
        name = str(lbl.get("name") or "").strip()
        if not name:
            continue
        low = name.lower()
        if low == "help wanted" or _NEEDS_BACKPORT_RE.match(low):
            continue
        raw_color = str(lbl.get("color") or "").strip()
        color = raw_color if _HEX6_RE.fullmatch(raw_color) else "ededed"
        desc = str(lbl.get("description") or "")[:100]
        result.append({"name": name, "color": color, "description": desc})
    return result


def _ensure_label_rest(
    rest_client: GitHubClient,
    token: str,
    repo: str,
    label_obj: Mapping[str, str],
) -> None:
    name = str(label_obj.get("name") or "").strip()
    if not name:
        return
    encoded = quote(name, safe="")
    status, _ = rest_client._rest_request(
        "GET",
        f"/repos/{repo}/labels/{encoded}",
        token,
        retry=False,
        accept_statuses=frozenset({404}),
    )
    if status == 200:
        return
    rest_client._rest_request(
        "POST",
        f"/repos/{repo}/labels",
        token,
        payload={
            "name": name,
            "color": str(label_obj.get("color") or "ededed"),
            "description": str(label_obj.get("description") or "")[:100],
        },
        retry=False,
        accept_statuses=frozenset({422}),
    )


def _extract_posted_comment_meta(
    posted: Any,
    state: dict[str, Any] | None = None,
) -> tuple[int | None, int | None]:
    """Extract (comment_id, bot_user_id) from a GitHub comment payload and update bot identity state."""
    comment_id: int | None = None
    bot_user_id: int | None = None
    if isinstance(posted, Mapping):
        cid = posted.get("id")
        if isinstance(cid, int) and not isinstance(cid, bool) and cid > 0:
            comment_id = cid
        user = posted.get("user")
        if isinstance(user, Mapping):
            _record_observed_bot_identity(state, user)
            uid = user.get("id")
            if (
                isinstance(uid, int)
                and not isinstance(uid, bool)
                and uid > 0
                and str(user.get("type") or "").strip().lower() == "bot"
            ):
                bot_user_id = uid
    return comment_id, bot_user_id


def _find_existing_matching_comment(
    rest_client: GitHubClient,
    token: str,
    target_repo: str,
    pr_number: int,
    expected_body: str,
    *,
    expected_bot_user_id: int | None = None,
    expected_bot_login: str = "",
    since_iso: str = "",
) -> tuple[str, Mapping[str, Any] | None]:
    """Check whether our GitHub App bot already posted an identical comment on pr_number.

    Returns ("found", comment_dict), ("absent", None), or ("uncertain", None) on error/truncation.
    """
    expected_norm = expected_body.replace("\r\n", "\n").strip()
    since_part = f"&since={quote(since_iso, safe=':-')}" if since_iso else ""
    for page in range(1, _MAX_DEDUP_COMMENT_SCAN_PAGES + 1):
        try:
            status, raw = rest_client._rest_request(
                "GET",
                f"/repos/{target_repo}/issues/{pr_number}/comments?per_page=100&page={page}{since_part}",
                token,
                retry=True,
            )
        except GitHubClientError:
            return "uncertain", None
        if status != 200:
            return "uncertain", None
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            return "uncertain", None
        if not isinstance(items, list):
            return "uncertain", None
        for comment_item in items:
            if not isinstance(comment_item, Mapping):
                continue
            cid = comment_item.get("id")
            if isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
                continue
            user = comment_item.get("user")
            if not isinstance(user, Mapping):
                continue
            if not _is_trusted_bot_identity(
                user,
                expected_bot_user_id=expected_bot_user_id,
                expected_bot_login=expected_bot_login,
                fork_owner="",
            ):
                continue
            body = comment_item.get("body")
            if isinstance(body, str) and body.replace("\r\n", "\n").strip() == expected_norm:
                return "found", comment_item
        if len(items) < 100:
            return "absent", None
    return "uncertain", None


def _post_comment_idempotent(
    rest_client: GitHubClient,
    app_token: str,
    target_repo: str,
    pr_number: int,
    final_body: str,
    *,
    state: dict[str, Any] | None = None,
    secrets: Sequence[str] = (),
    check_existing_before_post: bool = False,
) -> tuple[int | None, int | None]:
    """Post a PR comment idempotently: never re-POST after a transient failure without confirming absence."""
    raw_bot_uid = state.get("bot_user_id") if isinstance(state, Mapping) else None
    expected_bot_uid = (
        raw_bot_uid if isinstance(raw_bot_uid, int) and not isinstance(raw_bot_uid, bool) and raw_bot_uid > 0 else None
    )
    expected_bot_login = str(state.get("bot_login") or "").strip() if isinstance(state, Mapping) else ""

    if check_existing_before_post:
        pre_verdict, pre_existing = _find_existing_matching_comment(
            rest_client,
            app_token,
            target_repo,
            pr_number,
            final_body,
            expected_bot_user_id=expected_bot_uid,
            expected_bot_login=expected_bot_login,
            since_iso="",
        )
        if pre_verdict == "found" and pre_existing is not None:
            _log_info(
                f"Recovered existing comment #{pre_existing.get('id')} on {target_repo}#{pr_number} "
                "before resuming publish; skipping duplicate POST.",
                secrets,
            )
            return _extract_posted_comment_meta(pre_existing, state)
        if pre_verdict == "uncertain":
            raise GitHubClientError(
                f"Could not verify existing comments on {target_repo}#{pr_number} before resuming comment publish."
            )

    max_attempts = max(1, int(getattr(rest_client, "max_retries", 3)))
    backoff_s = max(0.0, float(getattr(rest_client, "retry_backoff_s", 1.0)))
    since_iso = (
        datetime.now(timezone.utc) - timedelta(seconds=_COMMENT_DEDUP_SINCE_SKEW_S)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    for attempt in range(1, max_attempts + 1):
        try:
            _, post_raw = rest_client._rest_request(
                "POST",
                f"/repos/{target_repo}/issues/{pr_number}/comments",
                app_token,
                payload={"body": final_body},
                retry=False,
            )
            try:
                posted = json.loads(post_raw) if post_raw else None
            except (json.JSONDecodeError, TypeError):
                posted = None
            return _extract_posted_comment_meta(posted, state)
        except GitHubClientError as exc:
            if not is_retryable_github_error(exc):
                raise
            wait_s = backoff_s * attempt if attempt < max_attempts else backoff_s
            if wait_s > 0:
                time.sleep(wait_s)
            verdict, existing = _find_existing_matching_comment(
                rest_client,
                app_token,
                target_repo,
                pr_number,
                final_body,
                expected_bot_user_id=expected_bot_uid,
                expected_bot_login=expected_bot_login,
                since_iso=since_iso,
            )
            if verdict == "found" and existing is not None:
                _log_info(
                    f"Recovered existing comment #{existing.get('id')} on {target_repo}#{pr_number} "
                    "after transient POST error; skipping duplicate POST.",
                    secrets,
                )
                return _extract_posted_comment_meta(existing, state)
            if verdict == "absent" and attempt < max_attempts:
                _log_info(
                    f"Transient GitHub error posting comment on {target_repo}#{pr_number} "
                    f"(attempt {attempt}/{max_attempts}); verified absent, retrying POST.",
                    secrets,
                )
                continue
            raise

    return None, None


def _find_existing_open_pr_for_branch(
    rest_client: GitHubClient,
    token: str,
    target_repo: str,
    fork_repo: str,
    mirror_branch: str,
    target_base: str,
) -> tuple[str, tuple[int, str] | None]:
    """Look up an already-opened PR for fork_repo:mirror_branch -> target_base.

    Returns ("found", (pr_num, pr_url)), ("absent", None), or ("uncertain", None).
    """
    fork_owner = fork_repo.split("/", 1)[0]
    head_spec = f"{fork_owner}:{mirror_branch}"
    path = (
        f"/repos/{target_repo}/pulls?state=open"
        f"&head={quote(head_spec, safe=':')}"
        f"&base={quote(target_base, safe='')}"
        "&per_page=10"
    )
    try:
        status, raw = rest_client._rest_request("GET", path, token, retry=True)
    except GitHubClientError:
        return "uncertain", None
    if status != 200:
        return "uncertain", None
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return "uncertain", None
    if not isinstance(items, list):
        return "uncertain", None

    fork_repo_low = fork_repo.lower()
    fork_owner_low = fork_owner.lower()
    for pr_item in items:
        if not isinstance(pr_item, Mapping):
            continue
        state_val = str(pr_item.get("state") or "open").strip().lower()
        if state_val != "open":
            continue
        pnum = pr_item.get("number")
        if isinstance(pnum, bool) or not isinstance(pnum, int) or pnum <= 0:
            continue
        head_obj = _as_mapping(pr_item.get("head"))
        base_obj = _as_mapping(pr_item.get("base"))
        if str(head_obj.get("ref") or "").strip() != mirror_branch:
            continue
        base_ref_val = str(base_obj.get("ref") or "").strip()
        if base_ref_val and base_ref_val != target_base:
            continue
        head_repo_full = str(_as_mapping(head_obj.get("repo")).get("full_name") or "").strip().lower()
        head_user_login = str(_as_mapping(head_obj.get("user")).get("login") or "").strip().lower()
        if head_repo_full:
            if head_repo_full != fork_repo_low:
                continue
        elif head_user_login != fork_owner_low:
            continue
        pr_url = str(pr_item.get("html_url") or f"https://github.com/{target_repo}/pull/{pnum}")
        return "found", (pnum, pr_url)
    return "absent", None


def _create_pr_idempotent(
    rest_client: GitHubClient,
    app_token: str,
    target_repo: str,
    fork_repo: str,
    mirror_branch: str,
    target_base: str,
    pr_payload: Mapping[str, Any],
    *,
    secrets: Sequence[str] = (),
) -> tuple[int, str]:
    """Create a PR idempotently, recovering the created PR on 5xx/network/422-already-exists."""
    max_attempts = max(1, int(getattr(rest_client, "max_retries", 3)))
    backoff_s = max(0.0, float(getattr(rest_client, "retry_backoff_s", 1.0)))

    for attempt in range(1, max_attempts + 1):
        try:
            _, created_raw = rest_client._rest_request(
                "POST",
                f"/repos/{target_repo}/pulls",
                app_token,
                payload=pr_payload,
                retry=False,
            )
            created = json.loads(created_raw)
            pr_num = int(created["number"])
            pr_url = str(created.get("html_url") or f"https://github.com/{target_repo}/pull/{pr_num}")
            return pr_num, pr_url
        except GitHubClientError as exc:
            if is_github_http_status(exc, 422):
                verdict, existing = _find_existing_open_pr_for_branch(
                    rest_client, app_token, target_repo, fork_repo, mirror_branch, target_base
                )
                if verdict == "found" and existing is not None:
                    _log_info(
                        f"Recovered existing open PR #{existing[0]} for {fork_repo}:{mirror_branch} "
                        "after HTTP 422; continuing to comment/labels.",
                        secrets,
                    )
                    return existing
                raise
            if not is_retryable_github_error(exc):
                raise
            wait_s = backoff_s * attempt if attempt < max_attempts else backoff_s
            if wait_s > 0:
                time.sleep(wait_s)
            verdict, existing = _find_existing_open_pr_for_branch(
                rest_client, app_token, target_repo, fork_repo, mirror_branch, target_base
            )
            if verdict == "found" and existing is not None:
                _log_info(
                    f"Recovered existing open PR #{existing[0]} for {fork_repo}:{mirror_branch} "
                    "after transient POST error; skipping duplicate PR creation.",
                    secrets,
                )
                return existing
            if verdict == "absent" and attempt < max_attempts:
                continue
            raise

    raise GitHubClientError(f"Failed to create pull request on {target_repo}.")


def _post_upstream_pr_comment_and_labels(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    app_token: str,
    rest_client: GitHubClient,
    pr_num: int,
    audit_markdown: str,
    help_wanted: bool,
    upstream_labels: Sequence[Mapping[str, str]],
    marker_head_sha: str = "",
    prior_comment_id: int | None = None,
    collapse_prior: bool = False,
    secrets: Sequence[str] = (),
    state: dict[str, Any] | None = None,
    check_existing_before_post: bool = False,
) -> int | None:
    """Post the audit comment and attach upstream + review labels to an already-created PR."""
    marker = _format_review_comment_marker(pr_num, marker_head_sha) if marker_head_sha else ""
    safe_body = neutralize_github_refs(audit_markdown)
    max_body = max(0, cfg.pipeline.max_comment_chars - len(marker))
    final_body = marker + safe_body[:max_body]
    comment_id, bot_user_id = _post_comment_idempotent(
        rest_client,
        app_token,
        ds.target_repo,
        pr_num,
        final_body,
        state=state,
        secrets=secrets,
        check_existing_before_post=check_existing_before_post,
    )

    labels_to_attach: list[dict[str, str]] = [dict(x) for x in upstream_labels]
    seen_lower = {x["name"].lower() for x in labels_to_attach}
    for extra in (
        cfg.repository.reviewed_label,
        *(
            (cfg.repository.help_wanted_label,)
            if help_wanted
            and cfg.repository.help_wanted_label
            and cfg.repository.help_wanted_label.lower() not in seen_lower
            else ()
        ),
    ):
        if extra and extra.lower() not in seen_lower:
            color, desc = _DEFAULT_LABEL_STYLES.get(extra.lower(), ("ededed", ""))
            labels_to_attach.append({"name": extra, "color": color, "description": desc})
            seen_lower.add(extra.lower())

    for lbl_obj in labels_to_attach:
        try:
            _ensure_label_rest(rest_client, app_token, ds.target_repo, lbl_obj)
        except GitHubClientError:
            pass

    if labels_to_attach:
        try:
            rest_client._rest_request(
                "POST",
                f"/repos/{ds.target_repo}/issues/{pr_num}/labels",
                app_token,
                payload={"labels": [x["name"] for x in labels_to_attach]},
                retry=True,
            )
        except GitHubClientError:
            pass

    has_prior_id = (
        isinstance(prior_comment_id, int)
        and not isinstance(prior_comment_id, bool)
        and prior_comment_id > 0
    )
    if comment_id is not None and bot_user_id is not None and (has_prior_id or collapse_prior):
        try:
            _collapse_superseded_target_pr_reviews(
                cfg,
                ds,
                app_token=app_token,
                rest_client=rest_client,
                pr_number=pr_num,
                new_comment_id=comment_id,
                bot_user_id=bot_user_id,
                prior_comment_id=prior_comment_id if has_prior_id else None,
                should_scan_legacy=collapse_prior and not has_prior_id,
            )
        except Exception as exc:
            _log_err(
                f"Warning: failed to collapse superseded review(s) on {ds.target_repo}#{pr_num}: {_format_exc(exc)}",
                secrets,
            )
    return comment_id


def _publish_branch_and_pr(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    fork_token: str,
    app_token: str,
    rest_client: GitHubClient,
    mode: str,
    head_sha: str,
    target_base_sha: str,
    mirror_branch: str,
    cherry_commit_sha: str,
    cherry_tree_sha: str,
    cherry_msg: str,
    pr_title: str,
    pr_body: str,
    audit_markdown: str,
    help_wanted: bool,
    upstream_labels: Sequence[Mapping[str, str]],
    existing_pr_number: int | None = None,
    existing_pr_url: str = "",
    on_pr_created: Callable[[int, str], None] | None = None,
    draft: bool = False,
    marker_head_sha: str = "",
    on_comment_posted: Callable[[int, int | None], None] | None = None,
    secrets: Sequence[str] = (),
    state: dict[str, Any] | None = None,
) -> str:
    """Push PR branch to fork preserving original commits & authors, open PR on target_repo, post audit & labels."""
    resuming_existing = False
    if isinstance(existing_pr_number, int) and not isinstance(existing_pr_number, bool) and existing_pr_number > 0:
        resuming_existing = True
        pr_num = existing_pr_number
        pr_url = existing_pr_url or f"https://github.com/{ds.target_repo}/pull/{pr_num}"
    else:
        clone_dir = cfg.repository.clone_dir
        fork_url = f"https://github.com/{ds.fork_repo}.git"
        push_env = _git_auth_env_for_url(fork_url, fork_token)

        push_sha = head_sha if mode == "fast_path" else cherry_commit_sha
        run_git(
            ["push", "--force", "--", fork_url, f"{push_sha}:refs/heads/{mirror_branch}"],
            cwd=clone_dir,
            env=push_env,
            timeout_s=180.0,
        )

        fork_owner = ds.fork_repo.split("/", 1)[0]
        pr_payload: dict[str, Any] = {
            "title": pr_title,
            "head": f"{fork_owner}:{mirror_branch}",
            "base": ds.target_base,
            "body": pr_body,
            "maintainer_can_modify": False,
        }
        if draft:
            pr_payload["draft"] = True
        pr_num, pr_url = _create_pr_idempotent(
            rest_client,
            app_token,
            ds.target_repo,
            ds.fork_repo,
            mirror_branch,
            ds.target_base,
            pr_payload,
            secrets=secrets,
        )
        if on_pr_created is not None:
            on_pr_created(pr_num, pr_url)

    comment_id = _post_upstream_pr_comment_and_labels(
        cfg,
        ds,
        app_token=app_token,
        rest_client=rest_client,
        pr_num=pr_num,
        audit_markdown=audit_markdown,
        help_wanted=help_wanted,
        upstream_labels=upstream_labels,
        marker_head_sha=marker_head_sha,
        secrets=secrets,
        state=state,
        check_existing_before_post=resuming_existing,
    )
    if on_comment_posted is not None:
        on_comment_posted(pr_num, comment_id)
    return pr_url


_MAX_OPEN_PR_SCAN_PAGES = 5
_MAX_AUTO_DROP_COMMENT_SCAN_PAGES = 5


def _load_recent_target_prs(
    rest_client: GitHubClient,
    read_token: str,
    target_repo: str,
    *,
    out_error: list[bool] | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent PRs (open and closed) on target_repo for branch-prefix-agnostic dedup."""
    try:
        status, raw = rest_client._rest_request(
            "GET",
            f"/repos/{target_repo}/pulls?state=all&sort=created&direction=desc&per_page=100",
            read_token,
            retry=False,
        )
        if status == 200:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)]
    except (GitHubClientError, json.JSONDecodeError):
        pass
    if out_error is not None:
        out_error.append(True)
    return []


_OPEN_PR_FILES_CACHE_FILE = "open_pr_files_cache.json"
_MAX_OPEN_PR_FILES_CACHE_BYTES = 2 * 1024 * 1024


def _load_open_target_prs(
    rest_client: GitHubClient,
    read_token: str,
    target_repo: str,
    fallback_recent_prs: Sequence[Mapping[str, Any]] = (),
    *,
    dry_run: bool = False,
    recent_fetch_failed: bool = False,
    out_complete: list[bool] | None = None,
) -> list[dict[str, Any]]:
    """Return currently open PRs on target_repo without burning extra API calls when state=all is complete."""
    del dry_run  # Read-only GETs must behave consistently in live and --dry-run runs.
    if recent_fetch_failed:
        if out_complete is not None:
            out_complete.append(False)
        return []

    if len(fallback_recent_prs) >= 100:
        collected: list[dict[str, Any]] = []
        seen_nums: set[int] = set()
        complete = False
        for page in range(1, _MAX_OPEN_PR_SCAN_PAGES + 1):
            page_suffix = "" if page == 1 else f"&page={page}"
            try:
                status, raw = rest_client._rest_request(
                    "GET",
                    f"/repos/{target_repo}/pulls?state=open&sort=created&direction=desc&per_page=100{page_suffix}",
                    read_token,
                    retry=False,
                )
            except GitHubClientError:
                complete = False
                break
            if status != 200:
                complete = False
                break
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                complete = False
                break
            if not isinstance(parsed, list):
                complete = False
                break
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                pnum = item.get("number")
                if isinstance(pnum, int) and not isinstance(pnum, bool) and pnum > 0:
                    if pnum in seen_nums:
                        continue
                    seen_nums.add(pnum)
                collected.append(item)
            if len(parsed) < 100:
                complete = True
                break

        if not complete:
            for pr in fallback_recent_prs:
                if not isinstance(pr, Mapping) or str(pr.get("state") or "").lower() != "open":
                    continue
                pnum = pr.get("number")
                if isinstance(pnum, int) and not isinstance(pnum, bool) and pnum > 0:
                    if pnum in seen_nums:
                        continue
                    seen_nums.add(pnum)
                collected.append(dict(pr))

        if out_complete is not None:
            out_complete.append(complete)
        return collected

    if out_complete is not None:
        out_complete.append(True)
    return [
        dict(pr)
        for pr in fallback_recent_prs
        if isinstance(pr, Mapping) and str(pr.get("state") or "").lower() == "open"
    ]


def _refresh_open_pr_files_cache(
    work_dir: Path,
    rest_client: GitHubClient,
    read_token: str,
    target_repo: str,
    target_base: str,
    open_prs: Sequence[Mapping[str, Any]],
    *,
    dry_run: bool = False,
    clone_dir: Path | None = None,
) -> dict[int, dict[str, Any]]:
    """Maintain a head_sha-keyed cache of changed files and upstream SHA per open PR on target_repo."""
    cache_path = Path(work_dir) / _OPEN_PR_FILES_CACHE_FILE
    cached_raw: dict[str, dict[str, Any]] = {}
    try:
        if cache_path.is_file() and not cache_path.is_symlink():
            if cache_path.stat().st_size <= _MAX_OPEN_PR_FILES_CACHE_BYTES:
                loaded = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    for k, v in loaded.items():
                        if isinstance(k, str) and isinstance(v, dict):
                            cached_raw[k] = v
    except (OSError, json.JSONDecodeError):
        cached_raw = {}

    next_cache: dict[str, dict[str, Any]] = {}
    index: dict[int, dict[str, Any]] = {}
    dirty = False
    target_base_norm = (target_base or "").strip()

    for pr in open_prs:
        if str(pr.get("state") or "open").lower() != "open":
            continue
        pr_num = pr.get("number")
        if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0:
            continue
        base_obj = _as_mapping(pr.get("base"))
        base_ref = str(base_obj.get("ref") or "").strip()
        if target_base_norm and base_ref and base_ref != target_base_norm:
            continue
        head_obj = _as_mapping(pr.get("head"))
        head_sha = str(head_obj.get("sha") or "").strip().lower()
        if not _SHA40_RE.fullmatch(head_sha):
            continue
        title = str(pr.get("title") or "").strip()
        is_draft = bool(pr.get("draft", False))
        extracted_up_sha = extract_upstream_sha_from_pr(pr, clone_dir)

        pr_key = str(pr_num)
        prev = cached_raw.get(pr_key)
        files: list[str] | None = None
        effective_up_sha = extracted_up_sha
        if (
            isinstance(prev, dict)
            and str(prev.get("head_sha") or "").strip().lower() == head_sha
            and isinstance(prev.get("files"), list)
        ):
            files = [str(f).strip() for f in prev["files"] if isinstance(f, str) and str(f).strip()]
            prev_up_sha = str(prev.get("upstream_sha") or "").strip().lower()
            if not effective_up_sha and _SHA40_RE.fullmatch(prev_up_sha):
                effective_up_sha = prev_up_sha
            if (
                prev.get("title") != title
                or bool(prev.get("draft", False)) != is_draft
                or "upstream_sha" not in prev
                or (effective_up_sha and prev_up_sha != effective_up_sha)
            ):
                dirty = True
        elif not dry_run:
            try:
                f_status, f_raw = rest_client._rest_request(
                    "GET",
                    f"/repos/{target_repo}/pulls/{pr_num}/files?per_page=100",
                    read_token,
                    retry=False,
                )
                if f_status == 200:
                    parsed_files = json.loads(f_raw)
                    if isinstance(parsed_files, list):
                        files = sorted(
                            {
                                str(item.get("filename") or "").strip().replace("\\", "/").lstrip("./")
                                for item in parsed_files
                                if isinstance(item, Mapping) and str(item.get("filename") or "").strip()
                            }
                        )
                        dirty = True
            except (GitHubClientError, json.JSONDecodeError):
                files = None

        if files is None:
            continue
        rec = {
            "head_sha": head_sha,
            "title": title[:256],
            "draft": is_draft,
            "upstream_sha": effective_up_sha,
            "files": files,
        }
        next_cache[pr_key] = rec
        if files:
            index[pr_num] = {
                "number": pr_num,
                "head_sha": head_sha,
                "title": rec["title"],
                "draft": is_draft,
                "upstream_sha": effective_up_sha,
                "files": frozenset(files),
            }

    if set(next_cache.keys()) != set(cached_raw.keys()):
        dirty = True

    if dirty and not dry_run:
        try:
            atomic_write_json(cache_path, next_cache, mode=0o600, sort_keys=True)
        except OSError:
            pass

    return index


def _changed_files_in_range(clone_dir: Path, base_sha: str, head_sha: str) -> list[str]:
    """Return repo-relative files changed in base_sha..head_sha without raising."""
    if not base_sha or not head_sha or base_sha.lower() == head_sha.lower():
        return []
    proc = run_git(
        ["-c", "core.quotePath=false", "diff", "--name-only", f"{base_sha}..{head_sha}"],
        cwd=clone_dir,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return []
    return [
        ln.strip().replace("\\", "/").lstrip("./")
        for ln in proc.stdout.splitlines()
        if ln.strip()
    ]


_SHA_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _safe_read_reviewed_pr_refs(clone_dir: Path, pr_number: int) -> dict[str, str | None]:
    if (
        isinstance(pr_number, bool)
        or not isinstance(pr_number, int)
        or pr_number <= 0
        or not (Path(clone_dir) / ".git").exists()
    ):
        return {"head": None, "base": None}
    try:
        return read_reviewed_pr_refs(Path(clone_dir), pr_number)
    except Exception:
        return {"head": None, "base": None}


def _safe_pin_reviewed_pr_refs(
    clone_dir: Path,
    pr_number: int | None,
    head_sha: str,
    base_sha: str = "",
) -> bool:
    if (
        pr_number is None
        or isinstance(pr_number, bool)
        or not isinstance(pr_number, int)
        or pr_number <= 0
    ):
        return False
    cleaned_head = (head_sha or "").strip()
    if not _SHA_HEX_RE.fullmatch(cleaned_head):
        return False
    if not (Path(clone_dir) / ".git").exists():
        return False
    cleaned_base = (base_sha or "").strip()
    valid_base = cleaned_base if _SHA_HEX_RE.fullmatch(cleaned_base) else ""
    try:
        return pin_reviewed_pr_refs(Path(clone_dir), pr_number, cleaned_head, base_sha=valid_base)
    except Exception:
        return False


def _safe_prune_closed_reviewed_pr_refs(clone_dir: Path, open_pr_numbers: set[int]) -> int:
    if not (Path(clone_dir) / ".git").exists():
        return 0
    try:
        return prune_closed_reviewed_pr_refs(Path(clone_dir), open_pr_numbers)
    except Exception:
        return 0


def _safe_build_previous_review_delta(
    clone_dir: Path,
    *,
    prev_head_sha: str = "",
    prev_base_sha: str = "",
    new_head_sha: str = "",
    new_base_sha: str = "",
    prior_review_body: str = "",
) -> str:
    if not (Path(clone_dir) / ".git").exists() and not (prior_review_body or "").strip():
        return ""
    try:
        return build_previous_review_delta(
            Path(clone_dir),
            prev_head_sha=prev_head_sha,
            prev_base_sha=prev_base_sha,
            new_head_sha=new_head_sha,
            new_base_sha=new_base_sha,
            prior_review_body=prior_review_body,
        )
    except Exception:
        return ""


def _fetch_prior_review_body_by_id(
    rest_client: GitHubClient,
    token: str,
    target_repo: str,
    comment_id: int | None,
) -> str:
    """Fetch a single previously posted bot review comment by ID (no-op when comment_id is None)."""
    if (
        isinstance(comment_id, bool)
        or not isinstance(comment_id, int)
        or comment_id <= 0
        or not target_repo
    ):
        return ""
    try:
        status, raw = rest_client._rest_request(
            "GET",
            f"/repos/{target_repo}/issues/comments/{comment_id}",
            token,
            retry=False,
            accept_statuses=frozenset({404}),
        )
        if status != 200 or not raw:
            return ""
        data = json.loads(raw)
        if isinstance(data, Mapping):
            body = data.get("body")
            if isinstance(body, str):
                return body
    except Exception:
        return ""
    return ""


def format_compact_overlap_line(
    open_pr_index: Mapping[int, Mapping[str, Any]] | Sequence[Mapping[str, Any]],
    changed_files: Sequence[str],
    *,
    clone_dir: Path | None = None,
    upstream_base_sha: str = "",
    blocked_sha: str = "",
    exclude_pr_number: int | None = None,
    max_prs: int = 3,
) -> str:
    """Format a compact one-line open-PR overlap summary using strictly local #N references."""
    if not open_pr_index or max_prs <= 0:
        return ""

    index_map: dict[int, Mapping[str, Any]] = {}
    if isinstance(open_pr_index, Mapping):
        for pr_num, meta in open_pr_index.items():
            if (
                isinstance(pr_num, int)
                and not isinstance(pr_num, bool)
                and pr_num > 0
                and isinstance(meta, Mapping)
            ):
                index_map[pr_num] = meta
    else:
        for meta in open_pr_index:
            if not isinstance(meta, Mapping):
                continue
            raw_pr_num = meta.get("number")
            if isinstance(raw_pr_num, int) and not isinstance(raw_pr_num, bool) and raw_pr_num > 0:
                index_map[raw_pr_num] = meta

    if not index_map:
        return ""

    norm_changed = {
        str(f).strip().replace("\\", "/").lstrip("./")
        for f in changed_files
        if isinstance(f, str) and str(f).strip()
    }
    if not norm_changed:
        return ""

    ancestor_dist: dict[int, int] = {}
    if (
        clone_dir is not None
        and (Path(clone_dir) / ".git").exists()
        and str(upstream_base_sha or "").strip()
    ):
        try:
            anc_pairs = find_upstream_ancestor_prs(
                Path(clone_dir),
                str(upstream_base_sha).strip(),
                index_map,
                blocked_sha=blocked_sha,
            )
            ancestor_dist = {pr_num: dist for pr_num, dist in anc_pairs}
        except Exception:
            ancestor_dist = {}

    rows: list[tuple[int, int, int, int, list[str]]] = []
    for pr_num, meta in index_map.items():
        if exclude_pr_number is not None and pr_num == exclude_pr_number:
            continue
        raw_files = meta.get("files") or ()
        pr_files = sorted(
            {
                str(f).strip().replace("\\", "/").lstrip("./")
                for f in raw_files
                if isinstance(f, str) and str(f).strip()
            }
        )
        overlap = sorted(norm_changed & set(pr_files))
        if not overlap:
            continue
        is_anc = pr_num in ancestor_dist
        rows.append(
            (
                0 if is_anc else 1,
                -len(overlap),
                ancestor_dist.get(pr_num, 0),
                pr_num,
                overlap,
            )
        )

    if not rows:
        return ""

    rows.sort(key=lambda row: (row[0], row[1], row[2], row[3]))
    items: list[str] = []
    for _, _, _, pr_num, dfiles in rows[:max_prs]:
        if dfiles:
            first_file = dfiles[0].replace("`", "'")
            if len(dfiles) > 1:
                extra = len(dfiles) - 1
                file_word = "file" if extra == 1 else "files"
                items.append(f"#{pr_num} (`{first_file}`, +{extra} {file_word})")
            else:
                items.append(f"#{pr_num} (`{first_file}`)")
        else:
            items.append(f"#{pr_num}")

    summary = ", ".join(items)
    if len(rows) > max_prs:
        summary += f" (+{len(rows) - max_prs} more)"
    return summary


def _format_overlapping_open_prs(
    open_pr_index: Mapping[int, Mapping[str, Any]] | None,
    changed_files: Sequence[str],
    *,
    exclude_pr_number: int | None = None,
    max_prs: int = 10,
    max_bytes: int = 4_096,
    clone_dir: Path | None = None,
    upstream_base_sha: str = "",
    blocked_sha: str = "",
    max_ancestor_prs: int = 6,
) -> str:
    """Format open PRs on target_repo touching overlapping files and recent upstream-ancestor PRs."""
    if not open_pr_index:
        return ""
    norm_changed = {
        str(f).strip().replace("\\", "/").lstrip("./")
        for f in changed_files
        if isinstance(f, str) and str(f).strip()
    }
    has_ancestor_lookup = clone_dir is not None and bool(str(upstream_base_sha or "").strip())
    if not norm_changed and not has_ancestor_lookup:
        return ""

    matches: list[tuple[int, int, int, int, str, bool, list[str]]] = []
    if norm_changed:
        for pr_num, meta in open_pr_index.items():
            if exclude_pr_number is not None and pr_num == exclude_pr_number:
                continue
            raw_files = meta.get("files")
            if not raw_files:
                continue
            pr_files = set(raw_files)
            overlap = sorted(norm_changed & pr_files)
            if not overlap:
                continue
            src_overlap = sum(1 for f in overlap if f.startswith("src/"))
            is_draft = bool(meta.get("draft", False))
            title = str(meta.get("title") or "").strip()
            matches.append((1 if is_draft else 0, -src_overlap, -len(overlap), pr_num, title, is_draft, overlap))

    matches.sort(key=lambda row: (row[0], row[1], row[2], row[3]))
    shown_matches = matches[:max_prs]
    shown_pr_nums = {row[3] for row in shown_matches}

    ancestor_rows: list[tuple[int, int, int, int, str, bool, list[str]]] = []
    if has_ancestor_lookup and max_ancestor_prs > 0:
        if clone_dir is None:
            raise RuntimeError("clone_dir must not be None when ancestor lookup is enabled")
        ancestor_pairs = find_upstream_ancestor_prs(
            clone_dir,
            upstream_base_sha,
            open_pr_index,
            blocked_sha=blocked_sha,
        )
        for pr_num, distance in ancestor_pairs:
            if exclude_pr_number is not None and pr_num == exclude_pr_number:
                continue
            if pr_num in shown_pr_nums:
                continue
            anc_meta = open_pr_index.get(pr_num)
            if not isinstance(anc_meta, Mapping):
                continue
            anc_files = sorted(
                {
                    str(f).strip().replace("\\", "/").lstrip("./")
                    for f in (anc_meta.get("files") or ())
                    if isinstance(f, str) and str(f).strip()
                }
            )
            touches_src_header = any(
                f.startswith("src/") and f.endswith((".h", ".hh", ".hpp", ".hxx"))
                for f in anc_files
            )
            is_draft = bool(anc_meta.get("draft", False))
            title = str(anc_meta.get("title") or "").strip()
            ancestor_rows.append(
                (
                    1 if is_draft else 0,
                    0 if touches_src_header else 1,
                    distance,
                    pr_num,
                    title,
                    is_draft,
                    anc_files,
                )
            )
        ancestor_rows.sort(key=lambda row: (row[0], row[1], row[2], row[3]))
        ancestor_rows = ancestor_rows[:max_ancestor_prs]

    if not shown_matches and not ancestor_rows:
        return ""

    lines: list[str] = []
    if shown_matches:
        lines.append(
            "Open PRs on the target branch touching overlapping files (possible unmerged prerequisites):"
        )
        for _, _, _, pr_num, title, is_draft, overlap in shown_matches:
            state_tag = "Draft" if is_draft else "Ready"
            clean_title = neutralize_github_refs(" ".join(title.split()))[:140]
            shown = ", ".join(f"`{f}`" for f in overlap[:8])
            extra = f", +{len(overlap) - 8} more" if len(overlap) > 8 else ""
            lines.append(
                f"- PR #{pr_num} [{state_tag}]: {clean_title} — overlapping files ({len(overlap)}): {shown}{extra}"
            )

    if ancestor_rows:
        if lines:
            lines.append("")
            lines.append("Recent open upstream-ancestor PRs (possible header/API prerequisites):")
        else:
            lines.append(
                "Recent open upstream-ancestor PRs on the target branch (possible header/API prerequisites):"
            )
        for _, _, distance, pr_num, title, is_draft, anc_files in ancestor_rows:
            state_tag = "Draft" if is_draft else "Ready"
            clean_title = neutralize_github_refs(" ".join(title.split()))[:140]
            key_files = sorted(
                anc_files,
                key=lambda f: (0 if (f.startswith("src/") and f.endswith((".h", ".hh", ".hpp", ".hxx"))) else 1, f),
            )
            if key_files:
                shown = ", ".join(f"`{f}`" for f in key_files[:6])
                extra = f", +{len(key_files) - 6} more" if len(key_files) > 6 else ""
                files_note = f" — files ({len(key_files)}): {shown}{extra}"
            else:
                files_note = ""
            lines.append(
                f"- PR #{pr_num} [{state_tag}] (upstream distance={distance}): {clean_title}{files_note}"
            )

    text = "\n".join(lines)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        suffix = "\n... [truncated]"
        budget = max(0, max_bytes - len(suffix.encode("utf-8")))
        text = encoded[:budget].decode("utf-8", errors="ignore").rstrip() + suffix
    return text


def _find_existing_target_pr(
    rest_client: GitHubClient,
    read_token: str,
    target_repo: str,
    *,
    fork_owner: str,
    mirror_branch: str,
    sha: str,
    recent_prs: Sequence[Mapping[str, Any]],
    trusted_authors: Sequence[str] = (),
    trusted_author_associations: Sequence[str] = (),
) -> str:
    """Return existing PR URL on target_repo matching branch, short SHA suffix, or trusted commit URL."""
    short_sha = sha[:12].lower()
    commit_url = f"https://github.com/bitcoin/bitcoin/commit/{sha}".lower()
    owner_low = fork_owner.lower()
    trusted_set = {a.strip().lower() for a in trusted_authors if isinstance(a, str) and a.strip()}
    trusted_assocs = {a.strip().upper() for a in trusted_author_associations if isinstance(a, str) and a.strip()}

    for pr in recent_prs:
        head = _as_mapping(pr.get("head"))
        head_ref = str(head.get("ref") or "").strip()
        head_user = _as_mapping(head.get("user"))
        head_login = str(head_user.get("login") or "").strip().lower()
        if head_login == owner_low and head_ref:
            ref_low = head_ref.lower()
            if (
                ref_low == mirror_branch.lower()
                or ref_low.endswith(f"-{short_sha}")
                or ref_low.endswith(f"/{short_sha}")
            ):
                return str(pr.get("html_url") or "")

        user = _as_mapping(pr.get("user"))
        author_login = str(user.get("login") or "").strip().lower()
        author_assoc = str(pr.get("author_association") or "").strip().upper()
        is_trusted_pr = (
            (head_login == owner_low)
            or (author_login in trusted_set)
            or (bool(author_assoc) and author_assoc in trusted_assocs)
        )
        pr_state = str(pr.get("state") or "").strip().lower()
        is_closed_unmerged = pr_state == "closed" and not pr.get("merged_at")
        if is_trusted_pr and not (is_closed_unmerged and head_login != owner_low):
            body = str(pr.get("body") or "").lower()
            if commit_url in body:
                return str(pr.get("html_url") or "")

    # Fallback exact head query in case the PR is older than the 100 most recent PRs.
    encoded_head = quote(f"{fork_owner}:{mirror_branch}", safe=":")
    _, existing_raw = rest_client._rest_request(
        "GET",
        f"/repos/{target_repo}/pulls?state=all&head={encoded_head}&per_page=5",
        read_token,
        retry=False,
    )
    existing_list = json.loads(existing_raw)
    if isinstance(existing_list, list) and existing_list and isinstance(existing_list[0], dict):
        return str(existing_list[0].get("html_url") or "")
    return ""


def _increment_daily_review_count(state: dict[str, Any]) -> int:
    daily = _normalize_daily_reviews(state.get("daily_reviews"))
    daily["count"] = int(daily["count"]) + 1
    state["daily_reviews"] = daily
    return int(daily["count"])


def _select_target_pr_queue(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    recent_prs: Sequence[Mapping[str, Any]],
    pr_reviews: Mapping[str, Mapping[str, Any]],
    *,
    held_security_reviews: Sequence[Mapping[str, Any]] = (),
) -> list[tuple[int, str, dict[str, Any]]]:
    """Select eligible open target_repo PRs ordered by priority:
    - Tier 2: trusted_authors or own-fork bot PRs with queue_label (oldest PR first)
    - Tier 3: maintainer-labeled queue_label (`needs-audit`) from non-trusted/external authors (oldest PR first)
    """
    trusted_set = {a.lower() for a in ds.trusted_authors}
    trusted_assocs = {a.upper() for a in ds.trusted_author_associations}
    queue_lbl = cfg.repository.queue_label.lower()
    reviewed_lbl = cfg.repository.reviewed_label.lower()
    fork_repo_low = ds.fork_repo.strip().lower()
    fork_owner_low = fork_repo_low.split("/", 1)[0]
    hold_state = {
        "pr_reviews": pr_reviews,
        "held_security_reviews": list(held_security_reviews),
    }

    candidates: list[tuple[int, int, str, dict[str, Any]]] = []
    for pr in recent_prs:
        if str(pr.get("state") or "").lower() != "open":
            continue
        if pr.get("draft") is True:
            continue
        pr_num = pr.get("number")
        if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0:
            continue

        user = _as_mapping(pr.get("user"))
        author_login = str(user.get("login") or "").strip()
        user_type = str(user.get("type") or "").strip()
        is_bot = user_type.lower() == "bot" or author_login.lower().endswith("[bot]")

        raw_labels = _as_list(pr.get("labels"))
        label_names_low = {
            str(lbl.get("name") or "").strip().lower()
            for lbl in raw_labels
            if isinstance(lbl, Mapping) and str(lbl.get("name") or "").strip()
        }
        has_needs_audit = queue_lbl in label_names_low
        has_audited = bool(reviewed_lbl) and reviewed_lbl in label_names_low

        if is_bot and not has_needs_audit:
            continue

        head = _as_mapping(pr.get("head"))
        base = _as_mapping(pr.get("base"))
        head_sha = str(head.get("sha") or "").strip()
        base_sha = str(base.get("sha") or "").strip()
        base_ref = str(base.get("ref") or "").strip()
        if not _SHA40_RE.fullmatch(head_sha) or not _SHA40_RE.fullmatch(base_sha):
            continue
        if not base_ref or base_ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in base_ref):
            continue

        author_assoc = str(pr.get("author_association") or "").strip().upper()
        is_trusted_author = author_login.lower() in trusted_set
        is_trusted_assoc = bool(author_assoc) and author_assoc in trusted_assocs
        is_trusted = is_trusted_author or is_trusted_assoc
        pr_rec = pr_reviews.get(str(pr_num))
        last_head_sha = str(pr_rec.get("last_head_sha") or "") if isinstance(pr_rec, Mapping) else ""
        # Sticky responsible-disclosure hold: block held PR regardless of subsequent head_sha pushes.
        if _has_active_security_hold(hold_state, pr_number=pr_num):
            continue

        head_repo = _as_mapping(head.get("repo"))
        head_repo_full = str(head_repo.get("full_name") or "").strip().lower()
        head_user = _as_mapping(head.get("user"))
        head_login_low = str(head_user.get("login") or "").strip().lower()
        is_own_fork_pr = bool(
            (head_repo_full and head_repo_full == fork_repo_low)
            or (not head_repo_full and head_login_low and head_login_low == fork_owner_low)
        )

        if is_bot and has_needs_audit:
            if is_own_fork_pr or is_trusted:
                candidates.append((2, pr_num, "bot-re-audit", dict(pr)))
            else:
                candidates.append((3, pr_num, "needs-audit", dict(pr)))
        elif is_trusted:
            if has_needs_audit:
                eligible = True
            elif pr_rec is not None:
                # Re-review trusted PR automatically when author pushes new commits (bounded by max_reviews_per_pr).
                eligible = last_head_sha.lower() != head_sha.lower()
            else:
                eligible = not has_audited
            if eligible:
                if has_needs_audit:
                    reason = "trusted+needs-audit"
                elif is_trusted_author:
                    reason = "trusted-author"
                else:
                    reason = f"org-{author_assoc.lower()}"
                candidates.append((2, pr_num, reason, dict(pr)))
        elif has_needs_audit:
            candidates.append((3, pr_num, "needs-audit", dict(pr)))

    candidates.sort(key=lambda item: (item[0], item[1]))
    return [(tier, reason, pr_dict) for tier, _, reason, pr_dict in candidates]


def _checkout_target_pr_for_review(
    clone_dir: Path,
    *,
    target_url: str,
    pr_number: int,
    base_ref: str,
    base_sha: str,
    head_sha: str,
) -> tuple[str, str]:
    """Fetch PR head via refs/pull/<N>/head from target_url and verify against vetted head_sha."""
    run_git(
        [
            "fetch",
            "--",
            target_url,
            f"+refs/pull/{pr_number}/head:refs/remotes/target/pr-{pr_number}",
            f"+refs/heads/{base_ref}:refs/remotes/target/base-{base_ref}",
        ],
        cwd=clone_dir,
        timeout_s=300.0,
    )
    resolved_head = run_git(["rev-parse", f"refs/remotes/target/pr-{pr_number}"], cwd=clone_dir).stdout.strip()
    if not _SHA40_RE.fullmatch(resolved_head):
        raise RuntimeError(
            f"Fetched PR #{pr_number} ref did not resolve to a valid 40-char commit SHA ({resolved_head!r})."
        )
    expected_head = head_sha.strip()
    if _SHA40_RE.fullmatch(expected_head) and resolved_head.lower() != expected_head.lower():
        raise RuntimeError(
            f"PR #{pr_number} head moved between REST snapshot ({expected_head[:12]}) and git fetch "
            f"({resolved_head[:12]}); aborting to prevent TOCTOU race."
        )

    resolved_base = base_sha
    probe_base = run_git(["cat-file", "-e", f"{base_sha}^{{commit}}"], cwd=clone_dir, check=False)
    if probe_base.returncode != 0:
        resolved_base = run_git(["rev-parse", f"refs/remotes/target/base-{base_ref}"], cwd=clone_dir).stdout.strip()

    mb = run_git(["merge-base", resolved_base, resolved_head], cwd=clone_dir, check=False)
    diff_base = mb.stdout.strip() if mb.returncode == 0 and _SHA40_RE.fullmatch(mb.stdout.strip()) else resolved_base

    run_git(["checkout", "--detach", "--force", resolved_head], cwd=clone_dir)
    run_git(["clean", "-fdx"], cwd=clone_dir)
    return diff_base, resolved_head


def _format_review_comment_marker(pr_number: int, head_sha: str) -> str:
    short = head_sha.strip()[:12]
    if pr_number > 0 and short and re.fullmatch(r"[0-9a-fA-F]{7,12}", short):
        return f"<!-- review-bot-review pr={pr_number} head={short} -->\n"
    return ""


def _balance_details_tags(markdown: str) -> str:
    """Escape unmatched </details> tags and close unclosed fences/<details> outside code blocks."""
    return balance_markdown_closures(markdown)


def _wrap_superseded_review_body(old_body: str, *, max_chars: int = _GITHUB_HARD_COMMENT_CHARS) -> str:
    """Wrap an older bot review comment in a collapsible <details> block safely within max_chars."""
    if _SUPERSEDED_MARKER_RE.match(old_body):
        return old_body
    marker_match = _REVIEW_MARKER_RE.search(old_body)
    if marker_match:
        short_sha = marker_match.group(2)[:12]
        summary = f"Superseded automated review (commit <code>{short_sha}</code>) — click to expand"
    else:
        summary = "Superseded automated review — click to expand"

    header = f"{_SUPERSEDED_MARKER}\n<details>\n<summary>{summary}</summary>\n\n"
    footer = "\n\n</details>"
    trunc_note = "\n\n... [superseded review truncated]"
    cap = min(max(int(max_chars), 500), _GITHUB_HARD_COMMENT_CHARS)

    balanced_full = _balance_details_tags(old_body.strip())
    candidate = f"{header}{balanced_full}{footer}"
    if len(candidate) <= cap:
        return candidate

    body_src = old_body.strip()
    overhead = len(header) + len(trunc_note) + len(footer)
    budget = max(0, cap - overhead)
    for _ in range(4):
        sliced = body_src[:budget].rstrip()
        balanced = _balance_details_tags(sliced)
        wrapped = f"{header}{balanced}{trunc_note}{footer}"
        if len(wrapped) <= cap or budget == 0:
            return wrapped
        excess = len(wrapped) - cap
        budget = max(0, budget - excess - 16)
    return f"{header}{trunc_note.lstrip()}{footer}"


def _is_own_collapsible_review_comment(
    comment: Mapping[str, Any],
    *,
    target_repo: str,
    pr_number: int,
    new_comment_id: int,
    bot_user_id: int,
) -> bool:
    """Strictly verify a comment belongs to this PR, is authored by the GitHub App bot, and is an uncollapsed review."""
    cid = comment.get("id")
    if isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0 or cid == new_comment_id:
        return False

    user = comment.get("user")
    if not isinstance(user, Mapping):
        return False
    uid = user.get("id")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid != bot_user_id:
        return False
    if str(user.get("type") or "").strip().lower() != "bot":
        return False

    issue_url = str(comment.get("issue_url") or "").strip()
    expected_suffix = f"/repos/{target_repo.lower()}/issues/{pr_number}"
    try:
        issue_path = urlsplit(issue_url).path.rstrip("/").lower()
    except ValueError:
        return False
    if not issue_path.endswith(expected_suffix):
        return False

    body = comment.get("body")
    if not isinstance(body, str) or not body.strip():
        return False
    if _SUPERSEDED_MARKER_RE.match(body):
        return False
    return bool(_REVIEW_MARKER_RE.search(body) or _LEGACY_REVIEW_MARKER in body)


def _collapse_superseded_target_pr_reviews(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    app_token: str,
    rest_client: GitHubClient,
    pr_number: int,
    new_comment_id: int,
    bot_user_id: int,
    prior_comment_id: int | None = None,
    should_scan_legacy: bool = False,
) -> int:
    """Best-effort collapse older bot reviews on pr_number via REST PATCH."""
    if (
        isinstance(new_comment_id, bool)
        or not isinstance(new_comment_id, int)
        or new_comment_id <= 0
        or isinstance(bot_user_id, bool)
        or not isinstance(bot_user_id, int)
        or bot_user_id <= 0
    ):
        return 0

    candidates: list[Mapping[str, Any]] = []
    seen_ids: set[int] = set()

    if (
        isinstance(prior_comment_id, int)
        and not isinstance(prior_comment_id, bool)
        and prior_comment_id > 0
        and prior_comment_id != new_comment_id
    ):
        status, raw = rest_client._rest_request(
            "GET",
            f"/repos/{ds.target_repo}/issues/comments/{prior_comment_id}",
            app_token,
            retry=False,
            accept_statuses=frozenset({404}),
        )
        if status == 200:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, Mapping):
                cid = parsed.get("id")
                if isinstance(cid, int) and not isinstance(cid, bool):
                    seen_ids.add(cid)
                candidates.append(parsed)

    if should_scan_legacy:
        for page in range(1, _MAX_COMMENT_SCAN_PAGES + 1):
            status, raw = rest_client._rest_request(
                "GET",
                f"/repos/{ds.target_repo}/issues/{pr_number}/comments?per_page=100&page={page}",
                app_token,
                retry=False,
            )
            if status != 200:
                break
            try:
                items = json.loads(raw)
            except json.JSONDecodeError:
                break
            if not isinstance(items, list) or not items:
                break
            for item in items:
                if not isinstance(item, Mapping):
                    continue
                cid = item.get("id")
                if isinstance(cid, int) and not isinstance(cid, bool):
                    if cid in seen_ids:
                        continue
                    seen_ids.add(cid)
                candidates.append(item)
            if len(items) < 100:
                break

    collapsed = 0
    for comment in candidates:
        if collapsed >= _MAX_SUPERSEDED_COLLAPSES_PER_CYCLE:
            break
        if not _is_own_collapsible_review_comment(
            comment,
            target_repo=ds.target_repo,
            pr_number=pr_number,
            new_comment_id=new_comment_id,
            bot_user_id=bot_user_id,
        ):
            continue
        old_id = int(comment["id"])
        wrapped = _wrap_superseded_review_body(
            str(comment["body"]),
            max_chars=cfg.pipeline.max_comment_chars,
        )
        try:
            rest_client._rest_request(
                "PATCH",
                f"/repos/{ds.target_repo}/issues/comments/{old_id}",
                app_token,
                payload={"body": wrapped},
                retry=False,
            )
            collapsed += 1
        except GitHubClientError:
            continue

    return collapsed


def _is_trusted_bot_identity(
    user: Mapping[str, Any],
    *,
    expected_bot_user_id: int | None = None,
    expected_bot_login: str = "",
    fork_owner: str = "",
) -> bool:
    """Verify a GitHub user object matches our App bot identity (or fork owner when configured)."""
    user_type = str(user.get("type") or "").strip().lower()
    login = str(user.get("login") or "").strip().lower()
    uid = user.get("id")
    valid_uid = uid if (isinstance(uid, int) and not isinstance(uid, bool) and uid > 0) else None
    fork_low = fork_owner.strip().lower()
    if fork_low and login == fork_low:
        return True
    if user_type != "bot":
        return False
    if (
        isinstance(expected_bot_user_id, int)
        and not isinstance(expected_bot_user_id, bool)
        and expected_bot_user_id > 0
    ):
        return valid_uid == expected_bot_user_id
    exp_login = expected_bot_login.strip().lower()
    if exp_login:
        return login == exp_login
    return True


def _record_observed_bot_identity(state: dict[str, Any] | None, user: Any) -> None:
    if state is None or not isinstance(user, Mapping):
        return
    if str(user.get("type") or "").strip().lower() != "bot":
        return
    uid = user.get("id")
    if isinstance(uid, int) and not isinstance(uid, bool) and uid > 0:
        state["bot_user_id"] = uid
    login = str(user.get("login") or "").strip()
    if login:
        state["bot_login"] = login


def _inspect_existing_target_pr_review_comments(
    rest_client: GitHubClient,
    token: str,
    target_repo: str,
    pr_number: int,
    head_sha: str,
    *,
    expected_bot_user_id: int | None = None,
    expected_bot_login: str = "",
    fork_owner: str = "",
    out_latest_body: list[str] | None = None,
) -> tuple[bool, bool, int | None]:
    """Check existing bot review comments on a target PR when local state has no record.

    Returns (already_reviewed_at_head, has_any_prior_review, latest_matched_comment_id).
    Only inspects verified own-bot (or fork-owner) comments so external users/bots cannot spoof markers.
    """
    short_head = head_sha.strip()[:12].lower()
    already_at_head = False
    has_any_prior = False
    matched_cid: int | None = None
    latest_uncollapsed_body = ""
    latest_any_body = ""

    for page in range(1, _MAX_COMMENT_SCAN_PAGES + 1):
        try:
            status, raw = rest_client._rest_request(
                "GET",
                f"/repos/{target_repo}/issues/{pr_number}/comments?per_page=100&page={page}",
                token,
                retry=False,
                accept_statuses=frozenset({404}),
            )
        except GitHubClientError:
            if out_latest_body is not None:
                chosen = latest_uncollapsed_body or latest_any_body
                if chosen:
                    out_latest_body.append(chosen)
            return False, has_any_prior, matched_cid
        if status != 200:
            break
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            break
        if not isinstance(items, list) or not items:
            break
        for item in items:
            if not isinstance(item, Mapping):
                continue
            user = item.get("user")
            if not isinstance(user, Mapping):
                continue
            if not _is_trusted_bot_identity(
                user,
                expected_bot_user_id=expected_bot_user_id,
                expected_bot_login=expected_bot_login,
                fork_owner=fork_owner,
            ):
                continue
            body = item.get("body")
            if not isinstance(body, str) or not body.strip():
                continue
            marker_match = _REVIEW_MARKER_RE.search(body)
            is_legacy = _LEGACY_REVIEW_MARKER in body
            if not marker_match and not is_legacy:
                continue
            has_any_prior = True
            latest_any_body = body
            if not _SUPERSEDED_MARKER_RE.match(body):
                latest_uncollapsed_body = body
            if marker_match and int(marker_match.group(1)) == pr_number:
                if marker_match.group(2)[:12].lower() == short_head:
                    already_at_head = True
                    cid = item.get("id")
                    if isinstance(cid, int) and not isinstance(cid, bool) and cid > 0:
                        matched_cid = cid
        if len(items) < 100:
            break

    if out_latest_body is not None:
        chosen = latest_uncollapsed_body or latest_any_body
        if chosen:
            out_latest_body.append(chosen)
    return already_at_head, has_any_prior, matched_cid


def _fetch_target_pr_by_number(
    rest_client: GitHubClient,
    token: str,
    target_repo: str,
    pr_number: int,
) -> dict[str, Any] | None:
    """Fetch a single PR object from target_repo by number (returns None on 404)."""
    status, raw = rest_client._rest_request(
        "GET",
        f"/repos/{target_repo}/pulls/{pr_number}",
        token,
        retry=True,
        accept_statuses=frozenset({200, 404}),
    )
    if status == 404 or not raw:
        return None
    data = json.loads(raw)
    return dict(data) if isinstance(data, Mapping) else None


def _post_target_pr_review_and_labels(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    app_token: str,
    rest_client: GitHubClient,
    pr_number: int,
    audit_markdown: str,
    help_wanted: bool,
    remove_queue_label: bool,
    head_sha: str = "",
    prior_comment_id: int | None = None,
    collapse_prior: bool = False,
    update_labels: bool = True,
    secrets: Sequence[str] = (),
    state: dict[str, Any] | None = None,
) -> int | None:
    marker = _format_review_comment_marker(pr_number, head_sha)
    safe_audit = neutralize_github_refs(audit_markdown)
    max_body = max(0, cfg.pipeline.max_comment_chars - len(marker))
    final_body = marker + safe_audit[:max_body]
    new_comment_id, bot_user_id = _post_comment_idempotent(
        rest_client,
        app_token,
        ds.target_repo,
        pr_number,
        final_body,
        state=state,
        secrets=secrets,
    )

    if update_labels:
        add_names: list[str] = []
        if cfg.repository.reviewed_label:
            add_names.append(cfg.repository.reviewed_label)
        if (
            help_wanted
            and cfg.repository.help_wanted_label
            and cfg.repository.help_wanted_label.lower() not in {n.lower() for n in add_names}
        ):
            add_names.append(cfg.repository.help_wanted_label)

        for lbl_name in add_names:
            color, desc = _DEFAULT_LABEL_STYLES.get(lbl_name.lower(), ("ededed", ""))
            try:
                _ensure_label_rest(
                    rest_client,
                    app_token,
                    ds.target_repo,
                    {"name": lbl_name, "color": color, "description": desc},
                )
            except GitHubClientError:
                pass

        if add_names:
            try:
                rest_client._rest_request(
                    "POST",
                    f"/repos/{ds.target_repo}/issues/{pr_number}/labels",
                    app_token,
                    payload={"labels": add_names},
                    retry=True,
                )
            except GitHubClientError:
                pass

        if remove_queue_label and cfg.repository.queue_label.lower() not in {n.lower() for n in add_names}:
            encoded_q = quote(cfg.repository.queue_label, safe="")
            try:
                rest_client._rest_request(
                    "DELETE",
                    f"/repos/{ds.target_repo}/issues/{pr_number}/labels/{encoded_q}",
                    app_token,
                    retry=True,
                    accept_statuses=frozenset({200, 204, 404}),
                )
            except GitHubClientError as exc:
                _log_err(
                    f"Warning: failed to remove label {cfg.repository.queue_label!r} from "
                    f"{ds.target_repo}#{pr_number}: {_format_exc(exc)}",
                    secrets,
                )

    has_prior_id = (
        isinstance(prior_comment_id, int)
        and not isinstance(prior_comment_id, bool)
        and prior_comment_id > 0
    )
    if new_comment_id is not None and bot_user_id is not None and (has_prior_id or collapse_prior):
        try:
            _collapse_superseded_target_pr_reviews(
                cfg,
                ds,
                app_token=app_token,
                rest_client=rest_client,
                pr_number=pr_number,
                new_comment_id=new_comment_id,
                bot_user_id=bot_user_id,
                prior_comment_id=prior_comment_id if has_prior_id else None,
                should_scan_legacy=collapse_prior and not has_prior_id,
            )
        except Exception as exc:
            _log_err(
                f"Warning: failed to collapse superseded review(s) on {ds.target_repo}#{pr_number}: {exc}",
                secrets,
            )

    return new_comment_id


_MAX_OPEN_PR_PAGES = 50


def _parse_github_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _list_open_fork_pr_refs(
    rest_client: GitHubClient,
    token: str,
    repo: str,
    *,
    fork_repo: str,
) -> set[str] | None:
    """Return fork branch names backing open PRs on repo; fail closed (None) on API/pagination errors."""
    active: set[str] = set()
    fork_low = fork_repo.lower()
    fork_owner_low = fork_low.split("/", 1)[0]
    same_repo = repo.lower() == fork_low

    for page in range(1, _MAX_OPEN_PR_PAGES + 1):
        try:
            status, raw = rest_client._rest_request(
                "GET",
                f"/repos/{repo}/pulls?state=open&per_page=100&page={page}",
                token,
                retry=False,
            )
        except GitHubClientError:
            return None
        if status != 200:
            return None
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(items, list):
            return None

        for pr in items:
            if not isinstance(pr, Mapping):
                continue
            head = _as_mapping(pr.get("head"))
            head_ref = str(head.get("ref") or "").strip()
            head_repo = _as_mapping(head.get("repo"))
            head_repo_full = str(head_repo.get("full_name") or "").strip().lower() if head_repo else ""
            head_user = _as_mapping(head.get("user"))
            head_owner_low = str(head_user.get("login") or "").strip().lower()
            if head_ref and (
                head_repo_full == fork_low
                or (not head_repo_full and head_owner_low == fork_owner_low)
            ):
                active.add(head_ref)
            if same_repo:
                base = _as_mapping(pr.get("base"))
                base_ref = str(base.get("ref") or "").strip()
                if base_ref:
                    active.add(base_ref)

        if len(items) < 100:
            return active

    # Reached page cap while still seeing full pages: fail closed rather than risking an active branch.
    return None


def _cleanup_stale_fork_branches(
    ds: DirectSyncConfig,
    *,
    fork_token: str,
    rest_client: GitHubClient,
    dry_run: bool = False,
    secrets: Sequence[str] = (),
    now_utc: datetime | None = None,
) -> tuple[bool, int, int]:
    """Delete closed/expired <branch_prefix><sha> branches on fork_repo only (never target_repo)."""
    if ds.fork_repo.lower() == ds.target_repo.lower():
        _log_err(
            f"Refusing fork branch cleanup: fork_repo ({ds.fork_repo}) matches target_repo ({ds.target_repo}).",
            secrets,
        )
        return False, 0, 0

    target_open = _list_open_fork_pr_refs(rest_client, fork_token, ds.target_repo, fork_repo=ds.fork_repo)
    if target_open is None:
        _log_err(
            f"Skipping fork branch cleanup on {ds.fork_repo}: failed to list open PRs on {ds.target_repo} (fail-closed).",
            secrets,
        )
        return False, 0, 0
    fork_open = _list_open_fork_pr_refs(rest_client, fork_token, ds.fork_repo, fork_repo=ds.fork_repo)
    if fork_open is None:
        _log_err(
            f"Skipping fork branch cleanup on {ds.fork_repo}: failed to list open PRs on {ds.fork_repo} (fail-closed).",
            secrets,
        )
        return False, 0, 0
    active_refs = target_open | fork_open

    encoded_prefix = quote(ds.branch_prefix, safe="/")
    try:
        status, raw = rest_client._rest_request(
            "GET",
            f"/repos/{ds.fork_repo}/git/matching-refs/heads/{encoded_prefix}",
            fork_token,
            retry=False,
            accept_statuses=frozenset({404}),
        )
    except GitHubClientError as exc:
        _log_err(f"Skipping fork branch cleanup on {ds.fork_repo}: failed to list refs ({exc}).", secrets)
        return False, 0, 0

    if status == 404:
        return True, 0, 0
    try:
        refs = json.loads(raw)
    except json.JSONDecodeError:
        _log_err(f"Skipping fork branch cleanup on {ds.fork_repo}: invalid JSON from matching-refs.", secrets)
        return False, 0, 0
    if not isinstance(refs, list):
        return False, 0, 0

    branch_re = re.compile(rf"^{re.escape(ds.branch_prefix)}[0-9a-fA-F]{{7,40}}$")
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cutoff = now - timedelta(days=ds.branch_retention_days)

    deleted = 0
    kept = 0
    had_delete_error = False

    for ref_obj in refs:
        if not isinstance(ref_obj, Mapping):
            continue
        full_ref = str(ref_obj.get("ref") or "").strip()
        if not full_ref.startswith("refs/heads/"):
            continue
        branch = full_ref[len("refs/heads/") :]
        if not branch_re.fullmatch(branch):
            continue
        if branch in active_refs:
            kept += 1
            continue

        if ds.branch_retention_days > 0:
            git_obj = _as_mapping(ref_obj.get("object"))
            sha = str(git_obj.get("sha") or "").strip()
            obj_type = str(git_obj.get("type") or "").strip().lower()
            if obj_type != "commit" or not _SHA40_RE.fullmatch(sha):
                kept += 1
                continue
            try:
                c_status, c_raw = rest_client._rest_request(
                    "GET",
                    f"/repos/{ds.fork_repo}/git/commits/{sha}",
                    fork_token,
                    retry=False,
                    accept_statuses=frozenset({404}),
                )
            except GitHubClientError:
                kept += 1
                continue
            if c_status != 200:
                kept += 1
                continue
            try:
                commit_obj = json.loads(c_raw)
            except json.JSONDecodeError:
                kept += 1
                continue
            committer = _as_mapping(commit_obj.get("committer")) if isinstance(commit_obj, Mapping) else {}
            commit_dt = _parse_github_iso_utc(committer.get("date"))
            if commit_dt is None or commit_dt >= cutoff:
                kept += 1
                continue

        if dry_run:
            _log_info(f"[dry-run] Would delete stale fork branch on {ds.fork_repo}: {branch}", secrets)
            deleted += 1
            continue

        encoded_branch = quote(branch, safe="/")
        try:
            rest_client._rest_request(
                "DELETE",
                f"/repos/{ds.fork_repo}/git/refs/heads/{encoded_branch}",
                fork_token,
                retry=False,
                accept_statuses=frozenset({200, 204, 404}),
            )
            deleted += 1
        except GitHubClientError as exc:
            _log_err(f"Warning: failed to delete stale fork branch {ds.fork_repo}:{branch}: {exc}", secrets)
            kept += 1
            had_delete_error = True

    prefix = "[dry-run] " if dry_run else ""
    _log_info(
        f"{prefix}Fork branch cleanup on {ds.fork_repo} (retention {ds.branch_retention_days}d): "
        f"deleted {deleted}, kept {kept}.",
        secrets,
    )
    return (not had_delete_error), deleted, kept


def _maybe_run_fork_branch_cleanup(
    ds: DirectSyncConfig,
    *,
    fork_token: str,
    rest_client: GitHubClient,
    state: dict[str, Any],
    state_path: Path,
    dry_run: bool,
    secrets: Sequence[str],
) -> None:
    if not ds.cleanup_fork_branches:
        return
    today = _utc_today()
    if not dry_run and str(state.get("last_branch_cleanup_date") or "") == today:
        return
    ok, _, _ = _cleanup_stale_fork_branches(
        ds,
        fork_token=fork_token,
        rest_client=rest_client,
        dry_run=dry_run,
        secrets=secrets,
    )
    if ok and not dry_run:
        state["last_branch_cleanup_date"] = today
        save_direct_sync_state(state_path, state)


_RATIONALE_COMMIT_RE = re.compile(r"^\[([0-9a-fA-F]{7,40})\]\s+(.*)$")


def _fence_for_block(text: str) -> str:
    """Return a backtick fence strictly longer than any backtick run in text (min 3)."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _format_subtree_pr_body_note() -> str:
    """Return a merge-method warning banner for PRs containing git-subtree merges."""
    return (
        '> ⚠️ **Subtree PR — Merge with "Create a merge commit" only:** '
        "This PR contains a `git-subtree` merge commit. Merging via *Squash and merge* or "
        "*Rebase and merge* drops the subtree squash parent and breaks "
        "`test/lint/git-subtree-check.sh` on the target branch."
    )


def _format_conflict_pr_body_note(
    resolution: ConflictResolution,
    *,
    target_repo: str,
    target_base: str,
    target_base_sha: str,
) -> str:
    """Format a scannable Draft PR conflict banner with commit-grouped summary and raw git range-diff."""
    files_md = ", ".join(f"`{f}`" for f in resolution.conflict_files) or "conflicted files"
    resolved_n = resolution.resolved_commits or 1
    if resolution.total_commits > 1:
        scope_md = f"{resolved_n} of {resolution.total_commits} commits auto-resolved"
    else:
        scope_md = f"{resolved_n} commit auto-resolved"
    method_md = (
        "scoped AI conflict resolution"
        if resolution.used_extra_edits
        else "hunk-only AI conflict resolution"
    )
    lines: list[str] = [
        (
            f"> ⚠️ **Draft PR (auto-resolved merge conflict):** {scope_md} in {files_md} "
            f"against `{target_repo}:{target_base}` (`{target_base_sha[:12]}`) via {method_md} (audited below)."
        ),
        (
            f"> If prerequisite PRs merge into `{target_base}` first, this branch will automatically "
            "drop the synthetic resolution, re-audit, and promote to Ready for Review."
        ),
        "",
        "<details>",
        "<summary>Conflict Resolution Delta (git range-diff vs upstream)</summary>",
        "",
    ]
    if resolution.rationales:
        lines.append("**Resolver summary:**")
        grouped: dict[str, list[str]] = {}
        ungrouped: list[str] = []
        for rat in resolution.rationales[:16]:
            m = _RATIONALE_COMMIT_RE.match(rat.strip())
            if m:
                grouped.setdefault(m.group(1), []).append(m.group(2).strip())
            else:
                ungrouped.append(rat.strip())
        for commit_sha, items in grouped.items():
            if len(items) == 1:
                lines.append(f"- **`{commit_sha}`**: {neutralize_github_refs(items[0])}")
            else:
                lines.append(f"- **`{commit_sha}`**")
                for item in items:
                    lines.append(f"  - {neutralize_github_refs(item)}")
        for item in ungrouped:
            lines.append(f"- {neutralize_github_refs(item)}")
        lines.append("")
    if resolution.range_diff:
        fence = _fence_for_block(resolution.range_diff)
        lines.append(f"{fence}diff")
        lines.append(resolution.range_diff)
        lines.append(fence)
    else:
        lines.append("*(No range-diff output available.)*")
    lines.append("</details>")
    return "\n".join(lines)


def _format_conflict_audit_context(resolution: ConflictResolution) -> str:
    """Build untrusted <conflict_resolution> context injected into auditors and Judge."""
    parts: list[str] = [
        f"Auto-resolved conflicted files: {', '.join(resolution.conflict_files)}",
        f"Resolved commits: {resolution.resolved_commits}",
    ]
    if resolution.rationales:
        parts.append("")
        parts.append("Resolver rationales:")
        for rat in resolution.rationales[:16]:
            parts.append(f"- {rat}")
    if resolution.range_diff:
        parts.append("")
        parts.append("git range-diff (upstream vs auto-resolved target branch):")
        parts.append(resolution.range_diff)
    return "\n".join(parts)


def _promote_draft_pr_to_ready(
    rest_client: GitHubClient,
    app_token: str,
    node_id: str,
    *,
    pr_num: int,
    secrets: Sequence[str] = (),
) -> bool:
    """Best-effort GraphQL mutation to convert a Draft PR to Ready for Review."""
    if not node_id or not app_token:
        return False
    mutation = (
        "mutation($id: ID!) { "
        "markPullRequestReadyForReview(input: { pullRequestId: $id }) { "
        "pullRequest { id isDraft } "
        "} }"
    )
    try:
        status, raw = rest_client._rest_request(
            "POST",
            "/graphql",
            app_token,
            payload={"query": mutation, "variables": {"id": node_id}},
            retry=False,
            accept_statuses=frozenset({200, 400, 403, 404, 422}),
        )
        if status != 200:
            return False
        parsed = json.loads(raw)
        if isinstance(parsed, Mapping) and parsed.get("errors"):
            _log_err(
                f"Auto-drop: GraphQL markPullRequestReadyForReview returned errors for PR #{pr_num}.",
                secrets,
            )
            return False
        return True
    except Exception as exc:
        _log_err(
            f"Auto-drop: failed to promote Draft PR #{pr_num} to Ready for Review: {_format_exc(exc)}",
            secrets,
        )
        return False


def _is_quota_blocked_result(result: PipelineResult) -> bool:
    """Return True when a PipelineResult failed specifically due to LLM credit/quota margin."""
    if bool(getattr(result, "quota_blocked", False)):
        return True
    if not bool(result.preflight_failed):
        return False
    err = str(result.error or "")
    if "Pre-audit credit/quota check failed:" not in err:
        return False
    tail = err.split("Pre-audit credit/quota check failed:", 1)[1].strip()
    if not tail:
        return True
    parts = [p.strip() for p in tail.split(";") if p.strip()]
    return any(
        not p.startswith(("audit_worker:", "checklists_dir:"))
        for p in parts
    )


def _preflight_quota_failure_details(pf_results: Sequence[Any]) -> str:
    """Format failing LLM backend credit/quota reasons (excluding audit_worker and checklists_dir), or '' if none failed."""
    reasons = [
        f"{r.backend_name}: {r.reason or r.summary or 'credit/quota check failed'}"
        for r in pf_results
        if (not r.ok) and getattr(r, "backend_name", "") not in ("audit_worker", "checklists_dir")
    ]
    return "; ".join(reasons)


def _update_quota_alert_state(
    notifier: DiscordWebhookNotifier | None,
    state: dict[str, Any],
    state_path: Path,
    *,
    blocked: bool,
    details: str = "",
    dry_run: bool = False,
) -> None:
    """Deduplicate quota-margin alerts: notify once per outage, reset when credits recover."""
    if dry_run:
        return
    currently_active = bool(state.get("webhook_quota_alert_active", False))
    if blocked:
        if not currently_active:
            if notifier is not None:
                notifier.notify_quota_blocked(details=details or "LLM credits/quota below configured margin")
            state["webhook_quota_alert_active"] = True
            save_direct_sync_state(state_path, state)
    elif currently_active:
        state["webhook_quota_alert_active"] = False
        save_direct_sync_state(state_path, state)


def _notify_pr_detected_once(
    notifier: DiscordWebhookNotifier | None,
    state: dict[str, Any],
    state_path: Path,
    *,
    ref_key: str,
    source: str,
    ref_label: str,
    title: str,
    url: str = "",
    mode: str = "",
    dry_run: bool = False,
) -> None:
    """Notify once per PR/commit ref (suppressed while quota-blocked or already notified for ref_key)."""
    if dry_run or notifier is None or not notifier.enabled:
        return
    if bool(state.get("webhook_quota_alert_active", False)):
        return
    if str(state.get("webhook_last_detected_ref") or "").strip() == ref_key:
        return
    notifier.notify_pr_detected(
        source=source,
        ref_label=ref_label,
        title=title,
        url=url,
        mode=mode,
    )
    state["webhook_last_detected_ref"] = ref_key
    save_direct_sync_state(state_path, state)


def _collect_post_review_secrets(
    cfg: BotConfig,
    base_secrets: Sequence[str] = (),
    *,
    notifier: DiscordWebhookNotifier | None = None,
) -> list[str]:
    """Collect known secrets including audit worker tokens and primary/post-review webhook URLs."""
    collected: list[str] = []
    for item in base_secrets:
        if isinstance(item, str) and item and item not in collected:
            collected.append(item)
    if cfg.audit_worker is not None:
        if cfg.audit_worker.token_env:
            try:
                tok_env = resolve_secret(cfg.audit_worker.token_env, required=False)
            except ConfigError:
                tok_env = ""
            if tok_env and tok_env not in collected:
                collected.append(tok_env)
        if cfg.audit_worker.token_file is not None:
            try:
                tok_file = AuditWorkerClient(cfg.audit_worker).resolve_token()
            except Exception:
                tok_file = ""
            if tok_file and tok_file not in collected:
                collected.append(tok_file)
    for resolver in (resolve_post_review_webhook_url, resolve_webhook_url):
        try:
            url_val = resolver(cfg.webhook)
        except ConfigError:
            url_val = ""
        if url_val and url_val not in collected:
            collected.append(url_val)
    if notifier is not None and notifier.webhook_url and notifier.webhook_url not in collected:
        collected.append(notifier.webhook_url)
    return collected


def _extract_post_review_embed_meta(
    posted_review: str,
    pipeline_result: PipelineResult | None,
    *,
    dynamic_result: DynamicVerificationResult | None = None,
) -> tuple[str, str, str, str]:
    triage_matches = _TRIAGE_RE.findall(posted_review or "")
    triage = triage_matches[-1].lower() if triage_matches else ""

    dyn_summary = ""
    worker_health = ""
    tokens_summary = ""
    dyn_res = (
        dynamic_result
        if dynamic_result is not None
        else (pipeline_result.dynamic_result if pipeline_result is not None else None)
    )
    if dyn_res is not None:
        if dyn_res.summary_line:
            dyn_summary = dyn_res.summary_line
        elif not dyn_res.ok and not dyn_res.ran:
            dyn_summary = "unavailable (fail-open)"
        worker_health = extract_worker_health_summary(dyn_res)

    if pipeline_result is not None:
        usage_total = TokenUsage()
        for stage in (
            pipeline_result.audit_a,
            pipeline_result.audit_b,
            pipeline_result.checklist_auditor,
            pipeline_result.test_auditor,
            pipeline_result.judge,
            pipeline_result.challenger,
            pipeline_result.challenge_reconcile,
            pipeline_result.citation_repair,
        ):
            if stage is not None:
                usage_total.add(stage.usage)
        if pipeline_result.repro_result is not None:
            usage_total.add(pipeline_result.repro_result.writer_usage)
            usage_total.add(pipeline_result.repro_result.breaker_usage)
            usage_total.add(pipeline_result.repro_result.reconcile_usage)
        if usage_total.total > 0:
            if usage_total.api_calls > 0:
                tokens_summary = f"{usage_total.total:,} tok ({usage_total.api_calls} calls)"
            else:
                tokens_summary = f"{usage_total.total:,} tok"

    return triage, dyn_summary, tokens_summary, worker_health


def _run_post_review_after_publish(
    cfg: BotConfig,
    *,
    posted_review: str,
    pr_url: str = "",
    pr_number: int | None = None,
    title: str = "",
    head_sha: str = "",
    action: str = "",
    mode: str = "",
    pipeline_result: PipelineResult | None = None,
    dynamic_result: DynamicVerificationResult | None = None,
    notifier: DiscordWebhookNotifier | None = None,
    dry_run: bool = False,
    secrets: Sequence[str] = (),
) -> PostReviewReport | None:
    """Run fail-open Post-Review Auditor and optional Discord Embed delivery strictly post-publish."""
    if dry_run or not cfg.pipeline.post_review_auditor.strip():
        return None

    effective_secrets = _collect_post_review_secrets(cfg, secrets, notifier=notifier)
    try:
        report = run_post_review_audit(
            cfg,
            posted_review=posted_review,
            pr_number=pr_number,
            pr_url=pr_url,
            pr_title=title,
            head_sha=head_sha,
            action=action,
            mode=mode,
            pipeline_result=pipeline_result,
            dynamic_result=dynamic_result,
            extra_secrets=effective_secrets,
            persist=True,
        )
        pr_label = f"PR #{pr_number}" if pr_number is not None else "PR"
        path_note = f" -> {report.report_path}" if report.report_path is not None else ""
        _log_info(
            f"[Post-Review] {pr_label}: verdict={report.verdict.upper()} "
            f"({'OK' if report.ok else 'fallback'}{path_note})",
            effective_secrets,
        )
        try:
            override_url = resolve_post_review_webhook_url(cfg.webhook)
        except ConfigError:
            override_url = ""
        notifier_url = notifier.webhook_url if notifier is not None else ""
        if override_url or notifier_url:
            triage, dyn_summary, tok_summary, worker_health = _extract_post_review_embed_meta(
                posted_review,
                pipeline_result,
                dynamic_result=dynamic_result,
            )
            target_notifier = notifier
            if target_notifier is None:
                timeout_s = cfg.webhook.timeout_s if cfg.webhook is not None else 10.0
                target_notifier = DiscordWebhookNotifier(
                    override_url,
                    timeout_s=timeout_s,
                    extra_secrets=effective_secrets,
                )
            target_notifier.notify_post_review_report(
                report,
                pr_url=pr_url,
                pr_number=pr_number,
                title=title,
                action=action,
                triage=triage,
                dynamic_summary=dyn_summary,
                tokens_summary=tok_summary,
                worker_health=worker_health,
                webhook_url_override=override_url,
                extra_secrets=effective_secrets,
            )
        return report
    except Exception as exc:
        _log_err(
            f"[Post-Review] Failed (fail-open) for PR #{pr_number}: {_format_exc(exc)}",
            effective_secrets,
        )
        return None


_STATS_FOOTER_MARKER = "\n\n---\n<details>\n<summary>📊 Token Usage & Review Stats</summary>"
_STATS_FOOTER_ALT_MARKER = "---\n<details>\n<summary>📊 Token Usage & Review Stats</summary>"


def _summarize_repro_for_hold_alert(
    repro_summary: ReproVerificationSummary | None,
    secrets: Sequence[str],
) -> tuple[str, str]:
    if repro_summary is None or not repro_summary.results:
        return "SECURITY_HOLD", ""
    sec_results = [r for r in repro_summary.results if r.security_sensitive]
    chosen = sec_results or [
        r
        for r in repro_summary.results
        if r.outcome in (
            "REPRODUCED_REGRESSION",
            "REPRODUCED_NEW_API",
            "DIFFERENTIAL_DIVERGENCE",
            "PRE_EXISTING",
        )
    ] or list(repro_summary.results)
    outcomes = list(dict.fromkeys(r.outcome for r in chosen if r.outcome))
    outcome_str = ", ".join(outcomes) if outcomes else "SECURITY_HOLD"
    summary_parts: list[str] = []
    for r in chosen[:2]:
        detail = r.repro_command or r.target_file or r.mode
        bit = f"[{r.severity}] {r.finding_title}: {r.outcome}"
        if detail:
            bit += f" ({detail})"
        summary_parts.append(bit)
    return redact_secrets(outcome_str, secrets), redact_secrets("; ".join(summary_parts), secrets)


def _pin_held_commit(clone_dir: Path, hold_id: str, commit_sha: str) -> None:
    """Pin a held detached commit under refs/review-bot/held/<hold_id> so git gc cannot prune it."""
    cleaned_sha = str(commit_sha or "").strip()
    if (
        not HOLD_ID_RE.fullmatch(hold_id)
        or not _SHA40_RE.fullmatch(cleaned_sha)
        or not (clone_dir / ".git").exists()
    ):
        return
    try:
        probe = run_git(["cat-file", "-e", f"{cleaned_sha}^{{commit}}"], cwd=clone_dir, check=False)
        if probe.returncode == 0:
            run_git(
                ["update-ref", f"refs/review-bot/held/{hold_id}", cleaned_sha],
                cwd=clone_dir,
                check=False,
            )
    except Exception:
        pass


def _unpin_held_commit(clone_dir: Path, hold_id: str) -> None:
    """Remove the GC-pin ref for a held commit once published (best-effort)."""
    if not HOLD_ID_RE.fullmatch(hold_id) or not (clone_dir / ".git").exists():
        return
    try:
        run_git(["update-ref", "-d", f"refs/review-bot/held/{hold_id}"], cwd=clone_dir, check=False)
    except Exception:
        pass


def _handle_security_hold(
    cfg: BotConfig,
    *,
    source_kind: str,
    pr_number: int | None,
    base_sha: str,
    head_sha: str,
    title: str,
    url: str,
    ref_label: str,
    result: PipelineResult,
    publish_metadata: Mapping[str, Any],
    state: dict[str, Any],
    state_path: Path,
    daily_count: int,
    processed_new: int,
    notifier: DiscordWebhookNotifier | None,
    secrets: Sequence[str],
    target_repo: str = "",
    dry_run: bool = False,
) -> tuple[int, int, str, Path]:
    """Fail-closed responsible-disclosure hold: persist private bundle, record state, alert Discord, run QA."""
    hold_id = generate_hold_id(pr_number=pr_number, head_sha=head_sha)
    effective_secrets = _collect_post_review_secrets(cfg, secrets, notifier=notifier)

    reasons = collect_security_hold_reasons(result)

    eff_target_repo = target_repo or (
        cfg.direct_sync.target_repo if cfg.direct_sync is not None else cfg.repository.owner_repo
    )
    eff_pr = (
        pr_number
        if (isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0)
        else None
    )
    bundle_md_path = persist_private_repro_bundle(
        cfg.repository.work_dir,
        hold_id=hold_id,
        target_repo=eff_target_repo,
        source_kind=source_kind,
        pr_number=eff_pr,
        head_sha=head_sha,
        base_sha=base_sha,
        title=title,
        url=url,
        audit_markdown=result.final_markdown,
        help_wanted=bool(result.help_wanted),
        degraded=bool(result.degraded),
        security_hold_reasons=reasons,
        repro_summary=result.repro_result,
        publish_metadata=publish_metadata,
        dynamic_result=result.dynamic_result,
        repo_root=cfg.repository.clone_dir,
        extra_secrets=effective_secrets,
    )
    pin_sha = str(
        publish_metadata.get("cherry_commit_sha")
        or publish_metadata.get("clean_push_sha")
        or publish_metadata.get("resolved_head_sha")
        or head_sha
        or ""
    ).strip()
    _pin_held_commit(cfg.repository.clone_dir, hold_id, pin_sha)

    reason_summary = redact_secrets(
        "; ".join(reasons) or result.security_hold_reason or "Security-sensitive reproduced finding",
        effective_secrets,
    )
    held_list = list(state.get("held_security_reviews") or [])
    held_list.append(
        {
            "hold_id": hold_id,
            "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_kind": source_kind,
            "pr_number": eff_pr,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "title": redact_secrets(title, effective_secrets)[:300],
            "security_hold_reason": reason_summary[:800],
            "private_repro_path": str(bundle_md_path),
            "published": False,
            "published_at_utc": "",
            "dismissed": False,
            "dismissed_at_utc": "",
            "dismiss_reason": "",
        }
    )
    state["held_security_reviews"] = held_list
    daily_count = _increment_daily_review_count(state)
    processed_new += 1
    save_direct_sync_state(state_path, state)

    _log_info(
        f"[SECURITY HOLD] Held {source_kind} ({ref_label}) from public GitHub: {reason_summary}. "
        f"Saved private bundle to {bundle_md_path}. "
        f"Release via: queue-publish-held {hold_id} (or dismiss via: queue-dismiss-held {hold_id})",
        effective_secrets,
    )

    try:
        override_url = resolve_post_review_webhook_url(cfg.webhook)
    except ConfigError:
        override_url = ""
    target_notifier = (
        notifier
        if notifier is not None
        else DiscordWebhookNotifier(cfg.webhook, extra_secrets=effective_secrets)
    )
    outcome_str, repro_summary_str = _summarize_repro_for_hold_alert(
        result.repro_result, effective_secrets
    )
    target_notifier.notify_security_hold(
        hold_id=hold_id,
        ref_label=ref_label,
        title=title,
        outcome=outcome_str,
        reason=reason_summary,
        private_repro_path=str(bundle_md_path),
        pr_number=eff_pr,
        repro_summary=repro_summary_str,
        webhook_url_override=override_url,
        extra_secrets=effective_secrets,
    )

    post_report = _run_post_review_after_publish(
        cfg,
        posted_review=result.final_markdown,
        pr_url=url,
        pr_number=eff_pr,
        title=title,
        head_sha=head_sha,
        action="held",
        mode=source_kind,
        pipeline_result=result,
        dynamic_result=result.dynamic_result,
        notifier=target_notifier,
        dry_run=dry_run,
        secrets=effective_secrets,
    )
    if post_report is not None and bool(post_report.ok):
        try:
            _mark_private_repro_bundle_post_reviewed(
                cfg.repository.work_dir,
                hold_id,
                post_report.report_path,
            )
        except Exception as exc:
            _log_err(
                f"[SECURITY HOLD] Failed to update post_review_completed on {hold_id}: {_format_exc(exc)}",
                effective_secrets,
            )
    return daily_count, processed_new, hold_id, bundle_md_path


def _truncate_markdown_balanced(text: str, max_len: int, *, notice: str = "") -> str:
    """Truncate Markdown within `max_len` while closing any open code fences or <details> blocks."""
    if max_len <= 0 or not text:
        return ""
    if len(text) <= max_len:
        return text
    eff_notice = notice if len(notice) < max_len else ""
    budget = max(0, max_len - len(eff_notice))
    for _ in range(8):
        if budget <= 0:
            break
        slice_part = text[:budget]
        cut = slice_part.rfind("\n")
        if cut >= budget // 2:
            slice_part = slice_part[:cut]
        else:
            sp = slice_part.rfind(" ")
            if sp >= budget // 2:
                slice_part = slice_part[:sp]
        balanced = _balance_details_tags(slice_part.rstrip())
        candidate = f"{balanced}{eff_notice}" if balanced else eff_notice.lstrip()
        if len(candidate) <= max_len:
            return candidate
        excess = len(candidate) - max_len
        budget = max(0, budget - excess - 16)
    return eff_notice.lstrip()[:max_len]


def _compose_held_publish_markdown(
    audit_markdown: str,
    verified_repro_markdown: str,
    *,
    include_repro: bool,
    max_comment_chars: int,
) -> str:
    body = str(audit_markdown or "")
    if max_comment_chars <= 0:
        return ""
    repro_block = str(verified_repro_markdown or "").strip() if include_repro else ""

    prefix = body
    suffix = ""
    if _STATS_FOOTER_MARKER in body:
        idx = body.find(_STATS_FOOTER_MARKER)
        prefix = body[:idx].rstrip()
        suffix = body[idx:]
    elif _STATS_FOOTER_ALT_MARKER in body:
        idx = body.find(_STATS_FOOTER_ALT_MARKER)
        prefix = body[:idx].rstrip()
        suffix = "\n\n" + body[idx:]

    notice = "\n\n... [review truncated to fit GitHub comment limit]"
    if not repro_block:
        if len(body) <= max_comment_chars:
            return body
        if suffix and len(suffix) + len(notice) < max_comment_chars:
            trimmed_prefix = _truncate_markdown_balanced(
                prefix, max_comment_chars - len(suffix), notice=notice
            )
            candidate = f"{trimmed_prefix}{suffix}"
            if len(candidate) <= max_comment_chars:
                return candidate
        return _truncate_markdown_balanced(body, max_comment_chars, notice=notice)

    combined_main = f"{prefix.rstrip()}\n\n{repro_block}" if prefix.strip() else repro_block
    full = f"{combined_main}{suffix}"
    if len(full) <= max_comment_chars:
        return full

    # Keep the human review body (prefix) and stats footer (suffix) 100% intact first;
    # trim or omit repro_block cleanly before ever truncating review findings or Triage.
    clean_prefix = prefix.rstrip()
    if clean_prefix:
        core_len = len(clean_prefix) + len(suffix)
        if core_len <= max_comment_chars:
            repro_budget = max_comment_chars - core_len - 2
            if repro_budget >= 256:
                repro_trunc_note = "\n\n... [verified repro truncated to fit GitHub comment limit]"
                trimmed_repro = _truncate_markdown_balanced(
                    repro_block,
                    repro_budget,
                    notice=repro_trunc_note,
                )
                trimmed_low = trimmed_repro.lower()
                if (
                    trimmed_repro
                    and "<summary>" in trimmed_low
                    and "</details>" in trimmed_low
                    and len(re.findall(r"<details\b", trimmed_low))
                    == trimmed_low.count("</details>")
                ):
                    candidate = f"{clean_prefix}\n\n{trimmed_repro}{suffix}"
                    if len(candidate) <= max_comment_chars:
                        return candidate
            repro_omit_note = "\n\n... [verified repro omitted to fit GitHub comment limit]"
            if core_len + len(repro_omit_note) <= max_comment_chars:
                return f"{clean_prefix}{repro_omit_note}{suffix}"
            return f"{clean_prefix}{suffix}"

        # Even prefix + suffix alone exceeds max_comment_chars: omit repro_block, keep
        # the stats footer intact when possible, and balanced-truncate the review body.
        omit_note = "\n\n... [review truncated; verified repro omitted to fit GitHub comment limit]"
        if suffix and len(suffix) < max_comment_chars:
            rem_budget = max_comment_chars - len(suffix)
            eff_omit = omit_note if len(omit_note) < rem_budget else notice
            trimmed_prefix = _truncate_markdown_balanced(clean_prefix, rem_budget, notice=eff_omit)
            candidate = f"{trimmed_prefix}{suffix}"
            if len(candidate) <= max_comment_chars:
                return candidate
        eff_omit = omit_note if len(omit_note) < max_comment_chars else notice
        return _truncate_markdown_balanced(
            f"{clean_prefix}{suffix}",
            max_comment_chars,
            notice=eff_omit,
        )

    # Prefix is empty: keep the stats footer intact and balanced-truncate repro_block.
    if suffix and len(suffix) < max_comment_chars:
        rem_budget = max_comment_chars - len(suffix)
        trimmed_repro = _truncate_markdown_balanced(repro_block, rem_budget, notice=notice)
        candidate = f"{trimmed_repro}{suffix}"
        if len(candidate) <= max_comment_chars:
            return candidate

    return _truncate_markdown_balanced(full, max_comment_chars, notice=notice)


def _validate_private_repro_bundle_json_path(work_dir: Path, hold_id: str) -> Path:
    """Validate hold_id and ensure work_dir/private_repros/<hold_id>.json has no symlinks/reparse points."""
    if not isinstance(hold_id, str) or not HOLD_ID_RE.fullmatch(hold_id):
        raise ValueError(f"Invalid hold_id: {hold_id!r}")
    base_work = Path(work_dir)
    if is_symlink_or_reparse(base_work):
        raise ValueError(f"Refusing symlink work_dir: {base_work}")
    out_dir = base_work / "private_repros"
    if is_symlink_or_reparse(out_dir):
        raise ValueError(f"Refusing symlink private_repros directory: {out_dir}")
    json_path = out_dir / f"{hold_id}.json"
    if is_symlink_or_reparse(json_path):
        raise ValueError(f"Refusing symlink private repro bundle: {json_path}")
    return json_path


def _mark_private_repro_bundle_published(
    work_dir: Path,
    hold_id: str,
    published_at_utc: str,
) -> None:
    json_path = _validate_private_repro_bundle_json_path(work_dir, hold_id)
    bundle = load_private_repro_bundle(work_dir, hold_id)
    bundle["published"] = True
    bundle["published_at_utc"] = published_at_utc
    atomic_write_json(json_path, bundle, mode=0o600, ensure_ascii=False)


def _mark_private_repro_bundle_post_reviewed(
    work_dir: Path,
    hold_id: str,
    report_path: Path | None,
) -> None:
    """Atomically record post_review_completed=True and report path in <HOLD_ID>.json (symlink-safe)."""
    json_path = _validate_private_repro_bundle_json_path(work_dir, hold_id)
    bundle = load_private_repro_bundle(work_dir, hold_id)
    bundle["post_review_completed"] = True
    if isinstance(report_path, (Path, str)) and str(report_path).strip():
        bundle["post_review_report_path"] = str(report_path)
    else:
        bundle["post_review_report_path"] = str(bundle.get("post_review_report_path") or "")
    atomic_write_json(json_path, bundle, mode=0o600, ensure_ascii=False)


def _mark_private_repro_bundle_dismissed(
    work_dir: Path,
    hold_id: str,
    dismissed_at_utc: str,
    reason: str,
) -> None:
    """Atomically mark <HOLD_ID>.json as dismissed when present (rejects symlinks)."""
    json_path = _validate_private_repro_bundle_json_path(work_dir, hold_id)
    bundle = load_private_repro_bundle(work_dir, hold_id)
    if bool(bundle.get("published", False)):
        raise ValueError(f"Held bundle {hold_id} is already published and cannot be dismissed.")
    already_dismissed = bool(bundle.get("dismissed", False))
    existing_ts = str(bundle.get("dismissed_at_utc") or "").strip()
    bundle["dismissed"] = True
    bundle["dismissed_at_utc"] = existing_ts if (already_dismissed and existing_ts) else dismissed_at_utc
    clean_reason = str(reason or "").strip()[:800]
    if clean_reason or not str(bundle.get("dismiss_reason") or "").strip():
        bundle["dismiss_reason"] = clean_reason
    atomic_write_json(json_path, bundle, mode=0o600, ensure_ascii=False)


def _delete_private_repro_bundle_files(work_dir: Path, hold_id: str) -> None:
    """Safely delete <HOLD_ID>.json and <HOLD_ID>.md, refusing any symlinks or path escapes."""
    if not isinstance(hold_id, str) or not HOLD_ID_RE.fullmatch(hold_id):
        raise ValueError(f"Invalid hold_id: {hold_id!r}")
    base_work = Path(work_dir)
    if is_symlink_or_reparse(base_work):
        raise ValueError(f"Refusing symlink work_dir: {base_work}")
    out_dir = base_work / "private_repros"
    if is_symlink_or_reparse(out_dir):
        raise ValueError(f"Refusing symlink private_repros directory: {out_dir}")
    if not out_dir.exists():
        return
    resolved_dir = out_dir.resolve()
    targets = (out_dir / f"{hold_id}.json", out_dir / f"{hold_id}.md")
    for candidate in targets:
        if is_symlink_or_reparse(candidate):
            raise ValueError(f"Refusing to delete symlink private repro file: {candidate}")
        if candidate.exists():
            resolved_target = candidate.resolve()
            if not resolved_target.is_relative_to(resolved_dir):
                raise ValueError(f"Private repro path escapes directory: {candidate}")
            if not candidate.is_file():
                raise ValueError(f"Refusing to delete non-file private repro path: {candidate}")
    for candidate in targets:
        if candidate.exists():
            candidate.unlink()


def _has_other_active_hold_for_pr(
    state: Mapping[str, Any],
    pr_number: int,
    *,
    exclude_hold_id: str,
    cli_held_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> bool:
    """Return True if any other active (unpublished & undismissed) hold exists for pr_number."""
    for h_rec in state.get("held_security_reviews") or []:
        if not isinstance(h_rec, Mapping):
            continue
        hid = str(h_rec.get("hold_id") or "").strip()
        if not hid or hid == exclude_hold_id:
            continue
        if bool(h_rec.get("published", False)) or bool(h_rec.get("dismissed", False)):
            continue
        rec_pr = h_rec.get("pr_number")
        if isinstance(rec_pr, int) and not isinstance(rec_pr, bool) and rec_pr == pr_number:
            return True
    if cli_held_map is not None:
        cli_rec = cli_held_map.get(str(pr_number))
        if isinstance(cli_rec, Mapping):
            cli_hid = str(cli_rec.get("hold_id") or "").strip()
            if cli_hid and cli_hid != exclude_hold_id:
                return True
    return False


def _execute_dismiss_held_queue(
    cfg: BotConfig,
    *,
    dismiss_held_requests: Sequence[Mapping[str, Any]],
    state: dict[str, Any],
    state_path: Path,
    dry_run: bool,
    secrets: Sequence[str],
) -> tuple[bool, set[str]]:
    """Process Priority-0a operator requests to dismiss held security reviews without publishing.

    Returns (all_ok, dismissed_hold_ids).
    """
    all_ok = True
    completed_or_dropped: set[str] = set()
    dismissed_ids: set[str] = set()

    for d_req in dismiss_held_requests:
        hold_id = str(d_req.get("hold_id") or "").strip()
        delete_bundle = bool(d_req.get("delete_bundle", False))
        reason = str(d_req.get("reason") or "").strip()[:800]
        if not HOLD_ID_RE.fullmatch(hold_id):
            _log_err(
                f"[P0 dismiss-held] Invalid hold_id {hold_id!r}; dropping from queue.",
                secrets,
            )
            completed_or_dropped.add(hold_id)
            all_ok = False
            continue

        if dry_run:
            _log_info(
                f"[dry-run] [P0 dismiss-held] Would dismiss {hold_id} "
                f"(delete_bundle={delete_bundle}, reason={reason!r}).",
                secrets,
            )
            continue

        try:
            bundle: dict[str, Any] | None = None
            try:
                bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id)
            except FileNotFoundError:
                bundle = None

            held_entries = list(state.get("held_security_reviews") or [])
            matched_state_items = [
                h_entry
                for h_entry in held_entries
                if isinstance(h_entry, dict) and str(h_entry.get("hold_id") or "").strip() == hold_id
            ]
            already_published = (bundle is not None and bool(bundle.get("published", False))) or any(
                bool(m_item.get("published", False)) for m_item in matched_state_items
            )
            if already_published:
                _log_err(
                    f"[P0 dismiss-held] Held review {hold_id} was already published; "
                    f"refusing dismissal and dropping from queue.",
                    secrets,
                )
                completed_or_dropped.add(hold_id)
                all_ok = False
                continue

            cli_held_map = _load_cli_held_reviews_readonly(cfg.repository.work_dir)
            matched_cli_prs = [
                int(cli_rec["pr_number"])
                for cli_rec in cli_held_map.values()
                if str(cli_rec.get("hold_id") or "").strip() == hold_id
            ]

            if bundle is None and not matched_state_items and not matched_cli_prs:
                _unpin_held_commit(cfg.repository.clone_dir, hold_id)
                _log_err(
                    f"[P0 dismiss-held] Held review {hold_id} not found in private_repros, "
                    f"direct_sync_state.json, or cli_held_reviews.json; dropping from queue.",
                    secrets,
                )
                completed_or_dropped.add(hold_id)
                all_ok = False
                continue

            pr_nums: set[int] = set(matched_cli_prs)
            for m_item in matched_state_items:
                raw_pr = m_item.get("pr_number")
                if isinstance(raw_pr, int) and not isinstance(raw_pr, bool) and raw_pr > 0:
                    pr_nums.add(raw_pr)
            if bundle is not None:
                b_meta = _as_mapping(bundle.get("publish_metadata"))
                for raw_pr in (bundle.get("pr_number"), b_meta.get("pr_number")):
                    if isinstance(raw_pr, int) and not isinstance(raw_pr, bool) and raw_pr > 0:
                        pr_nums.add(raw_pr)

            dismissed_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            if delete_bundle:
                _delete_private_repro_bundle_files(cfg.repository.work_dir, hold_id)
            else:
                try:
                    _mark_private_repro_bundle_dismissed(
                        cfg.repository.work_dir,
                        hold_id,
                        dismissed_at_utc,
                        reason,
                    )
                except FileNotFoundError:
                    pass

            for m_item in matched_state_items:
                was_dismissed = bool(m_item.get("dismissed", False))
                existing_dismiss_ts = str(m_item.get("dismissed_at_utc") or "").strip()
                m_item["dismissed"] = True
                m_item["dismissed_at_utc"] = (
                    existing_dismiss_ts if (was_dismissed and existing_dismiss_ts) else dismissed_at_utc
                )
                if reason or not m_item.get("dismiss_reason"):
                    m_item["dismiss_reason"] = reason
            state["held_security_reviews"] = held_entries

            pr_reviews_map = _normalize_pr_reviews(state.get("pr_reviews"))
            pr_reviews_changed = False
            for pr_num in sorted(pr_nums):
                _clear_cli_held_review_if_present(
                    cfg.repository.work_dir,
                    pr_num,
                    hold_id=hold_id,
                    allow_empty_hold_id=False,
                )
                if not _has_other_active_hold_for_pr(
                    state,
                    pr_num,
                    exclude_hold_id=hold_id,
                    cli_held_map=cli_held_map,
                ):
                    pr_key = str(pr_num)
                    if pr_key in pr_reviews_map and "security_hold" in pr_reviews_map[pr_key]:
                        updated_rec = dict(pr_reviews_map[pr_key])
                        updated_rec.pop("security_hold", None)
                        pr_reviews_map[pr_key] = updated_rec
                        pr_reviews_changed = True
                    _clear_cli_held_review_if_present(
                        cfg.repository.work_dir,
                        pr_num,
                        hold_id=hold_id,
                        allow_empty_hold_id=True,
                    )
            if pr_reviews_changed:
                state["pr_reviews"] = pr_reviews_map

            _unpin_held_commit(cfg.repository.clone_dir, hold_id)
            save_direct_sync_state(state_path, state)
            completed_or_dropped.add(hold_id)
            dismissed_ids.add(hold_id)

            pr_note = (
                f" (PR {', '.join(f'#{n}' for n in sorted(pr_nums))})" if pr_nums else ""
            )
            reason_note = f" — {reason}" if reason else ""
            _log_info(
                f"[P0 dismiss-held] Dismissed held review {hold_id}{pr_note} "
                f"(delete_bundle={delete_bundle}){reason_note}.",
                secrets,
            )
        except Exception as exc:
            _log_err(
                f"[P0 dismiss-held] Failed to dismiss held review {hold_id}: {_format_exc(exc)}",
                secrets,
            )
            all_ok = False
            continue

    if not dry_run and completed_or_dropped:
        with _queues_lock(cfg.repository.work_dir):
            latest_dismiss = _load_dismiss_held_queue_unlocked(cfg.repository.work_dir)
            still_dismiss = [
                d_entry
                for d_entry in latest_dismiss
                if str(d_entry["hold_id"]) not in completed_or_dropped
            ]
            _save_dismiss_held_queue_unlocked(cfg.repository.work_dir, still_dismiss)

            if dismissed_ids:
                latest_pub = _load_publish_held_queue_unlocked(cfg.repository.work_dir)
                still_pub = [
                    p_entry
                    for p_entry in latest_pub
                    if str(p_entry["hold_id"]) not in dismissed_ids
                ]
                if len(still_pub) != len(latest_pub):
                    _save_publish_held_queue_unlocked(cfg.repository.work_dir, still_pub)

    return all_ok, dismissed_ids


def _clear_cli_held_review_if_present(
    work_dir: Path,
    pr_number: int,
    *,
    hold_id: str = "",
    allow_empty_hold_id: bool = True,
) -> None:
    cli_held_path = Path(work_dir) / "cli_held_reviews.json"
    expected_hid = str(hold_id or "").strip()
    with _queues_lock(work_dir):
        if is_symlink_or_reparse(cli_held_path) or not cli_held_path.is_file():
            return
        try:
            raw = json.loads(cli_held_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict) or str(pr_number) not in raw:
            return
        if expected_hid:
            stored_rec = raw.get(str(pr_number))
            stored_hid = (
                str(stored_rec.get("hold_id") or "").strip()
                if isinstance(stored_rec, Mapping)
                else ""
            )
            if stored_hid:
                if stored_hid != expected_hid:
                    return
            elif not allow_empty_hold_id:
                return
        raw.pop(str(pr_number), None)
        if not raw:
            try:
                cli_held_path.unlink(missing_ok=True)
            except OSError:
                pass
            return
        try:
            atomic_write_json(cli_held_path, raw, mode=0o600)
        except OSError:
            pass


def _execute_publish_held_queue(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    publish_held_requests: Sequence[Mapping[str, Any]],
    target_base_sha: str,
    fork_token: str,
    read_token: str,
    get_app_token: Callable[[], str],
    rest_client: GitHubClient,
    state: dict[str, Any],
    state_path: Path,
    dry_run: bool,
    secrets: Sequence[str],
    notifier: DiscordWebhookNotifier,
    recent_target_prs: Sequence[Mapping[str, Any]] = (),
) -> tuple[bool, bool]:
    """Process Priority-0 queued operator releases for held security reviews.

    Returns (all_ok, conflicts_changed).
    """
    all_ok = True
    conflicts_changed = False
    completed_or_dropped: set[str] = set()

    for req in publish_held_requests:
        hold_id = str(req.get("hold_id") or "").strip()
        include_repro = bool(req.get("include_repro", False))
        try:
            bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id)
        except FileNotFoundError:
            _log_err(
                f"[P0 publish-held] Held bundle {hold_id} not found; dropping from queue.",
                secrets,
            )
            completed_or_dropped.add(hold_id)
            all_ok = False
            continue
        except Exception as exc:
            _log_err(
                f"[P0 publish-held] Failed to load held bundle {hold_id}: {_format_exc(exc)}",
                secrets,
            )
            all_ok = False
            continue

        if dry_run:
            _log_info(
                f"[dry-run] [P0 publish-held] Would publish {hold_id} "
                f"(source_kind={bundle.get('source_kind')}, include_repro={include_repro}, "
                f"already_published={bool(bundle.get('published', False))}).",
                secrets,
            )
            continue

        if bool(bundle.get("published", False)):
            _log_info(
                f"[P0 publish-held] Held bundle {hold_id} was already published "
                f"({bundle.get('published_at_utc') or 'earlier'}); skipping and dropping from queue.",
                secrets,
            )
            completed_or_dropped.add(hold_id)
            continue

        matched_state_dismissed = any(
            isinstance(h_st, Mapping)
            and str(h_st.get("hold_id") or "").strip() == hold_id
            and bool(h_st.get("dismissed", False))
            for h_st in (state.get("held_security_reviews") or [])
        )
        if bool(bundle.get("dismissed", False)) or matched_state_dismissed:
            _log_err(
                f"[P0 publish-held] Held bundle {hold_id} was already dismissed; "
                f"refusing to publish and dropping from queue.",
                secrets,
            )
            completed_or_dropped.add(hold_id)
            all_ok = False
            continue

        source_kind = str(bundle.get("source_kind") or "").strip()
        meta = _as_mapping(bundle.get("publish_metadata"))
        help_wanted = bool(bundle.get("help_wanted", False))
        degraded = bool(bundle.get("degraded", False))
        title_str = str(bundle.get("title") or meta.get("pr_title") or hold_id)
        publish_body = _compose_held_publish_markdown(
            str(bundle.get("audit_markdown") or ""),
            str(bundle.get("verified_repro_markdown") or ""),
            include_repro=include_repro,
            max_comment_chars=cfg.pipeline.max_comment_chars,
        )

        published_pr_num: int | None = None
        published_pr_url = str(bundle.get("url") or "")
        published_is_draft = False
        published_action = "opened"
        published_mode = "publish-held"
        published_head_sha = str(bundle.get("head_sha") or "")
        post_review_body = publish_body

        try:
            bundle_target_repo = str(bundle.get("target_repo") or "").strip()
            if source_kind in (
                "p1_upstream",
                "pending_conflict",
                "auto_drop",
                "p2_target_pr",
                "p0_manual_rereview",
            ):
                if bundle_target_repo and bundle_target_repo.lower() != ds.target_repo.lower():
                    raise ValueError(
                        f"Held bundle {hold_id} targets {bundle_target_repo!r}, which does not match "
                        f"configured direct_sync.target_repo {ds.target_repo!r}."
                    )

            if source_kind in ("p1_upstream", "pending_conflict"):
                sha = str(meta.get("head_sha") or bundle.get("head_sha") or "").strip()
                up_base = str(meta.get("base_sha") or bundle.get("base_sha") or "").strip()
                stored_target_base = str(meta.get("target_base_sha") or target_base_sha).strip() or target_base_sha
                mode = str(meta.get("mode") or "fast_path").strip()
                mirror_branch = str(meta.get("mirror_branch") or f"{ds.branch_prefix}{sha[:12]}").strip()
                cherry_commit_sha = str(meta.get("cherry_commit_sha") or "").strip()
                cherry_tree_sha = str(meta.get("cherry_tree_sha") or "").strip()
                cherry_msg = str(meta.get("cherry_msg") or "")
                pr_title = str(meta.get("pr_title") or title_str)
                pr_body = str(
                    meta.get("pr_body") or f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{sha}"
                )
                draft_pr = bool(meta.get("draft", False))
                auto_resolved = bool(meta.get("auto_resolved", False))
                resolved_head_sha = str(meta.get("resolved_head_sha") or "").strip()
                if auto_resolved and resolved_head_sha and not cherry_commit_sha:
                    cherry_commit_sha = resolved_head_sha
                raw_cfiles = meta.get("conflict_files")
                conflict_files_list = (
                    [str(f) for f in raw_cfiles if isinstance(f, str)]
                    if isinstance(raw_cfiles, list)
                    else []
                )
                raw_title = str(meta.get("raw_title") or pr_title)

                existing_held_url = ""
                if sha:
                    existing_held_url = _find_existing_target_pr(
                        rest_client,
                        read_token,
                        ds.target_repo,
                        fork_owner=ds.fork_repo.split("/", 1)[0],
                        mirror_branch=mirror_branch,
                        sha=sha,
                        recent_prs=recent_target_prs,
                        trusted_authors=ds.trusted_authors,
                        trusted_author_associations=ds.trusted_author_associations,
                    )

                if existing_held_url:
                    _log_info(
                        f"[P0 publish-held] PR already exists on {ds.target_repo} for {hold_id} "
                        f"({existing_held_url}); marking published without opening a duplicate PR.",
                        secrets,
                    )
                    published_pr_url = existing_held_url
                    published_is_draft = draft_pr
                    published_action = "already-opened"
                    published_mode = mode
                    published_head_sha = str(meta.get("effective_audit_head") or cherry_commit_sha or sha)
                else:
                    if mode in ("cherry_picked", "original_commits"):
                        need_prepare = not cherry_commit_sha
                        if cherry_commit_sha:
                            probe = run_git(
                                ["cat-file", "-e", f"{cherry_commit_sha}^{{commit}}"],
                                cwd=cfg.repository.clone_dir,
                                check=False,
                            )
                            need_prepare = probe.returncode != 0
                        if need_prepare and up_base and sha:
                            prep_mode, prep_sha, prep_tree, prep_msg = _prepare_mirror_commit(
                                cfg.repository.clone_dir,
                                base_sha=up_base,
                                head_sha=sha,
                                target_base_sha=target_base_sha,
                            )
                            if prep_mode in ("fast_path", "original_commits", "cherry_picked"):
                                mode = prep_mode
                                cherry_commit_sha = "" if prep_mode == "fast_path" else prep_sha
                                cherry_tree_sha = prep_tree
                                cherry_msg = prep_msg
                            else:
                                raise RuntimeError(
                                    f"Cannot restore commit for held {source_kind} {hold_id}: _prepare_mirror_commit returned {prep_mode}"
                                )

                    tok = get_app_token()
                    upstream_labels = _extract_upstream_pr_labels(rest_client, fork_token, sha, raw_title)
                    created_pr_num_holder: list[int] = []
                    posted_comment_id_holder: list[int | None] = []

                    def _on_created_held(
                        created_num: int,
                        _created_url: str,
                        _holder: list[int] = created_pr_num_holder,
                    ) -> None:
                        _holder.append(created_num)

                    def _on_comment_held(
                        _num: int,
                        cid: int | None,
                        _holder: list[int | None] = posted_comment_id_holder,
                    ) -> None:
                        _holder.append(cid)

                    published_pr_url = _publish_branch_and_pr(
                        cfg,
                        ds,
                        fork_token=fork_token,
                        app_token=tok,
                        rest_client=rest_client,
                        mode=mode,
                        head_sha=sha,
                        target_base_sha=stored_target_base,
                        mirror_branch=mirror_branch,
                        cherry_commit_sha=cherry_commit_sha,
                        cherry_tree_sha=cherry_tree_sha,
                        cherry_msg="" if draft_pr else cherry_msg,
                        pr_title=pr_title,
                        pr_body=pr_body,
                        audit_markdown=publish_body,
                        help_wanted=help_wanted,
                        upstream_labels=upstream_labels,
                        on_pr_created=_on_created_held,
                        draft=draft_pr,
                        marker_head_sha=cherry_commit_sha if auto_resolved else "",
                        on_comment_posted=_on_comment_held,
                        secrets=secrets,
                        state=state,
                    )
                    published_pr_num = created_pr_num_holder[0] if created_pr_num_holder else None
                    published_is_draft = draft_pr
                    published_action = "opened (unblocked conflict)" if source_kind == "pending_conflict" else "opened"
                    published_mode = mode
                    published_head_sha = str(meta.get("effective_audit_head") or cherry_commit_sha or sha)

                    if draft_pr and auto_resolved and published_pr_num is not None and cherry_commit_sha:
                        auto_entry: dict[str, Any] = {
                            "upstream_base_sha": up_base,
                            "upstream_head_sha": sha,
                            "mirror_branch": mirror_branch,
                            "bot_pushed_sha": cherry_commit_sha,
                            "conflict_files": conflict_files_list,
                            "pr_title": pr_title,
                        }
                        if _SHA40_RE.fullmatch(stored_target_base):
                            auto_entry["last_checked_base_sha"] = stored_target_base
                        if posted_comment_id_holder and posted_comment_id_holder[0] is not None:
                            auto_entry["last_comment_id"] = posted_comment_id_holder[0]
                        state.setdefault("auto_resolved_prs", {})[str(published_pr_num)] = auto_entry

                pending_map = _normalize_pending_conflicts(state.get("pending_conflicts"))
                if sha in pending_map or sha in state.get("conflicts", []):
                    pending_map.pop(sha, None)
                    state["pending_conflicts"] = pending_map
                    state["conflicts"] = [c for c in state.get("conflicts", []) if c != sha]
                    conflicts_changed = True

            elif source_kind == "auto_drop":
                raw_pr_num = meta.get("pr_number") if meta.get("pr_number") is not None else bundle.get("pr_number")
                if isinstance(raw_pr_num, bool) or not isinstance(raw_pr_num, int) or raw_pr_num <= 0:
                    raise ValueError(f"Held auto_drop bundle {hold_id} has invalid pr_number: {raw_pr_num!r}")
                pr_num = int(raw_pr_num)
                mirror_branch = str(meta.get("mirror_branch") or "").strip()
                clean_push_sha = str(meta.get("clean_push_sha") or bundle.get("head_sha") or "").strip()
                if not mirror_branch or not _SHA40_RE.fullmatch(clean_push_sha):
                    raise ValueError(
                        f"Held auto_drop bundle {hold_id} missing valid mirror_branch/clean_push_sha."
                    )
                clean_mode = str(meta.get("clean_mode") or "cherry_picked").strip()
                prior_comment_id = meta.get("prior_comment_id")
                is_draft = bool(meta.get("is_draft", True))
                node_id = str(meta.get("node_id") or "").strip()
                drop_banner = str(meta.get("drop_banner") or "")
                published_pr_url = str(
                    meta.get("pr_url") or bundle.get("url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}"
                )

                # Verify live PR is still open and has not received external manual commits before force-pushing.
                live_pr = _fetch_target_pr_by_number(rest_client, read_token, ds.target_repo, pr_num)
                if live_pr is None or str(live_pr.get("state") or "").strip().lower() != "open":
                    raise RuntimeError(
                        f"Held auto_drop PR #{pr_num} is no longer open on {ds.target_repo}; refusing force-push."
                    )
                auto_map_cur = _normalize_auto_resolved_prs(state.get("auto_resolved_prs"))
                expected_bot_sha = str(
                    meta.get("bot_pushed_sha")
                    or (auto_map_cur.get(str(pr_num)) or {}).get("bot_pushed_sha")
                    or ""
                ).strip()
                live_head_obj = _as_mapping(live_pr.get("head"))
                live_head_sha = str(live_head_obj.get("sha") or "").strip()
                if expected_bot_sha and live_head_sha.lower() != expected_bot_sha.lower():
                    raise RuntimeError(
                        f"Held auto_drop PR #{pr_num} head SHA changed externally "
                        f"({live_head_sha[:12]} != {expected_bot_sha[:12]}); refusing force-push."
                    )
                if not node_id:
                    node_id = str(live_pr.get("node_id") or "").strip()

                fork_url = f"https://github.com/{ds.fork_repo}.git"
                push_env = _git_auth_env_for_url(fork_url, fork_token)
                run_git(
                    ["push", "--force", "--", fork_url, f"{clean_push_sha}:refs/heads/{mirror_branch}"],
                    cwd=cfg.repository.clone_dir,
                    env=push_env,
                    timeout_s=180.0,
                )

                comment_body = (
                    drop_banner + publish_body
                    if (drop_banner and not publish_body.startswith(drop_banner))
                    else publish_body
                )
                tok = get_app_token()
                _post_upstream_pr_comment_and_labels(
                    cfg,
                    ds,
                    app_token=tok,
                    rest_client=rest_client,
                    pr_num=pr_num,
                    audit_markdown=comment_body,
                    help_wanted=help_wanted,
                    upstream_labels=(),
                    marker_head_sha=clean_push_sha,
                    prior_comment_id=(
                        prior_comment_id
                        if isinstance(prior_comment_id, int) and not isinstance(prior_comment_id, bool)
                        else None
                    ),
                    collapse_prior=True,
                    secrets=secrets,
                    state=state,
                )

                raw_live_body = str(live_pr.get("body") or "")
                cleaned_live_body = str(meta.get("clean_pr_body") or "") or _strip_auto_resolved_draft_banner(
                    raw_live_body
                )
                if cleaned_live_body and cleaned_live_body != raw_live_body:
                    _update_pr_body(
                        rest_client,
                        tok,
                        ds.target_repo,
                        pr_num,
                        cleaned_live_body,
                        secrets=secrets,
                    )

                promoted = False
                if is_draft:
                    promoted = _promote_draft_pr_to_ready(
                        rest_client,
                        tok,
                        node_id,
                        pr_num=pr_num,
                        secrets=secrets,
                    )

                auto_map = _normalize_auto_resolved_prs(state.get("auto_resolved_prs"))
                auto_map.pop(str(pr_num), None)
                state["auto_resolved_prs"] = auto_map
                if is_draft and not promoted:
                    ignored_held = set(_normalize_auto_resolved_ignored_prs(state.get("auto_resolved_ignored_prs")))
                    ignored_held.add(str(pr_num))
                    state["auto_resolved_ignored_prs"] = _normalize_auto_resolved_ignored_prs(list(ignored_held))
                pub_cli_held_auto = _load_cli_held_reviews_readonly(cfg.repository.work_dir)
                _clear_cli_held_review_if_present(
                    cfg.repository.work_dir,
                    pr_num,
                    hold_id=hold_id,
                    allow_empty_hold_id=False,
                )
                pr_reviews_auto = _normalize_pr_reviews(state.get("pr_reviews"))
                if str(pr_num) in pr_reviews_auto:
                    rec_auto = dict(pr_reviews_auto[str(pr_num)])
                    if not _has_other_active_hold_for_pr(
                        state,
                        pr_num,
                        exclude_hold_id=hold_id,
                        cli_held_map=pub_cli_held_auto,
                    ):
                        rec_auto.pop("security_hold", None)
                        _clear_cli_held_review_if_present(
                            cfg.repository.work_dir,
                            pr_num,
                            hold_id=hold_id,
                            allow_empty_hold_id=True,
                        )
                    rec_auto["last_head_sha"] = clean_push_sha
                    pr_reviews_auto[str(pr_num)] = rec_auto
                    state["pr_reviews"] = pr_reviews_auto

                published_pr_num = pr_num
                published_is_draft = bool(is_draft and not promoted)
                published_action = "promoted Draft -> Ready" if promoted else "updated"
                published_mode = clean_mode
                published_head_sha = clean_push_sha
                post_review_body = comment_body

            elif source_kind in ("p2_target_pr", "p0_manual_rereview", "cli_review_pr"):
                raw_pr_num = meta.get("pr_number") if meta.get("pr_number") is not None else bundle.get("pr_number")
                if isinstance(raw_pr_num, bool) or not isinstance(raw_pr_num, int) or raw_pr_num <= 0:
                    raise ValueError(f"Held {source_kind} bundle {hold_id} has invalid pr_number: {raw_pr_num!r}")
                pr_num = int(raw_pr_num)
                head_sha = str(meta.get("head_sha") or bundle.get("head_sha") or "").strip()
                update_labels = (
                    False
                    if source_kind == "p0_manual_rereview"
                    else bool(meta.get("update_labels", True))
                )
                remove_queue_label = (
                    False
                    if source_kind == "p0_manual_rereview"
                    else bool(meta.get("remove_queue_label", True))
                )
                prior_comment_id = meta.get("prior_comment_id")
                collapse_prior = bool(meta.get("collapse_prior", True))

                cli_repo = str(bundle.get("target_repo") or meta.get("owner_repo") or "").strip()
                if source_kind == "cli_review_pr" and cli_repo and cli_repo.lower() != ds.target_repo.lower():
                    # Route CLI review bundle strictly to its own target repository via GitHubClient.
                    cli_client = GitHubClient(
                        owner_repo=cli_repo,
                        token_env=cfg.repository.github_token_env,
                    )
                    marker = _format_review_comment_marker(pr_num, head_sha)
                    safe_audit = neutralize_github_refs(publish_body)
                    max_body = max(0, cfg.pipeline.max_comment_chars - len(marker))
                    final_cli_body = marker + safe_audit[:max_body]
                    cli_client.post_pr_comment(pr_num, final_cli_body)
                    if update_labels:
                        add_lbls = [cfg.repository.reviewed_label] if cfg.repository.reviewed_label else []
                        if (
                            help_wanted
                            and cfg.repository.help_wanted_label
                            and cfg.repository.help_wanted_label.lower() not in {n.lower() for n in add_lbls}
                        ):
                            add_lbls.append(cfg.repository.help_wanted_label)
                        rem_lbls = (
                            [cfg.repository.queue_label]
                            if remove_queue_label
                            and cfg.repository.queue_label.lower() not in {n.lower() for n in add_lbls}
                            else []
                        )
                        if add_lbls or rem_lbls:
                            cli_client.update_pr_labels(pr_num, add=add_lbls, remove=rem_lbls)
                    _clear_cli_held_review_if_present(
                        cfg.repository.work_dir,
                        pr_num,
                        hold_id=hold_id,
                        allow_empty_hold_id=True,
                    )
                    published_pr_url = str(
                        bundle.get("url") or f"https://github.com/{cli_repo}/pull/{pr_num}"
                    )
                else:
                    published_pr_url = str(
                        bundle.get("url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}"
                    )
                    tok = get_app_token()
                    posted_cid = _post_target_pr_review_and_labels(
                        cfg,
                        ds,
                        app_token=tok,
                        rest_client=rest_client,
                        pr_number=pr_num,
                        audit_markdown=publish_body,
                        help_wanted=help_wanted,
                        remove_queue_label=remove_queue_label,
                        head_sha=head_sha,
                        prior_comment_id=(
                            prior_comment_id
                            if isinstance(prior_comment_id, int)
                            and not isinstance(prior_comment_id, bool)
                            and prior_comment_id > 0
                            else None
                        ),
                        collapse_prior=collapse_prior,
                        update_labels=update_labels,
                        secrets=secrets,
                        state=state,
                    )

                    pub_cli_held_pr = _load_cli_held_reviews_readonly(cfg.repository.work_dir)
                    _clear_cli_held_review_if_present(
                        cfg.repository.work_dir,
                        pr_num,
                        hold_id=hold_id,
                        allow_empty_hold_id=False,
                    )
                    pr_reviews_map = _normalize_pr_reviews(state.get("pr_reviews"))
                    pr_key = str(pr_num)
                    existing_rec = dict(pr_reviews_map.get(pr_key) or {"count": 1, "last_head_sha": head_sha})
                    if not _has_other_active_hold_for_pr(
                        state,
                        pr_num,
                        exclude_hold_id=hold_id,
                        cli_held_map=pub_cli_held_pr,
                    ):
                        existing_rec.pop("security_hold", None)
                        _clear_cli_held_review_if_present(
                            cfg.repository.work_dir,
                            pr_num,
                            hold_id=hold_id,
                            allow_empty_hold_id=True,
                        )
                    if head_sha:
                        existing_rec["last_head_sha"] = head_sha
                    if isinstance(posted_cid, int) and not isinstance(posted_cid, bool) and posted_cid > 0:
                        existing_rec["last_comment_id"] = posted_cid
                    pr_reviews_map[pr_key] = existing_rec
                    state["pr_reviews"] = pr_reviews_map

                published_pr_num = pr_num
                published_is_draft = bool(meta.get("is_draft", False))
                published_action = "reviewed"
                published_mode = "publish-held"
                published_head_sha = head_sha
            else:
                raise ValueError(f"Unsupported held bundle source_kind: {source_kind!r}")
        except Exception as exc:
            _log_err(
                f"[P0 publish-held] Failed to publish held bundle {hold_id} ({source_kind}): {_format_exc(exc)}",
                secrets,
            )
            all_ok = False
            continue

        published_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _mark_private_repro_bundle_published(cfg.repository.work_dir, hold_id, published_at_utc)
        _unpin_held_commit(cfg.repository.clone_dir, hold_id)
        if published_pr_num is not None and published_head_sha:
            _safe_pin_reviewed_pr_refs(
                cfg.repository.clone_dir,
                published_pr_num,
                published_head_sha,
                base_sha=str(meta.get("target_base_sha") or meta.get("base_sha") or bundle.get("base_sha") or ""),
            )
        for h_item in state.get("held_security_reviews") or []:
            if isinstance(h_item, dict) and h_item.get("hold_id") == hold_id:
                h_item["published"] = True
                h_item["published_at_utc"] = published_at_utc
        save_direct_sync_state(state_path, state)
        completed_or_dropped.add(hold_id)

        _log_info(
            f"[P0 publish-held] Published held review {hold_id} ({source_kind}, "
            f"include_repro={include_repro}): {published_pr_url}",
            secrets,
        )
        notifier.notify_pr_posted(
            pr_url=published_pr_url,
            title=title_str,
            pr_number=published_pr_num,
            is_draft=published_is_draft,
            action=published_action,
            mode=published_mode,
            help_wanted=help_wanted,
            degraded=degraded,
        )
        already_post_reviewed = bool(bundle.get("post_review_completed", False))
        if already_post_reviewed and not include_repro:
            _log_info(
                f"[P0 publish-held] Skipping duplicate Post-Review QA for {hold_id} "
                f"(already completed during security hold and include_repro=False).",
                secrets,
            )
        else:
            held_dynamic_result = deserialize_dynamic_summary(bundle.get("dynamic_summary"))
            _run_post_review_after_publish(
                cfg,
                posted_review=post_review_body,
                pr_url=published_pr_url,
                pr_number=published_pr_num,
                title=title_str,
                head_sha=published_head_sha,
                action=published_action,
                mode=published_mode,
                pipeline_result=None,
                dynamic_result=held_dynamic_result,
                notifier=notifier,
                dry_run=dry_run,
                secrets=secrets,
            )

    if not dry_run and completed_or_dropped:
        with _queues_lock(cfg.repository.work_dir):
            latest_q = _load_publish_held_queue_unlocked(cfg.repository.work_dir)
            still_pending = [item for item in latest_q if str(item["hold_id"]) not in completed_or_dropped]
            _save_publish_held_queue_unlocked(cfg.repository.work_dir, still_pending)

    return all_ok, conflicts_changed


_AUTO_RESOLVED_DRAFT_BANNER = "**Draft PR (auto-resolved merge conflict):**"
_AUTO_RESOLVED_BANNER_FILES_RE = re.compile(
    r"\b(?:conflicted|auto-resolved)\s+in\s+((?:`[^`\r\n]+`(?:\s*,\s*)?)+)",
    re.IGNORECASE,
)
_AUTO_RESOLVED_BRANCH_RE = re.compile(r"(?:^|/)pr-[0-9a-fA-F]{7,40}$", re.IGNORECASE)
_AUTO_DROP_DROPPED_BANNER = "> ✅ **Auto-resolved conflict dropped:**"
_AUTO_DROP_EMPTY_PREFIX = "> ℹ️ Upstream changes from "
_AUTO_DROP_EMPTY_SUFFIX = " are now already present on "


def _is_safe_git_branch_ref(ref: str) -> bool:
    if not ref or ref.startswith("-") or ref.endswith(".") or ref.endswith(".lock"):
        return False
    if ".." in ref or "@{" in ref or "//" in ref or "\\" in ref:
        return False
    if ref.startswith("/") or ref.endswith("/"):
        return False
    return not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in "~^:?*[" for ch in ref)


def _extract_auto_resolved_conflict_files_from_body(pr_body: str) -> list[str]:
    """Extract conflicted repo-relative paths from either legacy or current Draft PR banners."""
    if not pr_body or _AUTO_RESOLVED_DRAFT_BANNER not in pr_body:
        return []
    for raw_line in pr_body.splitlines():
        if _AUTO_RESOLVED_DRAFT_BANNER not in raw_line:
            continue
        m = _AUTO_RESOLVED_BANNER_FILES_RE.search(raw_line)
        if not m:
            return []
        raw_paths = re.findall(r"`([^`\r\n]+)`", m.group(1))
        return _normalize_repo_rel_paths(raw_paths, max_items=20)
    return []


_CONFLICT_DELTA_SUMMARY_RE = re.compile(r"<summary>\s*Conflict Resolution Delta\b", re.IGNORECASE)
_FENCE_LINE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def _strip_auto_resolved_draft_banner(pr_body: str) -> str:
    """Strip the leading auto-resolved Draft PR banner and Conflict Resolution Delta block.

    Preserves the underlying `Upstream commit: ...` PR description verbatim. If the banner is
    absent, malformed (e.g. unclosed `<details>`), or stripping would empty the body, returns
    `pr_body` unchanged.
    """
    if not pr_body or _AUTO_RESOLVED_DRAFT_BANNER not in pr_body:
        return pr_body

    lines = pr_body.splitlines(keepends=True)
    n = len(lines)
    idx = 0
    while idx < n and not lines[idx].strip():
        idx += 1
    if idx >= n:
        return pr_body

    first = lines[idx].lstrip()
    if not (first.startswith(">") and _AUTO_RESOLVED_DRAFT_BANNER in first):
        return pr_body

    # Skip all consecutive blockquote lines of the draft banner.
    while idx < n and lines[idx].lstrip().startswith(">"):
        idx += 1
    while idx < n and not lines[idx].strip():
        idx += 1

    # Optionally strip the immediately following `<details>` Conflict Resolution Delta block.
    if idx < n and lines[idx].strip().lower() == "<details>":
        lookahead = idx + 1
        while lookahead < n and not lines[lookahead].strip() and lookahead <= idx + 2:
            lookahead += 1
        if lookahead < n and _CONFLICT_DELTA_SUMMARY_RE.search(lines[lookahead]):
            depth = 0
            in_fence = False
            fence_char = ""
            fence_len = 0
            j = idx
            closed_at = -1
            while j < n:
                raw_no_nl = lines[j].rstrip("\r\n")
                m_fence = _FENCE_LINE_RE.match(raw_no_nl)
                if in_fence:
                    if (
                        m_fence is not None
                        and m_fence.group(1)[0] == fence_char
                        and len(m_fence.group(1)) >= fence_len
                        and not m_fence.group(2).strip()
                    ):
                        in_fence = False
                        fence_char = ""
                        fence_len = 0
                    j += 1
                    continue
                if m_fence is not None:
                    marker = m_fence.group(1)
                    rest = m_fence.group(2)
                    if not (marker[0] == "`" and "`" in rest):
                        in_fence = True
                        fence_char = marker[0]
                        fence_len = len(marker)
                        j += 1
                        continue
                low = raw_no_nl.strip().lower()
                if low == "<details>" or low.startswith("<details "):
                    depth += 1
                elif low == "</details>":
                    depth -= 1
                    if depth <= 0:
                        closed_at = j
                        break
                j += 1
            if closed_at < 0:
                return pr_body
            idx = closed_at + 1
            while idx < n and not lines[idx].strip():
                idx += 1

    remainder = "".join(lines[idx:])
    return remainder if remainder.strip() else pr_body


def _update_pr_body(
    rest_client: GitHubClient,
    app_token: str,
    target_repo: str,
    pr_num: int,
    new_body: str,
    *,
    secrets: Sequence[str] = (),
) -> bool:
    """Best-effort update of a target PR's description body."""
    try:
        status, _ = rest_client._rest_request(
            "PATCH",
            f"/repos/{target_repo}/pulls/{pr_num}",
            app_token,
            payload={"body": new_body},
            retry=False,
        )
        return 200 <= status < 300
    except Exception as exc:
        _log_err(
            f"Auto-drop: failed to update PR #{pr_num} description: {_format_exc(exc)}",
            secrets,
        )
        return False


def _verify_auto_resolved_draft_pr_comments(
    rest_client: GitHubClient,
    token: str,
    target_repo: str,
    pr_number: int,
    live_head_sha: str,
    *,
    expected_bot_user_id: int | None = None,
    expected_bot_login: str = "",
    fork_owner: str = "",
    allow_unpinned_bot: bool = False,
) -> tuple[str, int | None]:
    """Verify via own-bot review comments that an untracked Draft PR is untouched and un-dropped.

    Returns (verdict, latest_comment_id) where verdict is:
    - "verified": trusted bot review marker(s) exist for `pr_number`, all match `live_head_sha`,
      no already-dropped / already-present bot comment exists, and comment scan was not truncated.
    - "ignore": definitive evidence that a human pushed commits (marker head mismatch) or that
      auto-drop already handled this PR.
    - "no_marker": comments loaded cleanly but no verifiable trusted bot marker was found
      (or comment history exceeded scan cap without a definitive ignore signal; fail closed).
    - "error": transient API/parse failure (fail closed and signal backfill retry next cycle).
    """
    live_short = live_head_sha.strip()[:12].lower()
    if not live_short:
        return "no_marker", None

    has_pinned_bot = (
        isinstance(expected_bot_user_id, int)
        and not isinstance(expected_bot_user_id, bool)
        and expected_bot_user_id > 0
    ) or bool(expected_bot_login.strip())
    fork_low = fork_owner.strip().lower()

    seen_marker_heads: list[str] = []
    latest_uncollapsed_cid: int | None = None
    latest_any_cid: int | None = None
    truncated_comments = False

    for page in range(1, _MAX_AUTO_DROP_COMMENT_SCAN_PAGES + 1):
        try:
            status, raw = rest_client._rest_request(
                "GET",
                f"/repos/{target_repo}/issues/{pr_number}/comments?per_page=100&page={page}",
                token,
                retry=False,
                accept_statuses=frozenset({404}),
            )
        except GitHubClientError:
            return "error", None
        if status != 200:
            return "error", None
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            return "error", None
        if not isinstance(items, list):
            return "error", None
        if not items:
            break

        for item in items:
            if not isinstance(item, Mapping):
                continue
            user = item.get("user")
            if not isinstance(user, Mapping):
                continue
            if not has_pinned_bot and not allow_unpinned_bot:
                # Never trust arbitrary third-party Bots when no bot identity is pinned.
                if not fork_low or str(user.get("login") or "").strip().lower() != fork_low:
                    continue
            elif not _is_trusted_bot_identity(
                user,
                expected_bot_user_id=expected_bot_user_id,
                expected_bot_login=expected_bot_login,
                fork_owner=fork_owner,
            ):
                continue
            body = item.get("body")
            if not isinstance(body, str) or not body.strip():
                continue
            if _AUTO_DROP_DROPPED_BANNER in body or (
                _AUTO_DROP_EMPTY_PREFIX in body and _AUTO_DROP_EMPTY_SUFFIX in body
            ):
                return "ignore", None
            m = next(
                (mm for mm in _REVIEW_MARKER_RE.finditer(body) if int(mm.group(1)) == pr_number),
                None,
            )
            if m is not None:
                marker_head = m.group(2)[:12].lower()
                seen_marker_heads.append(marker_head)
                cid = item.get("id")
                valid_cid = cid if (isinstance(cid, int) and not isinstance(cid, bool) and cid > 0) else None
                if valid_cid is not None:
                    latest_any_cid = valid_cid
                    if not _SUPERSEDED_MARKER_RE.match(body):
                        latest_uncollapsed_cid = valid_cid

        if len(items) < 100:
            break
        if page == _MAX_AUTO_DROP_COMMENT_SCAN_PAGES:
            truncated_comments = True

    if any(not live_short.startswith(head_m) for head_m in seen_marker_heads):
        return "ignore", None
    if truncated_comments or not seen_marker_heads:
        return "no_marker", None
    return "verified", (latest_uncollapsed_cid or latest_any_cid)


def _has_auto_resolved_prs_to_check(
    auto_map: Mapping[str, Mapping[str, Any]],
    *,
    prev_target_base_sha: str,
    target_base_sha: str,
    state: Mapping[str, Any] | None = None,
) -> bool:
    """Return True if any tracked auto-resolved Draft PR still needs checking against target_base_sha."""
    old_base = prev_target_base_sha.strip().lower()
    cur_base = target_base_sha.strip().lower()
    for pr_key, entry in auto_map.items():
        if not isinstance(entry, Mapping):
            continue
        if state is not None and pr_key.isdigit():
            if _has_active_security_hold(
                state,
                pr_number=int(pr_key),
                upstream_sha=str(entry.get("upstream_head_sha") or ""),
            ):
                continue
        if bool(entry.get("needs_recheck", False)):
            return True
        entry_prev = str(entry.get("last_checked_base_sha") or old_base or "").strip().lower()
        if not entry_prev or entry_prev != cur_base:
            return True
    return False


def _backfill_auto_resolved_prs(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    open_target_prs: Sequence[Mapping[str, Any]],
    rest_client: GitHubClient,
    read_token: str,
    fork_owner: str,
    state: dict[str, Any],
    dry_run: bool,
    secrets: Sequence[str],
    open_prs_complete: bool = True,
    out_transient_error: list[bool] | None = None,
) -> bool:
    """Rediscover untracked own-bot auto-resolved Draft PRs from GitHub without overwriting manual pushes.

    Returns True if state (auto_resolved_prs or auto_resolved_ignored_prs) was mutated.
    """
    auto_map = _normalize_auto_resolved_prs(state.get("auto_resolved_prs"))
    state["auto_resolved_prs"] = auto_map
    ignored_before = _normalize_auto_resolved_ignored_prs(state.get("auto_resolved_ignored_prs"))
    ignored_set = set(ignored_before)
    dirty = False

    if not open_target_prs:
        return False

    # Prune ignored PR keys that are no longer open Draft PRs (only when the open-PR list is complete).
    if open_prs_complete and ignored_set:
        open_draft_keys: set[str] = set()
        for pr in open_target_prs:
            if not isinstance(pr, Mapping):
                continue
            pr_num = pr.get("number")
            if (
                isinstance(pr_num, int)
                and not isinstance(pr_num, bool)
                and pr_num > 0
                and str(pr.get("state") or "open").lower() == "open"
                and pr.get("draft") is True
            ):
                open_draft_keys.add(str(pr_num))
        pruned_ignored = ignored_set & open_draft_keys
        if pruned_ignored != ignored_set:
            ignored_set = pruned_ignored
            dirty = True

    fork_repo_low = ds.fork_repo.strip().lower()
    target_base_norm = ds.target_base.strip()
    raw_bot_uid = state.get("bot_user_id")
    state_bot_uid: int | None = (
        raw_bot_uid
        if isinstance(raw_bot_uid, int) and not isinstance(raw_bot_uid, bool) and raw_bot_uid > 0
        else None
    )
    state_bot_login = str(state.get("bot_login") or "").strip()

    for pr in open_target_prs:
        if not isinstance(pr, Mapping):
            continue
        if str(pr.get("state") or "open").lower() != "open" or pr.get("draft") is not True:
            continue
        pr_num = pr.get("number")
        if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0:
            continue
        pr_key = str(pr_num)
        if pr_key in auto_map or pr_key in ignored_set:
            continue

        base_obj = _as_mapping(pr.get("base"))
        base_ref = str(base_obj.get("ref") or "").strip()
        if target_base_norm and base_ref != target_base_norm:
            continue

        head_obj = _as_mapping(pr.get("head"))
        live_head_sha = str(head_obj.get("sha") or "").strip()
        head_ref = str(head_obj.get("ref") or "").strip()
        if not _SHA40_RE.fullmatch(live_head_sha) or not _is_safe_git_branch_ref(head_ref):
            continue

        head_repo = _as_mapping(head_obj.get("repo"))
        head_repo_full = str(head_repo.get("full_name") or "").strip().lower()
        if not head_repo_full or head_repo_full != fork_repo_low:
            continue

        if not (head_ref.startswith(ds.branch_prefix) or bool(_AUTO_RESOLVED_BRANCH_RE.search(head_ref))):
            continue

        pr_user = _as_mapping(pr.get("user"))
        if not pr_user or not _is_trusted_bot_identity(
            pr_user,
            expected_bot_user_id=state_bot_uid,
            expected_bot_login=state_bot_login,
            fork_owner=fork_owner,
        ):
            continue

        pr_body = str(pr.get("body") or "")
        if _AUTO_RESOLVED_DRAFT_BANNER not in pr_body:
            continue

        up_head = extract_upstream_sha_from_pr(pr, cfg.repository.clone_dir)
        if not _SHA40_RE.fullmatch(up_head):
            continue

        if _has_active_security_hold(state, pr_number=pr_num, upstream_sha=up_head):
            continue

        head_probe = run_git(
            ["rev-parse", "--verify", f"{up_head}^{{commit}}"],
            cwd=cfg.repository.clone_dir,
            check=False,
        )
        if head_probe.returncode != 0:
            continue
        resolved_up_head = head_probe.stdout.strip()
        base_probe = run_git(
            ["rev-parse", "--verify", f"{resolved_up_head}^1"],
            cwd=cfg.repository.clone_dir,
            check=False,
        )
        if base_probe.returncode != 0:
            continue
        up_base = base_probe.stdout.strip()
        if not _SHA40_RE.fullmatch(resolved_up_head) or not _SHA40_RE.fullmatch(up_base):
            continue

        # Bind comment-author check to state bot identity, or the PR's own Bot author when state has no bot ID yet.
        comment_bot_uid = state_bot_uid
        comment_bot_login = state_bot_login
        if comment_bot_uid is None and not comment_bot_login:
            if str(pr_user.get("type") or "").strip().lower() == "bot":
                pr_uid = pr_user.get("id")
                if isinstance(pr_uid, int) and not isinstance(pr_uid, bool) and pr_uid > 0:
                    comment_bot_uid = pr_uid
                pr_login = str(pr_user.get("login") or "").strip()
                if pr_login:
                    comment_bot_login = pr_login

        verdict, verified_cid = _verify_auto_resolved_draft_pr_comments(
            rest_client,
            read_token,
            ds.target_repo,
            pr_num,
            live_head_sha,
            expected_bot_user_id=comment_bot_uid,
            expected_bot_login=comment_bot_login,
            fork_owner=fork_owner,
        )
        if verdict == "error":
            if out_transient_error is not None:
                out_transient_error.append(True)
            continue
        if verdict == "ignore":
            ignored_set.add(pr_key)
            dirty = True
            _log_info(
                f"Auto-drop backfill: skipping Draft PR #{pr_num} (manual push or already handled).",
                secrets,
            )
            continue
        if verdict != "verified":
            continue

        cfiles = _extract_auto_resolved_conflict_files_from_body(pr_body)
        entry: dict[str, Any] = {
            "upstream_base_sha": up_base,
            "upstream_head_sha": resolved_up_head,
            "mirror_branch": head_ref,
            "bot_pushed_sha": live_head_sha,
            "conflict_files": cfiles,
            "pr_title": str(pr.get("title") or f"PR #{pr_num}").strip(),
            "needs_recheck": True,
        }
        if verified_cid is not None:
            entry["last_comment_id"] = verified_cid
        auto_map[pr_key] = entry
        dirty = True
        prefix = "[dry-run] " if dry_run else ""
        _log_info(
            f"{prefix}Auto-drop backfill: recovered untracked Draft PR #{pr_num} "
            f"({resolved_up_head[:12]}, head={live_head_sha[:12]}, files={len(cfiles)}).",
            secrets,
        )

    normalized_ignored = _normalize_auto_resolved_ignored_prs(list(ignored_set))
    if normalized_ignored:
        state["auto_resolved_ignored_prs"] = normalized_ignored
    else:
        state.pop("auto_resolved_ignored_prs", None)
    if normalized_ignored != ignored_before:
        dirty = True
    state["auto_resolved_prs"] = auto_map
    return dirty


def _reconcile_auto_resolved_prs(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    prev_target_base_sha: str,
    target_base_sha: str,
    fork_token: str,
    read_token: str,
    get_app_token: Callable[[], str],
    rest_client: GitHubClient,
    state: dict[str, Any],
    state_path: Path,
    daily_count: int,
    processed_new: int,
    limit: int,
    dry_run: bool,
    secrets: Sequence[str],
    pipeline_runner: Callable[..., PipelineResult],
    worker_client: AuditWorkerClient | None = None,
    open_pr_index: Mapping[int, Mapping[str, Any]] | None = None,
    notifier: DiscordWebhookNotifier | None = None,
    open_target_prs: Sequence[Mapping[str, Any]] = (),
    fork_owner: str = "",
    open_prs_complete: bool = True,
    out_backfill_incomplete: list[bool] | None = None,
) -> tuple[int, int, bool, bool]:
    """Auto-drop synthetic conflict resolutions on open Draft PRs once master advances cleanly.

    Returns (updated_daily_count, updated_processed_new, preflight_blocked, deferred).
    """
    if dry_run:
        state = copy.deepcopy(state)

    dirty_state = False
    backfill_err_box: list[bool] = []
    if open_target_prs:
        effective_fork_owner = fork_owner.strip() or ds.fork_repo.split("/", 1)[0]
        if _backfill_auto_resolved_prs(
            cfg,
            ds,
            open_target_prs=open_target_prs,
            rest_client=rest_client,
            read_token=read_token,
            fork_owner=effective_fork_owner,
            state=state,
            dry_run=dry_run,
            secrets=secrets,
            open_prs_complete=open_prs_complete,
            out_transient_error=backfill_err_box,
        ):
            dirty_state = True
    if backfill_err_box and out_backfill_incomplete is not None:
        out_backfill_incomplete.append(True)

    auto_map = _normalize_auto_resolved_prs(state.get("auto_resolved_prs"))
    state["auto_resolved_prs"] = auto_map
    ignored_set = set(_normalize_auto_resolved_ignored_prs(state.get("auto_resolved_ignored_prs")))
    if not auto_map:
        if not dry_run and dirty_state:
            save_direct_sync_state(state_path, state)
        return daily_count, processed_new, False, bool(backfill_err_box)

    old_base = prev_target_base_sha.strip()
    changed_files_cache: dict[str, set[str]] = {}

    def _get_changed_files_since(base_sha: str) -> set[str]:
        key = base_sha.strip().lower()
        if not key or not _SHA40_RE.fullmatch(key) or key == target_base_sha.strip().lower():
            return set()
        if key in changed_files_cache:
            return changed_files_cache[key]
        changed: set[str] = set()
        probe = run_git(["cat-file", "-e", f"{base_sha}^{{commit}}"], cwd=cfg.repository.clone_dir, check=False)
        if probe.returncode == 0:
            diff_out = run_git(
                ["-c", "core.quotePath=false", "diff", "--name-only", f"{base_sha}..{target_base_sha}"],
                cwd=cfg.repository.clone_dir,
                check=False,
            ).stdout
            changed = {ln.strip() for ln in diff_out.splitlines() if ln.strip()}
        changed_files_cache[key] = changed
        return changed

    def _mark_entry_checked(ent: dict[str, Any]) -> None:
        nonlocal dirty_state
        if str(ent.get("last_checked_base_sha") or "").strip().lower() != target_base_sha.lower() or ent.get(
            "needs_recheck"
        ):
            ent["last_checked_base_sha"] = target_base_sha
            ent.pop("needs_recheck", None)
            dirty_state = True

    def _sync_ignored_to_state() -> None:
        normalized_ig = _normalize_auto_resolved_ignored_prs(list(ignored_set))
        if normalized_ig:
            state["auto_resolved_ignored_prs"] = normalized_ig
        else:
            state.pop("auto_resolved_ignored_prs", None)

    preflight_blocked = False
    deferred = bool(backfill_err_box)

    for pr_key in sorted(list(auto_map.keys()), key=int):
        entry = auto_map[pr_key]
        pr_num = int(pr_key)
        force_check = bool(entry.get("needs_recheck", False))
        entry_prev_base = str(entry.get("last_checked_base_sha") or old_base or "").strip()
        if not force_check and entry_prev_base and entry_prev_base.lower() == target_base_sha.lower():
            continue

        cfiles = set(entry.get("conflict_files") or [])
        watch_files = cfiles | set(entry.get("compile_error_files") or [])
        had_compile_fail = bool(entry.get("compile_failed", False))
        if _has_active_security_hold(state, pr_number=pr_num, upstream_sha=entry.get("upstream_head_sha", "")):
            continue

        # Fetch live PR status (checks closed/merged AND guards against overwriting manual human commits).
        try:
            p_status, p_raw = rest_client._rest_request(
                "GET",
                f"/repos/{ds.target_repo}/pulls/{pr_num}",
                read_token,
                retry=False,
                accept_statuses=frozenset({404}),
            )
        except GitHubClientError as exc:
            _log_err(
                f"Auto-drop: failed to inspect PR #{pr_num}: {_format_exc(exc)}",
                secrets,
            )
            deferred = True
            continue

        if p_status == 404:
            auto_map.pop(pr_key, None)
            ignored_set.discard(pr_key)
            dirty_state = True
            continue
        if p_status != 200:
            deferred = True
            continue
        try:
            pr_obj = json.loads(p_raw)
        except json.JSONDecodeError:
            deferred = True
            continue
        if not isinstance(pr_obj, Mapping):
            deferred = True
            continue

        if str(pr_obj.get("state") or "").lower() != "open":
            auto_map.pop(pr_key, None)
            ignored_set.discard(pr_key)
            dirty_state = True
            continue

        head_obj = _as_mapping(pr_obj.get("head"))
        live_head_sha = str(head_obj.get("sha") or "").strip()
        if live_head_sha.lower() != str(entry["bot_pushed_sha"]).lower():
            _log_info(
                f"Auto-drop: PR #{pr_num} head SHA changed externally ({live_head_sha[:12]} != "
                f"{entry['bot_pushed_sha'][:12]}); preserving manual commits and removing from auto-drop tracker.",
                secrets,
            )
            auto_map.pop(pr_key, None)
            ignored_set.add(pr_key)
            dirty_state = True
            continue

        # Skip unrelated merges on master unless watched files (or C++/build files after compile fail) changed.
        if not force_check:
            changed_on_master = _get_changed_files_since(entry_prev_base)
            if changed_on_master:
                if had_compile_fail:
                    if not (changed_on_master & watch_files) and not any(
                        _CPP_OR_BUILD_FILE_RE.search(f) for f in changed_on_master
                    ):
                        _mark_entry_checked(entry)
                        continue
                elif watch_files and not (changed_on_master & watch_files):
                    _mark_entry_checked(entry)
                    continue

        up_base = entry["upstream_base_sha"]
        up_head = entry["upstream_head_sha"]
        # Ensure upstream commits are present in clone_dir before re-checking.
        has_up_head = (
            run_git(["cat-file", "-e", f"{up_head}^{{commit}}"], cwd=cfg.repository.clone_dir, check=False).returncode
            == 0
        )
        has_up_base = (
            run_git(["cat-file", "-e", f"{up_base}^{{commit}}"], cwd=cfg.repository.clone_dir, check=False).returncode
            == 0
        )
        if not (has_up_head and has_up_base):
            _mark_entry_checked(entry)
            continue

        clean_mode, clean_commit_sha, _, clean_msg = _prepare_mirror_commit(
            cfg.repository.clone_dir,
            base_sha=up_base,
            head_sha=up_head,
            target_base_sha=target_base_sha,
        )
        if clean_mode == "conflict":
            detected_files = _normalize_repo_rel_paths(
                [ln.strip() for ln in clean_msg.splitlines() if ln.strip()],
                max_items=20,
            )
            if detected_files and detected_files != entry.get("conflict_files"):
                entry["conflict_files"] = detected_files
                dirty_state = True
            if entry.pop("compile_failed", None) is not None:
                dirty_state = True
            if entry.pop("compile_error_files", None) is not None:
                dirty_state = True
            _mark_entry_checked(entry)
            continue

        if clean_mode == "empty":
            _log_info(
                f"Auto-drop: PR #{pr_num} upstream changes are now already present on {ds.target_repo}:{ds.target_base}.",
                secrets,
            )
            if not dry_run:
                try:
                    tok = get_app_token()
                    rest_client._rest_request(
                        "POST",
                        f"/repos/{ds.target_repo}/issues/{pr_num}/comments",
                        tok,
                        payload={
                            "body": (
                                f"> ℹ️ Upstream changes from `{up_head[:12]}` are now already present on "
                                f"`{ds.target_base}` (`{target_base_sha[:12]}`)."
                            )
                        },
                        retry=False,
                    )
                except Exception:
                    pass
                auto_map.pop(pr_key, None)
                ignored_set.add(pr_key)
                dirty_state = True
            continue

        clean_push_sha = up_head if clean_mode == "fast_path" else clean_commit_sha
        if not _SHA40_RE.fullmatch(clean_push_sha):
            continue

        if dry_run:
            _log_info(
                f"[dry-run] Auto-drop: PR #{pr_num} ({up_head[:12]}) now applies cleanly onto "
                f"{ds.target_repo}:{ds.target_base} ({clean_mode}); would drop synthetic conflict resolution, "
                f"run fresh audit, and promote Draft -> Ready.",
                secrets,
            )
            continue

        if processed_new >= limit:
            _log_info(
                f"Auto-drop: PR #{pr_num} is ready to drop synthetic resolution, deferring to next cycle (max_prs_per_run={limit}).",
                secrets,
            )
            deferred = True
            continue
        if daily_count >= ds.max_reviews_per_day:
            _log_info(
                f"Auto-drop: PR #{pr_num} ready to drop synthetic resolution, deferring until daily review cap resets.",
                secrets,
            )
            deferred = True
            continue
        if preflight_blocked:
            deferred = True
            continue

        # Run fresh Phase 1 audit on the clean commits BEFORE force-pushing.
        run_git(["checkout", "--detach", "--force", clean_push_sha], cwd=cfg.repository.clone_dir)
        run_git(["clean", "-fdx"], cwd=cfg.repository.clone_dir)
        pr_title_str = entry.get("pr_title") or str(pr_obj.get("title") or f"PR #{pr_num}")
        _log_info(
            f"[Auto-drop] PR #{pr_num} ({up_head[:12]}) now applies cleanly ({clean_mode}); running fresh audit...",
            secrets,
        )
        _notify_pr_detected_once(
            notifier,
            state,
            state_path,
            ref_key=f"auto-drop:{pr_num}:{clean_push_sha}",
            source="Auto-drop Draft PR re-audit",
            ref_label=f"#{pr_num} ({up_head[:12]})",
            title=pr_title_str,
            url=str(pr_obj.get("html_url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}"),
            mode=clean_mode,
            dry_run=dry_run,
        )
        raw_pr_body = str(pr_obj.get("body") or "")
        clean_pr_body = _strip_auto_resolved_draft_banner(raw_pr_body)
        synthetic_pr = PullRequestInfo(
            number=pr_num,
            title=pr_title_str,
            url=str(pr_obj.get("html_url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}"),
            base_ref=ds.target_base,
            head_ref=entry["mirror_branch"],
            base_sha=target_base_sha,
            head_sha=clean_push_sha,
            is_cross_repository=False,
            body=clean_pr_body,
        )
        try:
            effective_worker = _resolve_worker_client(cfg, worker_client)
            extra_worker_kw: dict[str, Any] = (
                {"worker_client": effective_worker} if effective_worker is not None else {}
            )
            auto_drop_patch, auto_drop_files = _extract_target_dynamic_patch(
                cfg.repository.clone_dir,
                target_base_sha=target_base_sha,
                cherry_commit_sha=clean_push_sha,
                secrets=secrets,
            )
            auto_drop_changed_files = (
                auto_drop_files
                or _changed_files_in_range(cfg.repository.clone_dir, target_base_sha, clean_push_sha)
            )
            auto_drop_overlap = _format_overlapping_open_prs(
                open_pr_index,
                auto_drop_changed_files,
                exclude_pr_number=pr_num,
                clone_dir=cfg.repository.clone_dir,
                upstream_base_sha=up_base,
                blocked_sha=up_head,
            )
            auto_drop_overlap_line = format_compact_overlap_line(
                open_pr_index or {},
                auto_drop_changed_files,
                exclude_pr_number=pr_num,
                clone_dir=cfg.repository.clone_dir,
                upstream_base_sha=up_base,
                blocked_sha=up_head,
            )
            auto_drop_refs = _safe_read_reviewed_pr_refs(cfg.repository.clone_dir, pr_num)
            auto_pr_reviews_ro = _normalize_pr_reviews(state.get("pr_reviews"))
            auto_pr_rec_ro = auto_pr_reviews_ro.get(pr_key, {})
            auto_prev_head = str(
                auto_pr_rec_ro.get("last_reviewed_head_sha")
                or auto_pr_rec_ro.get("last_head_sha")
                or auto_drop_refs.get("head")
                or entry.get("bot_pushed_sha")
                or ""
            ).strip()
            auto_prev_base = str(
                auto_pr_rec_ro.get("last_reviewed_base_sha")
                or auto_drop_refs.get("base")
                or ""
            ).strip()
            auto_prior_cid = entry.get("last_comment_id") or (
                auto_pr_rec_ro.get("last_comment_id") if isinstance(auto_pr_rec_ro, Mapping) else None
            )
            auto_prior_body = _fetch_prior_review_body_by_id(
                rest_client,
                read_token,
                ds.target_repo,
                auto_prior_cid
                if isinstance(auto_prior_cid, int) and not isinstance(auto_prior_cid, bool) and auto_prior_cid > 0
                else None,
            )
            auto_drop_delta = (
                _safe_build_previous_review_delta(
                    cfg.repository.clone_dir,
                    prev_head_sha=auto_prev_head,
                    prev_base_sha=auto_prev_base,
                    new_head_sha=clean_push_sha,
                    new_base_sha=target_base_sha,
                    prior_review_body=auto_prior_body,
                )
                if (auto_prev_head or auto_prior_body)
                else ""
            )
            dyn_target_kw: dict[str, Any] = (
                {
                    "dynamic_repo_url": ds.target_url,
                    "dynamic_base_sha": target_base_sha,
                    "dynamic_head_sha": target_base_sha,
                    "dynamic_patch_text": auto_drop_patch,
                    "abort_on_target_compile_fail": True,
                }
                if auto_drop_patch
                else {}
            )
            worker_patch_kw: dict[str, Any] = (
                {
                    "worker_repo_url": ds.target_url,
                    "worker_base_sha": target_base_sha,
                    "worker_head_sha": target_base_sha,
                    "worker_patch_text": auto_drop_patch,
                    "worker_fallback_repo_url": ds.upstream_url,
                    "worker_fallback_base_sha": up_base,
                    "worker_fallback_head_sha": up_head,
                }
                if auto_drop_patch
                else {
                    "worker_base_sha": up_base,
                    "worker_head_sha": up_head,
                }
            )
            audit_res = _call_pipeline_runner(
                pipeline_runner,
                cfg,
                synthetic_pr,
                sync_clone=False,
                test_system_prompt=TEST_HARNESS_SYSTEM_PROMPT,
                repo_url=ds.upstream_url,
                overlapping_open_prs=auto_drop_overlap,
                previous_review_delta=auto_drop_delta,
                overlap_summary=auto_drop_overlap_line,
                allow_dynamic=True,
                extra_secrets=secrets,
                persist_private_repro=False,
                **worker_patch_kw,
                **dyn_target_kw,
                **extra_worker_kw,
            )
        except Exception as exc:
            _log_err(f"Auto-drop: audit pipeline error for PR #{pr_num}: {_format_exc(exc)}", secrets)
            deferred = True
            continue

        if audit_res.target_compile_failed:
            _log_info(
                f"[Auto-drop] PR #{pr_num} ({up_head[:12]}) cherry-picked cleanly but failed to compile "
                f"against updated {ds.target_base}; keeping Draft PR until prerequisites merge.",
                secrets,
            )
            diag_files = extract_compiler_diagnostic_files(audit_res.target_compile_error or audit_res.error or "")
            entry["compile_failed"] = True
            if diag_files:
                entry["compile_error_files"] = diag_files
            else:
                entry.pop("compile_error_files", None)
            dirty_state = True
            _mark_entry_checked(entry)
            continue

        if not audit_res.ok or not audit_res.final_markdown.strip():
            _log_err(
                f"Auto-drop: audit pipeline failed for PR #{pr_num}: {audit_res.error or 'empty review output'}",
                secrets,
            )
            if audit_res.preflight_failed:
                preflight_blocked = True
                if _is_quota_blocked_result(audit_res):
                    _update_quota_alert_state(
                        notifier,
                        state,
                        state_path,
                        blocked=True,
                        details=audit_res.error,
                        dry_run=dry_run,
                    )
            deferred = True
            continue
        _update_quota_alert_state(notifier, state, state_path, blocked=False, dry_run=dry_run)

        if audit_res.security_hold:
            drop_banner_held = (
                f"> ✅ **Auto-resolved conflict dropped:** Upstream commits from `{up_head[:12]}` now apply cleanly "
                f"onto `{ds.target_base}` (`{target_base_sha[:12]}`). Replaced branch with unmodified upstream commits "
                "and ran a fresh audit below.\n\n"
            )
            auto_pr_url_held = str(pr_obj.get("html_url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}")
            _delete_stale_target_pr_caches(cfg.repository.work_dir, pr_num)
            pr_reviews_auto_held = _normalize_pr_reviews(state.get("pr_reviews"))
            prior_auto_rec = pr_reviews_auto_held.get(pr_key, {"count": 0, "last_head_sha": ""})
            prior_auto_cnt = int(prior_auto_rec.get("count", 0)) if isinstance(prior_auto_rec, Mapping) else 0
            held_pr_entry: dict[str, Any] = {
                "count": prior_auto_cnt + 1,
                "last_head_sha": clean_push_sha,
                "security_hold": True,
            }
            if isinstance(entry.get("last_comment_id"), int) and not isinstance(entry.get("last_comment_id"), bool):
                held_pr_entry["last_comment_id"] = entry["last_comment_id"]
            elif isinstance(prior_auto_rec.get("last_comment_id"), int) and not isinstance(prior_auto_rec.get("last_comment_id"), bool):
                held_pr_entry["last_comment_id"] = prior_auto_rec["last_comment_id"]
            pr_reviews_auto_held[pr_key] = held_pr_entry
            state["pr_reviews"] = pr_reviews_auto_held
            auto_map.pop(pr_key, None)
            dirty_state = True
            daily_count, processed_new, _, _ = _handle_security_hold(
                cfg,
                source_kind="auto_drop",
                pr_number=pr_num,
                base_sha=target_base_sha,
                head_sha=clean_push_sha,
                title=pr_title_str,
                url=auto_pr_url_held,
                ref_label=f"{ds.target_repo}#{pr_num} ({up_head[:12]})",
                result=audit_res,
                publish_metadata={
                    "pr_number": pr_num,
                    "pr_url": auto_pr_url_held,
                    "mirror_branch": entry["mirror_branch"],
                    "bot_pushed_sha": entry["bot_pushed_sha"],
                    "clean_mode": clean_mode,
                    "clean_push_sha": clean_push_sha,
                    "upstream_base_sha": up_base,
                    "upstream_head_sha": up_head,
                    "target_base_sha": target_base_sha,
                    "prior_comment_id": entry.get("last_comment_id"),
                    "is_draft": bool(pr_obj.get("draft") is True),
                    "node_id": str(pr_obj.get("node_id") or "").strip(),
                    "drop_banner": drop_banner_held,
                    "clean_pr_body": clean_pr_body if clean_pr_body != raw_pr_body else "",
                },
                state=state,
                state_path=state_path,
                daily_count=daily_count,
                processed_new=processed_new,
                notifier=notifier,
                secrets=secrets,
                target_repo=ds.target_repo,
                dry_run=dry_run,
            )
            continue

        # Force-push clean unmodified upstream commits to the mirror branch.
        fork_url = f"https://github.com/{ds.fork_repo}.git"
        push_env = _git_auth_env_for_url(fork_url, fork_token)
        try:
            run_git(
                ["push", "--force", "--", fork_url, f"{clean_push_sha}:refs/heads/{entry['mirror_branch']}"],
                cwd=cfg.repository.clone_dir,
                env=push_env,
                timeout_s=180.0,
            )
        except Exception as exc:
            _log_err(f"Auto-drop: failed to force-push clean branch for PR #{pr_num}: {_format_exc(exc)}", secrets)
            deferred = True
            continue

        tok = get_app_token()
        drop_banner = (
            f"> ✅ **Auto-resolved conflict dropped:** Upstream commits from `{up_head[:12]}` now apply cleanly "
            f"onto `{ds.target_base}` (`{target_base_sha[:12]}`). Replaced branch with unmodified upstream commits "
            "and ran a fresh audit below.\n\n"
        )
        posted_drop_cid = _post_upstream_pr_comment_and_labels(
            cfg,
            ds,
            app_token=tok,
            rest_client=rest_client,
            pr_num=pr_num,
            audit_markdown=drop_banner + audit_res.final_markdown,
            help_wanted=bool(audit_res.help_wanted),
            upstream_labels=(),
            marker_head_sha=clean_push_sha,
            prior_comment_id=entry.get("last_comment_id"),
            collapse_prior=True,
            secrets=secrets,
            state=state,
        )

        if clean_pr_body != raw_pr_body:
            _update_pr_body(
                rest_client,
                tok,
                ds.target_repo,
                pr_num,
                clean_pr_body,
                secrets=secrets,
            )

        promoted = False
        if pr_obj.get("draft") is True:
            node_id = str(pr_obj.get("node_id") or "").strip()
            promoted = _promote_draft_pr_to_ready(
                rest_client,
                tok,
                node_id,
                pr_num=pr_num,
                secrets=secrets,
            )
            if promoted:
                _log_info(f"Auto-drop: promoted Draft PR #{pr_num} to Ready for Review.", secrets)

        daily_count = _increment_daily_review_count(state)
        processed_new += 1
        auto_map.pop(pr_key, None)
        if pr_obj.get("draft") is True and not promoted:
            ignored_set.add(pr_key)
        else:
            ignored_set.discard(pr_key)
        _sync_ignored_to_state()
        pr_reviews_auto = _normalize_pr_reviews(state.get("pr_reviews"))
        if pr_key in pr_reviews_auto:
            rec_auto = dict(pr_reviews_auto[pr_key])
            rec_auto.pop("security_hold", None)
            rec_auto["last_head_sha"] = clean_push_sha
            rec_auto["last_reviewed_head_sha"] = clean_push_sha
            rec_auto["last_reviewed_base_sha"] = target_base_sha
            if isinstance(posted_drop_cid, int) and not isinstance(posted_drop_cid, bool) and posted_drop_cid > 0:
                rec_auto["last_comment_id"] = posted_drop_cid
            pr_reviews_auto[pr_key] = rec_auto
            state["pr_reviews"] = pr_reviews_auto
        dirty_state = True
        save_direct_sync_state(state_path, state)
        _safe_pin_reviewed_pr_refs(
            cfg.repository.clone_dir,
            pr_num,
            clean_push_sha,
            base_sha=target_base_sha,
        )
        _log_info(
            f"Auto-drop: PR #{pr_num} replaced with clean upstream commits ({clean_push_sha[:12]}) and re-audited.",
            secrets,
        )
        auto_pr_url = str(pr_obj.get("html_url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}")
        auto_action = "promoted Draft -> Ready" if promoted else "updated"
        if notifier is not None:
            notifier.notify_pr_posted(
                pr_url=auto_pr_url,
                title=pr_title_str,
                pr_number=pr_num,
                is_draft=bool(pr_obj.get("draft") is True and not promoted),
                action=auto_action,
                mode=clean_mode,
                help_wanted=bool(audit_res.help_wanted),
                degraded=bool(audit_res.degraded),
            )
        _run_post_review_after_publish(
            cfg,
            posted_review=drop_banner + audit_res.final_markdown,
            pr_url=auto_pr_url,
            pr_number=pr_num,
            title=pr_title_str,
            head_sha=clean_push_sha,
            action=auto_action,
            mode=clean_mode,
            pipeline_result=audit_res,
            notifier=notifier,
            dry_run=dry_run,
            secrets=secrets,
        )

    _sync_ignored_to_state()
    if not dry_run and dirty_state:
        save_direct_sync_state(state_path, state)

    return daily_count, processed_new, preflight_blocked, deferred


def _truncate_with_balanced_backticks(text: str, max_chars: int) -> str:
    """Truncate text to at most max_chars without leaving an unclosed inline backtick span."""
    if max_chars <= 0 or not text:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        raw = text[:max_chars]
        if raw.count("`") % 2 == 1:
            raw = raw.replace("`", "'")
        return raw

    clipped = text[: max_chars - 3].rstrip()
    if clipped.count("`") % 2 == 1:
        last_tick = clipped.rfind("`")
        trimmed = clipped[:last_tick].rstrip() if last_tick >= 0 else ""
        if trimmed:
            clipped = trimmed
        else:
            if max_chars >= 5:
                inner = text[: max_chars - 4].rstrip()
                if len(inner) > 1 and inner.count("`") % 2 == 1:
                    return f"{inner}`..."
            clipped = clipped.replace("`", "'")
    return f"{clipped}..."


def _format_conflict_tracking_issue_body(
    pending_map: Mapping[str, Mapping[str, Any]],
    *,
    target_repo: str,
    target_base: str,
    target_base_sha: str,
    open_pr_index: Mapping[int, Mapping[str, Any]] | None = None,
) -> str:
    """Render the single rolling GitHub Issue body listing skipped upstream conflicts."""
    lines: list[str] = [_CONFLICT_TRACKER_MARKER, ""]
    if not pending_map:
        lines.append(
            f"All previously blocked upstream merges have now been resolved, mirrored, or superseded on "
            f"`{target_repo}:{target_base}` (`{target_base_sha[:12]}`)."
        )
        return "\n".join(lines) + "\n"

    lines.append(
        f"**{len(pending_map)}** upstream merge(s) could not cherry-pick, auto-resolve, or compile cleanly onto "
        f"`{target_repo}:{target_base}` (`{target_base_sha[:12]}`)."
    )
    lines.append("")
    lines.append(
        "This issue is updated automatically. Entries are retried whenever `master` advances on relevant "
        "files and removed automatically once a PR is opened or superseded."
    )
    lines.append("")
    for sha, entry in pending_map.items():
        raw_title = str(entry.get("pr_title") or sha[:12]).strip()
        safe_title = neutralize_github_refs(raw_title, neutralize_bare_refs=True)
        cfiles = entry.get("conflict_files") or []
        files_md = ", ".join(f"`{f}`" for f in cfiles[:8]) if cfiles else "*(unknown)*"
        reason_raw = str(entry.get("reason") or "Cherry-pick conflict (manual rebase needed).").strip()
        if len(reason_raw) > 450:
            reason_raw = _truncate_with_balanced_backticks(reason_raw, 450)
        safe_reason = neutralize_github_refs(reason_raw, neutralize_bare_refs=True)
        is_semantic = str(entry.get("kind") or "").strip().lower() == "semantic_compile"
        lines.append(f"### `{sha[:12]}` — {safe_title}")
        lines.append(f"- Upstream commit: https://github.com/bitcoin/bitcoin/commit/{sha}")
        if is_semantic:
            lines.append("- Kind: Semantic conflict (cherry-pick applied cleanly, failed to compile on target base)")
            lines.append(f"- Affected files: {files_md}")
        else:
            lines.append(f"- Conflicted files: {files_md}")
        lines.append(f"- Reason: {safe_reason}")

        raw_b_prs = entry.get("blocking_prs") or []
        if open_pr_index is not None:
            display_prs = [
                n
                for n in raw_b_prs
                if isinstance(n, int) and not isinstance(n, bool) and n > 0 and n in open_pr_index
            ]
        else:
            display_prs = [
                n
                for n in raw_b_prs
                if isinstance(n, int) and not isinstance(n, bool) and n > 0
            ]
        raw_b_pending = entry.get("blocking_pending_shas") or []
        display_pending = [
            s.lower()
            for s in raw_b_pending
            if isinstance(s, str) and s.lower() in pending_map
        ]

        blocker_parts: list[str] = []
        for n in display_prs:
            pr_meta = open_pr_index.get(n) if open_pr_index is not None else None
            pr_title_raw = " ".join(str(pr_meta.get("title") or "").split()) if isinstance(pr_meta, Mapping) else ""
            if pr_title_raw:
                if len(pr_title_raw) > 160:
                    pr_title_raw = pr_title_raw[:157].rstrip() + "..."
                safe_pr_title = neutralize_github_refs(pr_title_raw, neutralize_bare_refs=True).replace("`", "'")
                blocker_parts.append(f"#{n} (`{safe_pr_title}`)")
            else:
                blocker_parts.append(f"#{n}")

        for s in display_pending:
            pend_meta = pending_map.get(s) or {}
            pend_title_raw = " ".join(str(pend_meta.get("pr_title") or "").split())
            if pend_title_raw:
                if len(pend_title_raw) > 120:
                    pend_title_raw = pend_title_raw[:117].rstrip() + "..."
                safe_pend_title = neutralize_github_refs(pend_title_raw, neutralize_bare_refs=True).replace("`", "'")
                blocker_parts.append(f"pending conflict `{s[:12]}` (`{safe_pend_title}`)")
            else:
                blocker_parts.append(f"pending conflict `{s[:12]}`")

        if blocker_parts:
            lines.append(f"- Blocked by: {', '.join(blocker_parts)}")

        raw_analysis = " ".join(str(entry.get("blocker_summary") or "").split())
        if raw_analysis:
            safe_analysis = neutralize_github_refs(raw_analysis, neutralize_bare_refs=True)
            lines.append(f"- Analysis: {safe_analysis}")

        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _compute_conflict_tracking_issue_hash(body: str, *, is_open: bool) -> str:
    """Hash rendered entries section + open/closed state, excluding volatile target_base_sha[:12] header."""
    if not is_open:
        semantic_payload = "closed\n"
    else:
        idx = body.find("\n### ")
        entries_section = body[idx + 1 :] if idx != -1 else body
        semantic_payload = f"open\n{entries_section}"
    return hashlib.sha256(semantic_payload.encode("utf-8")).hexdigest()


def _format_rolling_issue_discord_items(
    pending_map: Mapping[str, Mapping[str, Any]],
    open_pr_index: Mapping[int, Mapping[str, Any]] | None = None,
) -> list[str]:
    """Format rolling-issue Discord items with live [blocked by ...] tags never clipped at 180 chars."""
    items: list[str] = []
    for sha, entry in pending_map.items():
        raw_title = " ".join(str(entry.get("pr_title") or sha[:12]).split())
        safe_title = neutralize_github_refs(raw_title, neutralize_bare_refs=True)

        raw_prs = entry.get("blocking_prs") or []
        if open_pr_index is not None:
            live_prs = [
                n
                for n in raw_prs
                if isinstance(n, int) and not isinstance(n, bool) and n > 0 and n in open_pr_index
            ]
        else:
            live_prs = [
                n
                for n in raw_prs
                if isinstance(n, int) and not isinstance(n, bool) and n > 0
            ]
        live_pending = [
            s.lower()
            for s in (entry.get("blocking_pending_shas") or [])
            if isinstance(s, str) and s.lower() in pending_map
        ]

        tags: list[str] = [f"#{n}" for n in live_prs[:3]]
        if len(tags) < 3:
            for s in live_pending[: 3 - len(tags)]:
                tags.append(f"pending {s[:12]}")
        suffix = f" [blocked by {', '.join(tags)}]" if tags else ""

        if len(suffix) >= _MAX_DISCORD_ROLLING_LINE_CHARS:
            items.append(suffix[:_MAX_DISCORD_ROLLING_LINE_CHARS])
            continue

        max_title_len = _MAX_DISCORD_ROLLING_LINE_CHARS - len(suffix)
        if len(safe_title) > max_title_len:
            safe_title = _truncate_with_balanced_backticks(safe_title, max_title_len)
        items.append(f"{safe_title}{suffix}")
    return items


def _audit_pending_conflicts(
    cfg: BotConfig,
    *,
    target_base_sha: str,
    state: dict[str, Any],
    state_path: Path,
    open_pr_index: Mapping[int, Mapping[str, Any]] | None,
    dry_run: bool,
    secrets: Sequence[str],
    auditor_backend_override: ReviewerBackend | None = None,
) -> bool:
    """Run capped end-of-cycle Conflict Auditor attribution/backfill on pending_conflicts."""
    if dry_run:
        return False
    pending_map = _normalize_pending_conflicts(state.get("pending_conflicts"))
    state["pending_conflicts"] = pending_map
    if not pending_map:
        return False

    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    max_llm_per_cycle = max(1, int(getattr(cfg.pipeline, "conflict_audit_max_per_cycle", 3) or 3))
    auditor_name = str(getattr(cfg.pipeline, "conflict_auditor", "") or "").strip()
    llm_configured = (auditor_backend_override is not None) or (
        bool(auditor_name) and auditor_name in cfg.backends
    )
    llm_budget_remaining = max_llm_per_cycle
    checked_out_target = False
    attribution_changed = False
    state_dirty = False
    clone_dir = cfg.repository.clone_dir
    has_git = (clone_dir / ".git").exists()

    for sha, entry in pending_map.items():
        up_base = str(entry.get("upstream_base_sha") or "").strip()
        cfiles = list(entry.get("conflict_files") or [])
        efiles = list(entry.get("compile_error_files") or [])
        listed_prs = [
            n
            for n in (entry.get("blocking_prs") or [])
            if isinstance(n, int) and not isinstance(n, bool) and n > 0
        ]
        listed_pending = [
            s.lower()
            for s in (entry.get("blocking_pending_shas") or [])
            if isinstance(s, str) and s.strip()
        ]

        if open_pr_index and has_git and _SHA40_RE.fullmatch(up_base):
            anc_pairs = find_upstream_ancestor_prs(
                clone_dir,
                up_base,
                open_pr_index,
                blocked_sha=sha,
            )
            current_ancestor_prs = sorted({pr_num for pr_num, _dist in anc_pairs if pr_num > 0})
        else:
            current_ancestor_prs = []

        never_analyzed = not str(entry.get("blocker_analyzed_at") or "").strip()
        pr_missing = (open_pr_index is not None) and any(n not in open_pr_index for n in listed_prs)
        pending_missing = any(s not in pending_map for s in listed_pending)
        blocker_cleared = pr_missing or pending_missing

        prev_source = str(entry.get("blocker_analysis_source") or "").strip().lower()
        retry_after_dt = _parse_github_iso_utc(entry.get("blocker_retry_after"))
        in_fallback_cooldown = (
            prev_source == "fallback"
            and retry_after_dt is not None
            and now_utc < retry_after_dt
        )

        prev_ancestors = {
            n
            for n in (entry.get("analyzed_ancestor_prs") or [])
            if isinstance(n, int) and not isinstance(n, bool) and n > 0
        }
        has_new_ancestors = (not listed_prs) and bool(set(current_ancestor_prs) - prev_ancestors)
        trigger_3 = has_new_ancestors and not in_fallback_cooldown
        trigger_4 = (
            prev_source == "fallback"
            and llm_configured
            and (retry_after_dt is None or now_utc >= retry_after_dt)
        )

        if not (never_analyzed or blocker_cleared or trigger_3 or trigger_4):
            continue

        if llm_configured and llm_budget_remaining <= 0:
            _log_info(
                f"[Conflict Auditor] Reached conflict_audit_max_per_cycle={max_llm_per_cycle}; "
                f"deferring audit for {sha[:12]} to next cycle.",
                secrets,
            )
            continue

        if llm_configured:
            if not checked_out_target and has_git and _SHA40_RE.fullmatch(target_base_sha):
                run_git(["checkout", "--detach", "--force", target_base_sha], cwd=clone_dir)
                run_git(["clean", "-fdx"], cwd=clone_dir)
                checked_out_target = True
            llm_budget_remaining -= 1

        try:
            audit_result = run_conflict_audit(
                cfg,
                blocked_sha=sha,
                upstream_base_sha=up_base,
                target_base_sha=target_base_sha,
                pr_title=str(entry.get("pr_title") or ""),
                conflict_files=cfiles,
                compile_error_files=efiles,
                reason=str(entry.get("reason") or ""),
                kind=str(entry.get("kind") or "textual"),
                open_pr_index=open_pr_index,
                pending_conflicts=pending_map,
                backend_override=auditor_backend_override,
                compile_error="",
            )
        except Exception as exc:
            _log_err(
                f"[Conflict Auditor] Unexpected error analyzing {sha[:12]}: {_format_exc(exc)}",
                secrets,
            )
            continue

        old_snapshot = (
            list(entry.get("blocking_prs") or []),
            list(entry.get("blocking_pending_shas") or []),
            str(entry.get("blocker_summary") or ""),
        )
        new_blocking_prs = sorted(
            {
                n
                for n in audit_result.blocking_prs
                if isinstance(n, int) and not isinstance(n, bool) and n > 0
            }
        )[:10]
        new_blocking_pending = sorted(
            {
                s.strip().lower()
                for s in audit_result.blocking_pending_shas
                if isinstance(s, str) and _SHA40_RE.fullmatch(s.strip())
            }
        )[:10]
        new_summary = str(audit_result.summary or "").strip()[:300]
        new_confidence = (
            audit_result.confidence
            if audit_result.confidence in ("high", "medium", "low")
            else "low"
        )
        new_source = (
            audit_result.source
            if audit_result.source in ("llm", "deterministic", "fallback")
            else "deterministic"
        )

        entry["blocking_prs"] = new_blocking_prs
        entry["blocking_pending_shas"] = new_blocking_pending
        if new_summary:
            entry["blocker_summary"] = new_summary
        else:
            entry.pop("blocker_summary", None)
        entry["blocker_confidence"] = new_confidence
        entry["blocker_analyzed_at"] = now_iso
        entry["blocker_analysis_source"] = new_source
        entry["analyzed_ancestor_prs"] = current_ancestor_prs
        if new_source == "fallback":
            retry_dt = now_utc + timedelta(seconds=_CONFLICT_AUDIT_FALLBACK_COOLDOWN_S)
            entry["blocker_retry_after"] = retry_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            entry.pop("blocker_retry_after", None)

        state_dirty = True
        new_snapshot = (new_blocking_prs, new_blocking_pending, new_summary)
        if new_snapshot != old_snapshot:
            attribution_changed = True

        blockers_desc = (
            ", ".join(
                [f"#{n}" for n in new_blocking_prs]
                + [f"pending {s[:12]}" for s in new_blocking_pending]
            )
            or "none"
        )
        err_note = f" ({audit_result.error})" if audit_result.error else ""
        _log_info(
            f"[Conflict Auditor] {sha[:12]}: source={new_source}, confidence={new_confidence}, "
            f"blockers={blockers_desc}{err_note}",
            secrets,
        )

    if state_dirty:
        save_direct_sync_state(state_path, state)

    return attribution_changed


def _sync_conflict_tracking_issue(
    ds: DirectSyncConfig,
    *,
    read_token: str,
    get_app_token: Callable[[], str],
    rest_client: GitHubClient,
    state: dict[str, Any],
    state_path: Path,
    target_base_sha: str,
    secrets: Sequence[str],
    notifier: DiscordWebhookNotifier | None = None,
    open_pr_index: Mapping[int, Mapping[str, Any]] | None = None,
) -> None:
    """Create, update, or auto-close the single rolling GitHub tracking issue for pending conflicts."""
    pending_map = _normalize_pending_conflicts(state.get("pending_conflicts"))
    state["pending_conflicts"] = pending_map
    issue_num = _normalize_issue_number(state.get("conflict_tracking_issue_number"))

    if not pending_map and issue_num is None:
        return

    try:
        if issue_num is None and pending_map:
            status, raw = rest_client._rest_request(
                "GET",
                f"/repos/{ds.target_repo}/issues?state=all&per_page=50",
                read_token,
                retry=False,
            )
            if status == 200:
                items = json.loads(raw)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, Mapping) or "pull_request" in item:
                            continue
                        user = _as_mapping(item.get("user"))
                        if not _is_trusted_bot_identity(
                            user,
                            expected_bot_user_id=state.get("bot_user_id"),
                            expected_bot_login=str(state.get("bot_login") or ""),
                            fork_owner=ds.fork_repo.split("/", 1)[0],
                        ):
                            continue
                        body_txt = str(item.get("body") or "")
                        if _CONFLICT_TRACKER_MARKER in body_txt:
                            found_num = _normalize_issue_number(item.get("number"))
                            if found_num is not None:
                                issue_num = found_num
                                state["conflict_tracking_issue_number"] = issue_num
                                break

        body = _format_conflict_tracking_issue_body(
            pending_map,
            target_repo=ds.target_repo,
            target_base=ds.target_base,
            target_base_sha=target_base_sha,
            open_pr_index=open_pr_index,
        )
        semantic_hash = _compute_conflict_tracking_issue_hash(body, is_open=bool(pending_map))
        if issue_num is not None and semantic_hash == str(state.get("conflict_tracking_issue_hash") or "").strip():
            return

        tok = get_app_token()

        if issue_num is not None:
            patch_payload: dict[str, Any] = {
                "title": _CONFLICT_TRACKER_TITLE,
                "body": body,
                "state": "open" if pending_map else "closed",
            }
            p_status, _ = rest_client._rest_request(
                "PATCH",
                f"/repos/{ds.target_repo}/issues/{issue_num}",
                tok,
                payload=patch_payload,
                retry=False,
                accept_statuses=frozenset({200, 404}),
            )
            if p_status == 200:
                state["conflict_tracking_issue_hash"] = semantic_hash
                save_direct_sync_state(state_path, state)
                if notifier is not None:
                    recent_titles = _format_rolling_issue_discord_items(pending_map, open_pr_index)
                    notifier.notify_rolling_issue(
                        target_repo=ds.target_repo,
                        issue_number=issue_num,
                        action="updated" if pending_map else "closed",
                        pending_count=len(pending_map),
                        recent_titles=recent_titles,
                    )
                return
            if not pending_map:
                state["conflict_tracking_issue_number"] = None
                state["conflict_tracking_issue_hash"] = ""
                save_direct_sync_state(state_path, state)
                return
            issue_num = None
            state["conflict_tracking_issue_number"] = None
            state["conflict_tracking_issue_hash"] = ""

        if pending_map:
            c_status, c_raw = rest_client._rest_request(
                "POST",
                f"/repos/{ds.target_repo}/issues",
                tok,
                payload={"title": _CONFLICT_TRACKER_TITLE, "body": body},
                retry=False,
            )
            if c_status in (200, 201):
                created = json.loads(c_raw) if c_raw else None
                if isinstance(created, Mapping):
                    _record_observed_bot_identity(state, created.get("user"))
                    new_num = _normalize_issue_number(created.get("number"))
                    if new_num is not None:
                        state["conflict_tracking_issue_number"] = new_num
                        state["conflict_tracking_issue_hash"] = semantic_hash
                        save_direct_sync_state(state_path, state)
                        _log_info(
                            f"Created rolling conflict tracking issue #{new_num} on {ds.target_repo} "
                            f"({len(pending_map)} blocked upstream merge(s)).",
                            secrets,
                        )
                        if notifier is not None:
                            recent_titles = _format_rolling_issue_discord_items(pending_map, open_pr_index)
                            notifier.notify_rolling_issue(
                                target_repo=ds.target_repo,
                                issue_number=new_num,
                                action="created",
                                pending_count=len(pending_map),
                                recent_titles=recent_titles,
                            )
    except Exception as exc:
        _log_err(
            f"Warning: failed to update conflict tracking issue on {ds.target_repo}: {_format_exc(exc)}",
            secrets,
        )


def _has_unretried_subtree_conflict(
    clone_dir: Path,
    pending_map: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Return True if any cached pending conflict is a git-subtree merge not yet retried with -m 1."""
    if not pending_map or not (clone_dir / ".git").exists():
        return False
    for sha, entry in pending_map.items():
        if entry.get("subtree_checked"):
            continue
        up_base = str(entry.get("upstream_base_sha") or "").strip()
        if not up_base:
            continue
        if (
            run_git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=clone_dir, check=False).returncode == 0
            and run_git(["cat-file", "-e", f"{up_base}^{{commit}}"], cwd=clone_dir, check=False).returncode == 0
            and is_subtree_merge_range(clone_dir, up_base, sha)
        ):
            return True
    return False


def _reconcile_pending_conflicts(
    cfg: BotConfig,
    ds: DirectSyncConfig,
    *,
    prev_target_base_sha: str,
    target_base_sha: str,
    fork_token: str,
    read_token: str,
    get_app_token: Callable[[], str],
    rest_client: GitHubClient,
    recent_target_prs: Sequence[Mapping[str, Any]],
    fork_owner: str,
    state: dict[str, Any],
    state_path: Path,
    daily_count: int,
    processed_new: int,
    limit: int,
    dry_run: bool,
    secrets: Sequence[str],
    pipeline_runner: Callable[..., PipelineResult],
    resolver_backend_override: ReviewerBackend | None = None,
    worker_client: AuditWorkerClient | None = None,
    open_pr_index: Mapping[int, Mapping[str, Any]] | None = None,
    notifier: DiscordWebhookNotifier | None = None,
) -> tuple[int, int, bool, bool, bool]:
    """Retry previously skipped conflicts whenever target_base_sha advances on their conflicted files.

    Returns (updated_daily_count, updated_processed_new, preflight_blocked, deferred, conflicts_changed).
    """
    pending_map = _normalize_pending_conflicts(state.get("pending_conflicts"))
    state["pending_conflicts"] = pending_map
    if not pending_map:
        return daily_count, processed_new, False, False, False

    old_base = prev_target_base_sha.strip()
    same_base = bool(old_base and old_base.lower() == target_base_sha.lower())
    has_unretried_subtree = _has_unretried_subtree_conflict(cfg.repository.clone_dir, pending_map)
    if same_base and not has_unretried_subtree:
        return daily_count, processed_new, False, False, False

    changed_on_master: set[str] = set()
    if old_base and _SHA40_RE.fullmatch(old_base):
        probe = run_git(["cat-file", "-e", f"{old_base}^{{commit}}"], cwd=cfg.repository.clone_dir, check=False)
        if probe.returncode == 0:
            diff_out = run_git(
                ["-c", "core.quotePath=false", "diff", "--name-only", f"{old_base}..{target_base_sha}"],
                cwd=cfg.repository.clone_dir,
                check=False,
            ).stdout
            changed_on_master = {ln.strip() for ln in diff_out.splitlines() if ln.strip()}

    preflight_blocked = False
    deferred = False
    conflicts_changed = False

    def _remove_conflict(target_sha: str) -> None:
        nonlocal conflicts_changed
        pending_map.pop(target_sha, None)
        if target_sha in state.get("conflicts", []):
            state["conflicts"] = [c for c in state["conflicts"] if c != target_sha]
        conflicts_changed = True

    for sha in list(pending_map.keys()):
        entry = pending_map[sha]
        short_sha = sha[:12]
        mirror_branch = f"{ds.branch_prefix}{short_sha}"
        up_base = entry["upstream_base_sha"]
        cfiles = set(entry.get("conflict_files") or [])

        if _has_active_security_hold(state, upstream_sha=sha):
            _log_info(
                f"[Pending conflict] Commit {short_sha}: active security hold exists; removing from conflict tracker.",
                secrets,
            )
            if not dry_run:
                _remove_conflict(sha)
                save_direct_sync_state(state_path, state)
            continue

        existing_url = _find_existing_target_pr(
            rest_client,
            read_token,
            ds.target_repo,
            fork_owner=fork_owner,
            mirror_branch=mirror_branch,
            sha=sha,
            recent_prs=recent_target_prs,
            trusted_authors=ds.trusted_authors,
            trusted_author_associations=ds.trusted_author_associations,
        )
        if existing_url:
            _log_info(
                f"[Pending conflict] Commit {short_sha}: PR already exists on {ds.target_repo} ({existing_url}); removing from conflict tracker.",
                secrets,
            )
            if not dry_run:
                _remove_conflict(sha)
                save_direct_sync_state(state_path, state)
            continue

        has_up_head = (
            run_git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=cfg.repository.clone_dir, check=False).returncode
            == 0
        )
        has_up_base = (
            run_git(["cat-file", "-e", f"{up_base}^{{commit}}"], cwd=cfg.repository.clone_dir, check=False).returncode
            == 0
        )
        if not (has_up_head and has_up_base):
            continue

        subtree_retry = bool(
            not entry.get("subtree_checked")
            and is_subtree_merge_range(cfg.repository.clone_dir, up_base, sha)
        )
        if same_base and not subtree_retry:
            continue

        is_semantic_entry = str(entry.get("kind") or "").strip().lower() == "semantic_compile"
        listed_prs = [
            n
            for n in (entry.get("blocking_prs") or [])
            if isinstance(n, int) and not isinstance(n, bool) and n > 0
        ]
        listed_pending = [
            s.lower()
            for s in (entry.get("blocking_pending_shas") or [])
            if isinstance(s, str) and s.strip()
        ]
        if open_pr_index is not None:
            live_prs = [n for n in listed_prs if n in open_pr_index]
            pr_cleared = len(live_prs) < len(listed_prs)
        else:
            live_prs = list(listed_prs)
            pr_cleared = False
        live_pending = [s for s in listed_pending if s in pending_map]
        pending_cleared = len(live_pending) < len(listed_pending)
        blocker_cleared = pr_cleared or pending_cleared

        watch_files: set[str] = set(cfiles) | {
            str(f).strip()
            for f in (entry.get("compile_error_files") or [])
            if isinstance(f, str) and str(f).strip()
        }
        if open_pr_index is not None:
            for pr_n in live_prs:
                pr_meta = open_pr_index.get(pr_n)
                if isinstance(pr_meta, Mapping):
                    for pf in pr_meta.get("files") or ():
                        if isinstance(pf, str) and pf.strip():
                            watch_files.add(pf.strip())

        if not subtree_retry:
            if blocker_cleared and not same_base:
                _log_info(
                    f"[Pending conflict] Commit {short_sha}: listed blocker cleared; retrying on {target_base_sha[:12]}.",
                    secrets,
                )
            elif (live_prs or live_pending) and changed_on_master and not (changed_on_master & watch_files):
                blocker_labels = [f"#{n}" for n in live_prs] + [f"pending {s[:12]}" for s in live_pending]
                _log_info(
                    f"[Pending conflict] Commit {short_sha}: skipping retry on {target_base_sha[:12]} "
                    f"(active blocker(s) {', '.join(blocker_labels)} still open and master did not touch watched files).",
                    secrets,
                )
                continue
            elif is_semantic_entry:
                if entry.get("last_attempted_base_sha", "").lower() == target_base_sha.lower():
                    continue
                if (
                    changed_on_master
                    and not (changed_on_master & watch_files)
                    and not any(_CPP_OR_BUILD_FILE_RE.search(f) for f in changed_on_master)
                ):
                    continue
            elif changed_on_master and watch_files and not (changed_on_master & watch_files):
                continue

        if subtree_retry and not dry_run:
            entry["subtree_checked"] = True
            save_direct_sync_state(state_path, state)

        mode, cherry_commit_sha, cherry_tree_sha, cherry_msg = _prepare_mirror_commit(
            cfg.repository.clone_dir,
            base_sha=up_base,
            head_sha=sha,
            target_base_sha=target_base_sha,
        )
        if mode == "empty":
            _log_info(
                f"[Pending conflict] Commit {short_sha}: now already present on {ds.target_repo}:{ds.target_base}; removing from conflict tracker.",
                secrets,
            )
            if not dry_run:
                _remove_conflict(sha)
                save_direct_sync_state(state_path, state)
            continue

        draft_pr = False
        conflict_files_list: list[str] = []
        conflict_audit_context = ""
        conflict_pr_body_note = ""
        effective_audit_base = target_base_sha if (mode == "cherry_picked" and cherry_commit_sha) else up_base
        effective_audit_head = cherry_commit_sha if (mode == "cherry_picked" and cherry_commit_sha) else sha
        dyn_res_override: DynamicVerificationResult | None = None
        effective_worker = _resolve_worker_client(cfg, worker_client)

        if mode == "conflict":
            detected_files = sorted({ln.strip() for ln in cherry_msg.splitlines() if ln.strip()})
            if detected_files and detected_files != entry.get("conflict_files"):
                entry["conflict_files"] = detected_files
                conflicts_changed = True

            resolver_name = cfg.pipeline.conflict_resolver
            can_retry_ai = bool(
                ds.auto_resolve_conflicts
                and (resolver_backend_override is not None or resolver_name)
                and (
                    subtree_retry
                    or entry.get("last_attempted_base_sha", "").lower() != target_base_sha.lower()
                )
            )
            if not can_retry_ai:
                continue

            if dry_run:
                _log_info(
                    f"[dry-run] [Pending conflict] Commit {short_sha}: still conflicts on {target_base_sha[:12]}; "
                    f"would re-attempt AI conflict resolution ({resolver_name or 'override'}).",
                    secrets,
                )
                continue

            if processed_new >= limit:
                deferred = True
                continue
            if daily_count >= ds.max_reviews_per_day:
                deferred = True
                continue
            if preflight_blocked:
                continue

            if resolver_backend_override is None:
                pf_ok, pf_results = run_preflight_checks(cfg, force=False)
                if not pf_ok:
                    preflight_blocked = True
                    quota_details = _preflight_quota_failure_details(pf_results)
                    if quota_details:
                        _update_quota_alert_state(
                            notifier,
                            state,
                            state_path,
                            blocked=True,
                            details=quota_details,
                            dry_run=dry_run,
                        )
                    continue
                _update_quota_alert_state(notifier, state, state_path, blocked=False, dry_run=dry_run)

            resolver_backend = (
                resolver_backend_override
                if resolver_backend_override is not None
                else create_backend(resolver_name, cfg.backends[resolver_name])
            )
            _log_info(
                f"[Pending conflict] Retrying AI conflict resolution for {short_sha} on updated {ds.target_base} ({target_base_sha[:12]})...",
                secrets,
            )
            pending_overlap_resolve = _format_overlapping_open_prs(
                open_pr_index,
                _changed_files_in_range(cfg.repository.clone_dir, up_base, sha),
                clone_dir=cfg.repository.clone_dir,
                upstream_base_sha=up_base,
                blocked_sha=sha,
            )
            resolution, dyn_res_override = _resolve_and_compile_check(
                cfg,
                ds,
                base_sha=up_base,
                head_sha=sha,
                target_base_sha=target_base_sha,
                resolver_backend=resolver_backend,
                worker_client=effective_worker,
                secrets=secrets,
                overlapping_open_prs=pending_overlap_resolve,
            )
            if resolution.ok and resolution.empty:
                _remove_conflict(sha)
                save_direct_sync_state(state_path, state)
                continue
            if not resolution.ok or not resolution.resolved_head_sha:
                entry["reason"] = (resolution.error or "unresolved")[:800]
                entry["last_attempted_base_sha"] = target_base_sha
                if resolution.conflict_files:
                    entry["conflict_files"] = list(resolution.conflict_files)
                retry_diag_src = (
                    (dyn_res_override.compile_error if dyn_res_override is not None else "")
                    or resolution.error
                )
                retry_diag_files = extract_compiler_diagnostic_files(retry_diag_src)
                if retry_diag_files:
                    entry["compile_error_files"] = retry_diag_files
                conflicts_changed = True
                save_direct_sync_state(state_path, state)
                continue

            mode = "auto_resolved"
            cherry_commit_sha = resolution.resolved_head_sha
            draft_pr = True
            conflict_files_list = list(resolution.conflict_files)
            conflict_audit_context = _format_conflict_audit_context(resolution)
            conflict_pr_body_note = _format_conflict_pr_body_note(
                resolution,
                target_repo=ds.target_repo,
                target_base=ds.target_base,
                target_base_sha=target_base_sha,
            )
            effective_audit_base = target_base_sha
            effective_audit_head = resolution.resolved_head_sha
        else:
            if dry_run:
                _log_info(
                    f"[dry-run] [Pending conflict] Commit {short_sha}: now applies cleanly onto "
                    f"{ds.target_repo}:{ds.target_base} ({mode}); would audit and open PR.",
                    secrets,
                )
                continue
            if processed_new >= limit:
                deferred = True
                continue
            if daily_count >= ds.max_reviews_per_day:
                deferred = True
                continue
            if preflight_blocked:
                continue

        raw_title = run_git(["log", "-1", "--format=%s", sha], cwd=cfg.repository.clone_dir).stdout.strip()
        raw_body = run_git(["log", "-1", "--format=%b", sha], cwd=cfg.repository.clone_dir).stdout.strip()
        safe_title = _sanitize_upstream_pr_title(raw_title)
        pr_title = f"[Review] {safe_title}"
        if len(pr_title) > 256:
            pr_title = pr_title[:253] + "..."
        pr_body = (
            f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{sha}\n\n"
            f"{neutralize_github_refs(raw_body, neutralize_bare_refs=True)}"
        )
        if is_subtree_merge_range(cfg.repository.clone_dir, up_base, sha):
            pr_body = f"{_format_subtree_pr_body_note()}\n\n{pr_body}"
        if conflict_pr_body_note:
            pr_body = f"{conflict_pr_body_note}\n\n{pr_body}"
        if len(pr_body) > 65000:
            pr_body = pr_body[:64950] + "\n\n... [commit message truncated]"

        run_git(["checkout", "--detach", "--force", effective_audit_head], cwd=cfg.repository.clone_dir)
        run_git(["clean", "-fdx"], cwd=cfg.repository.clone_dir)
        _log_info(
            f"[Pending conflict] Auditing unblocked upstream merge {short_sha} ({mode}): {raw_title}",
            secrets,
        )
        _notify_pr_detected_once(
            notifier,
            state,
            state_path,
            ref_key=f"pending:{sha}:{effective_audit_head}",
            source="Pending conflict retry",
            ref_label=short_sha,
            title=pr_title,
            url=f"https://github.com/bitcoin/bitcoin/commit/{sha}",
            mode=mode,
            dry_run=dry_run,
        )
        synthetic_pr = PullRequestInfo(
            number=0,
            title=pr_title,
            url=f"https://github.com/bitcoin/bitcoin/commit/{sha}",
            base_ref=ds.target_base if draft_pr else "upstream-base",
            head_ref=mirror_branch,
            base_sha=effective_audit_base,
            head_sha=effective_audit_head,
            is_cross_repository=False,
            body=pr_body,
        )
        target_patch_text = ""
        target_changed_files: list[str] = []
        if mode in ("cherry_picked", "auto_resolved") and cherry_commit_sha:
            target_patch_text, target_changed_files = _extract_target_dynamic_patch(
                cfg.repository.clone_dir,
                target_base_sha=target_base_sha,
                cherry_commit_sha=cherry_commit_sha,
                secrets=secrets,
            )
        pending_changed_files = (
            target_changed_files
            or _changed_files_in_range(cfg.repository.clone_dir, effective_audit_base, effective_audit_head)
        )
        pending_overlap_audit = _format_overlapping_open_prs(
            open_pr_index,
            pending_changed_files,
            clone_dir=cfg.repository.clone_dir,
            upstream_base_sha=up_base,
            blocked_sha=sha,
        )
        pending_overlap_line = format_compact_overlap_line(
            open_pr_index or {},
            pending_changed_files,
            clone_dir=cfg.repository.clone_dir,
            upstream_base_sha=up_base,
            blocked_sha=sha,
        )
        try:
            extra_worker_kw: dict[str, Any] = (
                {"worker_client": effective_worker} if effective_worker is not None else {}
            )
            dyn_target_kw: dict[str, Any] = (
                {
                    "dynamic_repo_url": ds.target_url,
                    "dynamic_base_sha": target_base_sha,
                    "dynamic_head_sha": target_base_sha,
                    "dynamic_patch_text": target_patch_text,
                    "abort_on_target_compile_fail": True,
                }
                if mode == "cherry_picked" and target_patch_text
                else {}
            )
            worker_patch_kw: dict[str, Any] = (
                {
                    "worker_repo_url": ds.target_url,
                    "worker_base_sha": target_base_sha,
                    "worker_head_sha": target_base_sha,
                    "worker_patch_text": target_patch_text,
                    "worker_fallback_repo_url": ds.upstream_url,
                    "worker_fallback_base_sha": up_base,
                    "worker_fallback_head_sha": sha,
                }
                if target_patch_text
                else {
                    "worker_base_sha": up_base,
                    "worker_head_sha": sha,
                }
            )
            audit_res = _call_pipeline_runner(
                pipeline_runner,
                cfg,
                synthetic_pr,
                sync_clone=False,
                test_system_prompt=TEST_HARNESS_SYSTEM_PROMPT,
                repo_url=ds.upstream_url,
                conflict_resolution=conflict_audit_context,
                overlapping_open_prs=pending_overlap_audit,
                overlap_summary=pending_overlap_line,
                allow_dynamic=True,
                dynamic_result_override=dyn_res_override,
                extra_secrets=secrets,
                persist_private_repro=False,
                **worker_patch_kw,
                **dyn_target_kw,
                **extra_worker_kw,
            )
        except Exception as exc:
            _log_err(f"[Pending conflict] Audit pipeline error for {short_sha}: {_format_exc(exc)}", secrets)
            deferred = True
            continue

        if audit_res.target_compile_failed:
            raw_compile_err = audit_res.target_compile_error or audit_res.error
            sem_reason, affected_files = _summarize_semantic_compile_error(
                raw_compile_err,
                target_changed_files,
            )
            diag_files = extract_compiler_diagnostic_files(raw_compile_err)
            _log_info(
                f"[Pending conflict] Commit {short_sha}: clean cherry-pick still fails to compile on "
                f"{ds.target_repo}:{ds.target_base} ({target_base_sha[:12]}); keeping on conflict tracker (0 LLM tokens).",
                secrets,
            )
            entry["kind"] = "semantic_compile"
            entry["conflict_files"] = affected_files
            if diag_files:
                entry["compile_error_files"] = diag_files
            else:
                entry.pop("compile_error_files", None)
            entry["reason"] = sem_reason
            entry["last_attempted_base_sha"] = target_base_sha
            conflicts_changed = True
            save_direct_sync_state(state_path, state)
            continue

        if not audit_res.ok or not audit_res.final_markdown.strip():
            _log_err(
                f"[Pending conflict] Audit pipeline failed for {short_sha}: {audit_res.error or 'empty review output'}",
                secrets,
            )
            if audit_res.preflight_failed:
                preflight_blocked = True
                if _is_quota_blocked_result(audit_res):
                    _update_quota_alert_state(
                        notifier,
                        state,
                        state_path,
                        blocked=True,
                        details=audit_res.error,
                        dry_run=dry_run,
                    )
            deferred = True
            continue
        _update_quota_alert_state(notifier, state, state_path, blocked=False, dry_run=dry_run)

        if audit_res.security_hold:
            _remove_conflict(sha)
            daily_count, processed_new, _, _ = _handle_security_hold(
                cfg,
                source_kind="pending_conflict",
                pr_number=None,
                base_sha=up_base,
                head_sha=sha,
                title=pr_title,
                url=f"https://github.com/bitcoin/bitcoin/commit/{sha}",
                ref_label=short_sha,
                result=audit_res,
                publish_metadata={
                    "mode": mode,
                    "base_sha": up_base,
                    "head_sha": sha,
                    "target_base_sha": target_base_sha,
                    "mirror_branch": mirror_branch,
                    "cherry_commit_sha": cherry_commit_sha,
                    "cherry_tree_sha": cherry_tree_sha,
                    "cherry_msg": "" if draft_pr else cherry_msg,
                    "pr_title": pr_title,
                    "pr_body": pr_body,
                    "draft": draft_pr,
                    "auto_resolved": mode == "auto_resolved",
                    "resolved_head_sha": cherry_commit_sha if mode == "auto_resolved" else "",
                    "conflict_files": list(conflict_files_list),
                    "conflict_pr_body_note": conflict_pr_body_note,
                    "raw_title": raw_title,
                    "effective_audit_head": effective_audit_head,
                },
                state=state,
                state_path=state_path,
                daily_count=daily_count,
                processed_new=processed_new,
                notifier=notifier,
                secrets=secrets,
                target_repo=ds.target_repo,
                dry_run=dry_run,
            )
            continue

        tok = get_app_token()
        upstream_labels = _extract_upstream_pr_labels(rest_client, fork_token, sha, raw_title)
        created_pr_num_box: list[int] = []
        posted_comment_id_box: list[int | None] = [None]

        def _on_created(
            num: int,
            _url: str,
            _box: list[int] = created_pr_num_box,
        ) -> None:
            _box.append(num)

        def _on_comment(
            _num: int,
            cid: int | None,
            _box: list[int | None] = posted_comment_id_box,
        ) -> None:
            _box[0] = cid

        try:
            pr_url = _publish_branch_and_pr(
                cfg,
                ds,
                fork_token=fork_token,
                app_token=tok,
                rest_client=rest_client,
                mode=mode,
                head_sha=sha,
                target_base_sha=target_base_sha,
                mirror_branch=mirror_branch,
                cherry_commit_sha=cherry_commit_sha,
                cherry_tree_sha=cherry_tree_sha,
                cherry_msg="" if draft_pr else cherry_msg,
                pr_title=pr_title,
                pr_body=pr_body,
                audit_markdown=audit_res.final_markdown,
                help_wanted=bool(audit_res.help_wanted),
                upstream_labels=upstream_labels,
                on_pr_created=_on_created,
                draft=draft_pr,
                marker_head_sha=cherry_commit_sha if draft_pr else "",
                on_comment_posted=_on_comment,
                secrets=secrets,
                state=state,
            )
        except Exception as exc:
            _log_err(f"[Pending conflict] Failed to publish PR for {short_sha}: {_format_exc(exc)}", secrets)
            deferred = True
            continue

        if draft_pr and created_pr_num_box and cherry_commit_sha:
            auto_entry: dict[str, Any] = {
                "upstream_base_sha": up_base,
                "upstream_head_sha": sha,
                "mirror_branch": mirror_branch,
                "bot_pushed_sha": cherry_commit_sha,
                "conflict_files": list(conflict_files_list),
                "pr_title": pr_title,
                "last_checked_base_sha": target_base_sha,
            }
            if posted_comment_id_box[0] is not None:
                auto_entry["last_comment_id"] = posted_comment_id_box[0]
            state.setdefault("auto_resolved_prs", {})[str(created_pr_num_box[0])] = auto_entry

        _remove_conflict(sha)
        daily_count = _increment_daily_review_count(state)
        processed_new += 1
        save_direct_sync_state(state_path, state)
        draft_note = " [Draft]" if draft_pr else ""
        _log_info(
            f"[Pending conflict] Published unblocked PR for {short_sha} ({mode}){draft_note}: {pr_url}",
            secrets,
        )
        created_num = created_pr_num_box[0] if created_pr_num_box else None
        if created_num is not None:
            _safe_pin_reviewed_pr_refs(
                cfg.repository.clone_dir,
                created_num,
                effective_audit_head,
                base_sha=effective_audit_base,
            )
        if notifier is not None:
            notifier.notify_pr_posted(
                pr_url=pr_url,
                title=pr_title,
                pr_number=created_num,
                is_draft=draft_pr,
                action="opened (unblocked conflict)",
                mode=mode,
                help_wanted=bool(audit_res.help_wanted),
                degraded=bool(audit_res.degraded),
            )
        _run_post_review_after_publish(
            cfg,
            posted_review=audit_res.final_markdown,
            pr_url=pr_url,
            pr_number=created_num,
            title=pr_title,
            head_sha=effective_audit_head,
            action="opened (unblocked conflict)",
            mode=mode,
            pipeline_result=audit_res,
            notifier=notifier,
            dry_run=dry_run,
            secrets=secrets,
        )

    if not dry_run and conflicts_changed:
        save_direct_sync_state(state_path, state)

    return daily_count, processed_new, preflight_blocked, deferred, conflicts_changed


def run_direct_sync_cycle(
    cfg: BotConfig,
    *,
    since_sha: str = "",
    max_prs: int | None = None,
    dry_run: bool = False,
    secrets: Sequence[str] = (),
    pipeline_runner: Callable[..., PipelineResult] = run_review_pipeline,
    resolver_backend_override: ReviewerBackend | None = None,
    auditor_backend_override: ReviewerBackend | None = None,
    worker_client: AuditWorkerClient | None = None,
    webhook_notifier: DiscordWebhookNotifier | None = None,
) -> bool:
    """Sync upstream bitcoin/bitcoin merges -> audit locally -> open PRs directly on target_repo."""
    if cfg.direct_sync is None:
        raise ConfigError("Missing [direct_sync] section in config.toml (required for sync-upstream).")
    ds = cfg.direct_sync

    fork_token = resolve_secret(cfg.repository.github_token_env, required=True)
    all_secrets = _collect_post_review_secrets(
        cfg,
        [*secrets, fork_token] if fork_token else secrets,
        notifier=webhook_notifier,
    )
    effective_notifier = (
        webhook_notifier
        if webhook_notifier is not None
        else DiscordWebhookNotifier(cfg.webhook, extra_secrets=all_secrets)
    )
    if effective_notifier.webhook_url and effective_notifier.webhook_url not in all_secrets:
        all_secrets.append(effective_notifier.webhook_url)

    limit = max_prs if max_prs is not None else ds.max_prs_per_run
    if isinstance(limit, bool) or limit <= 0:
        raise ConfigError(f"max_prs must be > 0 (got {limit!r}).")

    state_path = state_file_path(cfg.repository.work_dir)
    state = load_direct_sync_state(state_path)

    _, target_base_sha = _ensure_sync_clone(cfg, ds)

    if since_sha.strip():
        cleaned_since = since_sha.strip()
        if not _SHA40_RE.fullmatch(cleaned_since):
            raise ConfigError(f"--since must be a full 40-char commit SHA (got {since_sha!r}).")
        last_seen = cleaned_since
    elif state["last_seen_sha"]:
        last_seen = state["last_seen_sha"]
    else:
        last_seen = target_base_sha
        state["last_seen_sha"] = last_seen
        if not dry_run:
            save_direct_sync_state(state_path, state)
        _log_info(
            f"Initialized local direct-sync tracker at {ds.target_repo}:{ds.target_base} ({last_seen[:12]}).",
            all_secrets,
        )

    rev_out = run_git(
        [
            "rev-list",
            "--first-parent",
            "--reverse",
            f"{last_seen}..refs/remotes/upstream/{ds.upstream_branch}",
        ],
        cwd=cfg.repository.clone_dir,
    ).stdout
    commits = [ln.strip() for ln in rev_out.splitlines() if ln.strip()]

    rest_client = GitHubClient(ds.target_repo, token_env=cfg.repository.github_token_env)

    if not dry_run:
        _prune_expired_pending_audits(cfg.repository.work_dir)

    manual_requests = load_manual_rereview_queue(cfg.repository.work_dir)
    dismiss_held_requests = load_dismiss_held_queue(cfg.repository.work_dir)
    publish_held_requests = load_publish_held_queue(cfg.repository.work_dir)
    daily = _normalize_daily_reviews(state.get("daily_reviews"))
    state["daily_reviews"] = daily
    daily_count = int(daily["count"])
    has_pending = (not dry_run) and _has_pending_audits(cfg.repository.work_dir)
    if (
        daily_count >= ds.max_reviews_per_day
        and not has_pending
        and not manual_requests
        and not dismiss_held_requests
        and not publish_held_requests
    ):
        _log_info(
            f"Reached global daily review cap ({daily_count}/{ds.max_reviews_per_day} for {daily['date']} UTC); "
            f"skipping reviews until tomorrow.",
            all_secrets,
        )
        _maybe_run_fork_branch_cleanup(
            ds,
            fork_token=fork_token,
            rest_client=rest_client,
            state=state,
            state_path=state_path,
            dry_run=dry_run,
            secrets=all_secrets,
        )
        return True

    prev_target_base_sha = str(state.get("last_target_base_sha") or "").strip()
    auto_resolved_map = _normalize_auto_resolved_prs(state.get("auto_resolved_prs"))
    state["auto_resolved_prs"] = auto_resolved_map
    pending_conflicts_map = _normalize_pending_conflicts(state.get("pending_conflicts"))
    state["pending_conflicts"] = pending_conflicts_map
    base_advanced = prev_target_base_sha.lower() != target_base_sha.lower()
    has_auto_resolved_to_check = _has_auto_resolved_prs_to_check(
        auto_resolved_map,
        prev_target_base_sha=prev_target_base_sha,
        target_base_sha=target_base_sha,
        state=state,
    )
    needs_auto_resolved_backfill = ds.auto_resolve_conflicts and (
        not bool(state.get("auto_resolved_backfill_done", False)) or base_advanced
    )
    has_pending_conflicts_to_check = bool(pending_conflicts_map) and (
        base_advanced or _has_unretried_subtree_conflict(cfg.repository.clone_dir, pending_conflicts_map)
    )

    if commits:
        _log_info(
            f"Found {len(commits)} new upstream merge(s) after {last_seen[:12]} "
            f"(cap: {limit} new audit(s)/run, daily: {daily_count}/{ds.max_reviews_per_day}).",
            all_secrets,
        )
    elif (
        not ds.review_target_prs
        and not has_auto_resolved_to_check
        and not needs_auto_resolved_backfill
        and not has_pending_conflicts_to_check
        and not manual_requests
        and not dismiss_held_requests
        and not publish_held_requests
        and (not pending_conflicts_map or dry_run)
    ):
        if not dry_run and state.get("last_target_base_sha") != target_base_sha:
            state["last_target_base_sha"] = target_base_sha
            save_direct_sync_state(state_path, state)
        _log_info(
            f"Direct sync complete: no new upstream merges after {last_seen[:12]}.",
            all_secrets,
        )
        _maybe_run_fork_branch_cleanup(
            ds,
            fork_token=fork_token,
            rest_client=rest_client,
            state=state,
            state_path=state_path,
            dry_run=dry_run,
            secrets=all_secrets,
        )
        return True

    app_token = ""
    app_token_expires_at: datetime | None = None

    def _get_app_token() -> str:
        nonlocal app_token, app_token_expires_at
        if dry_run:
            return app_token
        now_utc = datetime.now(timezone.utc)
        near_expiry = (
            app_token_expires_at is not None
            and now_utc >= app_token_expires_at - timedelta(seconds=300)
        )
        if app_token and near_expiry:
            old_tok = app_token
            app_token = ""
            app_token_expires_at = None
            try:
                revoke_installation_token(old_tok)
            except Exception:
                pass
        if not app_token:
            minted_tok, expires_at_raw = mint_installation_token(
                ds.app_client_id,
                ds.app_private_key_path,
                ds.target_repo,
                permissions={"pull_requests": "write", "issues": "write"},
                openssl_path=ds.openssl_path,
            )
            app_token = minted_tok
            app_token_expires_at = _parse_github_iso_utc(expires_at_raw)
            if app_token and app_token not in all_secrets:
                all_secrets.append(app_token)
            if app_token:
                effective_notifier.add_secret(app_token)
        return app_token

    # Read target PRs with fork_token (the user PAT) rather than the repo-scoped GitHub App token:
    # - A repo-scoped App token without Org Members: Read-only masks private org members as
    #   author_association="CONTRIBUTOR" instead of "MEMBER"/"OWNER".
    # - Using fork_token keeps --dry-run and live runs consistent and avoids minting an App token
    #   on idle cycles.
    # Caveats (all fail silently if violated, returning CONTRIBUTOR/NONE with HTTP 200):
    # - Private org membership only resolves if the PAT's user is a member of target_repo's org.
    # - Fine-grained PAT cross-org author_association visibility is implicit and assumes a public
    #   target_repo (a private target_repo requires a token scoped to it, or Org Members: Read-only
    #   on the GitHub App).
    # - Consumes the PAT user's REST API rate-limit bucket (1 GET per sync cycle).
    read_token = fork_token
    recent_pr_errors: list[bool] = []
    recent_target_prs = _load_recent_target_prs(
        rest_client,
        read_token,
        ds.target_repo,
        out_error=recent_pr_errors,
    )
    open_prs_complete_box: list[bool] = []
    open_target_prs = _load_open_target_prs(
        rest_client,
        read_token,
        ds.target_repo,
        fallback_recent_prs=recent_target_prs,
        dry_run=dry_run,
        recent_fetch_failed=bool(recent_pr_errors),
        out_complete=open_prs_complete_box,
    )
    open_prs_complete = bool(open_prs_complete_box and open_prs_complete_box[-1])
    open_pr_index = _refresh_open_pr_files_cache(
        cfg.repository.work_dir,
        rest_client,
        read_token,
        ds.target_repo,
        ds.target_base,
        open_target_prs,
        dry_run=dry_run,
        clone_dir=cfg.repository.clone_dir,
    )
    if not dry_run and open_prs_complete and (open_target_prs or recent_target_prs):
        open_pr_nums = {
            int(pr["number"])
            for pr in open_target_prs
            if isinstance(pr, Mapping)
            and isinstance(pr.get("number"), int)
            and not isinstance(pr.get("number"), bool)
            and int(pr["number"]) > 0
        }
        _safe_prune_closed_reviewed_pr_refs(cfg.repository.clone_dir, open_pr_nums)
    fork_owner = ds.fork_repo.split("/", 1)[0]
    all_ok = True
    processed_new = 0
    preflight_blocked = False
    effective_worker = _resolve_worker_client(cfg, worker_client)

    if dry_run:
        active_names = {cfg.pipeline.audit_a, cfg.pipeline.audit_b, cfg.pipeline.judge}
        if cfg.pipeline.checklist_auditor:
            active_names.add(cfg.pipeline.checklist_auditor)
        if cfg.pipeline.test_auditor:
            active_names.add(cfg.pipeline.test_auditor)
        if cfg.pipeline.challenger:
            active_names.add(cfg.pipeline.challenger)
        if cfg.pipeline.repro_verifier:
            active_names.add(cfg.pipeline.repro_verifier)
        if cfg.pipeline.active_breaker_enabled and cfg.pipeline.active_breaker:
            active_names.add(cfg.pipeline.active_breaker)
        has_worker = bool(cfg.audit_worker and cfg.audit_worker.url)
        has_checklists = cfg.pipeline.checklists_dir is not None
        if has_worker or has_checklists or any(cfg.backends[n].check_credits for n in active_names if n in cfg.backends):
            pf_ok, pf_results = run_preflight_checks(
                cfg,
                force=False,
                worker_client=effective_worker,
            )
            summary = "; ".join(
                f"{r.backend_name}={'OK' if r.ok else 'FAIL'} ({r.summary or r.reason})"
                for r in pf_results
            )
            _log_info(
                f"[dry-run] AI credits/quotas ({'READY' if pf_ok else 'PAUSED'}): {summary}",
                all_secrets,
            )

    conflicts_changed = False
    try:
        # --- Priority 0a: Operator-queued dismissals for held security reviews ---
        if dismiss_held_requests:
            dismiss_ok, dismissed_ids = _execute_dismiss_held_queue(
                cfg,
                dismiss_held_requests=dismiss_held_requests,
                state=state,
                state_path=state_path,
                dry_run=dry_run,
                secrets=all_secrets,
            )
            if not dismiss_ok:
                all_ok = False
            if dismissed_ids and publish_held_requests:
                publish_held_requests = [
                    req
                    for req in publish_held_requests
                    if str(req.get("hold_id") or "").strip() not in dismissed_ids
                ]

        # --- Priority 0b: Operator-queued releases for held security reviews ---
        if publish_held_requests:
            held_ok, held_conflicts_changed = _execute_publish_held_queue(
                cfg,
                ds,
                publish_held_requests=publish_held_requests,
                target_base_sha=target_base_sha,
                fork_token=fork_token,
                read_token=read_token,
                get_app_token=_get_app_token,
                rest_client=rest_client,
                state=state,
                state_path=state_path,
                dry_run=dry_run,
                secrets=all_secrets,
                notifier=effective_notifier,
                recent_target_prs=recent_target_prs,
            )
            if not held_ok:
                all_ok = False
            if held_conflicts_changed:
                conflicts_changed = True

        # --- Priority 0: Operator-queued manual PR re-reviews (never modifies PR labels) ---
        if manual_requests:
            pr_reviews_p0 = _normalize_pr_reviews(state.get("pr_reviews"))
            state["pr_reviews"] = pr_reviews_p0
            completed_or_dropped_p0: set[int] = set()
            for req in manual_requests:
                pr_num = int(req["pr_number"])
                req_allow_dynamic = bool(req.get("allow_dynamic", True))
                req_collapse_prior = bool(req.get("collapse_prior", True))
                req_allow_security_publish = bool(req.get("allow_security_publish", False))
                req_head_sha = str(req.get("head_sha") or "").strip()
                if dry_run:
                    _log_info(
                        f"[dry-run] [P0 manual-rereview] Would re-review {ds.target_repo}#{pr_num} "
                        f"(allow_dynamic={req_allow_dynamic}, collapse_prior={req_collapse_prior}, update_labels=False).",
                        all_secrets,
                    )
                    continue

                if preflight_blocked:
                    continue

                if _has_active_security_hold(state, pr_number=pr_num) and not req_allow_security_publish:
                    _log_err(
                        f"[P0 manual-rereview] Refusing to re-review/publish {ds.target_repo}#{pr_num}: "
                        f"active security hold exists (pass --allow-security-publish or release via queue-publish-held).",
                        all_secrets,
                    )
                    _delete_stale_target_pr_caches(cfg.repository.work_dir, pr_num)
                    completed_or_dropped_p0.add(pr_num)
                    all_ok = False
                    continue

                try:
                    pr_obj = _fetch_target_pr_by_number(rest_client, read_token, ds.target_repo, pr_num)
                except Exception as exc:
                    _log_err(
                        f"[P0 manual-rereview] Failed to fetch {ds.target_repo}#{pr_num}: {_format_exc(exc)}",
                        all_secrets,
                    )
                    all_ok = False
                    continue

                if pr_obj is None:
                    _log_info(
                        f"[P0 manual-rereview] {ds.target_repo}#{pr_num} not found (404); dropping from queue.",
                        all_secrets,
                    )
                    completed_or_dropped_p0.add(pr_num)
                    continue

                pr_state = str(pr_obj.get("state") or "").strip().lower()
                if pr_state != "open":
                    _log_info(
                        f"[P0 manual-rereview] {ds.target_repo}#{pr_num} is {pr_state or 'not open'}; dropping from queue.",
                        all_secrets,
                    )
                    completed_or_dropped_p0.add(pr_num)
                    continue

                head = _as_mapping(pr_obj.get("head"))
                base = _as_mapping(pr_obj.get("base"))
                head_sha = str(head.get("sha") or "").strip()
                base_sha = str(base.get("sha") or "").strip()
                head_ref = str(head.get("ref") or f"pr-{pr_num}").strip()
                base_ref = str(base.get("ref") or ds.target_base).strip()
                pr_title_str = str(pr_obj.get("title") or f"PR #{pr_num}")
                pr_body_str = _as_str(pr_obj.get("body"))
                pr_html_url = str(pr_obj.get("html_url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}")
                if not _SHA40_RE.fullmatch(head_sha) or not _SHA40_RE.fullmatch(base_sha):
                    _log_err(
                        f"[P0 manual-rereview] {ds.target_repo}#{pr_num} has invalid head/base SHA; dropping from queue.",
                        all_secrets,
                    )
                    completed_or_dropped_p0.add(pr_num)
                    all_ok = False
                    continue

                if req_head_sha and head_sha.lower() != req_head_sha.lower():
                    _log_err(
                        f"[P0 manual-rereview] {ds.target_repo}#{pr_num} head SHA changed "
                        f"({head_sha[:12]} != pinned {req_head_sha[:12]}); dropping from queue.",
                        all_secrets,
                    )
                    completed_or_dropped_p0.add(pr_num)
                    all_ok = False
                    continue

                _log_info(
                    f"[P0 manual-rereview] Re-reviewing {ds.target_repo}#{pr_num} "
                    f"(head={head_sha[:12]}, allow_dynamic={req_allow_dynamic}, collapse_prior={req_collapse_prior}): {pr_title_str}",
                    all_secrets,
                )
                _notify_pr_detected_once(
                    effective_notifier,
                    state,
                    state_path,
                    ref_key=f"p0:{pr_num}:{head_sha}",
                    source="P0 manual re-review",
                    ref_label=f"{ds.target_repo}#{pr_num}",
                    title=pr_title_str,
                    url=pr_html_url,
                    dry_run=dry_run,
                )
                try:
                    diff_base, resolved_head = _checkout_target_pr_for_review(
                        cfg.repository.clone_dir,
                        target_url=ds.target_url,
                        pr_number=pr_num,
                        base_ref=base_ref,
                        base_sha=base_sha,
                        head_sha=head_sha,
                    )
                except Exception as exc:
                    _log_err(
                        f"[P0 manual-rereview] Failed to fetch/checkout {ds.target_repo}#{pr_num}: {_format_exc(exc)}",
                        all_secrets,
                    )
                    all_ok = False
                    continue

                pr_info = PullRequestInfo(
                    number=pr_num,
                    title=pr_title_str,
                    url=pr_html_url,
                    base_ref=base_ref,
                    head_ref=head_ref,
                    base_sha=diff_base,
                    head_sha=resolved_head,
                    is_cross_repository=True,
                    body=pr_body_str,
                )
                ci_status = _fetch_pr_ci_status(
                    read_token,
                    ds.target_repo,
                    resolved_head,
                    rest_client=rest_client,
                )
                p0_changed_files = _changed_files_in_range(cfg.repository.clone_dir, diff_base, resolved_head)
                p0_overlap = _format_overlapping_open_prs(
                    open_pr_index,
                    p0_changed_files,
                    exclude_pr_number=pr_num,
                )
                p0_overlap_line = format_compact_overlap_line(
                    open_pr_index or {},
                    p0_changed_files,
                    exclude_pr_number=pr_num,
                )
                pr_key = str(pr_num)
                pr_rec = pr_reviews_p0.get(pr_key, {"count": 0, "last_head_sha": ""})
                p0_refs = _safe_read_reviewed_pr_refs(cfg.repository.clone_dir, pr_num)
                p0_prev_head = str(
                    pr_rec.get("last_reviewed_head_sha")
                    or pr_rec.get("last_head_sha")
                    or p0_refs.get("head")
                    or ""
                ).strip()
                p0_prev_base = str(
                    pr_rec.get("last_reviewed_base_sha")
                    or p0_refs.get("base")
                    or ""
                ).strip()
                p0_prior_cid = pr_rec.get("last_comment_id") if isinstance(pr_rec, Mapping) else None
                p0_prior_body = _fetch_prior_review_body_by_id(
                    rest_client,
                    read_token,
                    ds.target_repo,
                    p0_prior_cid
                    if isinstance(p0_prior_cid, int) and not isinstance(p0_prior_cid, bool) and p0_prior_cid > 0
                    else None,
                )
                p0_delta = (
                    _safe_build_previous_review_delta(
                        cfg.repository.clone_dir,
                        prev_head_sha=p0_prev_head,
                        prev_base_sha=p0_prev_base,
                        new_head_sha=resolved_head,
                        new_base_sha=diff_base,
                        prior_review_body=p0_prior_body,
                    )
                    if (p0_prev_head or p0_prior_body)
                    else ""
                )
                try:
                    extra_worker_kw = (
                        {"worker_client": effective_worker} if effective_worker is not None else {}
                    )
                    result = _call_pipeline_runner(
                        pipeline_runner,
                        cfg,
                        pr_info,
                        sync_clone=False,
                        system_prompt=PRE_MERGE_SYSTEM_PROMPT,
                        synthesizer_prompt=PRE_MERGE_SYNTHESIZER_PROMPT,
                        ci_status=ci_status,
                        overlapping_open_prs=p0_overlap,
                        previous_review_delta=p0_delta,
                        overlap_summary=p0_overlap_line,
                        test_system_prompt=PRE_MERGE_TEST_HARNESS_SYSTEM_PROMPT,
                        repo_url=ds.target_url,
                        allow_dynamic=req_allow_dynamic,
                        extra_secrets=all_secrets,
                        persist_private_repro=False,
                        **extra_worker_kw,
                    )
                except Exception as exc:
                    _log_err(
                        f"[P0 manual-rereview] Review pipeline error for {ds.target_repo}#{pr_num}: {exc}",
                        all_secrets,
                    )
                    all_ok = False
                    continue

                if not result.ok or not result.final_markdown.strip():
                    _log_err(
                        f"[P0 manual-rereview] Review pipeline failed for {ds.target_repo}#{pr_num}: "
                        f"{result.error or 'empty review output'}",
                        all_secrets,
                    )
                    all_ok = False
                    if result.preflight_failed:
                        preflight_blocked = True
                        if _is_quota_blocked_result(result):
                            _update_quota_alert_state(
                                effective_notifier,
                                state,
                                state_path,
                                blocked=True,
                                details=result.error,
                                dry_run=dry_run,
                            )
                    else:
                        completed_or_dropped_p0.add(pr_num)
                    continue
                _update_quota_alert_state(effective_notifier, state, state_path, blocked=False, dry_run=dry_run)

                pr_key = str(pr_num)
                pr_rec = pr_reviews_p0.get(pr_key, {"count": 0, "last_head_sha": ""})
                pr_count = int(pr_rec.get("count", 0)) if isinstance(pr_rec, Mapping) else 0
                prior_cid = pr_rec.get("last_comment_id") if isinstance(pr_rec, Mapping) else None
                valid_prior_cid = (
                    prior_cid
                    if req_collapse_prior and isinstance(prior_cid, int) and not isinstance(prior_cid, bool) and prior_cid > 0
                    else None
                )
                if result.security_hold and not req_allow_security_publish:
                    _delete_stale_target_pr_caches(cfg.repository.work_dir, pr_num)
                    pr_entry_held: dict[str, Any] = {
                        "count": pr_count + 1,
                        "last_head_sha": resolved_head,
                        "security_hold": True,
                    }
                    if isinstance(prior_cid, int) and not isinstance(prior_cid, bool) and prior_cid > 0:
                        pr_entry_held["last_comment_id"] = prior_cid
                    pr_reviews_p0[pr_key] = pr_entry_held
                    state["pr_reviews"] = pr_reviews_p0
                    completed_or_dropped_p0.add(pr_num)
                    daily_count, processed_new, _, _ = _handle_security_hold(
                        cfg,
                        source_kind="p0_manual_rereview",
                        pr_number=pr_num,
                        base_sha=diff_base,
                        head_sha=resolved_head,
                        title=pr_title_str,
                        url=pr_html_url,
                        ref_label=f"{ds.target_repo}#{pr_num}",
                        result=result,
                        publish_metadata={
                            "pr_number": pr_num,
                            "head_sha": resolved_head,
                            "base_sha": diff_base,
                            "remove_queue_label": False,
                            "prior_comment_id": valid_prior_cid,
                            "collapse_prior": req_collapse_prior,
                            "update_labels": False,
                            "is_draft": bool(pr_obj.get("draft", False)),
                        },
                        state=state,
                        state_path=state_path,
                        daily_count=daily_count,
                        processed_new=processed_new,
                        notifier=effective_notifier,
                        secrets=all_secrets,
                        target_repo=ds.target_repo,
                        dry_run=dry_run,
                    )
                    continue
                tok = _get_app_token()
                try:
                    posted_cid = _post_target_pr_review_and_labels(
                        cfg,
                        ds,
                        app_token=tok,
                        rest_client=rest_client,
                        pr_number=pr_num,
                        audit_markdown=result.final_markdown,
                        help_wanted=bool(result.help_wanted),
                        remove_queue_label=False,
                        head_sha=resolved_head,
                        prior_comment_id=valid_prior_cid,
                        collapse_prior=req_collapse_prior,
                        update_labels=False,
                        secrets=all_secrets,
                        state=state,
                    )
                except Exception as exc:
                    _log_err(
                        f"[P0 manual-rereview] Failed to post review on {ds.target_repo}#{pr_num}: {_format_exc(exc)}",
                        all_secrets,
                    )
                    all_ok = False
                    continue

                completed_or_dropped_p0.add(pr_num)
                daily_count = _increment_daily_review_count(state)
                pr_entry: dict[str, Any] = {"count": pr_count + 1, "last_head_sha": resolved_head}
                if isinstance(posted_cid, int) and not isinstance(posted_cid, bool) and posted_cid > 0:
                    pr_entry["last_comment_id"] = posted_cid
                pr_reviews_p0[pr_key] = pr_entry
                state["pr_reviews"] = pr_reviews_p0
                if req_allow_security_publish:
                    pub_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    for h_item in state.get("held_security_reviews") or []:
                        if (
                            isinstance(h_item, dict)
                            and h_item.get("pr_number") == pr_num
                            and not bool(h_item.get("published", False))
                            and not bool(h_item.get("dismissed", False))
                        ):
                            h_item["published"] = True
                            h_item["published_at_utc"] = pub_ts
                save_direct_sync_state(state_path, state)
                _safe_pin_reviewed_pr_refs(
                    cfg.repository.clone_dir,
                    pr_num,
                    resolved_head,
                    base_sha=diff_base,
                )
                processed_new += 1
                _log_info(
                    f"[P0 manual-rereview] Posted review on {ds.target_repo}#{pr_num} "
                    f"(labels unchanged, collapse_prior={req_collapse_prior}): {pr_html_url}",
                    all_secrets,
                )
                effective_notifier.notify_pr_posted(
                    pr_url=pr_html_url,
                    title=pr_title_str,
                    pr_number=pr_num,
                    is_draft=bool(pr_obj.get("draft", False)),
                    action="reviewed",
                    help_wanted=bool(result.help_wanted),
                    degraded=bool(result.degraded),
                )
                _run_post_review_after_publish(
                    cfg,
                    posted_review=result.final_markdown,
                    pr_url=pr_html_url,
                    pr_number=pr_num,
                    title=pr_title_str,
                    head_sha=resolved_head,
                    action="reviewed",
                    mode="manual-rereview",
                    pipeline_result=result,
                    notifier=effective_notifier,
                    dry_run=dry_run,
                    secrets=all_secrets,
                )

            if not dry_run and completed_or_dropped_p0:
                with _queues_lock(cfg.repository.work_dir):
                    latest_disk_queue = _load_manual_rereview_queue_unlocked(cfg.repository.work_dir)
                    still_pending = [
                        item for item in latest_disk_queue if int(item["pr_number"]) not in completed_or_dropped_p0
                    ]
                    _save_manual_rereview_queue_unlocked(cfg.repository.work_dir, still_pending)

        # --- Auto-dropper: check open auto-resolved Draft PRs when target_base_sha advances ---
        backfill_incomplete_box: list[bool] = []
        daily_count, processed_new, drop_preflight_blocked, drop_deferred = _reconcile_auto_resolved_prs(
            cfg,
            ds,
            prev_target_base_sha=prev_target_base_sha,
            target_base_sha=target_base_sha,
            fork_token=fork_token,
            read_token=read_token,
            get_app_token=_get_app_token,
            rest_client=rest_client,
            state=state,
            state_path=state_path,
            daily_count=daily_count,
            processed_new=processed_new,
            limit=limit,
            dry_run=dry_run,
            secrets=all_secrets,
            pipeline_runner=pipeline_runner,
            worker_client=effective_worker,
            open_pr_index=open_pr_index,
            notifier=effective_notifier,
            open_target_prs=open_target_prs,
            fork_owner=fork_owner,
            open_prs_complete=open_prs_complete,
            out_backfill_incomplete=backfill_incomplete_box,
        )
        if drop_preflight_blocked:
            preflight_blocked = True
        if ds.auto_resolve_conflicts and not open_prs_complete:
            drop_deferred = True
        if (
            not dry_run
            and ds.auto_resolve_conflicts
            and open_prs_complete
            and not backfill_incomplete_box
            and not bool(state.get("auto_resolved_backfill_done", False))
        ):
            state["auto_resolved_backfill_done"] = True
            save_direct_sync_state(state_path, state)

        # --- Pending conflicts auto-retry: re-check skipped conflicts when target_base_sha advances ---
        (
            daily_count,
            processed_new,
            pending_preflight_blocked,
            pending_deferred,
            pending_changed,
        ) = _reconcile_pending_conflicts(
            cfg,
            ds,
            prev_target_base_sha=prev_target_base_sha,
            target_base_sha=target_base_sha,
            fork_token=fork_token,
            read_token=read_token,
            get_app_token=_get_app_token,
            rest_client=rest_client,
            recent_target_prs=recent_target_prs,
            fork_owner=fork_owner,
            state=state,
            state_path=state_path,
            daily_count=daily_count,
            processed_new=processed_new,
            limit=limit,
            dry_run=dry_run,
            secrets=all_secrets,
            pipeline_runner=pipeline_runner,
            resolver_backend_override=resolver_backend_override,
            worker_client=effective_worker,
            open_pr_index=open_pr_index,
            notifier=effective_notifier,
        )
        if pending_preflight_blocked:
            preflight_blocked = True
        if pending_changed:
            conflicts_changed = True

        if not dry_run and not preflight_blocked and not drop_deferred and not pending_deferred:
            if state.get("last_target_base_sha") != target_base_sha:
                state["last_target_base_sha"] = target_base_sha
                save_direct_sync_state(state_path, state)

        # --- Priority 1: Upstream bitcoin/bitcoin merges ---
        for sha in commits:
            if processed_new >= limit:
                _log_info(
                    f"Reached max_prs_per_run cap ({limit} new audit(s)); remaining work will run next cycle.",
                    all_secrets,
                )
                break
            short_sha = sha[:12]
            mirror_branch = f"{ds.branch_prefix}{short_sha}"
            if _has_active_security_hold(state, upstream_sha=sha):
                _log_info(
                    f"[P1 upstream] Commit {short_sha}: active responsible-disclosure security hold exists; skipping.",
                    all_secrets,
                )
                if not dry_run:
                    _delete_pending_audit(_pending_upstream_cache_path(cfg.repository.work_dir, sha))
                    state["last_seen_sha"] = sha
                    save_direct_sync_state(state_path, state)
                continue
            base_sha = run_git(["rev-parse", f"{sha}^1"], cwd=cfg.repository.clone_dir).stdout.strip()
            raw_title = run_git(["log", "-1", "--format=%s", sha], cwd=cfg.repository.clone_dir).stdout.rstrip("\r\n")
            raw_body = run_git(["log", "-1", "--format=%b", sha], cwd=cfg.repository.clone_dir).stdout.rstrip("\r\n")

            safe_title = _sanitize_upstream_pr_title(raw_title)
            pr_title = f"[Review] {safe_title}"
            if len(pr_title) > 256:
                pr_title = pr_title[:253] + "..."
            safe_body = neutralize_github_refs(raw_body, neutralize_bare_refs=True)
            pr_body = f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{sha}\n\n{safe_body}"
            if is_subtree_merge_range(cfg.repository.clone_dir, base_sha, sha):
                pr_body = f"{_format_subtree_pr_body_note()}\n\n{pr_body}"
            if len(pr_body) > 65000:
                cut = pr_body.rfind("\n", 0, 64950)
                if cut <= 0:
                    cut = pr_body.rfind(" ", 0, 64950)
                if cut <= 0:
                    cut = 64950
                pr_body = pr_body[:cut] + "\n\n... [commit message truncated]"

            cache_path = _pending_upstream_cache_path(cfg.repository.work_dir, sha)
            cached = (
                None
                if dry_run
                else _load_pending_audit(
                    cache_path,
                    expected_target_repo=ds.target_repo,
                    expected_head_sha=sha,
                    expected_base_sha=base_sha,
                    expected_pr_number=0,
                )
            )

            # 1a. Resume partial publish if PR was already created on an earlier attempt and only comment/labels failed
            if cached is not None and cached.get("created_pr_number"):
                created_pr_num = int(cached["created_pr_number"])
                created_pr_url = str(cached.get("created_pr_url") or "")
                _log_info(
                    f"[P1 upstream] Resuming partial publish for {short_sha} on existing PR #{created_pr_num} "
                    f"(cached audit, 0 AI tokens).",
                    all_secrets,
                )
                tok = _get_app_token()
                upstream_labels = _extract_upstream_pr_labels(rest_client, fork_token, sha, raw_title)
                resumed_comment_id: int | None = None

                def _record_resumed_comment(_num: int, cid: int | None) -> None:
                    nonlocal resumed_comment_id
                    resumed_comment_id = cid

                try:
                    pr_url = _publish_branch_and_pr(
                        cfg,
                        ds,
                        fork_token=fork_token,
                        app_token=tok,
                        rest_client=rest_client,
                        mode="resume",
                        head_sha=sha,
                        target_base_sha=target_base_sha,
                        mirror_branch=mirror_branch,
                        cherry_commit_sha="",
                        cherry_tree_sha="",
                        cherry_msg="",
                        pr_title=pr_title,
                        pr_body=pr_body,
                        audit_markdown=str(cached["final_markdown"]),
                        help_wanted=bool(cached["help_wanted"]),
                        upstream_labels=upstream_labels,
                        existing_pr_number=created_pr_num,
                        existing_pr_url=created_pr_url,
                        marker_head_sha=str(cached.get("resolved_head_sha") or ""),
                        on_comment_posted=_record_resumed_comment,
                        secrets=all_secrets,
                        state=state,
                    )
                except Exception as exc:
                    _log_err(
                        f"Failed to publish PR for {short_sha} to {ds.target_repo} "
                        f"(audit remains cached locally for retry): {_format_exc(exc)}",
                        all_secrets,
                    )
                    all_ok = False
                    break

                if cached.get("auto_resolved") and cached.get("resolved_head_sha"):
                    auto_entry: dict[str, Any] = {
                        "upstream_base_sha": base_sha,
                        "upstream_head_sha": sha,
                        "mirror_branch": mirror_branch,
                        "bot_pushed_sha": str(cached["resolved_head_sha"]),
                        "conflict_files": list(cached.get("conflict_files") or []),
                        "pr_title": pr_title,
                        "needs_recheck": True,
                    }
                    if resumed_comment_id is not None:
                        auto_entry["last_comment_id"] = resumed_comment_id
                    state.setdefault("auto_resolved_prs", {})[str(created_pr_num)] = auto_entry

                _delete_pending_audit(cache_path)
                state["last_seen_sha"] = sha
                save_direct_sync_state(state_path, state)
                _safe_pin_reviewed_pr_refs(
                    cfg.repository.clone_dir,
                    created_pr_num,
                    str(cached.get("resolved_head_sha") or sha),
                    base_sha=target_base_sha if cached.get("resolved_head_sha") else base_sha,
                )
                processed_new += 1
                status_note = " (degraded fallback)" if cached["degraded"] else ""
                _log_info(
                    f"Published audited PR for {short_sha} (cached retry){status_note}: {pr_url} "
                    f"[daily {daily_count}/{ds.max_reviews_per_day}]",
                    all_secrets,
                )
                effective_notifier.notify_pr_posted(
                    pr_url=pr_url,
                    title=pr_title,
                    pr_number=created_pr_num,
                    is_draft=bool(cached.get("draft", False)),
                    action="opened",
                    mode="resume",
                    help_wanted=bool(cached["help_wanted"]),
                    degraded=bool(cached["degraded"]),
                )
                _run_post_review_after_publish(
                    cfg,
                    posted_review=str(cached["final_markdown"]),
                    pr_url=pr_url,
                    pr_number=created_pr_num,
                    title=pr_title,
                    head_sha=str(cached.get("resolved_head_sha") or sha),
                    action="opened",
                    mode="resume",
                    pipeline_result=None,
                    notifier=effective_notifier,
                    dry_run=dry_run,
                    secrets=all_secrets,
                )
                continue

            # 1b. Pre-flight idempotency check (runs in dry-run too, branch-prefix-agnostic)
            existing_url = _find_existing_target_pr(
                rest_client,
                app_token or read_token,
                ds.target_repo,
                fork_owner=fork_owner,
                mirror_branch=mirror_branch,
                sha=sha,
                recent_prs=recent_target_prs,
                trusted_authors=ds.trusted_authors,
                trusted_author_associations=ds.trusted_author_associations,
            )
            if existing_url:
                if dry_run:
                    _log_info(
                        f"[dry-run] Commit {short_sha}: PR already exists on {ds.target_repo} ({existing_url}); would skip.",
                        all_secrets,
                    )
                else:
                    _log_info(
                        f"Commit {short_sha}: PR already exists on {ds.target_repo} ({existing_url}); advancing tracker.",
                        all_secrets,
                    )
                    _delete_pending_audit(cache_path)
                    state["last_seen_sha"] = sha
                    save_direct_sync_state(state_path, state)
                continue

            # 2. Pre-flight fast-path / cherry-pick check before spending AI tokens (always fresh against target_base_sha)
            mode, cherry_commit_sha, cherry_tree_sha, cherry_msg = _prepare_mirror_commit(
                cfg.repository.clone_dir,
                base_sha=base_sha,
                head_sha=sha,
                target_base_sha=target_base_sha,
            )
            if mode == "empty":
                _log_info(
                    f"Commit {short_sha}: already present on {ds.target_repo}:{ds.target_base}; skipping.",
                    all_secrets,
                )
                if not dry_run:
                    _delete_pending_audit(cache_path)
                    state["last_seen_sha"] = sha
                    save_direct_sync_state(state_path, state)
                continue
            draft_pr = False
            conflict_files_list: list[str] = []
            conflict_audit_context = ""
            conflict_pr_body_note = ""
            effective_audit_base = target_base_sha if (mode == "cherry_picked" and cherry_commit_sha) else base_sha
            effective_audit_head = cherry_commit_sha if (mode == "cherry_picked" and cherry_commit_sha) else sha
            dyn_res_override: DynamicVerificationResult | None = None

            if mode == "conflict":
                resolver_name = cfg.pipeline.conflict_resolver
                can_auto_resolve = bool(
                    ds.auto_resolve_conflicts
                    and (resolver_backend_override is not None or resolver_name)
                )
                if not can_auto_resolve:
                    _log_err(
                        f"Commit {short_sha}: cherry-pick conflict against {ds.target_repo}:{ds.target_base}; skipping (manual rebase needed).",
                        all_secrets,
                    )
                    if not dry_run:
                        _delete_pending_audit(cache_path)
                        if sha not in state["conflicts"]:
                            state["conflicts"].append(sha)
                        cfiles_raw = sorted({ln.strip() for ln in cherry_msg.splitlines() if ln.strip()})
                        state.setdefault("pending_conflicts", {})[sha] = {
                            "upstream_base_sha": base_sha,
                            "pr_title": raw_title[:300],
                            "conflict_files": cfiles_raw,
                            "reason": "Auto conflict resolution disabled; cherry-pick conflicted.",
                            "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "subtree_checked": True,
                        }
                        conflicts_changed = True
                        state["last_seen_sha"] = sha
                        save_direct_sync_state(state_path, state)
                    continue

                if dry_run:
                    _log_info(
                        f"[dry-run] Commit {short_sha}: cherry-pick conflict against {ds.target_repo}:{ds.target_base}; "
                        f"would attempt hunk-only AI conflict resolution ({resolver_name or 'override'}) and open Draft PR.",
                        all_secrets,
                    )
                    processed_new += 1
                    continue

                # Reuse previously cached auto-resolved commit & audit if still present in local clone.
                cached_resolved_sha = (
                    str(cached.get("resolved_head_sha") or "")
                    if (cached is not None and cached.get("auto_resolved"))
                    else ""
                )
                has_cached_resolved = bool(
                    cached_resolved_sha
                    and run_git(
                        ["cat-file", "-e", f"{cached_resolved_sha}^{{commit}}"],
                        cwd=cfg.repository.clone_dir,
                        check=False,
                    ).returncode
                    == 0
                )
                if has_cached_resolved and cached is not None:
                    mode = "auto_resolved"
                    cherry_commit_sha = cached_resolved_sha
                    draft_pr = True
                    conflict_files_list = list(cached.get("conflict_files") or [])
                    conflict_pr_body_note = str(cached.get("conflict_pr_body_note") or "")
                    effective_audit_base = target_base_sha
                    effective_audit_head = cached_resolved_sha
                else:
                    if preflight_blocked:
                        all_ok = False
                        break
                    if daily_count >= ds.max_reviews_per_day:
                        _log_info(
                            f"Reached global daily review cap ({daily_count}/{ds.max_reviews_per_day} for {daily['date']} UTC); "
                            f"remaining work will resume tomorrow.",
                            all_secrets,
                        )
                        break

                    if resolver_backend_override is None:
                        pf_ok, pf_results = run_preflight_checks(cfg, force=False)
                        if not pf_ok:
                            reasons = [
                                f"{r.backend_name}: {r.reason or r.summary or 'failed'}"
                                for r in pf_results
                                if not r.ok
                            ]
                            _log_err(
                                f"Commit {short_sha}: skipping AI conflict resolution because preflight failed: "
                                + "; ".join(reasons),
                                all_secrets,
                            )
                            quota_details = _preflight_quota_failure_details(pf_results)
                            if quota_details:
                                _update_quota_alert_state(
                                    effective_notifier,
                                    state,
                                    state_path,
                                    blocked=True,
                                    details=quota_details,
                                    dry_run=dry_run,
                                )
                            preflight_blocked = True
                            all_ok = False
                            break
                        _update_quota_alert_state(
                            effective_notifier,
                            state,
                            state_path,
                            blocked=False,
                            dry_run=dry_run,
                        )

                    resolver_backend = (
                        resolver_backend_override
                        if resolver_backend_override is not None
                        else create_backend(resolver_name, cfg.backends[resolver_name])
                    )
                    _log_info(
                        f"[P1 upstream] Commit {short_sha}: cherry-pick conflict against "
                        f"{ds.target_repo}:{ds.target_base}; attempting hunk-only AI conflict resolution "
                        f"via {resolver_backend.name}...",
                        all_secrets,
                    )
                    p1_overlap_resolve = _format_overlapping_open_prs(
                        open_pr_index,
                        _changed_files_in_range(cfg.repository.clone_dir, base_sha, sha),
                        clone_dir=cfg.repository.clone_dir,
                        upstream_base_sha=base_sha,
                        blocked_sha=sha,
                    )
                    resolution, dyn_res_override = _resolve_and_compile_check(
                        cfg,
                        ds,
                        base_sha=base_sha,
                        head_sha=sha,
                        target_base_sha=target_base_sha,
                        resolver_backend=resolver_backend,
                        worker_client=effective_worker,
                        secrets=all_secrets,
                        overlapping_open_prs=p1_overlap_resolve,
                    )
                    if resolution.ok and resolution.empty:
                        _log_info(
                            f"Commit {short_sha}: auto-resolved diff is already present on {ds.target_repo}:{ds.target_base}; skipping.",
                            all_secrets,
                        )
                        _delete_pending_audit(cache_path)
                        state["last_seen_sha"] = sha
                        save_direct_sync_state(state_path, state)
                        continue
                    if not resolution.ok or not resolution.resolved_head_sha:
                        _log_err(
                            f"Commit {short_sha}: auto conflict resolution bailed out "
                            f"({resolution.error or 'unresolved'}); skipping (manual rebase needed).",
                            all_secrets,
                        )
                        _delete_pending_audit(cache_path)
                        if sha not in state["conflicts"]:
                            state["conflicts"].append(sha)
                        cfiles_bail = (
                            list(resolution.conflict_files)
                            if resolution.conflict_files
                            else sorted({ln.strip() for ln in cherry_msg.splitlines() if ln.strip()})
                        )
                        p1_bail_entry: dict[str, Any] = {
                            "upstream_base_sha": base_sha,
                            "pr_title": raw_title[:300],
                            "conflict_files": cfiles_bail,
                            "reason": (resolution.error or "Auto conflict resolution bailed out.")[:800],
                            "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "last_attempted_base_sha": target_base_sha,
                            "subtree_checked": True,
                        }
                        p1_bail_diag = extract_compiler_diagnostic_files(
                            (dyn_res_override.compile_error if dyn_res_override is not None else "")
                            or resolution.error
                        )
                        if p1_bail_diag:
                            p1_bail_entry["compile_error_files"] = p1_bail_diag
                        state.setdefault("pending_conflicts", {})[sha] = p1_bail_entry
                        conflicts_changed = True
                        state["last_seen_sha"] = sha
                        save_direct_sync_state(state_path, state)
                        continue

                    mode = "auto_resolved"
                    cherry_commit_sha = resolution.resolved_head_sha
                    draft_pr = True
                    conflict_files_list = list(resolution.conflict_files)
                    conflict_audit_context = _format_conflict_audit_context(resolution)
                    conflict_pr_body_note = _format_conflict_pr_body_note(
                        resolution,
                        target_repo=ds.target_repo,
                        target_base=ds.target_base,
                        target_base_sha=target_base_sha,
                    )
                    effective_audit_base = target_base_sha
                    effective_audit_head = resolution.resolved_head_sha
                    _log_info(
                        f"[P1 upstream] Commit {short_sha}: auto-resolved {resolution.resolved_commits} commit(s) "
                        f"in {', '.join(conflict_files_list)} -> {cherry_commit_sha[:12]} (will open as Draft PR).",
                        all_secrets,
                    )

            if conflict_pr_body_note:
                combined_body = f"{conflict_pr_body_note}\n\n{pr_body}"
                if len(combined_body) > 65000:
                    combined_body = combined_body[:64950] + "\n\n... [PR description truncated]"
                pr_body = combined_body

            if dry_run:
                if daily_count >= ds.max_reviews_per_day:
                    _log_info(
                        f"Reached global daily review cap ({daily_count}/{ds.max_reviews_per_day} for {daily['date']} UTC); "
                        f"remaining work will resume tomorrow.",
                        all_secrets,
                    )
                    break
                _log_info(
                    f"[dry-run] Would audit {short_sha} ({mode}, P1 upstream) and open PR on {ds.target_repo}:{ds.target_base}: {pr_title}",
                    all_secrets,
                )
                processed_new += 1
                continue

            # 3. Reuse cached pending audit if available, otherwise run fresh AI audit and cache before publishing
            if cached is not None and (mode != "auto_resolved" or cached.get("auto_resolved")):
                audit_markdown = str(cached["final_markdown"])
                help_wanted = bool(cached["help_wanted"])
                degraded = bool(cached["degraded"])
                cached_record = dict(cached)
                from_cache = True
                _log_info(
                    f"[P1 upstream] Reusing cached audit for {short_sha} ({mode}); retrying publish (0 AI tokens).",
                    all_secrets,
                )
            else:
                if daily_count >= ds.max_reviews_per_day:
                    _log_info(
                        f"Reached global daily review cap ({daily_count}/{ds.max_reviews_per_day} for {daily['date']} UTC); "
                        f"remaining work will resume tomorrow.",
                        all_secrets,
                    )
                    break

                run_git(["checkout", "--detach", "--force", effective_audit_head], cwd=cfg.repository.clone_dir)
                run_git(["clean", "-fdx"], cwd=cfg.repository.clone_dir)

                _log_info(f"[P1 upstream] Auditing upstream merge {short_sha} ({mode}): {raw_title}", all_secrets)
                _notify_pr_detected_once(
                    effective_notifier,
                    state,
                    state_path,
                    ref_key=f"p1:{sha}",
                    source="P1 upstream merge",
                    ref_label=short_sha,
                    title=pr_title,
                    url=f"https://github.com/bitcoin/bitcoin/commit/{sha}",
                    mode=mode,
                    dry_run=dry_run,
                )
                synthetic_pr = PullRequestInfo(
                    number=0,
                    title=pr_title,
                    url=f"https://github.com/bitcoin/bitcoin/commit/{sha}",
                    base_ref=f"upstream-base-{short_sha}",
                    head_ref=f"upstream-merge-{short_sha}",
                    base_sha=effective_audit_base,
                    head_sha=effective_audit_head,
                    is_cross_repository=False,
                    body=pr_body,
                )
                target_patch_text = ""
                target_changed_files: list[str] = []
                if mode in ("cherry_picked", "auto_resolved") and cherry_commit_sha:
                    target_patch_text, target_changed_files = _extract_target_dynamic_patch(
                        cfg.repository.clone_dir,
                        target_base_sha=target_base_sha,
                        cherry_commit_sha=cherry_commit_sha,
                        secrets=all_secrets,
                    )
                p1_changed_files = (
                    target_changed_files
                    or _changed_files_in_range(cfg.repository.clone_dir, effective_audit_base, effective_audit_head)
                )
                p1_overlap_audit = _format_overlapping_open_prs(
                    open_pr_index,
                    p1_changed_files,
                    clone_dir=cfg.repository.clone_dir,
                    upstream_base_sha=base_sha,
                    blocked_sha=sha,
                )
                p1_overlap_line = format_compact_overlap_line(
                    open_pr_index or {},
                    p1_changed_files,
                    clone_dir=cfg.repository.clone_dir,
                    upstream_base_sha=base_sha,
                    blocked_sha=sha,
                )
                try:
                    extra_worker_kw = (
                        {"worker_client": effective_worker} if effective_worker is not None else {}
                    )
                    dyn_target_kw: dict[str, Any] = (
                        {
                            "dynamic_repo_url": ds.target_url,
                            "dynamic_base_sha": target_base_sha,
                            "dynamic_head_sha": target_base_sha,
                            "dynamic_patch_text": target_patch_text,
                            "abort_on_target_compile_fail": True,
                        }
                        if mode == "cherry_picked" and target_patch_text
                        else {}
                    )
                    worker_patch_kw: dict[str, Any] = (
                        {
                            "worker_repo_url": ds.target_url,
                            "worker_base_sha": target_base_sha,
                            "worker_head_sha": target_base_sha,
                            "worker_patch_text": target_patch_text,
                            "worker_fallback_repo_url": ds.upstream_url,
                            "worker_fallback_base_sha": base_sha,
                            "worker_fallback_head_sha": sha,
                        }
                        if target_patch_text
                        else {
                            "worker_base_sha": base_sha,
                            "worker_head_sha": sha,
                        }
                    )
                    result = _call_pipeline_runner(
                        pipeline_runner,
                        cfg,
                        synthetic_pr,
                        sync_clone=False,
                        test_system_prompt=TEST_HARNESS_SYSTEM_PROMPT,
                        repo_url=ds.upstream_url,
                        conflict_resolution=conflict_audit_context,
                        overlapping_open_prs=p1_overlap_audit,
                        overlap_summary=p1_overlap_line,
                        allow_dynamic=True,
                        dynamic_result_override=dyn_res_override,
                        extra_secrets=all_secrets,
                        persist_private_repro=False,
                        **worker_patch_kw,
                        **dyn_target_kw,
                        **extra_worker_kw,
                    )
                except Exception as exc:
                    _log_err(f"Audit pipeline error for {short_sha}: {exc}", all_secrets)
                    all_ok = False
                    break

                if result.target_compile_failed:
                    raw_compile_err = result.target_compile_error or result.error
                    sem_reason, affected_files = _summarize_semantic_compile_error(
                        raw_compile_err,
                        target_changed_files,
                    )
                    diag_files = extract_compiler_diagnostic_files(raw_compile_err)
                    _log_info(
                        f"[P1 upstream] Commit {short_sha}: semantic conflict — clean cherry-pick failed to compile "
                        f"on {ds.target_repo}:{ds.target_base}; parking on conflict tracking issue (0 LLM tokens spent).",
                        all_secrets,
                    )
                    _delete_pending_audit(cache_path)
                    if sha not in state["conflicts"]:
                        state["conflicts"].append(sha)
                    sem_entry: dict[str, Any] = {
                        "kind": "semantic_compile",
                        "upstream_base_sha": base_sha,
                        "pr_title": raw_title[:300],
                        "conflict_files": affected_files,
                        "reason": sem_reason,
                        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "last_attempted_base_sha": target_base_sha,
                        "subtree_checked": True,
                    }
                    if diag_files:
                        sem_entry["compile_error_files"] = diag_files
                    state.setdefault("pending_conflicts", {})[sha] = sem_entry
                    conflicts_changed = True
                    state["last_seen_sha"] = sha
                    save_direct_sync_state(state_path, state)
                    continue

                if not result.ok or not result.final_markdown.strip():
                    _log_err(
                        f"Audit pipeline failed for {short_sha}: {result.error or 'empty review output'}",
                        all_secrets,
                    )
                    if result.preflight_failed:
                        preflight_blocked = True
                        if _is_quota_blocked_result(result):
                            _update_quota_alert_state(
                                effective_notifier,
                                state,
                                state_path,
                                blocked=True,
                                details=result.error,
                                dry_run=dry_run,
                            )
                    all_ok = False
                    break
                _update_quota_alert_state(effective_notifier, state, state_path, blocked=False, dry_run=dry_run)

                if result.security_hold:
                    _delete_pending_audit(cache_path)
                    state["last_seen_sha"] = sha
                    daily_count, processed_new, _, _ = _handle_security_hold(
                        cfg,
                        source_kind="p1_upstream",
                        pr_number=None,
                        base_sha=base_sha,
                        head_sha=sha,
                        title=pr_title,
                        url=f"https://github.com/bitcoin/bitcoin/commit/{sha}",
                        ref_label=short_sha,
                        result=result,
                        publish_metadata={
                            "mode": mode,
                            "base_sha": base_sha,
                            "head_sha": sha,
                            "target_base_sha": target_base_sha,
                            "mirror_branch": mirror_branch,
                            "cherry_commit_sha": cherry_commit_sha,
                            "cherry_tree_sha": cherry_tree_sha,
                            "cherry_msg": "" if draft_pr else cherry_msg,
                            "pr_title": pr_title,
                            "pr_body": pr_body,
                            "draft": draft_pr,
                            "auto_resolved": mode == "auto_resolved",
                            "resolved_head_sha": cherry_commit_sha if mode == "auto_resolved" else "",
                            "conflict_files": list(conflict_files_list),
                            "conflict_pr_body_note": conflict_pr_body_note,
                            "raw_title": raw_title,
                            "effective_audit_head": effective_audit_head,
                        },
                        state=state,
                        state_path=state_path,
                        daily_count=daily_count,
                        processed_new=processed_new,
                        notifier=effective_notifier,
                        secrets=all_secrets,
                        target_repo=ds.target_repo,
                        dry_run=dry_run,
                    )
                    continue

                audit_markdown = result.final_markdown
                help_wanted = bool(result.help_wanted)
                degraded = bool(result.degraded)
                from_cache = False
                cached_record = {
                    "target_repo": ds.target_repo,
                    "pr_number": 0,
                    "base_sha": base_sha,
                    "head_sha": sha,
                    "final_markdown": audit_markdown,
                    "help_wanted": help_wanted,
                    "degraded": degraded,
                    "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "created_pr_number": None,
                    "created_pr_url": "",
                    "auto_resolved": mode == "auto_resolved",
                    "draft": draft_pr,
                    "resolved_head_sha": cherry_commit_sha if mode == "auto_resolved" else "",
                    "conflict_files": conflict_files_list,
                    "conflict_pr_body_note": conflict_pr_body_note,
                }
                _save_pending_audit(cache_path, cached_record)
                daily_count = _increment_daily_review_count(state)
                save_direct_sync_state(state_path, state)

            # 4. Publish branch (fork PAT) + PR, comment, labels (GitHub App token)
            tok = _get_app_token()
            upstream_labels = _extract_upstream_pr_labels(rest_client, fork_token, sha, raw_title)
            created_pr_num_holder: list[int] = []
            posted_comment_id_holder: list[int | None] = []

            def _record_created_pr(
                created_num: int,
                created_url: str,
                _holder: list[int] = created_pr_num_holder,
                _record: dict[str, Any] = cached_record,
                _cpath: Path = cache_path,
            ) -> None:
                _holder.append(created_num)
                _record["created_pr_number"] = created_num
                _record["created_pr_url"] = created_url
                _save_pending_audit(_cpath, _record)

            def _record_posted_comment(
                _num: int,
                cid: int | None,
                _holder: list[int | None] = posted_comment_id_holder,
            ) -> None:
                _holder.append(cid)

            try:
                pr_url = _publish_branch_and_pr(
                    cfg,
                    ds,
                    fork_token=fork_token,
                    app_token=tok,
                    rest_client=rest_client,
                    mode=mode,
                    head_sha=sha,
                    target_base_sha=target_base_sha,
                    mirror_branch=mirror_branch,
                    cherry_commit_sha=cherry_commit_sha,
                    cherry_tree_sha=cherry_tree_sha,
                    cherry_msg=cherry_msg,
                    pr_title=pr_title,
                    pr_body=pr_body,
                    audit_markdown=audit_markdown,
                    help_wanted=help_wanted,
                    upstream_labels=upstream_labels,
                    on_pr_created=_record_created_pr,
                    draft=draft_pr,
                    marker_head_sha=cherry_commit_sha if mode == "auto_resolved" else "",
                    on_comment_posted=_record_posted_comment,
                    secrets=all_secrets,
                    state=state,
                )
            except Exception as exc:
                _log_err(
                    f"Failed to publish PR for {short_sha} to {ds.target_repo} "
                    f"(audit cached locally for retry): {_format_exc(exc)}",
                    all_secrets,
                )
                all_ok = False
                break

            if mode == "auto_resolved" and created_pr_num_holder:
                auto_pr_num = created_pr_num_holder[0]
                auto_entry = {
                    "upstream_base_sha": base_sha,
                    "upstream_head_sha": sha,
                    "mirror_branch": mirror_branch,
                    "bot_pushed_sha": cherry_commit_sha,
                    "conflict_files": conflict_files_list,
                    "pr_title": pr_title,
                    "last_checked_base_sha": target_base_sha,
                }
                if posted_comment_id_holder and posted_comment_id_holder[0] is not None:
                    auto_entry["last_comment_id"] = posted_comment_id_holder[0]
                state.setdefault("auto_resolved_prs", {})[str(auto_pr_num)] = auto_entry

            _delete_pending_audit(cache_path)
            state["last_seen_sha"] = sha
            save_direct_sync_state(state_path, state)
            processed_new += 1
            status_note = " (degraded fallback)" if degraded else ""
            cache_note = ", cached retry" if from_cache else ""
            draft_note = " [Draft]" if draft_pr else ""
            _log_info(
                f"Published audited PR for {short_sha} ({mode}{cache_note}){draft_note}{status_note}: {pr_url} "
                f"[daily {daily_count}/{ds.max_reviews_per_day}]",
                all_secrets,
            )
            published_pr_num = created_pr_num_holder[0] if created_pr_num_holder else None
            if published_pr_num is not None:
                _safe_pin_reviewed_pr_refs(
                    cfg.repository.clone_dir,
                    published_pr_num,
                    effective_audit_head,
                    base_sha=effective_audit_base,
                )
            effective_notifier.notify_pr_posted(
                pr_url=pr_url,
                title=pr_title,
                pr_number=published_pr_num,
                is_draft=draft_pr,
                action="opened",
                mode=mode,
                help_wanted=help_wanted,
                degraded=degraded,
            )
            _run_post_review_after_publish(
                cfg,
                posted_review=audit_markdown,
                pr_url=pr_url,
                pr_number=published_pr_num,
                title=pr_title,
                head_sha=effective_audit_head,
                action="opened",
                mode=mode,
                pipeline_result=None if from_cache else result,
                notifier=effective_notifier,
                dry_run=dry_run,
                secrets=all_secrets,
            )

        # --- Priority 2 (trusted_authors) & Priority 3 (needs-audit) open PRs on target_repo ---
        can_check_target_prs = daily_count < ds.max_reviews_per_day or (
            (not dry_run) and _has_pending_audits(cfg.repository.work_dir)
        )
        if ds.review_target_prs and processed_new < limit and can_check_target_prs:
            pr_reviews = _normalize_pr_reviews(state.get("pr_reviews"))
            state["pr_reviews"] = pr_reviews
            target_queue = _select_target_pr_queue(
                cfg,
                ds,
                open_target_prs,
                pr_reviews,
                held_security_reviews=state.get("held_security_reviews") or (),
            )
            if not target_queue:
                if not commits:
                    _log_info(
                        f"Direct sync complete: no new upstream merges and no eligible open PRs on {ds.target_repo}.",
                        all_secrets,
                    )
            else:
                _log_info(
                    f"Found {len(target_queue)} eligible open PR(s) on {ds.target_repo} "
                    f"(trusted_authors={list(ds.trusted_authors)}, queue_label={cfg.repository.queue_label!r}).",
                    all_secrets,
                )
            logged_daily_cap_target = False
            for tier, reason, pr_obj in target_queue:
                if processed_new >= limit:
                    _log_info(
                        f"Reached max_prs_per_run cap ({limit} new audit(s)); remaining target PRs will run next cycle.",
                        all_secrets,
                    )
                    break

                pr_num = int(pr_obj["number"])
                pr_key = str(pr_num)
                pr_rec = pr_reviews.get(pr_key, {"count": 0, "last_head_sha": ""})
                pr_count = int(pr_rec.get("count") or 0)
                if pr_count >= ds.max_reviews_per_pr:
                    _log_info(
                        f"Target PR #{pr_num}: reached per-PR review cap ({pr_count}/{ds.max_reviews_per_pr}); skipping.",
                        all_secrets,
                    )
                    continue

                author_login = str((pr_obj.get("user") or {}).get("login") or "unknown")
                head = pr_obj.get("head") or {}
                base = pr_obj.get("base") or {}
                head_sha = str(head.get("sha") or "").strip()
                base_sha = str(base.get("sha") or "").strip()
                head_ref = str(head.get("ref") or f"pr-{pr_num}").strip()
                base_ref = str(base.get("ref") or ds.target_base).strip()
                pr_title_str = str(pr_obj.get("title") or f"PR #{pr_num}")
                pr_body_str = _as_str(pr_obj.get("body"))
                pr_html_url = str(pr_obj.get("html_url") or f"https://github.com/{ds.target_repo}/pull/{pr_num}")
                raw_labels = _as_list(pr_obj.get("labels"))
                label_names_low = {
                    str(lbl.get("name") or "").strip().lower()
                    for lbl in raw_labels
                    if isinstance(lbl, Mapping) and str(lbl.get("name") or "").strip()
                }
                has_needs_audit = cfg.repository.queue_label.lower() in label_names_low
                has_audited = bool(cfg.repository.reviewed_label) and (
                    cfg.repository.reviewed_label.lower() in label_names_low
                )
                prior_comment_id = pr_rec.get("last_comment_id") if isinstance(pr_rec, Mapping) else None
                has_prior_review_comment = False
                inspected_prior_bodies: list[str] = []
                if pr_key not in pr_reviews and not has_needs_audit and not cfg.repository.reviewed_label:
                    already_at_head, has_prior_review_comment, matched_cid = (
                        _inspect_existing_target_pr_review_comments(
                            rest_client,
                            read_token,
                            ds.target_repo,
                            pr_num,
                            head_sha,
                            expected_bot_user_id=state.get("bot_user_id"),
                            expected_bot_login=str(state.get("bot_login") or ""),
                            fork_owner=fork_owner,
                            out_latest_body=inspected_prior_bodies,
                        )
                    )
                    if already_at_head:
                        _log_info(
                            f"Target PR #{pr_num}: already reviewed at {head_sha[:12]} "
                            f"(recovered from existing review comment); skipping.",
                            all_secrets,
                        )
                        if not dry_run:
                            _delete_stale_target_pr_caches(cfg.repository.work_dir, pr_num)
                            recovered_entry: dict[str, Any] = {"count": 1, "last_head_sha": head_sha}
                            if matched_cid is not None:
                                recovered_entry["last_comment_id"] = matched_cid
                            pr_reviews[pr_key] = recovered_entry
                            state["pr_reviews"] = pr_reviews
                            save_direct_sync_state(state_path, state)
                        continue

                if dry_run:
                    if daily_count >= ds.max_reviews_per_day:
                        _log_info(
                            f"Reached global daily review cap ({daily_count}/{ds.max_reviews_per_day} for {daily['date']} UTC); "
                            f"remaining target PRs will resume tomorrow.",
                            all_secrets,
                        )
                        break
                    _log_info(
                        f"[dry-run] [P{tier} {reason}] Would review {ds.target_repo}#{pr_num} "
                        f"(author={author_login}, head={head_sha[:12]}, reviews={pr_count}/{ds.max_reviews_per_pr}): {pr_title_str}",
                        all_secrets,
                    )
                    processed_new += 1
                    continue

                pr_cache_path = _pending_target_pr_cache_path(cfg.repository.work_dir, pr_num, head_sha)
                cached_pr = _load_pending_audit(
                    pr_cache_path,
                    expected_target_repo=ds.target_repo,
                    expected_head_sha=head_sha,
                    expected_pr_number=pr_num,
                )

                if cached_pr is not None:
                    resolved_head = head_sha
                    pin_base = str(cached_pr.get("base_sha") or base_sha)
                    audit_markdown = str(cached_pr["final_markdown"])
                    help_wanted = bool(cached_pr["help_wanted"])
                    degraded = bool(cached_pr["degraded"])
                    from_cache = True
                    _log_info(
                        f"[P{tier} {reason}] Reusing cached review for {ds.target_repo}#{pr_num} "
                        f"(head={head_sha[:12]}); retrying post (0 AI tokens).",
                        all_secrets,
                    )
                else:
                    if preflight_blocked:
                        if not _has_pending_audits(cfg.repository.work_dir):
                            break
                        continue
                    if daily_count >= ds.max_reviews_per_day:
                        if not logged_daily_cap_target:
                            _log_info(
                                f"Reached global daily review cap ({daily_count}/{ds.max_reviews_per_day} for {daily['date']} UTC); "
                                f"remaining target PRs will resume tomorrow.",
                                all_secrets,
                            )
                            logged_daily_cap_target = True
                        if not _has_pending_audits(cfg.repository.work_dir):
                            break
                        continue

                    _log_info(
                        f"[P{tier} {reason}] Reviewing {ds.target_repo}#{pr_num} "
                        f"(author={author_login}, head={head_sha[:12]}, review {pr_count + 1}/{ds.max_reviews_per_pr}): {pr_title_str}",
                        all_secrets,
                    )
                    _notify_pr_detected_once(
                        effective_notifier,
                        state,
                        state_path,
                        ref_key=f"p{tier}:{pr_num}:{head_sha}",
                        source=f"P{tier} target PR ({reason})",
                        ref_label=f"{ds.target_repo}#{pr_num}",
                        title=pr_title_str,
                        url=pr_html_url,
                        dry_run=dry_run,
                    )
                    try:
                        diff_base, resolved_head = _checkout_target_pr_for_review(
                            cfg.repository.clone_dir,
                            target_url=ds.target_url,
                            pr_number=pr_num,
                            base_ref=base_ref,
                            base_sha=base_sha,
                            head_sha=head_sha,
                        )
                    except Exception as exc:
                        _log_err(f"Failed to fetch/checkout {ds.target_repo}#{pr_num}: {_format_exc(exc)}", all_secrets)
                        all_ok = False
                        continue
                    pin_base = diff_base

                    pr_info = PullRequestInfo(
                        number=pr_num,
                        title=pr_title_str,
                        url=pr_html_url,
                        base_ref=base_ref,
                        head_ref=head_ref,
                        base_sha=diff_base,
                        head_sha=resolved_head,
                        is_cross_repository=True,
                        body=pr_body_str,
                    )
                    ci_status = _fetch_pr_ci_status(
                        read_token,
                        ds.target_repo,
                        resolved_head,
                        rest_client=rest_client,
                    )
                    p2_changed_files = _changed_files_in_range(cfg.repository.clone_dir, diff_base, resolved_head)
                    p2_overlap = _format_overlapping_open_prs(
                        open_pr_index,
                        p2_changed_files,
                        exclude_pr_number=pr_num,
                    )
                    p2_overlap_line = format_compact_overlap_line(
                        open_pr_index or {},
                        p2_changed_files,
                        exclude_pr_number=pr_num,
                    )
                    p2_refs = _safe_read_reviewed_pr_refs(cfg.repository.clone_dir, pr_num)
                    p2_prev_head = str(
                        pr_rec.get("last_reviewed_head_sha")
                        or pr_rec.get("last_head_sha")
                        or p2_refs.get("head")
                        or ""
                    ).strip()
                    p2_prev_base = str(
                        pr_rec.get("last_reviewed_base_sha")
                        or p2_refs.get("base")
                        or ""
                    ).strip()
                    p2_prior_body = (
                        inspected_prior_bodies[-1]
                        if inspected_prior_bodies
                        else _fetch_prior_review_body_by_id(
                            rest_client,
                            read_token,
                            ds.target_repo,
                            prior_comment_id
                            if isinstance(prior_comment_id, int)
                            and not isinstance(prior_comment_id, bool)
                            and prior_comment_id > 0
                            else None,
                        )
                    )
                    p2_delta = (
                        _safe_build_previous_review_delta(
                            cfg.repository.clone_dir,
                            prev_head_sha=p2_prev_head,
                            prev_base_sha=p2_prev_base,
                            new_head_sha=resolved_head,
                            new_base_sha=diff_base,
                            prior_review_body=p2_prior_body,
                        )
                        if (p2_prev_head or p2_prior_body)
                        else ""
                    )
                    try:
                        extra_worker_kw = (
                            {"worker_client": effective_worker} if effective_worker is not None else {}
                        )
                        result = _call_pipeline_runner(
                            pipeline_runner,
                            cfg,
                            pr_info,
                            sync_clone=False,
                            system_prompt=PRE_MERGE_SYSTEM_PROMPT,
                            synthesizer_prompt=PRE_MERGE_SYNTHESIZER_PROMPT,
                            ci_status=ci_status,
                            overlapping_open_prs=p2_overlap,
                            previous_review_delta=p2_delta,
                            overlap_summary=p2_overlap_line,
                            test_system_prompt=PRE_MERGE_TEST_HARNESS_SYSTEM_PROMPT,
                            repo_url=ds.target_url,
                            allow_dynamic=(tier == 2),
                            extra_secrets=all_secrets,
                            persist_private_repro=False,
                            **extra_worker_kw,
                        )
                    except Exception as exc:
                        _log_err(f"Review pipeline error for {ds.target_repo}#{pr_num}: {exc}", all_secrets)
                        all_ok = False
                        continue

                    if not result.ok or not result.final_markdown.strip():
                        _log_err(
                            f"Review pipeline failed for {ds.target_repo}#{pr_num}: {result.error or 'empty review output'}",
                            all_secrets,
                        )
                        all_ok = False
                        if result.preflight_failed:
                            preflight_blocked = True
                            if _is_quota_blocked_result(result):
                                _update_quota_alert_state(
                                    effective_notifier,
                                    state,
                                    state_path,
                                    blocked=True,
                                    details=result.error,
                                    dry_run=dry_run,
                                )
                            if not _has_pending_audits(cfg.repository.work_dir):
                                break
                        continue
                    _update_quota_alert_state(effective_notifier, state, state_path, blocked=False, dry_run=dry_run)

                    if result.security_hold:
                        _delete_stale_target_pr_caches(cfg.repository.work_dir, pr_num)
                        pr_entry_held_p2: dict[str, Any] = {
                            "count": pr_count + 1,
                            "last_head_sha": resolved_head,
                            "security_hold": True,
                        }
                        if (
                            isinstance(prior_comment_id, int)
                            and not isinstance(prior_comment_id, bool)
                            and prior_comment_id > 0
                        ):
                            pr_entry_held_p2["last_comment_id"] = prior_comment_id
                        pr_reviews[pr_key] = pr_entry_held_p2
                        state["pr_reviews"] = pr_reviews
                        daily_count, processed_new, _, _ = _handle_security_hold(
                            cfg,
                            source_kind="p2_target_pr",
                            pr_number=pr_num,
                            base_sha=diff_base,
                            head_sha=resolved_head,
                            title=pr_title_str,
                            url=pr_html_url,
                            ref_label=f"{ds.target_repo}#{pr_num}",
                            result=result,
                            publish_metadata={
                                "pr_number": pr_num,
                                "head_sha": resolved_head,
                                "base_sha": diff_base,
                                "remove_queue_label": has_needs_audit,
                                "prior_comment_id": (
                                    prior_comment_id
                                    if isinstance(prior_comment_id, int)
                                    and not isinstance(prior_comment_id, bool)
                                    else None
                                ),
                                "collapse_prior": bool(
                                    pr_count > 0 or has_audited or has_prior_review_comment or has_needs_audit
                                ),
                                "update_labels": True,
                                "is_draft": bool(pr_obj.get("draft", False)),
                                "tier": tier,
                                "reason": reason,
                            },
                            state=state,
                            state_path=state_path,
                            daily_count=daily_count,
                            processed_new=processed_new,
                            notifier=effective_notifier,
                            secrets=all_secrets,
                            target_repo=ds.target_repo,
                            dry_run=dry_run,
                        )
                        continue

                    audit_markdown = result.final_markdown
                    help_wanted = bool(result.help_wanted)
                    degraded = bool(result.degraded)
                    from_cache = False
                    pr_cache_path = _pending_target_pr_cache_path(cfg.repository.work_dir, pr_num, resolved_head)
                    _save_pending_audit(
                        pr_cache_path,
                        {
                            "target_repo": ds.target_repo,
                            "pr_number": pr_num,
                            "base_sha": diff_base,
                            "head_sha": resolved_head,
                            "final_markdown": audit_markdown,
                            "help_wanted": help_wanted,
                            "degraded": degraded,
                            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "created_pr_number": None,
                            "created_pr_url": "",
                        },
                    )
                    daily_count = _increment_daily_review_count(state)
                    save_direct_sync_state(state_path, state)

                tok = _get_app_token()
                try:
                    posted_comment_id = _post_target_pr_review_and_labels(
                        cfg,
                        ds,
                        app_token=tok,
                        rest_client=rest_client,
                        pr_number=pr_num,
                        audit_markdown=audit_markdown,
                        help_wanted=help_wanted,
                        remove_queue_label=has_needs_audit,
                        head_sha=resolved_head,
                        prior_comment_id=(
                            prior_comment_id
                            if isinstance(prior_comment_id, int) and not isinstance(prior_comment_id, bool)
                            else None
                        ),
                        collapse_prior=(pr_count > 0 or has_audited or has_prior_review_comment or has_needs_audit),
                        secrets=all_secrets,
                        state=state,
                    )
                except Exception as exc:
                    _log_err(
                        f"Failed to post review on {ds.target_repo}#{pr_num} "
                        f"(review cached locally for retry): {_format_exc(exc)}",
                        all_secrets,
                    )
                    all_ok = False
                    continue

                _delete_stale_target_pr_caches(cfg.repository.work_dir, pr_num)
                pr_entry = {"count": pr_count + 1, "last_head_sha": resolved_head}
                if (
                    isinstance(posted_comment_id, int)
                    and not isinstance(posted_comment_id, bool)
                    and posted_comment_id > 0
                ):
                    pr_entry["last_comment_id"] = posted_comment_id
                pr_reviews[pr_key] = pr_entry
                state["pr_reviews"] = pr_reviews
                save_direct_sync_state(state_path, state)
                _safe_pin_reviewed_pr_refs(
                    cfg.repository.clone_dir,
                    pr_num,
                    resolved_head,
                    base_sha=pin_base,
                )
                processed_new += 1
                status_note = " (degraded fallback)" if degraded else ""
                cache_note = " (cached retry)" if from_cache else ""
                _log_info(
                    f"Posted review on {ds.target_repo}#{pr_num}{cache_note}{status_note} "
                    f"[PR {pr_count + 1}/{ds.max_reviews_per_pr}, daily {daily_count}/{ds.max_reviews_per_day}]: {pr_html_url}",
                    all_secrets,
                )
                effective_notifier.notify_pr_posted(
                    pr_url=pr_html_url,
                    title=pr_title_str,
                    pr_number=pr_num,
                    is_draft=bool(pr_obj.get("draft", False)),
                    action="reviewed",
                    help_wanted=help_wanted,
                    degraded=degraded,
                )
                _run_post_review_after_publish(
                    cfg,
                    posted_review=audit_markdown,
                    pr_url=pr_html_url,
                    pr_number=pr_num,
                    title=pr_title_str,
                    head_sha=resolved_head,
                    action="reviewed",
                    mode=f"P{tier} {reason}",
                    pipeline_result=None if from_cache else result,
                    notifier=effective_notifier,
                    dry_run=dry_run,
                    secrets=all_secrets,
                )

        if not dry_run and state.get("pending_conflicts"):
            audit_changed = _audit_pending_conflicts(
                cfg,
                target_base_sha=target_base_sha,
                state=state,
                state_path=state_path,
                open_pr_index=open_pr_index,
                dry_run=dry_run,
                secrets=all_secrets,
                auditor_backend_override=auditor_backend_override,
            )
            if audit_changed:
                conflicts_changed = True

        if not dry_run and (conflicts_changed or bool(state.get("pending_conflicts"))):
            _sync_conflict_tracking_issue(
                ds,
                read_token=read_token,
                get_app_token=_get_app_token,
                rest_client=rest_client,
                state=state,
                state_path=state_path,
                target_base_sha=target_base_sha,
                secrets=all_secrets,
                notifier=effective_notifier,
                open_pr_index=open_pr_index,
            )

        _maybe_run_fork_branch_cleanup(
            ds,
            fork_token=fork_token,
            rest_client=rest_client,
            state=state,
            state_path=state_path,
            dry_run=dry_run,
            secrets=all_secrets,
        )
    finally:
        if app_token:
            revoke_installation_token(app_token)

    return all_ok


_SAFE_MIRROR_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")


def rebase_direct_sync_pr(
    cfg: BotConfig,
    pr_number: int,
    *,
    strip_banner_only: bool = False,
    queue_rereview: bool = False,
    allow_dynamic: bool = True,
    allow_draft: bool = False,
    dry_run: bool = False,
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Rebase a bot-owned direct-sync PR onto live target_base, strip stale Draft banners, and optionally queue re-review.

    Intended as an explicit operator tool for refreshing stale/failed CI (without needing Actions: write
    rerun permissions on target_repo) or cleaning legacy stale Draft banners without invalidating ACKs.
    """
    if cfg.direct_sync is None:
        raise ConfigError("Missing [direct_sync] section in config.toml (required for rebase-pr).")
    if isinstance(pr_number, bool) or pr_number <= 0:
        raise ValueError(f"pr_number must be a positive integer (got {pr_number!r}).")

    ds = cfg.direct_sync
    fork_token = resolve_secret(cfg.repository.github_token_env, required=True)
    all_secrets = list(secrets)
    if fork_token and fork_token not in all_secrets:
        all_secrets.append(fork_token)

    rest_client = GitHubClient(ds.target_repo, token_env=cfg.repository.github_token_env)
    _, pr_raw = rest_client._rest_request(
        "GET",
        f"/repos/{ds.target_repo}/pulls/{pr_number}",
        fork_token,
        retry=True,
    )
    pr_obj = json.loads(pr_raw)
    if not isinstance(pr_obj, Mapping):
        raise RuntimeError(f"Unexpected GitHub API response for {ds.target_repo}#{pr_number}.")

    pr_state = str(pr_obj.get("state") or "").strip().lower()
    if pr_state != "open":
        raise RuntimeError(f"PR #{pr_number} is not open (state={pr_state!r}); refusing rebase-pr.")

    raw_base_info = pr_obj.get("base")
    base_info: Mapping[str, Any] = raw_base_info if isinstance(raw_base_info, Mapping) else {}
    raw_head_info = pr_obj.get("head")
    head_info: Mapping[str, Any] = raw_head_info if isinstance(raw_head_info, Mapping) else {}
    raw_head_repo = head_info.get("repo")
    head_repo: Mapping[str, Any] = raw_head_repo if isinstance(raw_head_repo, Mapping) else {}

    base_ref = str(base_info.get("ref") or "").strip()
    if base_ref != ds.target_base:
        raise RuntimeError(
            f"PR #{pr_number} targets branch {base_ref!r}, expected {ds.target_base!r}; refusing rebase-pr."
        )

    head_repo_name = str(head_repo.get("full_name") or "").strip()
    if head_repo_name.lower() != ds.fork_repo.lower():
        raise RuntimeError(
            f"PR #{pr_number} head repo is {head_repo_name!r}, not configured fork {ds.fork_repo!r}; "
            "refusing to modify non-bot PR."
        )

    mirror_branch = str(head_info.get("ref") or "").strip()
    if (
        not mirror_branch.startswith(ds.branch_prefix)
        or ".." in mirror_branch
        or not _SAFE_MIRROR_BRANCH_RE.fullmatch(mirror_branch)
    ):
        raise RuntimeError(
            f"PR #{pr_number} head branch {mirror_branch!r} does not match safe prefix {ds.branch_prefix!r}."
        )

    old_head_sha = str(head_info.get("sha") or "").strip()
    if not _SHA40_RE.fullmatch(old_head_sha):
        raise RuntimeError(f"PR #{pr_number} has invalid head SHA {old_head_sha!r}.")

    is_draft = bool(pr_obj.get("draft") is True)
    raw_body = str(pr_obj.get("body") or "")

    if is_draft and strip_banner_only:
        raise RuntimeError(
            f"PR #{pr_number} is still a Draft PR; refusing --strip-banner-only while conflict resolution is active."
        )
    if is_draft and not allow_draft:
        raise RuntimeError(
            f"PR #{pr_number} is an active Draft PR; let sync-upstream Auto-drop audit and promote it "
            "automatically, or pass --allow-draft to rebase anyway."
        )

    def _apply_body_patch(new_body: str) -> bool:
        app_tok = ""
        try:
            app_tok, _ = mint_installation_token(
                ds.app_client_id,
                ds.app_private_key_path,
                ds.target_repo,
                permissions={"pull_requests": "write"},
                openssl_path=ds.openssl_path,
            )
            if app_tok and app_tok not in all_secrets:
                all_secrets.append(app_tok)
            return _update_pr_body(
                rest_client,
                app_tok,
                ds.target_repo,
                pr_number,
                new_body,
                secrets=all_secrets,
            )
        finally:
            if app_tok:
                try:
                    revoke_installation_token(app_tok)
                except Exception:
                    pass

    if strip_banner_only:
        clean_body = _strip_auto_resolved_draft_banner(raw_body)
        if clean_body == raw_body:
            return {
                "ok": True,
                "pr_number": pr_number,
                "mode": "strip_banner_only",
                "old_head_sha": old_head_sha,
                "new_head_sha": old_head_sha,
                "target_base_sha": "",
                "upstream_head_sha": "",
                "mirror_branch": mirror_branch,
                "pushed": False,
                "body_updated": False,
                "rereview_queued": False,
                "dry_run": dry_run,
                "conflict_files": [],
                "message": f"PR #{pr_number}: no stale Draft banner found; nothing to update.",
            }
        if dry_run:
            return {
                "ok": True,
                "pr_number": pr_number,
                "mode": "strip_banner_only",
                "old_head_sha": old_head_sha,
                "new_head_sha": old_head_sha,
                "target_base_sha": "",
                "upstream_head_sha": "",
                "mirror_branch": mirror_branch,
                "pushed": False,
                "body_updated": False,
                "rereview_queued": False,
                "dry_run": True,
                "conflict_files": [],
                "message": f"[dry-run] PR #{pr_number}: would strip stale Draft banner from PR description.",
            }
        updated = _apply_body_patch(clean_body)
        if not updated:
            return {
                "ok": False,
                "pr_number": pr_number,
                "mode": "strip_banner_only",
                "old_head_sha": old_head_sha,
                "new_head_sha": old_head_sha,
                "target_base_sha": "",
                "upstream_head_sha": "",
                "mirror_branch": mirror_branch,
                "pushed": False,
                "body_updated": False,
                "rereview_queued": False,
                "dry_run": False,
                "conflict_files": [],
                "message": f"PR #{pr_number}: failed to PATCH PR description to strip stale Draft banner.",
            }
        rereview_q_strip = False
        if queue_rereview:
            enqueue_manual_rereview(
                cfg.repository.work_dir,
                pr_number,
                allow_dynamic=allow_dynamic,
                head_sha=old_head_sha,
            )
            rereview_q_strip = True
        return {
            "ok": True,
            "pr_number": pr_number,
            "mode": "strip_banner_only",
            "old_head_sha": old_head_sha,
            "new_head_sha": old_head_sha,
            "target_base_sha": "",
            "upstream_head_sha": "",
            "mirror_branch": mirror_branch,
            "pushed": False,
            "body_updated": True,
            "rereview_queued": rereview_q_strip,
            "dry_run": False,
            "conflict_files": [],
            "message": f"PR #{pr_number}: stripped stale Draft banner from PR description"
            + (" (re-review queued)." if rereview_q_strip else "."),
        }

    state_path = state_file_path(cfg.repository.work_dir)
    state = load_direct_sync_state(state_path)
    auto_map = _normalize_auto_resolved_prs(state.get("auto_resolved_prs"))

    _, target_base_sha = _ensure_sync_clone(cfg, ds)
    clone_dir = cfg.repository.clone_dir

    upstream_head_sha = extract_upstream_sha_from_pr(pr_obj, clone_dir)
    if not upstream_head_sha:
        auto_entry = auto_map.get(str(pr_number))
        if isinstance(auto_entry, Mapping):
            upstream_head_sha = str(auto_entry.get("upstream_head_sha") or "").strip()
    if not _SHA40_RE.fullmatch(upstream_head_sha):
        raise RuntimeError(
            f"PR #{pr_number}: could not determine 40-char upstream commit SHA from PR description or bot state."
        )

    has_up = (
        run_git(["cat-file", "-e", f"{upstream_head_sha}^{{commit}}"], cwd=clone_dir, check=False).returncode == 0
    )
    if not has_up:
        raise RuntimeError(
            f"PR #{pr_number}: upstream commit {upstream_head_sha[:12]} not found in local clone {clone_dir}."
        )
    up_base_proc = run_git(["rev-parse", "--verify", f"{upstream_head_sha}^1"], cwd=clone_dir, check=False)
    if up_base_proc.returncode != 0 or not _SHA40_RE.fullmatch(up_base_proc.stdout.strip()):
        raise RuntimeError(
            f"PR #{pr_number}: could not resolve first parent of upstream commit {upstream_head_sha[:12]}."
        )
    upstream_base_sha = up_base_proc.stdout.strip()

    prep_mode, prep_sha, _prep_tree, prep_msg = _prepare_mirror_commit(
        clone_dir,
        base_sha=upstream_base_sha,
        head_sha=upstream_head_sha,
        target_base_sha=target_base_sha,
    )
    if prep_mode == "conflict":
        cfiles = [ln.strip() for ln in prep_msg.splitlines() if ln.strip()]
        return {
            "ok": False,
            "pr_number": pr_number,
            "mode": "conflict",
            "old_head_sha": old_head_sha,
            "new_head_sha": "",
            "target_base_sha": target_base_sha,
            "upstream_head_sha": upstream_head_sha,
            "mirror_branch": mirror_branch,
            "pushed": False,
            "body_updated": False,
            "rereview_queued": False,
            "dry_run": dry_run,
            "conflict_files": cfiles,
            "message": (
                f"PR #{pr_number}: upstream {upstream_head_sha[:12]} conflicts against "
                f"{ds.target_repo}:{ds.target_base} ({target_base_sha[:12]}) in: {', '.join(cfiles) or 'unknown files'}."
            ),
        }
    if prep_mode == "empty":
        return {
            "ok": False,
            "pr_number": pr_number,
            "mode": "empty",
            "old_head_sha": old_head_sha,
            "new_head_sha": "",
            "target_base_sha": target_base_sha,
            "upstream_head_sha": upstream_head_sha,
            "mirror_branch": mirror_branch,
            "pushed": False,
            "body_updated": False,
            "rereview_queued": False,
            "dry_run": dry_run,
            "conflict_files": [],
            "message": (
                f"PR #{pr_number}: upstream changes from {upstream_head_sha[:12]} are already present on "
                f"{ds.target_repo}:{ds.target_base} ({target_base_sha[:12]})."
            ),
        }

    new_push_sha = upstream_head_sha if prep_mode == "fast_path" else prep_sha
    if not _SHA40_RE.fullmatch(new_push_sha):
        raise RuntimeError(f"PR #{pr_number}: unexpected rebased commit SHA {new_push_sha!r} (mode={prep_mode!r}).")

    clean_body = _strip_auto_resolved_draft_banner(raw_body)
    if is_subtree_merge_range(clone_dir, upstream_base_sha, upstream_head_sha):
        subtree_note = _format_subtree_pr_body_note()
        if subtree_note not in clean_body:
            clean_body = f"{subtree_note}\n\n{clean_body}"
    body_needs_update = clean_body != raw_body

    if dry_run:
        return {
            "ok": True,
            "pr_number": pr_number,
            "mode": prep_mode,
            "old_head_sha": old_head_sha,
            "new_head_sha": new_push_sha,
            "target_base_sha": target_base_sha,
            "upstream_head_sha": upstream_head_sha,
            "mirror_branch": mirror_branch,
            "pushed": False,
            "body_updated": body_needs_update,
            "rereview_queued": False,
            "dry_run": True,
            "conflict_files": [],
            "message": (
                f"[dry-run] PR #{pr_number}: would force-push {old_head_sha[:12]} -> {new_push_sha[:12]} "
                f"({prep_mode}) onto {ds.fork_repo}:{mirror_branch} (base {target_base_sha[:12]})"
                + (" and update PR body." if body_needs_update else ".")
            ),
        }

    fork_url = f"https://github.com/{ds.fork_repo}.git"
    push_env = _git_auth_env_for_url(fork_url, fork_token)
    try:
        run_git(
            [
                "push",
                f"--force-with-lease=refs/heads/{mirror_branch}:{old_head_sha}",
                "--",
                fork_url,
                f"{new_push_sha}:refs/heads/{mirror_branch}",
            ],
            cwd=clone_dir,
            env=push_env,
            timeout_s=180.0,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"PR #{pr_number}: git push to {ds.fork_repo}:{mirror_branch} failed: {_format_exc(exc)}"
        ) from exc

    body_updated = False
    if body_needs_update:
        body_updated = _apply_body_patch(clean_body)

    if str(pr_number) in auto_map:
        updated_auto = dict(auto_map[str(pr_number)])
        updated_auto["bot_pushed_sha"] = new_push_sha
        auto_map[str(pr_number)] = updated_auto
        state["auto_resolved_prs"] = auto_map
        save_direct_sync_state(state_path, state)

    rereview_queued = False
    if queue_rereview:
        enqueue_manual_rereview(
            cfg.repository.work_dir,
            pr_number,
            allow_dynamic=allow_dynamic,
            head_sha=new_push_sha,
        )
        rereview_queued = True

    extras: list[str] = []
    if body_updated:
        extras.append("PR body updated")
    elif body_needs_update:
        extras.append("PR body PATCH failed")
    if rereview_queued:
        extras.append(f"re-review queued (dynamic={allow_dynamic})")
    suffix = f" ({', '.join(extras)})" if extras else ""
    return {
        "ok": True,
        "pr_number": pr_number,
        "mode": prep_mode,
        "old_head_sha": old_head_sha,
        "new_head_sha": new_push_sha,
        "target_base_sha": target_base_sha,
        "upstream_head_sha": upstream_head_sha,
        "mirror_branch": mirror_branch,
        "pushed": True,
        "body_updated": body_updated,
        "rereview_queued": rereview_queued,
        "dry_run": False,
        "conflict_files": [],
        "message": (
            f"PR #{pr_number}: rebased {old_head_sha[:12]} -> {new_push_sha[:12]} ({prep_mode}) "
            f"onto {ds.target_repo}:{ds.target_base} ({target_base_sha[:12]}){suffix}."
        ),
    }


__all__ = [
    "cancel_manual_rereview",
    "collect_held_and_queues_snapshot",
    "dismiss_held_queue_path",
    "enqueue_dismiss_held",
    "enqueue_manual_rereview",
    "enqueue_publish_held",
    "format_compact_overlap_line",
    "format_held_and_queues_report",
    "load_direct_sync_state",
    "load_dismiss_held_queue",
    "load_manual_rereview_queue",
    "load_publish_held_queue",
    "manual_rereview_queue_path",
    "pending_audits_dir",
    "publish_held_queue_path",
    "rebase_direct_sync_pr",
    "run_direct_sync_cycle",
    "save_direct_sync_state",
    "save_dismiss_held_queue",
    "save_manual_rereview_queue",
    "save_publish_held_queue",
    "state_file_path",
]
