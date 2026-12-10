"""Command-line interface (`poll-once`, `review-pr`) for bitcoin-review-bot."""

from __future__ import annotations

import argparse
from datetime import datetime
import math
import re
import signal
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from bitcoin_review_bot.backends import SUPPORTED_BACKEND_KINDS
from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import (
    BotConfig,
    ConfigError,
    apply_pipeline_overrides,
    load_config,
    resolve_secret,
)
from bitcoin_review_bot.direct_sync import (
    enqueue_manual_rereview,
    run_direct_sync_cycle,
)
from bitcoin_review_bot.github_client import (
    CrossRepositoryError,
    GitHubClientError,
    get_pr,
    list_pending_prs,
    post_pr_comment,
    update_pr_labels,
)
from bitcoin_review_bot.lock import FileLock, LockBusyError
from bitcoin_review_bot.models import PullRequestInfo
from bitcoin_review_bot.pipeline import (
    format_credit_report,
    run_preflight_checks,
    run_review_pipeline,
)

_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_WAIT_SLICE_SECONDS: float = 0.25


def _wait_interruptible(
    stop: threading.Event,
    interval_s: float,
    is_signaled: Callable[[], bool],
) -> bool:
    """Sleep up to interval_s, waking promptly on stop_event or a lock-free signal flag."""
    deadline = time.monotonic() + interval_s
    while True:
        if is_signaled() or stop.is_set():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if stop.wait(min(remaining, _WAIT_SLICE_SECONDS)):
            return True


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _log_info(message: str, secrets: Sequence[str] = ()) -> None:
    print(f"[{_timestamp()}] {redact_secrets(message, secrets)}", file=sys.stdout, flush=True)


def _log_stderr(message: str, secrets: Sequence[str] = ()) -> None:
    print(f"[{_timestamp()}] {redact_secrets(message, secrets)}", file=sys.stderr, flush=True)


def _collect_known_secrets(cfg: BotConfig, gh_token: str) -> list[str]:
    secrets: list[str] = []
    if gh_token:
        secrets.append(gh_token)
    for env_name in (b.api_key_env for b in cfg.backends.values()):
        if env_name:
            try:
                val = resolve_secret(env_name, required=False)
            except ConfigError:
                val = ""
            if val and val not in secrets:
                secrets.append(val)
    if cfg.audit_worker is not None:
        if cfg.audit_worker.token_env:
            try:
                val = resolve_secret(cfg.audit_worker.token_env, required=False)
            except ConfigError:
                val = ""
            if val and val not in secrets:
                secrets.append(val)
        if cfg.audit_worker.token_file is not None:
            try:
                from bitcoin_review_bot.audit_worker import AuditWorkerClient

                tok = AuditWorkerClient(cfg.audit_worker).resolve_token()
            except Exception:
                tok = ""
            if tok and tok not in secrets:
                secrets.append(tok)
    return secrets


def _validate_pr_metadata(pr: PullRequestInfo) -> str | None:
    if isinstance(pr.number, bool) or not isinstance(pr.number, int) or pr.number <= 0:
        return f"invalid PR number {pr.number!r}"
    if not _SHA_RE.fullmatch((pr.base_sha or "").strip()):
        return f"invalid base SHA {pr.base_sha!r}"
    if not _SHA_RE.fullmatch((pr.head_sha or "").strip()):
        return f"invalid head SHA {pr.head_sha!r}"
    base_ref = (pr.base_ref or "").strip()
    head_ref = (pr.head_ref or "").strip()
    if not base_ref or base_ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in base_ref):
        return f"invalid base ref {pr.base_ref!r}"
    if not head_ref or head_ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in head_ref):
        return f"invalid head ref {pr.head_ref!r}"
    return None


def _process_pr(cfg: BotConfig, pr: PullRequestInfo, *, secrets: Sequence[str]) -> bool:
    if pr.is_cross_repository:
        _log_stderr(
            f"Refusing cross-repository fork PR #{pr.number} (isCrossRepository=true).",
            secrets,
        )
        return False

    _log_info(
        f"Reviewing PR #{pr.number} ({cfg.repository.owner_repo}): {pr.title}",
        secrets,
    )
    try:
        result = run_review_pipeline(cfg, pr)
    except Exception as exc:
        _log_stderr(f"Review pipeline error for PR #{pr.number}: {exc}", secrets)
        return False

    if not result.ok or not result.final_markdown.strip():
        _log_stderr(
            f"Review pipeline failed for PR #{pr.number}: {result.error or 'empty review output'}",
            secrets,
        )
        return False

    final_body = result.final_markdown
    if len(final_body) > cfg.pipeline.max_comment_chars:
        final_body = final_body[: cfg.pipeline.max_comment_chars]

    # Post review comment BEFORE updating labels so queue_label stays intact on failure.
    try:
        post_pr_comment(
            cfg.repository.owner_repo,
            pr.number,
            final_body,
            token_env=cfg.repository.github_token_env,
        )
    except Exception as exc:
        _log_stderr(f"Failed to post comment on PR #{pr.number}: {exc}", secrets)
        return False

    add_labels = [cfg.repository.reviewed_label] if cfg.repository.reviewed_label else []
    if (
        result.help_wanted
        and cfg.repository.help_wanted_label
        and cfg.repository.help_wanted_label not in add_labels
    ):
        add_labels.append(cfg.repository.help_wanted_label)
    remove_labels = (
        [cfg.repository.queue_label]
        if cfg.repository.queue_label in pr.labels and cfg.repository.queue_label not in add_labels
        else []
    )
    if add_labels or remove_labels:
        try:
            update_pr_labels(
                cfg.repository.owner_repo,
                pr.number,
                add=add_labels,
                remove=remove_labels,
                token_env=cfg.repository.github_token_env,
            )
        except Exception as exc:
            _log_stderr(f"Failed to update labels on PR #{pr.number}: {exc}", secrets)
            return False

    label_parts = [*(f"+{lbl}" for lbl in add_labels), *(f"-{lbl}" for lbl in remove_labels)]
    status_note = " (degraded fallback)" if result.degraded else ""
    if label_parts:
        _log_info(
            f"PR #{pr.number}: posted review comment and updated labels ({', '.join(label_parts)}){status_note}.",
            secrets,
        )
    else:
        _log_info(f"PR #{pr.number}: posted review comment{status_note}.", secrets)
    return True


def _run_poll_cycle(cfg: BotConfig, *, secrets: Sequence[str]) -> bool:
    """Query pending PRs and process valid ones. Returns True if all succeeded."""
    prs = list_pending_prs(
        cfg.repository.owner_repo,
        cfg.repository.queue_label,
        token_env=cfg.repository.github_token_env,
    )
    if not prs:
        _log_info(
            f"Poll complete: no pending '{cfg.repository.queue_label}' PRs on {cfg.repository.owner_repo}.",
            secrets,
        )
        return True
    _log_info(
        f"Found {len(prs)} pending '{cfg.repository.queue_label}' PR(s) on {cfg.repository.owner_repo}.",
        secrets,
    )
    all_ok = True
    for pr in prs:
        if pr.is_cross_repository:
            _log_stderr(f"Skipping cross-repository fork PR #{pr.number}.", secrets)
            continue
        if cfg.repository.queue_label not in pr.labels:
            continue
        bad_reason = _validate_pr_metadata(pr)
        if bad_reason is not None:
            _log_stderr(f"Warning: skipping malformed PR #{pr.number} ({bad_reason}).", secrets)
            continue
        if not _process_pr(cfg, pr, secrets=secrets):
            all_ok = False
    return all_ok


def _cmd_poll_once(cfg: BotConfig, *, secrets: Sequence[str]) -> int:
    cfg.repository.work_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.repository.work_dir / "review.lock"
    lock = FileLock(lock_path, blocking=False)
    try:
        lock.acquire()
    except LockBusyError:
        _log_stderr("Another review cycle holds review.lock; skipping poll-once.", secrets)
        return 0

    try:
        all_ok = _run_poll_cycle(cfg, secrets=secrets)
        return 0 if all_ok else 1
    except Exception as exc:
        _log_stderr(f"poll-once failed: {exc}", secrets)
        return 1
    finally:
        lock.release()


def _cmd_poll_loop(
    cfg: BotConfig,
    interval_s: float,
    *,
    secrets: Sequence[str],
    stop_event: threading.Event | None = None,
) -> int:
    if not math.isfinite(interval_s) or interval_s <= 0:
        _log_stderr(f"--interval must be a finite number > 0 (got {interval_s}).", secrets)
        return 2

    stop = stop_event if stop_event is not None else threading.Event()
    signaled = False
    installed_handlers: list[tuple[int, object]] = []
    if threading.current_thread() is threading.main_thread():
        def _handle_signal(_signum: int, _frame: object) -> None:
            nonlocal signaled
            signaled = True

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev = signal.getsignal(sig)
                    signal.signal(sig, _handle_signal)
                    installed_handlers.append((sig, prev))
                except (OSError, ValueError):
                    pass

    _log_info(
        f"Starting continuous polling on {cfg.repository.owner_repo} every {interval_s:g}s (Ctrl+C to stop).",
        secrets,
    )
    try:
        while not signaled and not stop.is_set():
            _cmd_poll_once(cfg, secrets=secrets)
            if _wait_interruptible(stop, interval_s, lambda: signaled):
                break
        _log_info("Polling stopped.", secrets)
        return 0
    finally:
        stop.set()
        for sig, prev in installed_handlers:
            try:
                signal.signal(sig, prev)  # type: ignore[arg-type]
            except (OSError, ValueError):
                pass


def _cmd_review_pr(cfg: BotConfig, pr_number: int, *, secrets: Sequence[str]) -> int:
    if pr_number <= 0:
        _log_stderr(f"PR number must be > 0 (got {pr_number}).", secrets)
        return 2

    cfg.repository.work_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.repository.work_dir / "review.lock"
    lock = FileLock(lock_path, blocking=False)
    try:
        lock.acquire()
    except LockBusyError:
        _log_stderr("Another review cycle holds review.lock; cannot run review-pr.", secrets)
        return 1

    try:
        pr = get_pr(
            cfg.repository.owner_repo,
            pr_number,
            token_env=cfg.repository.github_token_env,
        )
        if pr.is_cross_repository:
            raise CrossRepositoryError(
                f"Refusing cross-repository fork PR #{pr.number} (isCrossRepository=true)."
            )
        bad_reason = _validate_pr_metadata(pr)
        if bad_reason is not None:
            _log_stderr(f"Refusing malformed PR #{pr.number}: {bad_reason}.", secrets)
            return 1
        return 0 if _process_pr(cfg, pr, secrets=secrets) else 1
    except (CrossRepositoryError, GitHubClientError) as exc:
        _log_stderr(f"review-pr #{pr_number} failed: {exc}", secrets)
        return 1
    except Exception as exc:
        _log_stderr(f"review-pr #{pr_number} failed: {exc}", secrets)
        return 1
    finally:
        lock.release()


def _cmd_sync_upstream_once(
    cfg: BotConfig,
    *,
    since_sha: str = "",
    max_prs: int | None = None,
    dry_run: bool = False,
    secrets: Sequence[str],
) -> int:
    if cfg.direct_sync is None:
        _log_stderr("Configuration error: missing [direct_sync] section in config.toml.", secrets)
        return 2

    cfg.repository.work_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.repository.work_dir / "review.lock"
    lock = FileLock(lock_path, blocking=False)
    try:
        lock.acquire()
    except LockBusyError:
        _log_stderr("Another review cycle holds review.lock; skipping sync-upstream.", secrets)
        return 0

    try:
        all_ok = run_direct_sync_cycle(
            cfg,
            since_sha=since_sha,
            max_prs=max_prs,
            dry_run=dry_run,
            secrets=secrets,
        )
        return 0 if all_ok else 1
    except ConfigError as exc:
        _log_stderr(f"Configuration error: {exc}", secrets)
        return 2
    except Exception as exc:
        _log_stderr(f"sync-upstream failed: {exc}", secrets)
        return 1
    finally:
        lock.release()


def _cmd_sync_upstream_loop(
    cfg: BotConfig,
    interval_s: float,
    *,
    since_sha: str = "",
    max_prs: int | None = None,
    dry_run: bool = False,
    secrets: Sequence[str],
    stop_event: threading.Event | None = None,
) -> int:
    if cfg.direct_sync is None:
        _log_stderr("Configuration error: missing [direct_sync] section in config.toml.", secrets)
        return 2
    if not math.isfinite(interval_s) or interval_s <= 0:
        _log_stderr(f"--interval must be a finite number > 0 (got {interval_s}).", secrets)
        return 2

    stop = stop_event if stop_event is not None else threading.Event()
    signaled = False
    installed_handlers: list[tuple[int, object]] = []
    if threading.current_thread() is threading.main_thread():
        def _handle_signal(_signum: int, _frame: object) -> None:
            nonlocal signaled
            signaled = True

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev = signal.getsignal(sig)
                    signal.signal(sig, _handle_signal)
                    installed_handlers.append((sig, prev))
                except (OSError, ValueError):
                    pass

    _log_info(
        f"Starting continuous direct upstream sync -> {cfg.direct_sync.target_repo}:{cfg.direct_sync.target_base} "
        f"every {interval_s:g}s (Ctrl+C to stop).",
        secrets,
    )
    first_cycle = True
    try:
        while not signaled and not stop.is_set():
            _cmd_sync_upstream_once(
                cfg,
                since_sha=since_sha if first_cycle else "",
                max_prs=max_prs,
                dry_run=dry_run,
                secrets=secrets,
            )
            first_cycle = False
            if _wait_interruptible(stop, interval_s, lambda: signaled):
                break
        _log_info("Direct upstream sync stopped.", secrets)
        return 0
    finally:
        stop.set()
        for sig, prev in installed_handlers:
            try:
                signal.signal(sig, prev)  # type: ignore[arg-type]
            except (OSError, ValueError):
                pass


def _add_role_override_args(parser: argparse.ArgumentParser, *, default: object) -> None:
    parser.add_argument(
        "--audit-a",
        dest="audit_a",
        default=default,
        metavar="BACKEND",
        help="Override [pipeline].audit_a with a named backend from [backends.<name>].",
    )
    parser.add_argument(
        "--audit-b",
        dest="audit_b",
        default=default,
        metavar="BACKEND",
        help="Override [pipeline].audit_b with a named backend from [backends.<name>].",
    )
    parser.add_argument(
        "--judge",
        dest="judge",
        default=default,
        metavar="BACKEND",
        help="Override [pipeline].judge with a named backend from [backends.<name>].",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="bitcoin-review-bot",
        description="Standalone local dual-audit + Judge Bitcoin Core PR review bot.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to TOML configuration file (e.g. config.toml).",
    )
    _add_role_override_args(parser, default=None)
    subparsers = parser.add_subparsers(dest="command", required=True)
    poll_once = subparsers.add_parser(
        "poll-once",
        help="Poll the GitHub review queue once, or repeat continuously with --interval SECONDS.",
    )
    poll_once.add_argument(
        "--interval",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Optional polling interval in seconds; when set, runs continuously until interrupted.",
    )
    _add_role_override_args(poll_once, default=argparse.SUPPRESS)
    review_pr = subparsers.add_parser(
        "review-pr",
        help="Review a specific pull request number (rejects cross-repository forks).",
    )
    review_pr.add_argument(
        "pr_number",
        type=int,
        help="Pull request number to review.",
    )
    _add_role_override_args(review_pr, default=argparse.SUPPRESS)
    sync_up = subparsers.add_parser(
        "sync-upstream",
        help="Track bitcoin/bitcoin:master directly, audit new merges locally, and open audited PRs on target_repo via GitHub App.",
    )
    sync_up.add_argument(
        "--interval",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Optional polling interval in seconds; when set, runs continuously until interrupted.",
    )
    sync_up.add_argument(
        "--since",
        default="",
        metavar="SHA",
        help="Optional 40-char starting upstream commit SHA (overrides local tracker on first cycle).",
    )
    sync_up.add_argument(
        "--max-prs",
        type=int,
        default=None,
        metavar="N",
        help="Override direct_sync.max_prs_per_run for this run.",
    )
    sync_up.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect pending upstream merges and cherry-pick status without auditing or pushing.",
    )
    sync_up.add_argument(
        "--rereview-pr",
        type=int,
        action="append",
        default=None,
        metavar="N",
        help="Queue a specific target-repo PR number for Priority-0 re-review (labels untouched) before syncing.",
    )
    sync_up.add_argument(
        "--no-dynamic",
        action="store_true",
        help="With --rereview-pr, skip Phase 2/3 dynamic verification for the queued PR(s).",
    )
    sync_up.add_argument(
        "--no-collapse-prior",
        action="store_true",
        help="With --rereview-pr, leave previous bot review comments expanded.",
    )
    _add_role_override_args(sync_up, default=argparse.SUPPRESS)
    queue_rr = subparsers.add_parser(
        "queue-rereview",
        help="Enqueue a specific target-repo PR number for Priority-0 re-review on the next sync-upstream cycle (no labels modified).",
    )
    queue_rr.add_argument(
        "pr_number",
        type=int,
        help="Target-repo pull request number to re-review.",
    )
    queue_rr.add_argument(
        "--no-dynamic",
        action="store_true",
        help="Skip Phase 2/3 dynamic verification for this re-review.",
    )
    queue_rr.add_argument(
        "--no-collapse-prior",
        action="store_true",
        help="Leave previous bot review comments expanded.",
    )
    check_credits = subparsers.add_parser(
        "check-credits",
        help="Print live AI credit/quota status for configured LLM backends (zero tokens spent).",
    )
    check_credits.add_argument(
        "--all",
        dest="include_all",
        action="store_true",
        help="Check all backends declared in [backends.*], not only active pipeline roles.",
    )
    _add_role_override_args(check_credits, default=argparse.SUPPRESS)
    return parser


def _validate_active_backend_kinds(cfg: BotConfig) -> None:
    role_entries: list[tuple[str, str]] = [
        ("audit_a", cfg.pipeline.audit_a),
        ("audit_b", cfg.pipeline.audit_b),
        ("judge", cfg.pipeline.judge),
    ]
    if cfg.pipeline.test_auditor:
        role_entries.append(("test_auditor", cfg.pipeline.test_auditor))
    for role, bname in role_entries:
        kind = cfg.backends[bname].kind
        if kind not in SUPPORTED_BACKEND_KINDS:
            raise ConfigError(
                f"pipeline.{role} backend {bname!r} has unsupported kind {kind!r} "
                f"(supported: {sorted(SUPPORTED_BACKEND_KINDS)})."
            )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        cfg = load_config(args.config)
        cfg = apply_pipeline_overrides(
            cfg,
            audit_a=args.audit_a,
            audit_b=args.audit_b,
            judge=args.judge,
        )
        _validate_active_backend_kinds(cfg)
    except ConfigError as exc:
        _log_stderr(f"Configuration error: {exc}")
        return 2

    if args.command == "queue-rereview":
        try:
            entry = enqueue_manual_rereview(
                cfg.repository.work_dir,
                int(args.pr_number),
                allow_dynamic=not bool(args.no_dynamic),
                collapse_prior=not bool(args.no_collapse_prior),
            )
        except (ValueError, OSError) as exc:
            _log_stderr(f"Failed to queue re-review: {exc}")
            return 2
        target_label = cfg.direct_sync.target_repo if cfg.direct_sync else cfg.repository.owner_repo
        _log_info(
            f"Queued {target_label}#{entry['pr_number']} for Priority-0 re-review "
            f"(allow_dynamic={entry['allow_dynamic']}, collapse_prior={entry['collapse_prior']}, update_labels=False)."
        )
        return 0

    if args.command == "check-credits":
        secrets = _collect_known_secrets(cfg, "")
        overall_ok, results = run_preflight_checks(
            cfg,
            force=True,
            include_all_configured=bool(args.include_all),
        )
        report = redact_secrets(format_credit_report(cfg, results, overall_ok), secrets)
        print(report, end="", file=sys.stdout, flush=True)
        return 0 if overall_ok else 1

    try:
        gh_token = resolve_secret(cfg.repository.github_token_env, required=True)
    except ConfigError as exc:
        _log_stderr(f"Configuration error: {exc}")
        return 2

    secrets = _collect_known_secrets(cfg, gh_token)

    if args.command == "poll-once":
        if args.interval is not None:
            return _cmd_poll_loop(cfg, args.interval, secrets=secrets)
        return _cmd_poll_once(cfg, secrets=secrets)
    if args.command == "review-pr":
        return _cmd_review_pr(cfg, args.pr_number, secrets=secrets)
    if args.command == "sync-upstream":
        if args.rereview_pr:
            for pr_num in args.rereview_pr:
                try:
                    enqueue_manual_rereview(
                        cfg.repository.work_dir,
                        int(pr_num),
                        allow_dynamic=not bool(args.no_dynamic),
                        collapse_prior=not bool(args.no_collapse_prior),
                    )
                except (ValueError, OSError) as exc:
                    _log_stderr(f"Invalid --rereview-pr value {pr_num!r}: {exc}", secrets)
                    return 2
        if args.interval is not None:
            return _cmd_sync_upstream_loop(
                cfg,
                args.interval,
                since_sha=args.since,
                max_prs=args.max_prs,
                dry_run=args.dry_run,
                secrets=secrets,
            )
        return _cmd_sync_upstream_once(
            cfg,
            since_sha=args.since,
            max_prs=args.max_prs,
            dry_run=args.dry_run,
            secrets=secrets,
        )

    _log_stderr(f"Unknown command: {args.command}", secrets)
    return 2


__all__ = ["build_parser", "main"]
