"""Command-line interface (`watch`, `poll-once`, `review-pr`) for bitcoin-review-bot."""

from __future__ import annotations

import argparse
import re
import signal
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path

from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import BotConfig, ConfigError, load_config, resolve_secret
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
from bitcoin_review_bot.ntfy_client import NtfyConfigError, NtfySubscriber
from bitcoin_review_bot.pipeline import run_review_pipeline

_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _log_stderr(message: str, secrets: Sequence[str] = ()) -> None:
    print(redact_secrets(message, secrets), file=sys.stderr)


def _collect_known_secrets(cfg: BotConfig, gh_token: str) -> list[str]:
    secrets: list[str] = []
    if gh_token:
        secrets.append(gh_token)
    for env_name in [cfg.ntfy.topic_env, cfg.ntfy.token_env, *(b.api_key_env for b in cfg.backends.values())]:
        if env_name:
            try:
                val = resolve_secret(env_name, required=False)
            except ConfigError:
                val = ""
            if val:
                secrets.append(val)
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

    add_labels = [cfg.repository.reviewed_label]
    if result.help_wanted and cfg.repository.help_wanted_label not in add_labels:
        add_labels.append(cfg.repository.help_wanted_label)
    remove_labels = (
        [cfg.repository.queue_label]
        if cfg.repository.queue_label in pr.labels and cfg.repository.queue_label not in add_labels
        else []
    )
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

    return True


def _run_poll_cycle(cfg: BotConfig, *, secrets: Sequence[str]) -> bool:
    """Query pending PRs and process valid ones. Returns True if all succeeded."""
    prs = list_pending_prs(
        cfg.repository.owner_repo,
        cfg.repository.queue_label,
        token_env=cfg.repository.github_token_env,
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


def _cmd_watch(cfg: BotConfig, *, secrets: Sequence[str]) -> int:
    cfg.repository.work_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.repository.work_dir / "review.lock"
    stop_event = threading.Event()
    poll_serialize = threading.Lock()

    def _run_locked_poll(*, wait_if_busy: bool) -> None:
        with poll_serialize:
            if stop_event.is_set():
                return
            lock = FileLock(lock_path, blocking=False)
            deadline = time.monotonic() + (60.0 if wait_if_busy else 0.0)
            acquired = False
            while not stop_event.is_set():
                try:
                    lock.acquire()
                    acquired = True
                    break
                except LockBusyError:
                    if not wait_if_busy or time.monotonic() >= deadline:
                        _log_stderr("review.lock busy; skipping wakeup poll cycle.", secrets)
                        return
                    stop_event.wait(0.2)
            if not acquired:
                return
            try:
                _run_poll_cycle(cfg, secrets=secrets)
            except Exception as exc:
                _log_stderr(f"watch poll cycle failed: {exc}", secrets)
            finally:
                lock.release()

    try:
        subscriber = NtfySubscriber(
            cfg.ntfy,
            on_wakeup=lambda: _run_locked_poll(wait_if_busy=True),
            stop_event=stop_event,
        )
    except NtfyConfigError as exc:
        _log_stderr(f"Invalid ntfy configuration: {exc}", secrets)
        return 2

    installed_handlers: list[tuple[int, object]] = []
    if threading.current_thread() is threading.main_thread():
        def _handle_signal(_signum: int, _frame: object) -> None:
            subscriber.stop()

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev = signal.getsignal(sig)
                    signal.signal(sig, _handle_signal)
                    installed_handlers.append((sig, prev))
                except (OSError, ValueError):
                    pass

    try:
        # Execute one authoritative startup poll before entering the SSE loop.
        _run_locked_poll(wait_if_busy=True)
        if not stop_event.is_set():
            subscriber.run_forever()
        return 0
    finally:
        subscriber.stop()
        for sig, prev in installed_handlers:
            try:
                signal.signal(sig, prev)  # type: ignore[arg-type]
            except (OSError, ValueError):
                pass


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
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "watch",
        help="Run a startup poll and subscribe to ntfy SSE wake-ups.",
    )
    subparsers.add_parser(
        "poll-once",
        help="Run a single GitHub queue poll-and-review cycle (OS timer target).",
    )
    review_pr = subparsers.add_parser(
        "review-pr",
        help="Review a specific pull request number (rejects cross-repository forks).",
    )
    review_pr.add_argument(
        "pr_number",
        type=int,
        help="Pull request number to review.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        cfg = load_config(args.config)
        gh_token = resolve_secret(cfg.repository.github_token_env, required=True)
    except ConfigError as exc:
        _log_stderr(f"Configuration error: {exc}")
        return 2

    secrets = _collect_known_secrets(cfg, gh_token)

    if args.command == "poll-once":
        return _cmd_poll_once(cfg, secrets=secrets)
    if args.command == "review-pr":
        return _cmd_review_pr(cfg, args.pr_number, secrets=secrets)
    if args.command == "watch":
        return _cmd_watch(cfg, secrets=secrets)

    _log_stderr(f"Unknown command: {args.command}", secrets)
    return 2


__all__ = ["build_parser", "main"]
