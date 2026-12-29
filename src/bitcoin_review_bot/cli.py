"""Command-line interface (`poll-once`, `review-pr`) for bitcoin-review-bot."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import re
import signal
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from bitcoin_review_bot.backends import SUPPORTED_BACKEND_KINDS
from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import (
    BotConfig,
    ConfigError,
    apply_pipeline_overrides,
    load_config,
    resolve_post_review_webhook_url,
    resolve_secret,
    resolve_webhook_url,
)
from bitcoin_review_bot.direct_sync import (
    cancel_manual_rereview,
    collect_held_and_queues_snapshot,
    enqueue_dismiss_held,
    enqueue_manual_rereview,
    enqueue_publish_held,
    format_held_and_queues_report,
    rebase_direct_sync_pr,
    run_direct_sync_cycle,
)
from bitcoin_review_bot.fs_utils import atomic_write_json, is_symlink_or_reparse
from bitcoin_review_bot.github_client import (
    CrossRepositoryError,
    GitHubClientError,
    get_pr,
    list_pending_prs,
    post_pr_comment,
    update_pr_labels,
)
from bitcoin_review_bot.lock import FileLock, LockBusyError
from bitcoin_review_bot.models import PipelineResult, PullRequestInfo, TokenUsage
from bitcoin_review_bot.pipeline import (
    format_credit_report,
    run_preflight_checks,
    run_review_pipeline,
)
from bitcoin_review_bot.post_review import extract_worker_health_summary, run_post_review_audit
from bitcoin_review_bot.prompt import _TRIAGE_RE
from bitcoin_review_bot.repro_verify import (
    collect_security_hold_reasons,
    generate_hold_id,
    persist_private_repro_bundle,
)
from bitcoin_review_bot.stats import compute_review_stats, format_stats_report
from bitcoin_review_bot.version import SingleLineVersionAction, format_version_banner
from bitcoin_review_bot.webhook import DiscordWebhookNotifier

_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_WAIT_SLICE_SECONDS: float = 0.25


class _TerminationRequested(BaseException):
    """Raised on SIGTERM in one-shot sync-upstream so finally blocks revoke App tokens."""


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
    for resolver in (resolve_post_review_webhook_url, resolve_webhook_url):
        try:
            url_val = resolver(cfg.webhook)
        except ConfigError:
            url_val = ""
        if url_val and url_val not in secrets:
            secrets.append(url_val)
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


def _run_standalone_post_review(
    cfg: BotConfig,
    pr: PullRequestInfo,
    *,
    posted_review: str,
    result: PipelineResult,
    secrets: Sequence[str],
) -> None:
    if not cfg.pipeline.post_review_auditor.strip():
        return
    effective_secrets = list(secrets)
    for resolver in (resolve_post_review_webhook_url, resolve_webhook_url):
        try:
            url_val = resolver(cfg.webhook)
        except ConfigError:
            url_val = ""
        if url_val and url_val not in effective_secrets:
            effective_secrets.append(url_val)
    try:
        report = run_post_review_audit(
            cfg,
            posted_review=posted_review,
            pr_number=pr.number,
            pr_url=pr.url,
            pr_title=pr.title,
            head_sha=pr.head_sha,
            action="reviewed",
            mode="standalone",
            pipeline_result=result,
            extra_secrets=effective_secrets,
            persist=True,
        )
        path_note = f" -> {report.report_path}" if report.report_path is not None else ""
        _log_info(
            f"PR #{pr.number}: post-review verdict={report.verdict.upper()} "
            f"({'OK' if report.ok else 'fallback'}{path_note}).",
            effective_secrets,
        )
        try:
            override_url = resolve_post_review_webhook_url(cfg.webhook)
        except ConfigError:
            override_url = ""
        if override_url:
            triage_matches = _TRIAGE_RE.findall(posted_review or "")
            triage = triage_matches[-1].lower() if triage_matches else ""
            dyn_res = result.dynamic_result
            dyn_summary = ""
            if dyn_res is not None:
                if dyn_res.summary_line:
                    dyn_summary = dyn_res.summary_line
                elif not dyn_res.ok and not dyn_res.ran:
                    dyn_summary = "unavailable (fail-open)"
            worker_health = extract_worker_health_summary(dyn_res)
            usage_total = TokenUsage()
            for stage in (
                result.audit_a,
                result.audit_b,
                result.checklist_auditor,
                result.test_auditor,
                result.judge,
                result.challenger,
                result.challenge_reconcile,
                result.citation_repair,
            ):
                if stage is not None:
                    usage_total.add(stage.usage)
            if result.repro_result is not None:
                usage_total.add(result.repro_result.writer_usage)
                usage_total.add(result.repro_result.breaker_usage)
                usage_total.add(result.repro_result.reconcile_usage)
            tokens_summary = ""
            if usage_total.total > 0:
                if usage_total.api_calls > 0:
                    tokens_summary = f"{usage_total.total:,} tok ({usage_total.api_calls} calls)"
                else:
                    tokens_summary = f"{usage_total.total:,} tok"

            notifier = DiscordWebhookNotifier(cfg.webhook, extra_secrets=effective_secrets)
            notifier.notify_post_review_report(
                report,
                pr_url=pr.url,
                pr_number=pr.number,
                title=pr.title,
                action="reviewed",
                triage=triage,
                dynamic_summary=dyn_summary,
                tokens_summary=tokens_summary,
                worker_health=worker_health,
                webhook_url_override=override_url,
                extra_secrets=effective_secrets,
            )
    except Exception as exc:
        _log_stderr(
            f"PR #{pr.number}: post-review audit failed (fail-open): {exc}",
            effective_secrets,
        )


def cli_held_reviews_path(work_dir: Path) -> Path:
    return Path(work_dir) / "cli_held_reviews.json"


def _load_cli_held_reviews(work_dir: Path) -> dict[str, dict[str, Any]]:
    path = cli_held_reviews_path(work_dir)
    if is_symlink_or_reparse(path):
        raise RuntimeError(f"Refusing symlink cli_held_reviews.json at {path}")
    if not path.exists():
        return {}
    if not path.is_file():
        raise RuntimeError(f"cli_held_reviews.json is not a regular file: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"Corrupt or unreadable cli_held_reviews.json ({path}): {exc}"
        ) from exc
    if not isinstance(raw, Mapping):
        raise RuntimeError(f"cli_held_reviews.json root must be a JSON object ({path})")
    cleaned: dict[str, dict[str, Any]] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not key.isdigit() or not isinstance(val, Mapping):
            continue
        head_sha = str(val.get("head_sha") or "").strip()
        cleaned[key] = {
            "pr_number": int(key),
            "head_sha": head_sha,
            "hold_id": str(val.get("hold_id") or "").strip(),
            "created_at_utc": str(val.get("created_at_utc") or "").strip(),
        }
    return cleaned


def _save_cli_held_reviews(work_dir: Path, data: Mapping[str, Mapping[str, Any]]) -> None:
    path = cli_held_reviews_path(work_dir)
    if not data:
        if is_symlink_or_reparse(path):
            raise RuntimeError(f"Refusing to unlink symlink cli_held_reviews.json at {path}")
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return
    atomic_write_json(path, dict(data), mode=0o600)


def _record_cli_held_review(work_dir: Path, pr_number: int, head_sha: str, hold_id: str) -> None:
    lock = FileLock(Path(work_dir) / "queues.lock", blocking=True, timeout_s=10.0)
    with lock:
        data = _load_cli_held_reviews(work_dir)
        data[str(pr_number)] = {
            "pr_number": pr_number,
            "head_sha": head_sha,
            "hold_id": hold_id,
            "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        _save_cli_held_reviews(work_dir, data)


def _clear_cli_held_review(work_dir: Path, pr_number: int) -> None:
    lock = FileLock(Path(work_dir) / "queues.lock", blocking=True, timeout_s=10.0)
    with lock:
        data = _load_cli_held_reviews(work_dir)
        if str(pr_number) in data:
            data.pop(str(pr_number), None)
            _save_cli_held_reviews(work_dir, data)


def _summarize_cli_hold_alert(
    result: PipelineResult,
    secrets: Sequence[str],
) -> tuple[str, str]:
    repro = result.repro_result
    if repro is None or not repro.results:
        return "SECURITY_HOLD", ""
    sec_results = [r for r in repro.results if r.security_sensitive]
    chosen = sec_results or [
        r
        for r in repro.results
        if r.outcome in (
            "REPRODUCED_REGRESSION",
            "REPRODUCED_NEW_API",
            "DIFFERENTIAL_DIVERGENCE",
            "PRE_EXISTING",
        )
    ] or list(repro.results)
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


def _process_pr(
    cfg: BotConfig,
    pr: PullRequestInfo,
    *,
    secrets: Sequence[str],
    allow_security_publish: bool = False,
) -> bool:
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
    allow_dynamic = bool(cfg.audit_worker is not None and cfg.audit_worker.dynamic_enabled)
    try:
        result = run_review_pipeline(
            cfg,
            pr,
            allow_dynamic=allow_dynamic,
            extra_secrets=secrets,
            persist_private_repro=False,
        )
    except Exception as exc:
        _log_stderr(f"Review pipeline error for PR #{pr.number}: {exc}", secrets)
        return False

    if not result.ok or not result.final_markdown.strip():
        _log_stderr(
            f"Review pipeline failed for PR #{pr.number}: {result.error or 'empty review output'}",
            secrets,
        )
        return False

    if result.security_hold and not allow_security_publish:
        effective_secrets = list(secrets)
        for resolver in (resolve_post_review_webhook_url, resolve_webhook_url):
            try:
                url_val = resolver(cfg.webhook)
            except ConfigError:
                url_val = ""
            if url_val and url_val not in effective_secrets:
                effective_secrets.append(url_val)

        hold_id = generate_hold_id(pr_number=pr.number, head_sha=pr.head_sha)
        reasons = collect_security_hold_reasons(result)

        bundle_md_path = persist_private_repro_bundle(
            cfg.repository.work_dir,
            hold_id=hold_id,
            target_repo=cfg.repository.owner_repo,
            source_kind="cli_review_pr",
            pr_number=pr.number,
            head_sha=pr.head_sha,
            base_sha=pr.base_sha,
            title=pr.title,
            url=pr.url,
            audit_markdown=result.final_markdown,
            help_wanted=bool(result.help_wanted),
            degraded=bool(result.degraded),
            security_hold_reasons=reasons,
            repro_summary=result.repro_result,
            publish_metadata={
                "pr_number": pr.number,
                "head_sha": pr.head_sha,
                "base_sha": pr.base_sha,
                "owner_repo": cfg.repository.owner_repo,
                "remove_queue_label": cfg.repository.queue_label in pr.labels,
                "update_labels": True,
            },
            dynamic_result=result.dynamic_result,
            repo_root=cfg.repository.clone_dir,
            extra_secrets=effective_secrets,
        )
        _record_cli_held_review(cfg.repository.work_dir, pr.number, pr.head_sha, hold_id)

        reason_summary = redact_secrets(
            "; ".join(reasons) or result.security_hold_reason or "Security-sensitive reproduced finding",
            effective_secrets,
        )
        _log_info(
            f"[SECURITY HOLD] PR #{pr.number} ({pr.head_sha[:12]}) held from public GitHub: {reason_summary}. "
            f"Saved private bundle to {bundle_md_path}. "
            f"Override via: review-pr {pr.number} --allow-security-publish (or queue-publish-held {hold_id})",
            effective_secrets,
        )
        try:
            override_url = resolve_post_review_webhook_url(cfg.webhook)
        except ConfigError:
            override_url = ""
        outcome_str, repro_summary_str = _summarize_cli_hold_alert(result, effective_secrets)
        notifier = DiscordWebhookNotifier(cfg.webhook, extra_secrets=effective_secrets)
        notifier.notify_security_hold(
            hold_id=hold_id,
            ref_label=f"{cfg.repository.owner_repo}#{pr.number}",
            title=pr.title,
            outcome=outcome_str,
            reason=reason_summary,
            private_repro_path=str(bundle_md_path),
            pr_number=pr.number,
            repro_summary=repro_summary_str,
            webhook_url_override=override_url,
            extra_secrets=effective_secrets,
        )
        return True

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

    if allow_security_publish:
        _clear_cli_held_review(cfg.repository.work_dir, pr.number)

    label_parts = [*(f"+{lbl}" for lbl in add_labels), *(f"-{lbl}" for lbl in remove_labels)]
    status_note = " (degraded fallback)" if result.degraded else ""
    if label_parts:
        _log_info(
            f"PR #{pr.number}: posted review comment and updated labels ({', '.join(label_parts)}){status_note}.",
            secrets,
        )
    else:
        _log_info(f"PR #{pr.number}: posted review comment{status_note}.", secrets)

    _run_standalone_post_review(
        cfg,
        pr,
        posted_review=final_body,
        result=result,
        secrets=secrets,
    )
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
    held_reviews = _load_cli_held_reviews(cfg.repository.work_dir)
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
        held_rec = held_reviews.get(str(pr.number))
        if isinstance(held_rec, dict):
            held_sha = str(held_rec.get("head_sha") or "").strip()
            _log_info(
                f"Skipping PR #{pr.number} (active security hold "
                f"{held_rec.get('hold_id') or ''} from {held_sha[:12] or 'unknown'}; "
                f"explicit --allow-security-publish or queue-publish-held required).",
                secrets,
            )
            continue
        if not _process_pr(cfg, pr, secrets=secrets):
            all_ok = False
    return all_ok


def _cmd_poll_once(
    cfg: BotConfig,
    *,
    secrets: Sequence[str],
    _log_banner: bool = True,
) -> int:
    cfg.repository.work_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cfg.repository.work_dir / "review.lock"
    lock = FileLock(lock_path, blocking=False)
    try:
        lock.acquire()
    except LockBusyError:
        _log_stderr("Another review cycle holds review.lock; skipping poll-once.", secrets)
        return 0

    try:
        if _log_banner:
            _log_info(
                f"Running {format_version_banner('bitcoin-review-bot')}: poll-once on "
                f"{cfg.repository.owner_repo}.",
                secrets,
            )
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
    installed_handlers: list[tuple[int, Any]] = []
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
        f"Starting {format_version_banner('bitcoin-review-bot')}: continuous polling on "
        f"{cfg.repository.owner_repo} every {interval_s:g}s (Ctrl+C to stop).",
        secrets,
    )
    try:
        while not signaled and not stop.is_set():
            _cmd_poll_once(cfg, secrets=secrets, _log_banner=False)
            if _wait_interruptible(stop, interval_s, lambda: signaled):
                break
        _log_info("Polling stopped.", secrets)
        return 0
    finally:
        stop.set()
        for sig, prev in installed_handlers:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass


def _cmd_review_pr(
    cfg: BotConfig,
    pr_number: int,
    *,
    secrets: Sequence[str],
    allow_security_publish: bool = False,
) -> int:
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
        _log_info(
            f"Running {format_version_banner('bitcoin-review-bot')}: review-pr #{pr_number} "
            f"({cfg.repository.owner_repo}).",
            secrets,
        )
        held_reviews = _load_cli_held_reviews(cfg.repository.work_dir)
        held_rec = held_reviews.get(str(pr_number))
        if isinstance(held_rec, dict) and not allow_security_publish:
            hold_id = str(held_rec.get("hold_id") or "").strip()
            _log_stderr(
                f"Refusing to review/publish PR #{pr_number}: active security hold "
                f"{hold_id or '(unknown)'} exists in cli_held_reviews.json. "
                f"Re-run with --allow-security-publish or release via queue-publish-held.",
                secrets,
            )
            return 1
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
        return (
            0
            if _process_pr(
                cfg,
                pr,
                secrets=secrets,
                allow_security_publish=allow_security_publish,
            )
            else 1
        )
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
    _install_sigterm: bool = True,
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

    installed_sigterm: tuple[int, Any] | None = None
    if _install_sigterm and threading.current_thread() is threading.main_thread():
        sigterm = getattr(signal, "SIGTERM", None)
        if sigterm is not None:
            try:
                prev = signal.getsignal(sigterm)

                def _handle_sigterm(_signum: int, _frame: object) -> None:
                    raise _TerminationRequested("SIGTERM received")

                signal.signal(sigterm, _handle_sigterm)
                installed_sigterm = (sigterm, prev)
            except (OSError, ValueError):
                pass

    try:
        if _install_sigterm:
            dry_suffix = " (dry-run)" if dry_run else ""
            _log_info(
                f"Running {format_version_banner('bitcoin-review-bot')}: direct upstream sync -> "
                f"{cfg.direct_sync.target_repo}:{cfg.direct_sync.target_base}{dry_suffix}.",
                secrets,
            )
        all_ok = run_direct_sync_cycle(
            cfg,
            since_sha=since_sha,
            max_prs=max_prs,
            dry_run=dry_run,
            secrets=secrets,
        )
        return 0 if all_ok else 1
    except _TerminationRequested:
        _log_stderr("sync-upstream interrupted by SIGTERM.", secrets)
        return 143
    except ConfigError as exc:
        _log_stderr(f"Configuration error: {exc}", secrets)
        return 2
    except Exception as exc:
        _log_stderr(f"sync-upstream failed: {exc}", secrets)
        return 1
    finally:
        if installed_sigterm is not None:
            sig, prev = installed_sigterm
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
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
    installed_handlers: list[tuple[int, Any]] = []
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
        f"Starting {format_version_banner('bitcoin-review-bot')}: continuous direct upstream sync -> "
        f"{cfg.direct_sync.target_repo}:{cfg.direct_sync.target_base} "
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
                _install_sigterm=False,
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
                signal.signal(sig, prev)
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
    parser.add_argument(
        "--checklist-auditor",
        dest="checklist_auditor",
        default=default,
        metavar="BACKEND",
        help="Override [pipeline].checklist_auditor with a named backend from [backends.<name>] (or '' to disable).",
    )
    parser.add_argument(
        "--challenger",
        dest="challenger",
        default=default,
        metavar="BACKEND",
        help="Override [pipeline].challenger with a named backend from [backends.<name>] (or '' to disable).",
    )
    parser.add_argument(
        "--active-breaker",
        dest="active_breaker",
        default=default,
        metavar="BACKEND",
        help="Override [pipeline].active_breaker with a named backend from [backends.<name>] (or '' to fallback to repro_verifier).",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="bitcoin-review-bot",
        description="Standalone local dual-audit + Judge Bitcoin Core PR review bot.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action=SingleLineVersionAction,
        version_factory=lambda: format_version_banner("bitcoin-review-bot"),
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
    review_pr.add_argument(
        "--allow-security-publish",
        action="store_true",
        help="Override responsible-disclosure security hold and publish publicly if a security-sensitive repro is found.",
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
    sync_up.add_argument(
        "--allow-security-publish",
        action="store_true",
        help="With --rereview-pr, override responsible-disclosure security hold and publish publicly.",
    )
    sync_up.add_argument(
        "--publish-held",
        action="append",
        default=None,
        metavar="HOLD_ID",
        help="Queue a held security review (<HOLD_ID>) for Priority-0 publishing before syncing.",
    )
    sync_up.add_argument(
        "--include-repro",
        action="store_true",
        help="With --publish-held, attach the verified PoC <details> snippet when publishing.",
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
    queue_rr.add_argument(
        "--allow-security-publish",
        action="store_true",
        help="Override responsible-disclosure security hold and publish publicly if a security-sensitive repro is found.",
    )
    queue_rr.add_argument(
        "--head-sha",
        default="",
        metavar="SHA",
        help="Optional 40-char commit SHA to pin the re-review against (aborts if PR head moves).",
    )
    queue_ph = subparsers.add_parser(
        "queue-publish-held",
        help="Enqueue a held security review (<HOLD_ID>) for Priority-0 publishing on the next sync-upstream cycle (zero extra LLM tokens).",
    )
    queue_ph.add_argument(
        "hold_id",
        type=str,
        help="Hold ID from work_dir/private_repros/<HOLD_ID>.md.",
    )
    queue_ph.add_argument(
        "--include-repro",
        action="store_true",
        help="Attach the verified PoC <details> snippet when publishing.",
    )
    queue_dh = subparsers.add_parser(
        "queue-dismiss-held",
        help="Enqueue a held security review (<HOLD_ID>) for Priority-0 dismissal on the next sync-upstream cycle without publishing.",
    )
    queue_dh.add_argument(
        "hold_id",
        type=str,
        help="Hold ID from work_dir/private_repros/<HOLD_ID>.md or direct_sync_state.json.",
    )
    queue_dh.add_argument(
        "--delete-bundle",
        action="store_true",
        help="Also delete private_repros/<HOLD_ID>.json and .md when dismissing.",
    )
    queue_dh.add_argument(
        "--reason",
        default="",
        type=str,
        help="Optional audit trail reason explaining why the hold was dismissed.",
    )
    cancel_rr = subparsers.add_parser(
        "cancel-rereview",
        help="Immediately remove one PR (or --all) from manual_rereview_queue.json under queues.lock.",
    )
    cancel_rr.add_argument(
        "pr_number",
        type=int,
        nargs="?",
        default=None,
        help="Target-repo pull request number to remove from the re-review queue.",
    )
    cancel_rr.add_argument(
        "--all",
        dest="cancel_all",
        action="store_true",
        help="Remove all pending entries from manual_rereview_queue.json.",
    )
    list_held = subparsers.add_parser(
        "list-held",
        help="Read-only inspection of active/historical security holds and pending operator queues (no network or LLM calls).",
    )
    list_held.add_argument(
        "--all",
        dest="include_all",
        action="store_true",
        help="Include published and dismissed holds in addition to active holds.",
    )
    list_held.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Print the holds and queues snapshot as JSON.",
    )
    rebase_pr = subparsers.add_parser(
        "rebase-pr",
        help="Rebase a bot-owned direct-sync PR onto live target_base, strip any stale Draft banner, and optionally queue a fresh re-review.",
    )
    rebase_pr.add_argument(
        "pr_number",
        type=int,
        help="Target-repo pull request number to rebase.",
    )
    rebase_pr.add_argument(
        "--strip-banner-only",
        action="store_true",
        help="Only strip a stale Draft conflict banner from the PR description without force-pushing the branch.",
    )
    rebase_pr.add_argument(
        "--rereview",
        action="store_true",
        help="After pushing the rebased branch, queue a Priority-0 re-review pinned to the new head SHA.",
    )
    rebase_pr.add_argument(
        "--no-dynamic",
        action="store_true",
        help="With --rereview, skip Phase 2/3 dynamic verification.",
    )
    rebase_pr.add_argument(
        "--allow-draft",
        action="store_true",
        help="Allow rebasing a Draft PR (by default Draft PRs are left for Auto-drop).",
    )
    rebase_pr.add_argument(
        "--dry-run",
        action="store_true",
        help="Simulate the rebase and report what would change without pushing or editing GitHub.",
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
    stats_cmd = subparsers.add_parser(
        "stats",
        help="Aggregate offline post-review telemetry from work_dir/post_reviews/*.json (no network or LLM calls).",
    )
    stats_cmd.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Optional override for [repository].work_dir.",
    )
    stats_cmd.add_argument(
        "--days",
        type=int,
        default=14,
        help="Trailing window in days (default: 14; 0 = all retained reports).",
    )
    stats_cmd.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Print aggregated stats as JSON.",
    )
    return parser


def _validate_active_backend_kinds(cfg: BotConfig) -> None:
    role_entries: list[tuple[str, str]] = [
        ("audit_a", cfg.pipeline.audit_a),
        ("audit_b", cfg.pipeline.audit_b),
        ("judge", cfg.pipeline.judge),
    ]
    if cfg.pipeline.checklist_auditor:
        role_entries.append(("checklist_auditor", cfg.pipeline.checklist_auditor))
    if cfg.pipeline.test_auditor:
        role_entries.append(("test_auditor", cfg.pipeline.test_auditor))
    if cfg.pipeline.challenger:
        role_entries.append(("challenger", cfg.pipeline.challenger))
    if cfg.pipeline.post_review_auditor:
        role_entries.append(("post_review_auditor", cfg.pipeline.post_review_auditor))
    if cfg.pipeline.repro_verifier:
        role_entries.append(("repro_verifier", cfg.pipeline.repro_verifier))
    if cfg.pipeline.active_breaker_enabled and cfg.pipeline.active_breaker:
        role_entries.append(("active_breaker", cfg.pipeline.active_breaker))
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
            checklist_auditor=args.checklist_auditor,
            challenger=args.challenger,
            active_breaker=args.active_breaker,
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
                allow_security_publish=bool(args.allow_security_publish),
                head_sha=str(args.head_sha or "").strip(),
            )
        except (ValueError, OSError) as exc:
            _log_stderr(f"Failed to queue re-review: {exc}")
            return 2
        target_label = cfg.direct_sync.target_repo if cfg.direct_sync else cfg.repository.owner_repo
        pin_note = f", head_sha={entry['head_sha'][:12]}" if entry.get("head_sha") else ""
        _log_info(
            f"Queued {target_label}#{entry['pr_number']} for Priority-0 re-review "
            f"(allow_dynamic={entry['allow_dynamic']}, collapse_prior={entry['collapse_prior']}, "
            f"allow_security_publish={entry['allow_security_publish']}{pin_note}, update_labels=False)."
        )
        return 0

    if args.command == "queue-publish-held":
        try:
            entry = enqueue_publish_held(
                cfg.repository.work_dir,
                str(args.hold_id).strip(),
                include_repro=bool(args.include_repro),
            )
        except (ValueError, FileNotFoundError, OSError) as exc:
            _log_stderr(f"Failed to queue held review release: {exc}")
            return 2
        _log_info(
            f"Queued held review {entry['hold_id']} for Priority-0 publishing "
            f"(include_repro={entry['include_repro']})."
        )
        return 0

    if args.command == "queue-dismiss-held":
        try:
            entry = enqueue_dismiss_held(
                cfg.repository.work_dir,
                str(args.hold_id).strip(),
                delete_bundle=bool(args.delete_bundle),
                reason=str(args.reason or "").strip(),
            )
        except (ValueError, FileNotFoundError, OSError, RuntimeError) as exc:
            _log_stderr(f"Failed to queue held review dismissal: {exc}")
            return 2
        reason_note = f", reason={entry['reason']!r}" if entry.get("reason") else ""
        _log_info(
            f"Queued held review {entry['hold_id']} for Priority-0 dismissal "
            f"(delete_bundle={entry['delete_bundle']}{reason_note})."
        )
        return 0

    if args.command == "cancel-rereview":
        cancel_all = bool(args.cancel_all)
        pr_arg = args.pr_number
        if cancel_all and pr_arg is not None:
            _log_stderr("Specify either <pr_number> or --all, not both.")
            return 2
        if not cancel_all and pr_arg is None:
            _log_stderr("Specify a PR number or pass --all.")
            return 2
        try:
            removed_prs, remaining_prs = cancel_manual_rereview(
                cfg.repository.work_dir,
                pr_arg,
                cancel_all=cancel_all,
            )
        except (ValueError, OSError) as exc:
            _log_stderr(f"Failed to cancel queued re-review: {exc}")
            return 2
        if removed_prs:
            removed_str = ", ".join(f"#{n}" for n in removed_prs)
            _log_info(
                f"Removed {removed_str} from manual_rereview_queue.json "
                f"(remaining pending: {len(remaining_prs)})."
            )
        elif cancel_all:
            _log_info("manual_rereview_queue.json is already empty.")
        else:
            _log_info(
                f"PR #{pr_arg} was not pending in manual_rereview_queue.json "
                f"(it may have already started running or finished; remaining pending: {len(remaining_prs)})."
            )
        return 0

    if args.command == "list-held":
        try:
            snapshot = collect_held_and_queues_snapshot(
                cfg.repository.work_dir,
                include_all=bool(args.include_all),
            )
        except (ValueError, OSError, RuntimeError) as exc:
            _log_stderr(f"Failed to inspect held reviews and queues: {exc}")
            return 2
        if args.json_output:
            print(json.dumps(snapshot, indent=2, ensure_ascii=False), file=sys.stdout, flush=True)
        else:
            print(
                format_held_and_queues_report(snapshot, include_all=bool(args.include_all)),
                end="",
                file=sys.stdout,
                flush=True,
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

    if args.command == "stats":
        target_work_dir = args.work_dir if args.work_dir is not None else cfg.repository.work_dir
        try:
            summary = compute_review_stats(target_work_dir, days=int(args.days))
        except (ValueError, OSError) as exc:
            _log_stderr(f"Failed to compute review stats: {exc}")
            return 2
        if args.json_output:
            print(json.dumps(summary, indent=2, ensure_ascii=False), file=sys.stdout, flush=True)
        else:
            print(format_stats_report(summary), end="", file=sys.stdout, flush=True)
        return 0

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
        return _cmd_review_pr(
            cfg,
            args.pr_number,
            secrets=secrets,
            allow_security_publish=bool(args.allow_security_publish),
        )
    if args.command == "rebase-pr":
        strip_only = bool(args.strip_banner_only)
        lock_obj: FileLock | None = None
        if not strip_only:
            lock_obj = FileLock(cfg.repository.work_dir / "review.lock", blocking=False)
            try:
                lock_obj.acquire()
            except LockBusyError:
                _log_stderr(
                    "Another review cycle holds review.lock; wait for it to finish before running rebase-pr.",
                    secrets,
                )
                return 2
        try:
            res = rebase_direct_sync_pr(
                cfg,
                int(args.pr_number),
                strip_banner_only=strip_only,
                queue_rereview=bool(args.rereview),
                allow_dynamic=not bool(args.no_dynamic),
                allow_draft=bool(args.allow_draft),
                dry_run=bool(args.dry_run),
                secrets=secrets,
            )
        except (ConfigError, ValueError, RuntimeError, GitHubClientError, OSError) as exc:
            _log_stderr(f"rebase-pr failed: {exc}", secrets)
            return 2
        finally:
            if lock_obj is not None:
                lock_obj.release()
        if res.get("ok"):
            _log_info(str(res.get("message") or "rebase-pr completed."), secrets)
            return 0
        _log_stderr(str(res.get("message") or "rebase-pr did not complete."), secrets)
        return 1

    if args.command == "sync-upstream":
        if args.publish_held:
            for hold_id_arg in args.publish_held:
                try:
                    enqueue_publish_held(
                        cfg.repository.work_dir,
                        str(hold_id_arg).strip(),
                        include_repro=bool(args.include_repro),
                    )
                except (ValueError, FileNotFoundError, OSError) as exc:
                    _log_stderr(f"Invalid --publish-held value {hold_id_arg!r}: {exc}", secrets)
                    return 2
        if args.rereview_pr:
            for pr_num in args.rereview_pr:
                try:
                    enqueue_manual_rereview(
                        cfg.repository.work_dir,
                        int(pr_num),
                        allow_dynamic=not bool(args.no_dynamic),
                        collapse_prior=not bool(args.no_collapse_prior),
                        allow_security_publish=bool(args.allow_security_publish),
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
