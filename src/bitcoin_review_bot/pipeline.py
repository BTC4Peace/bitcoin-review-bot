"""Dual-audit + Judge review pipeline orchestration with graceful fallback."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from bitcoin_review_bot.backends import ReviewerBackend, StageRequest, StageResult, create_backend
from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import BotConfig
from bitcoin_review_bot.git_ops import (
    build_diff_context,
    ensure_detached_clone,
    format_audit_user_content,
    format_synthesizer_user_content,
)
from bitcoin_review_bot.models import PipelineResult, PreflightResult, PullRequestInfo, TokenUsage
from bitcoin_review_bot.prompt import (
    SYNTHESIZER_PROMPT,
    SYSTEM_PROMPT,
    assemble_review_markdown,
    detect_help_wanted,
    format_combined_stats_table,
    sanitize_markdown,
)


def _log_pipeline(message: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {redact_secrets(message)}", file=sys.stdout, flush=True)


def _format_stage_summary(label: str, res: StageResult) -> str:
    if res.ok:
        return f"{label} OK ({res.model}, {res.elapsed_s:.1f}s)"
    return f"{label} FAILED ({res.backend_name})"


def _resolve_backend(
    name: str,
    cfg: BotConfig,
    overrides: Mapping[str, ReviewerBackend] | None,
) -> ReviewerBackend:
    if overrides and name in overrides:
        return overrides[name]
    if name not in cfg.backends:
        raise ValueError(f"Configured backend {name!r} not found in [backends].")
    return create_backend(name, cfg.backends[name])


def _run_stage_safe(backend: ReviewerBackend, request: StageRequest) -> StageResult:
    try:
        res = backend.run_stage(request)
    except Exception as exc:
        err = redact_secrets(str(exc))
        print(f"[{request.stage_name} ({backend.name})] failed: {err}", file=sys.stderr)
        return StageResult(
            stage_name=request.stage_name,
            backend_name=backend.name,
            model="",
            body="",
            usage=TokenUsage(),
            elapsed_s=0.0,
            rounds_used=0,
            help_wanted=False,
            ok=False,
            error=err,
        )
    if not res.ok:
        err = redact_secrets(res.error or f"{res.stage_name} failed")
        print(f"[{res.stage_name} ({res.backend_name})] failed: {err}", file=sys.stderr)
        return res
    if not res.body.strip():
        return StageResult(
            stage_name=res.stage_name,
            backend_name=res.backend_name,
            model=res.model,
            body="",
            usage=res.usage,
            elapsed_s=res.elapsed_s,
            rounds_used=res.rounds_used,
            help_wanted=False,
            ok=False,
            error=res.error or f"{res.stage_name} produced an empty response.",
        )
    return res


def _check_credits_safe(backend: ReviewerBackend, *, force: bool = False) -> PreflightResult:
    try:
        return backend.check_credits(force=force)
    except Exception as exc:
        err = redact_secrets(str(exc))
        return PreflightResult(
            backend_name=backend.name,
            ok=False,
            summary="preflight error",
            reason=f"{backend.name} preflight exception: {err}",
        )


def run_preflight_checks(
    cfg: BotConfig,
    *,
    backend_overrides: Mapping[str, ReviewerBackend] | None = None,
    force: bool = False,
    include_all_configured: bool = False,
) -> tuple[bool, list[PreflightResult]]:
    """Run zero-token credit/quota checks for active (or all) configured backends."""
    ordered_names: list[str] = []
    for name in (cfg.pipeline.audit_a, cfg.pipeline.audit_b, cfg.pipeline.judge):
        if name not in ordered_names:
            ordered_names.append(name)
    if include_all_configured:
        for name in sorted(cfg.backends.keys()):
            if name not in ordered_names:
                ordered_names.append(name)

    results: list[PreflightResult] = []
    res_map: dict[str, PreflightResult] = {}
    for name in ordered_names:
        backend = _resolve_backend(name, cfg, backend_overrides)
        res = _check_credits_safe(backend, force=force)
        results.append(res)
        res_map[name] = res

    active_names = {cfg.pipeline.audit_a, cfg.pipeline.audit_b, cfg.pipeline.judge}
    if not cfg.pipeline.fallback_on_failure:
        overall_ok = all(res_map[n].ok for n in active_names)
    else:
        overall_ok = res_map[cfg.pipeline.audit_a].ok or res_map[cfg.pipeline.audit_b].ok

    return overall_ok, results


def format_credit_report(
    cfg: BotConfig,
    results: Sequence[PreflightResult],
    overall_ok: bool,
) -> str:
    """Format a human-readable credit/quota report for CLI and StartOS UI output."""
    role_map: dict[str, list[str]] = {}
    for role_label, bname in (
        ("Audit A", cfg.pipeline.audit_a),
        ("Audit B", cfg.pipeline.audit_b),
        ("Judge", cfg.pipeline.judge),
    ):
        role_map.setdefault(bname, []).append(role_label)

    lines: list[str] = [
        f"Overall Status: {'READY' if overall_ok else 'PAUSED (below credit/quota floor or unavailable)'}",
        f"Fallback on failure: {'enabled' if cfg.pipeline.fallback_on_failure else 'disabled (strict)'}",
        "",
    ]
    for res in results:
        bcfg = cfg.backends.get(res.backend_name)
        roles = ", ".join(role_map.get(res.backend_name, ["unused"]))
        model_label = (bcfg.model if bcfg and bcfg.model else "default")
        kind_label = (bcfg.kind if bcfg else "custom")
        status_tag = "OK" if res.ok else "FAIL"
        lines.append(f"[{status_tag}] {res.backend_name} ({kind_label}, model={model_label}) — roles: {roles}")
        if res.summary:
            lines.append(f"  Summary: {res.summary}")
        if res.details:
            for dline in res.details.splitlines():
                lines.append(f"  {dline}")
        if res.reason:
            lines.append(f"  Reason: {res.reason}")
        if res.retry_after_utc:
            lines.append(f"  Resets: {res.retry_after_utc}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run_review_pipeline(
    cfg: BotConfig,
    pr: PullRequestInfo,
    *,
    backend_overrides: Mapping[str, ReviewerBackend] | None = None,
    sync_clone: bool = True,
    system_prompt: str = SYSTEM_PROMPT,
    synthesizer_prompt: str = SYNTHESIZER_PROMPT,
    skip_preflight: bool = False,
) -> PipelineResult:
    """Run Audit A + Audit B -> Judge with round caps, timeouts, and graceful fallback."""
    backend_a = _resolve_backend(cfg.pipeline.audit_a, cfg, backend_overrides)
    backend_b = _resolve_backend(cfg.pipeline.audit_b, cfg, backend_overrides)
    backend_judge = _resolve_backend(cfg.pipeline.judge, cfg, backend_overrides)

    if not skip_preflight:
        preflight_ok, preflight_results = run_preflight_checks(
            cfg,
            backend_overrides=backend_overrides,
            force=False,
        )
        if not preflight_ok:
            reasons = [
                f"{r.backend_name}: {r.reason or r.summary or 'credit/quota check failed'}"
                for r in preflight_results
                if not r.ok
            ]
            msg = "Pre-audit credit/quota check failed: " + "; ".join(reasons)
            _log_pipeline(f"PR #{pr.number}: {msg}")
            return PipelineResult(
                pr_number=pr.number,
                degraded=True,
                ok=False,
                error=msg,
                preflight_failed=True,
            )

    if sync_clone:
        ensure_detached_clone(
            cfg.repository.clone_url,
            cfg.repository.clone_dir,
            pr.base_sha,
            pr.head_sha,
        )

    payload = build_diff_context(
        cfg.repository.clone_dir,
        pr.base_sha,
        pr.head_sha,
        max_diff_bytes=cfg.repository.max_diff_bytes,
        exclude_paths=cfg.repository.diff_exclude_paths,
        pr_body=pr.body,
    )

    if payload.touches_src:
        audit_rounds = cfg.pipeline.max_rounds_src
        synth_rounds = cfg.pipeline.synth_max_rounds_src
    else:
        audit_rounds = cfg.pipeline.max_rounds_other
        synth_rounds = cfg.pipeline.synth_max_rounds_other

    audit_user = format_audit_user_content(payload)
    req_a = StageRequest(
        stage_name="Audit A",
        mode="audit",
        system_prompt=system_prompt,
        user_content=audit_user,
        repo_root=cfg.repository.clone_dir,
        work_dir=cfg.repository.work_dir,
        max_rounds=audit_rounds,
        soft_timeout_s=cfg.pipeline.audit_soft_timeout_s,
        hard_timeout_s=cfg.pipeline.audit_hard_timeout_s,
    )
    req_b = StageRequest(
        stage_name="Audit B",
        mode="audit",
        system_prompt=system_prompt,
        user_content=audit_user,
        repo_root=cfg.repository.clone_dir,
        work_dir=cfg.repository.work_dir,
        max_rounds=audit_rounds,
        soft_timeout_s=cfg.pipeline.audit_soft_timeout_s,
        hard_timeout_s=cfg.pipeline.audit_hard_timeout_s,
    )

    _log_pipeline(
        f"PR #{pr.number}: running Audit A ({cfg.pipeline.audit_a}) + Audit B ({cfg.pipeline.audit_b})..."
    )
    if cfg.pipeline.audit_a != cfg.pipeline.audit_b:
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(_run_stage_safe, backend_a, req_a)
            fut_b = pool.submit(_run_stage_safe, backend_b, req_b)
            audit_a = fut_a.result()
            audit_b = fut_b.result()
    else:
        audit_a = _run_stage_safe(backend_a, req_a)
        audit_b = _run_stage_safe(backend_b, req_b)

    _log_pipeline(
        f"PR #{pr.number}: {_format_stage_summary('Audit A', audit_a)} | "
        f"{_format_stage_summary('Audit B', audit_b)}"
    )

    judge_res: StageResult | None = None
    banner = ""
    degraded = False
    chosen: StageResult
    stages: list[tuple[str, str, TokenUsage, float, int]]

    if audit_a.ok and audit_b.ok:
        synth_user = format_synthesizer_user_content(
            payload,
            audit_a.body,
            audit_b.body,
            max_draft_bytes=cfg.repository.max_draft_bytes,
            audit_a_provider=audit_a.backend_name,
            audit_a_model=audit_a.model,
            audit_b_provider=audit_b.backend_name,
            audit_b_model=audit_b.model,
        )
        req_judge = StageRequest(
            stage_name="Judge",
            mode="synthesize",
            system_prompt=synthesizer_prompt,
            user_content=synth_user,
            repo_root=cfg.repository.clone_dir,
            work_dir=cfg.repository.work_dir,
            max_rounds=synth_rounds,
            soft_timeout_s=cfg.pipeline.judge_soft_timeout_s,
            hard_timeout_s=cfg.pipeline.judge_hard_timeout_s,
        )
        _log_pipeline(f"PR #{pr.number}: running Judge ({cfg.pipeline.judge})...")
        judge_res = _run_stage_safe(backend_judge, req_judge)
        _log_pipeline(f"PR #{pr.number}: {_format_stage_summary('Judge', judge_res)}")

        if judge_res.ok:
            chosen = judge_res
            stages = [
                ("Audit A", audit_a.model, audit_a.usage, audit_a.elapsed_s, audit_a.rounds_used),
                ("Audit B", audit_b.model, audit_b.usage, audit_b.elapsed_s, audit_b.rounds_used),
                ("Judge", judge_res.model, judge_res.usage, judge_res.elapsed_s, judge_res.rounds_used),
            ]
        elif cfg.pipeline.fallback_on_failure:
            if cfg.pipeline.judge == cfg.pipeline.audit_b:
                chosen, chosen_label = audit_a, "Audit A"
            elif cfg.pipeline.judge == cfg.pipeline.audit_a:
                chosen, chosen_label = audit_b, "Audit B"
            else:
                chosen, chosen_label = audit_a, "Audit A"
            stages = [
                (chosen_label, chosen.model, chosen.usage, chosen.elapsed_s, chosen.rounds_used),
            ]
            banner = (
                f"> ⚠️ **Warning** (dual-audit fallback): `{cfg.pipeline.judge}` synthesizer failed; "
                f"showing completed blind audit from `{chosen.backend_name}` (`{chosen.model}`)."
            )
            degraded = True
        else:
            return PipelineResult(
                pr_number=pr.number,
                audit_a=audit_a,
                audit_b=audit_b,
                judge=judge_res,
                degraded=True,
                ok=False,
                error=judge_res.error or "Judge stage failed.",
            )
    elif cfg.pipeline.fallback_on_failure and (audit_a.ok or audit_b.ok):
        if audit_a.ok:
            chosen, chosen_label, failed_name = audit_a, "Audit A", cfg.pipeline.audit_b
        else:
            chosen, chosen_label, failed_name = audit_b, "Audit B", cfg.pipeline.audit_a
        stages = [
            (chosen_label, chosen.model, chosen.usage, chosen.elapsed_s, chosen.rounds_used),
        ]
        banner = (
            f"> ⚠️ **Warning** (dual-audit fallback): `{failed_name}` was unavailable; "
            f"showing single-model audit from `{chosen.backend_name}` (`{chosen.model}`)."
        )
        degraded = True
    else:
        err_parts = []
        if not audit_a.ok:
            err_parts.append(f"Audit A ({cfg.pipeline.audit_a}): {audit_a.error or 'failed'}")
        if not audit_b.ok:
            err_parts.append(f"Audit B ({cfg.pipeline.audit_b}): {audit_b.error or 'failed'}")
        return PipelineResult(
            pr_number=pr.number,
            audit_a=audit_a,
            audit_b=audit_b,
            judge=judge_res,
            degraded=True,
            ok=False,
            error="; ".join(err_parts) or "Review pipeline failed.",
        )

    clean_body = sanitize_markdown(chosen.body, repo_root=cfg.repository.clone_dir).strip()
    help_wanted = detect_help_wanted(clean_body)
    stats_table = format_combined_stats_table(stages)
    final_markdown = assemble_review_markdown(
        clean_body,
        stats_table,
        banner=banner,
        max_chars=cfg.pipeline.max_comment_chars,
        repo_root=cfg.repository.clone_dir,
    )
    return PipelineResult(
        pr_number=pr.number,
        audit_a=audit_a,
        audit_b=audit_b,
        judge=judge_res,
        final_markdown=final_markdown,
        stats_table=stats_table,
        help_wanted=help_wanted,
        banner=banner,
        degraded=degraded,
        ok=True,
    )
