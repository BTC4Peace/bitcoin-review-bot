"""Read-only offline statistics aggregator for persisted post-review JSON reports."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_TRIAGE_LINE_RE = re.compile(
    r"(?im)^[ \t]*(?:(?:#{1,6}|>+|[-*]|\d+[.)])[ \t]+)*(?:(?:#{1,6}|>+)[ \t]*)?"
    r"[*_`]{0,3}Triage[*_`]{0,3}[ \t]*:[ \t]*[*_`]{0,3}[ \t]*[*_`]{0,3}"
    r"(help-wanted|routine)[*_`]{0,3}(?![A-Za-z0-9_-])"
)
_CANONICAL_STAGE_ORDER: tuple[str, ...] = (
    "audit_a",
    "audit_b",
    "checklist_auditor",
    "test_auditor",
    "judge",
    "challenger",
    "challenge_reconcile",
    "repro_writer",
    "active_breaker",
    "repro_reconcile",
    "citation_repair",
)


def _ordered_stage_keys(keys: Mapping[str, Any]) -> list[str]:
    rank = {name: idx for idx, name in enumerate(_CANONICAL_STAGE_ORDER)}
    return sorted(keys.keys(), key=lambda k: (rank.get(str(k), len(_CANONICAL_STAGE_ORDER)), str(k)))


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    return default


def _safe_float(value: Any, default: float | None = None) -> float | None:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        num = float(value)
        if math.isfinite(num):
            return num
    return default


def _parse_report_timestamp(raw_ts: Any, fallback_path: Path) -> datetime:
    if isinstance(raw_ts, str) and raw_ts.strip():
        cleaned = raw_ts.strip()
        try:
            dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    try:
        mtime = fallback_path.stat().st_mtime
        return datetime.fromtimestamp(mtime, tz=timezone.utc)
    except OSError:
        return datetime.now(timezone.utc)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(float(sorted_vals[0]), 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return round(float(sorted_vals[lo]), 3)
    interp = sorted_vals[lo] + (k - lo) * (sorted_vals[hi] - sorted_vals[lo])
    return round(float(interp), 3)


def _latency_summary(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "count": 0,
            "avg": 0.0,
            "p50": 0.0,
            "p95": 0.0,
            "min": 0.0,
            "max": 0.0,
        }
    ordered = sorted(values)
    return {
        "count": len(ordered),
        "avg": round(sum(ordered) / len(ordered), 3),
        "p50": _percentile(ordered, 50.0),
        "p95": _percentile(ordered, 95.0),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
    }


def _infer_legacy_triage(record: Mapping[str, Any]) -> str:
    posted = record.get("posted_review")
    if isinstance(posted, str) and posted.strip():
        matches = _TRIAGE_LINE_RE.findall(posted)
        if matches:
            return matches[-1].strip().lower()
    return "unknown"


def compute_review_stats(
    work_dir: Path,
    *,
    days: int = 14,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate persisted post_reviews/*.json metrics offline over a trailing window.

    When `days == 0`, all retained reports are included without a time cutoff.
    Raises ValueError if `days < 0` (or boolean).
    """
    if isinstance(days, bool) or not isinstance(days, int) or days < 0:
        raise ValueError("days must be >= 0")

    ref_now = now_utc if now_utc is not None else datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    else:
        ref_now = ref_now.astimezone(timezone.utc)

    cutoff = (ref_now - timedelta(days=days)) if days > 0 else None
    post_reviews_dir = Path(work_dir) / "post_reviews"

    reports_count = 0
    structured_reports_count = 0
    legacy_reports_count = 0
    skipped_corrupt_count = 0
    degraded_count = 0
    hygiene_flagged_reports = 0
    total_hygiene_findings = 0
    unique_prs: set[int] = set()

    verdicts: Counter[str] = Counter({"good": 0, "attention": 0, "flaw": 0})
    triage_counts: Counter[str] = Counter({"routine": 0, "help-wanted": 0, "unknown": 0})

    latencies: list[float] = []
    total_prompt = 0
    total_cache_hit = 0
    total_completion = 0
    total_reasoning = 0
    total_tokens = 0
    total_rounds = 0

    post_review_elapsed: list[float] = []
    post_review_tokens_total = 0

    stage_buckets: dict[str, dict[str, Any]] = {}

    dyn_ran_count = 0
    dyn_passed_count = 0
    dyn_failed_count = 0
    dyn_timed_out_count = 0
    dyn_elapsed_vals: list[float] = []
    dyn_ccache_vals: list[float] = []
    dyn_min_mem_vals: list[float] = []
    dyn_max_load_vals: list[float] = []
    dyn_samples_above_85c_total = 0
    dyn_diff_warnings_total = 0
    mut_runs = 0
    mut_killed_unit = 0
    mut_killed_func = 0
    mut_survived = 0
    fuzz_cov_vals: list[float] = []

    repro_ran_count = 0
    repro_findings_total = 0
    repro_verified = 0
    repro_disproved = 0
    repro_pre_existing = 0
    repro_inconclusive = 0
    repro_security_hold = 0
    repro_worker_elapsed_vals: list[float] = []
    repro_outcomes: Counter[str] = Counter()
    breaker_ran_count = 0
    breaker_probes_planned = 0
    breaker_probes_executed = 0
    breaker_hits_count = 0
    breaker_seeds_harvested = 0

    if post_reviews_dir.is_dir():
        for entry in sorted(post_reviews_dir.glob("*.json")):
            if not entry.is_file():
                continue
            try:
                raw_text = entry.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                skipped_corrupt_count += 1
                continue
            if not isinstance(parsed, dict):
                skipped_corrupt_count += 1
                continue

            ts = _parse_report_timestamp(parsed.get("created_at_utc"), entry)
            if cutoff is not None and (ts < cutoff or ts > ref_now):
                continue

            reports_count += 1
            pr_num = parsed.get("pr_number")
            if isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0:
                unique_prs.add(pr_num)

            verdict_raw = str(parsed.get("verdict") or "").strip().lower()
            if verdict_raw in ("good", "attention", "flaw"):
                verdicts[verdict_raw] += 1
            elif verdict_raw:
                verdicts[verdict_raw] += 1

            hygiene = parsed.get("hygiene_findings")
            if isinstance(hygiene, list) and hygiene:
                hygiene_flagged_reports += 1
                total_hygiene_findings += len(hygiene)

            top_elapsed = _safe_float(parsed.get("elapsed_s"))
            if top_elapsed is not None and top_elapsed >= 0.0:
                post_review_elapsed.append(top_elapsed)
            top_usage = parsed.get("usage")
            if isinstance(top_usage, Mapping):
                post_review_tokens_total += _safe_int(top_usage.get("total", 0))

            meta = parsed.get("metadata")
            run_metrics = meta.get("run_metrics") if isinstance(meta, Mapping) else None

            if isinstance(run_metrics, Mapping):
                structured_reports_count += 1
                triage_val = str(run_metrics.get("triage") or "").strip().lower()
                if not triage_val:
                    triage_val = _infer_legacy_triage(parsed)
                triage_counts[triage_val] += 1

                if bool(run_metrics.get("degraded", False)):
                    degraded_count += 1

                pipe_elapsed = _safe_float(run_metrics.get("pipeline_elapsed_s"))
                if pipe_elapsed is not None and pipe_elapsed >= 0.0:
                    latencies.append(pipe_elapsed)

                total_prompt += _safe_int(run_metrics.get("total_prompt", 0))
                total_cache_hit += _safe_int(run_metrics.get("total_cache_hit", 0))
                total_completion += _safe_int(run_metrics.get("total_completion", 0))
                total_reasoning += _safe_int(run_metrics.get("total_reasoning", 0))
                total_tokens += _safe_int(run_metrics.get("total_tokens", 0))
                total_rounds += _safe_int(run_metrics.get("total_rounds", 0))

                stages_map = run_metrics.get("stages")
                if isinstance(stages_map, Mapping):
                    for stage_key, stage_data in stages_map.items():
                        if not isinstance(stage_data, Mapping):
                            continue
                        skey = str(stage_key)
                        bucket = stage_buckets.setdefault(
                            skey,
                            {
                                "runs": 0,
                                "ok_count": 0,
                                "rounds_total": 0,
                                "elapsed_vals": [],
                                "prompt": 0,
                                "cache_hit": 0,
                                "completion": 0,
                                "reasoning": 0,
                                "total": 0,
                            },
                        )
                        bucket["runs"] += 1
                        if bool(stage_data.get("ok", True)):
                            bucket["ok_count"] += 1
                        bucket["rounds_total"] += _safe_int(stage_data.get("rounds", 0))
                        s_el = _safe_float(stage_data.get("elapsed_s"))
                        if s_el is not None and s_el >= 0.0:
                            bucket["elapsed_vals"].append(s_el)
                        bucket["prompt"] += _safe_int(stage_data.get("prompt", 0))
                        bucket["cache_hit"] += _safe_int(stage_data.get("cache_hit", 0))
                        bucket["completion"] += _safe_int(stage_data.get("completion", 0))
                        bucket["reasoning"] += _safe_int(stage_data.get("reasoning", 0))
                        bucket["total"] += _safe_int(stage_data.get("total", 0))

                dyn = run_metrics.get("dynamic")
                if isinstance(dyn, Mapping) and bool(dyn.get("ran", False)):
                    dyn_ran_count += 1
                    all_ok = bool(dyn.get("all_passed", False))
                    is_to = bool(dyn.get("timed_out", False))
                    if is_to:
                        dyn_timed_out_count += 1
                    if all_ok and not is_to:
                        dyn_passed_count += 1
                    else:
                        dyn_failed_count += 1
                    d_el = _safe_float(dyn.get("elapsed_s"))
                    if d_el is not None and d_el >= 0.0:
                        dyn_elapsed_vals.append(d_el)
                    cc = _safe_float(dyn.get("ccache_hit_pct"))
                    if cc is not None:
                        dyn_ccache_vals.append(cc)
                    mm = _safe_float(dyn.get("min_mem_avail_mb"))
                    if mm is not None:
                        dyn_min_mem_vals.append(mm)
                    ml = _safe_float(dyn.get("max_load_1m"))
                    if ml is not None:
                        dyn_max_load_vals.append(ml)
                    s85 = dyn.get("samples_above_85c")
                    if s85 is not None:
                        dyn_samples_above_85c_total += _safe_int(s85, 0)
                    dyn_diff_warnings_total += _safe_int(dyn.get("diff_warnings_count", 0))

                    mku = dyn.get("mutation_killed_unit")
                    mkf = dyn.get("mutation_killed_func")
                    msv = dyn.get("mutation_survived")
                    if mku is not None or mkf is not None or msv is not None:
                        mut_runs += 1
                        mut_killed_unit += _safe_int(mku, 0)
                        mut_killed_func += _safe_int(mkf, 0)
                        mut_survived += _safe_int(msv, _safe_int(dyn.get("survivors_count", 0)))

                    fcov = _safe_float(dyn.get("fuzz_cov_pct"))
                    if fcov is not None:
                        fuzz_cov_vals.append(fcov)

                repro = run_metrics.get("repro")
                if isinstance(repro, Mapping):
                    if bool(repro.get("ran", False)):
                        repro_ran_count += 1
                        repro_findings_total += _safe_int(repro.get("total", 0))
                        repro_verified += _safe_int(repro.get("verified_count", 0))
                        repro_disproved += _safe_int(repro.get("disproved_count", 0))
                        repro_pre_existing += _safe_int(repro.get("pre_existing_count", 0))
                        repro_inconclusive += _safe_int(repro.get("inconclusive_count", 0))
                        if bool(repro.get("security_hold", False)):
                            repro_security_hold += 1
                        rw_el = _safe_float(repro.get("total_worker_elapsed_s"))
                        if rw_el is not None and rw_el >= 0.0:
                            repro_worker_elapsed_vals.append(rw_el)
                        raw_outcomes = repro.get("outcomes")
                        if isinstance(raw_outcomes, Mapping):
                            for ok_key, ok_cnt in raw_outcomes.items():
                                repro_outcomes[str(ok_key)] += _safe_int(ok_cnt, 0)
                    if bool(repro.get("breaker_ran", False)):
                        breaker_ran_count += 1
                        breaker_probes_planned += _safe_int(repro.get("breaker_probes_planned", 0))
                        breaker_probes_executed += _safe_int(repro.get("breaker_probes_executed", 0))
                        breaker_hits_count += _safe_int(repro.get("breaker_hits_count", 0))
                        breaker_seeds_harvested += _safe_int(repro.get("breaker_seeds_harvested", 0))
            else:
                legacy_reports_count += 1
                triage_val = _infer_legacy_triage(parsed)
                triage_counts[triage_val] += 1
                if top_elapsed is not None and top_elapsed >= 0.0:
                    latencies.append(top_elapsed)
                if isinstance(top_usage, Mapping):
                    total_prompt += _safe_int(top_usage.get("prompt", 0))
                    total_cache_hit += _safe_int(top_usage.get("cache_hit", 0))
                    total_completion += _safe_int(top_usage.get("completion", 0))
                    total_reasoning += _safe_int(top_usage.get("reasoning", 0))
                    total_tokens += _safe_int(top_usage.get("total", 0))
                total_rounds += _safe_int(parsed.get("rounds_used", 0))

    stages_summary: dict[str, dict[str, Any]] = {}
    for skey in _ordered_stage_keys(stage_buckets):
        b = stage_buckets[skey]
        runs = b["runs"]
        el_sorted = sorted(b["elapsed_vals"])
        prompt_sum = b["prompt"]
        cache_sum = b["cache_hit"]
        stages_summary[skey] = {
            "runs": runs,
            "ok_count": b["ok_count"],
            "avg_rounds": round(b["rounds_total"] / runs, 2) if runs else 0.0,
            "avg_elapsed_s": round(sum(el_sorted) / len(el_sorted), 3) if el_sorted else 0.0,
            "p50_elapsed_s": _percentile(el_sorted, 50.0),
            "p95_elapsed_s": _percentile(el_sorted, 95.0),
            "total_tokens": b["total"],
            "avg_tokens": round(b["total"] / runs, 1) if runs else 0.0,
            "prompt_tokens": prompt_sum,
            "cache_hit_tokens": cache_sum,
            "cache_hit_pct": round((cache_sum / prompt_sum) * 100.0, 1) if prompt_sum > 0 else 0.0,
        }

    mut_total = mut_killed_unit + mut_killed_func + mut_survived
    mut_kill_rate = (
        round(((mut_killed_unit + mut_killed_func) / mut_total) * 100.0, 1)
        if mut_total > 0
        else None
    )

    return {
        "work_dir": str(work_dir),
        "days": days,
        "window_start_utc": cutoff.strftime("%Y-%m-%dT%H:%M:%SZ") if cutoff else None,
        "window_end_utc": ref_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reports_count": reports_count,
        "structured_reports_count": structured_reports_count,
        "legacy_reports_count": legacy_reports_count,
        "skipped_corrupt_count": skipped_corrupt_count,
        "unique_prs_count": len(unique_prs),
        "degraded_count": degraded_count,
        "hygiene_flagged_reports": hygiene_flagged_reports,
        "total_hygiene_findings": total_hygiene_findings,
        "verdicts": dict(verdicts),
        "triage": dict(triage_counts),
        "latency_s": _latency_summary(latencies),
        "tokens": {
            "total": total_tokens,
            "prompt": total_prompt,
            "cache_hit": total_cache_hit,
            "completion": total_completion,
            "reasoning": total_reasoning,
            "avg_per_report": round(total_tokens / reports_count, 1) if reports_count else 0.0,
            "cache_hit_pct": round((total_cache_hit / total_prompt) * 100.0, 1)
            if total_prompt > 0
            else 0.0,
            "total_rounds": total_rounds,
            "avg_rounds_per_report": round(total_rounds / reports_count, 2) if reports_count else 0.0,
        },
        "post_review_auditor": {
            "total_tokens": post_review_tokens_total,
            "latency_s": _latency_summary(post_review_elapsed),
        },
        "stages": stages_summary,
        "dynamic": {
            "ran_count": dyn_ran_count,
            "passed_count": dyn_passed_count,
            "failed_count": dyn_failed_count,
            "timed_out_count": dyn_timed_out_count,
            "pass_rate_pct": round((dyn_passed_count / dyn_ran_count) * 100.0, 1)
            if dyn_ran_count > 0
            else None,
            "avg_elapsed_s": round(sum(dyn_elapsed_vals) / len(dyn_elapsed_vals), 3)
            if dyn_elapsed_vals
            else 0.0,
            "avg_ccache_hit_pct": round(sum(dyn_ccache_vals) / len(dyn_ccache_vals), 1)
            if dyn_ccache_vals
            else None,
            "min_mem_avail_mb": round(min(dyn_min_mem_vals), 1) if dyn_min_mem_vals else None,
            "max_load_1m": round(max(dyn_max_load_vals), 2) if dyn_max_load_vals else None,
            "samples_above_85c_total": dyn_samples_above_85c_total,
            "diff_warnings_total": dyn_diff_warnings_total,
            "mutation_runs": mut_runs,
            "mutation_killed_unit": mut_killed_unit,
            "mutation_killed_func": mut_killed_func,
            "mutation_survived": mut_survived,
            "mutation_kill_rate_pct": mut_kill_rate,
            "fuzz_coverage_runs": len(fuzz_cov_vals),
            "avg_fuzz_cov_pct": round(sum(fuzz_cov_vals) / len(fuzz_cov_vals), 1)
            if fuzz_cov_vals
            else None,
        },
        "repro": {
            "ran_count": repro_ran_count,
            "findings_total": repro_findings_total,
            "verified_count": repro_verified,
            "disproved_count": repro_disproved,
            "pre_existing_count": repro_pre_existing,
            "inconclusive_count": repro_inconclusive,
            "security_hold_count": repro_security_hold,
            "avg_worker_elapsed_s": round(
                sum(repro_worker_elapsed_vals) / len(repro_worker_elapsed_vals), 3
            )
            if repro_worker_elapsed_vals
            else 0.0,
            "outcomes": dict(repro_outcomes),
            "breaker_ran_count": breaker_ran_count,
            "breaker_probes_planned": breaker_probes_planned,
            "breaker_probes_executed": breaker_probes_executed,
            "breaker_hits_count": breaker_hits_count,
            "breaker_seeds_harvested": breaker_seeds_harvested,
        },
    }


def format_stats_report(summary: Mapping[str, Any]) -> str:
    """Render a deterministic human-readable terminal report from compute_review_stats()."""
    days = summary.get("days", 14)
    window_label = f"last {days} day(s)" if days else "all retained reports"
    reports_count = _safe_int(summary.get("reports_count", 0))
    structured_count = _safe_int(summary.get("structured_reports_count", 0))
    legacy_count = _safe_int(summary.get("legacy_reports_count", 0))
    corrupt_count = _safe_int(summary.get("skipped_corrupt_count", 0))
    unique_prs = _safe_int(summary.get("unique_prs_count", 0))
    degraded_count = _safe_int(summary.get("degraded_count", 0))
    hygiene_flagged = _safe_int(summary.get("hygiene_flagged_reports", 0))
    hygiene_total = _safe_int(summary.get("total_hygiene_findings", 0))

    lines: list[str] = [
        f"Bitcoin Review Bot Stats ({window_label})",
        f"Work dir: {summary.get('work_dir', '')}",
        (
            f"Window: {summary.get('window_start_utc') or 'unbounded'} -> "
            f"{summary.get('window_end_utc', '')}"
        ),
        (
            f"Reports: {reports_count} total "
            f"(structured={structured_count}, legacy={legacy_count}, "
            f"corrupt_skipped={corrupt_count}) | Unique PRs: {unique_prs} | "
            f"Degraded: {degraded_count}"
        ),
    ]

    if reports_count == 0:
        lines.append("")
        lines.append("No post-review reports found in the selected window.")
        return "\n".join(lines) + "\n"

    verdicts = summary.get("verdicts") or {}
    triage = summary.get("triage") or {}
    lines.extend(
        [
            "",
            "Quality & Triage:",
            (
                f"  Verdicts: GOOD={_safe_int(verdicts.get('good', 0))} | "
                f"ATTENTION={_safe_int(verdicts.get('attention', 0))} | "
                f"FLAW={_safe_int(verdicts.get('flaw', 0))}"
            ),
            (
                f"  Triage: routine={_safe_int(triage.get('routine', 0))} | "
                f"help-wanted={_safe_int(triage.get('help-wanted', 0))} | "
                f"unknown={_safe_int(triage.get('unknown', 0))}"
            ),
            f"  Hygiene: {hygiene_flagged} flagged report(s) ({hygiene_total} finding(s))",
        ]
    )

    lat = summary.get("latency_s") or {}
    tok = summary.get("tokens") or {}
    lines.extend(
        [
            "",
            "Latency & Tokens:",
            (
                f"  Elapsed (s): avg={_safe_float(lat.get('avg'), 0.0):.1f}s | "
                f"p50={_safe_float(lat.get('p50'), 0.0):.1f}s | "
                f"p95={_safe_float(lat.get('p95'), 0.0):.1f}s | "
                f"max={_safe_float(lat.get('max'), 0.0):.1f}s"
            ),
            (
                f"  Tokens: total={_safe_int(tok.get('total', 0)):,} "
                f"(avg={_safe_float(tok.get('avg_per_report'), 0.0):,.1f}/report) | "
                f"prompt={_safe_int(tok.get('prompt', 0)):,} "
                f"(cache_hit={_safe_int(tok.get('cache_hit', 0)):,}, "
                f"{_safe_float(tok.get('cache_hit_pct'), 0.0):.1f}%) | "
                f"completion={_safe_int(tok.get('completion', 0)):,} | "
                f"reasoning={_safe_int(tok.get('reasoning', 0)):,}"
            ),
            (
                f"  Rounds: total={_safe_int(tok.get('total_rounds', 0)):,} "
                f"(avg={_safe_float(tok.get('avg_rounds_per_report'), 0.0):.2f}/report)"
            ),
        ]
    )

    stages = summary.get("stages") or {}
    if isinstance(stages, Mapping) and stages:
        ordered_keys = _ordered_stage_keys(stages)
        stage_col_w = max(16, *(len(str(k)) for k in ordered_keys))
        lines.extend(["", "Per-Stage Breakdown:"])
        lines.append(
            f"  {'Stage':<{stage_col_w}} {'Runs':>4} {'OK':>4} {'Rounds':>6} {'Avg(s)':>7} "
            f"{'P95(s)':>7} {'AvgTok':>10} {'Cache%':>7}"
        )
        for sname in ordered_keys:
            sdata = stages[sname]
            if not isinstance(sdata, Mapping):
                continue
            lines.append(
                f"  {sname:<{stage_col_w}} "
                f"{_safe_int(sdata.get('runs', 0)):>4} "
                f"{_safe_int(sdata.get('ok_count', 0)):>4} "
                f"{_safe_float(sdata.get('avg_rounds'), 0.0):>6.1f} "
                f"{_safe_float(sdata.get('avg_elapsed_s'), 0.0):>7.1f} "
                f"{_safe_float(sdata.get('p95_elapsed_s'), 0.0):>7.1f} "
                f"{_safe_float(sdata.get('avg_tokens'), 0.0):>10,.0f} "
                f"{_safe_float(sdata.get('cache_hit_pct'), 0.0):>6.1f}%"
            )

    dyn = summary.get("dynamic") or {}
    if _safe_int(dyn.get("ran_count", 0)) > 0:
        pass_rate = dyn.get("pass_rate_pct")
        pass_str = f"{pass_rate:.1f}%" if isinstance(pass_rate, (int, float)) else "n/a"
        cc_str = (
            f"{dyn['avg_ccache_hit_pct']:.1f}%"
            if isinstance(dyn.get("avg_ccache_hit_pct"), (int, float))
            else "n/a"
        )
        mem_str = (
            f"{dyn['min_mem_avail_mb']:.1f}MB"
            if isinstance(dyn.get("min_mem_avail_mb"), (int, float))
            else "n/a"
        )
        load_str = (
            f"{dyn['max_load_1m']:.2f}"
            if isinstance(dyn.get("max_load_1m"), (int, float))
            else "n/a"
        )
        lines.extend(
            [
                "",
                "Dynamic & Worker Health:",
                (
                    f"  Runs: {dyn['ran_count']} | passed={dyn['passed_count']} ({pass_str}) | "
                    f"failed={dyn['failed_count']} | timed_out={dyn['timed_out_count']} | "
                    f"avg_elapsed={_safe_float(dyn.get('avg_elapsed_s'), 0.0):.1f}s"
                ),
                (
                    f"  Host/Build: avg_ccache_hit={cc_str} | min_mem_avail={mem_str} | "
                    f"max_load_1m={load_str} | samples>85C={_safe_int(dyn.get('samples_above_85c_total', 0))} | "
                    f"diff_warnings={_safe_int(dyn.get('diff_warnings_total', 0))}"
                ),
            ]
        )
        if _safe_int(dyn.get("mutation_runs", 0)) > 0:
            mrate = dyn.get("mutation_kill_rate_pct")
            mrate_str = f"{mrate:.1f}%" if isinstance(mrate, (int, float)) else "n/a"
            lines.append(
                f"  Mutation: runs={dyn['mutation_runs']} | kill_rate={mrate_str} | "
                f"unit={dyn['mutation_killed_unit']} | func={dyn['mutation_killed_func']} | "
                f"survived={dyn['mutation_survived']}"
            )
        if _safe_int(dyn.get("fuzz_coverage_runs", 0)) > 0:
            fcov = dyn.get("avg_fuzz_cov_pct")
            fcov_str = f"{fcov:.1f}%" if isinstance(fcov, (int, float)) else "n/a"
            lines.append(
                f"  Fuzz Coverage: runs={dyn['fuzz_coverage_runs']} | avg_diff_cov={fcov_str}"
            )

    repro = summary.get("repro") or {}
    if _safe_int(repro.get("ran_count", 0)) > 0 or _safe_int(repro.get("breaker_ran_count", 0)) > 0:
        lines.extend(["", "Repro Verification:"])
        if _safe_int(repro.get("ran_count", 0)) > 0:
            lines.append(
                f"  Runs: {repro['ran_count']} | findings={repro['findings_total']} | "
                f"verified={repro['verified_count']} | disproved={repro['disproved_count']} | "
                f"pre_existing={repro['pre_existing_count']} | "
                f"inconclusive={repro['inconclusive_count']} | "
                f"security_holds={repro['security_hold_count']} | "
                f"avg_worker_elapsed={_safe_float(repro.get('avg_worker_elapsed_s'), 0.0):.1f}s"
            )
        if _safe_int(repro.get("breaker_ran_count", 0)) > 0:
            lines.append(
                f"  Active Breaker: runs={_safe_int(repro.get('breaker_ran_count', 0))} | "
                f"planned={_safe_int(repro.get('breaker_probes_planned', 0))} | "
                f"executed={_safe_int(repro.get('breaker_probes_executed', 0))} | "
                f"hits={_safe_int(repro.get('breaker_hits_count', 0))} | "
                f"seeds_harvested={_safe_int(repro.get('breaker_seeds_harvested', 0))}"
            )

    return "\n".join(lines) + "\n"


__all__ = ["compute_review_stats", "format_stats_report"]
