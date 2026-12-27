"""Proactive Phase 3b Active Breaker: adversarial probe planning, differential execution & seed harvesting."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from typing import Any

from bitcoin_review_bot.backends.base import ReviewerBackend, StageRequest, StageResult, redact_secrets
from bitcoin_review_bot.config import BotConfig
from bitcoin_review_bot.fs_utils import truncate_utf8
from bitcoin_review_bot.git_ops import escape_tags, format_audit_user_content
from bitcoin_review_bot.models import (
    DiffPayload,
    DynamicVerificationResult,
    PullRequestInfo,
    ReproFindingResult,
    ReproVerificationSummary,
    TokenUsage,
    WorkerReproResult,
)
from bitcoin_review_bot.prompt import ACTIVE_BREAKER_SYSTEM_PROMPT, REPRO_FIX_PROMPT
from bitcoin_review_bot.repro_verify import (
    _candidate_fingerprint,
    _combine_security_reason,
    _extract_json_candidates,
    _is_duplicate_candidate,
    _run_repro_stage_safe,
    _summarize_base_result,
    _summarize_head_result,
    _validate_repro_spec_dict,
    parse_repro_writer_json,
)

_CPP_EXTENSIONS: tuple[str, ...] = (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh")
_HIGH_RISK_PREFIXES: tuple[str, ...] = (
    "src/consensus/",
    "src/script/",
    "src/validation",
    "src/txmempool",
    "src/cluster_linearize",
    "src/txgraph",
    "src/policy/",
    "src/net",
    "src/wallet/",
    "src/kernel/",
    "src/ipc/",
    "src/crypto/",
    "src/coins",
    "src/node/",
    "src/primitives/",
    "src/addrman",
    "src/secp256k1/",
    "src/psbt",
    "src/pow",
    "src/serialize.h",
    "src/streams.h",
)
_PURE_FUZZ_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/fuzz/[^/]+\.cpp$")
_PURE_UNIT_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/[^/]+_tests\.cpp$")
_BOOST_TARGET_PATH_RE = re.compile(
    r"^src/(?:[A-Za-z0-9_.-]+/)*test/[A-Za-z0-9_.-]+_tests\.cpp$"
)
_SAFETY_ASSUMPTIONS_HEADING_RE = re.compile(
    r"^[ \t]*#{1,6}[ \t]+[^\n]*safety\s+assumptions[^\n]*$",
    re.IGNORECASE | re.MULTILINE,
)
_MD_ANY_HEADING_RE = re.compile(r"^[ \t]*#{1,6}[ \t]+", re.MULTILINE)

VALID_PROBE_KINDS: frozenset[str] = frozenset(
    {"assumption_falsify", "fuzz_gap", "differential", "boundary_exhaustive"}
)
ACTIONABLE_BREAKER_OUTCOMES: frozenset[str] = frozenset(
    {
        "REPRODUCED_REGRESSION",
        "REPRODUCED_NEW_API",
        "DIFFERENTIAL_DIVERGENCE",
        "PRE_EXISTING",
    }
)
VERIFIED_REPRO_OUTCOMES: frozenset[str] = frozenset(
    {
        "REPRODUCED_REGRESSION",
        "REPRODUCED_NEW_API",
        "DIFFERENTIAL_DIVERGENCE",
    }
)
_MAX_STAGE_EXCERPT_BYTES = 12_000
_MAX_PROBE_TITLE_CHARS = 200


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_production_cpp_path(path: str) -> bool:
    """Return True iff path is a production src/ C/C++ source/header path (excluding tests/fuzz/bench)."""
    norm = _normalize_rel_path(path)
    if not norm:
        return False
    lowered = norm.lower()
    if not lowered.startswith("src/"):
        return False
    if not lowered.endswith(_CPP_EXTENSIONS):
        return False
    if _PURE_FUZZ_CPP_RE.fullmatch(norm) or _PURE_UNIT_CPP_RE.fullmatch(norm):
        return False
    wrapped = f"/{lowered}"
    if any(seg in wrapped for seg in ("/test/", "/tests/", "/fuzz/", "/bench/")):
        return False
    if lowered.endswith(("_test.cpp", "_tests.cpp", "_test.h", "_tests.h")):
        return False
    return True


def is_high_risk_cpp_path(path: str) -> bool:
    """Return True iff path is a production security-critical Bitcoin Core subsystem C/C++ path."""
    norm = _normalize_rel_path(path)
    if not is_production_cpp_path(norm):
        return False
    return norm.lower().startswith(_HIGH_RISK_PREFIXES)


def is_active_breaker_eligible(
    changed_files: Sequence[str],
    dyn_res: DynamicVerificationResult | None = None,
) -> bool:
    """Return True iff PR touches >=1 production src/ C++ file and is not pure-IWYU/comment-only/broken build."""
    if not any(is_production_cpp_path(p) for p in changed_files):
        return False
    if dyn_res is not None:
        if dyn_res.iwyu_fast_path or dyn_res.comment_only_fast_path:
            return False
        if dyn_res.ran and not dyn_res.build_ok:
            return False
        dyn_text = f"{dyn_res.markdown}\n{dyn_res.summary_line}".lower()
        if (
            "pure comment-only c++ diff" in dyn_text
            or "pure iwyu/comment-only c++ diff" in dyn_text
        ):
            return False
    return True


def resolve_active_breaker_max_probes(
    cfg: BotConfig,
    changed_files: Sequence[str],
) -> int:
    """Return high-risk probe cap (default 3) if any changed file is high-risk, else normal cap (default 2)."""
    if any(is_high_risk_cpp_path(p) for p in changed_files):
        return int(cfg.pipeline.active_breaker_high_risk_max_probes)
    return int(cfg.pipeline.active_breaker_max_probes)


def _validate_boost_target_path(raw_target: str) -> str:
    if "\x00" in raw_target:
        raise ValueError("Active Breaker boost_unit 'target_file' must not contain NUL bytes.")
    target_str = raw_target.strip()
    if target_str.startswith(("/", "\\")) or ":" in target_str or "\\" in target_str:
        raise ValueError(
            f"Active Breaker boost_unit 'target_file' must be a relative POSIX path: {raw_target!r}"
        )
    while target_str.startswith("./"):
        target_str = target_str[2:]
    if ".." in target_str.split("/") or not _BOOST_TARGET_PATH_RE.fullmatch(target_str):
        raise ValueError(
            f"Active Breaker boost_unit 'target_file' must match src/**/test/*_tests.cpp: {raw_target!r}"
        )
    return target_str


def _validate_breaker_spec_safety(validated: dict[str, Any]) -> None:
    """Apply Active Breaker NUL-byte, include traversal, and boost target-path checks."""
    for str_field in ("security_reason", "expected_failure_pattern", "target_file", "test_suite"):
        val = validated.get(str_field, "")
        if isinstance(val, str) and "\x00" in val:
            raise ValueError(f"Active Breaker probe {str_field!r} must not contain NUL bytes.")
    for inc in validated.get("includes", ()):
        if "\x00" in inc or ".." in inc:
            raise ValueError(f"Active Breaker probe include is unsafe: {inc!r}")
    if validated["mode"] == "boost_unit":
        validated["target_file"] = _validate_boost_target_path(validated["target_file"])


def _validate_active_breaker_probe(
    entry: Mapping[str, Any],
    *,
    differential_supported: bool | None = True,
) -> dict[str, Any] | None:
    """Validate a single Active Breaker probe entry. Returns None if action == 'skip'."""
    if not isinstance(entry, Mapping):
        raise ValueError("Every entry in Active Breaker 'probes' must be a JSON object.")

    raw_action = entry.get("action", "run")
    if not isinstance(raw_action, str) or raw_action not in ("run", "skip"):
        raise ValueError("Active Breaker probe 'action' must be 'run' or 'skip'.")
    if raw_action == "skip":
        return None

    raw_title = entry.get("title")
    if not isinstance(raw_title, str) or not raw_title.strip():
        raise ValueError("Active Breaker probe 'title' must be a non-empty string.")
    if "\x00" in raw_title:
        raise ValueError("Active Breaker probe 'title' must not contain NUL bytes.")
    title = " ".join(raw_title.split())
    if len(title) > _MAX_PROBE_TITLE_CHARS:
        title = title[: _MAX_PROBE_TITLE_CHARS - 3].rstrip() + "..."

    raw_kind = entry.get("probe_kind")
    if not isinstance(raw_kind, str) or raw_kind.strip() not in VALID_PROBE_KINDS:
        raise ValueError(
            "Active Breaker probe 'probe_kind' must be one of "
            f"{sorted(VALID_PROBE_KINDS)} (got {raw_kind!r})."
        )
    probe_kind = raw_kind.strip()

    raw_diff = entry.get("differential", False)
    if not isinstance(raw_diff, bool):
        raise ValueError("Active Breaker probe 'differential' must be a boolean.")

    spec_in: dict[str, Any] = dict(entry)
    spec_in["action"] = "run"
    validated = _validate_repro_spec_dict(spec_in)
    _validate_breaker_spec_safety(validated)

    if raw_diff and validated["mode"] == "fuzz_input":
        raise ValueError(
            "Active Breaker probe cannot set differential=True for mode 'fuzz_input'."
        )

    eff_diff = False if (raw_diff and differential_supported is False) else raw_diff
    validated["title"] = title
    validated["probe_kind"] = probe_kind
    validated["differential"] = eff_diff
    return validated


def parse_active_breaker_json(
    raw_body: str,
    *,
    max_probes: int = 2,
    differential_supported: bool | None = True,
) -> list[dict[str, Any]]:
    """Extract and validate an Active Breaker JSON payload (`{"probes": [...]}`)."""
    candidates = _extract_json_candidates(raw_body)
    if not candidates:
        raise ValueError("No valid JSON object found in Active Breaker output.")

    cap = max(0, int(max_probes))
    last_err: Exception | None = None
    found_probes_key = False

    for cand in candidates:
        if "probes" not in cand:
            continue
        found_probes_key = True
        raw_probes = cand.get("probes")
        if not isinstance(raw_probes, list):
            last_err = ValueError("Active Breaker JSON 'probes' must be a list.")
            continue
        try:
            validated_probes: list[dict[str, Any]] = []
            for entry in raw_probes:
                if len(validated_probes) >= cap:
                    break
                if not isinstance(entry, Mapping):
                    raise ValueError("Every entry in Active Breaker 'probes' must be a JSON object.")
                probe = _validate_active_breaker_probe(
                    entry,
                    differential_supported=differential_supported,
                )
                if probe is not None:
                    validated_probes.append(probe)
            return validated_probes
        except ValueError as exc:
            last_err = exc

    if not found_probes_key:
        raise ValueError("Active Breaker JSON object is missing required 'probes' list.")
    raise ValueError(str(last_err or "Malformed Active Breaker JSON specification."))


def _extract_prioritized_audit_excerpt(body: str, *, max_bytes: int = _MAX_STAGE_EXCERPT_BYTES) -> str:
    """Truncate a Phase 1/Challenger body to max_bytes while preserving Safety Assumptions & Near-Misses."""
    cleaned = (body or "").strip()
    if not cleaned or max_bytes <= 0:
        return ""
    if len(cleaned.encode("utf-8", errors="replace")) <= max_bytes:
        return cleaned

    m_safety = _SAFETY_ASSUMPTIONS_HEADING_RE.search(cleaned)
    if m_safety is None:
        return truncate_utf8(cleaned, max_bytes)

    safety_start = m_safety.start()
    next_heading = _MD_ANY_HEADING_RE.search(cleaned, m_safety.end())
    safety_end = next_heading.start() if next_heading is not None else len(cleaned)
    safety_block = cleaned[safety_start:safety_end].strip()

    safety_budget = max(1024, (max_bytes * 2) // 3)
    bounded_safety = truncate_utf8(safety_block, min(safety_budget, max_bytes))
    safety_bytes = len(bounded_safety.encode("utf-8", errors="replace"))
    sep = "\n\n...\n\n"
    head_budget = max_bytes - safety_bytes - len(sep.encode("utf-8"))
    if head_budget <= 256 or safety_start <= 0:
        return truncate_utf8(bounded_safety, max_bytes)

    leading_part = truncate_utf8(cleaned[:safety_start].strip(), head_budget)
    if not leading_part:
        return bounded_safety
    return f"{leading_part}{sep}{bounded_safety}"


def _build_active_breaker_user_content(
    payload: DiffPayload,
    judge_body: str,
    *,
    max_probes: int,
    differential_supported: bool | None,
    audit_a: StageResult | None = None,
    audit_b: StageResult | None = None,
    checklist_auditor: StageResult | None = None,
    test_auditor: StageResult | None = None,
    challenger: StageResult | None = None,
    already_tested_results: Sequence[ReproFindingResult] = (),
) -> str:
    base_ctx = format_audit_user_content(payload)
    sections: list[str] = [base_ctx.rstrip()]

    for tag, stage in (
        ("audit_a", audit_a),
        ("audit_b", audit_b),
        ("checklist_audit", checklist_auditor),
        ("test_audit", test_auditor),
        ("challenger_audit", challenger),
    ):
        if stage is None or not stage.ok or not stage.body.strip():
            continue
        excerpt = _extract_prioritized_audit_excerpt(stage.body, max_bytes=_MAX_STAGE_EXCERPT_BYTES)
        if excerpt:
            sections.append(f"<{tag}>\n{escape_tags(excerpt)}\n</{tag}>")

    bounded_judge = truncate_utf8(judge_body or "", 32_000)
    sections.append(f"<judge_pass1>\n{escape_tags(bounded_judge)}\n</judge_pass1>")

    if already_tested_results:
        tested_lines: list[str] = []
        for idx, res in enumerate(already_tested_results, start=1):
            bits = [f"[{res.severity}] {res.finding_title}", f"outcome={res.outcome}"]
            if res.target_file:
                bits.append(f"target={res.target_file}")
            if res.fuzz_target:
                bits.append(f"fuzz_target={res.fuzz_target}")
            tested_lines.append(f"{idx}. " + " | ".join(bits))
        tested_body = "\n".join(tested_lines)
    else:
        tested_body = "None."
    sections.append(
        f"<already_tested_findings>\n{escape_tags(tested_body)}\n</already_tested_findings>"
    )

    diff_note = (
        "enabled (`differential: true` supported for boost_unit & functional_py)"
        if differential_supported is not False
        else "unavailable on this worker (set `differential: false` on all probes)"
    )
    sections.append(
        f"Active Breaker constraints for this PR: maximum probes = {max_probes} "
        f"(return {{\"probes\": []}} if no realistic attack surface); "
        f"differential Head-vs-Base mode = {diff_note}."
    )
    return "\n\n".join(sections) + "\n"


def _build_breaker_fix_user_content(
    payload: DiffPayload,
    judge_body: str,
    probe: Mapping[str, Any],
    compile_error: str,
) -> str:
    base_ctx = format_audit_user_content(payload)
    bounded_judge = truncate_utf8(judge_body or "", 24_000)
    bounded_err = truncate_utf8(compile_error or "Compilation/validation failed.", 8_192)
    prior_json = json.dumps(dict(probe), indent=2, ensure_ascii=False)
    is_diff = bool(probe.get("differential", False))
    diff_reminder = (
        "\nIMPORTANT: This is a Head-vs-Base differential probe (differential=true). "
        "Preserve deterministic `DIFF_OUT:<key>=<val>` stdout lines (add `#include <iostream>` "
        "if printing via `std::cout` in `boost_unit`) and do NOT drop the `DIFF_OUT:` output."
        if is_diff
        else ""
    )
    return (
        f"{base_ctx}\n"
        f"<judge_pass1>\n{escape_tags(bounded_judge)}\n</judge_pass1>\n\n"
        "<target_finding>\n"
        f"Severity: Risk\n"
        f"Title: {escape_tags(str(probe.get('title') or ''))}\n"
        f"Finding:\nProactive Active Breaker probe ({escape_tags(str(probe.get('probe_kind') or ''))}, "
        f"differential={str(is_diff).lower()}): "
        f"{escape_tags(str(probe.get('title') or ''))}{diff_reminder}\n"
        "</target_finding>\n\n"
        f"<compile_error>\n{escape_tags(bounded_err)}\n</compile_error>\n\n"
        f"<previous_repro_spec>\n{escape_tags(prior_json)}\n</previous_repro_spec>\n"
    )


def _is_duplicate_of_tested(
    probe: Mapping[str, Any],
    tested_fps: Sequence[dict[str, Any]],
) -> bool:
    if not tested_fps:
        return False
    title = str(probe.get("title") or "")
    context = " ".join(
        str(probe.get(k) or "")
        for k in ("title", "target_file", "fuzz_target", "expected_failure_pattern")
    )
    probe_fp = _candidate_fingerprint(title, context)
    return any(_is_duplicate_candidate(existing_fp, probe_fp) for existing_fp in tested_fps)


def run_active_breaker_loop(
    cfg: BotConfig,
    pr: PullRequestInfo,
    payload: DiffPayload,
    judge_body: str,
    *,
    breaker_backend: ReviewerBackend,
    breaker_backend_name: str = "",
    worker_client: Any,
    dyn_res: DynamicVerificationResult | None = None,
    audit_a: StageResult | None = None,
    audit_b: StageResult | None = None,
    checklist_auditor: StageResult | None = None,
    test_auditor: StageResult | None = None,
    challenger: StageResult | None = None,
    already_tested_results: Sequence[ReproFindingResult] = (),
    repo_url: str = "",
    base_sha: str = "",
    head_sha: str = "",
    patch_text: str = "",
    pr_number: int | None = None,
    changed_files: Sequence[str] | None = None,
    extra_secrets: Sequence[str] = (),
) -> ReproVerificationSummary:
    """Run 1 shared-context Active Breaker planning session and execute 0..N probes within budget."""
    eff_changed = list(changed_files) if changed_files is not None else list(payload.changed_files)
    if not is_active_breaker_eligible(eff_changed, dyn_res):
        return ReproVerificationSummary(ran=False, breaker_ran=False)

    max_probes = resolve_active_breaker_max_probes(cfg, eff_changed)
    eff_repo_url = repo_url or cfg.repository.clone_url
    eff_base = base_sha or pr.base_sha
    eff_head = head_sha or pr.head_sha
    eff_pr_num = (
        pr_number
        if (isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0)
        else (
            pr.number
            if (isinstance(pr.number, int) and not isinstance(pr.number, bool) and pr.number > 0)
            else None
        )
    )

    diff_supported: bool | None = getattr(
        worker_client, "differential_repro_supported", lambda: None
    )()

    total_budget_s = float(cfg.pipeline.active_breaker_total_budget_s)
    deadline = time.monotonic() + total_budget_s

    def _remaining() -> float:
        return deadline - time.monotonic()

    breaker_usage = TokenUsage()
    breaker_elapsed_s = 0.0
    breaker_rounds = 0
    breaker_model = ""
    breaker_ok = True
    breaker_errors: list[str] = []

    def _resolve_model_fallback() -> str:
        if breaker_model:
            return breaker_model
        bname = breaker_backend_name or cfg.pipeline.active_breaker or cfg.pipeline.repro_verifier
        bcfg = cfg.backends.get(bname)
        if bcfg is not None and bcfg.model:
            return bcfg.model
        return breaker_backend.name

    rem_plan = _remaining()
    if rem_plan <= 0.0:
        return ReproVerificationSummary(
            ran=False,
            breaker_ran=False,
            breaker_ok=False,
            breaker_error="Active Breaker total budget exhausted before planning.",
        )

    plan_hard = min(float(cfg.pipeline.active_breaker_hard_timeout_s), rem_plan)
    plan_soft = min(float(cfg.pipeline.active_breaker_soft_timeout_s), plan_hard)
    plan_req = StageRequest(
        stage_name="Active Breaker",
        mode="repro_json",
        system_prompt=ACTIVE_BREAKER_SYSTEM_PROMPT,
        user_content=_build_active_breaker_user_content(
            payload,
            judge_body,
            max_probes=max_probes,
            differential_supported=diff_supported,
            audit_a=audit_a,
            audit_b=audit_b,
            checklist_auditor=checklist_auditor,
            test_auditor=test_auditor,
            challenger=challenger,
            already_tested_results=already_tested_results,
        ),
        repo_root=cfg.repository.clone_dir,
        work_dir=cfg.repository.work_dir,
        max_rounds=cfg.pipeline.active_breaker_max_rounds,
        soft_timeout_s=plan_soft,
        hard_timeout_s=plan_hard,
    )
    plan_res = _run_repro_stage_safe(breaker_backend, plan_req, extra_secrets)
    breaker_usage.add(plan_res.usage)
    breaker_elapsed_s += float(plan_res.elapsed_s or 0.0)
    breaker_rounds += int(plan_res.rounds_used or 0)
    if plan_res.model:
        breaker_model = redact_secrets(plan_res.model.strip(), extra_secrets)

    if not plan_res.ok:
        err_msg = redact_secrets(plan_res.error or "Active Breaker stage failed.", extra_secrets)
        return ReproVerificationSummary(
            ran=False,
            breaker_ran=True,
            breaker_usage=breaker_usage,
            breaker_elapsed_s=breaker_elapsed_s,
            breaker_rounds=breaker_rounds,
            breaker_model=_resolve_model_fallback(),
            breaker_ok=False,
            breaker_error=err_msg,
        )

    try:
        planned_probes = parse_active_breaker_json(
            plan_res.body,
            max_probes=max_probes,
            differential_supported=diff_supported,
        )
    except ValueError as exc:
        parse_err = redact_secrets(f"Malformed Active Breaker JSON: {exc}", extra_secrets)
        return ReproVerificationSummary(
            ran=False,
            breaker_ran=True,
            breaker_usage=breaker_usage,
            breaker_elapsed_s=breaker_elapsed_s,
            breaker_rounds=breaker_rounds,
            breaker_model=_resolve_model_fallback(),
            breaker_ok=False,
            breaker_error=parse_err,
        )

    if not planned_probes:
        return ReproVerificationSummary(
            ran=False,
            breaker_ran=True,
            breaker_probes_planned=0,
            breaker_probes_executed=0,
            breaker_hits_count=0,
            breaker_seeds_harvested=0,
            breaker_usage=breaker_usage,
            breaker_elapsed_s=breaker_elapsed_s,
            breaker_rounds=breaker_rounds,
            breaker_model=_resolve_model_fallback(),
            breaker_ok=True,
            breaker_error="",
        )

    tested_fps = [
        _candidate_fingerprint(
            item.finding_title,
            " ".join(
                part
                for part in (
                    item.finding_title,
                    item.target_file,
                    item.fuzz_target,
                    item.repro_command,
                )
                if part
            ),
        )
        for item in already_tested_results
    ]

    results: list[ReproFindingResult] = []
    probes_executed = 0
    hits_count = 0
    seeds_harvested = 0
    total_worker_elapsed_s = 0.0
    any_worker_ran = False
    worker_unavailable = False
    worker_unavailable_err = ""
    security_hold_reasons: list[str] = []

    max_attempts = 1 + max(0, int(cfg.pipeline.active_breaker_max_retries))

    for probe_idx, initial_probe in enumerate(planned_probes):
        cur_spec = dict(initial_probe)
        title = str(cur_spec["title"])
        probe_kind = str(cur_spec["probe_kind"])
        severity = "Risk"

        if _is_duplicate_of_tested(cur_spec, tested_fps):
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    mode=cur_spec.get("mode", ""),
                    target_file=cur_spec.get("target_file", ""),
                    test_case_name=cur_spec.get("test_case_name", ""),
                    fuzz_target=redact_secrets(cur_spec.get("fuzz_target", ""), extra_secrets),
                    outcome="SKIPPED",
                    head_summary="Skipped: duplicate of reactive repro finding",
                    source="active_breaker",
                    probe_kind=probe_kind,
                    differential=bool(cur_spec.get("differential", False)),
                )
            )
            continue

        if worker_unavailable:
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    mode=cur_spec.get("mode", ""),
                    target_file=cur_spec.get("target_file", ""),
                    test_case_name=cur_spec.get("test_case_name", ""),
                    fuzz_target=redact_secrets(cur_spec.get("fuzz_target", ""), extra_secrets),
                    outcome="INCONCLUSIVE",
                    head_summary=worker_unavailable_err or "Audit worker unavailable",
                    source="active_breaker",
                    probe_kind=probe_kind,
                    differential=bool(cur_spec.get("differential", False)),
                )
            )
            continue

        rem_probe = _remaining()
        if rem_probe <= 0.0:
            for rem_probe_spec in planned_probes[probe_idx:]:
                results.append(
                    ReproFindingResult(
                        finding_title=str(rem_probe_spec["title"]),
                        severity=severity,
                        mode=str(rem_probe_spec.get("mode") or ""),
                        target_file=str(rem_probe_spec.get("target_file") or ""),
                        test_case_name=str(rem_probe_spec.get("test_case_name") or ""),
                        fuzz_target=redact_secrets(
                            str(rem_probe_spec.get("fuzz_target") or ""), extra_secrets
                        ),
                        outcome="SKIPPED",
                        head_summary="Skipped: total Active Breaker budget exhausted",
                        source="active_breaker",
                        probe_kind=str(rem_probe_spec.get("probe_kind") or ""),
                        differential=bool(rem_probe_spec.get("differential", False)),
                    )
                )
            break

        probe_start = time.monotonic()
        any_spec_sec = bool(cur_spec.get("security_sensitive", False))
        spec_sec_reasons: list[str] = []
        if any_spec_sec:
            init_sr = str(cur_spec.get("security_reason") or "").strip()
            if init_sr:
                spec_sec_reasons.append(init_sr)
        any_det_sec = False
        det_sec_reasons: list[str] = []

        attempts = 0
        probe_touched_worker = False
        final_outcome = "INCONCLUSIVE"
        final_worker_res: WorkerReproResult | None = None
        override_head_summary = ""
        skipped_by_fix = False
        budget_exhausted_mid_loop = False

        for attempt in range(1, max_attempts + 1):
            rem_attempt = _remaining()
            if rem_attempt <= 0.0:
                if attempt == 1:
                    budget_exhausted_mid_loop = True
                    override_head_summary = "Skipped: total Active Breaker budget exhausted"
                else:
                    final_outcome = "INCONCLUSIVE"
                    override_head_summary = (
                        "Total Active Breaker budget exhausted before compile-fix retry."
                    )
                break

            attempts = attempt
            single_timeout = min(float(cfg.pipeline.repro_single_run_timeout_s), rem_attempt)
            want_diff = bool(cur_spec.get("differential", False)) and (diff_supported is not False)
            want_harvest = cur_spec["mode"] == "fuzz_input"
            try:
                worker_res = worker_client.run_repro_verification(
                    eff_repo_url,
                    eff_base,
                    eff_head,
                    pr_number=eff_pr_num,
                    patch_text=patch_text,
                    mode=cur_spec["mode"],
                    target_file=cur_spec.get("target_file", ""),
                    test_case_name=cur_spec.get("test_case_name", ""),
                    includes=cur_spec.get("includes", ()),
                    test_code=cur_spec.get("test_code", ""),
                    fuzz_target=cur_spec.get("fuzz_target", ""),
                    input_b64=cur_spec.get("input_b64", ""),
                    input_builder=cur_spec.get("input_builder", ""),
                    changed_files=eff_changed,
                    timeout_s=single_timeout,
                    budget_s=rem_attempt,
                    differential=want_diff,
                    harvest_fuzz_seed=want_harvest,
                )
            except Exception as exc:
                worker_res = WorkerReproResult(
                    ok=False,
                    ran=False,
                    outcome="INCONCLUSIVE",
                    mode=cur_spec["mode"],
                    target_file=cur_spec.get("target_file", ""),
                    test_case_name=cur_spec.get("test_case_name", ""),
                    fuzz_target=cur_spec.get("fuzz_target", ""),
                    differential=want_diff,
                    error=redact_secrets(str(exc), extra_secrets),
                )

            final_worker_res = worker_res
            if worker_res.deterministic_security_sensitive:
                any_det_sec = True
                det_r = str(worker_res.deterministic_security_reason or "").strip()
                if det_r and det_r not in det_sec_reasons:
                    det_sec_reasons.append(det_r)
            total_worker_elapsed_s += max(0.0, float(worker_res.elapsed_s or 0.0))
            if worker_res.ran:
                any_worker_ran = True
                probe_touched_worker = True
            elif worker_res.outcome == "COMPILE_ERROR":
                probe_touched_worker = True

            if not worker_res.ok and not worker_res.ran:
                worker_unavailable = True
                breaker_ok = False
                worker_unavailable_err = redact_secrets(
                    worker_res.error or "Audit worker unavailable for Active Breaker.",
                    extra_secrets,
                )
                breaker_errors.append(worker_unavailable_err)
                final_outcome = "INCONCLUSIVE"
                break

            if worker_res.outcome == "COMPILE_ERROR":
                if attempt <= cfg.pipeline.active_breaker_max_retries:
                    rem_fix = _remaining()
                    if rem_fix <= 0.0:
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = (
                            "Total Active Breaker budget exhausted before compile-fix retry."
                        )
                        break
                    err_tail = (
                        worker_res.head_error_tail
                        or worker_res.error
                        or "Compilation/validation error."
                    )
                    eff_fix_hard = min(float(cfg.pipeline.active_breaker_hard_timeout_s), rem_fix)
                    eff_fix_soft = min(float(cfg.pipeline.active_breaker_soft_timeout_s), eff_fix_hard)
                    fix_req = StageRequest(
                        stage_name="Active Breaker",
                        mode="repro_json",
                        system_prompt=REPRO_FIX_PROMPT,
                        user_content=_build_breaker_fix_user_content(
                            payload,
                            judge_body,
                            cur_spec,
                            err_tail,
                        ),
                        repo_root=cfg.repository.clone_dir,
                        work_dir=cfg.repository.work_dir,
                        max_rounds=min(
                            cfg.pipeline.repro_max_rounds,
                            cfg.pipeline.active_breaker_max_rounds,
                        ),
                        soft_timeout_s=eff_fix_soft,
                        hard_timeout_s=eff_fix_hard,
                    )
                    fix_res = _run_repro_stage_safe(breaker_backend, fix_req, extra_secrets)
                    breaker_usage.add(fix_res.usage)
                    breaker_elapsed_s += float(fix_res.elapsed_s or 0.0)
                    breaker_rounds += int(fix_res.rounds_used or 0)
                    if not breaker_model and fix_res.model:
                        breaker_model = redact_secrets(fix_res.model.strip(), extra_secrets)
                    if not fix_res.ok:
                        breaker_ok = False
                        fix_err = redact_secrets(
                            f"Active Breaker compile-fix failed: {fix_res.error}", extra_secrets
                        )
                        breaker_errors.append(fix_err)
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = fix_err
                        break
                    try:
                        fixed_spec = parse_repro_writer_json(fix_res.body)
                    except ValueError as exc:
                        breaker_ok = False
                        fix_parse_err = redact_secrets(
                            f"Malformed Active Breaker compile-fix JSON: {exc}", extra_secrets
                        )
                        breaker_errors.append(fix_parse_err)
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = fix_parse_err
                        break

                    fix_is_sec = bool(fixed_spec.get("security_sensitive", False))
                    any_spec_sec |= fix_is_sec
                    if fix_is_sec:
                        fix_sr = str(fixed_spec.get("security_reason") or "").strip()
                        if fix_sr and fix_sr not in spec_sec_reasons:
                            spec_sec_reasons.append(fix_sr)
                    if fixed_spec["action"] == "skip":
                        final_outcome = "SKIPPED"
                        override_head_summary = redact_secrets(
                            fixed_spec["skip_reason"], extra_secrets
                        )
                        skipped_by_fix = True
                        break
                    try:
                        _validate_breaker_spec_safety(fixed_spec)
                    except ValueError as exc:
                        breaker_ok = False
                        fix_safe_err = redact_secrets(str(exc), extra_secrets)
                        breaker_errors.append(fix_safe_err)
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = fix_safe_err
                        break
                    fixed_spec["title"] = title
                    fixed_spec["probe_kind"] = probe_kind
                    fixed_spec["differential"] = (
                        bool(cur_spec.get("differential", False))
                        if fixed_spec["mode"] != "fuzz_input"
                        else False
                    )
                    cur_spec = fixed_spec
                    continue

                final_outcome = "COMPILE_ERROR"
                break

            final_outcome = worker_res.outcome or "INCONCLUSIVE"
            break

        if probe_touched_worker:
            probes_executed += 1

        if budget_exhausted_mid_loop:
            for rem_mid_probe_spec in planned_probes[probe_idx:]:
                results.append(
                    ReproFindingResult(
                        finding_title=str(rem_mid_probe_spec["title"]),
                        severity=severity,
                        mode=str(rem_mid_probe_spec.get("mode") or ""),
                        target_file=str(rem_mid_probe_spec.get("target_file") or ""),
                        test_case_name=str(rem_mid_probe_spec.get("test_case_name") or ""),
                        fuzz_target=redact_secrets(
                            str(rem_mid_probe_spec.get("fuzz_target") or ""), extra_secrets
                        ),
                        outcome="SKIPPED",
                        head_summary=override_head_summary,
                        source="active_breaker",
                        probe_kind=str(rem_mid_probe_spec.get("probe_kind") or ""),
                        differential=bool(rem_mid_probe_spec.get("differential", False)),
                    )
                )
            break

        if skipped_by_fix:
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    mode=cur_spec.get("mode", ""),
                    target_file=cur_spec.get("target_file", ""),
                    test_case_name=cur_spec.get("test_case_name", ""),
                    fuzz_target=redact_secrets(cur_spec.get("fuzz_target", ""), extra_secrets),
                    input_b64=redact_secrets(cur_spec.get("input_b64", ""), extra_secrets),
                    input_builder=redact_secrets(cur_spec.get("input_builder", ""), extra_secrets),
                    outcome="SKIPPED",
                    attempts=attempts,
                    head_summary=override_head_summary,
                    elapsed_s=max(0.0, time.monotonic() - probe_start),
                    source="active_breaker",
                    probe_kind=probe_kind,
                    differential=bool(cur_spec.get("differential", False)),
                )
            )
            continue

        seed_harvested = bool(final_worker_res is not None and final_worker_res.seed_harvested)
        if seed_harvested:
            seeds_harvested += 1

        base_hit = final_outcome in ACTIONABLE_BREAKER_OUTCOMES
        any_det_sec |= (
            bool(final_worker_res.deterministic_security_sensitive)
            if final_worker_res is not None
            else False
        )
        any_spec_sec |= bool(cur_spec.get("security_sensitive", False))
        # Fail-closed security hold on actionable hits or security-flagged TIMEOUT.
        security_sensitive = bool(
            (base_hit or final_outcome == "TIMEOUT") and (any_det_sec or any_spec_sec)
        )
        is_hit = bool(base_hit or (final_outcome == "TIMEOUT" and security_sensitive))
        if is_hit:
            hits_count += 1

        security_reason = ""
        if security_sensitive:
            final_det_reason = (
                final_worker_res.deterministic_security_reason
                if (final_worker_res is not None and final_worker_res.deterministic_security_sensitive)
                else ""
            )
            final_spec_reason = (
                str(cur_spec.get("security_reason") or "").strip()
                if bool(cur_spec.get("security_sensitive", False))
                else ""
            )
            security_reason = _combine_security_reason(
                "; ".join(det_sec_reasons) or final_det_reason,
                "; ".join(spec_sec_reasons) or final_spec_reason,
                title,
                final_outcome,
                extra_secrets,
            )
            security_hold_reasons.append(security_reason)

        head_sum = override_head_summary or (
            _summarize_head_result(final_worker_res, extra_secrets)
            if final_worker_res is not None
            else ""
        )
        base_sum = (
            _summarize_base_result(final_worker_res, extra_secrets)
            if final_worker_res is not None
            else ""
        )
        eff_mode = (
            final_worker_res.mode
            if final_worker_res and final_worker_res.mode
            else cur_spec.get("mode", "")
        )
        eff_target = (
            final_worker_res.target_file
            if final_worker_res and final_worker_res.target_file
            else cur_spec.get("target_file", "")
        )
        eff_case = (
            final_worker_res.test_case_name
            if final_worker_res and final_worker_res.test_case_name
            else cur_spec.get("test_case_name", "")
        )
        eff_fuzz_target = redact_secrets(
            (
                final_worker_res.fuzz_target
                if final_worker_res and final_worker_res.fuzz_target
                else cur_spec.get("fuzz_target", "")
            ),
            extra_secrets,
        )
        eff_cmd = redact_secrets(
            final_worker_res.repro_command if final_worker_res is not None else "",
            extra_secrets,
        )
        eff_crash = redact_secrets(
            final_worker_res.crash_signature if final_worker_res is not None else "",
            extra_secrets,
        )
        eff_diff = bool(
            final_worker_res.differential
            if final_worker_res is not None and final_worker_res.ran
            else cur_spec.get("differential", False)
        )

        results.append(
            ReproFindingResult(
                finding_title=title,
                severity=severity,
                mode=eff_mode,
                target_file=eff_target,
                test_case_name=eff_case,
                fuzz_target=eff_fuzz_target,
                test_code=redact_secrets(cur_spec.get("test_code", ""), extra_secrets),
                input_b64=redact_secrets(cur_spec.get("input_b64", ""), extra_secrets),
                input_builder=redact_secrets(cur_spec.get("input_builder", ""), extra_secrets),
                repro_command=eff_cmd,
                outcome=final_outcome,
                attempts=attempts,
                head_summary=head_sum,
                base_summary=base_sum,
                crash_signature=eff_crash,
                security_sensitive=security_sensitive,
                security_reason=security_reason,
                elapsed_s=max(0.0, time.monotonic() - probe_start),
                source="active_breaker",
                probe_kind=probe_kind,
                differential=eff_diff,
                seed_harvested=seed_harvested,
            )
        )

    verified_count = sum(1 for r in results if r.outcome in VERIFIED_REPRO_OUTCOMES)
    pre_existing_count = sum(1 for r in results if r.outcome == "PRE_EXISTING")
    inconclusive_count = sum(
        1
        for r in results
        if r.outcome in ("INCONCLUSIVE", "COMPILE_ERROR", "TIMEOUT", "SKIPPED")
    )

    return ReproVerificationSummary(
        ran=bool(any_worker_ran),
        results=tuple(results),
        verified_count=verified_count,
        disproved_count=0,
        pre_existing_count=pre_existing_count,
        inconclusive_count=inconclusive_count,
        security_hold=bool(security_hold_reasons),
        security_hold_reasons=tuple(dict.fromkeys(security_hold_reasons)),
        total_worker_elapsed_s=total_worker_elapsed_s,
        breaker_ran=True,
        breaker_probes_planned=len(planned_probes),
        breaker_probes_executed=probes_executed,
        breaker_hits_count=hits_count,
        breaker_seeds_harvested=seeds_harvested,
        breaker_usage=breaker_usage,
        breaker_elapsed_s=breaker_elapsed_s,
        breaker_rounds=breaker_rounds,
        breaker_model=_resolve_model_fallback(),
        breaker_ok=breaker_ok,
        breaker_error="; ".join(dict.fromkeys(breaker_errors)),
    )


def merge_repro_and_breaker_summaries(
    reactive: ReproVerificationSummary | None,
    breaker: ReproVerificationSummary | None,
) -> ReproVerificationSummary | None:
    """Merge reactive Repro Verifier and proactive Active Breaker summaries into one unified summary."""
    if reactive is None and breaker is None:
        return None
    if breaker is None:
        return reactive
    if reactive is None:
        return breaker

    merged_results = tuple(reactive.results) + tuple(breaker.results)
    verified_count = int(reactive.verified_count) + int(breaker.verified_count)
    disproved_count = int(reactive.disproved_count)
    pre_existing_count = int(reactive.pre_existing_count) + int(breaker.pre_existing_count)
    inconclusive_count = int(reactive.inconclusive_count) + int(breaker.inconclusive_count)
    merged_hold_reasons = tuple(
        dict.fromkeys(
            (*reactive.security_hold_reasons, *breaker.security_hold_reasons)
        )
    )
    return ReproVerificationSummary(
        ran=bool(reactive.ran or breaker.ran),
        results=merged_results,
        verified_count=verified_count,
        disproved_count=disproved_count,
        pre_existing_count=pre_existing_count,
        inconclusive_count=inconclusive_count,
        security_hold=bool(reactive.security_hold or breaker.security_hold or merged_hold_reasons),
        security_hold_reasons=merged_hold_reasons,
        writer_usage=reactive.writer_usage,
        writer_elapsed_s=reactive.writer_elapsed_s,
        writer_rounds=reactive.writer_rounds,
        writer_model=reactive.writer_model,
        writer_ok=reactive.writer_ok,
        reconcile_usage=reactive.reconcile_usage,
        reconcile_elapsed_s=reactive.reconcile_elapsed_s,
        reconcile_rounds=reactive.reconcile_rounds,
        reconcile_ok=reactive.reconcile_ok,
        total_worker_elapsed_s=reactive.total_worker_elapsed_s + breaker.total_worker_elapsed_s,
        error=reactive.error,
        breaker_ran=breaker.breaker_ran,
        breaker_probes_planned=breaker.breaker_probes_planned,
        breaker_probes_executed=breaker.breaker_probes_executed,
        breaker_hits_count=breaker.breaker_hits_count,
        breaker_seeds_harvested=breaker.breaker_seeds_harvested,
        breaker_usage=breaker.breaker_usage,
        breaker_elapsed_s=breaker.breaker_elapsed_s,
        breaker_rounds=breaker.breaker_rounds,
        breaker_model=breaker.breaker_model,
        breaker_ok=breaker.breaker_ok,
        breaker_error=breaker.breaker_error,
    )
