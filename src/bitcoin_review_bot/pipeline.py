"""Dual-audit + Judge review pipeline orchestration with graceful fallback."""

from __future__ import annotations

import re
import sys
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from bitcoin_review_bot.active_breaker import (
    is_active_breaker_eligible,
    merge_repro_and_breaker_summaries,
    run_active_breaker_loop,
)
from bitcoin_review_bot.audit_worker import AuditWorkerClient
from bitcoin_review_bot.backends import ReviewerBackend, StageRequest, StageResult, create_backend
from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.checklists import (
    ChecklistLoadError,
    render_subsystem_checklists,
    validate_checklists_dir,
)
from bitcoin_review_bot.citation_verify import (
    CitationIssue,
    format_citation_issues_compact,
    format_citation_mismatches_for_repair,
    verify_review_citations,
)
from bitcoin_review_bot.config import BotConfig
from bitcoin_review_bot.fs_utils import strip_code_fences, strip_details_blocks
from bitcoin_review_bot.git_ops import (
    build_diff_context,
    ensure_detached_clone,
    escape_tags,
    format_audit_user_content,
    format_challenge_reconcile_user_content,
    format_challenger_user_content,
    format_checklist_audit_user_content,
    format_synthesizer_user_content,
)
from bitcoin_review_bot.models import (
    DiffPayload,
    DynamicVerificationResult,
    PipelineResult,
    PreflightResult,
    PullRequestInfo,
    ReproVerificationSummary,
    TokenUsage,
    WorkerAnalysisResult,
)
from bitcoin_review_bot.prompt import (
    AUDIT_A_LENS,
    AUDIT_B_LENS,
    CHALLENGER_SYSTEM_PROMPT,
    CHECKLIST_AUDITOR_SYSTEM_PROMPT,
    CITATION_REPAIR_SYSTEM_PROMPT,
    PRE_MERGE_CHALLENGER_SYSTEM_PROMPT,
    PRE_MERGE_CHECKLIST_AUDITOR_SYSTEM_PROMPT,
    PRE_MERGE_SYNTHESIZER_PROMPT,
    PRE_MERGE_SYSTEM_PROMPT,
    SYNTHESIZER_PROMPT,
    SYSTEM_PROMPT,
    TEST_HARNESS_SYSTEM_PROMPT,
    _TRIAGE_RE,
    _VERDICT_RISK_LINE_RE,
    assemble_review_markdown,
    detect_help_wanted,
    ensure_overlap_callout,
    format_combined_stats_table,
    format_dynamic_callout_chip,
    format_judge_challenge_reconcile_prompt,
    format_judge_reconcile_prompt,
    inject_dynamic_callout,
    sanitize_markdown,
    strip_leading_review_preamble,
    strip_provenance_tags,
    with_audit_lens,
)
from bitcoin_review_bot.repro_verify import (
    format_repro_xml_for_judge,
    format_verified_repro_details_markdown,
    generate_hold_id,
    has_top_level_repro_candidate,
    persist_private_repro_bundle,
    run_repro_verification_loop,
)

TEST_AUDITOR_MIN_UNCOVERED_LINES = 5

_BACKEND_LOCKS_GUARD = threading.Lock()
_BACKEND_LOCKS: dict[str, threading.Lock] = {}


def _get_backend_lock(lock_key: str) -> threading.Lock:
    with _BACKEND_LOCKS_GUARD:
        lock = _BACKEND_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.Lock()
            _BACKEND_LOCKS[lock_key] = lock
        return lock


def _backend_lock_key(backend: ReviewerBackend) -> str:
    """Return the concurrency lock key for a backend.

    All ``agy_cli`` backends share the same local CLI binary and session state
    (even when configured under distinct names like ``agy_cli`` and ``agy_cli_xhigh``),
    so they must serialize on a single shared lock to prevent concurrent CLI races.
    """
    cfg = getattr(backend, "cfg", None)
    if getattr(cfg, "kind", "") == "agy_cli":
        return "kind:agy_cli"
    return backend.name


def _log_pipeline(message: str, extra_secrets: Sequence[str] = ()) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {redact_secrets(message, extra_secrets)}", file=sys.stdout, flush=True)


def _get_worker_build_label(worker_client: AuditWorkerClient | None) -> str:
    if worker_client is None:
        return ""
    fn = getattr(worker_client, "worker_build_label", None)
    if not callable(fn):
        return ""
    try:
        val = fn()
    except Exception:
        return ""
    return val.strip() if isinstance(val, str) else ""


_PHASE3A_MINIMIZED_REPRO_RE = re.compile(
    r"(?:minimized reproducer:\s*reproduced=true|base64 payload:)",
    re.IGNORECASE,
)
_PHASE3A_FUZZ_FAIL_RE = re.compile(
    r"^\s*-\s*\*\*(fuzz_smoke|valgrind_fuzz)\*\*:\s*`FAIL`",
    re.IGNORECASE | re.MULTILINE,
)
_PHASE3A_SANITIZER_CRASH_RE = re.compile(
    r"(?:(?:Address|UndefinedBehavior|Thread|Memory|Leak|HWAddress)Sanitizer(?::|[ \t]+CHECK failed\b)|"
    r"(?:ERROR|SUMMARY):[ \t]*libFuzzer:[ \t]*(?:deadly signal|out-of-memory|fuzz target overwrites its const input)\b|"
    r"SEGV on unknown address|DEADLYSIGNAL|"
    r"heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|"
    r"heap-use-after-free|stack-use-after-scope|stack-use-after-return|use-after-poison|"
    r"double-free|alloc-dealloc-mismatch|runtime error:|"
    r"Invalid (?:read|write) of size|Use of uninitialised value)",
    re.IGNORECASE,
)


def _detect_phase3a_security_hold(
    dyn_res: DynamicVerificationResult | None,
) -> tuple[bool, str]:
    """Fail-closed deterministic check for Phase 3a fuzz crashes, minimized reproducers, or sanitizer hits."""
    if dyn_res is None or not dyn_res.ran or dyn_res.all_passed:
        return False, ""
    md = dyn_res.markdown or ""
    fail_sum = dyn_res.failure_summary or ""
    combined = f"{md}\n{fail_sum}"
    reasons: list[str] = []
    if _PHASE3A_MINIMIZED_REPRO_RE.search(combined):
        reasons.append("Phase 3a fuzzing produced a minimized crash reproducer")
    fuzz_m = _PHASE3A_FUZZ_FAIL_RE.search(md)
    if fuzz_m:
        reasons.append(f"Phase 3a {fuzz_m.group(1)} detected a crash")
    else:
        for clause in fail_sum.split(";"):
            clause_s = clause.strip()
            if not clause_s:
                continue
            if not re.search(r"\b(?:fuzz_smoke|valgrind_fuzz)\b", clause_s, re.IGNORECASE):
                continue
            clause_low = clause_s.lower()
            if (
                "timeout" in clause_low
                or "timed out" in clause_low
                or "oom-guard" in clause_low
                or "oom_guard" in clause_low
            ):
                continue
            reasons.append("Phase 3a fuzz/valgrind suite reported a failure")
            break
    san_m = _PHASE3A_SANITIZER_CRASH_RE.search(combined)
    if san_m:
        reasons.append(f"Phase 3a sanitizer/memory crash detected ({san_m.group(0)})")
    if reasons:
        return True, "; ".join(dict.fromkeys(reasons))
    return False, ""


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


_HARD_CITATION_KINDS: frozenset[str] = frozenset(
    {"path_traversal", "missing_file", "invalid_range", "out_of_bounds", "blank_or_brace_line"}
)


def _validate_citation_repair(
    original_body: str,
    repaired_body: str,
    before_issues: list[CitationIssue],
    after_issues: list[CitationIssue],
) -> tuple[bool, str]:
    """Ensure a 1-turn citation repair preserved review structure/triage and reduced mismatches."""
    if not repaired_body.strip():
        return False, "empty repair response"
    if len(original_body) >= 80 and len(repaired_body) < int(len(original_body) * 0.6):
        return False, "repaired review unexpectedly truncated"

    orig_visible = strip_code_fences(strip_details_blocks(original_body))
    rep_visible = strip_code_fences(strip_details_blocks(repaired_body))

    if _VERDICT_RISK_LINE_RE.search(orig_visible) and not _VERDICT_RISK_LINE_RE.search(rep_visible):
        return False, "dropped > **Risk:** verdict callout"

    orig_triage = _TRIAGE_RE.findall(orig_visible)
    if orig_triage:
        rep_triage = _TRIAGE_RE.findall(rep_visible)
        if not rep_triage:
            return False, "dropped Triage: line"
        if detect_help_wanted(repaired_body) != detect_help_wanted(original_body):
            return False, "altered Triage: verdict"

    before_hard = sum(1 for item in before_issues if item.kind in _HARD_CITATION_KINDS)
    after_hard = sum(1 for item in after_issues if item.kind in _HARD_CITATION_KINDS)
    if after_hard > before_hard:
        return False, f"introduced hard citation error(s) ({before_hard} -> {after_hard})"
    if len(after_issues) >= len(before_issues):
        return False, f"did not reduce citation mismatches ({len(before_issues)} -> {len(after_issues)})"
    return True, ""


def _run_stage_safe(
    backend: ReviewerBackend,
    request: StageRequest,
    *,
    extra_secrets: Sequence[str] = (),
) -> StageResult:
    with _get_backend_lock(_backend_lock_key(backend)):
        try:
            res = backend.run_stage(request)
        except Exception as exc:
            err = redact_secrets(str(exc), extra_secrets)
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
            err = redact_secrets(res.error or f"{res.stage_name} failed", extra_secrets)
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
                error=redact_secrets(res.error or f"{res.stage_name} produced an empty response.", extra_secrets),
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
    worker_client: AuditWorkerClient | None = None,
) -> tuple[bool, list[PreflightResult]]:
    """Run zero-token credit/quota checks for active (or all) configured backends, checklists_dir, and companion worker."""
    ordered_names: list[str] = []
    role_backends = [cfg.pipeline.audit_a, cfg.pipeline.audit_b, cfg.pipeline.judge]
    if cfg.pipeline.checklist_auditor:
        role_backends.append(cfg.pipeline.checklist_auditor)
    if cfg.pipeline.test_auditor:
        role_backends.append(cfg.pipeline.test_auditor)
    if cfg.pipeline.challenger:
        role_backends.append(cfg.pipeline.challenger)
    if (
        cfg.direct_sync is not None
        and cfg.direct_sync.auto_resolve_conflicts
        and cfg.pipeline.conflict_resolver
    ):
        role_backends.append(cfg.pipeline.conflict_resolver)
    for name in role_backends:
        if name not in ordered_names:
            ordered_names.append(name)
    if cfg.pipeline.post_review_auditor and cfg.pipeline.post_review_auditor not in ordered_names:
        ordered_names.append(cfg.pipeline.post_review_auditor)
    if cfg.pipeline.repro_verifier and cfg.pipeline.repro_verifier not in ordered_names:
        ordered_names.append(cfg.pipeline.repro_verifier)
    if (
        cfg.pipeline.active_breaker_enabled
        and cfg.pipeline.active_breaker
        and cfg.pipeline.active_breaker not in ordered_names
    ):
        ordered_names.append(cfg.pipeline.active_breaker)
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

    active_names = set(role_backends)
    if not cfg.pipeline.fallback_on_failure:
        overall_ok = all(res_map[n].ok for n in active_names)
    else:
        overall_ok = res_map[cfg.pipeline.audit_a].ok or res_map[cfg.pipeline.audit_b].ok

    if cfg.pipeline.checklists_dir is not None:
        try:
            recognized = validate_checklists_dir(cfg.pipeline.checklists_dir)
            results.append(
                PreflightResult(
                    backend_name="checklists_dir",
                    ok=True,
                    summary=f"{len(recognized)} override(s) loaded",
                )
            )
        except ChecklistLoadError as exc:
            results.append(
                PreflightResult(
                    backend_name="checklists_dir",
                    ok=False,
                    summary="invalid",
                    reason=redact_secrets(str(exc)),
                )
            )
            overall_ok = False

    effective_worker = worker_client
    if effective_worker is None and cfg.audit_worker is not None and cfg.audit_worker.url:
        effective_worker = AuditWorkerClient(cfg.audit_worker)

    if effective_worker is not None:
        try:
            worker_res = effective_worker.check_health()
        except Exception as exc:
            worker_res = PreflightResult(
                backend_name="audit_worker",
                ok=False,
                summary="unavailable",
                reason=redact_secrets(str(exc)),
            )
        if worker_res.backend_name != "audit_worker":
            worker_res = replace(worker_res, backend_name="audit_worker")
        results.append(worker_res)
        worker_fail_open = bool(cfg.audit_worker and cfg.audit_worker.fail_open)
        if not worker_res.ok and not worker_fail_open:
            overall_ok = False

    return overall_ok, results


def format_credit_report(
    cfg: BotConfig,
    results: Sequence[PreflightResult],
    overall_ok: bool,
) -> str:
    """Format a human-readable credit/quota report for CLI and StartOS UI output."""
    role_map: dict[str, list[str]] = {}
    role_entries: list[tuple[str, str]] = [
        ("Audit A", cfg.pipeline.audit_a),
        ("Audit B", cfg.pipeline.audit_b),
        ("Judge", cfg.pipeline.judge),
    ]
    if cfg.pipeline.checklist_auditor:
        role_entries.append(("Checklist Auditor", cfg.pipeline.checklist_auditor))
    if cfg.pipeline.test_auditor:
        role_entries.append(("Test Auditor", cfg.pipeline.test_auditor))
    if cfg.pipeline.challenger:
        role_entries.append(("Challenger", cfg.pipeline.challenger))
    if (
        cfg.pipeline.conflict_resolver
        and (cfg.direct_sync is None or cfg.direct_sync.auto_resolve_conflicts)
    ):
        role_entries.append(("Conflict Resolver", cfg.pipeline.conflict_resolver))
    if cfg.pipeline.post_review_auditor:
        role_entries.append(("Post-Review Auditor", cfg.pipeline.post_review_auditor))
    if cfg.pipeline.repro_verifier:
        role_entries.append(("Repro Verifier", cfg.pipeline.repro_verifier))
    if cfg.pipeline.active_breaker_enabled:
        eff_ab = cfg.pipeline.active_breaker or cfg.pipeline.repro_verifier
        if eff_ab:
            role_entries.append(("Active Breaker", eff_ab))
    for role_label, bname in role_entries:
        role_map.setdefault(bname, []).append(role_label)

    lines: list[str] = [
        f"Overall Status: {'READY' if overall_ok else 'PAUSED (below credit/quota floor or unavailable)'}",
        f"Fallback on failure: {'enabled' if cfg.pipeline.fallback_on_failure else 'disabled (strict)'}",
        "",
    ]
    for res in results:
        status_tag = "OK" if res.ok else "FAIL"
        if res.backend_name == "audit_worker":
            mode_label = (
                "fail-open" if (cfg.audit_worker and cfg.audit_worker.fail_open) else "fail-closed"
            )
            lines.append(f"[{status_tag}] audit_worker — worker (static+rag) ({mode_label})")
        elif res.backend_name == "checklists_dir":
            lines.append(f"[{status_tag}] checklists_dir — private subsystem checklists (fail-closed)")
        else:
            bcfg = cfg.backends.get(res.backend_name)
            roles = ", ".join(role_map.get(res.backend_name, ["unused"]))
            model_label = (bcfg.model if bcfg and bcfg.model else "default")
            kind_label = (bcfg.kind if bcfg else "custom")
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


_PURE_FUZZ_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/fuzz/[^/]+\.cpp$")
_PURE_UNIT_CPP_RE = re.compile(r"^src/(?:[^/]+/)*test/[^/]+_tests\.cpp$")
_QT_UNIT_PATH_RE = re.compile(r"^src/qt/test/.+\.(?:cpp|h|hpp|hh|cc|cxx)$", re.IGNORECASE)
_QT_LOCALE_TS_RE = re.compile(r"^src/qt/locale/.+\.ts$")


_NON_BUILD_CONFIG_FILES = frozenset(
    {
        "ruff.toml",
        ".ruff.toml",
        ".clang-format",
        ".editorconfig",
        ".gitattributes",
        ".gitignore",
        ".mailmap",
        ".python-version",
        ".cirrus.yml",
        ".cirrus.star",
        "codeowners",
    }
)
_CONTRIB_FUNCTIONAL_TESTED_PREFIXES = (
    "contrib/linearize/",
    "contrib/signet/",
    "contrib/utxo-tools/",
)
_CONTRIB_CODE_OR_BUILD_SUFFIXES = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".mm",
    ".m",
    ".cmake",
    ".supp",
)


def _is_contrib_code_or_build(path: str) -> bool:
    if not path.startswith("contrib/"):
        return False
    lowered = path.lower()
    name = lowered.rsplit("/", 1)[-1]
    return name == "cmakelists.txt" or lowered.endswith(_CONTRIB_CODE_OR_BUILD_SUFFIXES)


def _is_non_code_doc(path: str) -> bool:
    lowered = path.lower()
    name = path.rsplit("/", 1)[-1]
    if path.startswith(("doc/", ".github/", "test/lint/", "ci/", "depends/")):
        return True
    if (
        path.startswith(("share/examples/", "share/pixmaps/", "share/qt/"))
        or path == "share/setup.nsi.in"
    ):
        return True
    if _QT_LOCALE_TS_RE.fullmatch(path):
        return True
    if lowered.endswith(".md"):
        return True
    if name.startswith(("README", "COPYING", "SECURITY")):
        return True
    if lowered in _NON_BUILD_CONFIG_FILES or _is_ruff_config_path(path):
        return True
    if path.startswith("contrib/"):
        if path.startswith(_CONTRIB_FUNCTIONAL_TESTED_PREFIXES):
            return False
        if _is_contrib_code_or_build(path):
            return False
        return True
    return False


def _is_qt_code_path(path: str) -> bool:
    if _is_non_code_doc(path):
        return False
    return path.startswith("src/qt/") or path == "src/init/bitcoin-qt.cpp"


def _is_standalone_functional_py(path: str) -> bool:
    return (
        path.startswith("test/functional/")
        and path.endswith(".py")
        and not path.startswith(
            ("test/functional/test_framework/", "test/functional/data/", "test/functional/mocks/")
        )
        and path != "test/functional/test_runner.py"
    )


def _is_framework_or_harness(path: str) -> bool:
    return (
        path.startswith(
            (
                "test/functional/test_framework/",
                "test/functional/data/",
                "test/functional/mocks/",
                "test/util/",
                "share/",
                *_CONTRIB_FUNCTIONAL_TESTED_PREFIXES,
            )
        )
        or path == "test/functional/test_runner.py"
    )


def _normalize_repo_path(raw: str) -> str:
    norm = raw.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_ruff_config_path(path: str) -> bool:
    norm = _normalize_repo_path(path)
    if not norm or norm.startswith("-") or "\x00" in norm or ".." in norm.split("/"):
        return False
    return norm.rsplit("/", 1)[-1].lower() in ("ruff.toml", ".ruff.toml")


def select_dynamic_suites(
    changed_files: Sequence[str],
    *,
    has_prod_cpp_changes: bool = False,
    candidate_fuzz_targets: Sequence[str] = (),
    configured_suites: Sequence[str] = (
        "ctest_all",
        "unit_stress",
        "functional_all",
        "flake_stress",
        "fuzz_smoke",
        "draft_compile_check",
        "mutation_test",
        "tsan_verify",
        "clang_tidy",
        "nowallet_compile",
        "gcc_compile",
        "valgrind_fuzz",
        "fuzz_coverage",
        "bench_sanity",
        "lint_check",
    ),
    candidate_unit_tests: Sequence[str] = (),
    candidate_functional_tests: Sequence[str] = (),
) -> tuple[str, ...]:
    """Select Mode B / Phase 3 dynamic suites strictly per the Strict Skip Matrix."""
    norm_files = [
        norm
        for p in changed_files
        if isinstance(p, str) and (norm := _normalize_repo_path(p))
    ]
    allowed = {
        s.strip().lower()
        for s in configured_suites
        if isinstance(s, str) and s.strip() and s.strip().lower() != "draft_compile_check"
    }
    if not allowed:
        return ()

    has_candidate_fuzz = any(str(t).strip() for t in candidate_fuzz_targets)
    has_candidate_unit = any(str(t).strip() for t in candidate_unit_tests)
    has_candidate_func = any(str(t).strip() for t in candidate_functional_tests)
    has_py_files = any(p.lower().endswith(".py") for p in norm_files)
    has_lint_targets = has_py_files or any(_is_ruff_config_path(p) for p in norm_files)

    # Empty changed_files guard BEFORE any all(...) predicate.
    if not norm_files:
        if not has_prod_cpp_changes:
            return ()
        selected: list[str] = ["ctest_all", "bench_sanity", "unit_stress", "functional_all"]
        if has_candidate_fuzz:
            selected.extend(("fuzz_smoke", "valgrind_fuzz", "fuzz_coverage"))
        selected.extend(
            ("tsan_verify", "clang_tidy", "nowallet_compile", "gcc_compile", "mutation_test")
        )
        return tuple(s for s in selected if s in allowed)

    code_files = [p for p in norm_files if not _is_non_code_doc(p)]
    if not code_files:
        if not has_prod_cpp_changes:
            if has_lint_targets and "lint_check" in allowed:
                return ("lint_check",)
            return ()
        selected = ["ctest_all", "bench_sanity", "functional_all"]
        if has_lint_targets:
            selected.insert(0, "lint_check")
        if has_candidate_fuzz:
            selected.extend(("fuzz_smoke", "valgrind_fuzz", "fuzz_coverage"))
        selected.extend(
            ("tsan_verify", "clang_tidy", "nowallet_compile", "gcc_compile", "mutation_test")
        )
        return tuple(s for s in selected if s in allowed)

    # Dedicated qt_only path (checked BEFORE has_prod_cpp_changes so pure src/qt/
    # production edits route cleanly without wasting non-GUI suites).
    if all(_is_qt_code_path(p) for p in code_files):
        selected = []
        if has_lint_targets:
            selected.append("lint_check")
        selected.extend(
            ("ctest_all", "unit_stress", "clang_tidy", "nowallet_compile", "gcc_compile")
        )
        return tuple(s for s in selected if s in allowed)

    if not has_prod_cpp_changes:
        if all(_is_standalone_functional_py(p) for p in code_files):
            selected = ["lint_check", "flake_stress"]
            return tuple(s for s in selected if s in allowed)

        if all(_is_framework_or_harness(p) or _is_standalone_functional_py(p) for p in code_files):
            selected = []
            if has_lint_targets:
                selected.append("lint_check")
            if any(p.startswith("test/util/") for p in code_files):
                selected.append("ctest_all")
            selected.append("functional_all")
            if any(_is_standalone_functional_py(p) for p in code_files):
                selected.append("flake_stress")
            return tuple(s for s in selected if s in allowed)

        if all(_PURE_FUZZ_CPP_RE.fullmatch(p) for p in code_files):
            selected = []
            if has_lint_targets:
                selected.append("lint_check")
            selected.extend(("fuzz_smoke", "valgrind_fuzz", "fuzz_coverage", "clang_tidy"))
            return tuple(s for s in selected if s in allowed)

        if all(_PURE_UNIT_CPP_RE.fullmatch(p) or _QT_UNIT_PATH_RE.fullmatch(p) for p in code_files):
            selected = []
            if has_lint_targets:
                selected.append("lint_check")
            selected.extend(("ctest_all", "unit_stress", "tsan_verify", "clang_tidy"))
            if any(_QT_UNIT_PATH_RE.fullmatch(p) for p in code_files):
                selected.extend(("nowallet_compile", "gcc_compile"))
            return tuple(s for s in selected if s in allowed)

    # Row 6: Production C++ / headers / build files / fuzz util or headers / unknown / has_prod_cpp_changes
    selected = []
    if has_lint_targets:
        selected.append("lint_check")
    selected.extend(("ctest_all", "bench_sanity"))
    has_qt_code = any(_is_qt_code_path(p) for p in code_files)
    if any(_PURE_UNIT_CPP_RE.fullmatch(p) for p in norm_files) or has_qt_code or has_candidate_unit:
        selected.append("unit_stress")
    selected.append("functional_all")
    if any(_is_standalone_functional_py(p) for p in norm_files) or has_candidate_func:
        selected.append("flake_stress")
    has_fuzz_cpp = any(
        p.startswith("src/") and "/test/fuzz/" in p and p.endswith(".cpp")
        for p in norm_files
    )
    if has_candidate_fuzz or has_fuzz_cpp or has_prod_cpp_changes:
        selected.extend(("fuzz_smoke", "valgrind_fuzz", "fuzz_coverage"))
    selected.extend(
        ("tsan_verify", "clang_tidy", "nowallet_compile", "gcc_compile", "mutation_test")
    )
    return tuple(s for s in selected if s in allowed)


_NO_GAPS_LINE_RE = re.compile(
    r"^[ \t]*(?:#{1,6}[ \t]+)?[*_`]{0,4}NO_GAPS_FOUND[*_`]{0,4}[ \t]*$",
    re.IGNORECASE,
)
_CHALLENGER_GAP_BULLET_RE = re.compile(
    r"^[ \t]*(?:(?:#{1,6}|[-*+]|\d+[.)])[ \t]+)*[*_`]{0,4}\[\s*(?:Bug|Risk|Gap|Follow-up)\s*\][*_`]{0,4}",
    re.IGNORECASE,
)


def _challenger_found_no_gaps(body: str) -> bool:
    """Return True only when Challenger outputs a top-level unquoted/unfenced NO_GAPS_FOUND and zero gap bullets."""
    if not body or not body.strip():
        return False
    non_fenced = strip_code_fences(body)
    for line in non_fenced.splitlines():
        if line.lstrip(" \t").startswith(">"):
            continue
        if _CHALLENGER_GAP_BULLET_RE.match(line):
            return False

    top_visible = strip_code_fences(strip_details_blocks(body))
    for line in top_visible.splitlines():
        if line.lstrip(" \t").startswith(">"):
            continue
        if _NO_GAPS_LINE_RE.match(line):
            return True
    return False


def should_run_test_auditor(
    payload: DiffPayload,
    dyn_res: DynamicVerificationResult | None,
    *,
    min_uncovered_lines: int = TEST_AUDITOR_MIN_UNCOVERED_LINES,
) -> bool:
    """Return True unconditionally: whenever test_auditor is configured, it runs on every PR."""
    _ = (payload, dyn_res, min_uncovered_lines)
    return True


@dataclass(slots=True)
class _Phase0Context:
    payload: DiffPayload
    worker_res: WorkerAnalysisResult | None
    dyn_res: DynamicVerificationResult | None
    effective_worker: AuditWorkerClient | None
    abort_result: PipelineResult | None = None


@dataclass(slots=True)
class _Phase1PanelResult:
    audit_a: StageResult | None = None
    audit_b: StageResult | None = None
    checklist_auditor: StageResult | None = None
    test_auditor: StageResult | None = None
    matched_checklists: tuple[str, ...] = ()
    synth_rounds: int = 10
    abort_result: PipelineResult | None = None


@dataclass(slots=True)
class _Phase2Result:
    judge: StageResult | None = None
    challenger: StageResult | None = None
    challenge_reconcile: StageResult | None = None
    clean_body: str = ""
    help_wanted: bool = False
    stages: list[tuple[str, str, TokenUsage, float, int]] | None = None
    banners: list[str] | None = None
    degraded: bool = False
    abort_result: PipelineResult | None = None


def _run_phase0_context_and_dynamic(
    cfg: BotConfig,
    pr: PullRequestInfo,
    *,
    sync_clone: bool,
    ci_status: str,
    conflict_resolution: str,
    overlapping_open_prs: str,
    worker_client: AuditWorkerClient | None,
    repo_url: str,
    worker_repo_url: str,
    worker_base_sha: str,
    worker_head_sha: str,
    worker_patch_text: str,
    worker_fallback_repo_url: str,
    worker_fallback_base_sha: str,
    worker_fallback_head_sha: str,
    allow_dynamic: bool,
    dynamic_result_override: DynamicVerificationResult | None,
    dynamic_repo_url: str,
    dynamic_base_sha: str,
    dynamic_head_sha: str,
    dynamic_patch_text: str,
    abort_on_target_compile_fail: bool,
    extra_secrets: Sequence[str],
    cycle_events: list[str],
) -> _Phase0Context:
    """Phase 0: detached clone sync, diff extraction, static/RAG worker, and Phase 3a dynamic checks."""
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
        pr_title=pr.title,
        pr_body=pr.body,
    )

    worker_res: WorkerAnalysisResult | None = None
    effective_worker = worker_client
    if effective_worker is None and cfg.audit_worker is not None and cfg.audit_worker.url:
        effective_worker = AuditWorkerClient(cfg.audit_worker)

    if effective_worker is not None:
        analyze_repo_url = worker_repo_url or repo_url or cfg.repository.clone_url
        normalized_pr_number = (
            pr.number
            if (isinstance(pr.number, int) and not isinstance(pr.number, bool) and pr.number > 0)
            else None
        )
        analyze_extra_kw: dict[str, Any] = (
            {"patch_text": worker_patch_text} if worker_patch_text else {}
        )
        try:
            worker_res = effective_worker.analyze(
                analyze_repo_url,
                worker_base_sha or pr.base_sha,
                worker_head_sha or pr.head_sha,
                pr_number=normalized_pr_number,
                pr_title=pr.title,
                **analyze_extra_kw,
            )
        except Exception as exc:
            worker_res = WorkerAnalysisResult(ok=False, error=redact_secrets(str(exc), extra_secrets))

        if (
            not worker_res.ok
            and worker_patch_text
            and worker_fallback_base_sha
            and worker_fallback_head_sha
        ):
            fallback_url = worker_fallback_repo_url or repo_url or cfg.repository.clone_url
            _log_pipeline(
                f"PR #{pr.number}: target-base /v1/analyze with patch_text unavailable "
                f"({redact_secrets(worker_res.error or 'unsupported', extra_secrets)}); "
                f"falling back to upstream SHA analysis.",
                extra_secrets,
            )
            try:
                worker_res = effective_worker.analyze(
                    fallback_url,
                    worker_fallback_base_sha,
                    worker_fallback_head_sha,
                    pr_number=normalized_pr_number,
                    pr_title=pr.title,
                )
            except Exception as exc:
                worker_res = WorkerAnalysisResult(ok=False, error=redact_secrets(str(exc), extra_secrets))

        if not worker_res.ok:
            redacted_err = redact_secrets(worker_res.error or "audit_worker analysis failed", extra_secrets)
            worker_fail_open = bool(cfg.audit_worker and cfg.audit_worker.fail_open)
            if not worker_fail_open:
                msg = f"Audit worker analysis failed: {redacted_err}"
                _log_pipeline(f"PR #{pr.number}: {msg}", extra_secrets)
                cycle_events.append(f"audit_worker: failed ({redacted_err})")
                return _Phase0Context(
                    payload=payload,
                    worker_res=worker_res,
                    dyn_res=None,
                    effective_worker=effective_worker,
                    abort_result=PipelineResult(
                        pr_number=pr.number,
                        degraded=True,
                        ok=False,
                        error=msg,
                        preflight_failed=True,
                        payload=payload,
                        worker_result=worker_res,
                        bot_cycle_events=tuple(cycle_events),
                    ),
                )
            _log_pipeline(
                f"PR #{pr.number}: warning: audit worker failed (fail_open=true): {redacted_err}",
                extra_secrets,
            )
            cycle_events.append(f"audit_worker: fail-open ({redacted_err})")
        else:
            payload = replace(
                payload,
                static_analysis=worker_res.static_markdown,
                historical_bugs=worker_res.historical_bugs_markdown,
                ci_status=ci_status,
            )
            cycle_events.append(f"audit_worker: ok ({worker_res.elapsed_s:.1f}s)")
            _log_pipeline(
                f"PR #{pr.number}: audit_worker OK ({worker_res.elapsed_s:.1f}s, "
                f"prod_cpp={worker_res.has_prod_cpp_changes}, "
                f"changed_prod_fns={worker_res.changed_prod_functions_count}, "
                f"candidate_tests={worker_res.candidate_tests_count}, "
                f"rag_matches={worker_res.rag_matches_count})."
            )

    if ci_status and payload.ci_status != ci_status:
        payload = replace(payload, ci_status=ci_status)
    if conflict_resolution and payload.conflict_resolution != conflict_resolution:
        payload = replace(payload, conflict_resolution=conflict_resolution)
    if overlapping_open_prs and payload.overlapping_open_prs != overlapping_open_prs:
        payload = replace(payload, overlapping_open_prs=overlapping_open_prs)

    dyn_res: DynamicVerificationResult | None = dynamic_result_override
    if (
        dyn_res is None
        and allow_dynamic
        and cfg.audit_worker is not None
        and cfg.audit_worker.dynamic_enabled
        and effective_worker is not None
        and hasattr(effective_worker, "run_dynamic_job")
    ):
        has_prod_cpp = (
            bool(worker_res.has_prod_cpp_changes)
            if (worker_res is not None and worker_res.ok)
            else False
        )
        cand_func = (
            worker_res.candidate_functional_tests
            if (worker_res is not None and worker_res.ok)
            else ()
        )
        cand_unit = (
            worker_res.candidate_unit_tests
            if (worker_res is not None and worker_res.ok)
            else ()
        )
        cand_fuzz = (
            worker_res.candidate_fuzz_targets
            if (worker_res is not None and worker_res.ok)
            else ()
        )
        dyn_suites = select_dynamic_suites(
            payload.changed_files,
            has_prod_cpp_changes=has_prod_cpp,
            candidate_fuzz_targets=cand_fuzz,
            configured_suites=cfg.audit_worker.dynamic_suites,
            candidate_unit_tests=cand_unit,
            candidate_functional_tests=cand_func,
        )
        if dyn_suites:
            dyn_repo_url = dynamic_repo_url or repo_url or cfg.repository.clone_url
            dyn_base = dynamic_base_sha or worker_base_sha or pr.base_sha
            dyn_head = dynamic_head_sha or worker_head_sha or pr.head_sha
            normalized_dyn_pr = (
                pr.number
                if (isinstance(pr.number, int) and not isinstance(pr.number, bool) and pr.number > 0)
                else None
            )
            dyn_extra_kw: dict[str, Any] = (
                {"patch_text": dynamic_patch_text} if dynamic_patch_text else {}
            )
            try:
                dyn_res = effective_worker.run_dynamic_job(
                    dyn_repo_url,
                    dyn_base,
                    dyn_head,
                    pr_number=normalized_dyn_pr,
                    has_prod_cpp_changes=has_prod_cpp,
                    suites=dyn_suites,
                    changed_files=payload.changed_files,
                    candidate_functional_tests=cand_func,
                    candidate_unit_tests=cand_unit,
                    candidate_fuzz_targets=cand_fuzz,
                    **dyn_extra_kw,
                )
            except Exception as exc:
                dyn_res = DynamicVerificationResult(
                    ok=False,
                    ran=False,
                    all_passed=False,
                    build_ok=True,
                    error=redact_secrets(str(exc), extra_secrets),
                )

    if dyn_res is not None:
        if not dyn_res.ok and not dyn_res.ran:
            dyn_err = redact_secrets(dyn_res.error or "error", extra_secrets)
            cycle_events.append(f"dynamic: unavailable ({dyn_err})")
            worker_fail_open = bool(cfg.audit_worker and cfg.audit_worker.fail_open)
            if not worker_fail_open:
                msg = f"Audit worker dynamic verification unavailable: {dyn_err}"
                _log_pipeline(
                    f"PR #{pr.number}: {msg} (fail_open=false; aborting before LLM audit).",
                    extra_secrets,
                )
                return _Phase0Context(
                    payload=payload,
                    worker_res=worker_res,
                    dyn_res=dyn_res,
                    effective_worker=effective_worker,
                    abort_result=PipelineResult(
                        pr_number=pr.number,
                        degraded=True,
                        ok=False,
                        error=msg,
                        preflight_failed=True,
                        payload=payload,
                        worker_result=worker_res,
                        dynamic_result=dyn_res,
                        bot_cycle_events=tuple(cycle_events),
                    ),
                )
            _log_pipeline(
                f"PR #{pr.number}: warning: dynamic verification unavailable (fail_open=true): {dyn_err}",
                extra_secrets,
            )
        elif dyn_res.ran and not dyn_res.all_passed:
            dyn_state = "timed_out" if dyn_res.timed_out else "failed"
            dyn_detail = redact_secrets(dyn_res.summary_line or dyn_res.failure_summary or "", extra_secrets)
            cycle_events.append(f"dynamic: {dyn_state} ({dyn_detail})")
            detail_suffix = f" ({dyn_detail})" if dyn_detail else ""
            _log_pipeline(f"PR #{pr.number}: dynamic {dyn_state.upper()}{detail_suffix}.", extra_secrets)
        elif dyn_res.ran:
            dyn_detail = redact_secrets(dyn_res.summary_line or "", extra_secrets)
            cycle_events.append(f"dynamic: ok ({dyn_detail})")
            detail_suffix = f" ({dyn_detail})" if dyn_detail else ""
            _log_pipeline(f"PR #{pr.number}: dynamic OK{detail_suffix}.", extra_secrets)
        else:
            dyn_detail = redact_secrets(dyn_res.summary_line or "", extra_secrets)
            cycle_events.append(f"dynamic: skipped ({dyn_detail})")
            detail_suffix = f" ({dyn_detail})" if dyn_detail else ""
            _log_pipeline(f"PR #{pr.number}: dynamic skipped{detail_suffix}.", extra_secrets)

    if (
        abort_on_target_compile_fail
        and dyn_res is not None
        and dyn_res.ran
        and not dyn_res.build_ok
        and not dyn_res.timed_out
        and "[OOM-GUARD]" not in (dyn_res.compile_error or "")
        and "[OOM-GUARD]" not in (dyn_res.failure_summary or "")
    ):
        compile_err = redact_secrets(
            dyn_res.compile_error or dyn_res.failure_summary or "Target-base compilation failed.",
            extra_secrets,
        )
        _log_pipeline(
            f"PR #{pr.number}: Target-base compile failed; aborting before LLM audit (0 tokens spent)."
        )
        cycle_events.append("target_compile: failed (0 LLM tokens)")
        return _Phase0Context(
            payload=payload,
            worker_res=worker_res,
            dyn_res=dyn_res,
            effective_worker=effective_worker,
            abort_result=PipelineResult(
                pr_number=pr.number,
                degraded=False,
                ok=False,
                error=compile_err,
                target_compile_failed=True,
                target_compile_error=compile_err,
                payload=payload,
                worker_result=worker_res,
                dynamic_result=dyn_res,
                bot_cycle_events=tuple(cycle_events),
            ),
        )

    if dyn_res is not None and dyn_res.ran:
        dyn_updates: dict[str, Any] = {}
        if dyn_res.markdown:
            dyn_updates["dynamic_verification"] = dyn_res.markdown
        if dyn_res.mutation_markdown:
            dyn_updates["mutation_testing"] = dyn_res.mutation_markdown
        if dyn_res.coverage_markdown:
            dyn_updates["fuzz_coverage"] = dyn_res.coverage_markdown
        if dyn_updates:
            payload = replace(payload, **dyn_updates)

    return _Phase0Context(
        payload=payload,
        worker_res=worker_res,
        dyn_res=dyn_res,
        effective_worker=effective_worker,
    )


def _run_phase1_audit_panel(
    cfg: BotConfig,
    pr: PullRequestInfo,
    phase0: _Phase0Context,
    *,
    backend_a: ReviewerBackend,
    backend_b: ReviewerBackend,
    backend_checklist: ReviewerBackend | None,
    backend_test: ReviewerBackend | None,
    system_prompt: str,
    checklist_system_prompt: str,
    test_system_prompt: str,
    extra_secrets: Sequence[str],
    cycle_events: list[str],
) -> _Phase1PanelResult:
    """Phase 1: run Audit A, Audit B, optional Audit C (Checklist Auditor), and optional Test Auditor."""
    payload = phase0.payload
    worker_res = phase0.worker_res
    dyn_res = phase0.dyn_res

    if payload.touches_src:
        downgrade_src_caps = (
            worker_res is not None
            and worker_res.ok
            and worker_res.analysis_complete
            and not worker_res.has_prod_cpp_changes
            and worker_res.changed_prod_functions_count == 0
        )
        if downgrade_src_caps:
            audit_rounds = cfg.pipeline.max_rounds_other
            synth_rounds = cfg.pipeline.synth_max_rounds_other
        else:
            audit_rounds = cfg.pipeline.max_rounds_src
            synth_rounds = cfg.pipeline.synth_max_rounds_src
    else:
        audit_rounds = cfg.pipeline.max_rounds_other
        synth_rounds = cfg.pipeline.synth_max_rounds_other

    matched_checklists: tuple[str, ...] = ()
    checklists_md = ""
    try:
        if backend_checklist is not None:
            matched_checklists, checklists_md = render_subsystem_checklists(
                payload,
                checklists_dir=cfg.pipeline.checklists_dir,
            )
            cycle_events.append(f"checklists: {', '.join(matched_checklists)}")
            _log_pipeline(
                f"PR #{pr.number}: matched subsystem checklists: {', '.join(matched_checklists)}",
                extra_secrets,
            )
        elif cfg.pipeline.checklists_dir is not None:
            validate_checklists_dir(cfg.pipeline.checklists_dir)
    except ChecklistLoadError as exc:
        err_msg = redact_secrets(f"Checklist validation failed: {exc}", extra_secrets)
        _log_pipeline(f"PR #{pr.number}: {err_msg}", extra_secrets)
        cycle_events.append(f"checklists: failed ({err_msg})")
        return _Phase1PanelResult(
            synth_rounds=synth_rounds,
            abort_result=PipelineResult(
                pr_number=pr.number,
                degraded=True,
                ok=False,
                error=err_msg,
                preflight_failed=True,
                payload=payload,
                worker_result=worker_res,
                dynamic_result=dyn_res,
                bot_cycle_events=tuple(cycle_events),
            ),
        )

    audit_user = format_audit_user_content(payload)
    if system_prompt in (SYSTEM_PROMPT, PRE_MERGE_SYSTEM_PROMPT):
        prompt_a = with_audit_lens(system_prompt, AUDIT_A_LENS)
        prompt_b = with_audit_lens(system_prompt, AUDIT_B_LENS)
    else:
        prompt_a = system_prompt
        prompt_b = system_prompt

    req_a = StageRequest(
        stage_name="Audit A",
        mode="audit",
        system_prompt=prompt_a,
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
        system_prompt=prompt_b,
        user_content=audit_user,
        repo_root=cfg.repository.clone_dir,
        work_dir=cfg.repository.work_dir,
        max_rounds=audit_rounds,
        soft_timeout_s=cfg.pipeline.audit_soft_timeout_s,
        hard_timeout_s=cfg.pipeline.audit_hard_timeout_s,
    )

    stage_specs: list[tuple[str, ReviewerBackend, StageRequest]] = [
        ("audit_a", backend_a, req_a),
        ("audit_b", backend_b, req_b),
    ]
    stage_desc: list[str] = [
        f"Audit A ({cfg.pipeline.audit_a})",
        f"Audit B ({cfg.pipeline.audit_b})",
    ]

    if backend_checklist is not None:
        checklist_user = format_checklist_audit_user_content(payload, checklists_md)
        req_checklist = StageRequest(
            stage_name="Checklist Auditor",
            mode="audit",
            system_prompt=checklist_system_prompt,
            user_content=checklist_user,
            repo_root=cfg.repository.clone_dir,
            work_dir=cfg.repository.work_dir,
            max_rounds=cfg.pipeline.checklist_max_rounds,
            soft_timeout_s=cfg.pipeline.checklist_soft_timeout_s,
            hard_timeout_s=cfg.pipeline.checklist_hard_timeout_s,
        )
        stage_specs.append(("checklist_auditor", backend_checklist, req_checklist))
        stage_desc.append(f"Checklist Auditor ({cfg.pipeline.checklist_auditor})")

    if backend_test is not None and should_run_test_auditor(payload, dyn_res):
        req_test = StageRequest(
            stage_name="Test Auditor",
            mode="audit",
            system_prompt=test_system_prompt,
            user_content=audit_user,
            repo_root=cfg.repository.clone_dir,
            work_dir=cfg.repository.work_dir,
            max_rounds=cfg.pipeline.test_max_rounds,
            soft_timeout_s=cfg.pipeline.test_soft_timeout_s,
            hard_timeout_s=cfg.pipeline.test_hard_timeout_s,
        )
        stage_specs.append(("test_auditor", backend_test, req_test))
        stage_desc.append(f"Test Auditor ({cfg.pipeline.test_auditor})")

    _log_pipeline(f"PR #{pr.number}: running {' + '.join(stage_desc)}...", extra_secrets)

    # Group stages by lock key so heterogeneous backends run concurrently via ThreadPoolExecutor
    # while stages sharing a serialized backend lock (e.g. "kind:agy_cli") run in deterministic order.
    lock_groups: dict[str, list[tuple[str, ReviewerBackend, StageRequest]]] = {}
    for spec in stage_specs:
        lkey = _backend_lock_key(spec[1])
        lock_groups.setdefault(lkey, []).append(spec)

    def _run_group(
        group_specs: list[tuple[str, ReviewerBackend, StageRequest]],
    ) -> list[tuple[str, StageResult]]:
        out: list[tuple[str, StageResult]] = []
        for skey, bkd, req in group_specs:
            out.append((skey, _run_stage_safe(bkd, req, extra_secrets=extra_secrets)))
        return out

    results_by_key: dict[str, StageResult] = {}
    if len(lock_groups) > 1:
        with ThreadPoolExecutor(max_workers=min(4, len(lock_groups))) as pool:
            futs = [pool.submit(_run_group, grp) for grp in lock_groups.values()]
            for fut in futs:
                for skey, sres in fut.result():
                    results_by_key[skey] = sres
    else:
        for grp in lock_groups.values():
            for skey, sres in _run_group(grp):
                results_by_key[skey] = sres

    audit_a = results_by_key["audit_a"]
    audit_b = results_by_key["audit_b"]
    checklist_res = results_by_key.get("checklist_auditor")
    test_res = results_by_key.get("test_auditor")

    summary_parts = [
        _format_stage_summary("Audit A", audit_a),
        _format_stage_summary("Audit B", audit_b),
    ]
    if checklist_res is not None:
        summary_parts.append(_format_stage_summary("Checklist Auditor", checklist_res))
    if test_res is not None:
        summary_parts.append(_format_stage_summary("Test Auditor", test_res))
    _log_pipeline(f"PR #{pr.number}: {' | '.join(summary_parts)}", extra_secrets)

    if audit_a.ok and audit_a.body:
        audit_a = replace(audit_a, body=strip_leading_review_preamble(audit_a.body))
    if audit_b.ok and audit_b.body:
        audit_b = replace(audit_b, body=strip_leading_review_preamble(audit_b.body))
    if checklist_res is not None and checklist_res.ok and checklist_res.body:
        checklist_res = replace(checklist_res, body=strip_leading_review_preamble(checklist_res.body))
    if test_res is not None and test_res.ok and test_res.body:
        test_res = replace(test_res, body=strip_leading_review_preamble(test_res.body))

    cycle_events.append(_format_stage_summary("Audit A", audit_a))
    cycle_events.append(_format_stage_summary("Audit B", audit_b))
    if checklist_res is not None:
        cycle_events.append(_format_stage_summary("Checklist Auditor", checklist_res))
    if test_res is not None:
        cycle_events.append(_format_stage_summary("Test Auditor", test_res))

    return _Phase1PanelResult(
        audit_a=audit_a,
        audit_b=audit_b,
        checklist_auditor=checklist_res,
        test_auditor=test_res,
        matched_checklists=matched_checklists,
        synth_rounds=synth_rounds,
    )


def _run_phase2_judge_and_challenger(
    cfg: BotConfig,
    pr: PullRequestInfo,
    phase0: _Phase0Context,
    phase1: _Phase1PanelResult,
    *,
    backend_judge: ReviewerBackend,
    backend_challenger: ReviewerBackend | None,
    synthesizer_prompt: str,
    challenger_system_prompt: str,
    previous_review_delta: str,
    is_pre_merge: bool | None = None,
    extra_secrets: Sequence[str],
    cycle_events: list[str],
) -> _Phase2Result:
    """Phase 2: Judge Pass 1 synthesis, post-Judge Challenger, and conditional bounded Judge Pass 1b."""
    payload = phase0.payload
    worker_res = phase0.worker_res
    dyn_res = phase0.dyn_res
    audit_a = phase1.audit_a
    audit_b = phase1.audit_b
    if audit_a is None or audit_b is None:
        raise RuntimeError("Phase 1 completed without Audit A or Audit B result.")
    checklist_res = phase1.checklist_auditor
    test_res = phase1.test_auditor
    matched_checklists = phase1.matched_checklists

    judge_res: StageResult | None = None
    challenger_res: StageResult | None = None
    challenge_reconcile_res: StageResult | None = None
    banners: list[str] = []
    degraded = False
    chosen: StageResult
    stages: list[tuple[str, str, TokenUsage, float, int]]

    if checklist_res is not None and not checklist_res.ok:
        if not cfg.pipeline.fallback_on_failure:
            return _Phase2Result(
                abort_result=PipelineResult(
                    pr_number=pr.number,
                    audit_a=audit_a,
                    audit_b=audit_b,
                    checklist_auditor=checklist_res,
                    test_auditor=test_res,
                    matched_checklists=matched_checklists,
                    degraded=True,
                    ok=False,
                    error=checklist_res.error
                    or f"Checklist Auditor ({cfg.pipeline.checklist_auditor}) failed.",
                    payload=payload,
                    worker_result=worker_res,
                    dynamic_result=dyn_res,
                    bot_cycle_events=tuple(cycle_events),
                )
            )
        banners.append(
            f"> ⚠️ **Warning** (checklist auditor fallback): Checklist Auditor skipped "
            f"(`{cfg.pipeline.checklist_auditor}` failed)."
        )
        degraded = True

    if test_res is not None and not test_res.ok:
        if not cfg.pipeline.fallback_on_failure:
            return _Phase2Result(
                abort_result=PipelineResult(
                    pr_number=pr.number,
                    audit_a=audit_a,
                    audit_b=audit_b,
                    checklist_auditor=checklist_res,
                    test_auditor=test_res,
                    matched_checklists=matched_checklists,
                    degraded=True,
                    ok=False,
                    error=test_res.error or f"Test Auditor ({cfg.pipeline.test_auditor}) failed.",
                    payload=payload,
                    worker_result=worker_res,
                    dynamic_result=dyn_res,
                    bot_cycle_events=tuple(cycle_events),
                )
            )
        banners.append(
            f"> ⚠️ **Warning** (test auditor fallback): Test Auditor skipped "
            f"(`{cfg.pipeline.test_auditor}` failed)."
        )
        degraded = True

    checklist_ok = checklist_res is not None and checklist_res.ok
    test_ok = test_res is not None and test_res.ok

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
            checklist_audit=checklist_res.body if checklist_ok and checklist_res is not None else "",
            checklist_audit_provider=checklist_res.backend_name if checklist_ok and checklist_res is not None else "",
            checklist_audit_model=checklist_res.model if checklist_ok and checklist_res is not None else "",
            test_audit=test_res.body if test_ok and test_res is not None else "",
            test_audit_provider=test_res.backend_name if test_ok and test_res is not None else "",
            test_audit_model=test_res.model if test_ok and test_res is not None else "",
        )
        if previous_review_delta and previous_review_delta.strip():
            synth_user += (
                "\n<previous_review_delta>\n"
                f"{escape_tags(previous_review_delta.strip())}\n"
                "</previous_review_delta>\n"
            )
        req_judge = StageRequest(
            stage_name="Judge",
            mode="synthesize",
            system_prompt=synthesizer_prompt,
            user_content=synth_user,
            repo_root=cfg.repository.clone_dir,
            work_dir=cfg.repository.work_dir,
            max_rounds=phase1.synth_rounds,
            soft_timeout_s=cfg.pipeline.judge_soft_timeout_s,
            hard_timeout_s=cfg.pipeline.judge_hard_timeout_s,
        )
        _log_pipeline(f"PR #{pr.number}: running Judge ({cfg.pipeline.judge})...", extra_secrets)
        judge_res = _run_stage_safe(backend_judge, req_judge, extra_secrets=extra_secrets)
        cycle_events.append(_format_stage_summary("Judge", judge_res))
        _log_pipeline(f"PR #{pr.number}: {_format_stage_summary('Judge', judge_res)}", extra_secrets)

        if judge_res.ok:
            chosen = judge_res
            stages = [
                ("Audit A", audit_a.model, audit_a.usage, audit_a.elapsed_s, audit_a.rounds_used),
                ("Audit B", audit_b.model, audit_b.usage, audit_b.elapsed_s, audit_b.rounds_used),
            ]
            if checklist_ok and checklist_res is not None:
                stages.append(
                    (
                        "Checklist Auditor",
                        checklist_res.model,
                        checklist_res.usage,
                        checklist_res.elapsed_s,
                        checklist_res.rounds_used,
                    )
                )
            if test_ok and test_res is not None:
                stages.append(
                    ("Test Auditor", test_res.model, test_res.usage, test_res.elapsed_s, test_res.rounds_used)
                )
            stages.append(
                ("Judge", judge_res.model, judge_res.usage, judge_res.elapsed_s, judge_res.rounds_used)
            )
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
            banners.append(
                f"> ⚠️ **Warning** (dual-audit fallback): `{cfg.pipeline.judge}` synthesizer failed; "
                f"showing completed blind audit from `{chosen.backend_name}` (`{chosen.model}`)."
            )
            degraded = True
        else:
            return _Phase2Result(
                abort_result=PipelineResult(
                    pr_number=pr.number,
                    audit_a=audit_a,
                    audit_b=audit_b,
                    checklist_auditor=checklist_res,
                    judge=judge_res,
                    test_auditor=test_res,
                    matched_checklists=matched_checklists,
                    degraded=True,
                    ok=False,
                    error=judge_res.error or "Judge stage failed.",
                    payload=payload,
                    worker_result=worker_res,
                    dynamic_result=dyn_res,
                    bot_cycle_events=tuple(cycle_events),
                )
            )
    elif cfg.pipeline.fallback_on_failure and (audit_a.ok or audit_b.ok):
        if audit_a.ok:
            chosen, chosen_label, failed_name = audit_a, "Audit A", cfg.pipeline.audit_b
        else:
            chosen, chosen_label, failed_name = audit_b, "Audit B", cfg.pipeline.audit_a
        stages = [
            (chosen_label, chosen.model, chosen.usage, chosen.elapsed_s, chosen.rounds_used),
        ]
        banners.append(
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
        return _Phase2Result(
            abort_result=PipelineResult(
                pr_number=pr.number,
                audit_a=audit_a,
                audit_b=audit_b,
                checklist_auditor=checklist_res,
                judge=judge_res,
                test_auditor=test_res,
                matched_checklists=matched_checklists,
                degraded=True,
                ok=False,
                error="; ".join(err_parts) or "Review pipeline failed.",
                payload=payload,
                worker_result=worker_res,
                dynamic_result=dyn_res,
                bot_cycle_events=tuple(cycle_events),
            )
        )

    clean_body = strip_leading_review_preamble(
        sanitize_markdown(chosen.body, repo_root=cfg.repository.clone_dir)
    ).strip()
    help_wanted = detect_help_wanted(clean_body)

    if judge_res is not None and judge_res.ok and backend_challenger is not None:
        challenger_user = format_challenger_user_content(
            payload,
            clean_body,
            max_draft_bytes=cfg.repository.max_draft_bytes,
            audit_a=audit_a.body if audit_a.ok else "",
            audit_a_provider=audit_a.backend_name if audit_a.ok else "",
            audit_a_model=audit_a.model if audit_a.ok else "",
            audit_b=audit_b.body if audit_b.ok else "",
            audit_b_provider=audit_b.backend_name if audit_b.ok else "",
            audit_b_model=audit_b.model if audit_b.ok else "",
            checklist_audit=checklist_res.body if checklist_ok and checklist_res is not None else "",
            checklist_audit_provider=checklist_res.backend_name if checklist_ok and checklist_res is not None else "",
            checklist_audit_model=checklist_res.model if checklist_ok and checklist_res is not None else "",
            test_audit=test_res.body if test_ok and test_res is not None else "",
            test_audit_provider=test_res.backend_name if test_ok and test_res is not None else "",
            test_audit_model=test_res.model if test_ok and test_res is not None else "",
            previous_review_delta=previous_review_delta,
        )
        req_challenger = StageRequest(
            stage_name="Challenger",
            mode="audit",
            system_prompt=challenger_system_prompt,
            user_content=challenger_user,
            repo_root=cfg.repository.clone_dir,
            work_dir=cfg.repository.work_dir,
            max_rounds=cfg.pipeline.challenger_max_rounds,
            soft_timeout_s=cfg.pipeline.challenger_soft_timeout_s,
            hard_timeout_s=cfg.pipeline.challenger_hard_timeout_s,
        )
        _log_pipeline(f"PR #{pr.number}: running Challenger ({cfg.pipeline.challenger})...", extra_secrets)
        challenger_res = _run_stage_safe(backend_challenger, req_challenger, extra_secrets=extra_secrets)
        cycle_events.append(_format_stage_summary("Challenger", challenger_res))
        _log_pipeline(f"PR #{pr.number}: {_format_stage_summary('Challenger', challenger_res)}", extra_secrets)

        if not challenger_res.ok:
            if not cfg.pipeline.fallback_on_failure:
                return _Phase2Result(
                    abort_result=PipelineResult(
                        pr_number=pr.number,
                        audit_a=audit_a,
                        audit_b=audit_b,
                        checklist_auditor=checklist_res,
                        test_auditor=test_res,
                        judge=judge_res,
                        challenger=challenger_res,
                        matched_checklists=matched_checklists,
                        degraded=True,
                        ok=False,
                        error=challenger_res.error
                        or f"Challenger ({cfg.pipeline.challenger}) failed.",
                        payload=payload,
                        worker_result=worker_res,
                        dynamic_result=dyn_res,
                        bot_cycle_events=tuple(cycle_events),
                    )
                )
            banners.append(
                f"> ⚠️ **Warning** (challenger fallback): Challenger skipped "
                f"(`{cfg.pipeline.challenger}` failed); keeping Judge Pass 1 review."
            )
            degraded = True
        else:
            stages.append(
                (
                    "Challenger",
                    challenger_res.model or cfg.pipeline.challenger,
                    challenger_res.usage,
                    challenger_res.elapsed_s,
                    challenger_res.rounds_used,
                )
            )
            if _challenger_found_no_gaps(challenger_res.body):
                cycle_events.append("challenger: NO_GAPS_FOUND (skipped Judge Challenge Reconcile)")
                _log_pipeline(
                    f"PR #{pr.number}: Challenger reported NO_GAPS_FOUND; skipping Judge (Challenge Reconcile).",
                    extra_secrets,
                )
            else:
                eff_pre_merge = (
                    is_pre_merge
                    if is_pre_merge is not None
                    else (synthesizer_prompt == PRE_MERGE_SYNTHESIZER_PROMPT)
                )
                challenge_reconcile_prompt = format_judge_challenge_reconcile_prompt(
                    pre_merge=eff_pre_merge
                )
                challenge_reconcile_user = format_challenge_reconcile_user_content(
                    payload,
                    clean_body,
                    challenger_res.body,
                    max_draft_bytes=cfg.repository.max_draft_bytes,
                    challenger_provider=challenger_res.backend_name,
                    challenger_model=challenger_res.model,
                    previous_review_delta=previous_review_delta,
                )
                req_ch_reconcile = StageRequest(
                    stage_name="Judge (Challenge Reconcile)",
                    mode="synthesize",
                    system_prompt=challenge_reconcile_prompt,
                    user_content=challenge_reconcile_user,
                    repo_root=cfg.repository.clone_dir,
                    work_dir=cfg.repository.work_dir,
                    max_rounds=cfg.pipeline.challenger_reconcile_max_rounds,
                    soft_timeout_s=cfg.pipeline.judge_soft_timeout_s,
                    hard_timeout_s=cfg.pipeline.judge_hard_timeout_s,
                )
                _log_pipeline(
                    f"PR #{pr.number}: Challenger reported gap(s); running Judge (Challenge Reconcile) "
                    f"({cfg.pipeline.judge})...",
                    extra_secrets,
                )
                challenge_reconcile_res = _run_stage_safe(
                    backend_judge, req_ch_reconcile, extra_secrets=extra_secrets
                )
                cycle_events.append(_format_stage_summary("Judge (Challenge Reconcile)", challenge_reconcile_res))
                _log_pipeline(
                    f"PR #{pr.number}: {_format_stage_summary('Judge (Challenge Reconcile)', challenge_reconcile_res)}",
                    extra_secrets,
                )
                reconciled_clean = ""
                if challenge_reconcile_res.ok:
                    reconciled_clean = strip_leading_review_preamble(
                        sanitize_markdown(challenge_reconcile_res.body, repo_root=cfg.repository.clone_dir)
                    ).strip()
                if challenge_reconcile_res.ok and reconciled_clean:
                    stages.append(
                        (
                            "Judge (Challenge Reconcile)",
                            challenge_reconcile_res.model or cfg.pipeline.judge,
                            challenge_reconcile_res.usage,
                            challenge_reconcile_res.elapsed_s,
                            challenge_reconcile_res.rounds_used,
                        )
                    )
                    clean_body = reconciled_clean
                    help_wanted = detect_help_wanted(clean_body)
                elif not cfg.pipeline.fallback_on_failure:
                    return _Phase2Result(
                        abort_result=PipelineResult(
                            pr_number=pr.number,
                            audit_a=audit_a,
                            audit_b=audit_b,
                            checklist_auditor=checklist_res,
                            test_auditor=test_res,
                            judge=judge_res,
                            challenger=challenger_res,
                            challenge_reconcile=challenge_reconcile_res,
                            matched_checklists=matched_checklists,
                            degraded=True,
                            ok=False,
                            error=challenge_reconcile_res.error
                            or "Judge (Challenge Reconcile) stage failed.",
                            payload=payload,
                            worker_result=worker_res,
                            dynamic_result=dyn_res,
                            bot_cycle_events=tuple(cycle_events),
                        )
                    )
                else:
                    banners.append(
                        f"> ⚠️ **Warning** (challenge reconciliation fallback): Judge (Challenge Reconcile) failed "
                        f"(`{cfg.pipeline.judge}`); keeping Judge Pass 1 review."
                    )
                    degraded = True

    return _Phase2Result(
        judge=judge_res,
        challenger=challenger_res,
        challenge_reconcile=challenge_reconcile_res,
        clean_body=clean_body,
        help_wanted=help_wanted,
        stages=stages,
        banners=banners,
        degraded=degraded,
    )


def _run_phase3b_repro(
    cfg: BotConfig,
    pr: PullRequestInfo,
    phase0: _Phase0Context,
    *,
    judge_res: StageResult | None,
    backend_judge: ReviewerBackend,
    backend_overrides: Mapping[str, ReviewerBackend] | None,
    synthesizer_prompt: str,
    previous_review_delta: str,
    clean_body: str,
    help_wanted: bool,
    stages: list[tuple[str, str, TokenUsage, float, int]],
    banners: list[str],
    allow_dynamic: bool,
    is_pre_merge: bool | None = None,
    audit_a: StageResult | None = None,
    audit_b: StageResult | None = None,
    checklist_auditor: StageResult | None = None,
    test_auditor: StageResult | None = None,
    challenger: StageResult | None = None,
    repo_url: str,
    worker_repo_url: str,
    worker_base_sha: str,
    worker_head_sha: str,
    worker_patch_text: str,
    dynamic_repo_url: str,
    dynamic_base_sha: str,
    dynamic_head_sha: str,
    dynamic_patch_text: str,
    extra_secrets: Sequence[str],
    cycle_events: list[str],
) -> tuple[ReproVerificationSummary | None, str, bool, bool, list[str]]:
    """Phase 3b: bounded reactive PoC Repro Verifier + proactive Active Breaker + Judge Pass 2 reconciliation."""
    payload = phase0.payload
    dyn_res = phase0.dyn_res
    effective_worker = phase0.effective_worker

    repro_summary: ReproVerificationSummary | None = None
    hold_reasons_acc: list[str] = []
    p3a_hold, p3a_hold_reason = _detect_phase3a_security_hold(dyn_res)
    if p3a_hold and p3a_hold_reason:
        hold_reasons_acc.append(redact_secrets(p3a_hold_reason, extra_secrets))

    worker_supports_repro = (
        getattr(effective_worker, "repro_verify_supported", lambda: None)() is not False
        if effective_worker is not None
        else False
    )
    repro_confirmed_by_judge = True
    eff_breaker_name = cfg.pipeline.active_breaker or cfg.pipeline.repro_verifier
    should_trigger_repro = bool(
        cfg.pipeline.repro_verifier
        and (detect_help_wanted(clean_body) or has_top_level_repro_candidate(clean_body))
    )
    should_trigger_breaker = bool(
        cfg.pipeline.active_breaker_enabled
        and eff_breaker_name
        and is_active_breaker_eligible(payload.changed_files, dyn_res)
    )
    if (
        judge_res is not None
        and judge_res.ok
        and effective_worker is not None
        and hasattr(effective_worker, "run_repro_verification")
        and worker_supports_repro
        and (cfg.audit_worker is None or cfg.audit_worker.dynamic_enabled)
        and allow_dynamic
        and (should_trigger_repro or should_trigger_breaker)
    ):
        try:
            repro_repo_url = dynamic_repo_url or worker_repo_url or repo_url or cfg.repository.clone_url
            repro_base = dynamic_base_sha or worker_base_sha or pr.base_sha
            repro_head = dynamic_head_sha or worker_head_sha or pr.head_sha
            repro_patch = dynamic_patch_text or worker_patch_text
            repro_pr_number = (
                pr.number
                if (isinstance(pr.number, int) and not isinstance(pr.number, bool) and pr.number > 0)
                else None
            )

            reactive_summary: ReproVerificationSummary | None = None
            reactive_ran = False
            if should_trigger_repro:
                backend_repro = _resolve_backend(cfg.pipeline.repro_verifier, cfg, backend_overrides)
                _log_pipeline(
                    f"PR #{pr.number}: running Phase 3b Repro Verifier ({cfg.pipeline.repro_verifier})...",
                    extra_secrets,
                )
                reactive_summary = run_repro_verification_loop(
                    cfg,
                    pr,
                    payload,
                    clean_body,
                    repro_backend=backend_repro,
                    worker_client=effective_worker,
                    dyn_res=dyn_res,
                    repo_url=repro_repo_url,
                    base_sha=repro_base,
                    head_sha=repro_head,
                    patch_text=repro_patch,
                    pr_number=repro_pr_number,
                    changed_files=payload.changed_files,
                    extra_secrets=extra_secrets,
                    require_help_wanted=False,
                )
                reactive_ran = bool(reactive_summary.ran)
                if (
                    reactive_summary.writer_rounds > 0
                    or reactive_summary.writer_usage.total > 0
                    or reactive_summary.writer_elapsed_s > 0.0
                    or reactive_summary.ran
                    or not reactive_summary.writer_ok
                ):
                    repro_bcfg = cfg.backends.get(cfg.pipeline.repro_verifier)
                    repro_model = (
                        reactive_summary.writer_model
                        or (
                            repro_bcfg.model
                            if (repro_bcfg is not None and repro_bcfg.model)
                            else backend_repro.name
                        )
                    )
                    if not reactive_summary.writer_model and repro_model:
                        reactive_summary = replace(reactive_summary, writer_model=repro_model)
                    stages.append(
                        (
                            "Repro Verifier",
                            repro_model,
                            reactive_summary.writer_usage,
                            reactive_summary.writer_elapsed_s,
                            reactive_summary.writer_rounds,
                        )
                    )
                repro_summary = reactive_summary

            breaker_summary: ReproVerificationSummary | None = None
            if should_trigger_breaker:
                try:
                    backend_breaker = _resolve_backend(eff_breaker_name, cfg, backend_overrides)
                    _log_pipeline(
                        f"PR #{pr.number}: running Phase 3b Active Breaker ({eff_breaker_name})...",
                        extra_secrets,
                    )
                    breaker_summary = run_active_breaker_loop(
                        cfg,
                        pr,
                        payload,
                        clean_body,
                        breaker_backend=backend_breaker,
                        breaker_backend_name=eff_breaker_name,
                        worker_client=effective_worker,
                        dyn_res=dyn_res,
                        audit_a=audit_a,
                        audit_b=audit_b,
                        checklist_auditor=checklist_auditor,
                        test_auditor=test_auditor,
                        challenger=challenger,
                        already_tested_results=(
                            reactive_summary.results if reactive_summary is not None else ()
                        ),
                        repo_url=repro_repo_url,
                        base_sha=repro_base,
                        head_sha=repro_head,
                        patch_text=repro_patch,
                        pr_number=repro_pr_number,
                        changed_files=payload.changed_files,
                        extra_secrets=extra_secrets,
                    )
                    if (
                        breaker_summary.breaker_rounds > 0
                        or breaker_summary.breaker_usage.total > 0
                        or breaker_summary.breaker_elapsed_s > 0.0
                        or breaker_summary.breaker_ran
                        or not breaker_summary.breaker_ok
                    ):
                        ab_bcfg = cfg.backends.get(eff_breaker_name)
                        ab_model = (
                            breaker_summary.breaker_model
                            or (
                                ab_bcfg.model
                                if (ab_bcfg is not None and ab_bcfg.model)
                                else backend_breaker.name
                            )
                        )
                        if not breaker_summary.breaker_model and ab_model:
                            breaker_summary = replace(breaker_summary, breaker_model=ab_model)
                        stages.append(
                            (
                                "Active Breaker",
                                ab_model,
                                breaker_summary.breaker_usage,
                                breaker_summary.breaker_elapsed_s,
                                breaker_summary.breaker_rounds,
                            )
                        )
                except Exception as ab_exc:
                    err_ab = redact_secrets(str(ab_exc), extra_secrets)
                    _log_pipeline(
                        f"PR #{pr.number}: Phase 3b Active Breaker failed (fail-open): {err_ab}",
                        extra_secrets,
                    )
                    cycle_events.append(f"active_breaker: error (fail-open: {err_ab})")
                    breaker_summary = ReproVerificationSummary(
                        ran=False,
                        breaker_ran=True,
                        breaker_ok=False,
                        breaker_error=err_ab,
                    )

            repro_summary = merge_repro_and_breaker_summaries(reactive_summary, breaker_summary)
            if repro_summary is None:
                return None, clean_body, help_wanted, repro_confirmed_by_judge, hold_reasons_acc

            reconcile_ran_ok = False
            should_run_reconcile = bool(reactive_ran or (repro_summary.breaker_hits_count > 0))
            if should_run_reconcile:
                eff_pre_merge = (
                    is_pre_merge
                    if is_pre_merge is not None
                    else (synthesizer_prompt == PRE_MERGE_SYNTHESIZER_PROMPT)
                )
                reconcile_prompt = format_judge_reconcile_prompt(pre_merge=eff_pre_merge)
                reconcile_user = (
                    f"{format_audit_user_content(payload)}\n"
                    f"<judge_pass1>\n{escape_tags(clean_body)}\n</judge_pass1>\n\n"
                    f"{format_repro_xml_for_judge(repro_summary)}\n"
                )
                if previous_review_delta and previous_review_delta.strip():
                    reconcile_user += (
                        "\n<previous_review_delta>\n"
                        f"{escape_tags(previous_review_delta.strip())}\n"
                        "</previous_review_delta>\n"
                    )
                req_reconcile = StageRequest(
                    stage_name="Judge (Reconcile)",
                    mode="synthesize",
                    system_prompt=reconcile_prompt,
                    user_content=reconcile_user,
                    repo_root=cfg.repository.clone_dir,
                    work_dir=cfg.repository.work_dir,
                    max_rounds=cfg.pipeline.repro_reconcile_max_rounds,
                    soft_timeout_s=cfg.pipeline.judge_soft_timeout_s,
                    hard_timeout_s=cfg.pipeline.judge_hard_timeout_s,
                )
                _log_pipeline(f"PR #{pr.number}: running Judge (Reconcile) ({cfg.pipeline.judge})...", extra_secrets)
                reconcile_res = _run_stage_safe(backend_judge, req_reconcile, extra_secrets=extra_secrets)
                stages.append(
                    (
                        "Judge (Reconcile)",
                        reconcile_res.model or cfg.pipeline.judge,
                        reconcile_res.usage,
                        reconcile_res.elapsed_s,
                        reconcile_res.rounds_used,
                    )
                )
                reconcile_clean = ""
                if reconcile_res.ok:
                    reconcile_clean = strip_leading_review_preamble(
                        sanitize_markdown(reconcile_res.body, repo_root=cfg.repository.clone_dir)
                    ).strip()
                reconcile_ran_ok = bool(reconcile_res.ok and reconcile_clean)
                repro_summary = replace(
                    repro_summary,
                    reconcile_usage=reconcile_res.usage,
                    reconcile_elapsed_s=reconcile_res.elapsed_s,
                    reconcile_rounds=reconcile_res.rounds_used,
                    reconcile_ok=reconcile_ran_ok,
                )
                if reconcile_ran_ok:
                    clean_body = reconcile_clean
                    help_wanted = detect_help_wanted(clean_body)
                    cycle_events.append(_format_stage_summary("Judge (Reconcile)", reconcile_res))
                    _log_pipeline(
                        f"PR #{pr.number}: {_format_stage_summary('Judge (Reconcile)', reconcile_res)}",
                        extra_secrets,
                    )
                else:
                    fail_msg = redact_secrets(reconcile_res.error or "empty response", extra_secrets)
                    _log_pipeline(
                        f"PR #{pr.number}: Judge (Reconcile) failed (fail-open to Pass 1): {fail_msg}",
                        extra_secrets,
                    )
                    cycle_events.append("reconcile: failed (fail-open to Pass 1)")
                    if repro_summary.disproved_count > 0 or repro_summary.breaker_hits_count > 0:
                        detail_bits: list[str] = []
                        if repro_summary.disproved_count > 0:
                            detail_bits.append(
                                f"disproved {repro_summary.disproved_count} finding(s)"
                            )
                        if repro_summary.breaker_hits_count > 0:
                            detail_bits.append(
                                f"Active Breaker found {repro_summary.breaker_hits_count} actionable hit(s)"
                            )
                        banners.append(
                            f"> ⚠️ **Warning** (reconciliation fallback): Phase 3b "
                            f"{' and '.join(detail_bits)}, but Judge Pass 2 reconciliation failed; "
                            "showing un-reconciled Pass 1 draft."
                        )

            if reconcile_ran_ok:
                repro_confirmed_by_judge = bool(
                    re.search(
                        r"\*\(\s*repro-verified\s*\)\*",
                        strip_code_fences(strip_details_blocks(clean_body)),
                        re.IGNORECASE,
                    )
                )
            else:
                repro_confirmed_by_judge = any(
                    r.outcome in ("REPRODUCED_REGRESSION", "REPRODUCED_NEW_API")
                    for r in repro_summary.results
                )
            if repro_summary.verified_count > 0 and repro_confirmed_by_judge:
                help_wanted = True

            if repro_summary.security_hold:
                for hold_item in repro_summary.security_hold_reasons:
                    clean_r = redact_secrets(str(hold_item or "").strip(), extra_secrets)
                    if clean_r and clean_r not in hold_reasons_acc:
                        hold_reasons_acc.append(clean_r)
                if not hold_reasons_acc:
                    hold_reasons_acc.append("Security-sensitive repro detected in Phase 3b")

            if repro_summary.breaker_ran:
                ab_event_summary = (
                    f"planned={repro_summary.breaker_probes_planned}, "
                    f"executed={repro_summary.breaker_probes_executed}, "
                    f"hits={repro_summary.breaker_hits_count}, "
                    f"seeds_harvested={repro_summary.breaker_seeds_harvested}, "
                    f"ok={str(repro_summary.breaker_ok).lower()}"
                )
                cycle_events.append(f"active_breaker: {ab_event_summary}")
                ab_err_part = (
                    f", error={repro_summary.breaker_error}"
                    if repro_summary.breaker_error
                    else ""
                )
                _log_pipeline(
                    f"PR #{pr.number}: Phase 3b Active Breaker summary: {ab_event_summary} "
                    f"(llm={repro_summary.breaker_elapsed_s:.1f}s{ab_err_part}).",
                    extra_secrets,
                )

            repro_event_summary = (
                f"ran={str(repro_summary.ran).lower()}, "
                f"verified={repro_summary.verified_count}, "
                f"disproved={repro_summary.disproved_count}, "
                f"pre_existing={repro_summary.pre_existing_count}, "
                f"inconclusive={repro_summary.inconclusive_count}"
            )
            cycle_events.append(f"repro: {repro_event_summary}")
            if repro_summary.results or repro_summary.error or repro_summary.ran or not repro_summary.writer_ok:
                err_part = f", error={repro_summary.error}" if repro_summary.error else ""
                _log_pipeline(
                    f"PR #{pr.number}: Phase 3b Repro Verifier summary: {repro_event_summary} "
                    f"(writer={repro_summary.writer_elapsed_s:.1f}s, "
                    f"worker={repro_summary.total_worker_elapsed_s:.1f}s{err_part}).",
                    extra_secrets,
                )
                for idx, finding in enumerate(repro_summary.results, start=1):
                    if finding.outcome not in ("REPRODUCED_REGRESSION", "REPRODUCED_NEW_API"):
                        if finding.security_sensitive:
                            reason_suffix = " (details withheld: security_sensitive)"
                        else:
                            raw_reason = finding.head_summary or finding.base_summary or ""
                            clean_reason = " ".join(redact_secrets(raw_reason, extra_secrets).split())
                            if len(clean_reason) > 240:
                                clean_reason = clean_reason[:237] + "..."
                            reason_suffix = f": {clean_reason}" if clean_reason else ""
                        src_tag = (
                            f"[breaker:{finding.probe_kind or 'probe'}] "
                            if finding.source == "active_breaker"
                            else ""
                        )
                        _log_pipeline(
                            f"PR #{pr.number}: Phase 3b finding {idx} {src_tag}[{finding.severity}] "
                            f"{finding.finding_title} -> {finding.outcome} "
                            f"(attempts={finding.attempts}, elapsed={finding.elapsed_s:.1f}s){reason_suffix}",
                            extra_secrets,
                        )
            elif should_trigger_repro:
                _log_pipeline(
                    f"PR #{pr.number}: Phase 3b Repro Verifier skipped (0 executable candidate findings).",
                    extra_secrets,
                )
        except Exception as exc:
            err_3b = redact_secrets(str(exc), extra_secrets)
            _log_pipeline(
                f"PR #{pr.number}: Phase 3b Repro Verifier failed (fail-open to Pass 1): {err_3b}",
                extra_secrets,
            )
            cycle_events.append(f"repro: error (fail-open to Pass 1: {err_3b})")
            if repro_summary is not None and repro_summary.security_hold:
                for hold_err_item in repro_summary.security_hold_reasons:
                    clean_r = redact_secrets(str(hold_err_item or "").strip(), extra_secrets)
                    if clean_r and clean_r not in hold_reasons_acc:
                        hold_reasons_acc.append(clean_r)
                if not hold_reasons_acc:
                    hold_reasons_acc.append("Security-sensitive repro detected in Phase 3b")

    return repro_summary, clean_body, help_wanted, repro_confirmed_by_judge, hold_reasons_acc


def _run_phase4_citation_verify(
    cfg: BotConfig,
    pr: PullRequestInfo,
    payload: DiffPayload,
    *,
    judge_res: StageResult | None,
    backend_test: ReviewerBackend | None,
    backend_judge: ReviewerBackend,
    clean_body: str,
    has_verified_repro: bool,
    stages: list[tuple[str, str, TokenUsage, float, int]],
    extra_secrets: Sequence[str],
    cycle_events: list[str],
) -> tuple[str, StageResult | None]:
    """Phase 4: deterministic citation verifier and optional 1-turn citation repair."""
    repair_res: StageResult | None = None
    if judge_res is not None and judge_res.ok and cfg.repository.clone_dir.is_dir():
        citation_issues = verify_review_citations(
            clean_body,
            repo_root=cfg.repository.clone_dir,
            head_sha=pr.head_sha,
            diff_text=payload.diff,
        )
        if citation_issues:
            mismatch_block = format_citation_mismatches_for_repair(citation_issues)
            repair_user = (
                f"<draft_review>\n{escape_tags(clean_body)}\n</draft_review>\n\n"
                f"<citation_mismatches>\n{escape_tags(mismatch_block)}\n</citation_mismatches>\n"
            )
            repair_backend = backend_test if backend_test is not None else backend_judge
            repair_backend_name = (
                cfg.pipeline.test_auditor if backend_test is not None else cfg.pipeline.judge
            )
            req_repair = StageRequest(
                stage_name="Judge (Citation Repair)",
                mode="synthesize",
                system_prompt=CITATION_REPAIR_SYSTEM_PROMPT,
                user_content=repair_user,
                repo_root=cfg.repository.clone_dir,
                work_dir=cfg.repository.work_dir,
                max_rounds=2,
                soft_timeout_s=min(180.0, cfg.pipeline.judge_soft_timeout_s),
                hard_timeout_s=min(240.0, cfg.pipeline.judge_hard_timeout_s),
            )
            initial_issues_summary = format_citation_issues_compact(citation_issues)
            cycle_events.append(
                f"citation_verify: {len(citation_issues)} mismatch(es) [{initial_issues_summary}]"
            )
            _log_pipeline(
                f"PR #{pr.number}: citation verifier detected {len(citation_issues)} mismatch(es) "
                f"[{initial_issues_summary}]; running Judge (Citation Repair) ({repair_backend_name})...",
                extra_secrets,
            )
            repair_res = _run_stage_safe(repair_backend, req_repair, extra_secrets=extra_secrets)
            stages.append(
                (
                    "Judge (Citation Repair)",
                    repair_res.model or repair_backend_name,
                    repair_res.usage,
                    repair_res.elapsed_s,
                    repair_res.rounds_used,
                )
            )
            if repair_res.ok and repair_res.body:
                repaired_clean = strip_leading_review_preamble(
                    sanitize_markdown(repair_res.body, repo_root=cfg.repository.clone_dir)
                ).strip()
                repaired_clean = strip_provenance_tags(
                    repaired_clean,
                    keep_repro_verified=has_verified_repro,
                    keep_dynamic_tags=True,
                )
                after_issues = verify_review_citations(
                    repaired_clean,
                    repo_root=cfg.repository.clone_dir,
                    head_sha=pr.head_sha,
                    diff_text=payload.diff,
                )
                accepted, reject_reason = _validate_citation_repair(
                    clean_body,
                    repaired_clean,
                    citation_issues,
                    after_issues,
                )
                if accepted:
                    fixed_count = len(citation_issues) - len(after_issues)
                    clean_body = repaired_clean
                    cycle_events.append(
                        f"citation_repair: fixed {fixed_count}/{len(citation_issues)} mismatch(es) "
                        f"(remaining={len(after_issues)})"
                    )
                    rem_suffix = ""
                    if after_issues:
                        rem_summary = format_citation_issues_compact(after_issues)
                        cycle_events.append(f"citation_repair_remaining: {rem_summary}")
                        rem_suffix = f"; remaining: {rem_summary}"
                    _log_pipeline(
                        f"PR #{pr.number}: {_format_stage_summary('Judge (Citation Repair)', repair_res)} "
                        f"[fixed {fixed_count}/{len(citation_issues)}{rem_suffix}]",
                        extra_secrets,
                    )
                else:
                    cycle_events.append(
                        f"citation_repair: rejected ({reject_reason}; fail-open to original)"
                    )
                    _log_pipeline(
                        f"PR #{pr.number}: Judge (Citation Repair) rejected ({reject_reason}); "
                        "keeping original review.",
                        extra_secrets,
                    )
            else:
                fail_msg = redact_secrets(repair_res.error or "empty response", extra_secrets)
                cycle_events.append("citation_repair: failed (fail-open to original)")
                _log_pipeline(
                    f"PR #{pr.number}: Judge (Citation Repair) failed (fail-open to original): {fail_msg}",
                    extra_secrets,
                )
    return clean_body, repair_res


def run_review_pipeline(
    cfg: BotConfig,
    pr: PullRequestInfo,
    *,
    backend_overrides: Mapping[str, ReviewerBackend] | None = None,
    sync_clone: bool = True,
    system_prompt: str = SYSTEM_PROMPT,
    synthesizer_prompt: str = SYNTHESIZER_PROMPT,
    skip_preflight: bool = False,
    ci_status: str = "",
    conflict_resolution: str = "",
    overlapping_open_prs: str = "",
    previous_review_delta: str = "",
    overlap_summary: str = "",
    test_system_prompt: str = TEST_HARNESS_SYSTEM_PROMPT,
    checklist_system_prompt: str | None = None,
    challenger_system_prompt: str | None = None,
    worker_client: AuditWorkerClient | None = None,
    repo_url: str = "",
    worker_repo_url: str = "",
    worker_base_sha: str = "",
    worker_head_sha: str = "",
    worker_patch_text: str = "",
    worker_fallback_repo_url: str = "",
    worker_fallback_base_sha: str = "",
    worker_fallback_head_sha: str = "",
    allow_dynamic: bool = False,
    dynamic_result_override: DynamicVerificationResult | None = None,
    dynamic_repo_url: str = "",
    dynamic_base_sha: str = "",
    dynamic_head_sha: str = "",
    dynamic_patch_text: str = "",
    abort_on_target_compile_fail: bool = False,
    extra_secrets: Sequence[str] = (),
    persist_private_repro: bool = True,
) -> PipelineResult:
    """Run multi-pass Audit Panel (A + B + optional C + optional Test) -> Judge -> optional Challenger -> Phase 3b -> Phase 4."""
    cycle_events: list[str] = []
    backend_a = _resolve_backend(cfg.pipeline.audit_a, cfg, backend_overrides)
    backend_b = _resolve_backend(cfg.pipeline.audit_b, cfg, backend_overrides)
    backend_judge = _resolve_backend(cfg.pipeline.judge, cfg, backend_overrides)
    backend_checklist = (
        _resolve_backend(cfg.pipeline.checklist_auditor, cfg, backend_overrides)
        if cfg.pipeline.checklist_auditor
        else None
    )
    backend_test = (
        _resolve_backend(cfg.pipeline.test_auditor, cfg, backend_overrides)
        if cfg.pipeline.test_auditor
        else None
    )
    backend_challenger = (
        _resolve_backend(cfg.pipeline.challenger, cfg, backend_overrides)
        if cfg.pipeline.challenger
        else None
    )

    is_pre_merge_audit = (
        system_prompt == PRE_MERGE_SYSTEM_PROMPT
        or synthesizer_prompt == PRE_MERGE_SYNTHESIZER_PROMPT
    )
    eff_checklist_prompt = (
        checklist_system_prompt
        if checklist_system_prompt is not None
        else (
            PRE_MERGE_CHECKLIST_AUDITOR_SYSTEM_PROMPT
            if is_pre_merge_audit
            else CHECKLIST_AUDITOR_SYSTEM_PROMPT
        )
    )
    eff_challenger_prompt = (
        challenger_system_prompt
        if challenger_system_prompt is not None
        else (
            PRE_MERGE_CHALLENGER_SYSTEM_PROMPT
            if is_pre_merge_audit
            else CHALLENGER_SYSTEM_PROMPT
        )
    )

    effective_worker = worker_client
    if effective_worker is None and cfg.audit_worker is not None and cfg.audit_worker.url:
        effective_worker = AuditWorkerClient(cfg.audit_worker)

    if not skip_preflight:
        preflight_ok, preflight_results = run_preflight_checks(
            cfg,
            backend_overrides=backend_overrides,
            force=False,
            worker_client=effective_worker,
        )
        if not preflight_ok:
            reasons = [
                f"{r.backend_name}: {r.reason or r.summary or 'credit/quota check failed'}"
                for r in preflight_results
                if not r.ok
            ]
            llm_quota_failed = any(
                (not r.ok) and r.backend_name not in ("audit_worker", "checklists_dir")
                for r in preflight_results
            )
            prefix = (
                "Pre-audit credit/quota check failed: "
                if llm_quota_failed
                else "Pre-audit preflight check failed: "
            )
            msg = redact_secrets(prefix + "; ".join(reasons), extra_secrets)
            _log_pipeline(f"PR #{pr.number}: {msg}", extra_secrets)
            cycle_events.append("preflight: failed")
            return PipelineResult(
                pr_number=pr.number,
                degraded=True,
                ok=False,
                error=msg,
                preflight_failed=True,
                quota_blocked=llm_quota_failed,
                bot_cycle_events=tuple(cycle_events),
                worker_build=_get_worker_build_label(effective_worker),
            )
        cycle_events.append("preflight: ok")

    # Phase 0: Detached clone, diff context, static/RAG worker, and dynamic verification
    phase0 = _run_phase0_context_and_dynamic(
        cfg,
        pr,
        sync_clone=sync_clone,
        ci_status=ci_status,
        conflict_resolution=conflict_resolution,
        overlapping_open_prs=overlapping_open_prs,
        worker_client=effective_worker,
        repo_url=repo_url,
        worker_repo_url=worker_repo_url,
        worker_base_sha=worker_base_sha,
        worker_head_sha=worker_head_sha,
        worker_patch_text=worker_patch_text,
        worker_fallback_repo_url=worker_fallback_repo_url,
        worker_fallback_base_sha=worker_fallback_base_sha,
        worker_fallback_head_sha=worker_fallback_head_sha,
        allow_dynamic=allow_dynamic,
        dynamic_result_override=dynamic_result_override,
        dynamic_repo_url=dynamic_repo_url,
        dynamic_base_sha=dynamic_base_sha,
        dynamic_head_sha=dynamic_head_sha,
        dynamic_patch_text=dynamic_patch_text,
        abort_on_target_compile_fail=abort_on_target_compile_fail,
        extra_secrets=extra_secrets,
        cycle_events=cycle_events,
    )
    worker_build = _get_worker_build_label(phase0.effective_worker)
    if phase0.abort_result is not None:
        if worker_build and not phase0.abort_result.worker_build:
            return replace(phase0.abort_result, worker_build=worker_build)
        return phase0.abort_result

    # Phase 1: Audit Panel (Audit A + Audit B + optional Checklist Auditor + optional Test Auditor)
    phase1 = _run_phase1_audit_panel(
        cfg,
        pr,
        phase0,
        backend_a=backend_a,
        backend_b=backend_b,
        backend_checklist=backend_checklist,
        backend_test=backend_test,
        system_prompt=system_prompt,
        checklist_system_prompt=eff_checklist_prompt,
        test_system_prompt=test_system_prompt,
        extra_secrets=extra_secrets,
        cycle_events=cycle_events,
    )
    if phase1.abort_result is not None:
        if worker_build and not phase1.abort_result.worker_build:
            return replace(phase1.abort_result, worker_build=worker_build)
        return phase1.abort_result

    # Phase 2: Judge Pass 1 + Post-Judge Challenger + Conditional Judge Pass 1b (Challenge Reconcile)
    phase2 = _run_phase2_judge_and_challenger(
        cfg,
        pr,
        phase0,
        phase1,
        backend_judge=backend_judge,
        backend_challenger=backend_challenger,
        synthesizer_prompt=synthesizer_prompt,
        challenger_system_prompt=eff_challenger_prompt,
        previous_review_delta=previous_review_delta,
        is_pre_merge=is_pre_merge_audit,
        extra_secrets=extra_secrets,
        cycle_events=cycle_events,
    )
    if phase2.abort_result is not None:
        if worker_build and not phase2.abort_result.worker_build:
            return replace(phase2.abort_result, worker_build=worker_build)
        return phase2.abort_result

    payload = phase0.payload
    worker_res = phase0.worker_res
    dyn_res = phase0.dyn_res
    audit_a = phase1.audit_a
    audit_b = phase1.audit_b
    if audit_a is None or audit_b is None:
        raise RuntimeError("Phase 1 completed without Audit A or Audit B result.")
    checklist_res = phase1.checklist_auditor
    test_res = phase1.test_auditor
    matched_checklists = phase1.matched_checklists
    judge_res = phase2.judge
    challenger_res = phase2.challenger
    challenge_reconcile_res = phase2.challenge_reconcile
    clean_body = phase2.clean_body
    help_wanted = phase2.help_wanted
    stages = phase2.stages if phase2.stages is not None else []
    banners = phase2.banners if phase2.banners is not None else []
    degraded = phase2.degraded

    # Phase 3b: Bounded PoC Repro Verifier + Judge Pass 2 Reconciliation
    repro_summary, clean_body, help_wanted, repro_confirmed_by_judge, hold_reasons_acc = (
        _run_phase3b_repro(
            cfg,
            pr,
            phase0,
            judge_res=judge_res,
            backend_judge=backend_judge,
            backend_overrides=backend_overrides,
            synthesizer_prompt=synthesizer_prompt,
            previous_review_delta=previous_review_delta,
            clean_body=clean_body,
            help_wanted=help_wanted,
            stages=stages,
            banners=banners,
            allow_dynamic=allow_dynamic,
            is_pre_merge=is_pre_merge_audit,
            audit_a=audit_a,
            audit_b=audit_b,
            checklist_auditor=checklist_res,
            test_auditor=test_res,
            challenger=challenger_res,
            repo_url=repo_url,
            worker_repo_url=worker_repo_url,
            worker_base_sha=worker_base_sha,
            worker_head_sha=worker_head_sha,
            worker_patch_text=worker_patch_text,
            dynamic_repo_url=dynamic_repo_url,
            dynamic_base_sha=dynamic_base_sha,
            dynamic_head_sha=dynamic_head_sha,
            dynamic_patch_text=dynamic_patch_text,
            extra_secrets=extra_secrets,
            cycle_events=cycle_events,
        )
    )

    security_hold = bool(hold_reasons_acc)
    security_hold_reason = "; ".join(hold_reasons_acc)
    if security_hold:
        cycle_events.append(f"security_hold: true ({redact_secrets(security_hold_reason, extra_secrets)})")

    has_verified_repro = bool(
        repro_summary is not None
        and repro_summary.verified_count > 0
        and repro_confirmed_by_judge
    )
    clean_body = strip_provenance_tags(
        clean_body,
        keep_repro_verified=has_verified_repro,
        keep_dynamic_tags=True,
    )

    # Phase 4: Deterministic Citation Verifier + Optional 1-Turn Repair
    clean_body, repair_res = _run_phase4_citation_verify(
        cfg,
        pr,
        payload,
        judge_res=judge_res,
        backend_test=backend_test,
        backend_judge=backend_judge,
        clean_body=clean_body,
        has_verified_repro=has_verified_repro,
        stages=stages,
        extra_secrets=extra_secrets,
        cycle_events=cycle_events,
    )

    if dyn_res is not None:
        if not dyn_res.ok and not dyn_res.ran:
            unavailable_err = redact_secrets(dyn_res.error or "dynamic verification worker unreachable", extra_secrets)
            banners.insert(0, f"> ⚠️ **Dynamic Verification Unavailable:** {unavailable_err}")
        elif dyn_res.ran and not dyn_res.all_passed:
            help_wanted = True
            fail_summary = redact_secrets(
                dyn_res.failure_summary or dyn_res.error or "dynamic verification failed",
                extra_secrets,
            )
            banners.insert(0, f"> ❌ **Dynamic Verification Failed:** {fail_summary}")
        else:
            dyn_chip = format_dynamic_callout_chip(
                redact_secrets(dyn_res.summary_line or "", extra_secrets),
                ok=dyn_res.ok,
                ran=dyn_res.ran,
                all_passed=dyn_res.all_passed,
                survivors_count=dyn_res.survivors_count,
                uncovered_lines_count=dyn_res.uncovered_lines_count,
            )
            if dyn_chip:
                clean_body = inject_dynamic_callout(clean_body, dyn_chip)
    if overlap_summary:
        clean_body = ensure_overlap_callout(clean_body, overlap_summary)
    banner = "\n".join(banners)

    if repro_summary is not None and not security_hold and has_verified_repro:
        verified_repro_md = format_verified_repro_details_markdown(
            repro_summary,
            repo_root=cfg.repository.clone_dir,
            extra_secrets=extra_secrets,
            reconciled_body=clean_body,
        )
        if verified_repro_md:
            clean_body = f"{clean_body}\n\n{verified_repro_md}"

    summary_parts: list[str] = []
    if worker_res is not None:
        if worker_res.ok:
            summary_parts.append(
                f"*Companion worker (`audit_worker`): static ({worker_res.changed_prod_functions_count} prod fn(s), "
                f"{worker_res.candidate_tests_count} candidate test(s)) + "
                f"RAG ({worker_res.rag_matches_count} historical bug(s)) in {worker_res.elapsed_s:.1f}s.*"
            )
        else:
            summary_parts.append("*Companion worker (`audit_worker`): unavailable (fail-open).*")
    if dyn_res is not None:
        if dyn_res.ran and dyn_res.summary_line:
            summary_parts.append(f"*Dynamic verification: {dyn_res.summary_line}*")
        elif not dyn_res.ok and not dyn_res.ran:
            summary_parts.append("*Dynamic verification: unavailable (fail-open).*")
        elif dyn_res.ok and not dyn_res.ran and dyn_res.summary_line:
            summary_parts.append(f"*Dynamic verification: {dyn_res.summary_line}*")
        if dyn_res.ran:
            deep_bits: list[str] = []
            if (
                dyn_res.mutation_markdown
                or dyn_res.survivors_count > 0
                or dyn_res.mutation_untested > 0
                or dyn_res.mutation_aborted
            ):
                mut_bit = f"{dyn_res.survivors_count} surviving mutant(s)"
                if dyn_res.mutation_untested > 0 and dyn_res.mutation_aborted:
                    mut_bit += f" (incomplete: {dyn_res.mutation_untested} untested, aborted)"
                elif dyn_res.mutation_untested > 0:
                    mut_bit += f" (incomplete: {dyn_res.mutation_untested} untested)"
                elif dyn_res.mutation_aborted:
                    mut_bit += " (aborted)"
                deep_bits.append(mut_bit)
            if dyn_res.coverage_markdown or dyn_res.uncovered_lines_count > 0:
                deep_bits.append(f"{dyn_res.uncovered_lines_count} uncovered changed line(s)")
            if deep_bits:
                summary_parts.append(f"*Deep assurance: {', '.join(deep_bits)}.*")
    worker_summary = "\n".join(summary_parts)
    stats_table = format_combined_stats_table(stages, worker_summary=worker_summary)
    final_markdown = assemble_review_markdown(
        clean_body,
        stats_table,
        banner=banner,
        max_chars=cfg.pipeline.max_comment_chars,
        repo_root=cfg.repository.clone_dir,
        extra_secrets=extra_secrets,
    )
    if degraded:
        cycle_events.append("degraded_fallback: true")

    private_repro_path: Path | None = None
    if security_hold and persist_private_repro:
        eff_pr_num = (
            pr.number
            if (isinstance(pr.number, int) and not isinstance(pr.number, bool) and pr.number > 0)
            else None
        )
        hold_id = generate_hold_id(pr_number=eff_pr_num, head_sha=pr.head_sha)
        private_repro_path = persist_private_repro_bundle(
            cfg.repository.work_dir,
            hold_id=hold_id,
            target_repo=cfg.repository.owner_repo,
            source_kind="pipeline_hold",
            pr_number=eff_pr_num,
            head_sha=pr.head_sha,
            base_sha=pr.base_sha,
            title=pr.title,
            url=pr.url,
            audit_markdown=final_markdown,
            help_wanted=help_wanted,
            degraded=degraded,
            security_hold_reasons=hold_reasons_acc,
            repro_summary=repro_summary,
            publish_metadata={
                "pr_number": eff_pr_num,
                "head_sha": pr.head_sha,
                "base_sha": pr.base_sha,
                "owner_repo": cfg.repository.owner_repo,
            },
            dynamic_result=dyn_res,
            repo_root=cfg.repository.clone_dir,
            extra_secrets=extra_secrets,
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
        test_auditor=test_res,
        checklist_auditor=checklist_res,
        challenger=challenger_res,
        challenge_reconcile=challenge_reconcile_res,
        matched_checklists=matched_checklists,
        payload=payload,
        worker_result=worker_res,
        dynamic_result=dyn_res,
        bot_cycle_events=tuple(cycle_events),
        repro_result=repro_summary,
        security_hold=security_hold,
        security_hold_reason=security_hold_reason,
        security_hold_reasons=tuple(hold_reasons_acc),
        private_repro_path=private_repro_path,
        citation_repair=repair_res,
        worker_build=worker_build,
    )
