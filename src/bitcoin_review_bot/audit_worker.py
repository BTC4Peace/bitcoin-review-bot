"""Pure-stdlib HTTP client and deterministic Markdown formatters for bitcoin-audit-worker."""

from __future__ import annotations

import json
import math
import re
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import AuditWorkerConfig, resolve_secret
from bitcoin_review_bot.fs_utils import truncate_utf8
from bitcoin_review_bot.http_client import get_json, post_json
from bitcoin_review_bot.models import (
    DynamicVerificationResult,
    PreflightResult,
    WorkerAnalysisResult,
    WorkerReproResult,
)

ADVISORY_DYNAMIC_SUITES: frozenset[str] = frozenset(
    {"mutation_test", "fuzz_coverage", "clang_tidy"}
)
_WAITING_JOB_STATUSES: frozenset[str] = frozenset({"queued", "warming"})
_ACTIVE_JOB_STATUSES: frozenset[str] = frozenset({"queued", "warming", "running", "pending"})
_TERMINAL_JOB_STATUSES: frozenset[str] = frozenset({"completed", "failed", "timed_out"})
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS = 12
_MAX_TRANSIENT_POLL_BACKOFF_S = 30.0
_POLL_ERROR_LOG_INTERVAL_S = 60.0
MAX_REPRO_SINGLE_RUN_TIMEOUT_S = 300.0
_LEGACY_CRASH_TAIL_RE = re.compile(
    r"(?:(?:Address|UndefinedBehavior|Thread|Memory|Leak|HWAddress)Sanitizer(?::|[ \t]+CHECK failed\b)|"
    r"(?:ERROR|SUMMARY):[ \t]*libFuzzer:(?![ \t]*timeout\b)[ \t]*\S|"
    r"(?:(?:^|[\r\n])[ \t]*|:[ \t]+)`(?=[ \t]*[^`\s])[^`\r\n]+`[ \t]+check failed\b|"
    r"(?:^|\s|[/\\])(?:src|test)[/\\][^\s:]{1,256}\.(?:cpp|cc|cxx|c|h|hpp|hh):\d+[ \t]+\S[^\r\n]{0,1023}:[ \t]+unreachable\.|"
    r"SEGV on unknown address|DEADLYSIGNAL|runtime error:|"
    r"Invalid (?:read|write) of size|Use of uninitialised value)",
    re.IGNORECASE,
)


def _has_real_fuzz_or_valgrind_failure(
    suite: Mapping[str, Any],
    items: Sequence[Mapping[str, Any]],
) -> bool:
    """Return True if fuzz_smoke/valgrind_fuzz has a genuine non-OOM, non-timeout failure."""
    if "nondeterminism_ok" in suite and not bool(suite.get("nondeterminism_ok", True)):
        return True
    suite_to = bool(suite.get("timed_out", False))
    suite_oom = bool(suite.get("oom_guarded", False)) or "[OOM-GUARD]" in str(
        suite.get("failure_tail") or ""
    )
    for item in items:
        min_rep = item.get("minimized_reproducer")
        if isinstance(min_rep, Mapping) and bool(min_rep.get("reproduced", False)):
            return True
        if bool(item.get("ok", False)):
            continue
        tail_s = str(item.get("failure_tail") or "")
        item_oom = bool(item.get("oom_guarded", False)) or "[OOM-GUARD]" in tail_s
        item_to = bool(item.get("timed_out", False))
        if item_oom or item_to:
            continue
        if (suite_to and "timed_out" not in item) or (suite_oom and "oom_guarded" not in item):
            if _LEGACY_CRASH_TAIL_RE.search(tail_s):
                return True
            continue
        return True
    return False


def _transient_poll_backoff_s(consecutive_errors: int, poll_interval: float) -> float:
    """Compute bounded exponential backoff for transient worker poll failures."""
    base = max(0.01, float(poll_interval))
    exp = min(max(0, int(consecutive_errors) - 1), 10)
    return min(_MAX_TRANSIENT_POLL_BACKOFF_S, base * (2**exp))


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_opt_mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _is_transient_poll_error(err_text: str) -> bool:
    """Return True if a polling error is a transient network or 429/5xx HTTP failure."""
    m = _HTTP_CODE_RE.match(err_text.strip())
    if m:
        code = int(m.group(1))
        return code == 429 or 500 <= code < 600
    # Non-HTTP exceptions (URLError, OSError, connection reset, etc.) are transient.
    return True


def _log_worker(message: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{ts}] audit_worker: {redact_secrets(message)}", file=sys.stdout, flush=True)

_TRUNCATION_NOTICE = "\n... [truncated]"
_HTTP_CODE_RE = re.compile(r"^HTTP\s+(\d{3}):\s*(.*)$", re.DOTALL)
_INDEXING_FIELD_RE = re.compile(r'"(?:status|state)"\s*:\s*"indexing"', re.IGNORECASE)
_BUSY_FIELD_RE = re.compile(r'"(?:status|state)"\s*:\s*"busy"|"retryable"\s*:\s*true', re.IGNORECASE)
_ERROR_FIELD_RE = re.compile(r'"(?:status|state)"\s*:\s*"error"', re.IGNORECASE)
_ANALYZE_BUSY_WAIT_CAP_S = 600.0
_ANALYZE_BUSY_POLL_INTERVAL_S = 10.0


def _classify_waitable_analyze_error(err_text: str) -> str | None:
    """Return a wait reason when POST /v1/analyze failed due to worker indexing or git sync."""
    m = _HTTP_CODE_RE.match(err_text.strip())
    if not m or int(m.group(1)) != 503:
        return None
    body = m.group(2)
    if _ERROR_FIELD_RE.search(body):
        return None
    low = body.lower()
    if _INDEXING_FIELD_RE.search(body) or "rag index is not ready" in low:
        return "RAG indexing"
    if _BUSY_FIELD_RE.search(body) or "git clone/sync" in low:
        return "git clone/sync in progress"
    return None


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without breaking multibyte characters."""
    return truncate_utf8(text, max_bytes, suffix=_TRUNCATION_NOTICE)


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _as_str_list(val: Any) -> list[str]:
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes, bytearray)):
        return []
    return [str(item) for item in val if item is not None and str(item).strip()]


def _extract_candidate_test_ids(raw_entries: Any) -> tuple[str, ...]:
    if not isinstance(raw_entries, Sequence) or isinstance(raw_entries, (str, bytes, bytearray)):
        return ()
    seen: dict[str, None] = {}
    for item in raw_entries:
        if isinstance(item, Mapping):
            tid = str(item.get("test_id") or "").strip()
        elif isinstance(item, str):
            tid = item.strip()
        else:
            tid = ""
        if tid and tid not in seen:
            seen[tid] = None
    return tuple(seen.keys())


def _fence_for_text(text: str) -> str:
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _single_line_text(text: str) -> str:
    """Collapse newlines and control characters to single spaces for safe Markdown list items."""
    return " ".join(re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(text or "")).split())


def _inline_code(text: str) -> str:
    """CommonMark-safe inline code span with newlines/control chars collapsed."""
    clean = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(text or "")).strip()
    if not clean:
        return "``"
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", clean)), default=0)
    fence = "`" * (longest + 1)
    if clean.startswith("`") or clean.endswith("`") or (clean.startswith(" ") and clean.endswith(" ")):
        return f"{fence} {clean} {fence}"
    return f"{fence}{clean}{fence}"


def _format_guards_and_blast_radius(data: Mapping[str, Any], budget_bytes: int) -> str:
    """Format Mode A (uncompiled #ifdef guards) and Mode B (CMake blast radius) within budget_bytes."""
    if budget_bytes <= 0:
        return ""
    mode_a_lines: list[str] = []
    mode_b_lines: list[str] = []

    raw_guards = data.get("uncompiled_guards")
    if (
        isinstance(raw_guards, Sequence)
        and not isinstance(raw_guards, (str, bytes, bytearray))
        and raw_guards
    ):
        guard_items = [g for g in raw_guards if isinstance(g, Mapping)]
        if guard_items:
            mode_a_lines.append("### Uncompiled #ifdef Guards")
            for guard in guard_items[:15]:
                g_file = str(guard.get("file") or "").strip()
                g_start = _safe_int(guard.get("start_line", 0))
                g_end = _safe_int(guard.get("end_line", 0))
                g_cond = str(guard.get("condition") or "").strip()
                g_rel = _single_line_text(str(guard.get("relation") or ""))
                g_chg_raw = guard.get("changed_lines")
                loc = (
                    _inline_code(f"{g_file}:{g_start}-{g_end}")
                    if g_file and g_end > g_start
                    else (_inline_code(f"{g_file}:{g_start}") if g_file else f"line {g_start}")
                )
                rel_tag = f" [{g_rel}]" if g_rel else ""
                cond_part = f" ({_inline_code(g_cond)})" if g_cond else ""
                chg_part = ""
                if (
                    isinstance(g_chg_raw, Sequence)
                    and not isinstance(g_chg_raw, (str, bytes, bytearray))
                    and g_chg_raw
                ):
                    chg_strs = [str(_safe_int(ln)) for ln in list(g_chg_raw)[:8]]
                    chg_part = f" changed_lines=[{', '.join(chg_strs)}]"
                mode_a_lines.append(f"- {loc}{rel_tag}{cond_part}{chg_part}")

    blast = _as_opt_mapping(data.get("cmake_blast_radius"))
    if blast:
        b_files = _as_str_list(blast.get("cmake_files"))
        b_flags = _as_str_list(blast.get("added_flags"))
        b_triggers = _as_str_list(blast.get("config_triggers"))
        b_cmakedefs = _as_str_list(blast.get("cmakedefine_changes"))
        raw_cats = blast.get("uncompiled_guard_categories")
        b_cats = (
            [c for c in raw_cats if isinstance(c, Mapping)]
            if isinstance(raw_cats, Sequence) and not isinstance(raw_cats, (str, bytes, bytearray))
            else []
        )
        raw_leads = blast.get("heuristic_leads")
        b_leads = (
            [ld for ld in raw_leads if isinstance(ld, Mapping)]
            if isinstance(raw_leads, Sequence) and not isinstance(raw_leads, (str, bytes, bytearray))
            else []
        )
        if b_flags or b_triggers or b_cmakedefs or b_cats or b_leads:
            mode_b_lines.append("### Build-Flag Blast Radius")
            if b_files:
                mode_b_lines.append("- CMake files: " + ", ".join(_inline_code(p) for p in b_files[:10]))
            if b_flags:
                mode_b_lines.append("- Added flags: " + ", ".join(_inline_code(f) for f in b_flags[:20]))
            if b_triggers:
                mode_b_lines.append(
                    "- Config triggers: " + ", ".join(_inline_code(t) for t in b_triggers[:10])
                )
            if b_cmakedefs:
                mode_b_lines.append(
                    "- `#cmakedefine` changes: " + ", ".join(_inline_code(m) for m in b_cmakedefs[:15])
                )
            if b_cats:
                cat_bits: list[str] = []
                for cat in b_cats[:8]:
                    cname = str(cat.get("category") or "").strip()
                    ccount = _safe_int(cat.get("file_count", 0))
                    samples = _as_str_list(cat.get("sample_files"))
                    if not cname or ccount <= 0:
                        continue
                    sample_note = (
                        f"; e.g. {', '.join(_inline_code(s) for s in samples[:3])}"
                        if samples
                        else ""
                    )
                    cat_bits.append(f"{_inline_code(cname)} ({ccount} files{sample_note})")
                if cat_bits:
                    mode_b_lines.append("- Uncompiled guard footprint in `src/`: " + "; ".join(cat_bits))
            if b_leads:
                mode_b_lines.append("- Flag-targeted heuristic leads (verify via `read_file`):")
                for lead in b_leads[:10]:
                    l_file = str(lead.get("file") or "").strip()
                    l_line = _safe_int(lead.get("line", 0))
                    l_flag = str(lead.get("flag") or "").strip()
                    l_guard = str(lead.get("guard") or "").strip()
                    l_snip = str(lead.get("snippet") or "").strip()
                    l_loc = _inline_code(f"{l_file}:{l_line}") if l_file else f"line {l_line}"
                    meta_bits: list[str] = []
                    if l_flag:
                        meta_bits.append(_inline_code(l_flag))
                    if l_guard:
                        meta_bits.append(f"guard {_inline_code(l_guard)}")
                    meta_s = f" ({', '.join(meta_bits)})" if meta_bits else ""
                    snip_s = f": {_inline_code(l_snip)}" if l_snip else ""
                    mode_b_lines.append(f"  - {l_loc}{meta_s}{snip_s}")

    if not mode_a_lines and not mode_b_lines:
        return ""
    mode_a_text = "\n".join(mode_a_lines).strip()
    mode_b_text = "\n".join(mode_b_lines).strip()
    if mode_a_text and not mode_b_text:
        return _truncate_utf8(mode_a_text, budget_bytes)
    if mode_b_text and not mode_a_text:
        return _truncate_utf8(mode_b_text, budget_bytes)

    # Both sections present: reserve up to half of budget_bytes for Mode B so large Mode A
    # outputs cannot starve Build-Flag Blast Radius on mixed CMake + C++ PRs.
    combined = f"{mode_a_text}\n\n{mode_b_text}"
    if len(combined.encode("utf-8")) <= budget_bytes:
        return combined
    sep_bytes = 2
    if budget_bytes <= sep_bytes + 40:
        return _truncate_utf8(combined, budget_bytes)
    b_len = len(mode_b_text.encode("utf-8"))
    reserved_b = min(b_len, max(1, (budget_bytes - sep_bytes) // 2))
    a_budget = max(1, budget_bytes - sep_bytes - reserved_b)
    a_trunc = _truncate_utf8(mode_a_text, a_budget)
    b_budget = max(1, budget_bytes - sep_bytes - len(a_trunc.encode("utf-8")))
    b_trunc = _truncate_utf8(mode_b_text, b_budget)
    return _truncate_utf8(f"{a_trunc}\n\n{b_trunc}", budget_bytes)


def format_static_analysis(data: Mapping[str, Any] | None, max_bytes: int = 28_000) -> str:
    """Deterministically format worker static AST & test-mapping output within max_bytes UTF-8."""
    if data is None or not isinstance(data, Mapping) or max_bytes <= 0:
        return ""

    lines: list[str] = []
    analysis_complete = bool(data.get("analysis_complete", False))
    has_prod_cpp = bool(data.get("has_prod_cpp_changes", False))
    changed_prod_count = _safe_int(data.get("changed_prod_functions_count", 0))

    summary_parts = [
        f"analysis_complete={str(analysis_complete).lower()}",
        f"has_prod_cpp_changes={str(has_prod_cpp).lower()}",
        f"changed_prod_functions={changed_prod_count}",
    ]
    file_counts = data.get("file_counts_by_class")
    if isinstance(file_counts, Mapping) and file_counts:
        counts_str = ", ".join(
            f"{k}={_safe_int(v)}" for k, v in sorted(file_counts.items(), key=lambda kv: str(kv[0]))
        )
        summary_parts.append(f"files({counts_str})")
    lines.append(f"Summary: {'; '.join(summary_parts)}")

    warnings = _as_str_list(data.get("warnings"))
    if warnings:
        lines.append("Warnings: " + "; ".join(warnings))

    limitations = _as_str_list(data.get("analysis_limitations"))
    if limitations:
        lines.append("Limitations: " + "; ".join(limitations))

    affected_classes = _as_str_list(data.get("affected_classes"))
    if affected_classes:
        lines.append("Affected classes/scopes: " + ", ".join(f"`{c}`" for c in affected_classes))

    guard_budget = min(3072, max_bytes // 2)
    guard_block = _format_guards_and_blast_radius(data, guard_budget)
    if guard_block:
        lines.append("")
        lines.append(guard_block)

    changed_fns = data.get("changed_functions")
    if isinstance(changed_fns, Sequence) and not isinstance(changed_fns, (str, bytes, bytearray)) and changed_fns:
        lines.append("")
        lines.append("### Changed Functions")
        for fn in changed_fns:
            if not isinstance(fn, Mapping):
                continue
            file_path = str(fn.get("file") or "")
            name = str(fn.get("name") or fn.get("short_name") or "<unknown>")
            scope = str(fn.get("enclosing_scope") or "")
            kind = str(fn.get("kind") or "")
            start_line = _safe_int(fn.get("start_line", 0))
            end_line = _safe_int(fn.get("end_line", 0))
            rpc_name = str(fn.get("rpc_name") or "")
            changed_lines_raw = fn.get("changed_lines")
            loc = f"`{file_path}:{start_line}-{end_line}`" if file_path else f"lines {start_line}-{end_line}"
            label = f"`{scope}::{name}`" if scope and scope not in name else f"`{name}`"
            meta_bits: list[str] = []
            if kind:
                meta_bits.append(kind)
            if rpc_name:
                meta_bits.append(f"rpc=`{rpc_name}`")
            if (
                isinstance(changed_lines_raw, Sequence)
                and not isinstance(changed_lines_raw, (str, bytes, bytearray))
                and changed_lines_raw
            ):
                cl_strs = [str(_safe_int(x)) for x in list(changed_lines_raw)[:12]]
                suffix = ",..." if len(changed_lines_raw) > 12 else ""
                meta_bits.append(f"changed_lines=[{', '.join(cl_strs)}{suffix}]")
            meta_str = f" ({'; '.join(meta_bits)})" if meta_bits else ""
            lines.append(f"- {loc} {label}{meta_str}")
            snippet = str(fn.get("snippet") or "").strip()
            if snippet:
                fence = _fence_for_text(snippet)
                lines.append(f"  {fence}cpp")
                for sline in snippet.splitlines():
                    lines.append(f"  {sline}")
                lines.append(f"  {fence}")

    changed_literals = _as_str_list(data.get("changed_string_literals"))
    if changed_literals:
        lines.append("")
        lines.append("### Changed String Literals")
        for lit in changed_literals:
            lines.append(f"- `{lit}`")

    candidate_tests = data.get("candidate_tests")
    if isinstance(candidate_tests, Mapping):
        test_sections: list[tuple[str, Sequence[Any]]] = []
        for cat in ("unit", "functional", "fuzz"):
            entries = candidate_tests.get(cat)
            if isinstance(entries, Sequence) and not isinstance(entries, (str, bytes, bytearray)) and entries:
                test_sections.append((cat, entries))
        if test_sections:
            lines.append("")
            lines.append("### Candidate Tests")
            for cat, entries in test_sections:
                lines.append(f"- **{cat}**:")
                for entry in entries:
                    if not isinstance(entry, Mapping):
                        continue
                    test_id = str(entry.get("test_id") or "")
                    strength = str(entry.get("strength") or "")
                    score = _safe_float(entry.get("score", 0.0))
                    rels = _as_str_list(entry.get("relationships"))
                    evidence = str(entry.get("evidence") or "").strip()
                    details = f"[{strength}, score={score:.2f}]" if strength else f"[score={score:.2f}]"
                    rel_part = f" via {', '.join(rels)}" if rels else ""
                    ev_part = f" — {evidence}" if evidence else ""
                    lines.append(f"  - `{test_id}` {details}{rel_part}{ev_part}")

    unattributed = data.get("unattributed_changes")
    if isinstance(unattributed, Sequence) and not isinstance(unattributed, (str, bytes, bytearray)) and unattributed:
        lines.append("")
        lines.append("### Unattributed Changes")
        for item in unattributed:
            if isinstance(item, Mapping):
                lines.append(f"- {json.dumps(dict(item), sort_keys=True)}")
            elif item is not None:
                lines.append(f"- {item}")

    in_tree_callers = data.get("in_tree_callers")
    if (
        isinstance(in_tree_callers, Sequence)
        and not isinstance(in_tree_callers, (str, bytes, bytearray))
        and in_tree_callers
    ):
        caller_entries = [c for c in in_tree_callers if isinstance(c, Mapping)]
        if caller_entries:
            lines.append("")
            lines.append(
                "### In-Tree Callers (lexical, non-exhaustive — verify templates/macros/overloads via grep_code)"
            )
            for entry in caller_entries:
                sym = str(entry.get("symbol") or "<unknown>")
                qual = str(entry.get("qualified_name") or sym)
                label = f"`{qual}`" if qual and qual != sym else f"`{sym}`"
                total_hits = _safe_int(entry.get("total_hits", 0))
                prod_hits = _safe_int(entry.get("prod_hits", 0))
                test_hits = _safe_int(entry.get("test_hits", 0))
                high_fanout = bool(entry.get("high_fanout", False))
                if high_fanout:
                    sub_counts = entry.get("subsystem_counts")
                    sub_str = ""
                    if isinstance(sub_counts, Mapping) and sub_counts:
                        sub_bits = [
                            f"`{k}`: {_safe_int(v)}" for k, v in list(sub_counts.items())[:6]
                        ]
                        sub_str = f" — top subsystems: {', '.join(sub_bits)}"
                    lines.append(
                        f"- {label}: HIGH FANOUT ({total_hits} hits: {prod_hits} prod, {test_hits} test){sub_str}"
                    )
                elif total_hits == 0:
                    lines.append(f"- {label}: (0 lexical hits in src/)")
                else:
                    lines.append(f"- {label}: {total_hits} hits ({prod_hits} prod, {test_hits} test)")
                    raw_sites = entry.get("sites")
                    if (
                        isinstance(raw_sites, Sequence)
                        and not isinstance(raw_sites, (str, bytes, bytearray))
                    ):
                        for site in raw_sites:
                            if not isinstance(site, Mapping):
                                continue
                            sfile = str(site.get("file") or "")
                            site_line = _safe_int(site.get("line", 0))
                            is_test = bool(site.get("is_test", False))
                            stext = " ".join(str(site.get("text") or "").split())
                            tag = "[test]" if is_test else "[prod]"
                            loc = f"`{sfile}:{site_line}`" if sfile else f"line {site_line}"
                            snippet_part = f": `{stext}`" if stext else ""
                            lines.append(f"  - {tag} {loc}{snippet_part}")

    return _truncate_utf8("\n".join(lines).strip(), max_bytes)


def format_historical_bugs(data: Mapping[str, Any] | None, max_bytes: int = 16_000) -> str:
    """Deterministically format worker historical bug RAG output within max_bytes UTF-8."""
    if data is None or not isinstance(data, Mapping) or max_bytes <= 0:
        return ""

    matches = data.get("matches")
    if not isinstance(matches, Sequence) or isinstance(matches, (str, bytes, bytearray)) or not matches:
        return ""

    embedder = str(data.get("embedder") or "unknown")
    queried = _safe_int(data.get("queried_functions", 0))
    lines: list[str] = [
        f"Summary: embedder={embedder}; queried_functions={queried}; matches={len(matches)}"
    ]

    for idx, match in enumerate(matches, start=1):
        if not isinstance(match, Mapping):
            continue
        commit_sha = str(match.get("commit_sha") or "")
        short_sha = commit_sha[:12] if commit_sha else "unknown"
        file_path = str(match.get("file_path") or "")
        fn_name = str(match.get("function_name") or "")
        subsystem = str(match.get("subsystem") or "")
        subject = str(match.get("subject") or "").strip()
        score = _safe_float(match.get("score", 0.0))
        pattern = str(match.get("triage_bug_pattern") or "").strip()
        reason = str(match.get("triage_reason") or "").strip()
        excerpt = str(match.get("diff_excerpt") or "").strip()

        loc = f"`{file_path}`" if file_path else "unknown file"
        if fn_name:
            loc = f"{loc} (`{fn_name}`)"
        sub_part = f" [{subsystem}]" if subsystem else ""
        lines.append("")
        lines.append(f"{idx}. **{subject or '(no subject)'}** — commit `{short_sha}` in {loc}{sub_part} (score={score:.3f})")
        if pattern:
            lines.append(f"   - Pattern: {pattern}")
        if reason:
            lines.append(f"   - Reason: {reason}")
        if excerpt:
            fence = _fence_for_text(excerpt)
            lines.append(f"   {fence}diff")
            for eline in excerpt.splitlines():
                lines.append(f"   {eline}")
            lines.append(f"   {fence}")

    return _truncate_utf8("\n".join(lines).strip(), max_bytes)


def format_dynamic_verification(
    data: Mapping[str, Any] | None,
    max_bytes: int = 20_000,
) -> tuple[str, str]:
    """Deterministically format worker dynamic verification output within max_bytes UTF-8.

    Returns (markdown_block, one_line_summary).
    """
    if data is None or not isinstance(data, Mapping) or max_bytes <= 0:
        return ("", "")

    status = str(data.get("status") or "unknown").strip().lower()
    all_passed = bool(data.get("all_passed", False))
    failure_summary = str(data.get("failure_summary") or "").strip()
    elapsed_s = _safe_float(data.get("elapsed_s", 0.0))
    job_error = str(data.get("error") or "").strip()
    patch_applied = bool(data.get("patch_applied", False))

    lines: list[str] = [
        (
            f"Summary: status=`{status}`; all_passed=`{str(all_passed).lower()}`; "
            f"elapsed={elapsed_s:.1f}s"
            + ("; patch_applied=true" if patch_applied else "")
        )
    ]
    if failure_summary:
        lines.append(f"Failure summary: {failure_summary}")
    if job_error:
        lines.append(f"Error: {job_error}")
    if bool(data.get("comment_only_fast_path", False)):
        lines.append(
            "- **Fast-path**: pure comment-only C++ diff (ran build + clang-tidy only; "
            "skipped ctest, unit/functional/flake, fuzz, valgrind, mutation, and TSan)"
        )
    elif bool(data.get("iwyu_fast_path", False)):
        lines.append(
            "- **Fast-path**: pure IWYU/comment-only C++ diff (skipped fuzz/valgrind/mutation/TSan "
            "and unedited flake stress; primary ASan/UBSan build still compiles all targets including fuzz binaries)"
        )

    tail_cap = min(4096, max(512, max_bytes // 3))

    def _append_tail(label: str, raw_tail: Any) -> None:
        tail_txt = str(raw_tail or "").strip()
        if not tail_txt:
            return
        bounded = _truncate_utf8(tail_txt, tail_cap)
        fence = _fence_for_text(bounded)
        lines.append(f"  - {label}:")
        lines.append(f"    {fence}text")
        for ln in bounded.splitlines():
            lines.append(f"    {ln}")
        lines.append(f"    {fence}")

    build_map = _as_mapping(data.get("build"))
    build_ran = bool(build_map.get("ran", False))
    build_ok = bool(build_map.get("ok", True))
    skipped_no_cpp = bool(build_map.get("skipped_no_cpp_changes", False))
    build_diff_warnings_count = 0
    alt_macro_new_count = 0
    if build_ran:
        sanitizers = str(build_map.get("sanitizers") or "")
        targets = _as_str_list(build_map.get("targets"))
        b_elapsed = _safe_float(build_map.get("elapsed_s", 0.0))
        ccache_rate = str(build_map.get("ccache_hit_rate") or "").strip()
        diff_warnings = _as_str_list(build_map.get("diff_warnings"))
        build_diff_warnings_count = len(diff_warnings)
        b_status = "PASS" if build_ok else "FAIL"
        meta_bits = [f"targets={','.join(targets) or 'all'}", f"elapsed={b_elapsed:.1f}s"]
        if sanitizers:
            meta_bits.append(f"sanitizers=`{sanitizers}`")
        if ccache_rate:
            meta_bits.append(f"ccache_hit={ccache_rate}")
        lines.append(f"- **Build**: `{b_status}` ({'; '.join(meta_bits)})")
        if diff_warnings:
            lines.append(f"  - Diff compiler warnings ({len(diff_warnings)}):")
            for warn in diff_warnings[:50]:
                lines.append(f"    - {_inline_code(warn)}")
        alt_probes = _as_opt_mapping(build_map.get("alt_macro_probes"))
        if alt_probes and bool(alt_probes.get("ran", False)):
            amp_to = bool(alt_probes.get("timed_out", False))
            amp_oom = bool(alt_probes.get("oom_guarded", False))
            amp_ok = bool(alt_probes.get("ok", True))
            amp_tag = (
                "TIMED_OUT"
                if amp_to
                else ("OOM-GUARD" if amp_oom else ("PASS" if amp_ok else "ERROR"))
            )
            amp_probed = _safe_int(alt_probes.get("probed_count", 0))
            amp_profiles = [_single_line_text(p) for p in _as_str_list(alt_probes.get("profiles_run"))]
            amp_profiles = [p for p in amp_profiles if p]
            amp_elapsed = _safe_float(alt_probes.get("elapsed_s", 0.0))
            amp_pre = _safe_int(alt_probes.get("preexisting_count", 0))
            amp_skip_reason = _single_line_text(str(alt_probes.get("base_diff_skipped_reason") or ""))
            prof_part = (
                f"profiles={','.join(amp_profiles)}" if amp_profiles else "profiles=none"
            )
            pre_part = f", Pre-existing in BASE: {amp_pre}" if amp_pre > 0 else ""
            lines.append(
                f"  - **Alternate-macro probes** (advisory): `{amp_tag}` "
                f"({amp_probed} probe(s), {prof_part}, {amp_elapsed:.1f}s{pre_part})"
            )
            if amp_skip_reason:
                lines.append(f"    - Base diff note: {amp_skip_reason} (diagnostics shown un-diffed)")
            raw_skipped = alt_probes.get("skipped_profiles")
            if isinstance(raw_skipped, Mapping) and raw_skipped:
                skip_bits = [
                    f"{_inline_code(str(sk))} ({_single_line_text(str(sv))})"
                    for sk, sv in sorted(raw_skipped.items(), key=lambda kv: str(kv[0]))
                    if str(sk).strip()
                ]
                if skip_bits:
                    lines.append("    - Skipped profiles: " + ", ".join(skip_bits))
            raw_amp_diags = alt_probes.get("new_diagnostics")
            amp_diags = (
                [ad for ad in raw_amp_diags if isinstance(ad, Mapping)]
                if isinstance(raw_amp_diags, Sequence)
                and not isinstance(raw_amp_diags, (str, bytes, bytearray))
                else []
            )
            if amp_diags:
                alt_macro_new_count = len(amp_diags)
                lines.append(f"    - Alternate-macro new diagnostics ({alt_macro_new_count}):")
                for ad in amp_diags[:30]:
                    ad_prof = _single_line_text(str(ad.get("profile") or "unknown")) or "unknown"
                    ad_tu = str(ad.get("tu") or ad.get("file") or "").strip()
                    ad_text = str(ad.get("text") or "").strip()
                    ad_unattr = " [un-diffed]" if bool(ad.get("unattributed", False)) else ""
                    tu_part = f" {_inline_code(ad_tu)}" if ad_tu else ""
                    lines.append(
                        f"      - [{ad_prof}]{tu_part}{ad_unattr}: {_inline_code(ad_text)}"
                    )
        if not build_ok:
            _append_tail("Compile error tail", build_map.get("error_tail"))
    elif skipped_no_cpp:
        lines.append("- **Build**: skipped (no C++ changes; using warm binaries)")
    elif build_map and not build_ok:
        lines.append("- **Build**: `FAIL`")
        _append_tail("Error tail", build_map.get("error_tail"))

    fuzz_build_map = _as_mapping(data.get("fuzz_build"))
    fb_diff_warnings_count = 0
    if bool(fuzz_build_map.get("ran", False)):
        fb_ok = bool(fuzz_build_map.get("ok", False))
        fb_elapsed = _safe_float(fuzz_build_map.get("elapsed_s", 0.0))
        fb_warnings = _as_str_list(fuzz_build_map.get("diff_warnings"))
        fb_diff_warnings_count = len(fb_warnings)
        lines.append(f"- **Fuzz Build**: `{'PASS' if fb_ok else 'FAIL'}` ({fb_elapsed:.1f}s)")
        if fb_warnings:
            lines.append(f"  - Diff compiler warnings ({fb_diff_warnings_count}):")
            for fwarn in fb_warnings[:50]:
                lines.append(f"    - {_inline_code(fwarn)}")
        if not fb_ok:
            _append_tail("Fuzz build error tail", fuzz_build_map.get("error_tail"))

    suites_map = _as_mapping(data.get("suites"))
    summary_bits: list[str] = []
    if build_diff_warnings_count > 0:
        summary_bits.append(f"build {build_diff_warnings_count} warn")
    if alt_macro_new_count > 0:
        summary_bits.append(f"alt-macro {alt_macro_new_count} new")
    if fb_diff_warnings_count > 0:
        summary_bits.append(f"fuzz-build {fb_diff_warnings_count} warn")

    ctest = _as_opt_mapping(suites_map.get("ctest_all"))
    if ctest and bool(ctest.get("ran", False)):
        c_ok = bool(ctest.get("ok", False))
        c_to = bool(ctest.get("timed_out", False))
        c_tot = _safe_int(ctest.get("total", 0))
        c_pass = _safe_int(ctest.get("passed", 0))
        c_fail = _safe_int(ctest.get("failed", 0))
        c_elapsed = _safe_float(ctest.get("elapsed_s", 0.0))
        c_tag = "TIMED_OUT" if c_to else ("PASS" if c_ok else "FAIL")
        lines.append(
            f"- **ctest_all**: `{c_tag}` ({c_pass}/{c_tot} passed, {c_fail} failed, {c_elapsed:.1f}s)"
        )
        failed_tests = _as_str_list(ctest.get("failed_tests"))
        if failed_tests:
            lines.append("  - Failed tests: " + ", ".join(f"`{t}`" for t in failed_tests[:30]))
        if not c_ok or c_to:
            _append_tail("ctest_all failure tail", ctest.get("failure_tail"))
        summary_bits.append(f"ctest {c_pass}/{c_tot}" + (" (TIMEOUT)" if c_to else ""))

    unit_s = _as_opt_mapping(suites_map.get("unit_stress"))
    if unit_s and bool(unit_s.get("ran", False)):
        u_ok = bool(unit_s.get("ok", False))
        u_to = bool(unit_s.get("timed_out", False))
        u_runs = _safe_int(unit_s.get("runs_per_suite", 0))
        u_elapsed = _safe_float(unit_s.get("elapsed_s", 0.0))
        u_results = unit_s.get("results")
        u_list = [r for r in u_results if isinstance(r, Mapping)] if isinstance(u_results, Sequence) and not isinstance(u_results, (str, bytes, bytearray)) else []
        u_tag = "TIMED_OUT" if u_to else ("PASS" if u_ok else "FAIL")
        explicit_targets = [
            _safe_int(item.get("target_runs", 0))
            for item in u_list
            if _safe_int(item.get("target_runs", 0)) > 0
        ]
        mixed_targets = bool(explicit_targets) and min(explicit_targets) != max(explicit_targets)
        if mixed_targets:
            u_runs_label = f"{min(explicit_targets)}-{max(explicit_targets)}x"
        elif explicit_targets and len(explicit_targets) == len(u_list):
            u_runs_label = f"{explicit_targets[0]}x"
        else:
            u_runs_label = f"{u_runs}x"
        lines.append(
            f"- **unit_stress**: `{u_tag}` ({u_runs_label} across {len(u_list)} suite(s), {u_elapsed:.1f}s)"
        )
        for item in u_list:
            sname = str(item.get("suite") or "unknown")
            iruns = _safe_int(item.get("runs", 0))
            ipass = _safe_int(item.get("passed", 0))
            ifail = _safe_int(item.get("failed", 0))
            if ifail > 0 or not u_ok:
                lines.append(f"  - `{sname}`: {ipass}/{iruns} passed, {ifail} failed")
                _append_tail(f"`{sname}` failure tail", item.get("failure_tail"))
            elif mixed_targets:
                lines.append(f"  - `{sname}`: {ipass}/{iruns} passed")
        suite_word = "suite" if len(u_list) == 1 else "suites"
        summary_bits.append(f"unit {u_runs_label} ({len(u_list)} {suite_word})" + (" (TIMEOUT)" if u_to else ""))

    func_all = _as_opt_mapping(suites_map.get("functional_all"))
    if func_all and bool(func_all.get("ran", False)):
        f_ok = bool(func_all.get("ok", False))
        f_to = bool(func_all.get("timed_out", False))
        f_tot = _safe_int(func_all.get("total", 0))
        f_pass = _safe_int(func_all.get("passed", 0))
        f_skip = _safe_int(func_all.get("skipped", 0))
        f_fail = _safe_int(func_all.get("failed", 0))
        f_elapsed = _safe_float(func_all.get("elapsed_s", 0.0))
        f_scope = str(func_all.get("scope") or "").strip().lower()
        f_tag = "TIMED_OUT" if f_to else ("PASS" if f_ok else "FAIL")
        if f_scope == "candidate":
            lines.append(
                f"- **functional_all**: `{f_tag}` (candidate; {f_pass}/{f_tot} passed, {f_skip} skipped, {f_fail} failed, {f_elapsed:.1f}s)"
            )
        else:
            lines.append(
                f"- **functional_all**: `{f_tag}` ({f_pass}/{f_tot} passed, {f_skip} skipped, {f_fail} failed, {f_elapsed:.1f}s)"
            )
        skipped_tests = _as_str_list(func_all.get("skipped_tests"))
        if skipped_tests:
            lines.append("  - Skipped tests: " + ", ".join(f"`{t}`" for t in skipped_tests[:30]))
        raw_failed_res = func_all.get("failed_results")
        if isinstance(raw_failed_res, Sequence) and not isinstance(raw_failed_res, (str, bytes, bytearray)):
            for fr in list(raw_failed_res)[:25]:
                if isinstance(fr, Mapping):
                    tname = str(fr.get("test") or fr.get("name") or "unknown")
                    tstat = str(fr.get("status") or "Failed")
                    lines.append(f"  - Failed: `{tname}` ({tstat})")
                elif fr is not None and str(fr).strip():
                    lines.append(f"  - Failed: `{str(fr).strip()}`")
        if not f_ok or f_to:
            _append_tail("functional_all failure tail", func_all.get("failure_tail"))
        if f_scope == "candidate":
            skip_note = f", {f_skip} skipped" if f_skip > 0 else ""
            summary_bits.append(f"func {f_pass}/{f_tot} (candidate{skip_note})" + (" (TIMEOUT)" if f_to else ""))
        else:
            skip_note = f" ({f_skip} skipped)" if f_skip > 0 else ""
            summary_bits.append(f"func {f_pass}/{f_tot}{skip_note}" + (" (TIMEOUT)" if f_to else ""))
    elif func_all and str(func_all.get("skip_reason") or "").strip():
        f_skip_reason = str(func_all.get("skip_reason") or "").strip()
        lines.append(f"- **functional_all**: `SKIPPED` ({f_skip_reason})")
        summary_bits.append("func 0 candidate scripts (skipped)")

    flake = _as_opt_mapping(suites_map.get("flake_stress"))
    if flake and bool(flake.get("ran", False)):
        fl_ok = bool(flake.get("ok", False))
        fl_to = bool(flake.get("timed_out", False))
        fl_runs = _safe_int(flake.get("runs_per_file", 0))
        fl_elapsed = _safe_float(flake.get("elapsed_s", 0.0))
        fl_results = flake.get("results")
        fl_list = [r for r in fl_results if isinstance(r, Mapping)] if isinstance(fl_results, Sequence) and not isinstance(fl_results, (str, bytes, bytearray)) else []
        fl_tag = "TIMED_OUT" if fl_to else ("PASS" if fl_ok else "FAIL")
        lines.append(
            f"- **flake_stress**: `{fl_tag}` ({fl_runs}x across {len(fl_list)} script(s), {fl_elapsed:.1f}s)"
        )
        for item in fl_list:
            tname = str(item.get("test") or "unknown")
            iruns = _safe_int(item.get("runs", 0))
            ipass = _safe_int(item.get("passed", 0))
            ifail = _safe_int(item.get("failed", 0))
            iskip = _safe_int(item.get("skipped", 0))
            skipped_all = bool(item.get("skipped_all", False))
            warn_flag = " [WARNING: SKIPPED ALL]" if skipped_all else ""
            lines.append(
                f"  - `{tname}`: {ipass}/{iruns} passed, {ifail} failed, {iskip} skipped{warn_flag}"
            )
            if ifail > 0:
                _append_tail(f"`{tname}` failure tail", item.get("failure_tail"))
        if (not fl_ok or fl_to) and flake.get("failure_tail"):
            _append_tail("flake_stress failure tail", flake.get("failure_tail"))
        fl_skipped_all = sum(1 for fl_item in fl_list if bool(fl_item.get("skipped_all", False)))
        script_word = "script" if len(fl_list) == 1 else "scripts"
        fl_skip_note = f", {fl_skipped_all} skipped" if fl_skipped_all > 0 else ""
        summary_bits.append(
            f"flake {fl_runs}x ({len(fl_list)} {script_word}{fl_skip_note})"
            + (" (TIMEOUT)" if fl_to else "")
        )

    fuzz = _as_opt_mapping(suites_map.get("fuzz_smoke"))
    if fuzz and bool(fuzz.get("ran", False)):
        fz_ok = bool(fuzz.get("ok", False))
        fz_to = bool(fuzz.get("timed_out", False))
        fz_oom = bool(fuzz.get("oom_guarded", False)) or "[OOM-GUARD]" in str(
            fuzz.get("failure_tail") or ""
        )
        fz_secs = _safe_int(fuzz.get("seconds_per_target", 0))
        fz_elapsed = _safe_float(fuzz.get("elapsed_s", 0.0))
        fz_results = fuzz.get("results")
        fz_list = [r for r in fz_results if isinstance(r, Mapping)] if isinstance(fz_results, Sequence) and not isinstance(fz_results, (str, bytes, bytearray)) else []
        fz_real_fail = _has_real_fuzz_or_valgrind_failure(fuzz, fz_list)
        fz_tag = (
            "FAIL"
            if fz_real_fail
            else ("OOM-GUARD" if fz_oom else ("TIMED_OUT" if fz_to else ("PASS" if fz_ok else "FAIL")))
        )
        nd_note = ""
        nd_ok = bool(fuzz.get("nondeterminism_ok", True))
        nd_to = bool(fuzz.get("nondeterminism_timed_out", False))
        if "nondeterminism_ok" in fuzz:
            nd_note = f", nondeterminism_ok={str(nd_ok).lower()}"
        if nd_to:
            nd_note += ", nondeterminism_timed_out=true"
        raw_filtered = fuzz.get("filtered_out_targets")
        filtered_list = (
            [str(t).strip() for t in raw_filtered if str(t).strip()]
            if isinstance(raw_filtered, Sequence) and not isinstance(raw_filtered, (str, bytes, bytearray))
            else []
        )
        filt_note = (
            f", filtered_unreachable={len(filtered_list)}"
            if filtered_list
            else ""
        )
        lines.append(
            f"- **fuzz_smoke**: `{fz_tag}` ({fz_secs}s/target across {len(fz_list)} target(s){nd_note}{filt_note}, {fz_elapsed:.1f}s)"
        )
        if filtered_list:
            shown = ", ".join(f"`{t}`" for t in filtered_list[:10])
            extra = f" (+{len(filtered_list) - 10} more)" if len(filtered_list) > 10 else ""
            lines.append(f"  - Pre-filtered unreachable candidate(s) (0 hits in changed files): {shown}{extra}")
        for item in fz_list:
            tgt = str(item.get("target") or "unknown")
            tok = bool(item.get("ok", False))
            item_tail = str(item.get("failure_tail") or "")
            item_oom = bool(item.get("oom_guarded", False)) or "[OOM-GUARD]" in item_tail
            item_to = bool(item.get("timed_out", False))
            t_tag = "PASS" if tok else ("OOM-GUARD" if item_oom else ("TIMED_OUT" if item_to else "FAIL"))
            seeded = bool(item.get("seeded_corpus", False))
            runs = _safe_int(item.get("runs", 0))
            telapsed = _safe_float(item.get("elapsed_s", 0.0))
            extras: list[str] = [f"runs={runs:,}", f"seeded_corpus={str(seeded).lower()}"]
            if "used_dict" in item:
                extras.append(f"used_dict={str(bool(item.get('used_dict', False))).lower()}")
            if "replay_runs" in item:
                extras.append(f"replay_runs={_safe_int(item.get('replay_runs', 0)):,}")
            if "new_seeds_merged" in item:
                extras.append(f"new_seeds_merged={_safe_int(item.get('new_seeds_merged', 0))}")
            extras.append(f"{telapsed:.1f}s")
            lines.append(
                f"  - `{tgt}`: `{t_tag}` ({', '.join(extras)})"
            )
            min_rep = item.get("minimized_reproducer")
            if isinstance(min_rep, Mapping) and bool(min_rep.get("reproduced", False)):
                rep_size = _safe_int(min_rep.get("size_bytes", 0))
                rep_path = str(min_rep.get("artifact_path") or "").strip()
                rep_cmd = str(min_rep.get("repro_command") or "").strip()
                rep_b64 = str(min_rep.get("base64_payload") or "").strip()
                path_part = f", artifact=`{rep_path}`" if rep_path else ""
                lines.append(
                    f"    - Minimized reproducer: reproduced=true, size={rep_size}B{path_part}"
                )
                if rep_cmd:
                    lines.append(f"    - Repro command: `{rep_cmd}`")
                if rep_b64:
                    lines.append(f"    - Base64 payload: `{rep_b64}`")
            if not tok:
                _append_tail(f"`{tgt}` fuzz tail", item.get("failure_tail"))
        if not fz_ok and fuzz.get("failure_tail"):
            _append_tail("fuzz_smoke failure tail", fuzz.get("failure_tail"))
        nd_tail = str(fuzz.get("nondeterminism_tail") or "").strip()
        if nd_tail and ((not nd_ok) or nd_to):
            _append_tail("standalone primary fuzz replay tail", nd_tail)
        fuzz_word = "target" if len(fz_list) == 1 else "targets"
        fz_sum_suffix = (
            ""
            if fz_real_fail
            else (" (OOM-GUARD)" if fz_oom else (" (TIMEOUT)" if fz_to else ""))
        )
        summary_bits.append(f"fuzz {len(fz_list)} {fuzz_word}{fz_sum_suffix}")
    elif fuzz and str(fuzz.get("skip_reason") or "").strip():
        skip_reason = str(fuzz.get("skip_reason") or "").strip()
        raw_filtered = fuzz.get("filtered_out_targets")
        filtered_list = (
            [str(t).strip() for t in raw_filtered if str(t).strip()]
            if isinstance(raw_filtered, Sequence) and not isinstance(raw_filtered, (str, bytes, bytearray))
            else []
        )
        skipped_note = ""
        if filtered_list:
            shown = ", ".join(f"`{t}`" for t in filtered_list[:10])
            extra = f" (+{len(filtered_list) - 10} more)" if len(filtered_list) > 10 else ""
            skipped_note = f"; skipped: {shown}{extra}"
        lines.append(f"- **fuzz_smoke**: `SKIPPED` ({skip_reason}{skipped_note})")
        summary_bits.append("fuzz 0 reachable targets (skipped)")

    fc = _as_opt_mapping(suites_map.get("fuzz_coverage"))
    if fc and bool(fc.get("ran", False)):
        c_tot = _safe_int(fc.get("changed_lines_total", 0))
        if c_tot > 0:
            c_cov = _safe_int(fc.get("changed_lines_covered", 0))
            c_pct = _safe_float(fc.get("coverage_pct", 0.0))
            summary_bits.append(f"cov {c_cov}/{c_tot} ({c_pct:.0f}%)")

    tsan = _as_opt_mapping(suites_map.get("tsan_verify"))
    if tsan and bool(tsan.get("ran", False)):
        t_ok = bool(tsan.get("ok", False))
        t_to = bool(tsan.get("timed_out", False))
        t_build_ok = bool(tsan.get("build_ok", True))
        t_ct_tot = _safe_int(tsan.get("ctest_total", 0))
        t_ct_pass = _safe_int(tsan.get("ctest_passed", 0))
        t_ct_fail = _safe_int(tsan.get("ctest_failed", 0))
        t_fn_tot = _safe_int(tsan.get("functional_total", 0))
        t_fn_pass = _safe_int(tsan.get("functional_passed", 0))
        t_fn_fail = _safe_int(tsan.get("functional_failed", 0))
        t_elapsed = _safe_float(tsan.get("elapsed_s", 0.0))
        t_tag = "TIMED_OUT" if t_to else ("PASS" if t_ok else "FAIL")
        lines.append(
            f"- **tsan_verify**: `{t_tag}` (build_ok={str(t_build_ok).lower()}, "
            f"ctest {t_ct_pass}/{t_ct_tot} passed/{t_ct_fail} failed, "
            f"func {t_fn_pass}/{t_fn_tot} passed/{t_fn_fail} failed, {t_elapsed:.1f}s)"
        )
        t_failed = _as_str_list(tsan.get("failed_tests"))
        if t_failed:
            lines.append("  - Failed tests: " + ", ".join(f"`{t}`" for t in t_failed[:30]))
        if not t_ok or t_to or not t_build_ok:
            _append_tail("tsan_verify failure tail", tsan.get("failure_tail"))
        summary_bits.append(
            f"tsan ctest {t_ct_pass}/{t_ct_tot}, func {t_fn_pass}/{t_fn_tot}"
            + (" (TIMEOUT)" if t_to else (" (FAIL)" if not t_ok else ""))
        )

    nw = _as_opt_mapping(suites_map.get("nowallet_compile"))
    if nw and bool(nw.get("ran", False)):
        nw_ok = bool(nw.get("ok", False))
        nw_to = bool(nw.get("timed_out", False))
        nw_oom = bool(nw.get("oom_guarded", False)) or "[OOM-GUARD]" in str(
            nw.get("error_tail") or ""
        )
        nw_elapsed = _safe_float(nw.get("elapsed_s", 0.0))
        nw_ccache = str(nw.get("ccache_hit_rate") or "").strip()
        nw_qt_ran = bool(nw.get("qt_test_ran", False))
        nw_qt_ok = bool(nw.get("qt_test_ok", False))
        nw_tag = "TIMED_OUT" if nw_to else ("PASS" if nw_ok else ("OOM-GUARD" if nw_oom else "FAIL"))
        ccache_note = f", ccache_hit={nw_ccache}" if nw_ccache else ""
        qt_note = ""
        if nw_qt_ran:
            qt_tag = (
                "PASS"
                if nw_qt_ok
                else ("TIMED_OUT" if nw_to else ("OOM-GUARD" if nw_oom else "FAIL"))
            )
            qt_note = f", qt_test={qt_tag}"
        lines.append(f"- **nowallet_compile**: `{nw_tag}` ({nw_elapsed:.1f}s{ccache_note}{qt_note})")
        nw_warnings = _as_str_list(nw.get("diff_warnings"))
        if nw_warnings:
            lines.append(f"  - Diff compiler warnings ({len(nw_warnings)}):")
            for nwarn in nw_warnings[:50]:
                lines.append(f"    - {_inline_code(nwarn)}")
        if not nw_ok or nw_to:
            _append_tail("nowallet_compile error tail", nw.get("error_tail"))
        nw_sum_status = "TIMEOUT" if nw_to else ("ok" if nw_ok else ("OOM-GUARD" if nw_oom else "FAIL"))
        nw_warn_note = f", {len(nw_warnings)} warn" if nw_warnings else ""
        if nw_qt_ran:
            qt_sum = (
                "ok"
                if nw_qt_ok
                else ("TIMEOUT" if nw_to else ("OOM-GUARD" if nw_oom else "FAIL"))
            )
            summary_bits.append(f"nowallet {nw_sum_status}{nw_warn_note} (qt test {qt_sum})")
        else:
            summary_bits.append(f"nowallet {nw_sum_status}{nw_warn_note}")

    gc = _as_opt_mapping(suites_map.get("gcc_compile"))
    if gc and bool(gc.get("ran", False)):
        gc_ok = bool(gc.get("ok", False))
        gc_to = bool(gc.get("timed_out", False))
        gc_elapsed = _safe_float(gc.get("elapsed_s", 0.0))
        gc_ccache = str(gc.get("ccache_hit_rate") or "").strip()
        gc_tag = "TIMED_OUT" if gc_to else ("PASS" if gc_ok else "FAIL")
        ccache_note = f", ccache_hit={gc_ccache}" if gc_ccache else ""
        lines.append(f"- **gcc_compile**: `{gc_tag}` ({gc_elapsed:.1f}s{ccache_note})")
        gc_warnings = _as_str_list(gc.get("diff_warnings"))
        if gc_warnings:
            lines.append(f"  - Diff compiler warnings ({len(gc_warnings)}):")
            for gwarn in gc_warnings[:50]:
                lines.append(f"    - {_inline_code(gwarn)}")
        if not gc_ok or gc_to:
            _append_tail("gcc_compile error tail", gc.get("error_tail"))
        gc_warn_note = f" ({len(gc_warnings)} warn)" if gc_warnings else ""
        summary_bits.append(f"gcc {'TIMEOUT' if gc_to else ('ok' if gc_ok else 'FAIL')}{gc_warn_note}")

    vg = _as_opt_mapping(suites_map.get("valgrind_fuzz"))
    if vg and bool(vg.get("ran", False)):
        vg_ok = bool(vg.get("ok", False))
        vg_to = bool(vg.get("timed_out", False))
        vg_oom = bool(vg.get("oom_guarded", False)) or "[OOM-GUARD]" in str(
            vg.get("failure_tail") or ""
        )
        vg_elapsed = _safe_float(vg.get("elapsed_s", 0.0))
        vg_results = vg.get("results")
        vg_list = [r for r in vg_results if isinstance(r, Mapping)] if isinstance(vg_results, Sequence) and not isinstance(vg_results, (str, bytes, bytearray)) else []
        vg_real_fail = _has_real_fuzz_or_valgrind_failure(vg, vg_list)
        vg_tag = (
            "FAIL"
            if vg_real_fail
            else ("OOM-GUARD" if vg_oom else ("TIMED_OUT" if vg_to else ("PASS" if vg_ok else "FAIL")))
        )
        vg_new_only = bool(vg.get("new_seeds_only", False))
        vg_seeds_total = sum(_safe_int(item.get("seeds_checked", 0)) for item in vg_list)
        if vg_new_only:
            lines.append(
                f"- **valgrind_fuzz**: `{vg_tag}` (new-seeds-only; {len(vg_list)} target(s), {vg_seeds_total} seed(s), {vg_elapsed:.1f}s)"
            )
        else:
            lines.append(
                f"- **valgrind_fuzz**: `{vg_tag}` ({len(vg_list)} target(s), {vg_elapsed:.1f}s)"
            )
        for item in vg_list:
            tgt = str(item.get("target") or "unknown")
            tok = bool(item.get("ok", False))
            item_tail = str(item.get("failure_tail") or "")
            item_oom = bool(item.get("oom_guarded", False)) or "[OOM-GUARD]" in item_tail
            item_to = bool(item.get("timed_out", False))
            t_tag = "PASS" if tok else ("OOM-GUARD" if item_oom else ("TIMED_OUT" if item_to else "FAIL"))
            seeds = _safe_int(item.get("seeds_checked", 0))
            telapsed = _safe_float(item.get("elapsed_s", 0.0))
            lines.append(
                f"  - `{tgt}`: `{t_tag}` (seeds_checked={seeds}, {telapsed:.1f}s)"
            )
            if not tok:
                _append_tail(f"`{tgt}` valgrind tail", item.get("failure_tail"))
        if not vg_ok and vg.get("failure_tail"):
            _append_tail("valgrind_fuzz failure tail", vg.get("failure_tail"))
        vg_target_word = "target" if len(vg_list) == 1 else "targets"
        vg_sum_suffix = (
            ""
            if vg_real_fail
            else (" (OOM-GUARD)" if vg_oom else (" (TIMEOUT)" if vg_to else ""))
        )
        if vg_new_only:
            vg_seed_word = "seed" if vg_seeds_total == 1 else "seeds"
            summary_bits.append(
                f"valgrind {len(vg_list)} {vg_target_word} ({vg_seeds_total} new {vg_seed_word}){vg_sum_suffix}"
            )
        else:
            summary_bits.append(f"valgrind {len(vg_list)} {vg_target_word}{vg_sum_suffix}")
    elif vg and str(vg.get("skip_reason") or "").strip():
        vg_skip_reason = str(vg.get("skip_reason") or "").strip()
        lines.append(f"- **valgrind_fuzz**: `SKIPPED` ({vg_skip_reason})")
        summary_bits.append("valgrind 0 new seeds (skipped)")

    tidy = _as_opt_mapping(suites_map.get("clang_tidy"))
    if tidy and bool(tidy.get("ran", False)):
        td_ok = bool(tidy.get("ok", True))
        td_to = bool(tidy.get("timed_out", False))
        td_files = _safe_int(tidy.get("files_checked", 0))
        td_warns = _safe_int(tidy.get("warning_count", 0))
        td_elapsed = _safe_float(tidy.get("elapsed_s", 0.0))
        td_err = str(tidy.get("error") or "").strip()
        td_tag = "TIMED_OUT" if td_to else ("PASS" if td_ok else "WARN")
        lines.append(
            f"- **clang_tidy** (advisory): `{td_tag}` ({td_files} file(s), {td_warns} warning(s), {td_elapsed:.1f}s)"
        )
        if td_err:
            lines.append(f"  - Error: {td_err}")
        raw_diags = tidy.get("diagnostics")
        if isinstance(raw_diags, Sequence) and not isinstance(raw_diags, (str, bytes, bytearray)):
            for diag in list(raw_diags)[:50]:
                if not isinstance(diag, Mapping):
                    continue
                d_file = str(diag.get("file") or "unknown")
                d_line = _safe_int(diag.get("line", 0))
                d_col = _safe_int(diag.get("column", 0))
                d_chk = str(diag.get("check") or "")
                d_msg = str(diag.get("message") or "").strip()
                loc = f"`{d_file}:{d_line}:{d_col}`" if d_col > 0 else f"`{d_file}:{d_line}`"
                chk_part = f" [`{d_chk}`]" if d_chk else ""
                lines.append(f"  - {loc}{chk_part}: {d_msg}")
        summary_bits.append(f"clang-tidy {td_warns} warn" + (" (TIMEOUT)" if td_to else ""))

    bench = _as_opt_mapping(suites_map.get("bench_sanity"))
    if bench and bool(bench.get("ran", False)):
        bn_ok = bool(bench.get("ok", False))
        bn_to = bool(bench.get("timed_out", False))
        bn_elapsed = _safe_float(bench.get("elapsed_s", 0.0))
        bn_tag = "TIMED_OUT" if bn_to else ("PASS" if bn_ok else "FAIL")
        lines.append(f"- **bench_sanity**: `{bn_tag}` ({bn_elapsed:.1f}s)")
        if not bn_ok or bn_to:
            _append_tail("bench_sanity failure tail", bench.get("failure_tail"))
        summary_bits.append(f"bench {'TIMEOUT' if bn_to else ('ok' if bn_ok else 'FAIL')}")

    lint = _as_opt_mapping(suites_map.get("lint_check"))
    if lint and bool(lint.get("ran", False)):
        ln_ok = bool(lint.get("ok", False))
        ln_to = bool(lint.get("timed_out", False))
        ln_files = _safe_int(lint.get("files_checked", 0))
        ln_elapsed = _safe_float(lint.get("elapsed_s", 0.0))
        ln_syn = _as_str_list(lint.get("syntax_errors"))
        ln_cm = _as_str_list(lint.get("conflict_markers"))
        ln_ruff = _as_str_list(lint.get("ruff_warnings"))
        ln_ruff_scope = str(lint.get("ruff_scope") or "").strip().lower()
        ln_ruff_files = max(0, _safe_int(lint.get("ruff_files_checked", 0)))
        ln_tag = "TIMED_OUT" if ln_to else ("PASS" if ln_ok else "FAIL")
        if ln_ruff_scope == "repo":
            lines.append(
                f"- **lint_check**: `{ln_tag}` ({ln_files} modified py file(s); "
                f"repo-wide ruff: {ln_ruff_files} py file(s), "
                f"{len(ln_syn)} syntax error(s), {len(ln_ruff)} ruff warning(s), {ln_elapsed:.1f}s)"
            )
        else:
            lines.append(
                f"- **lint_check**: `{ln_tag}` ({ln_files} py file(s), "
                f"{len(ln_syn)} syntax error(s), {len(ln_ruff)} ruff warning(s), {ln_elapsed:.1f}s)"
            )
        for err in ln_syn[:15]:
            lines.append(f"  - Syntax error: `{err}`")
        for cm in ln_cm[:15]:
            lines.append(f"  - Conflict marker: `{cm}`")
        for rw in ln_ruff[:30]:
            lines.append(f"  - Ruff: `{rw}`")
        if not ln_ok or ln_to:
            _append_tail("lint_check failure tail", lint.get("failure_tail"))
        ln_status_word = "TIMEOUT" if ln_to else ("ok" if ln_ok else "FAIL")
        ruff_note = f", {len(ln_ruff)} ruff" if ln_ruff else ""
        if ln_ruff_scope == "repo":
            summary_bits.append(f"lint {ln_status_word} (repo-wide {ln_ruff_files} py{ruff_note})")
        else:
            summary_bits.append(f"lint {ln_status_word}{ruff_note}")

    if not summary_bits:
        if build_ran:
            summary_bits.append("build ok" if build_ok else "build FAILED")
        elif skipped_no_cpp:
            summary_bits.append("no C++ changes (skipped)")
        else:
            summary_bits.append(status)

    if status == "timed_out":
        one_line = f"TIMED OUT ({', '.join(summary_bits)}) in {elapsed_s:.1f}s"
    elif not all_passed:
        fail_note = f": {failure_summary}" if failure_summary else ""
        one_line = f"FAILED ({', '.join(summary_bits)}) in {elapsed_s:.1f}s{fail_note}"
    else:
        one_line = f"{', '.join(summary_bits)} in {elapsed_s:.1f}s"

    markdown_block = _truncate_utf8("\n".join(lines).strip(), max_bytes)
    return (markdown_block, one_line)


def format_mutation_testing(
    data: Mapping[str, Any] | None,
    max_bytes: int = 12_000,
) -> str:
    """Deterministically format worker mutation_test output within max_bytes UTF-8."""
    if data is None or not isinstance(data, Mapping) or max_bytes <= 0:
        return ""

    suites_raw = data.get("suites")
    if isinstance(suites_raw, Mapping):
        mut = suites_raw.get("mutation_test")
    else:
        mut = data
    if not isinstance(mut, Mapping) or not bool(mut.get("ran", False)):
        return ""

    total_mutants = _safe_int(mut.get("total_mutants", 0))
    killed = _safe_int(mut.get("killed", 0))
    survived = _safe_int(mut.get("survived", 0))
    timeout = _safe_int(mut.get("timeout", 0))
    unviable = _safe_int(mut.get("unviable", 0))
    untested = max(0, _safe_int(mut.get("untested", 0)))
    oom_guarded = bool(mut.get("oom_guarded", False))
    mutation_score = _safe_float(mut.get("mutation_score", 1.0))
    coverage_guided = bool(mut.get("coverage_guided", False))
    timed_out = bool(mut.get("timed_out", False))
    elapsed_s = _safe_float(mut.get("elapsed_s", 0.0))
    error = str(mut.get("error") or "").strip()
    stage2_tested = _safe_int(mut.get("stage2_tested", 0))
    stage2_untested = _safe_int(mut.get("stage2_untested", 0))
    stage2_timed_out = bool(mut.get("stage2_timed_out", False))

    if "killed_by_unit" in mut or "killed_by_functional" in mut:
        killed_unit = _safe_int(mut.get("killed_by_unit", 0))
        killed_func = _safe_int(mut.get("killed_by_functional", 0))
        killed_summary = f"killed={killed} ({killed_unit} unit + {killed_func} func)"
    else:
        killed_summary = f"killed={killed}"

    summary_parts = [
        f"score={mutation_score:.1%}",
        f"total={total_mutants}",
        killed_summary,
        f"survived={survived}",
        f"timeout={timeout}",
        f"unviable={unviable}",
        f"coverage_guided={str(coverage_guided).lower()}",
        f"elapsed={elapsed_s:.1f}s",
    ]
    if stage2_tested > 0 or stage2_untested > 0:
        summary_parts.append(f"stage2_tested={stage2_tested}")
    if stage2_untested > 0:
        summary_parts.append(f"stage2_untested={stage2_untested}")
    if stage2_timed_out:
        summary_parts.append("stage2_deadline_hit=true")
    if untested > 0:
        summary_parts.append(f"untested={untested}")
    if oom_guarded:
        summary_parts.append("oom_guarded=true")
    if timed_out:
        summary_parts.append("timed_out=true")
    lines: list[str] = [f"Summary: {'; '.join(summary_parts)}"]
    if error:
        lines.append(f"Error: {error}")

    survivors = mut.get("survivors")
    if isinstance(survivors, Sequence) and not isinstance(survivors, (str, bytes, bytearray)) and survivors:
        lines.append("")
        lines.append("### Surviving Mutants")
        for item in list(survivors)[:25]:
            if not isinstance(item, Mapping):
                continue
            mid = _safe_int(item.get("id", 0))
            fpath = str(item.get("file_path") or "unknown")
            op = str(item.get("operator") or "unknown")
            cmd = str(item.get("command_to_test") or "").strip()
            diff_txt = str(item.get("diff") or "").strip()
            s2_status = str(item.get("stage2_status") or "").strip().lower()
            s2_tag = ""
            if s2_status == "untested":
                s2_tag = " *(Stage-2 functional test not completed: cap/deadline/skip)*"
            elif s2_status == "survived":
                s2_tag = " *(confirmed: survived unit + Stage-2 functional)*"
            lines.append(f"- **Mutant #{mid}** in `{fpath}` (operator: `{op}`){s2_tag}")
            if cmd:
                lines.append(f"  - Kill command: `{cmd}`")
            if diff_txt:
                fence = _fence_for_text(diff_txt)
                lines.append(f"  {fence}diff")
                for dline in diff_txt.splitlines():
                    lines.append(f"  {dline}")
                lines.append(f"  {fence}")

    func_kills = mut.get("functional_only_kills")
    if (
        isinstance(func_kills, Sequence)
        and not isinstance(func_kills, (str, bytes, bytearray))
        and func_kills
    ):
        lines.append("")
        lines.append("### Functional-Only Kills (escaped unit suites, killed by functional tests)")
        for item in list(func_kills)[:10]:
            if not isinstance(item, Mapping):
                continue
            mid = _safe_int(item.get("id", 0))
            fpath = str(item.get("file_path") or "unknown")
            op = str(item.get("operator") or "unknown")
            scripts = _as_str_list(item.get("killed_by_scripts"))
            diff_txt = str(item.get("diff") or "").strip()
            lines.append(f"- **Mutant #{mid}** in `{fpath}` (operator: `{op}`)")
            if scripts:
                lines.append("  - Killed by functional tests: " + ", ".join(f"`{s}`" for s in scripts))
            if diff_txt:
                capped_diff = _truncate_utf8(diff_txt, 1024)
                fence = _fence_for_text(capped_diff)
                lines.append(f"  {fence}diff")
                for dline in capped_diff.splitlines():
                    lines.append(f"  {dline}")
                lines.append(f"  {fence}")

    return _truncate_utf8("\n".join(lines).strip(), max_bytes)


def format_fuzz_coverage(
    data: Mapping[str, Any] | None,
    max_bytes: int = 8_000,
) -> str:
    """Deterministically format worker fuzz_coverage output within max_bytes UTF-8."""
    if data is None or not isinstance(data, Mapping) or max_bytes <= 0:
        return ""

    suites_raw = data.get("suites")
    if isinstance(suites_raw, Mapping):
        cov = suites_raw.get("fuzz_coverage")
    else:
        cov = data
    if not isinstance(cov, Mapping) or not bool(cov.get("ran", False)):
        return ""

    total = _safe_int(cov.get("changed_lines_total", 0))
    covered = _safe_int(cov.get("changed_lines_covered", 0))
    pct = _safe_float(cov.get("coverage_pct", 0.0))
    timed_out = bool(cov.get("timed_out", False))
    elapsed_s = _safe_float(cov.get("elapsed_s", 0.0))
    error = str(cov.get("error") or "").strip()

    raw_checked = cov.get("targets_checked")
    raw_filtered = cov.get("targets_filtered_out")
    raw_reaching = cov.get("targets_reaching_changed_files")
    checked_list = (
        list(raw_checked)
        if isinstance(raw_checked, Sequence) and not isinstance(raw_checked, (str, bytes, bytearray))
        else []
    )
    has_checked = bool(checked_list)
    reaching_list = (
        [str(t).strip() for t in raw_reaching if str(t).strip()]
        if isinstance(raw_reaching, Sequence) and not isinstance(raw_reaching, (str, bytes, bytearray))
        else []
    )
    filtered_list = (
        [str(t).strip() for t in raw_filtered if str(t).strip()]
        if isinstance(raw_filtered, Sequence) and not isinstance(raw_filtered, (str, bytes, bytearray))
        else []
    )

    summary_parts = [
        f"coverage={covered}/{total} ({pct:.1f}%)",
    ]
    if has_checked:
        summary_parts.append(f"reachable={len(reaching_list)}/{len(checked_list)}")
    summary_parts.append(f"elapsed={elapsed_s:.1f}s")
    if timed_out:
        summary_parts.append("timed_out=true")
    lines: list[str] = [f"Summary: {'; '.join(summary_parts)}"]
    if has_checked and bool(cov.get("prefilter_complete", False)):
        checked_n = len(checked_list)
        pf_line = (
            f"Reachability pre-filter: {len(reaching_list)}/{checked_n} candidate target(s) reached changed files"
        )
        if filtered_list:
            shown = ", ".join(f"`{t}`" for t in filtered_list[:10])
            extra = f" (+{len(filtered_list) - 10} more)" if len(filtered_list) > 10 else ""
            pf_line += f"; filtered out (0 hits): {shown}{extra}"
        lines.append(pf_line)
    if error:
        lines.append(f"Error: {error}")

    hunks = cov.get("uncovered_hunks")
    if isinstance(hunks, Sequence) and not isinstance(hunks, (str, bytes, bytearray)) and hunks:
        lines.append("")
        lines.append("### Uncovered Changed Lines (0-hit)")
        for hunk in hunks:
            if not isinstance(hunk, Mapping):
                continue
            hfile = str(hunk.get("file") or "unknown")
            raw_lines = hunk.get("lines")
            if isinstance(raw_lines, Sequence) and not isinstance(raw_lines, (str, bytes, bytearray)) and raw_lines:
                line_strs = [str(_safe_int(ln)) for ln in list(raw_lines)[:50]]
                suffix = ", ..." if len(raw_lines) > 50 else ""
                lines.append(f"- `{hfile}`: lines {', '.join(line_strs)}{suffix}")
            else:
                lines.append(f"- `{hfile}`")

    return _truncate_utf8("\n".join(lines).strip(), max_bytes)


def _finite_number(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    num = float(val)
    if not math.isfinite(num):
        return None
    return num


def format_worker_telemetry(telemetry: Mapping[str, Any] | None) -> str:
    """Format aggregated companion worker host telemetry into a compact summary string."""
    if telemetry is None or not isinstance(telemetry, Mapping) or not telemetry:
        return ""

    peak_cpu = _finite_number(telemetry.get("peak_cpu_temp_c"))
    avg_cpu = _finite_number(telemetry.get("avg_cpu_temp_c"))
    peak_nvme = _finite_number(telemetry.get("peak_nvme_temp_c"))
    max_load = _finite_number(telemetry.get("max_load_1m"))
    min_mem = _finite_number(telemetry.get("min_mem_avail_mb"))
    samples_count = _safe_int(telemetry.get("samples_count", 0))
    above_85 = _safe_int(telemetry.get("samples_above_85c", 0))
    above_90 = _safe_int(telemetry.get("samples_above_90c", 0))

    parts: list[str] = []
    if peak_cpu is not None:
        parts.append(f"peak_cpu_temp_c={peak_cpu:.1f}C")
    if avg_cpu is not None:
        parts.append(f"avg_cpu_temp_c={avg_cpu:.1f}C")
    if peak_nvme is not None:
        parts.append(f"peak_nvme_temp_c={peak_nvme:.1f}C")
    if max_load is not None:
        parts.append(f"max_load_1m={max_load:.2f}")
    if min_mem is not None:
        parts.append(f"min_mem_avail_mb={min_mem:.1f}MB")
    if samples_count > 0:
        parts.append(f"samples_count={samples_count}")
        parts.append(f"samples_above_85c={above_85}")
        parts.append(f"samples_above_90c={above_90}")
    else:
        if above_85 > 0:
            parts.append(f"samples_above_85c={above_85}")
        if above_90 > 0:
            parts.append(f"samples_above_90c={above_90}")

    by_phase = telemetry.get("by_phase")
    if isinstance(by_phase, Mapping) and by_phase:
        hottest_name = ""
        hottest_metrics: Mapping[str, Any] | None = None
        hottest_score: tuple[float, float] = (-1.0, -1.0)
        for pname, pstats in by_phase.items():
            if not isinstance(pstats, Mapping):
                continue
            p_cpu = _finite_number(pstats.get("peak_cpu_temp_c"))
            p_load = _finite_number(pstats.get("max_load_1m"))
            score = (
                p_cpu if p_cpu is not None else -1.0,
                p_load if p_load is not None else -1.0,
            )
            if hottest_metrics is None or score > hottest_score:
                hottest_score = score
                hottest_name = str(pname).strip() or "unknown"
                hottest_metrics = pstats
        if hottest_metrics is not None and (parts or hottest_score != (-1.0, -1.0)):
            p_bits: list[str] = []
            p_cpu = _finite_number(hottest_metrics.get("peak_cpu_temp_c"))
            p_load = _finite_number(hottest_metrics.get("max_load_1m"))
            p_mem = _finite_number(hottest_metrics.get("min_mem_avail_mb"))
            if p_cpu is not None:
                p_bits.append(f"peak_cpu={p_cpu:.1f}C")
            if p_load is not None:
                p_bits.append(f"load={p_load:.2f}")
            if p_mem is not None:
                p_bits.append(f"min_mem={p_mem:.1f}MB")
            if p_bits:
                parts.append(f"hottest_phase={hottest_name}({', '.join(p_bits)})")
            else:
                p_samples = _safe_int(hottest_metrics.get("samples", 0))
                if p_samples > 0:
                    parts.append(f"hottest_phase={hottest_name}(samples={p_samples})")

    if not parts:
        return ""
    return ", ".join(parts)


def _intersect_suites(requested: Sequence[str], available: Sequence[str]) -> list[str]:
    avail_set = {s.strip().lower() for s in available if isinstance(s, str) and s.strip()}
    return [s for s in requested if isinstance(s, str) and s.strip().lower() in avail_set]


_WORKER_BUILD_LOG_LOCK = threading.Lock()
_LAST_LOGGED_WORKER_BUILD: dict[str, str] = {}


def _format_worker_build_from_health(data: Mapping[str, Any]) -> str:
    """Format optional worker version/build metadata from GET /v1/health JSON."""
    if not isinstance(data, Mapping):
        return ""
    raw_ver = data.get("version")
    ver = _single_line_text(raw_ver)[:32] if isinstance(raw_ver, str) else ""
    build_map = _as_mapping(data.get("build"))
    parts: list[str] = []
    raw_git = build_map.get("git_sha")
    if isinstance(raw_git, str):
        git_sha = _single_line_text(raw_git)[:48]
        if git_sha:
            parts.append(f"git={git_sha}")
    raw_src = build_map.get("src_sha")
    if isinstance(raw_src, str):
        src_sha = _single_line_text(raw_src)[:24]
        if src_sha:
            parts.append(f"src={src_sha}")
    raw_built = build_map.get("built_at")
    if isinstance(raw_built, str):
        built_at = _single_line_text(raw_built)[:32]
        if built_at:
            parts.append(f"built={built_at}")
    if ver and parts:
        return f"{ver} ({', '.join(parts)})"
    if ver:
        return ver
    if parts:
        return ", ".join(parts)
    return ""


class AuditWorkerClient:
    """Stdlib-only client for the secret-less bitcoin-audit-worker HTTP JSON API."""

    def __init__(self, config: AuditWorkerConfig) -> None:
        self.config = config
        self._health_lock = threading.Lock()
        self._suites_available: tuple[str, ...] | None = None
        self._capabilities: frozenset[str] | None = None
        self._repro_verify_enabled: bool | None = None
        self._differential_repro_supported: bool | None = None
        self._worker_build: str = ""

    def worker_build_label(self) -> str:
        """Return the latest formatted worker build observed from /v1/health, if any."""
        with self._health_lock:
            local_build = self._worker_build
        if local_build:
            return local_build
        url_key = self.config.url.strip().rstrip("/").lower()
        if not url_key:
            return ""
        with _WORKER_BUILD_LOG_LOCK:
            return _LAST_LOGGED_WORKER_BUILD.get(url_key, "")

    def supports_analyze_patch(self) -> bool | None:
        """Return whether the worker advertised 'analyze_patch', or None if unknown."""
        with self._health_lock:
            if self._capabilities is None:
                return None
            return "analyze_patch" in self._capabilities

    def repro_verify_supported(self) -> bool | None:
        """Return whether the worker advertised repro verification, or None if unknown."""
        with self._health_lock:
            return self._repro_verify_enabled

    def differential_repro_supported(self) -> bool | None:
        """Return whether the worker advertised differential repro / seed harvesting, or None if unknown."""
        with self._health_lock:
            return self._differential_repro_supported

    @staticmethod
    def _validate_token_value(tok: str) -> str:
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in tok):
            raise RuntimeError("Audit worker Bearer token must not contain whitespace or control characters.")
        return tok

    def resolve_token(self) -> str:
        """Resolve Bearer token from token_file (JSON apiKey or plain text) or token_env."""
        if self.config.token_file is not None:
            try:
                raw = self.config.token_file.read_text(encoding="utf-8").strip()
            except OSError:
                raw = ""
            if raw:
                if raw.startswith("{"):
                    try:
                        parsed = json.loads(raw)
                    except json.JSONDecodeError as exc:
                        raise RuntimeError("Malformed JSON in audit_worker token_file.") from exc
                    if isinstance(parsed, Mapping):
                        api_key = parsed.get("apiKey")
                        if isinstance(api_key, str) and api_key.strip():
                            return self._validate_token_value(api_key.strip())
                    raise RuntimeError("Audit worker token_file JSON missing non-empty 'apiKey'.")
                return self._validate_token_value(raw)

        if self.config.token_env:
            secret = resolve_secret(self.config.token_env, required=False)
            if secret:
                return self._validate_token_value(secret)

        raise RuntimeError("Audit worker Bearer token is not available in token_file or token_env.")

    def _resolve_auth_headers(self, *, base_headers: Mapping[str, str]) -> tuple[dict[str, str], str]:
        headers = dict(base_headers)
        token = ""
        if self.config.token_file is not None or self.config.token_env:
            token = self.resolve_token()
            headers["Authorization"] = f"Bearer {token}"
        return headers, token

    def check_health(self) -> PreflightResult:
        """Query GET /v1/health on the configured audit worker."""
        if not self.config.url:
            return PreflightResult(
                backend_name="audit_worker",
                ok=False,
                summary="disabled",
                reason="audit_worker.url is not configured.",
            )

        token = ""
        try:
            headers, token = self._resolve_auth_headers(base_headers={"Accept": "application/json"})
        except Exception as exc:
            return PreflightResult(
                backend_name="audit_worker",
                ok=False,
                summary="auth failed",
                reason=redact_secrets(str(exc), [token]),
            )

        url = f"{self.config.url.rstrip('/')}/v1/health"
        try:
            data = get_json(
                url,
                headers,
                provider_label="audit_worker",
                timeout=self.config.health_timeout_s,
                max_attempts=1,
                allow_local_http=True,
            )
        except Exception as exc:
            err_text = redact_secrets(str(exc), [token])
            m = _HTTP_CODE_RE.match(err_text)
            if m:
                code = int(m.group(1))
                body = m.group(2).strip()
                if code in (401, 403):
                    return PreflightResult(
                        backend_name="audit_worker",
                        ok=False,
                        summary="auth failed",
                        reason=err_text,
                    )
                if code == 503:
                    is_indexing = False
                    detail = err_text
                    parsed: Any = None
                    if body.startswith("{"):
                        try:
                            parsed = json.loads(body)
                        except json.JSONDecodeError:
                            parsed = None
                    if isinstance(parsed, Mapping):
                        status_val = str(parsed.get("status") or "").lower()
                        rag_obj = _as_mapping(parsed.get("rag"))
                        rag_state = str(rag_obj.get("state") or "").lower()
                        is_indexing = status_val == "indexing" or rag_state == "indexing"
                        rag_err = str(rag_obj.get("error") or parsed.get("error") or "").strip()
                        if rag_err:
                            detail = redact_secrets(rag_err, [token])
                    else:
                        if _INDEXING_FIELD_RE.search(body):
                            is_indexing = True
                        elif "indexing" in body.lower() and not _ERROR_FIELD_RE.search(body):
                            is_indexing = True
                    return PreflightResult(
                        backend_name="audit_worker",
                        ok=False,
                        summary="indexing" if is_indexing else "unavailable",
                        reason=detail,
                    )
            return PreflightResult(
                backend_name="audit_worker",
                ok=False,
                summary="unavailable",
                reason=err_text,
            )

        ready = bool(data.get("ready", False))
        status = str(data.get("status") or "").lower()
        rag = _as_mapping(data.get("rag"))
        rag_state = str(rag.get("state") or "").lower()
        records = _safe_int(rag.get("records", 0))
        embedder = str(rag.get("embedder") or "unknown")
        rag_error = redact_secrets(str(rag.get("error") or ""), [token])

        suites_avail = _as_str_list(data.get("suites_available"))
        caps_raw = _as_str_list(data.get("capabilities"))
        caps_norm = frozenset(c.strip().lower() for c in caps_raw if c.strip())
        raw_repro_enabled = data.get("repro_verify_enabled")
        if not isinstance(raw_repro_enabled, bool):
            dyn_obj = data.get("dynamic")
            if isinstance(dyn_obj, Mapping):
                raw_repro_enabled = dyn_obj.get("repro_verify_enabled")
        if isinstance(raw_repro_enabled, bool):
            repro_enabled_val: bool | None = raw_repro_enabled
        elif "verify_repro" in caps_norm:
            repro_enabled_val = True
        else:
            repro_enabled_val = None
        raw_diff_supported = data.get("differential_repro_supported")
        if not isinstance(raw_diff_supported, bool):
            dyn_obj_diff = data.get("dynamic")
            if isinstance(dyn_obj_diff, Mapping):
                raw_diff_supported = dyn_obj_diff.get("differential_repro_supported")
        if isinstance(raw_diff_supported, bool):
            diff_supported_val: bool = raw_diff_supported
        else:
            diff_supported_val = "differential_repro" in caps_norm
        worker_build = redact_secrets(_format_worker_build_from_health(data), [token])
        with self._health_lock:
            if suites_avail:
                norm_avail = tuple(s.strip().lower() for s in suites_avail if s.strip())
                if norm_avail:
                    self._suites_available = norm_avail
            self._capabilities = caps_norm
            self._repro_verify_enabled = repro_enabled_val
            self._differential_repro_supported = diff_supported_val
            self._worker_build = worker_build

        url_key = self.config.url.strip().rstrip("/").lower()
        should_log_build = False
        with _WORKER_BUILD_LOG_LOCK:
            if worker_build:
                if _LAST_LOGGED_WORKER_BUILD.get(url_key) != worker_build:
                    _LAST_LOGGED_WORKER_BUILD[url_key] = worker_build
                    should_log_build = True
            else:
                _LAST_LOGGED_WORKER_BUILD.pop(url_key, None)
        if should_log_build:
            _log_worker(f"connected: bitcoin-audit-worker {worker_build}")

        if ready:
            build_prefix = f"{worker_build}; " if worker_build else ""
            dyn_raw = data.get("dynamic")
            if isinstance(dyn_raw, Mapping):
                dyn_state = str(
                    dyn_raw.get("state") or ("idle" if dyn_raw.get("enabled") else "disabled")
                ).strip() or "unknown"
                if suites_avail:
                    summary = (
                        f"ready ({build_prefix}{records} bugs, {embedder}; "
                        f"dynamic={dyn_state}; suites={','.join(suites_avail)})"
                    )
                else:
                    summary = (
                        f"ready ({build_prefix}{records} bugs, {embedder}; "
                        f"dynamic={dyn_state})"
                    )
            else:
                summary = f"ready ({build_prefix}{records} bugs, {embedder})"
            return PreflightResult(
                backend_name="audit_worker",
                ok=True,
                summary=summary,
            )

        if status == "indexing" or rag_state == "indexing":
            return PreflightResult(
                backend_name="audit_worker",
                ok=False,
                summary="indexing",
                reason=rag_error or "Worker RAG index is still building.",
            )

        return PreflightResult(
            backend_name="audit_worker",
            ok=False,
            summary="unavailable",
            reason=rag_error or f"Worker not ready (status={status or 'unknown'}).",
        )

    def analyze(
        self,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        *,
        pr_number: int | None = None,
        pr_title: str = "",
        patch_text: str = "",
    ) -> WorkerAnalysisResult:
        """Query POST /v1/analyze and format bounded static + historical bug Markdown."""
        if not self.config.url:
            return WorkerAnalysisResult(ok=False, error="audit_worker.url is not configured.")

        if patch_text and self.supports_analyze_patch() is False:
            return WorkerAnalysisResult(
                ok=False,
                error="audit_worker does not advertise analyze_patch capability.",
            )

        token = ""
        try:
            headers, token = self._resolve_auth_headers(
                base_headers={"Content-Type": "application/json", "Accept": "application/json"}
            )
            normalized_pr_number = (
                pr_number
                if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0
                else None
            )
            payload: dict[str, Any] = {
                "repo_url": repo_url,
                "base_sha": base_sha,
                "head_sha": head_sha,
                "pr_number": normalized_pr_number,
                "pr_title": pr_title,
                "suites": list(self.config.suites),
                "rag_top_k": self.config.rag_top_k,
            }
            if patch_text:
                payload["patch_text"] = patch_text
            url = f"{self.config.url.rstrip('/')}/v1/analyze"
            wait_started: float | None = None
            busy_deadline: float | None = None
            next_req_timeout = float(self.config.timeout_s)
            last_wait_log = 0.0
            while True:
                try:
                    data = post_json(
                        url,
                        headers,
                        payload,
                        provider_label="audit_worker",
                        timeout=next_req_timeout,
                        max_attempts=1 if wait_started is not None else 2,
                        deadline_monotonic=busy_deadline,
                        allow_local_http=True,
                    )
                    if wait_started is not None:
                        _log_worker(
                            f"/v1/analyze succeeded after {int(time.monotonic() - wait_started)}s wait."
                        )
                    break
                except Exception as exc:
                    err_text = redact_secrets(str(exc), [token])
                    wait_reason = _classify_waitable_analyze_error(err_text)
                    if wait_reason is None:
                        raise
                    now = time.monotonic()
                    if wait_started is None:
                        wait_started = now
                        busy_deadline = now + _ANALYZE_BUSY_WAIT_CAP_S
                        last_wait_log = now
                        _log_worker(
                            f"/v1/analyze waiting ({wait_reason}; will retry for up to "
                            f"{int(_ANALYZE_BUSY_WAIT_CAP_S)}s)..."
                        )
                    waited = now - wait_started
                    if waited >= _ANALYZE_BUSY_WAIT_CAP_S:
                        raise
                    if (now - last_wait_log) >= 60.0:
                        last_wait_log = now
                        _log_worker(
                            f"/v1/analyze still waiting ({wait_reason}, "
                            f"waited {int(waited)}s / cap {int(_ANALYZE_BUSY_WAIT_CAP_S)}s)"
                        )
                    sleep_s = min(_ANALYZE_BUSY_POLL_INTERVAL_S, max(0.0, _ANALYZE_BUSY_WAIT_CAP_S - waited))
                    rem_after_sleep = max(1.0, _ANALYZE_BUSY_WAIT_CAP_S - waited - sleep_s)
                    next_req_timeout = min(float(self.config.timeout_s), rem_after_sleep)
                    if sleep_s > 0:
                        time.sleep(sleep_s)
        except Exception as exc:
            return WorkerAnalysisResult(
                ok=False,
                error=redact_secrets(str(exc), [token]),
            )

        patch_applied = bool(data.get("patch_applied", False))
        if patch_text and not patch_applied:
            with self._health_lock:
                self._capabilities = frozenset()
            return WorkerAnalysisResult(
                ok=False,
                error="audit_worker did not apply patch_text (older worker version).",
            )

        raw_static = data.get("static")
        static_map = raw_static if isinstance(raw_static, Mapping) else None
        raw_rag = data.get("rag")
        rag_map = raw_rag if isinstance(raw_rag, Mapping) else None

        static_md = redact_secrets(
            format_static_analysis(static_map, max_bytes=self.config.max_static_bytes),
            [token],
        )
        rag_md = redact_secrets(
            format_historical_bugs(rag_map, max_bytes=self.config.max_rag_bytes),
            [token],
        )

        has_prod_cpp = bool(static_map.get("has_prod_cpp_changes", False)) if static_map else False
        changed_prod_count = (
            _safe_int(static_map.get("changed_prod_functions_count", 0)) if static_map else 0
        )
        candidate_tests_count = 0
        candidate_unit_tests: tuple[str, ...] = ()
        candidate_functional_tests: tuple[str, ...] = ()
        candidate_fuzz_targets: tuple[str, ...] = ()
        if static_map:
            raw_candidates = static_map.get("candidate_tests")
            if isinstance(raw_candidates, Mapping):
                candidate_unit_tests = _extract_candidate_test_ids(raw_candidates.get("unit"))
                candidate_functional_tests = _extract_candidate_test_ids(raw_candidates.get("functional"))
                candidate_fuzz_targets = _extract_candidate_test_ids(raw_candidates.get("fuzz"))
                for cat in ("unit", "functional", "fuzz"):
                    cat_entries = raw_candidates.get(cat)
                    if isinstance(cat_entries, Sequence) and not isinstance(
                        cat_entries, (str, bytes, bytearray)
                    ):
                        candidate_tests_count += sum(1 for item in cat_entries if isinstance(item, Mapping))
        rag_matches_count = 0
        if rag_map:
            raw_matches = rag_map.get("matches")
            if isinstance(raw_matches, Sequence) and not isinstance(raw_matches, (str, bytes, bytearray)):
                rag_matches_count = sum(1 for item in raw_matches if isinstance(item, Mapping))
        analysis_complete = bool(static_map.get("analysis_complete", False)) if static_map else False
        elapsed_s = _safe_float(data.get("elapsed_s", 0.0))

        return WorkerAnalysisResult(
            ok=True,
            static_markdown=static_md,
            historical_bugs_markdown=rag_md,
            has_prod_cpp_changes=has_prod_cpp,
            changed_prod_functions_count=changed_prod_count,
            candidate_tests_count=candidate_tests_count,
            rag_matches_count=rag_matches_count,
            analysis_complete=analysis_complete,
            elapsed_s=elapsed_s,
            candidate_functional_tests=candidate_functional_tests,
            candidate_unit_tests=candidate_unit_tests,
            candidate_fuzz_targets=candidate_fuzz_targets,
            patch_applied=patch_applied,
        )

    def run_dynamic_job(
        self,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        *,
        pr_number: int | None = None,
        has_prod_cpp_changes: bool = False,
        suites: Sequence[str] | None = None,
        changed_files: Sequence[str] = (),
        candidate_functional_tests: Sequence[str] = (),
        candidate_unit_tests: Sequence[str] = (),
        candidate_fuzz_targets: Sequence[str] = (),
        patch_text: str = "",
    ) -> DynamicVerificationResult:
        """Submit a POST /v1/dynamic/jobs verification job and poll until completion or deadline."""
        if not self.config.url:
            return DynamicVerificationResult(
                ok=False,
                ran=False,
                all_passed=False,
                build_ok=True,
                error="audit_worker.url is not configured.",
            )

        token = ""
        try:
            post_headers, token = self._resolve_auth_headers(
                base_headers={"Content-Type": "application/json", "Accept": "application/json"}
            )
            poll_headers = {"Accept": "application/json"}
            if "Authorization" in post_headers:
                poll_headers["Authorization"] = post_headers["Authorization"]
        except Exception as exc:
            return DynamicVerificationResult(
                ok=False,
                ran=False,
                all_passed=False,
                build_ok=True,
                error=redact_secrets(str(exc), [token]),
            )

        normalized_pr_number = (
            pr_number
            if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0
            else None
        )
        effective_suites = list(suites) if suites is not None else list(self.config.dynamic_suites)
        with self._health_lock:
            cached_suites = self._suites_available
        if cached_suites is not None:
            effective_suites = _intersect_suites(effective_suites, cached_suites)
            if not effective_suites:
                return DynamicVerificationResult(
                    ok=True,
                    ran=False,
                    all_passed=True,
                    build_ok=True,
                    summary_line="dynamic verification not supported/disabled on worker",
                )

        payload: dict[str, Any] = {
            "repo_url": repo_url,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "pr_number": normalized_pr_number,
            "has_prod_cpp_changes": bool(has_prod_cpp_changes),
            "suites": effective_suites,
            "changed_files": list(changed_files),
            "candidate_tests": {
                "functional": list(candidate_functional_tests),
                "unit": list(candidate_unit_tests),
                "fuzz": list(candidate_fuzz_targets),
            },
            "patch_text": patch_text,
        }

        base_url = self.config.url.rstrip("/")
        dyn_timeout_s = float(self.config.dynamic_timeout_s)
        # Allow a bounded finalization grace window on long runs (>= 300s) so when
        # dynamic_timeout_s matches the worker's overall_timeout_s, the worker can finish
        # finalizing and return completed partial suites before the client stops polling.
        poll_grace_s = min(120.0, dyn_timeout_s * 0.05) if dyn_timeout_s >= 300.0 else 0.0
        exec_budget_s = dyn_timeout_s + poll_grace_s
        queue_wait_cap_s = max(float(self.config.dynamic_queue_wait_timeout_s), exec_budget_s)
        submitted_at = time.monotonic()
        queue_deadline = submitted_at + queue_wait_cap_s
        submit_deadline = submitted_at + max(30.0, exec_budget_s)

        def _submit_dynamic_job() -> dict[str, Any]:
            return post_json(
                f"{base_url}/v1/dynamic/jobs",
                post_headers,
                payload,
                provider_label="audit_worker",
                timeout=30.0,
                max_attempts=1,
                deadline_monotonic=submit_deadline,
                allow_local_http=True,
            )

        def _handle_submit_exception(exc: Exception) -> DynamicVerificationResult | None:
            err_text = redact_secrets(str(exc), [token])
            m = _HTTP_CODE_RE.match(err_text)
            if m and int(m.group(1)) in (404, 503):
                return DynamicVerificationResult(
                    ok=True,
                    ran=False,
                    all_passed=True,
                    build_ok=True,
                    summary_line="dynamic verification not supported/disabled on worker",
                )
            return DynamicVerificationResult(
                ok=False,
                ran=False,
                all_passed=False,
                build_ok=True,
                error=err_text,
            )

        try:
            submit_resp = _submit_dynamic_job()
        except Exception as exc:
            err_text = redact_secrets(str(exc), [token])
            m = _HTTP_CODE_RE.match(err_text)
            if m and int(m.group(1)) == 400:
                body = m.group(2).strip()
                parsed_400: Any = None
                if body.startswith("{"):
                    try:
                        parsed_400 = json.loads(body)
                    except json.JSONDecodeError:
                        parsed_400 = None
                if isinstance(parsed_400, Mapping) and isinstance(parsed_400.get("supported_suites"), list):
                    supported = tuple(
                        s.strip().lower()
                        for s in parsed_400["supported_suites"]
                        if isinstance(s, str) and s.strip()
                    )
                    with self._health_lock:
                        self._suites_available = supported
                    filtered_suites = _intersect_suites(effective_suites, supported)
                    if not filtered_suites:
                        return DynamicVerificationResult(
                            ok=True,
                            ran=False,
                            all_passed=True,
                            build_ok=True,
                            summary_line="dynamic verification not supported/disabled on worker",
                        )
                    payload["suites"] = filtered_suites
                    try:
                        submit_resp = _submit_dynamic_job()
                    except Exception as retry_exc:
                        res_retry = _handle_submit_exception(retry_exc)
                        if res_retry is None:
                            raise RuntimeError("Unexpected None from _handle_submit_exception") from retry_exc
                        return res_retry
                else:
                    return DynamicVerificationResult(
                        ok=False,
                        ran=False,
                        all_passed=False,
                        build_ok=True,
                        error=err_text,
                    )
            else:
                res_err = _handle_submit_exception(exc)
                if res_err is None:
                    raise RuntimeError("Unexpected None from _handle_submit_exception") from exc
                return res_err

        job_id = str(submit_resp.get("job_id") or "").strip()
        if not job_id or not _JOB_ID_RE.fullmatch(job_id):
            return DynamicVerificationResult(
                ok=False,
                ran=False,
                all_passed=False,
                build_ok=True,
                error="Audit worker /v1/dynamic/jobs response missing or invalid job_id.",
            )

        poll_url = f"{base_url}/v1/dynamic/jobs/{job_id}"
        poll_interval = float(self.config.dynamic_poll_interval_s)

        def _timeout_result(*, queued_only: bool = False) -> DynamicVerificationResult:
            if queued_only:
                msg = (
                    f"Dynamic verification queue/warm-up wait deadline exceeded after "
                    f"{queue_wait_cap_s:.0f}s while job {job_id} remained queued."
                )
                return DynamicVerificationResult(
                    ok=False,
                    ran=False,
                    all_passed=False,
                    build_ok=True,
                    failure_summary=msg,
                    markdown=f"Summary: status=`timed_out`; all_passed=`false`\nFailure summary: {msg}",
                    summary_line=f"TIMED OUT waiting in queue after {queue_wait_cap_s:.0f}s",
                    elapsed_s=queue_wait_cap_s,
                    error=msg,
                    timed_out=True,
                )
            msg = (
                f"Dynamic verification polling deadline exceeded after "
                f"{dyn_timeout_s:.0f}s (job {job_id})."
            )
            return DynamicVerificationResult(
                ok=True,
                ran=True,
                all_passed=False,
                build_ok=True,
                failure_summary=msg,
                markdown=f"Summary: status=`timed_out`; all_passed=`false`\nFailure summary: {msg}",
                summary_line=f"TIMED OUT after {dyn_timeout_s:.0f}s",
                elapsed_s=dyn_timeout_s,
                error=msg,
                timed_out=True,
            )

        submit_status = str(submit_resp.get("status") or "").strip().lower()
        run_deadline: float | None = (
            submitted_at + exec_budget_s if submit_status == "running" else None
        )
        waiting_logged = False
        waited_in_queue = False
        last_wait_log_at = submitted_at
        consecutive_poll_errors = 0
        first_poll_err_at = 0.0
        last_poll_err_log_at = 0.0

        while True:
            now = time.monotonic()
            active_deadline = run_deadline if run_deadline is not None else queue_deadline
            remaining = active_deadline - now
            if remaining <= 0:
                return _timeout_result(queued_only=(run_deadline is None))
            try:
                job_data = get_json(
                    poll_url,
                    poll_headers,
                    provider_label="audit_worker",
                    timeout=30.0,
                    max_attempts=1,
                    deadline_monotonic=active_deadline,
                    allow_local_http=True,
                )
                if consecutive_poll_errors > 0:
                    _log_worker(
                        f"job {job_id[:8]} polling recovered after "
                        f"{consecutive_poll_errors} transient error(s)"
                    )
                    consecutive_poll_errors = 0
                    first_poll_err_at = 0.0
                    last_poll_err_log_at = 0.0
            except TimeoutError as exc:
                now_err = time.monotonic()
                err_text = redact_secrets(str(exc) or "request timed out", [token])
                if now_err >= active_deadline or "exceeded deadline" in err_text.lower():
                    return _timeout_result(queued_only=(run_deadline is None))
                consecutive_poll_errors += 1
                if first_poll_err_at == 0.0:
                    first_poll_err_at = now_err
                if consecutive_poll_errors < _MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS:
                    backoff_s = _transient_poll_backoff_s(consecutive_poll_errors, poll_interval)
                    if (
                        consecutive_poll_errors == 1
                        or (now_err - last_poll_err_log_at) >= _POLL_ERROR_LOG_INTERVAL_S
                    ):
                        _log_worker(
                            f"job {job_id[:8]} poll request timeout "
                            f"({consecutive_poll_errors}/{_MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS}, "
                            f"backoff={backoff_s:.0f}s): {err_text}"
                        )
                        last_poll_err_log_at = now_err
                    sleep_rem = active_deadline - now_err
                    if sleep_rem > 0:
                        time.sleep(min(backoff_s, sleep_rem))
                    continue
                waited_err_s = max(0.0, now_err - first_poll_err_at)
                poll_err_msg = (
                    f"Dynamic job {job_id[:8]} polling failed after "
                    f"{consecutive_poll_errors} consecutive request timeout(s) "
                    f"over {waited_err_s:.0f}s: {err_text}"
                )
                _log_worker(poll_err_msg)
                return DynamicVerificationResult(
                    ok=False,
                    ran=False,
                    all_passed=False,
                    build_ok=True,
                    error=poll_err_msg,
                )
            except Exception as exc:
                err_text = redact_secrets(str(exc), [token])
                now_err = time.monotonic()
                if now_err >= active_deadline:
                    return _timeout_result(queued_only=(run_deadline is None))
                if _is_transient_poll_error(err_text):
                    consecutive_poll_errors += 1
                    if first_poll_err_at == 0.0:
                        first_poll_err_at = now_err
                    if consecutive_poll_errors < _MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS:
                        backoff_s = _transient_poll_backoff_s(consecutive_poll_errors, poll_interval)
                        if (
                            consecutive_poll_errors == 1
                            or (now_err - last_poll_err_log_at) >= _POLL_ERROR_LOG_INTERVAL_S
                        ):
                            _log_worker(
                                f"job {job_id[:8]} transient poll error "
                                f"({consecutive_poll_errors}/{_MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS}, "
                                f"backoff={backoff_s:.0f}s): {err_text}"
                            )
                            last_poll_err_log_at = now_err
                        sleep_rem = active_deadline - now_err
                        if sleep_rem > 0:
                            time.sleep(min(backoff_s, sleep_rem))
                        continue
                    waited_err_s = max(0.0, now_err - first_poll_err_at)
                    _log_worker(
                        f"job {job_id[:8]} abandoning poll after "
                        f"{consecutive_poll_errors} consecutive transient error(s) "
                        f"over {waited_err_s:.0f}s: {err_text}"
                    )
                else:
                    _log_worker(f"job {job_id[:8]} poll failed (non-transient): {err_text}")
                return DynamicVerificationResult(
                    ok=False,
                    ran=False,
                    all_passed=False,
                    build_ok=True,
                    error=err_text,
                )

            status = str(job_data.get("status") or "").strip().lower()
            if status in _TERMINAL_JOB_STATUSES:
                break
            if status and status not in _ACTIVE_JOB_STATUSES:
                err_msg = redact_secrets(
                    str(job_data.get("error") or f"Unrecognized dynamic job status: {status!r}"),
                    [token],
                )
                return DynamicVerificationResult(
                    ok=False,
                    ran=(run_deadline is not None),
                    all_passed=False,
                    build_ok=True,
                    failure_summary=err_msg,
                    error=err_msg,
                )

            now_after = time.monotonic()
            if status in _WAITING_JOB_STATUSES and run_deadline is None:
                waited_in_queue = True
                if not waiting_logged:
                    _log_worker(
                        f"job {job_id[:8]} is {status} "
                        f"(waiting for worker warm-up or active job; execution timeout paused)"
                    )
                    waiting_logged = True
                    last_wait_log_at = now_after
                elif now_after - last_wait_log_at >= 60.0:
                    waited_s = max(0.0, now_after - submitted_at)
                    _log_worker(
                        f"job {job_id[:8]} still {status} "
                        f"(waited {waited_s:.0f}s / cap {queue_wait_cap_s:.0f}s)"
                    )
                    last_wait_log_at = now_after
                active_deadline = queue_deadline
            else:
                if run_deadline is None:
                    run_deadline = now_after + exec_budget_s
                    if waited_in_queue:
                        waited_s = max(0.0, now_after - submitted_at)
                        _log_worker(
                            f"job {job_id[:8]} started ({status or 'running'}) after "
                            f"{waited_s:.0f}s wait; execution timeout ({dyn_timeout_s:.0f}s) now active"
                        )
                active_deadline = run_deadline

            remaining_after = active_deadline - now_after
            if remaining_after <= 0:
                return _timeout_result(queued_only=(run_deadline is None))
            time.sleep(min(poll_interval, remaining_after))

        build_map = _as_mapping(job_data.get("build"))
        build_ok = bool(build_map.get("ok", True))
        compile_error = ""
        if not build_ok:
            raw_compile = str(
                build_map.get("error_tail")
                or job_data.get("error")
                or job_data.get("failure_summary")
                or ""
            )
            compile_error = redact_secrets(raw_compile, [token])

        fuzz_build_map = _as_mapping(job_data.get("fuzz_build"))
        fuzz_build_bad = bool(fuzz_build_map.get("ran", False)) and not bool(
            fuzz_build_map.get("ok", False)
        )
        suites_map = _as_mapping(job_data.get("suites"))
        any_suite_bad = any(
            isinstance(s_obj, Mapping)
            and bool(s_obj.get("ran", False))
            and (not bool(s_obj.get("ok", False)) or bool(s_obj.get("timed_out", False)))
            for s_name, s_obj in suites_map.items()
            if str(s_name).strip().lower() not in ADVISORY_DYNAMIC_SUITES
        )
        raw_all_passed = bool(job_data.get("all_passed", False))
        all_passed = (
            raw_all_passed
            and (status == "completed")
            and build_ok
            and not fuzz_build_bad
            and not any_suite_bad
        )

        failure_summary = redact_secrets(str(job_data.get("failure_summary") or "").strip(), [token])
        job_err = redact_secrets(str(job_data.get("error") or "").strip(), [token])
        if not all_passed and not failure_summary:
            failure_summary = job_err or f"Dynamic verification {status}."

        markdown_raw, summary_line_raw = format_dynamic_verification(
            job_data,
            max_bytes=self.config.max_dynamic_bytes,
        )
        markdown = redact_secrets(markdown_raw, [token])
        summary_line = redact_secrets(summary_line_raw, [token])
        mutation_raw = format_mutation_testing(job_data, max_bytes=self.config.max_mutation_bytes)
        coverage_raw = format_fuzz_coverage(job_data, max_bytes=self.config.max_coverage_bytes)
        mutation_markdown = redact_secrets(mutation_raw, [token])
        coverage_markdown = redact_secrets(coverage_raw, [token])

        mut_suite = _as_mapping(suites_map.get("mutation_test"))
        survivors_count = 0
        mutation_stage2_untested = 0
        mutation_stage2_timed_out = False
        mutation_untested = 0
        mutation_aborted = False
        if bool(mut_suite.get("ran", False)):
            raw_surv_list = mut_suite.get("survivors")
            fallback_surv = (
                len(raw_surv_list)
                if isinstance(raw_surv_list, Sequence) and not isinstance(raw_surv_list, (str, bytes, bytearray))
                else 0
            )
            survivors_count = _safe_int(mut_suite.get("survived", fallback_surv))
            mutation_stage2_untested = max(0, _safe_int(mut_suite.get("stage2_untested", 0)))
            mutation_stage2_timed_out = bool(mut_suite.get("stage2_timed_out", False))
            mutation_untested = max(0, _safe_int(mut_suite.get("untested", 0)))
            mutation_aborted = (
                not bool(mut_suite.get("ok", True))
                or bool(mut_suite.get("oom_guarded", False))
                or bool(mut_suite.get("timed_out", False))
                or mutation_untested > 0
            )

        cov_suite = _as_mapping(suites_map.get("fuzz_coverage"))
        uncovered_lines_count = 0
        if bool(cov_suite.get("ran", False)):
            c_total = _safe_int(cov_suite.get("changed_lines_total", 0))
            c_cov = _safe_int(cov_suite.get("changed_lines_covered", 0))
            if c_total > 0:
                uncovered_lines_count = max(0, c_total - c_cov)
            else:
                raw_hunks = cov_suite.get("uncovered_hunks")
                if isinstance(raw_hunks, Sequence) and not isinstance(raw_hunks, (str, bytes, bytearray)):
                    for h in raw_hunks:
                        if isinstance(h, Mapping):
                            h_lines = h.get("lines")
                            if isinstance(h_lines, Sequence) and not isinstance(h_lines, (str, bytes, bytearray)):
                                uncovered_lines_count += len(h_lines)

        elapsed_s = _safe_float(job_data.get("elapsed_s", 0.0))
        worker_log_summary = redact_secrets(
            _truncate_utf8(str(job_data.get("worker_log_summary") or "").strip(), 16_384),
            [token],
        )
        raw_telemetry = job_data.get("telemetry")
        telemetry_summary = redact_secrets(
            format_worker_telemetry(raw_telemetry if isinstance(raw_telemetry, Mapping) else None),
            [token],
        )

        return DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=all_passed,
            build_ok=build_ok,
            compile_error=compile_error,
            failure_summary=failure_summary,
            markdown=markdown,
            summary_line=summary_line,
            elapsed_s=elapsed_s,
            error=job_err,
            mutation_markdown=mutation_markdown,
            coverage_markdown=coverage_markdown,
            survivors_count=survivors_count,
            mutation_stage2_untested=mutation_stage2_untested,
            mutation_stage2_timed_out=mutation_stage2_timed_out,
            mutation_untested=mutation_untested,
            mutation_aborted=mutation_aborted,
            uncovered_lines_count=uncovered_lines_count,
            timed_out=(status == "timed_out"),
            worker_log_summary=worker_log_summary,
            telemetry_summary=telemetry_summary,
            iwyu_fast_path=bool(job_data.get("iwyu_fast_path", False)),
            comment_only_fast_path=bool(job_data.get("comment_only_fast_path", False)),
        )

    def run_repro_verification(
        self,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        *,
        pr_number: int | None = None,
        patch_text: str = "",
        mode: str,
        target_file: str = "",
        test_case_name: str = "",
        includes: Sequence[str] = (),
        test_code: str = "",
        fuzz_target: str = "",
        input_b64: str = "",
        input_builder: str = "",
        changed_files: Sequence[str] | None = None,
        timeout_s: float = 180.0,
        budget_s: float | None = None,
        differential: bool = False,
        harvest_fuzz_seed: bool = False,
    ) -> WorkerReproResult:
        """Submit POST /v1/dynamic/verify-repro and poll GET /v1/dynamic/jobs/<job_id>."""
        extra_auth = getattr(self, "auth_token", "")

        def _secrets(tok: str) -> list[str]:
            return [s for s in (tok, extra_auth) if isinstance(s, str) and s]

        if not self.config.url:
            return WorkerReproResult(
                ok=False,
                ran=False,
                outcome="INCONCLUSIVE",
                mode=mode,
                target_file=target_file,
                test_case_name=test_case_name,
                fuzz_target=fuzz_target,
                error="audit_worker.url is not configured.",
            )

        if budget_s is not None:
            try:
                budget_val = float(budget_s)
            except (TypeError, ValueError):
                budget_val = 0.0
            if not math.isfinite(budget_val) or budget_val <= 0.0:
                return WorkerReproResult(
                    ok=False,
                    ran=False,
                    outcome="INCONCLUSIVE",
                    mode=mode,
                    target_file=target_file,
                    test_case_name=test_case_name,
                    fuzz_target=fuzz_target,
                    error="Repro verification budget exhausted.",
                )
        else:
            budget_val = None

        token = ""
        try:
            post_headers, token = self._resolve_auth_headers(
                base_headers={"Content-Type": "application/json", "Accept": "application/json"}
            )
            poll_headers = {"Accept": "application/json"}
            if "Authorization" in post_headers:
                poll_headers["Authorization"] = post_headers["Authorization"]
        except Exception as exc:
            return WorkerReproResult(
                ok=False,
                ran=False,
                outcome="INCONCLUSIVE",
                mode=mode,
                target_file=target_file,
                test_case_name=test_case_name,
                fuzz_target=fuzz_target,
                error=redact_secrets(str(exc), _secrets(token)),
            )

        secrets = _secrets(token)
        normalized_pr_number = (
            pr_number
            if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0
            else None
        )
        try:
            eff_timeout_s = float(timeout_s)
        except (TypeError, ValueError):
            eff_timeout_s = 180.0
        if not math.isfinite(eff_timeout_s) or eff_timeout_s <= 0.0:
            eff_timeout_s = 180.0
        eff_timeout_s = min(eff_timeout_s, MAX_REPRO_SINGLE_RUN_TIMEOUT_S)

        payload: dict[str, Any] = {
            "repo_url": repo_url,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "pr_number": normalized_pr_number,
            "patch_text": patch_text,
            "mode": mode,
            "target_file": target_file,
            "test_case_name": test_case_name,
            "includes": list(includes),
            "test_code": test_code,
            "fuzz_target": fuzz_target,
            "input_b64": input_b64,
            "input_builder": input_builder,
            "changed_files": list(changed_files) if changed_files is not None else [],
            "timeout_s": eff_timeout_s,
        }
        diff_supported = self.differential_repro_supported()
        if differential and diff_supported is not False:
            payload["differential"] = True
        if harvest_fuzz_seed and diff_supported is not False:
            payload["harvest_fuzz_seed"] = True

        base_url = self.config.url.rstrip("/")
        submitted_at = time.monotonic()
        budget_deadline = (submitted_at + budget_val) if budget_val is not None else None
        queue_wait_cap_s = float(self.config.dynamic_queue_wait_timeout_s)
        queue_deadline = submitted_at + queue_wait_cap_s
        if budget_deadline is not None:
            queue_deadline = min(queue_deadline, budget_deadline)
        exec_budget_s = max(eff_timeout_s * 2.5 + 120.0, 300.0)
        submit_deadline = submitted_at + 30.0
        if budget_deadline is not None:
            submit_deadline = min(submit_deadline, budget_deadline)

        try:
            submit_resp = post_json(
                f"{base_url}/v1/dynamic/verify-repro",
                post_headers,
                payload,
                provider_label="audit_worker",
                timeout=min(30.0, max(1.0, submit_deadline - submitted_at)),
                max_attempts=1,
                deadline_monotonic=submit_deadline,
                allow_local_http=True,
            )
        except Exception as exc:
            err_text = redact_secrets(str(exc), secrets)
            m = _HTTP_CODE_RE.match(err_text)
            if m and int(m.group(1)) == 400:
                body = m.group(2).strip()
                detail = body or err_text
                if body.startswith("{"):
                    try:
                        parsed_400 = json.loads(body)
                    except json.JSONDecodeError:
                        parsed_400 = None
                    if isinstance(parsed_400, Mapping) and parsed_400.get("error"):
                        detail = str(parsed_400["error"]).strip()
                return WorkerReproResult(
                    ok=True,
                    ran=False,
                    outcome="COMPILE_ERROR",
                    mode=mode,
                    target_file=target_file,
                    test_case_name=test_case_name,
                    fuzz_target=fuzz_target,
                    head_compile_ok=False,
                    head_error_tail=redact_secrets(detail, secrets),
                    error="",
                )
            return WorkerReproResult(
                ok=False,
                ran=False,
                outcome="INCONCLUSIVE",
                mode=mode,
                target_file=target_file,
                test_case_name=test_case_name,
                fuzz_target=fuzz_target,
                error=err_text,
            )

        job_id = str(submit_resp.get("job_id") or "").strip()
        if not job_id or not _JOB_ID_RE.fullmatch(job_id):
            return WorkerReproResult(
                ok=False,
                ran=False,
                outcome="INCONCLUSIVE",
                mode=mode,
                target_file=target_file,
                test_case_name=test_case_name,
                fuzz_target=fuzz_target,
                error="Audit worker /v1/dynamic/verify-repro response missing or invalid job_id.",
            )

        poll_url = f"{base_url}/v1/dynamic/jobs/{job_id}"
        poll_interval = max(0.01, float(self.config.dynamic_poll_interval_s))
        submit_status = str(submit_resp.get("status") or "").strip().lower()
        run_deadline: float | None = None
        if submit_status == "running":
            run_deadline = submitted_at + exec_budget_s
            if budget_deadline is not None:
                run_deadline = min(run_deadline, budget_deadline)

        def _deadline_result(now_ts: float, *, running: bool) -> WorkerReproResult:
            elapsed = max(0.0, now_ts - submitted_at)
            if running:
                return WorkerReproResult(
                    ok=False,
                    ran=True,
                    outcome="TIMEOUT",
                    mode=mode,
                    target_file=target_file,
                    test_case_name=test_case_name,
                    fuzz_target=fuzz_target,
                    head_timed_out=True,
                    elapsed_s=elapsed,
                    error=redact_secrets(
                        f"Repro verification execution/budget deadline exceeded for job {job_id}.",
                        secrets,
                    ),
                )
            return WorkerReproResult(
                ok=False,
                ran=False,
                outcome="INCONCLUSIVE",
                mode=mode,
                target_file=target_file,
                test_case_name=test_case_name,
                fuzz_target=fuzz_target,
                elapsed_s=elapsed,
                error=redact_secrets(
                    f"Repro verification queue/budget deadline exceeded for job {job_id}.",
                    secrets,
                ),
            )

        consecutive_repro_poll_errors = 0
        last_repro_poll_err_log_at = 0.0
        while True:
            now = time.monotonic()
            active_deadline = run_deadline if run_deadline is not None else queue_deadline
            remaining = active_deadline - now
            if remaining <= 0:
                return _deadline_result(now, running=(run_deadline is not None))

            try:
                job_data = get_json(
                    poll_url,
                    poll_headers,
                    provider_label="audit_worker",
                    timeout=min(30.0, max(1.0, remaining)),
                    max_attempts=1,
                    deadline_monotonic=active_deadline,
                    allow_local_http=True,
                )
                if consecutive_repro_poll_errors > 0:
                    _log_worker(
                        f"repro job {job_id[:8]} polling recovered after "
                        f"{consecutive_repro_poll_errors} transient error(s)"
                    )
                    consecutive_repro_poll_errors = 0
                    last_repro_poll_err_log_at = 0.0
            except TimeoutError as exc:
                now_err = time.monotonic()
                err_text = redact_secrets(str(exc) or "request timed out", secrets)
                if now_err >= active_deadline or "exceeded deadline" in err_text.lower():
                    if run_deadline is not None:
                        return _deadline_result(now_err, running=True)
                    return WorkerReproResult(
                        ok=False,
                        ran=False,
                        outcome="INCONCLUSIVE",
                        mode=mode,
                        target_file=target_file,
                        test_case_name=test_case_name,
                        fuzz_target=fuzz_target,
                        elapsed_s=max(0.0, now_err - submitted_at),
                        error=redact_secrets(
                            f"Repro verification polling timed out for job {job_id}.",
                            secrets,
                        ),
                    )
                consecutive_repro_poll_errors += 1
                if consecutive_repro_poll_errors < _MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS:
                    backoff_s = _transient_poll_backoff_s(consecutive_repro_poll_errors, poll_interval)
                    if (
                        consecutive_repro_poll_errors == 1
                        or (now_err - last_repro_poll_err_log_at) >= _POLL_ERROR_LOG_INTERVAL_S
                    ):
                        _log_worker(
                            f"repro job {job_id[:8]} poll request timeout "
                            f"({consecutive_repro_poll_errors}/{_MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS}, "
                            f"backoff={backoff_s:.0f}s): {err_text}"
                        )
                        last_repro_poll_err_log_at = now_err
                    sleep_rem = active_deadline - now_err
                    if sleep_rem > 0:
                        time.sleep(min(backoff_s, sleep_rem))
                    continue
                _log_worker(
                    f"repro job {job_id[:8]} abandoning poll after "
                    f"{consecutive_repro_poll_errors} consecutive request timeout(s): {err_text}"
                )
                return WorkerReproResult(
                    ok=False,
                    ran=False,
                    outcome="INCONCLUSIVE",
                    mode=mode,
                    target_file=target_file,
                    test_case_name=test_case_name,
                    fuzz_target=fuzz_target,
                    elapsed_s=max(0.0, now_err - submitted_at),
                    error=redact_secrets(
                        f"Repro verification polling timed out for job {job_id}.",
                        secrets,
                    ),
                )
            except Exception as exc:
                err_text = redact_secrets(str(exc), secrets)
                now_err = time.monotonic()
                if run_deadline is not None and now_err >= active_deadline:
                    return WorkerReproResult(
                        ok=False,
                        ran=True,
                        outcome="TIMEOUT",
                        mode=mode,
                        target_file=target_file,
                        test_case_name=test_case_name,
                        fuzz_target=fuzz_target,
                        head_timed_out=True,
                        elapsed_s=max(0.0, now_err - submitted_at),
                        error=err_text,
                    )
                if _is_transient_poll_error(err_text) and now_err < active_deadline:
                    consecutive_repro_poll_errors += 1
                    if consecutive_repro_poll_errors < _MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS:
                        backoff_s = _transient_poll_backoff_s(consecutive_repro_poll_errors, poll_interval)
                        if (
                            consecutive_repro_poll_errors == 1
                            or (now_err - last_repro_poll_err_log_at) >= _POLL_ERROR_LOG_INTERVAL_S
                        ):
                            _log_worker(
                                f"repro job {job_id[:8]} transient poll error "
                                f"({consecutive_repro_poll_errors}/{_MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS}, "
                                f"backoff={backoff_s:.0f}s): {err_text}"
                            )
                            last_repro_poll_err_log_at = now_err
                        sleep_rem = active_deadline - now_err
                        if sleep_rem > 0:
                            time.sleep(min(backoff_s, sleep_rem))
                        continue
                    _log_worker(
                        f"repro job {job_id[:8]} abandoning poll after "
                        f"{consecutive_repro_poll_errors} consecutive transient error(s): {err_text}"
                    )
                else:
                    _log_worker(f"repro job {job_id[:8]} poll failed (non-transient): {err_text}")
                return WorkerReproResult(
                    ok=False,
                    ran=False,
                    outcome="INCONCLUSIVE",
                    mode=mode,
                    target_file=target_file,
                    test_case_name=test_case_name,
                    fuzz_target=fuzz_target,
                    elapsed_s=max(0.0, now_err - submitted_at),
                    error=err_text,
                )

            status = str(job_data.get("status") or "").strip().lower()
            if status in _TERMINAL_JOB_STATUSES:
                break
            if status and status not in _ACTIVE_JOB_STATUSES:
                return WorkerReproResult(
                    ok=False,
                    ran=(run_deadline is not None),
                    outcome="INCONCLUSIVE",
                    mode=mode,
                    target_file=target_file,
                    test_case_name=test_case_name,
                    fuzz_target=fuzz_target,
                    elapsed_s=max(0.0, time.monotonic() - submitted_at),
                    error=redact_secrets(
                        str(job_data.get("error") or f"Unrecognized repro job status: {status!r}"),
                        secrets,
                    ),
                )

            now_after = time.monotonic()
            if status in _WAITING_JOB_STATUSES and run_deadline is None:
                active_deadline = queue_deadline
            else:
                if run_deadline is None:
                    run_deadline = now_after + exec_budget_s
                    if budget_deadline is not None:
                        run_deadline = min(run_deadline, budget_deadline)
                active_deadline = run_deadline

            remaining_after = active_deadline - now_after
            if remaining_after <= 0:
                return _deadline_result(now_after, running=(run_deadline is not None))
            time.sleep(min(poll_interval, remaining_after))

        repro_raw = job_data.get("repro_result")
        if status in ("failed", "timed_out") or not isinstance(repro_raw, Mapping):
            raw_err = str(
                job_data.get("error")
                or job_data.get("failure_summary")
                or (
                    f"Repro verification job {status}."
                    if status in ("failed", "timed_out")
                    else "Audit worker completed verify_repro job without repro_result."
                )
            ).strip()
            return WorkerReproResult(
                ok=False,
                ran=True,
                outcome="TIMEOUT" if status == "timed_out" else "INCONCLUSIVE",
                mode=mode,
                target_file=target_file,
                test_case_name=test_case_name,
                fuzz_target=fuzz_target,
                head_timed_out=(status == "timed_out"),
                elapsed_s=_safe_float(job_data.get("elapsed_s", 0.0)),
                error=redact_secrets(raw_err, secrets),
            )

        head_raw = _as_mapping(repro_raw.get("head_result"))
        base_raw = _as_mapping(repro_raw.get("base_result"))

        return WorkerReproResult(
            ok=True,
            ran=True,
            outcome=redact_secrets(str(repro_raw.get("outcome") or "INCONCLUSIVE").strip(), secrets),
            mode=redact_secrets(str(repro_raw.get("mode") or mode).strip(), secrets),
            target_file=redact_secrets(str(repro_raw.get("target_file") or target_file).strip(), secrets),
            test_case_name=redact_secrets(
                str(repro_raw.get("test_case_name") or test_case_name).strip(), secrets
            ),
            fuzz_target=redact_secrets(
                str(repro_raw.get("fuzz_target") or fuzz_target).strip(), secrets
            ),
            repro_command=redact_secrets(str(repro_raw.get("repro_command") or "").strip(), secrets),
            crash_signature=redact_secrets(str(repro_raw.get("crash_signature") or "").strip(), secrets),
            deterministic_security_sensitive=bool(
                repro_raw.get("deterministic_security_sensitive", False)
            ),
            deterministic_security_reason=redact_secrets(
                str(repro_raw.get("deterministic_security_reason") or "").strip(), secrets
            ),
            head_compile_ok=bool(head_raw.get("compile_ok", True)),
            head_passed=bool(head_raw.get("passed", False)),
            head_timed_out=bool(head_raw.get("timed_out", False)),
            head_output_tail=redact_secrets(str(head_raw.get("output_tail") or "").strip(), secrets),
            head_error_tail=redact_secrets(str(head_raw.get("error_tail") or "").strip(), secrets),
            base_ran=bool(base_raw.get("ran", False)),
            base_compile_ok=bool(base_raw.get("compile_ok", True)),
            base_passed=bool(base_raw.get("passed", False)),
            base_timed_out=bool(base_raw.get("timed_out", False)),
            base_output_tail=redact_secrets(str(base_raw.get("output_tail") or "").strip(), secrets),
            base_error_tail=redact_secrets(str(base_raw.get("error_tail") or "").strip(), secrets),
            elapsed_s=_safe_float(repro_raw.get("elapsed_s", job_data.get("elapsed_s", 0.0))),
            error=redact_secrets(str(job_data.get("error") or "").strip(), secrets),
            differential=bool(repro_raw.get("differential", False)),
            seed_harvested=bool(repro_raw.get("seed_harvested", False)),
        )
