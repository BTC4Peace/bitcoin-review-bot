"""Phase 3b bounded PoC repro verification, calibration formatting, and private hold bundles."""

from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
import secrets
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bitcoin_review_bot.backends.base import ReviewerBackend, StageRequest, StageResult, redact_secrets
from bitcoin_review_bot.config import BotConfig
from bitcoin_review_bot.fs_utils import (
    atomic_write_text,
    is_symlink_or_reparse,
    strip_code_fences,
    strip_details_blocks,
    truncate_utf8,
    truncate_utf8_tail,
)
from bitcoin_review_bot.git_ops import escape_tags, format_audit_user_content
from bitcoin_review_bot.models import (
    DiffPayload,
    DynamicVerificationResult,
    PipelineResult,
    PullRequestInfo,
    ReproFindingResult,
    ReproVerificationSummary,
    TokenUsage,
    WorkerReproResult,
)
from bitcoin_review_bot.prompt import (
    REPRO_FIX_PROMPT,
    REPRO_WRITER_SYSTEM_PROMPT,
    detect_help_wanted,
    sanitize_markdown,
)

HOLD_ID_RE = re.compile(
    r"^[0-9]{8}T[0-9]{6}Z_(?:pr\d+|sha_[0-9a-f]{7,12})_[0-9a-z]{6,12}$"
)
_TEST_CASE_NAME_RE = re.compile(r"^audit_repro_[a-z0-9_]{1,48}$")
_FUZZ_TARGET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_MAX_REPRO_CODE_BYTES = 32_768
_MAX_REPRO_INCLUDES = 16
_MAX_FUZZ_INPUT_BYTES = 65_536
_MAX_FUZZ_BUILDER_BYTES = 8_192
_MAX_VERIFIED_SNIPPET_BYTES = 8_192
_MAX_VERIFIED_APPENDIX_BYTES = 24_000
_MAX_BUNDLE_WORKER_LOG_BYTES = 16_384

_DETAILS_TAG_RE = re.compile(r"<(/?)details(?=[ \t\r\n>])[^>]*>", re.IGNORECASE)
_NEUTRALIZE_DETAILS_SUMMARY_RE = re.compile(
    r"<(?=\s*/?\s*(?:details|summary)\b)",
    re.IGNORECASE,
)
_CANDIDATE_BULLET_RE = re.compile(
    r"^[ \t]*(?:(?:[-*+]|\d+[.)])[ \t]+)?[*_`]{0,3}\[\s*(Bug|Risk)\s*\][*_`]{0,3}(.*)$",
    re.IGNORECASE,
)
_MD_HEADING_RE = re.compile(r"^[ \t]*(#{1,6})[ \t]+(.+?)[ \t#]*$")
_ANY_LIST_START_RE = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])[ \t]+")
_PROVENANCE_PREFIX_RE = re.compile(
    r"^[ \t]*(?:[*_`]{0,3}\(\s*(?:code-reading|dynamic-repro|mutation[- ]survivor|repro-verified)\s*\)[*_`]{0,3}[ \t]*)+",
    re.IGNORECASE,
)
_MUTATION_SURVIVOR_TAG_RE = re.compile(r"\(\s*mutation[- ]survivor\s*\)", re.IGNORECASE)
_DYNAMIC_REPRO_TAG_RE = re.compile(r"\*\(\s*dynamic-repro\s*\)\*", re.IGNORECASE)
_REPRO_VERIFIED_TAG_RE = re.compile(r"\*\(\s*repro-verified\s*\)\*", re.IGNORECASE)
_FENCED_JSON_RE = re.compile(r"```(?:json)?[ \t]*\r?\n(.*?)```", re.DOTALL | re.IGNORECASE)
_BACKTICK_TOKEN_RE = re.compile(r"`([^`\n]{2,120})`")
_REPO_PATH_RE = re.compile(r"\b(?:src|test)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+\b")
_FILE_LINE_RANGE_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])"
    r"((?:src|test|depends|ci|cmake|contrib|doc)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)"
    r":(\d+)(?:-(\d+))?"
)
_ANY_REPO_FILE_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])"
    r"((?:src|test|depends|ci|cmake|contrib|doc)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)"
    r"(?![A-Za-z0-9_./-])"
)
_CANDIDATE_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "into",
        "when",
        "does",
        "not",
        "can",
        "are",
        "has",
        "have",
        "was",
        "were",
        "will",
        "would",
        "may",
        "could",
        "should",
        "still",
        "open",
        "bug",
        "risk",
        "finding",
        "issue",
        "line",
        "lines",
        "file",
        "code",
        "diff",
        "via",
        "per",
        "non",
        "all",
        "any",
        "only",
        "also",
        "without",
        "instead",
        "during",
        "under",
        "after",
        "before",
        "between",
    }
)
_GENERIC_SYMBOLS = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "nullptr",
        "void",
        "bool",
        "char",
        "uint",
        "int64",
        "uint64",
        "size_t",
        "std::string",
        "routine",
        "help-wanted",
    }
)
_FAIL_SUITE_HEAD_RE = re.compile(
    r"^\s*-\s*\*\*([A-Za-z0-9_]+)\*\*[^:\n]*:\s*`(?:FAIL|TIMED_OUT)`",
    re.IGNORECASE,
)
_FAIL_TEST_NAME_RE = re.compile(
    r"^\s*-\s*(?:Failed tests|Failed)\s*:\s*(.+)$",
    re.IGNORECASE,
)
_FAIL_ITEM_RE = re.compile(
    r"^\s*-\s*`([^`\n]+)`\s*:\s*`FAIL`",
    re.IGNORECASE,
)

_REPRODUCED_OUTCOMES = frozenset(
    {
        "REPRODUCED_REGRESSION",
        "REPRODUCED_NEW_API",
        "DIFFERENTIAL_DIVERGENCE",
        "PRE_EXISTING",
    }
)
_VERIFIED_OUTCOMES = frozenset(
    {"REPRODUCED_REGRESSION", "REPRODUCED_NEW_API", "DIFFERENTIAL_DIVERGENCE"}
)
_RAND_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


_strip_details_blocks = strip_details_blocks
_truncate_utf8 = truncate_utf8
_truncate_utf8_tail = truncate_utf8_tail


def _fence_for_text(text: str) -> str:
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _neutralize_details_tags(text: str) -> str:
    """Escape <details>/<summary> open/close tags so outer <details> wrappers cannot break."""
    if not text:
        return ""
    return _NEUTRALIZE_DETAILS_SUMMARY_RE.sub("&lt;", text)


def _neutralize_prose_html(text: str) -> str:
    """Collapse single-line prose metadata and escape raw HTML angle brackets."""
    cleaned = " ".join((text or "").split())
    return cleaned.replace("<", "&lt;")


def _wrap_inline_code_safe(value: str) -> str:
    """Normalize single-line inline code, neutralize <details>/<summary>, and avoid backtick collisions."""
    cleaned = _neutralize_details_tags(" ".join((value or "").split()))
    used = {len(m.group(0)) for m in re.finditer(r"`+", cleaned)}
    fence_len = 1
    while fence_len in used:
        fence_len += 1
    fence = "`" * fence_len
    if not cleaned or cleaned.startswith(("`", " ")) or cleaned.endswith(("`", " ")):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _extract_phase3a_failure_markers(
    dyn_res: DynamicVerificationResult | None,
) -> tuple[set[str], set[str], set[str]]:
    """Extract failed (suite_names, test_or_target_ids, compile_files) from Phase 3a failure output."""
    if dyn_res is None or not dyn_res.ran or dyn_res.all_passed:
        return set(), set(), set()

    failed_suites: set[str] = set()
    failed_ids: set[str] = set()
    compile_files: set[str] = set()

    for line in (dyn_res.markdown or "").splitlines():
        m_suite = _FAIL_SUITE_HEAD_RE.match(line)
        if m_suite:
            sname = m_suite.group(1).strip().lower()
            if sname == "build":
                failed_suites.add("build")
            else:
                failed_suites.add(sname)
            continue
        m_item = _FAIL_ITEM_RE.match(line)
        if m_item:
            tok = m_item.group(1).strip().lower()
            if len(tok) >= 3:
                failed_ids.add(tok)
            continue
        m_fail = _FAIL_TEST_NAME_RE.match(line)
        if m_fail:
            rest = m_fail.group(1)
            for bt in _BACKTICK_TOKEN_RE.findall(rest):
                tok = bt.strip().lower()
                if len(tok) >= 3:
                    failed_ids.add(tok)

    for summary_src in (dyn_res.failure_summary or "", dyn_res.summary_line or "", dyn_res.error or ""):
        low_sum = summary_src.lower()
        for sname in (
            "ctest_all",
            "unit_stress",
            "functional_all",
            "flake_stress",
            "fuzz_smoke",
            "tsan_verify",
            "nowallet_compile",
            "gcc_compile",
            "valgrind_fuzz",
            "bench_sanity",
            "lint_check",
        ):
            if sname in low_sum:
                failed_suites.add(sname)
        for bt in _BACKTICK_TOKEN_RE.findall(summary_src):
            tok = bt.strip().lower()
            if len(tok) >= 3:
                failed_ids.add(tok)
        for path in _REPO_PATH_RE.findall(summary_src):
            failed_ids.add(path.lower())
        # Also match common bare test names like `rpc_tests` or `feature_foo.py`
        for tok in re.findall(r"\b[A-Za-z0-9_.-]+(?:_tests|\.py)\b", summary_src):
            failed_ids.add(tok.lower())

    if not dyn_res.build_ok and dyn_res.compile_error:
        for path in _REPO_PATH_RE.findall(dyn_res.compile_error):
            compile_files.add(path.lower())

    return failed_suites, failed_ids, compile_files


def _has_phase3a_warning_signal(dyn_res: DynamicVerificationResult | None) -> bool:
    """Return True when Phase 3a build completed with diff compiler warnings or new alt-macro diagnostics."""
    if dyn_res is None or not dyn_res.ran:
        return False
    md = dyn_res.markdown or ""
    return "Diff compiler warnings (" in md or "Alternate-macro new diagnostics (" in md


def _matches_phase3a_failure(
    bullet_text: str,
    dyn_res: DynamicVerificationResult | None,
    failed_suites: set[str],
    failed_ids: set[str],
    compile_files: set[str],
) -> bool:
    if dyn_res is None or not dyn_res.ran:
        return False
    has_warning_signal = _has_phase3a_warning_signal(dyn_res)
    if dyn_res.all_passed and not has_warning_signal:
        return False
    if _DYNAMIC_REPRO_TAG_RE.search(bullet_text):
        return True
    if dyn_res.all_passed:
        return False

    low_text = bullet_text.lower()
    for fid in failed_ids:
        if re.search(rf"(?<![A-Za-z0-9_./-]){re.escape(fid)}(?![A-Za-z0-9_./-])", low_text):
            return True

    for sname in failed_suites:
        if sname == "build":
            continue
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(sname)}(?![A-Za-z0-9_])", low_text):
            return True

    if not dyn_res.build_ok and (
        "compile" in low_text or "build fail" in low_text or "failed to build" in low_text
    ):
        if any(cf in low_text for cf in compile_files) or "phase 3a" in low_text or "dynamic verification" in low_text:
            return True

    return False


def _is_mutation_survivor_finding(first_line_rest: str) -> bool:
    """Return True when a finding's leading provenance tag marks it as a mutation-survivor coverage gap."""
    m = _PROVENANCE_PREFIX_RE.match(first_line_rest or "")
    return bool(m and _MUTATION_SURVIVOR_TAG_RE.search(m.group(0)))


def _balance_inline_backticks(text: str, *, suffix: str = "") -> str:
    """Ensure truncated single-line heading/title text never leaves an unclosed backtick span."""
    body = text[: -len(suffix)] if suffix and text.endswith(suffix) else text
    if body.count("`") % 2 == 1:
        last_bt = body.rfind("`")
        trimmed = body[:last_bt].rstrip(" ,;:-(")
        body = trimmed if trimmed else body.replace("`", "")
    return f"{body}{suffix}" if suffix else body


def _clean_finding_title(first_line_rest: str, severity: str) -> str:
    cleaned = _PROVENANCE_PREFIX_RE.sub("", first_line_rest or "").strip()
    cleaned = re.sub(r"^[*_:\-\u2014\s]+", "", cleaned)
    cleaned = re.sub(r"(?<!\*)\*\*(?!\*)", "", cleaned)
    cleaned = re.sub(r"[:\s]+$", "", cleaned)
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return f"{severity} finding"
    if len(cleaned) > 160:
        balanced = _balance_inline_backticks(cleaned[:157].rstrip(), suffix="...")
        return balanced if balanced and balanced != "..." else f"{severity} finding"
    balanced = _balance_inline_backticks(cleaned)
    return balanced if balanced else f"{severity} finding"


def _normalize_candidate_title(title: str) -> str:
    cleaned = _FILE_LINE_RANGE_RE.sub(" ", title or "")
    cleaned = _ANY_REPO_FILE_RE.sub(" ", cleaned)
    tokens = re.findall(r"[a-z0-9_]+", cleaned.lower())
    return " ".join(tokens)


def _candidate_fingerprint(title: str, full_text: str) -> dict[str, Any]:
    title_no_paths = _ANY_REPO_FILE_RE.sub(" ", _FILE_LINE_RANGE_RE.sub(" ", title or ""))
    title_words = {
        tok
        for tok in re.findall(r"[a-z0-9_]{3,}", title_no_paths.lower())
        if tok not in _CANDIDATE_STOPWORDS and not tok.isdigit()
    }
    line_ranges: list[tuple[str, int, int]] = []
    for m in _FILE_LINE_RANGE_RE.finditer(full_text or ""):
        path = m.group(1).lower()
        start_ln = int(m.group(2))
        end_ln = max(start_ln, int(m.group(3))) if m.group(3) else start_ln
        line_ranges.append((path, start_ln, end_ln))

    files = {m.group(1).lower() for m in _ANY_REPO_FILE_RE.finditer(full_text or "")}
    symbols: set[str] = set()
    for raw_tok in _BACKTICK_TOKEN_RE.findall(full_text or ""):
        tok = raw_tok.strip()
        if not tok or " " in tok or "/" in tok:
            continue
        tok = re.sub(r"\(\s*\)$", "", tok).strip()
        low = tok.lower()
        if len(low) < 4 or low.isdigit() or low in _GENERIC_SYMBOLS:
            continue
        symbols.add(low)
        if "::" in low:
            tail = low.rsplit("::", 1)[-1]
            if len(tail) >= 4 and tail not in _GENERIC_SYMBOLS:
                symbols.add(tail)

    return {
        "norm_title": _normalize_candidate_title(title),
        "title_words": title_words,
        "line_ranges": line_ranges,
        "files": files,
        "symbols": symbols,
    }


def _is_duplicate_candidate(fp_a: Mapping[str, Any], fp_b: Mapping[str, Any]) -> bool:
    ranges_a: list[tuple[str, int, int]] = fp_a["line_ranges"]
    ranges_b: list[tuple[str, int, int]] = fp_b["line_ranges"]
    same_line_range = any(
        p1 == p2 and s1 <= e2 and s2 <= e1
        for p1, s1, e1 in ranges_a
        for p2, s2, e2 in ranges_b
    )
    if ranges_a and ranges_b and not same_line_range:
        return False

    norm_a = str(fp_a.get("norm_title") or "")
    norm_b = str(fp_b.get("norm_title") or "")
    if norm_a and norm_a == norm_b:
        return True

    syms_a: set[str] = fp_a["symbols"]
    syms_b: set[str] = fp_b["symbols"]
    shared_syms = syms_a & syms_b
    shared_sym_parts = set(shared_syms)
    for sym in shared_syms:
        shared_sym_parts.update(re.findall(r"[a-z0-9_]{3,}", sym))

    wa_all: set[str] = fp_a["title_words"]
    wb_all: set[str] = fp_b["title_words"]
    wa_prose = {w for w in wa_all if w not in shared_sym_parts}
    wb_prose = {w for w in wb_all if w not in shared_sym_parts}

    prose_min = min(len(wa_prose), len(wb_prose))
    prose_containment = (len(wa_prose & wb_prose) / prose_min) if prose_min > 0 else 0.0
    all_min = min(len(wa_all), len(wb_all))
    all_containment = (len(wa_all & wb_all) / all_min) if all_min > 0 else 0.0

    if same_line_range and (
        prose_containment >= 0.45 or (prose_min == 0 and all_containment >= 0.60)
    ):
        return True

    same_file = bool(fp_a["files"] & fp_b["files"])
    if same_file and prose_min >= 2 and prose_containment >= 0.65:
        return True

    if len(shared_syms) >= 2 and prose_min >= 2 and prose_containment >= 0.60:
        return True

    return False


def _collect_top_level_candidate_bullets(
    markdown_text: str,
    *,
    skip_since_previous_review: bool = True,
) -> list[tuple[str, str, list[str]]]:
    """Extract top-level [Bug]/[Risk] bullets outside <details>, code fences, and optional delta section."""
    outside = strip_code_fences(strip_details_blocks(markdown_text))
    lines = outside.splitlines()
    raw_bullets: list[tuple[str, str, list[str]]] = []

    current_sev = ""
    current_rest = ""
    current_lines: list[str] = []
    bullet_indent = 0
    in_bullet = False
    in_since_prev_review = False
    since_prev_level = 0

    def _flush() -> None:
        if in_bullet and current_lines:
            raw_bullets.append((current_sev, current_rest, list(current_lines)))

    for line in lines:
        hm = _MD_HEADING_RE.match(line)
        if hm:
            _flush()
            in_bullet = False
            current_lines = []
            if skip_since_previous_review:
                level = len(hm.group(1))
                heading_norm = re.sub(r"[*_`]+", "", hm.group(2)).strip().lower()
                if "since previous review" in heading_norm:
                    in_since_prev_review = True
                    since_prev_level = level
                elif in_since_prev_review and level <= since_prev_level:
                    in_since_prev_review = False
                    since_prev_level = 0
            continue

        if in_since_prev_review:
            continue

        m = _CANDIDATE_BULLET_RE.match(line)
        if m:
            _flush()
            current_sev = "Bug" if m.group(1).lower() == "bug" else "Risk"
            current_rest = m.group(2)
            current_lines = [line]
            bullet_indent = len(line) - len(line.lstrip(" \t"))
            in_bullet = True
            continue

        if in_bullet:
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ">", "---", "***", "___", "```")):
                _flush()
                in_bullet = False
                current_lines = []
            elif _ANY_LIST_START_RE.match(line):
                cur_indent = len(line) - len(line.lstrip(" \t"))
                if cur_indent <= bullet_indent:
                    _flush()
                    in_bullet = False
                    current_lines = []
                else:
                    current_lines.append(line)
            else:
                current_lines.append(line)

    _flush()
    return raw_bullets


def extract_candidate_repro_findings(
    judge_body: str,
    dyn_res: DynamicVerificationResult | None,
    *,
    max_findings: int = 2,
    require_help_wanted: bool = True,
) -> list[dict[str, str]]:
    """Extract up to `max_findings` executable [Bug]/[Risk] candidates from Judge Pass 1."""
    if not judge_body or max_findings <= 0 or (require_help_wanted and not detect_help_wanted(judge_body)):
        return []

    raw_bullets = _collect_top_level_candidate_bullets(
        judge_body,
        skip_since_previous_review=True,
    )

    failed_suites, failed_ids, compile_files = _extract_phase3a_failure_markers(dyn_res)
    deduped: list[tuple[dict[str, str], dict[str, Any]]] = []

    for sev, rest, b_lines in raw_bullets:
        if _is_mutation_survivor_finding(rest):
            continue
        full_text = "\n".join(b_lines).strip()
        if _matches_phase3a_failure(full_text, dyn_res, failed_suites, failed_ids, compile_files):
            continue
        item = {
            "severity": sev,
            "title": _clean_finding_title(rest, sev),
            "text": full_text,
        }
        fp = _candidate_fingerprint(item["title"], full_text)
        matched_idx: int | None = None
        for idx, (_existing_item, existing_fp) in enumerate(deduped):
            if _is_duplicate_candidate(existing_fp, fp):
                matched_idx = idx
                break
        if matched_idx is not None:
            existing_item, existing_fp = deduped[matched_idx]
            merged_sev = (
                "Bug"
                if existing_item["severity"] == "Bug" or item["severity"] == "Bug"
                else existing_item["severity"]
            )
            if len(item["text"]) > len(existing_item["text"]):
                deduped[matched_idx] = ({**item, "severity": merged_sev}, fp)
            elif merged_sev != existing_item["severity"]:
                deduped[matched_idx] = ({**existing_item, "severity": merged_sev}, existing_fp)
        else:
            deduped.append((item, fp))

    bugs = [item for item, _fp in deduped if item["severity"] == "Bug"]
    risks = [item for item, _fp in deduped if item["severity"] != "Bug"]
    ordered = bugs + risks
    return ordered[:max_findings]


def has_top_level_repro_candidate(judge_body: str) -> bool:
    """Return True if any top-level [Bug] or [Risk] bullet exists outside <details> and code fences."""
    return bool(
        extract_candidate_repro_findings(
            judge_body,
            None,
            max_findings=1,
            require_help_wanted=False,
        )
    )


def _extract_json_candidates(raw_body: str) -> list[dict[str, Any]]:
    text = (raw_body or "").strip()
    if not text:
        return []

    candidates: list[dict[str, Any]] = []

    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                candidates.append(obj)
        except json.JSONDecodeError:
            pass

    for match in _FENCED_JSON_RE.finditer(text):
        inner = match.group(1).strip()
        if not inner:
            continue
        try:
            obj = json.loads(inner)
            if isinstance(obj, dict):
                candidates.append(obj)
        except json.JSONDecodeError:
            pass

    decoder = json.JSONDecoder()
    idx = 0
    n = len(text)
    while idx < n:
        brace = text.find("{", idx)
        if brace == -1:
            break
        try:
            obj, end_idx = decoder.raw_decode(text, brace)
            if isinstance(obj, dict):
                candidates.append(obj)
            idx = max(brace + 1, end_idx)
        except json.JSONDecodeError:
            idx = brace + 1

    return candidates


def _validate_repro_spec_dict(obj: Mapping[str, Any]) -> dict[str, Any]:
    action = obj.get("action")
    if not isinstance(action, str) or action not in ("run", "skip"):
        raise ValueError("Repro writer JSON 'action' must be 'run' or 'skip'.")

    sec_raw = obj.get("security_sensitive", False)
    if not isinstance(sec_raw, bool):
        raise ValueError("Repro writer JSON 'security_sensitive' must be a boolean.")
    sec_reason = obj.get("security_reason", "")
    if sec_reason is None:
        sec_reason = ""
    if not isinstance(sec_reason, str):
        raise ValueError("Repro writer JSON 'security_reason' must be a string.")

    if action == "skip":
        skip_reason = obj.get("skip_reason")
        if not isinstance(skip_reason, str) or not skip_reason.strip():
            raise ValueError("Repro writer JSON 'skip_reason' must be a non-empty string when action == 'skip'.")
        return {
            "action": "skip",
            "skip_reason": skip_reason.strip(),
            "security_sensitive": sec_raw,
            "security_reason": sec_reason.strip(),
        }

    mode = obj.get("mode")
    if not isinstance(mode, str) or mode not in ("boost_unit", "functional_py", "fuzz_input"):
        raise ValueError("Repro writer JSON 'mode' must be 'boost_unit', 'functional_py', or 'fuzz_input'.")

    raw_includes = obj.get("includes", [])
    if raw_includes is None:
        raw_includes = []
    if not isinstance(raw_includes, list) or len(raw_includes) > _MAX_REPRO_INCLUDES:
        raise ValueError(
            f"Repro writer JSON 'includes' must be a list of at most {_MAX_REPRO_INCLUDES} strings."
        )
    includes: list[str] = []
    for item in raw_includes:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("Every item in 'includes' must be a non-empty string.")
        includes.append(item.strip())

    target_file = obj.get("target_file", "")
    if target_file is None:
        target_file = ""
    if not isinstance(target_file, str):
        raise ValueError("Repro writer JSON 'target_file' must be a string.")
    target_file = target_file.strip()

    test_case_name = obj.get("test_case_name", "")
    if test_case_name is None:
        test_case_name = ""
    if not isinstance(test_case_name, str):
        raise ValueError("Repro writer JSON 'test_case_name' must be a string.")
    test_case_name = test_case_name.strip()

    test_suite = obj.get("test_suite", "")
    if test_suite is None:
        test_suite = ""
    if not isinstance(test_suite, str):
        raise ValueError("Repro writer JSON 'test_suite' must be a string.")

    expected_pattern = obj.get("expected_failure_pattern", "")
    if expected_pattern is None:
        expected_pattern = ""
    if not isinstance(expected_pattern, str):
        raise ValueError("Repro writer JSON 'expected_failure_pattern' must be a string.")

    if mode == "fuzz_input":
        raw_fuzz_target = obj.get("fuzz_target", "")
        if not isinstance(raw_fuzz_target, str) or not _FUZZ_TARGET_RE.fullmatch(raw_fuzz_target.strip()):
            raise ValueError(
                "Repro writer JSON 'fuzz_target' must match ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ for mode == 'fuzz_input'."
            )
        fuzz_target = raw_fuzz_target.strip()

        raw_input_b64 = obj.get("input_b64", "")
        if raw_input_b64 is None:
            raw_input_b64 = ""
        if not isinstance(raw_input_b64, str):
            raise ValueError("Repro writer JSON 'input_b64' must be a string.")
        input_b64 = raw_input_b64.strip()

        raw_input_builder = obj.get("input_builder", "")
        if raw_input_builder is None:
            raw_input_builder = ""
        if not isinstance(raw_input_builder, str):
            raise ValueError("Repro writer JSON 'input_builder' must be a string.")
        input_builder = raw_input_builder

        raw_test_code = obj.get("test_code", "")
        if raw_test_code is None:
            raw_test_code = ""
        if not isinstance(raw_test_code, str):
            raise ValueError("Repro writer JSON 'test_code' must be a string.")

        if not input_b64 and not input_builder.strip() and raw_test_code.strip():
            input_builder = raw_test_code

        has_b64 = bool(input_b64)
        has_builder = bool(input_builder.strip())
        if has_b64 == has_builder:
            raise ValueError(
                "Repro writer JSON for mode == 'fuzz_input' must provide exactly one of 'input_b64' or 'input_builder'."
            )

        if has_b64:
            if "\x00" in input_b64:
                raise ValueError("Repro writer JSON 'input_b64' must not contain NUL bytes.")
            try:
                decoded = base64.b64decode(input_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError(f"Repro writer JSON 'input_b64' is not valid base64: {exc}") from exc
            if not (1 <= len(decoded) <= _MAX_FUZZ_INPUT_BYTES):
                raise ValueError(
                    f"Repro writer JSON 'input_b64' decoded size must be between 1 and {_MAX_FUZZ_INPUT_BYTES} bytes."
                )
            input_builder = ""
        else:
            if "\x00" in input_builder:
                raise ValueError("Repro writer JSON 'input_builder' must not contain NUL bytes.")
            if len(input_builder.encode("utf-8")) > _MAX_FUZZ_BUILDER_BYTES:
                raise ValueError(
                    f"Repro writer JSON 'input_builder' exceeds {_MAX_FUZZ_BUILDER_BYTES} UTF-8 bytes."
                )

        return {
            "action": "run",
            "mode": "fuzz_input",
            "target_file": target_file,
            "test_suite": test_suite.strip(),
            "test_case_name": test_case_name,
            "includes": includes,
            "test_code": "",
            "fuzz_target": fuzz_target,
            "input_b64": input_b64,
            "input_builder": input_builder,
            "security_sensitive": sec_raw,
            "security_reason": sec_reason.strip(),
            "expected_failure_pattern": expected_pattern.strip(),
        }

    test_code = obj.get("test_code")
    if not isinstance(test_code, str) or not test_code.strip():
        raise ValueError("Repro writer JSON 'test_code' must be a non-empty string.")
    if "\x00" in test_code:
        raise ValueError("Repro writer JSON 'test_code' must not contain NUL bytes.")
    if len(test_code.encode("utf-8")) > _MAX_REPRO_CODE_BYTES:
        raise ValueError(
            f"Repro writer JSON 'test_code' exceeds {_MAX_REPRO_CODE_BYTES} UTF-8 bytes."
        )

    if mode == "boost_unit":
        if not target_file or "\x00" in target_file:
            raise ValueError("Repro writer JSON 'target_file' is required for mode == 'boost_unit'.")
        if not _TEST_CASE_NAME_RE.fullmatch(test_case_name):
            raise ValueError(
                "Repro writer JSON 'test_case_name' must match ^audit_repro_[a-z0-9_]{1,48}$ for boost_unit."
            )

    return {
        "action": "run",
        "mode": mode,
        "target_file": target_file,
        "test_suite": test_suite.strip(),
        "test_case_name": test_case_name,
        "includes": includes,
        "test_code": test_code,
        "fuzz_target": "",
        "input_b64": "",
        "input_builder": "",
        "security_sensitive": sec_raw,
        "security_reason": sec_reason.strip(),
        "expected_failure_pattern": expected_pattern.strip(),
    }


def parse_repro_writer_json(raw_body: str) -> dict[str, Any]:
    """Extract and validate a Repro Writer JSON spec from raw/fenced/prose LLM output."""
    candidates = _extract_json_candidates(raw_body)
    if not candidates:
        raise ValueError("No valid JSON object found in Repro Writer output.")

    last_err: Exception | None = None
    for obj in candidates:
        try:
            return _validate_repro_spec_dict(obj)
        except ValueError as exc:
            last_err = exc
    raise ValueError(str(last_err or "Malformed Repro Writer JSON specification."))


def _run_repro_stage_safe(
    backend: ReviewerBackend,
    request: StageRequest,
    extra_secrets: Sequence[str],
) -> StageResult:
    try:
        res = backend.run_stage(request)
    except Exception as exc:
        err = redact_secrets(str(exc), extra_secrets)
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
        return StageResult(
            stage_name=res.stage_name,
            backend_name=res.backend_name,
            model=res.model,
            body=res.body,
            usage=res.usage,
            elapsed_s=res.elapsed_s,
            rounds_used=res.rounds_used,
            help_wanted=res.help_wanted,
            ok=False,
            error=redact_secrets(res.error or f"{res.stage_name} failed", extra_secrets),
        )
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


def _build_repro_writer_user_content(
    payload: DiffPayload,
    judge_body: str,
    candidate: Mapping[str, str],
) -> str:
    base_ctx = format_audit_user_content(payload)
    return (
        f"{base_ctx}\n"
        f"<judge_pass1>\n{escape_tags(judge_body)}\n</judge_pass1>\n\n"
        "<target_finding>\n"
        f"Severity: {escape_tags(candidate.get('severity', ''))}\n"
        f"Title: {escape_tags(candidate.get('title', ''))}\n"
        f"Finding:\n{escape_tags(candidate.get('text', ''))}\n"
        "</target_finding>\n"
    )


def _build_repro_fix_user_content(
    payload: DiffPayload,
    judge_body: str,
    candidate: Mapping[str, str],
    prior_spec: Mapping[str, Any],
    compile_error: str,
) -> str:
    writer_ctx = _build_repro_writer_user_content(payload, judge_body, candidate)
    bounded_err = _truncate_utf8(compile_error or "Compilation/validation failed.", 8_192)
    prior_json = json.dumps(dict(prior_spec), indent=2, ensure_ascii=False)
    return (
        f"{writer_ctx}\n"
        f"<compile_error>\n{escape_tags(bounded_err)}\n</compile_error>\n\n"
        f"<previous_repro_spec>\n{escape_tags(prior_json)}\n</previous_repro_spec>\n"
    )


def _first_nonblank(*candidates: str) -> str:
    """Return the first candidate containing non-whitespace text, or empty string."""
    for candidate in candidates:
        if candidate and candidate.strip():
            return candidate
    return ""


_FUNCTIONAL_FILE_BUG_RE = re.compile(
    r"TestFramework\s+\(ERROR\):\s*If this failure happened unexpectedly or intermittently,\s*please file a bug\b",
    re.IGNORECASE,
)
_FUNCTIONAL_BOILERPLATE_LINE_RE = re.compile(
    r"^(?:"
    r".*TestFramework\s+\((?:INFO|WARNING|ERROR|DEBUG)\):\s*(?:"
    r"Closing down network thread\b"
    r"|Not stopping nodes as test failed\."
    r"|Not cleaning up dir\b"
    r"|Test failed\. Test logging available at\b"
    r"|Hint:\s*Call\s+.*combine_logs\.py\b"
    r"|If this failure happened unexpectedly or intermittently,\s*please file a bug\b"
    r"|https?://\S+/issues\b"
    r")|"
    r".*TestFramework\s+\(ERROR\):\s*$|"
    r"as test failed\. The dangling processes will be cleaned up later\.$"
    r")",
    re.IGNORECASE,
)
_FUNCTIONAL_BUG_URL_LINE_RE = re.compile(
    r"^.*TestFramework\s+\(ERROR\):\s*https?://\S+\s*$",
    re.IGNORECASE,
)


def _strip_functional_test_boilerplate(text: str) -> str:
    """Strip BitcoinTestFramework post-failure footer boilerplate so tracebacks survive tail truncation."""
    if not text:
        return ""
    lines = text.splitlines()
    kept: list[str] = []
    prev_was_file_bug = False
    for line in lines:
        if _FUNCTIONAL_FILE_BUG_RE.search(line):
            prev_was_file_bug = True
            continue
        if prev_was_file_bug and _FUNCTIONAL_BUG_URL_LINE_RE.match(line):
            prev_was_file_bug = False
            continue
        prev_was_file_bug = False
        if _FUNCTIONAL_BOILERPLATE_LINE_RE.match(line):
            continue
        kept.append(line)
    cleaned = "\n".join(kept).strip()
    return cleaned if cleaned else text.rstrip()


def _format_runtime_summary(label: str, detail: str, max_bytes: int = 1000) -> str:
    """Format '<label>: <detail>' keeping the tail of `detail` within `max_bytes` UTF-8 bytes."""
    header = f"{label}: "
    header_bytes = len(header.encode("utf-8"))
    detail_budget = max(0, max_bytes - header_bytes)
    if detail_budget <= 0:
        return _truncate_utf8(header.rstrip(), max_bytes)
    trimmed = detail.rstrip() if detail.strip() else detail
    cleaned = _strip_functional_test_boilerplate(trimmed) if trimmed.strip() else trimmed
    return header + _truncate_utf8_tail(cleaned, detail_budget)


def _summarize_head_result(worker_res: WorkerReproResult, extra_secrets: Sequence[str]) -> str:
    if not worker_res.ok and not worker_res.ran:
        return redact_secrets(_first_nonblank(worker_res.error, "Worker unavailable"), extra_secrets)
    if not worker_res.head_compile_ok:
        detail = redact_secrets(
            _first_nonblank(worker_res.head_error_tail, worker_res.error, "compile failed"),
            extra_secrets,
        )
        return _truncate_utf8(f"compile error: {detail}", 1000)
    if worker_res.head_timed_out or worker_res.outcome == "TIMEOUT":
        detail = redact_secrets(
            _first_nonblank(
                worker_res.head_output_tail,
                worker_res.head_error_tail,
                worker_res.error,
                "timed out",
            ),
            extra_secrets,
        )
        return _format_runtime_summary("timed out", detail, 1000)
    if worker_res.head_passed:
        if worker_res.head_error_tail or (worker_res.outcome == "INCONCLUSIVE" and worker_res.error):
            detail = redact_secrets(
                _first_nonblank(
                    worker_res.head_error_tail,
                    worker_res.error,
                    worker_res.head_output_tail,
                    "passed (rc=0)",
                ),
                extra_secrets,
            )
            label = "inconclusive" if worker_res.outcome == "INCONCLUSIVE" else "passed"
            return _format_runtime_summary(label, detail, 1000)
        detail = redact_secrets(
            _first_nonblank(worker_res.head_output_tail, "passed (rc=0)"),
            extra_secrets,
        )
        return _format_runtime_summary("passed", detail, 1000)
    detail = redact_secrets(
        _first_nonblank(
            worker_res.head_output_tail,
            worker_res.head_error_tail,
            worker_res.error,
            "failed",
        ),
        extra_secrets,
    )
    return _format_runtime_summary("failed", detail, 1000)


def _summarize_base_result(worker_res: WorkerReproResult, extra_secrets: Sequence[str]) -> str:
    if not worker_res.base_ran:
        return ""
    if not worker_res.base_compile_ok:
        detail = redact_secrets(
            _first_nonblank(worker_res.base_error_tail, "compile failed (PR-added API)"),
            extra_secrets,
        )
        return _truncate_utf8(f"compile error: {detail}", 1000)
    if worker_res.base_timed_out:
        detail = redact_secrets(
            _first_nonblank(worker_res.base_output_tail, worker_res.base_error_tail, "timed out"),
            extra_secrets,
        )
        return _format_runtime_summary("timed out", detail, 1000)
    if worker_res.base_passed:
        detail = redact_secrets(
            _first_nonblank(worker_res.base_output_tail, "passed (rc=0)"),
            extra_secrets,
        )
        return _format_runtime_summary("passed", detail, 1000)
    detail = redact_secrets(
        _first_nonblank(worker_res.base_output_tail, worker_res.base_error_tail, "failed"),
        extra_secrets,
    )
    return _format_runtime_summary("failed", detail, 1000)


def _combine_security_reason(
    det_reason: str,
    spec_reason: str,
    title: str,
    outcome: str,
    extra_secrets: Sequence[str],
) -> str:
    parts: list[str] = []
    for raw in (det_reason, spec_reason):
        clean = redact_secrets((raw or "").strip(), extra_secrets)
        if clean and clean not in parts:
            parts.append(clean)
    if parts:
        return "; ".join(parts)
    return redact_secrets(f"Security-sensitive repro ({outcome}): {title}", extra_secrets)


def run_repro_verification_loop(
    cfg: BotConfig,
    pr: PullRequestInfo,
    payload: DiffPayload,
    judge_body: str,
    *,
    repro_backend: ReviewerBackend,
    worker_client: Any,
    dyn_res: DynamicVerificationResult | None = None,
    repo_url: str = "",
    base_sha: str = "",
    head_sha: str = "",
    patch_text: str = "",
    pr_number: int | None = None,
    changed_files: Sequence[str] | None = None,
    extra_secrets: Sequence[str] = (),
    require_help_wanted: bool = True,
) -> ReproVerificationSummary:
    """Run bounded Phase 3b PoC repro generation, compile-fix retries, and head-vs-base verification."""
    candidates = extract_candidate_repro_findings(
        judge_body,
        dyn_res,
        max_findings=cfg.pipeline.repro_max_findings,
        require_help_wanted=require_help_wanted,
    )
    if not candidates:
        return ReproVerificationSummary(ran=False)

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
    eff_changed = list(changed_files) if changed_files is not None else list(payload.changed_files)

    total_budget_s = float(cfg.pipeline.repro_total_budget_s)
    deadline = time.monotonic() + total_budget_s

    def _remaining() -> float:
        return deadline - time.monotonic()

    results: list[ReproFindingResult] = []
    writer_usage = TokenUsage()
    writer_elapsed_s = 0.0
    writer_rounds = 0
    writer_model = ""
    writer_ok = True
    writer_called = False
    total_worker_elapsed_s = 0.0
    any_worker_ran = False
    worker_unavailable = False
    worker_unavailable_err = ""
    security_hold_reasons: list[str] = []
    error_notes: list[str] = []

    max_attempts = 1 + max(0, int(cfg.pipeline.repro_max_retries))

    for cand_idx, cand in enumerate(candidates):
        title = cand["title"]
        severity = cand["severity"]

        if worker_unavailable:
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    outcome="INCONCLUSIVE",
                    head_summary=worker_unavailable_err or "Audit worker unavailable",
                )
            )
            continue

        rem = _remaining()
        if rem <= 0.0:
            for rem_cand in candidates[cand_idx:]:
                results.append(
                    ReproFindingResult(
                        finding_title=rem_cand["title"],
                        severity=rem_cand["severity"],
                        outcome="SKIPPED",
                        head_summary="Skipped: total repro budget exhausted",
                    )
                )
            break

        finding_start = time.monotonic()
        eff_writer_hard = min(float(cfg.pipeline.repro_hard_timeout_s), rem)
        eff_writer_soft = min(float(cfg.pipeline.repro_soft_timeout_s), eff_writer_hard)
        writer_req = StageRequest(
            stage_name="Repro Verifier",
            mode="repro_json",
            system_prompt=REPRO_WRITER_SYSTEM_PROMPT,
            user_content=_build_repro_writer_user_content(payload, judge_body, cand),
            repo_root=cfg.repository.clone_dir,
            work_dir=cfg.repository.work_dir,
            max_rounds=cfg.pipeline.repro_max_rounds,
            soft_timeout_s=eff_writer_soft,
            hard_timeout_s=eff_writer_hard,
        )
        writer_res = _run_repro_stage_safe(repro_backend, writer_req, extra_secrets)
        writer_called = True
        writer_usage.add(writer_res.usage)
        writer_elapsed_s += float(writer_res.elapsed_s or 0.0)
        writer_rounds += int(writer_res.rounds_used or 0)
        if not writer_model and writer_res.model:
            writer_model = redact_secrets(writer_res.model.strip(), extra_secrets)

        if not writer_res.ok:
            writer_ok = False
            writer_err = redact_secrets(
                writer_res.error or "Repro writer stage failed.", extra_secrets
            )
            error_notes.append(writer_err)
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    outcome="INCONCLUSIVE",
                    head_summary=writer_err,
                    elapsed_s=max(0.0, time.monotonic() - finding_start),
                )
            )
            continue

        try:
            cur_spec = parse_repro_writer_json(writer_res.body)
        except ValueError as exc:
            writer_ok = False
            parse_err = redact_secrets(
                f"Malformed repro writer JSON: {exc}", extra_secrets
            )
            error_notes.append(parse_err)
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    outcome="INCONCLUSIVE",
                    head_summary=parse_err,
                    elapsed_s=max(0.0, time.monotonic() - finding_start),
                )
            )
            continue

        # Monotonic security flags across initial spec and all compile-fix retries.
        any_spec_sec = bool(cur_spec.get("security_sensitive", False))
        spec_sec_reasons: list[str] = []
        if any_spec_sec:
            init_spec_reason = str(cur_spec.get("security_reason") or "").strip()
            if init_spec_reason:
                spec_sec_reasons.append(init_spec_reason)
        any_det_sec = False
        det_sec_reasons: list[str] = []

        if cur_spec["action"] == "skip":
            skip_sec_reason = ""
            if any_spec_sec:
                skip_sec_reason = _combine_security_reason(
                    "",
                    "; ".join(spec_sec_reasons),
                    title,
                    "SKIPPED",
                    extra_secrets,
                )
                security_hold_reasons.append(skip_sec_reason)
            results.append(
                ReproFindingResult(
                    finding_title=title,
                    severity=severity,
                    outcome="SKIPPED",
                    head_summary=redact_secrets(cur_spec["skip_reason"], extra_secrets),
                    security_sensitive=any_spec_sec,
                    security_reason=skip_sec_reason,
                    elapsed_s=max(0.0, time.monotonic() - finding_start),
                )
            )
            continue

        attempts = 0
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
                    override_head_summary = "Skipped: total repro budget exhausted"
                else:
                    final_outcome = "INCONCLUSIVE"
                    override_head_summary = "Total repro budget exhausted before compile-fix retry."
                break

            attempts = attempt
            single_timeout = min(float(cfg.pipeline.repro_single_run_timeout_s), rem_attempt)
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

            if not worker_res.ok and not worker_res.ran:
                worker_unavailable = True
                worker_unavailable_err = redact_secrets(
                    worker_res.error or "Audit worker unavailable for repro verification.",
                    extra_secrets,
                )
                error_notes.append(worker_unavailable_err)
                final_outcome = "INCONCLUSIVE"
                break

            if worker_res.outcome == "COMPILE_ERROR":
                if attempt <= cfg.pipeline.repro_max_retries:
                    rem_fix = _remaining()
                    if rem_fix <= 0.0:
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = "Total repro budget exhausted before compile-fix retry."
                        break
                    err_tail = worker_res.head_error_tail or worker_res.error or "Compilation/validation error."
                    eff_fix_hard = min(float(cfg.pipeline.repro_hard_timeout_s), rem_fix)
                    eff_fix_soft = min(float(cfg.pipeline.repro_soft_timeout_s), eff_fix_hard)
                    fix_req = StageRequest(
                        stage_name="Repro Verifier",
                        mode="repro_json",
                        system_prompt=REPRO_FIX_PROMPT,
                        user_content=_build_repro_fix_user_content(
                            payload,
                            judge_body,
                            cand,
                            cur_spec,
                            err_tail,
                        ),
                        repo_root=cfg.repository.clone_dir,
                        work_dir=cfg.repository.work_dir,
                        max_rounds=cfg.pipeline.repro_max_rounds,
                        soft_timeout_s=eff_fix_soft,
                        hard_timeout_s=eff_fix_hard,
                    )
                    fix_res = _run_repro_stage_safe(repro_backend, fix_req, extra_secrets)
                    writer_called = True
                    writer_usage.add(fix_res.usage)
                    writer_elapsed_s += float(fix_res.elapsed_s or 0.0)
                    writer_rounds += int(fix_res.rounds_used or 0)
                    if not writer_model and fix_res.model:
                        writer_model = redact_secrets(fix_res.model.strip(), extra_secrets)
                    if not fix_res.ok:
                        writer_ok = False
                        fix_err = redact_secrets(
                            f"Compile fix writer failed: {fix_res.error}", extra_secrets
                        )
                        error_notes.append(fix_err)
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = fix_err
                        break
                    try:
                        fixed_spec = parse_repro_writer_json(fix_res.body)
                    except ValueError as exc:
                        writer_ok = False
                        fix_parse_err = redact_secrets(
                            f"Malformed compile-fix repro writer JSON: {exc}", extra_secrets
                        )
                        error_notes.append(fix_parse_err)
                        final_outcome = "INCONCLUSIVE"
                        override_head_summary = fix_parse_err
                        break
                    fix_is_sec = bool(fixed_spec.get("security_sensitive", False))
                    any_spec_sec |= fix_is_sec
                    if fix_is_sec:
                        fix_spec_reason = str(fixed_spec.get("security_reason") or "").strip()
                        if fix_spec_reason and fix_spec_reason not in spec_sec_reasons:
                            spec_sec_reasons.append(fix_spec_reason)
                    if fixed_spec["action"] == "skip":
                        final_outcome = "SKIPPED"
                        override_head_summary = redact_secrets(
                            fixed_spec["skip_reason"], extra_secrets
                        )
                        skipped_by_fix = True
                        break
                    cur_spec = fixed_spec
                    continue

                # Exhausted retries on COMPILE_ERROR -> INCONCLUSIVE
                final_outcome = "INCONCLUSIVE"
                break

            final_outcome = worker_res.outcome or "INCONCLUSIVE"
            break

        if budget_exhausted_mid_loop:
            for rem_cand in candidates[cand_idx:]:
                results.append(
                    ReproFindingResult(
                        finding_title=rem_cand["title"],
                        severity=rem_cand["severity"],
                        outcome="SKIPPED",
                        head_summary=override_head_summary,
                    )
                )
            break

        if skipped_by_fix:
            fix_skip_sec = bool(any_det_sec or any_spec_sec)
            fix_skip_sec_reason = ""
            if fix_skip_sec:
                fix_skip_sec_reason = _combine_security_reason(
                    "; ".join(det_sec_reasons),
                    "; ".join(spec_sec_reasons),
                    title,
                    "SKIPPED",
                    extra_secrets,
                )
                security_hold_reasons.append(fix_skip_sec_reason)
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
                    security_sensitive=fix_skip_sec,
                    security_reason=fix_skip_sec_reason,
                    elapsed_s=max(0.0, time.monotonic() - finding_start),
                )
            )
            continue

        reproduced = final_outcome in _REPRODUCED_OUTCOMES
        any_det_sec |= bool(final_worker_res.deterministic_security_sensitive) if final_worker_res is not None else False
        any_spec_sec |= bool(cur_spec.get("security_sensitive", False))
        # Fail-closed on reproduced findings OR DoS/deadlock TIMEOUT when flagged security-sensitive.
        security_sensitive = bool((reproduced or final_outcome == "TIMEOUT") and (any_det_sec or any_spec_sec))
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
        eff_mode = (final_worker_res.mode if final_worker_res and final_worker_res.mode else cur_spec.get("mode", ""))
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
        eff_input_b64 = redact_secrets(cur_spec.get("input_b64", ""), extra_secrets)
        eff_input_builder = redact_secrets(cur_spec.get("input_builder", ""), extra_secrets)
        eff_cmd = redact_secrets(
            final_worker_res.repro_command if final_worker_res is not None else "",
            extra_secrets,
        )
        eff_crash = redact_secrets(
            final_worker_res.crash_signature if final_worker_res is not None else "",
            extra_secrets,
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
                input_b64=eff_input_b64,
                input_builder=eff_input_builder,
                repro_command=eff_cmd,
                outcome=final_outcome,
                attempts=attempts,
                head_summary=head_sum,
                base_summary=base_sum,
                crash_signature=eff_crash,
                security_sensitive=security_sensitive,
                security_reason=security_reason,
                elapsed_s=max(0.0, time.monotonic() - finding_start),
            )
        )

    verified_count = sum(1 for r in results if r.outcome in _VERIFIED_OUTCOMES)
    disproved_count = sum(1 for r in results if r.outcome == "NOT_REPRODUCED")
    pre_existing_count = sum(1 for r in results if r.outcome == "PRE_EXISTING")
    inconclusive_count = sum(
        1
        for r in results
        if r.outcome in ("INCONCLUSIVE", "COMPILE_ERROR", "TIMEOUT", "SKIPPED")
    )

    if writer_called and not writer_model:
        repro_bcfg = cfg.backends.get(cfg.pipeline.repro_verifier)
        writer_model = (
            repro_bcfg.model
            if (repro_bcfg is not None and repro_bcfg.model)
            else repro_backend.name
        )

    return ReproVerificationSummary(
        ran=bool(any_worker_ran),
        results=tuple(results),
        verified_count=verified_count,
        disproved_count=disproved_count,
        pre_existing_count=pre_existing_count,
        inconclusive_count=inconclusive_count,
        security_hold=bool(security_hold_reasons),
        security_hold_reasons=tuple(dict.fromkeys(security_hold_reasons)),
        writer_usage=writer_usage,
        writer_elapsed_s=writer_elapsed_s,
        writer_rounds=writer_rounds,
        writer_model=writer_model,
        writer_ok=writer_ok,
        total_worker_elapsed_s=total_worker_elapsed_s,
        error="; ".join(dict.fromkeys(error_notes)),
    )


def format_repro_xml_for_judge(summary: ReproVerificationSummary) -> str:
    """Format Phase 3b calibration outcomes as an untrusted <repro_verification> block."""
    summary_line = (
        f"Summary: ran={str(summary.ran).lower()}, "
        f"verified={summary.verified_count}, "
        f"disproved={summary.disproved_count}, "
        f"pre_existing={summary.pre_existing_count}, "
        f"inconclusive={summary.inconclusive_count}, "
        f"security_hold={str(summary.security_hold).lower()}"
    )
    if summary.breaker_ran:
        summary_line += (
            f", active_breaker_ran=true"
            f", breaker_probes_planned={summary.breaker_probes_planned}"
            f", breaker_probes_executed={summary.breaker_probes_executed}"
            f", breaker_hits={summary.breaker_hits_count}"
            f", breaker_seeds_harvested={summary.breaker_seeds_harvested}"
        )
    lines: list[str] = [
        "<repro_verification>",
        summary_line,
    ]
    if summary.error:
        lines.append(f"Error: {escape_tags(summary.error)}")
    if summary.breaker_error:
        lines.append(f"Active Breaker error: {escape_tags(summary.breaker_error)}")

    retry_title_suffix = " (domain-fixed retry)"
    emitted_actionable_breaker_titles: set[str] = {
        r.finding_title
        for r in summary.results
        if r.source == "active_breaker"
        and (
            r.outcome in _REPRODUCED_OUTCOMES
            or (r.outcome == "TIMEOUT" and r.security_sensitive)
        )
    }
    emitted_results: list[ReproFindingResult] = []
    omitted_clean_breaker = 0
    for res in summary.results:
        if res.source == "active_breaker":
            is_actionable_breaker = res.outcome in _REPRODUCED_OUTCOMES or (
                res.outcome == "TIMEOUT" and res.security_sensitive
            )
            is_paired_domain_retry = (
                res.finding_title.endswith(retry_title_suffix)
                and res.finding_title[: -len(retry_title_suffix)]
                in emitted_actionable_breaker_titles
            )
            if not is_actionable_breaker and not is_paired_domain_retry:
                omitted_clean_breaker += 1
                continue
        emitted_results.append(res)

    if omitted_clean_breaker > 0:
        lines.append(f"Active Breaker clean/non-hit probes omitted: {omitted_clean_breaker}")

    for idx, res in enumerate(emitted_results, start=1):
        lines.append("")
        if res.source == "active_breaker":
            lines.append(
                f"Finding {idx} [Proactive Active Breaker Probe]: "
                f"[{escape_tags(res.severity)}] {escape_tags(res.finding_title)}"
            )
            lines.append("- Source: active_breaker")
            if res.probe_kind:
                lines.append(f"- Probe kind: {escape_tags(res.probe_kind)}")
        else:
            lines.append(
                f"Finding {idx}: [{escape_tags(res.severity)}] {escape_tags(res.finding_title)}"
            )
        lines.append(f"- Outcome: {escape_tags(res.outcome)} (attempts={res.attempts})")
        if res.differential:
            lines.append("- Differential: true")
        if res.mode:
            lines.append(f"- Mode: {escape_tags(res.mode)}")
        if res.target_file:
            lines.append(f"- Target file: {escape_tags(res.target_file)}")
        if res.test_case_name:
            lines.append(f"- Test case: {escape_tags(res.test_case_name)}")
        if res.fuzz_target:
            lines.append(f"- Fuzz target: {escape_tags(res.fuzz_target)}")
        if res.repro_command:
            lines.append(f"- Repro command: {escape_tags(res.repro_command)}")
        if res.crash_signature:
            lines.append(f"- Crash signature: {escape_tags(res.crash_signature)}")
        if res.head_summary:
            lines.append(f"- Head result: {escape_tags(res.head_summary)}")
        if res.base_summary:
            lines.append(f"- Base result: {escape_tags(res.base_summary)}")
        if res.security_sensitive:
            lines.append(f"- Security sensitive: true ({escape_tags(res.security_reason)})")

    lines.append("</repro_verification>")
    return "\n".join(lines)


def _resolve_appendix_severity(
    res: ReproFindingResult,
    reconciled_body: str,
    *,
    qualifying_count: int,
) -> str:
    """Sync appendix heading severity when Judge Pass 2 upgrades a verified [Risk] to [Bug]."""
    raw_sev = res.severity
    if (
        not reconciled_body
        or raw_sev.strip().lower() != "risk"
        or res.outcome not in _VERIFIED_OUTCOMES
    ):
        return raw_sev

    bullets = _collect_top_level_candidate_bullets(
        reconciled_body,
        skip_since_previous_review=True,
    )
    verified_bullets: list[tuple[str, dict[str, Any]]] = []
    for sev, rest, b_lines in bullets:
        full_text = "\n".join(b_lines)
        if not _REPRO_VERIFIED_TAG_RE.search(full_text):
            continue
        title = _clean_finding_title(rest, sev)
        verified_bullets.append((sev, _candidate_fingerprint(title, full_text)))

    if not verified_bullets:
        return raw_sev

    res_context = " ".join(
        part for part in (res.finding_title, res.target_file, res.fuzz_target, res.repro_command) if part
    )
    res_fp = _candidate_fingerprint(res.finding_title, res_context)

    for sev, b_fp in verified_bullets:
        if _is_duplicate_candidate(res_fp, b_fp):
            return sev

    best_sev = ""
    best_score = 0.0
    res_words: set[str] = res_fp["title_words"]
    res_syms: set[str] = res_fp["symbols"]
    for sev, b_fp in verified_bullets:
        b_words: set[str] = b_fp["title_words"]
        b_syms: set[str] = b_fp["symbols"]
        word_score = (
            len(res_words & b_words) / min(len(res_words), len(b_words))
            if res_words and b_words
            else 0.0
        )
        sym_bonus = 0.35 if (res_syms & b_syms) else 0.0
        score = word_score + sym_bonus
        if score > best_score:
            best_score = score
            best_sev = sev
    if best_sev and best_score >= 0.45:
        return best_sev

    if qualifying_count == 1 and all(sev == "Bug" for sev, _ in verified_bullets):
        return "Bug"

    return raw_sev


def _differential_divergence_confirmed_in_body(
    res: ReproFindingResult,
    reconciled_body: str,
    *,
    require_bullet_match: bool,
) -> bool:
    """Return True if a DIFFERENTIAL_DIVERGENCE finding was confirmed by Judge Pass 2."""
    visible = strip_code_fences(strip_details_blocks(reconciled_body))
    if not _REPRO_VERIFIED_TAG_RE.search(visible):
        return False
    if not require_bullet_match:
        return True

    bullets = _collect_top_level_candidate_bullets(
        reconciled_body,
        skip_since_previous_review=True,
    )
    verified_bullets: list[tuple[str, dict[str, Any]]] = []
    for sev, rest, b_lines in bullets:
        full_text = "\n".join(b_lines)
        if not _REPRO_VERIFIED_TAG_RE.search(full_text):
            continue
        title = _clean_finding_title(rest, sev)
        verified_bullets.append((full_text, _candidate_fingerprint(title, full_text)))
    if not verified_bullets:
        return False

    res_context = " ".join(
        part
        for part in (res.finding_title, res.target_file, res.fuzz_target, res.repro_command)
        if part
    )
    res_fp = _candidate_fingerprint(res.finding_title, res_context)
    res_words: set[str] = res_fp["title_words"]
    res_syms: set[str] = res_fp["symbols"]
    for full_text, b_fp in verified_bullets:
        if _is_duplicate_candidate(res_fp, b_fp):
            return True
        b_words: set[str] = b_fp["title_words"]
        b_syms: set[str] = b_fp["symbols"]
        word_score = (
            len(res_words & b_words) / min(len(res_words), len(b_words))
            if res_words and b_words
            else 0.0
        )
        sym_bonus = 0.35 if (res_syms & b_syms) else 0.0
        if (word_score + sym_bonus) >= 0.45:
            return True
        if res.test_case_name and res.test_case_name in full_text:
            return True
    return False


def _allocate_verified_entry_budgets(
    natural_bytes: Sequence[int],
    total_budget: int,
    max_entry_bytes: int,
) -> list[int]:
    """Allocate per-entry UTF-8 byte budgets via water-filling within total_budget.

    Short entries keep their full natural size (up to max_entry_bytes); only oversized
    entries are trimmed evenly when the combined appendix would exceed total_budget.
    """
    if not natural_bytes:
        return []
    if total_budget <= 0 or max_entry_bytes <= 0:
        return [0] * len(natural_bytes)

    clamped = [max(0, min(max_entry_bytes, int(sz))) for sz in natural_bytes]
    if sum(clamped) <= total_budget:
        return clamped

    n = len(clamped)
    allocated = [0] * n
    order = sorted(range(n), key=lambda i: (clamped[i], i))
    remaining = total_budget
    for pos, idx in enumerate(order):
        rem_count = n - pos
        fair_share = remaining // rem_count
        if clamped[idx] <= fair_share:
            allocated[idx] = clamped[idx]
            remaining -= clamped[idx]
        else:
            base = remaining // rem_count
            extra = remaining % rem_count
            for offset, rem_idx in enumerate(order[pos:]):
                allocated[rem_idx] = base + (1 if offset < extra else 0)
            break
    return allocated


def format_verified_repro_details_markdown(
    summary: ReproVerificationSummary,
    *,
    repo_root: Path | str | None = None,
    include_security_sensitive: bool = False,
    extra_secrets: Sequence[str] = (),
    reconciled_body: str = "",
) -> str:
    """Render collapsed <details> PoC snippets for verified PR-introduced repros.

    PRE_EXISTING findings are always excluded from the public Verified Repro appendix
    (even when include_security_sensitive=True) so held-review releases cannot leak
    pre-existing base-branch PoCs or attach downgraded pre-existing nits; full PoCs
    remain archived in the private hold bundle.
    """
    raw_qualifying = [
        r
        for r in summary.results
        if r.outcome in _VERIFIED_OUTCOMES and (include_security_sensitive or not r.security_sensitive)
    ]
    if reconciled_body:
        require_bullet_match = len(raw_qualifying) > 1
        qualifying = [
            r
            for r in raw_qualifying
            if r.outcome != "DIFFERENTIAL_DIVERGENCE"
            or _differential_divergence_confirmed_in_body(
                r,
                reconciled_body,
                require_bullet_match=require_bullet_match,
            )
        ]
    else:
        qualifying = raw_qualifying
    if not qualifying:
        return ""

    # Pass 1: sanitize each entry's header and code and measure natural UTF-8 byte sizes.
    prepared: list[tuple[str, str, str, int]] = []
    for idx, res in enumerate(qualifying, start=1):
        if res.mode == "fuzz_input":
            if (res.input_builder or "").strip():
                lang = "python"
                raw_code_src = res.input_builder
            elif (res.input_b64 or "").strip():
                lang = "text"
                raw_code_src = res.input_b64
            else:
                lang = "python"
                raw_code_src = res.test_code
        else:
            lang = "python" if res.mode == "functional_py" else "cpp"
            raw_code_src = res.test_code
        effective_sev = _resolve_appendix_severity(
            res,
            reconciled_body,
            qualifying_count=len(qualifying),
        )
        safe_sev = _truncate_utf8(_neutralize_prose_html(redact_secrets(effective_sev, extra_secrets)), 64, suffix="...")
        raw_title = _neutralize_prose_html(redact_secrets(res.finding_title, extra_secrets))
        safe_title = _truncate_utf8(raw_title, 512, suffix="...")
        safe_title = _balance_inline_backticks(
            safe_title,
            suffix="..." if safe_title.endswith("...") and not raw_title.endswith("...") else "",
        )
        safe_outcome = _wrap_inline_code_safe(_truncate_utf8(redact_secrets(res.outcome, extra_secrets), 128, suffix="..."))
        parts: list[str] = [
            f"### {idx}. [{safe_sev}] {safe_title}",
            f"- **Outcome:** {safe_outcome}",
        ]
        if res.source == "active_breaker":
            if res.probe_kind:
                bounded_kind = _truncate_utf8(redact_secrets(res.probe_kind, extra_secrets), 64, suffix="...")
                parts.append(f"- **Source:** Proactive Active Breaker ({_wrap_inline_code_safe(bounded_kind)})")
            else:
                parts.append("- **Source:** Proactive Active Breaker")
        if res.differential:
            parts.append("- **Differential:** `true`")
        if res.fuzz_target:
            bounded_tgt = _truncate_utf8(redact_secrets(res.fuzz_target, extra_secrets), 256, suffix="...")
            parts.append(f"- **Fuzz target:** {_wrap_inline_code_safe(bounded_tgt)}")
        if res.repro_command:
            bounded_cmd = _truncate_utf8(redact_secrets(res.repro_command, extra_secrets), 1024, suffix="...")
            parts.append(f"- **Command:** {_wrap_inline_code_safe(bounded_cmd)}")
        if res.crash_signature:
            bounded_sig = _truncate_utf8(redact_secrets(res.crash_signature, extra_secrets), 1024, suffix="...")
            parts.append(f"- **Signature:** {_wrap_inline_code_safe(bounded_sig)}")

        header_md = redact_secrets(sanitize_markdown("\n".join(parts), repo_root=repo_root), extra_secrets)
        header_md = _neutralize_details_tags(header_md)

        sanitized_code = ""
        raw_code = redact_secrets((raw_code_src or "").strip(), extra_secrets)
        if raw_code:
            safe_raw_code = _neutralize_details_tags(raw_code)
            tmp_fence = _fence_for_text(safe_raw_code)
            fenced_tmp = f"{tmp_fence}{lang}\n{safe_raw_code}\n{tmp_fence}"
            sanitized_tmp = sanitize_markdown(fenced_tmp, repo_root=repo_root)
            if "\n" in sanitized_tmp:
                sanitized_code = sanitized_tmp.split("\n", 1)[1].rsplit("\n", 1)[0]
            sanitized_code = _neutralize_details_tags(sanitized_code).strip("\n")

        if sanitized_code:
            nat_fence = _fence_for_text(sanitized_code)
            nat_entry = f"{header_md}\n{nat_fence}{lang}\n{sanitized_code}\n{nat_fence}"
            nat_bytes = len(nat_entry.encode("utf-8", errors="replace"))
        else:
            nat_bytes = len(header_md.encode("utf-8", errors="replace"))

        prepared.append((header_md, sanitized_code, lang, nat_bytes))

    count = len(qualifying)
    noun = "finding" if count == 1 else "findings"
    outer_prefix = f"<details>\n<summary>Verified Repro ({count} {noun})</summary>\n\n"
    outer_suffix = "\n</details>"
    outer_overhead = (
        len(outer_prefix.encode("utf-8"))
        + len(outer_suffix.encode("utf-8"))
        + max(0, count - 1) * 2
    )
    total_entry_budget = max(0, _MAX_VERIFIED_APPENDIX_BYTES - outer_overhead)
    entry_budgets = _allocate_verified_entry_budgets(
        [item[3] for item in prepared],
        total_entry_budget,
        _MAX_VERIFIED_SNIPPET_BYTES,
    )

    # Pass 2: render each entry strictly within its water-filled budget.
    blocks: list[str] = []
    for (entry_header, entry_code, entry_lang, _nat_bytes), entry_budget in zip(
        prepared, entry_budgets, strict=True
    ):
        bounded_header = entry_header
        if entry_code and entry_budget > 0:
            max_header_bytes = (
                entry_budget - 512 if entry_budget > 512 else entry_budget
            )
            if len(bounded_header.encode("utf-8", errors="replace")) > max_header_bytes:
                bounded_header = _neutralize_details_tags(
                    _truncate_utf8(bounded_header, max_header_bytes)
                )

            header_bytes = len(bounded_header.encode("utf-8", errors="replace"))
            max_fence = _fence_for_text(entry_code)
            wrapper_bytes = len(f"\n{max_fence}{entry_lang}\n\n{max_fence}".encode("utf-8"))
            code_budget = entry_budget - header_bytes - wrapper_bytes
            trunc_suffix = (
                "\n# ... [truncated]" if entry_lang == "python" else "\n// ... [truncated]"
            )
            code_bytes = len(entry_code.encode("utf-8", errors="replace"))
            if code_budget > 0 and (
                code_bytes <= code_budget
                or code_budget >= len(trunc_suffix.encode("utf-8")) + 16
            ):
                bounded_code = _truncate_utf8(entry_code, code_budget, suffix=trunc_suffix)
                bounded_code = _neutralize_details_tags(bounded_code)
                fence = _fence_for_text(bounded_code)
                entry_md = f"{bounded_header}\n{fence}{entry_lang}\n{bounded_code}\n{fence}"
            else:
                entry_md = _neutralize_details_tags(
                    _truncate_utf8(bounded_header, entry_budget)
                )
        else:
            entry_md = _neutralize_details_tags(
                _truncate_utf8(bounded_header, entry_budget)
            )
        blocks.append(entry_md)

    inner = "\n\n".join(blocks)
    return f"{outer_prefix}{inner}{outer_suffix}"


def collect_security_hold_reasons(result: PipelineResult) -> list[str]:
    """Collect deduplicated security hold reasons without splitting on '; '."""
    reasons: list[str] = []
    for item in result.security_hold_reasons:
        cleaned = str(item or "").strip()
        if cleaned and cleaned not in reasons:
            reasons.append(cleaned)
    if reasons:
        return reasons

    if result.repro_result is not None:
        for item in result.repro_result.security_hold_reasons:
            cleaned = str(item or "").strip()
            if cleaned and cleaned not in reasons:
                reasons.append(cleaned)

    raw_reason = str(result.security_hold_reason or "").strip()
    if raw_reason and raw_reason not in reasons and raw_reason != "; ".join(reasons):
        reasons.append(raw_reason)
    return reasons


def generate_hold_id(*, pr_number: int | None, head_sha: str) -> str:
    """Generate a validated HOLD_ID matching HOLD_ID_RE."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rand_suffix = "".join(secrets.choice(_RAND_ALPHABET) for _ in range(8))
    if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0:
        hold_id = f"{ts}_pr{pr_number}_{rand_suffix}"
    else:
        clean_sha = re.sub(r"[^0-9a-f]", "", (head_sha or "").lower())[:12]
        if len(clean_sha) < 7:
            clean_sha = clean_sha.ljust(7, "0")
        hold_id = f"{ts}_sha_{clean_sha}_{rand_suffix}"
    if not HOLD_ID_RE.fullmatch(hold_id):
        raise ValueError(f"Generated invalid hold_id: {hold_id!r}")
    return hold_id


def _redact_value(val: Any, extra_secrets: Sequence[str]) -> Any:
    if isinstance(val, str):
        return redact_secrets(val, extra_secrets)
    if isinstance(val, Mapping):
        return {
            redact_secrets(str(k), extra_secrets): _redact_value(v, extra_secrets)
            for k, v in val.items()
        }
    if isinstance(val, (list, tuple)):
        return [_redact_value(item, extra_secrets) for item in val]
    if isinstance(val, Path):
        return redact_secrets(str(val), extra_secrets)
    if isinstance(val, (int, float, bool)) or val is None:
        return val
    return redact_secrets(str(val), extra_secrets)


def _atomic_write_private_file(path: Path, content: str) -> None:
    atomic_write_text(path, content, mode=0o600)


def serialize_dynamic_summary(
    dynamic_result: DynamicVerificationResult | None,
    *,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any] | None:
    """Build a compact, secret-redacted dynamic_summary dict for private hold bundles."""
    if dynamic_result is None:
        return None
    raw_log = str(dynamic_result.worker_log_summary or "")
    redacted_log = redact_secrets(raw_log, extra_secrets) if raw_log else ""
    bounded_log = (
        truncate_utf8_tail(redacted_log, _MAX_BUNDLE_WORKER_LOG_BYTES)
        if redacted_log
        else ""
    )
    try:
        elapsed_val = float(dynamic_result.elapsed_s)
    except (TypeError, ValueError):
        elapsed_val = 0.0
    if not math.isfinite(elapsed_val) or elapsed_val < 0.0:
        elapsed_val = 0.0
    return {
        "ran": bool(dynamic_result.ran),
        "ok": bool(dynamic_result.ok),
        "all_passed": bool(dynamic_result.all_passed),
        "timed_out": bool(dynamic_result.timed_out),
        "elapsed_s": round(elapsed_val, 3),
        "summary_line": redact_secrets(str(dynamic_result.summary_line or ""), extra_secrets),
        "survivors_count": max(0, int(dynamic_result.survivors_count)),
        "mutation_stage2_untested": max(0, int(dynamic_result.mutation_stage2_untested)),
        "mutation_stage2_timed_out": bool(dynamic_result.mutation_stage2_timed_out),
        "mutation_untested": max(0, int(dynamic_result.mutation_untested)),
        "mutation_aborted": bool(dynamic_result.mutation_aborted),
        "uncovered_lines_count": max(0, int(dynamic_result.uncovered_lines_count)),
        "worker_log_summary": redact_secrets(bounded_log, extra_secrets),
        "telemetry_summary": redact_secrets(
            str(dynamic_result.telemetry_summary or ""),
            extra_secrets,
        ),
    }


def deserialize_dynamic_summary(raw: Any) -> DynamicVerificationResult | None:
    """Reconstruct a DynamicVerificationResult from a persisted bundle dynamic_summary dict."""
    if not isinstance(raw, Mapping) or not raw:
        return None

    def _safe_bool(val: Any, default: bool) -> bool:
        return val if isinstance(val, bool) else default

    def _safe_int(val: Any, default: int = 0) -> int:
        if isinstance(val, bool):
            return default
        try:
            return max(0, int(val))
        except (TypeError, ValueError):
            return default

    def _safe_float(val: Any, default: float = 0.0) -> float:
        if isinstance(val, bool):
            return default
        try:
            parsed = float(val)
        except (TypeError, ValueError):
            return default
        return parsed if math.isfinite(parsed) and parsed >= 0.0 else default

    def _safe_str(val: Any) -> str:
        return val if isinstance(val, str) else ""

    return DynamicVerificationResult(
        ok=_safe_bool(raw.get("ok"), True),
        ran=_safe_bool(raw.get("ran"), False),
        all_passed=_safe_bool(raw.get("all_passed"), True),
        timed_out=_safe_bool(raw.get("timed_out"), False),
        elapsed_s=_safe_float(raw.get("elapsed_s"), 0.0),
        summary_line=_safe_str(raw.get("summary_line")),
        survivors_count=_safe_int(raw.get("survivors_count"), 0),
        mutation_stage2_untested=_safe_int(raw.get("mutation_stage2_untested"), 0),
        mutation_stage2_timed_out=_safe_bool(raw.get("mutation_stage2_timed_out"), False),
        mutation_untested=_safe_int(raw.get("mutation_untested"), 0),
        mutation_aborted=_safe_bool(raw.get("mutation_aborted"), False),
        uncovered_lines_count=_safe_int(raw.get("uncovered_lines_count"), 0),
        worker_log_summary=_safe_str(raw.get("worker_log_summary")),
        telemetry_summary=_safe_str(raw.get("telemetry_summary")),
    )


def persist_private_repro_bundle(
    work_dir: Path,
    *,
    hold_id: str,
    target_repo: str,
    source_kind: str,
    pr_number: int | None,
    head_sha: str,
    base_sha: str,
    title: str,
    url: str,
    audit_markdown: str,
    help_wanted: bool,
    degraded: bool,
    security_hold_reasons: Sequence[str],
    repro_summary: ReproVerificationSummary | None,
    publish_metadata: Mapping[str, Any],
    dynamic_result: DynamicVerificationResult | None = None,
    repo_root: Path | str | None = None,
    extra_secrets: Sequence[str] = (),
) -> Path:
    """Atomically write secret-redacted 0o600 .json and .md private hold bundles."""
    if not HOLD_ID_RE.fullmatch(hold_id or ""):
        raise ValueError(f"Invalid hold_id: {hold_id!r}")

    base_work = Path(work_dir)
    if is_symlink_or_reparse(base_work):
        raise ValueError(f"Refusing symlink work_dir: {base_work}")
    out_dir = base_work / "private_repros"
    if is_symlink_or_reparse(out_dir):
        raise ValueError(f"Refusing symlink private_repros dir: {out_dir}")
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(out_dir, 0o700)

    json_path = out_dir / f"{hold_id}.json"
    md_path = out_dir / f"{hold_id}.md"

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    redacted_reasons: list[str] = []
    for r in security_hold_reasons:
        cleaned = str(r or "").strip()
        if not cleaned:
            continue
        redacted = redact_secrets(cleaned, extra_secrets).strip()
        if redacted and redacted not in redacted_reasons:
            redacted_reasons.append(redacted)
    verified_repro_md = ""
    serialized_results: list[dict[str, Any]] = []
    if repro_summary is not None:
        verified_repro_md = redact_secrets(
            format_verified_repro_details_markdown(
                repro_summary,
                repo_root=repo_root,
                include_security_sensitive=True,
                extra_secrets=extra_secrets,
                reconciled_body=audit_markdown,
            ),
            extra_secrets,
        )
        for res in repro_summary.results:
            serialized_results.append(
                {
                    "finding_title": redact_secrets(res.finding_title, extra_secrets),
                    "severity": redact_secrets(res.severity, extra_secrets),
                    "mode": redact_secrets(res.mode, extra_secrets),
                    "target_file": redact_secrets(res.target_file, extra_secrets),
                    "test_case_name": redact_secrets(res.test_case_name, extra_secrets),
                    "fuzz_target": redact_secrets(res.fuzz_target, extra_secrets),
                    "test_code": redact_secrets(res.test_code, extra_secrets),
                    "input_b64": redact_secrets(res.input_b64, extra_secrets),
                    "input_builder": redact_secrets(res.input_builder, extra_secrets),
                    "repro_command": redact_secrets(res.repro_command, extra_secrets),
                    "outcome": redact_secrets(res.outcome, extra_secrets),
                    "attempts": res.attempts,
                    "head_summary": redact_secrets(res.head_summary, extra_secrets),
                    "base_summary": redact_secrets(res.base_summary, extra_secrets),
                    "crash_signature": redact_secrets(res.crash_signature, extra_secrets),
                    "security_sensitive": res.security_sensitive,
                    "security_reason": redact_secrets(res.security_reason, extra_secrets),
                    "elapsed_s": round(float(res.elapsed_s), 3),
                    "source": redact_secrets(res.source, extra_secrets),
                    "probe_kind": redact_secrets(res.probe_kind, extra_secrets),
                    "differential": bool(res.differential),
                    "seed_harvested": bool(res.seed_harvested),
                }
            )

    dyn_summary = serialize_dynamic_summary(dynamic_result, extra_secrets=extra_secrets)
    bundle: dict[str, Any] = {
        "hold_id": hold_id,
        "created_at_utc": now_utc,
        "target_repo": redact_secrets(target_repo, extra_secrets),
        "source_kind": redact_secrets(source_kind, extra_secrets),
        "pr_number": pr_number,
        "base_sha": redact_secrets(base_sha, extra_secrets),
        "head_sha": redact_secrets(head_sha, extra_secrets),
        "title": redact_secrets(title, extra_secrets),
        "url": redact_secrets(url, extra_secrets),
        "audit_markdown": redact_secrets(audit_markdown, extra_secrets),
        "verified_repro_markdown": verified_repro_md,
        "help_wanted": bool(help_wanted),
        "degraded": bool(degraded),
        "security_hold_reasons": redacted_reasons,
        "repro_results": serialized_results,
        "publish_metadata": _redact_value(dict(publish_metadata), extra_secrets),
        "published": False,
        "published_at_utc": "",
        "dismissed": False,
        "dismissed_at_utc": "",
        "dismiss_reason": "",
        "post_review_completed": False,
    }
    if dyn_summary is not None:
        bundle["dynamic_summary"] = dyn_summary
    json_text = redact_secrets(
        json.dumps(bundle, indent=2, ensure_ascii=False) + "\n",
        extra_secrets,
    )

    has_pr = isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0
    md_lines: list[str] = [
        "## Operator Release Commands",
        "",
        "Publish this held review without re-running LLMs (omits PoC `<details>`):",
        "```bash",
        f"docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-publish-held {hold_id}",
        "```",
        "",
        "Publish this held review AND attach the verified PoC `<details>` snippet:",
        "```bash",
        f"docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-publish-held {hold_id} --include-repro",
        "```",
        "",
        "Or dismiss this hold without publishing (clears hold, keeps archive):",
        "```bash",
        f"docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-dismiss-held {hold_id}",
        "```",
    ]
    if has_pr:
        md_lines.extend(
            [
                "",
                "Or force a fresh re-review overriding security hold:",
                "```bash",
                f"docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-rereview {pr_number} --allow-security-publish",
                "```",
            ]
        )

    md_lines.extend(
        [
            "",
            f"# Held Security Review (`{hold_id}`)",
            "",
            f"- **Created (UTC):** {now_utc}",
            f"- **Target Repo:** `{bundle['target_repo']}`",
            f"- **Source Kind:** `{bundle['source_kind']}`",
            f"- **PR Number:** `{pr_number if has_pr else 'N/A'}`",
            f"- **Base SHA:** `{bundle['base_sha']}`",
            f"- **Head SHA:** `{bundle['head_sha']}`",
            f"- **Title:** {bundle['title']}",
            f"- **URL:** {bundle['url'] or 'N/A'}",
            "",
            "## Security Hold Reasons",
        ]
    )
    if redacted_reasons:
        for reason in redacted_reasons:
            md_lines.append(f"- {reason}")
    else:
        md_lines.append("- Security-sensitive reproduction detected.")

    if serialized_results:
        md_lines.extend(["", "## Repro Verification Results"])
        for idx, item in enumerate(serialized_results, start=1):
            md_lines.extend(
                [
                    "",
                    f"### {idx}. [{item['severity']}] {item['finding_title']}",
                    f"- **Outcome:** `{item['outcome']}` (attempts={item['attempts']}, security_sensitive={item['security_sensitive']})",
                ]
            )
            if item.get("source") == "active_breaker":
                pk = item.get("probe_kind", "")
                pk_part = f" (`{pk}`)" if pk else ""
                md_lines.append(f"- **Source:** Proactive Active Breaker{pk_part}")
            if item.get("differential"):
                md_lines.append("- **Differential:** `true`")
            if item["fuzz_target"]:
                md_lines.append(f"- **Fuzz Target:** `{item['fuzz_target']}`")
            if item["repro_command"]:
                md_lines.append(f"- **Command:** `{item['repro_command']}`")
            if item["crash_signature"]:
                md_lines.append(
                    f"- **Crash Signature:** {_wrap_inline_code_safe(item['crash_signature'])}"
                )
            if item["security_reason"]:
                md_lines.append(f"- **Security Reason:** {item['security_reason']}")
            if item["head_summary"]:
                md_lines.append(f"- **Head Summary:** {item['head_summary']}")
            if item["base_summary"]:
                md_lines.append(f"- **Base Summary:** {item['base_summary']}")
            if item["input_builder"]:
                fence = _fence_for_text(item["input_builder"])
                md_lines.extend([f"{fence}python", item["input_builder"], fence])
            elif item["input_b64"]:
                fence = _fence_for_text(item["input_b64"])
                md_lines.extend([f"{fence}text", item["input_b64"], fence])
            elif item["test_code"]:
                lang = "python" if item["mode"] == "functional_py" else "cpp"
                fence = _fence_for_text(item["test_code"])
                md_lines.extend([f"{fence}{lang}", item["test_code"], fence])

    md_lines.extend(
        [
            "",
            "## Full Audit Markdown",
            "",
            bundle["audit_markdown"],
        ]
    )
    md_text = redact_secrets("\n".join(md_lines).rstrip() + "\n", extra_secrets)

    _atomic_write_private_file(json_path, json_text)
    _atomic_write_private_file(md_path, md_text)
    return md_path


def load_private_repro_bundle(work_dir: Path, hold_id: str) -> dict[str, Any]:
    """Strictly validate `hold_id` (no traversal/symlinks) and load its private bundle JSON."""
    if not isinstance(hold_id, str) or not HOLD_ID_RE.fullmatch(hold_id):
        raise ValueError(f"Invalid hold_id: {hold_id!r}")

    base_work = Path(work_dir)
    if is_symlink_or_reparse(base_work):
        raise ValueError(f"Refusing symlink work_dir: {base_work}")
    out_dir = base_work / "private_repros"
    if is_symlink_or_reparse(out_dir):
        raise ValueError(f"Refusing symlink private_repros directory: {out_dir}")
    if not out_dir.is_dir():
        raise FileNotFoundError(f"Private repro directory does not exist: {out_dir}")

    json_path = out_dir / f"{hold_id}.json"
    if is_symlink_or_reparse(json_path):
        raise ValueError(f"Refusing symlink private repro bundle: {json_path}")
    resolved_dir = out_dir.resolve()
    resolved_json = json_path.resolve()
    if not resolved_json.is_relative_to(resolved_dir):
        raise ValueError(f"Private repro path escapes directory: {json_path}")
    if not json_path.is_file():
        raise FileNotFoundError(f"Private repro bundle not found: {json_path}")

    raw = json_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Private repro bundle {json_path} must contain a JSON object.")
    return data
