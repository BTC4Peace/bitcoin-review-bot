"""Proactive Phase 3b Active Breaker: adversarial probe planning, differential execution & seed harvesting."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from bitcoin_review_bot.backends.base import ReviewerBackend, StageRequest, StageResult, redact_secrets
from bitcoin_review_bot.config import BotConfig
from bitcoin_review_bot.fs_utils import truncate_utf8, truncate_utf8_tail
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
from bitcoin_review_bot.prompt import (
    ACTIVE_BREAKER_SETUP_RETRY_PROMPT,
    ACTIVE_BREAKER_SYSTEM_PROMPT,
    REPRO_FIX_PROMPT,
)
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
_DIFF_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_CRASH_CODE_EXTS: tuple[str, ...] = (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh", ".py")
_PY_TRACEBACK_FILE_LINE_RE = re.compile(r'File\s+"([^"\r\n]+)"\s*,\s*line\s+(\d+)')
_CRASH_PATH_WITH_LINE_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"((?:[A-Za-z]:)?(?:[^\s\"'():]*?/)?(?:src|test)/[A-Za-z0-9_./-]+\.(?:cpp|cc|cxx|c|h|hpp|hh|py))"
    r"(?::(\d+)(?::\d+)?|\((\d+)\))"
)
_CRASH_PATH_ONLY_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"((?:[A-Za-z]:)?(?:[^\s\"'():]*?/)?(?:src|test)/[A-Za-z0-9_./-]+\.(?:cpp|cc|cxx|c|h|hpp|hh|py))"
    r"(?![A-Za-z0-9_./-])"
)
_TEST_CASE_BODY_MAX_LEN = 48
_TEST_CASE_NAME_FULL_RE = re.compile(r"^audit_repro_[a-z0-9_]{1,48}$")
_BOOST_CASE_DEF_RE = re.compile(
    r"\bBOOST_(?:AUTO|FIXTURE)_TEST_CASE\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_RAW_STRING_PREFIXES: tuple[str, ...] = ('u8R"', 'uR"', 'UR"', 'LR"', 'R"')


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


def _extract_diff_changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Parse unified diff `+++ b/<path>` and `@@ -a,b +c,d @@` hunks into HEAD changed line numbers."""
    changed: dict[str, set[int]] = {}
    if not diff_text:
        return changed

    cur_file = ""
    in_hunk = False
    old_rem = 0
    new_rem = 0
    new_line = 0

    for raw_line in diff_text.splitlines():
        if in_hunk and cur_file:
            if raw_line.startswith("+") and new_rem > 0:
                if new_line > 0:
                    changed.setdefault(cur_file, set()).add(new_line)
                new_line += 1
                new_rem -= 1
                if old_rem <= 0 and new_rem <= 0:
                    in_hunk = False
                continue
            if raw_line.startswith("-") and old_rem > 0:
                if new_line > 0:
                    changed.setdefault(cur_file, set()).add(new_line)
                old_rem -= 1
                if old_rem <= 0 and new_rem <= 0:
                    in_hunk = False
                continue
            if (raw_line.startswith(" ") or raw_line == "") and old_rem > 0 and new_rem > 0:
                new_line += 1
                old_rem -= 1
                new_rem -= 1
                if old_rem <= 0 and new_rem <= 0:
                    in_hunk = False
                continue
            if raw_line.startswith("\\"):
                continue
            in_hunk = False

        if raw_line.startswith("diff --git "):
            cur_file = ""
            in_hunk = False
            old_rem = 0
            new_rem = 0
            continue
        if raw_line.startswith("+++ "):
            raw_path = raw_line[4:].split("\t", 1)[0].strip()
            if raw_path.startswith('"') and raw_path.endswith('"') and len(raw_path) >= 2:
                raw_path = raw_path[1:-1]
            if raw_path == "/dev/null":
                cur_file = ""
            else:
                if raw_path.startswith("b/"):
                    raw_path = raw_path[2:]
                cur_file = _normalize_rel_path(raw_path)
            in_hunk = False
            old_rem = 0
            new_rem = 0
            continue
        if raw_line.startswith("--- "):
            in_hunk = False
            old_rem = 0
            new_rem = 0
            continue
        m_hunk = _DIFF_HUNK_RE.match(raw_line)
        if m_hunk:
            old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            new_line = int(m_hunk.group(3))
            new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
            in_hunk = bool(cur_file) and (old_rem > 0 or new_rem > 0)
            continue

    return changed


def _normalize_crash_repo_path(raw_path: str) -> str:
    """Normalize a sanitizer/assert/traceback file path to a repo-relative `src/...` or `test/...` path."""
    if not raw_path or "\x00" in raw_path:
        return ""
    norm = raw_path.strip().replace("\\", "/")
    marker = "/data/worktrees/dynamic/"
    if marker in norm:
        norm = norm.split(marker, 1)[1]
    while norm.startswith("./"):
        norm = norm[2:]

    candidate = ""
    if norm.startswith(("src/", "test/")):
        candidate = norm
    elif "/src/" in norm:
        candidate = "src/" + norm.rsplit("/src/", 1)[1]
    else:
        m_test = re.search(r"/(test/(?:functional|util|fuzz)/.+)$", norm)
        if m_test:
            candidate = m_test.group(1)
        elif "/test/" in norm:
            candidate = "test/" + norm.rsplit("/test/", 1)[1]
    if not candidate:
        return ""
    parts = candidate.split("/")
    if ".." in parts or any(not p for p in parts):
        return ""
    if not candidate.lower().endswith(_CRASH_CODE_EXTS):
        return ""
    return candidate


def _extract_crash_file_line(crash_signature: str) -> tuple[str, int | None]:
    """Extract normalized repo-relative `(file, line)` from a sanitizer/assert/traceback crash text."""
    if not crash_signature:
        return "", None
    normalized = crash_signature.replace("\\", "/")

    # Python tracebacks list outer callers first and the innermost exception frame last.
    last_py_frame: tuple[str, int] | None = None
    for py_match in _PY_TRACEBACK_FILE_LINE_RE.finditer(normalized):
        repo_path = _normalize_crash_repo_path(py_match.group(1))
        if repo_path:
            last_py_frame = (repo_path, int(py_match.group(2)))
    if last_py_frame is not None:
        return last_py_frame

    for match in _CRASH_PATH_WITH_LINE_RE.finditer(normalized):
        repo_path = _normalize_crash_repo_path(match.group(1))
        if repo_path:
            line_str = match.group(2) or match.group(3)
            return repo_path, int(line_str) if line_str else None

    for path_match in _CRASH_PATH_ONLY_RE.finditer(normalized):
        repo_path = _normalize_crash_repo_path(path_match.group(1))
        if repo_path:
            return repo_path, None

    return "", None


def _is_untouched_setup_abort(
    probe: Mapping[str, Any],
    worker_res: WorkerReproResult,
    changed_lines: Mapping[str, set[int]],
    *,
    truncated_changed_files: frozenset[str] = frozenset(),
) -> bool:
    """Return True iff a PRE_EXISTING boost_unit/functional_py probe aborted before exercising the PR diff."""
    if worker_res.outcome != "PRE_EXISTING":
        return False
    if worker_res.mode not in ("boost_unit", "functional_py"):
        return False
    if bool(probe.get("differential", False)) and "DIFF_OUT:" not in (
        worker_res.head_output_tail or ""
    ):
        return True
    if not changed_lines:
        return False
    crash_file, crash_line = _extract_crash_file_line(worker_res.crash_signature)
    if not crash_file and worker_res.crash_signature and worker_res.head_error_tail:
        crash_file, crash_line = _extract_crash_file_line(worker_res.head_error_tail)
    if not crash_file:
        return False
    if crash_file in truncated_changed_files:
        return False
    touched = changed_lines.get(crash_file)
    if not touched:
        return True
    if crash_line is None:
        return False
    return not any(abs(ln - crash_line) <= 3 for ln in touched)


def _is_functional_calibration_mismatch(
    probe: Mapping[str, Any],
    worker_res: WorkerReproResult,
) -> bool:
    """Return True iff a non-crash functional_py probe returned INCONCLUSIVE due to Head/Base failure mismatch."""
    if worker_res.outcome != "INCONCLUSIVE":
        return False
    if worker_res.mode != "functional_py":
        return False
    if bool(probe.get("differential", False)) or bool(worker_res.differential):
        return False
    if worker_res.crash_signature:
        return False
    if (
        worker_res.head_passed
        or worker_res.base_passed
        or worker_res.head_timed_out
        or worker_res.base_timed_out
    ):
        return False
    err_low = (worker_res.error or "").strip().lower()
    if err_low:
        return err_low.startswith("functional_py head/base failure mismatch")
    tail_lines = [
        ln.strip().lower()
        for ln in (worker_res.head_output_tail or "").splitlines()
        if ln.strip()
    ]
    return bool(
        tail_lines
        and tail_lines[-1].startswith("[functional_py head/base failure mismatch:")
        and tail_lines[-1].endswith("]")
    )


def _match_raw_cpp_string_end(code: str, start: int) -> int | None:
    """Return the index past the closing quote of a C++ raw string literal at `start`, or None."""
    if start > 0 and (code[start - 1].isalnum() or code[start - 1] == "_"):
        return None
    prefix_len = 0
    for pref in _RAW_STRING_PREFIXES:
        if code.startswith(pref, start):
            prefix_len = len(pref)
            break
    if not prefix_len:
        return None
    delim_start = start + prefix_len
    paren_idx = code.find("(", delim_start)
    if paren_idx == -1 or paren_idx - delim_start > 16:
        return None
    delim = code[delim_start:paren_idx]
    if any(ch in delim for ch in (" ", "\t", "\r", "\n", "\\", "(", ")")):
        return None
    end_marker = f"){delim}\""
    end_idx = code.find(end_marker, paren_idx + 1)
    if end_idx == -1:
        return len(code)
    return end_idx + len(end_marker)


def _mask_cpp_comments_and_literals(code: str) -> str:
    """Mask C++ comments and string/char literals with spaces while preserving character offsets."""
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        raw_end = _match_raw_cpp_string_end(code, i)
        if raw_end is not None:
            for j in range(i, raw_end):
                out.append("\n" if code[j] == "\n" else " ")
            i = raw_end
            continue
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and code[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append(" ")
            out.append(" ")
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            if i + 1 < n:
                out.append(" ")
                out.append(" ")
                i += 2
            else:
                while i < n:
                    out.append("\n" if code[i] == "\n" else " ")
                    i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                cur = code[i]
                out.append("\n" if cur == "\n" else " ")
                i += 1
                if cur == "\\" and i < n:
                    out.append("\n" if code[i] == "\n" else " ")
                    i += 1
                    continue
                if cur == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _sync_boost_test_case_name_in_code(
    test_code: str,
    new_name: str,
    old_names: Sequence[str] = (),
) -> str:
    """Keep any single embedded BOOST_*_TEST_CASE(<name>...) aligned with `new_name`."""
    if not test_code or not new_name:
        return test_code
    masked = _mask_cpp_comments_and_literals(test_code)
    matches = list(_BOOST_CASE_DEF_RE.finditer(masked))
    if len(matches) != 1:
        return test_code
    m_case = matches[0]
    embedded_name = m_case.group(1)
    if embedded_name == new_name:
        return test_code
    allowed_old = {nm.strip() for nm in old_names if nm and nm.strip()}
    if allowed_old and embedded_name not in allowed_old:
        return test_code
    return test_code[: m_case.start(1)] + new_name + test_code[m_case.end(1) :]


def _make_retry_test_case_name(retry_name: str, attempt1_name: str) -> str:
    """Ensure Attempt 2 uses a distinct valid boost_unit test_case_name within the 48-char body cap."""
    cleaned_retry = (retry_name or "").strip()
    cleaned_a1 = (attempt1_name or "").strip()
    if (
        cleaned_retry
        and cleaned_retry != cleaned_a1
        and _TEST_CASE_NAME_FULL_RE.fullmatch(cleaned_retry)
    ):
        return cleaned_retry

    prefix = "audit_repro_"
    base = cleaned_a1 or cleaned_retry
    stem = base[len(prefix) :] if base.startswith(prefix) else re.sub(r"[^a-z0-9_]", "_", base.lower())
    stem = stem.strip("_") or "retry"
    for suffix in ("_domain", "_dom2", "_d2"):
        max_stem = _TEST_CASE_BODY_MAX_LEN - len(suffix)
        candidate = f"{prefix}{stem[:max_stem]}{suffix}"
        if candidate != cleaned_a1 and _TEST_CASE_NAME_FULL_RE.fullmatch(candidate):
            return candidate
    return f"{prefix}domain_retry"


def _build_breaker_setup_retry_user_content(
    payload: DiffPayload,
    judge_body: str,
    probe: Mapping[str, Any],
    worker_res: WorkerReproResult,
) -> str:
    base_ctx = format_audit_user_content(payload)
    bounded_judge = truncate_utf8(judge_body or "", 24_000)
    prior_json = json.dumps(dict(probe), indent=2, ensure_ascii=False)
    is_diff = bool(probe.get("differential", False))
    diff_reminder = (
        "\nIMPORTANT: This is a Head-vs-Base differential probe (differential=true). "
        "Attempt 1 aborted before completing differential execution. Preserve deterministic "
        "`DIFF_OUT:<key>=<val>` stdout checkpoints (add `#include <iostream>` if using "
        "`std::cout` in `boost_unit`) using strictly caller-valid domain inputs."
        if is_diff
        else ""
    )

    attempt1_outcome = worker_res.outcome or "PRE_EXISTING"
    outcome_note = (
        "non-crash functional_py Head-vs-Base calibration mismatch"
        if attempt1_outcome == "INCONCLUSIVE"
        else "preserved fail-closed in private audit trail"
    )
    repro_lines: list[str] = [
        f"Attempt 1 outcome: {attempt1_outcome} ({outcome_note})",
        f"Mode: {worker_res.mode or probe.get('mode', '')}",
        f"Differential: {str(is_diff).lower()}",
    ]
    if worker_res.error:
        repro_lines.append(f"Worker diagnostic: {truncate_utf8(worker_res.error, 1024)}")
    if worker_res.crash_signature:
        repro_lines.append(f"Crash signature: {worker_res.crash_signature}")
    head_sum = _summarize_head_result(worker_res, ())
    if head_sum:
        repro_lines.append(f"Head summary: {head_sum}")
    base_sum = _summarize_base_result(worker_res, ())
    if base_sum:
        repro_lines.append(f"Base summary: {base_sum}")
    if is_diff and "DIFF_OUT:" not in (worker_res.head_output_tail or ""):
        repro_lines.append(
            "Differential stdout status: 0 `DIFF_OUT:` lines observed before abort."
        )
    if worker_res.head_error_tail:
        repro_lines.append(
            f"Head error tail:\n{truncate_utf8(worker_res.head_error_tail, 3072)}"
        )
    if worker_res.head_output_tail:
        repro_lines.append(
            f"Head output tail:\n{truncate_utf8_tail(worker_res.head_output_tail, 2048)}"
        )
    if worker_res.base_error_tail:
        repro_lines.append(
            f"Base error tail:\n{truncate_utf8(worker_res.base_error_tail, 2048)}"
        )
    if worker_res.base_output_tail:
        repro_lines.append(
            f"Base output tail:\n{truncate_utf8_tail(worker_res.base_output_tail, 2048)}"
        )
    repro_diag = truncate_utf8("\n".join(repro_lines), 14_336)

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
        f"<repro_verification>\n{escape_tags(repro_diag)}\n</repro_verification>\n\n"
        f"<previous_repro_spec>\n{escape_tags(prior_json)}\n</previous_repro_spec>\n"
    )


def _build_finding_result(
    *,
    title: str,
    severity: str,
    probe_kind: str,
    cur_spec: Mapping[str, Any],
    final_worker_res: WorkerReproResult | None,
    final_outcome: str,
    attempts: int,
    override_head_summary: str,
    any_det_sec: bool,
    det_sec_reasons: Sequence[str],
    any_spec_sec: bool,
    spec_sec_reasons: Sequence[str],
    elapsed_s: float,
    extra_secrets: Sequence[str],
) -> tuple[ReproFindingResult, bool, bool, str]:
    """Build a redacted ReproFindingResult and return (result, is_hit, seed_harvested, security_reason)."""
    seed_harvested = bool(final_worker_res is not None and final_worker_res.seed_harvested)
    base_hit = final_outcome in ACTIONABLE_BREAKER_OUTCOMES
    eff_det_sec = any_det_sec or (
        bool(final_worker_res.deterministic_security_sensitive)
        if final_worker_res is not None
        else False
    )
    eff_spec_sec = any_spec_sec or bool(cur_spec.get("security_sensitive", False))
    # Fail-closed security hold on actionable hits or security-flagged TIMEOUT.
    security_sensitive = bool(
        (base_hit or final_outcome == "TIMEOUT") and (eff_det_sec or eff_spec_sec)
    )
    is_hit = bool(base_hit or (final_outcome == "TIMEOUT" and security_sensitive))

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
        else str(cur_spec.get("mode") or "")
    )
    eff_target = (
        final_worker_res.target_file
        if final_worker_res and final_worker_res.target_file
        else str(cur_spec.get("target_file") or "")
    )
    eff_case = (
        final_worker_res.test_case_name
        if final_worker_res and final_worker_res.test_case_name
        else str(cur_spec.get("test_case_name") or "")
    )
    eff_fuzz_target = redact_secrets(
        (
            final_worker_res.fuzz_target
            if final_worker_res and final_worker_res.fuzz_target
            else str(cur_spec.get("fuzz_target") or "")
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

    finding_res = ReproFindingResult(
        finding_title=title,
        severity=severity,
        mode=eff_mode,
        target_file=eff_target,
        test_case_name=eff_case,
        fuzz_target=eff_fuzz_target,
        test_code=redact_secrets(str(cur_spec.get("test_code") or ""), extra_secrets),
        input_b64=redact_secrets(str(cur_spec.get("input_b64") or ""), extra_secrets),
        input_builder=redact_secrets(str(cur_spec.get("input_builder") or ""), extra_secrets),
        repro_command=eff_cmd,
        outcome=final_outcome,
        attempts=attempts,
        head_summary=head_sum,
        base_summary=base_sum,
        crash_signature=eff_crash,
        security_sensitive=security_sensitive,
        security_reason=security_reason,
        elapsed_s=max(0.0, elapsed_s),
        source="active_breaker",
        probe_kind=probe_kind,
        differential=eff_diff,
        seed_harvested=seed_harvested,
    )
    return finding_res, is_hit, seed_harvested, security_reason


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

    changed_lines = _extract_diff_changed_lines(payload.diff)
    if patch_text:
        for patch_file, patch_lns in _extract_diff_changed_lines(patch_text).items():
            changed_lines.setdefault(patch_file, set()).update(patch_lns)
    truncated_changed_files = (
        frozenset(_normalize_rel_path(p) for p in eff_changed if _normalize_rel_path(p))
        if (payload.truncated and not patch_text)
        else frozenset()
    )

    max_compile_retries_default = max(0, int(cfg.pipeline.active_breaker_max_retries))

    def _execute_spec_on_worker(
        initial_spec: Mapping[str, Any],
        *,
        display_title: str,
        probe_kind_val: str,
        max_compile_retries: int,
        avoid_case_name: str = "",
        fail_open_compile_fix: bool = False,
    ) -> tuple[
        dict[str, Any],
        WorkerReproResult | None,
        str,
        int,
        bool,
        str,
        bool,
        bool,
        bool,
        list[str],
        bool,
        list[str],
    ]:
        nonlocal total_worker_elapsed_s, any_worker_ran, worker_unavailable
        nonlocal breaker_ok, worker_unavailable_err, breaker_elapsed_s, breaker_rounds, breaker_model

        spec_cur = dict(initial_spec)
        spec_sec_flag = bool(spec_cur.get("security_sensitive", False))
        spec_sec_list: list[str] = []
        if spec_sec_flag:
            init_reason = str(spec_cur.get("security_reason") or "").strip()
            if init_reason:
                spec_sec_list.append(init_reason)
        det_sec_flag = False
        det_sec_list: list[str] = []

        attempt_count = 0
        touched_worker = False
        outcome_val = "INCONCLUSIVE"
        last_worker_res: WorkerReproResult | None = None
        head_override = ""
        fix_skipped = False
        budget_exhausted_first = False

        for attempt_idx in range(1, 1 + max(0, max_compile_retries) + 1):
            rem_attempt = _remaining()
            if rem_attempt <= 0.0:
                if attempt_idx == 1:
                    budget_exhausted_first = True
                    head_override = "Skipped: total Active Breaker budget exhausted"
                else:
                    outcome_val = "INCONCLUSIVE"
                    head_override = (
                        "Total Active Breaker budget exhausted before compile-fix retry."
                    )
                break

            attempt_count = attempt_idx
            single_timeout = min(float(cfg.pipeline.repro_single_run_timeout_s), rem_attempt)
            want_diff = bool(spec_cur.get("differential", False)) and (diff_supported is not False)
            want_harvest = spec_cur["mode"] == "fuzz_input"
            try:
                worker_res = worker_client.run_repro_verification(
                    eff_repo_url,
                    eff_base,
                    eff_head,
                    pr_number=eff_pr_num,
                    patch_text=patch_text,
                    mode=spec_cur["mode"],
                    target_file=spec_cur.get("target_file", ""),
                    test_case_name=spec_cur.get("test_case_name", ""),
                    includes=spec_cur.get("includes", ()),
                    test_code=spec_cur.get("test_code", ""),
                    fuzz_target=spec_cur.get("fuzz_target", ""),
                    input_b64=spec_cur.get("input_b64", ""),
                    input_builder=spec_cur.get("input_builder", ""),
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
                    mode=spec_cur["mode"],
                    target_file=spec_cur.get("target_file", ""),
                    test_case_name=spec_cur.get("test_case_name", ""),
                    fuzz_target=spec_cur.get("fuzz_target", ""),
                    differential=want_diff,
                    error=redact_secrets(str(exc), extra_secrets),
                )

            last_worker_res = worker_res
            if worker_res.deterministic_security_sensitive:
                det_sec_flag = True
                det_r = str(worker_res.deterministic_security_reason or "").strip()
                if det_r and det_r not in det_sec_list:
                    det_sec_list.append(det_r)
            total_worker_elapsed_s += max(0.0, float(worker_res.elapsed_s or 0.0))
            if worker_res.ran:
                any_worker_ran = True
                touched_worker = True
            elif worker_res.outcome == "COMPILE_ERROR":
                touched_worker = True

            if not worker_res.ok and not worker_res.ran:
                worker_unavailable = True
                breaker_ok = False
                worker_unavailable_err = redact_secrets(
                    worker_res.error or "Audit worker unavailable for Active Breaker.",
                    extra_secrets,
                )
                breaker_errors.append(worker_unavailable_err)
                outcome_val = "INCONCLUSIVE"
                break

            if worker_res.outcome == "COMPILE_ERROR":
                if attempt_idx <= max_compile_retries:
                    rem_fix = _remaining()
                    if rem_fix <= 0.0:
                        outcome_val = "INCONCLUSIVE"
                        head_override = (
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
                            spec_cur,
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
                        fix_err = redact_secrets(
                            f"Active Breaker compile-fix failed: {fix_res.error}", extra_secrets
                        )
                        if not fail_open_compile_fix:
                            breaker_ok = False
                            breaker_errors.append(fix_err)
                        outcome_val = "INCONCLUSIVE"
                        head_override = fix_err
                        break
                    try:
                        fixed_spec = parse_repro_writer_json(fix_res.body)
                    except ValueError as exc:
                        fix_parse_err = redact_secrets(
                            f"Malformed Active Breaker compile-fix JSON: {exc}", extra_secrets
                        )
                        if not fail_open_compile_fix:
                            breaker_ok = False
                            breaker_errors.append(fix_parse_err)
                        outcome_val = "INCONCLUSIVE"
                        head_override = fix_parse_err
                        break

                    fix_is_sec = bool(fixed_spec.get("security_sensitive", False))
                    spec_sec_flag |= fix_is_sec
                    if fix_is_sec:
                        fix_sr = str(fixed_spec.get("security_reason") or "").strip()
                        if fix_sr and fix_sr not in spec_sec_list:
                            spec_sec_list.append(fix_sr)
                    if fixed_spec["action"] == "skip":
                        outcome_val = "SKIPPED"
                        head_override = redact_secrets(fixed_spec["skip_reason"], extra_secrets)
                        fix_skipped = True
                        break
                    try:
                        _validate_breaker_spec_safety(fixed_spec)
                    except ValueError as exc:
                        fix_safe_err = redact_secrets(str(exc), extra_secrets)
                        if not fail_open_compile_fix:
                            breaker_ok = False
                            breaker_errors.append(fix_safe_err)
                        outcome_val = "INCONCLUSIVE"
                        head_override = fix_safe_err
                        break
                    fixed_spec["title"] = display_title
                    fixed_spec["probe_kind"] = probe_kind_val
                    fixed_spec["differential"] = (
                        bool(spec_cur.get("differential", False))
                        if fixed_spec["mode"] != "fuzz_input"
                        else False
                    )
                    if spec_sec_flag and not bool(fixed_spec.get("security_sensitive", False)):
                        fixed_spec["security_sensitive"] = True
                        if not str(fixed_spec.get("security_reason") or "").strip() and spec_sec_list:
                            fixed_spec["security_reason"] = "; ".join(spec_sec_list)
                    if avoid_case_name and fixed_spec["mode"] == "boost_unit":
                        prev_fix_case = str(fixed_spec.get("test_case_name") or "")
                        new_fix_case = _make_retry_test_case_name(
                            prev_fix_case,
                            avoid_case_name,
                        )
                        fixed_spec["test_case_name"] = new_fix_case
                        fixed_spec["test_code"] = _sync_boost_test_case_name_in_code(
                            str(fixed_spec.get("test_code") or ""),
                            new_fix_case,
                            old_names=(prev_fix_case, avoid_case_name),
                        )
                    spec_cur = fixed_spec
                    continue

                outcome_val = "COMPILE_ERROR"
                break

            outcome_val = worker_res.outcome or "INCONCLUSIVE"
            break

        return (
            spec_cur,
            last_worker_res,
            outcome_val,
            attempt_count,
            touched_worker,
            head_override,
            fix_skipped,
            budget_exhausted_first,
            det_sec_flag,
            det_sec_list,
            spec_sec_flag,
            spec_sec_list,
        )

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
        (
            cur_spec,
            final_worker_res,
            final_outcome,
            attempts,
            probe_touched_worker,
            override_head_summary,
            skipped_by_fix,
            budget_exhausted_mid_loop,
            any_det_sec,
            det_sec_reasons,
            any_spec_sec,
            spec_sec_reasons,
        ) = _execute_spec_on_worker(
            cur_spec,
            display_title=title,
            probe_kind_val=probe_kind,
            max_compile_retries=max_compile_retries_default,
        )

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

        # Always record Attempt 1 fail-closed before considering a domain-fixed retry.
        attempt1_res, attempt1_hit, attempt1_seed, attempt1_sec_reason = _build_finding_result(
            title=title,
            severity=severity,
            probe_kind=probe_kind,
            cur_spec=cur_spec,
            final_worker_res=final_worker_res,
            final_outcome=final_outcome,
            attempts=attempts,
            override_head_summary=override_head_summary,
            any_det_sec=any_det_sec,
            det_sec_reasons=det_sec_reasons,
            any_spec_sec=any_spec_sec,
            spec_sec_reasons=spec_sec_reasons,
            elapsed_s=time.monotonic() - probe_start,
            extra_secrets=extra_secrets,
        )
        if attempt1_seed:
            seeds_harvested += 1
        if attempt1_hit:
            hits_count += 1
        if attempt1_sec_reason:
            security_hold_reasons.append(attempt1_sec_reason)
        results.append(attempt1_res)

        # Dual-track setup-abort / functional calibration retry: keep Attempt 1 recorded and run 1 bounded retry.
        is_untouched_setup = (
            not worker_unavailable
            and final_worker_res is not None
            and _is_untouched_setup_abort(
                cur_spec,
                final_worker_res,
                changed_lines,
                truncated_changed_files=truncated_changed_files,
            )
        )
        is_func_cal_mismatch = (
            not worker_unavailable
            and final_worker_res is not None
            and not is_untouched_setup
            and _is_functional_calibration_mismatch(cur_spec, final_worker_res)
        )
        if (is_untouched_setup or is_func_cal_mismatch) and final_worker_res is not None and _remaining() > 0.0:
            rem_setup_retry = _remaining()
            if rem_setup_retry > 0.0:
                retry_hard = min(float(cfg.pipeline.active_breaker_hard_timeout_s), rem_setup_retry)
                retry_soft = min(float(cfg.pipeline.active_breaker_soft_timeout_s), retry_hard)
                setup_retry_req = StageRequest(
                    stage_name="Active Breaker",
                    mode="repro_json",
                    system_prompt=ACTIVE_BREAKER_SETUP_RETRY_PROMPT,
                    user_content=_build_breaker_setup_retry_user_content(
                        payload,
                        judge_body,
                        cur_spec,
                        final_worker_res,
                    ),
                    repo_root=cfg.repository.clone_dir,
                    work_dir=cfg.repository.work_dir,
                    max_rounds=min(
                        cfg.pipeline.repro_max_rounds,
                        cfg.pipeline.active_breaker_max_rounds,
                    ),
                    soft_timeout_s=retry_soft,
                    hard_timeout_s=retry_hard,
                )
                setup_retry_res = _run_repro_stage_safe(
                    breaker_backend, setup_retry_req, extra_secrets
                )
                breaker_usage.add(setup_retry_res.usage)
                breaker_elapsed_s += float(setup_retry_res.elapsed_s or 0.0)
                breaker_rounds += int(setup_retry_res.rounds_used or 0)
                if not breaker_model and setup_retry_res.model:
                    breaker_model = redact_secrets(setup_retry_res.model.strip(), extra_secrets)

                if not setup_retry_res.ok:
                    continue
                try:
                    retry_spec = parse_repro_writer_json(setup_retry_res.body)
                except ValueError:
                    continue
                if retry_spec["action"] == "skip":
                    if (
                        attempt1_res.outcome != "INCONCLUSIVE"
                        and bool(retry_spec.get("security_sensitive", False))
                        and not attempt1_res.security_sensitive
                    ):
                        skip_sec_reason = _combine_security_reason(
                            "",
                            str(retry_spec.get("security_reason") or "").strip(),
                            title,
                            attempt1_res.outcome,
                            extra_secrets,
                        )
                        results[-1] = replace(
                            attempt1_res,
                            security_sensitive=True,
                            security_reason=skip_sec_reason,
                        )
                        security_hold_reasons.append(skip_sec_reason)
                    continue
                try:
                    _validate_breaker_spec_safety(retry_spec)
                except ValueError:
                    continue

                retry_title = (
                    f"{title} (calibration retry)"
                    if is_func_cal_mismatch
                    else f"{title} (domain-fixed retry)"
                )
                attempt1_case_name = str(cur_spec.get("test_case_name") or "")
                retry_spec["title"] = retry_title
                retry_spec["probe_kind"] = probe_kind
                retry_spec["differential"] = (
                    bool(cur_spec.get("differential", False))
                    if retry_spec["mode"] != "fuzz_input"
                    else False
                )
                attempt1_was_sec = any_spec_sec or bool(cur_spec.get("security_sensitive", False))
                if attempt1_was_sec and not bool(retry_spec.get("security_sensitive", False)):
                    retry_spec["security_sensitive"] = True
                    if not str(retry_spec.get("security_reason") or "").strip():
                        retry_spec["security_reason"] = (
                            "; ".join(spec_sec_reasons)
                            or str(cur_spec.get("security_reason") or "")
                        )
                if retry_spec["mode"] == "boost_unit":
                    prev_retry_case = str(retry_spec.get("test_case_name") or "")
                    new_retry_case = _make_retry_test_case_name(
                        prev_retry_case,
                        attempt1_case_name,
                    )
                    retry_spec["test_case_name"] = new_retry_case
                    retry_spec["test_code"] = _sync_boost_test_case_name_in_code(
                        str(retry_spec.get("test_code") or ""),
                        new_retry_case,
                        old_names=(prev_retry_case, attempt1_case_name),
                    )

                retry_start = time.monotonic()
                (
                    retry_spec_final,
                    retry_worker_res,
                    retry_outcome,
                    retry_attempts,
                    retry_touched,
                    retry_head_override,
                    retry_skipped_by_fix,
                    retry_budget_exhausted_first,
                    retry_any_det_sec,
                    retry_det_reasons,
                    retry_any_spec_sec,
                    retry_spec_reasons,
                ) = _execute_spec_on_worker(
                    retry_spec,
                    display_title=retry_title,
                    probe_kind_val=probe_kind,
                    max_compile_retries=min(1, max_compile_retries_default),
                    avoid_case_name=attempt1_case_name,
                    fail_open_compile_fix=True,
                )
                if retry_touched:
                    probes_executed += 1
                if retry_budget_exhausted_first or retry_skipped_by_fix:
                    if (
                        attempt1_res.outcome != "INCONCLUSIVE"
                        and retry_skipped_by_fix
                        and retry_any_spec_sec
                        and not attempt1_res.security_sensitive
                    ):
                        fix_skip_sec_reason = _combine_security_reason(
                            "",
                            "; ".join(retry_spec_reasons),
                            title,
                            attempt1_res.outcome,
                            extra_secrets,
                        )
                        results[-1] = replace(
                            attempt1_res,
                            security_sensitive=True,
                            security_reason=fix_skip_sec_reason,
                        )
                        security_hold_reasons.append(fix_skip_sec_reason)
                    continue

                attempt2_res, attempt2_hit, attempt2_seed, attempt2_sec_reason = _build_finding_result(
                    title=retry_title,
                    severity=severity,
                    probe_kind=probe_kind,
                    cur_spec=retry_spec_final,
                    final_worker_res=retry_worker_res,
                    final_outcome=retry_outcome,
                    attempts=retry_attempts,
                    override_head_summary=retry_head_override,
                    any_det_sec=retry_any_det_sec,
                    det_sec_reasons=retry_det_reasons,
                    any_spec_sec=retry_any_spec_sec,
                    spec_sec_reasons=retry_spec_reasons,
                    elapsed_s=time.monotonic() - retry_start,
                    extra_secrets=extra_secrets,
                )
                if attempt2_seed:
                    seeds_harvested += 1
                if attempt2_hit:
                    hits_count += 1
                if attempt2_sec_reason:
                    security_hold_reasons.append(attempt2_sec_reason)
                results.append(attempt2_res)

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
