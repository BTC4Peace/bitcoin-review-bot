"""Defensive wrapper around bcore-mutation-plan (mutation_planner.analysis)."""

from __future__ import annotations

import importlib
import logging
import math
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from enum import Enum
from pathlib import Path
from typing import Any

from .git_sync import GitSyncError, run_git

logger = logging.getLogger("bitcoin_audit_worker.static_analyzer")

MAX_SNIPPET_CHARS = 1500
MAX_CHANGED_FUNCTIONS = 32
MAX_CANDIDATES_PER_FILE = 40
MAX_CANDIDATES_PER_CATEGORY = 25
MAX_STRING_LITERALS = 25
MAX_STRING_LITERAL_CHARS = 256
MAX_RELATIONSHIPS = 20
MAX_RELATIONSHIP_CHARS = 128
MAX_SHORT_TEXT_CHARS = 512
MAX_UNATTRIBUTED_CHANGES = 50
MAX_CALL_DEPTH = 8

MAX_CALLER_SYMBOLS = 10
MAX_INLINE_CALLER_SITES = 15
MAX_CALLER_LINE_CHARS = 90
_GENERIC_CALLER_STOPLIST = frozenset(
    {
        "init",
        "reset",
        "clear",
        "size",
        "empty",
        "begin",
        "end",
        "data",
        "type",
        "name",
        "hash",
        "value",
        "check",
        "valid",
        "parse",
        "write",
        "read",
        "close",
        "open",
        "start",
        "stop",
        "update",
        "process",
        "apply",
        "build",
        "create",
        "destroy",
        "compare",
        "equal",
        "clone",
        "copy",
        "swap",
        "find",
        "insert",
        "erase",
        "push",
        "pop",
        "append",
        "remove",
        "format",
        "print",
        "dump",
        "serialize",
        "unserialize",
        "tostring",
        "handle",
    }
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TRAILING_QUALIFIERS_RE = re.compile(
    r"\s+(?:const|noexcept|override|final)\b(?:\s+(?:const|noexcept|override|final)\b)*\s*$"
)


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, float) and not math.isfinite(value):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_finite_float(value: Any, default: float = 0.0) -> float:
    if value is None or isinstance(value, bool):
        return default
    try:
        fval = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return fval if math.isfinite(fval) else default

_CPP_EXTENSIONS = (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh")
_STRENGTH_RANK = {
    "direct": 0,
    "inferred": 1,
    "weak": 2,
}


def get_field(obj: Any, *names: str, default: Any = None) -> Any:
    """Read the first present field from a Mapping or attribute-bearing object."""
    if obj is None:
        return default
    for name in names:
        if isinstance(obj, Mapping):
            if name in obj and obj[name] is not None:
                return obj[name]
        else:
            if hasattr(obj, name):
                val = getattr(obj, name)
                if val is not None:
                    return val
    return default


def is_production_cpp_path(file_path: str) -> bool:
    """Return True if a POSIX repo-relative path looks like production C/C++ code."""
    norm = (file_path or "").replace("\\", "/").lstrip("./")
    if not norm:
        return False
    lowered = norm.lower()
    if not lowered.endswith(_CPP_EXTENSIONS):
        return False
    wrapped = f"/{lowered}"
    if any(seg in wrapped for seg in ("/test/", "/tests/", "/fuzz/", "/bench/")):
        return False
    if lowered.endswith(("_test.cpp", "_tests.cpp", "_test.h", "_tests.h")):
        return False
    if lowered.startswith(("doc/", "contrib/", "ci/", "cmake/", "build_msvc/")):
        return False
    return True


def _is_prod_function_item(raw_fn: Any, file_path: str) -> bool:
    explicit_prod = get_field(raw_fn, "is_production", "is_prod", default=None)
    if isinstance(explicit_prod, bool):
        return explicit_prod
    file_class = get_field(raw_fn, "file_class", default=None)
    if isinstance(file_class, str) and file_class:
        return file_class in {"production_cpp", "production_header"}
    return is_production_cpp_path(file_path)


def _enum_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


def _to_str_list(
    value: Any,
    *,
    limit: int | None = None,
    max_item_chars: int | None = None,
) -> list[str]:
    if not value:
        return []
    out: list[str] = []
    if isinstance(value, (str, bytes)):
        items: Sequence[Any] = [value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value]
    elif isinstance(value, Sequence):
        items = value
    else:
        try:
            items = list(value)
        except TypeError:
            return []
    for item in items:
        text = _enum_str(item)
        if text:
            if max_item_chars is not None and len(text) > max_item_chars:
                text = text[:max_item_chars]
            out.append(text)
            if limit is not None and len(out) >= limit:
                break
    return out


def _to_int_list(value: Any, *, max_lines: int = 200) -> list[int]:
    if not value:
        return []
    out: list[int] = []
    try:
        seq = list(value)
    except TypeError:
        return []
    for item in seq:
        if isinstance(item, bool):
            continue
        start = get_field(item, "start", default=None)
        end = get_field(item, "end", default=None)
        if start is not None and end is not None and not isinstance(start, bool) and not isinstance(end, bool):
            try:
                s_i, e_i = int(start), int(end)
            except (TypeError, ValueError):
                continue
            for line_no in range(s_i, min(e_i, s_i + max_lines) + 1):
                out.append(line_no)
                if len(out) >= max_lines:
                    return out
            continue
        try:
            out.append(int(item))
            if len(out) >= max_lines:
                return out
        except (TypeError, ValueError):
            continue
    return out


def _resolve_planner_callables() -> tuple[Callable[..., Any], Any, Any, Any]:
    """Import build_context, PlannerConfig, ContextLimits, and PRMetadata defensively."""
    analysis_mod = importlib.import_module("mutation_planner.analysis")
    build_context = analysis_mod.build_context

    planner_config_cls = getattr(analysis_mod, "PlannerConfig", None)
    context_limits_cls = getattr(analysis_mod, "ContextLimits", None)
    pr_metadata_cls = getattr(analysis_mod, "PRMetadata", None)
    for mod_name in ("mutation_planner.config", "mutation_planner.schemas", "mutation_planner"):
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        if planner_config_cls is None:
            planner_config_cls = getattr(mod, "PlannerConfig", None)
        if context_limits_cls is None:
            context_limits_cls = getattr(mod, "ContextLimits", None)
        if pr_metadata_cls is None:
            pr_metadata_cls = getattr(mod, "PRMetadata", None)
    return build_context, planner_config_cls, context_limits_cls, pr_metadata_cls


def _build_planner_config(planner_config_cls: Any, context_limits_cls: Any = None) -> Any:
    if planner_config_cls is None:
        return {
            "max_call_depth": MAX_CALL_DEPTH,
            "max_candidates_per_file": MAX_CANDIDATES_PER_FILE,
        }
    if context_limits_cls is not None:
        try:
            limits = context_limits_cls(
                max_call_depth=MAX_CALL_DEPTH,
                max_candidates_per_file=MAX_CANDIDATES_PER_FILE,
            )
            return planner_config_cls(limits=limits)
        except TypeError:
            pass
    try:
        return planner_config_cls(
            max_call_depth=MAX_CALL_DEPTH,
            max_candidates_per_file=MAX_CANDIDATES_PER_FILE,
        )
    except TypeError:
        cfg = planner_config_cls()
        limits_obj = getattr(cfg, "limits", None)
        target = limits_obj if limits_obj is not None else cfg
        for attr, val in (
            ("max_call_depth", MAX_CALL_DEPTH),
            ("max_candidates_per_file", MAX_CANDIDATES_PER_FILE),
        ):
            try:
                setattr(target, attr, val)
            except Exception:
                pass
        return cfg


def _build_pr_metadata(pr_metadata_cls: Any, pr_meta: Mapping[str, Any] | None) -> Any:
    meta = dict(pr_meta) if pr_meta is not None else {}
    if pr_metadata_cls is None:
        return meta
    try:
        return pr_metadata_cls(
            number=meta.get("number"),
            title=meta.get("title"),
            description=meta.get("description"),
        )
    except TypeError:
        return meta


def _extract_changed_functions(raw_functions: Any) -> tuple[list[dict[str, Any]], int]:
    if not raw_functions:
        return [], 0
    try:
        items = list(raw_functions)
    except TypeError:
        return [], 0

    enriched: list[tuple[bool, int, int, dict[str, Any]]] = []
    prod_count = 0

    for idx, fn in enumerate(items):
        file_path = str(get_field(fn, "file", "file_path", "path", default="") or "")
        name = str(get_field(fn, "name", "qualified_name", "function_name", default="") or "")
        short_name = str(get_field(fn, "short_name", default="") or "")
        if not short_name and name:
            short_name = name.split("::")[-1]
        raw_scope = get_field(fn, "enclosing_scope", "scope", "class_name", default="")
        if isinstance(raw_scope, Sequence) and not isinstance(raw_scope, (str, bytes)):
            enclosing_scope = "::".join(str(part) for part in raw_scope if part)
        else:
            enclosing_scope = str(raw_scope or "")
        kind = _enum_str(get_field(fn, "kind", default="function_definition"), "function_definition")
        start_line = _safe_int(get_field(fn, "start_line", default=0), 0)
        end_line = _safe_int(get_field(fn, "end_line", default=0), 0)
        changed_lines = _to_int_list(get_field(fn, "changed_lines", default=[]))
        rpc_name = str(get_field(fn, "rpc_name", default="") or "")
        snippet = str(get_field(fn, "snippet", "code", "source", default="") or "")
        if len(snippet) > MAX_SNIPPET_CHARS:
            snippet = snippet[:MAX_SNIPPET_CHARS]

        is_prod = _is_prod_function_item(fn, file_path)
        if is_prod:
            prod_count += 1

        entry = {
            "file": file_path,
            "name": name,
            "short_name": short_name,
            "enclosing_scope": enclosing_scope,
            "kind": kind,
            "start_line": start_line,
            "end_line": end_line,
            "changed_lines": changed_lines,
            "rpc_name": rpc_name,
            "snippet": snippet,
        }
        enriched.append((is_prod, len(changed_lines), -idx, entry))

    enriched.sort(key=lambda row: (row[0], row[1], row[2]), reverse=True)
    capped = [row[3] for row in enriched[:MAX_CHANGED_FUNCTIONS]]
    return capped, prod_count


def _normalize_candidate_item(
    item: Any,
    *,
    evidence_by_id: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    test_id = str(get_field(item, "test_id", "id", "name", "target", default="") or "")
    strength = _enum_str(get_field(item, "strength", default="weak"), "weak").lower()
    raw_score = get_field(item, "score", default=0.0)
    score = _safe_finite_float(raw_score, 0.0)
    relationships = _to_str_list(
        get_field(item, "relationships", "relations", default=[]),
        limit=MAX_RELATIONSHIPS,
        max_item_chars=MAX_RELATIONSHIP_CHARS,
    )
    raw_evidence = get_field(item, "evidence", "reason", "description", default="")
    if isinstance(raw_evidence, Sequence) and not isinstance(raw_evidence, (str, bytes)):
        ev_parts: list[str] = []
        for ev_item in raw_evidence:
            ev_key = str(ev_item)
            if evidence_by_id and ev_key in evidence_by_id:
                ev_parts.append(evidence_by_id[ev_key])
            elif ev_key:
                ev_parts.append(ev_key)
        evidence = "; ".join(ev_parts)
    else:
        evidence = str(raw_evidence or "")
    if len(evidence) > 400:
        evidence = evidence[:400]
    source_file = str(get_field(item, "source_file", "file", default="") or "")
    return {
        "test_id": test_id,
        "strength": strength,
        "score": round(score, 4),
        "relationships": relationships,
        "evidence": evidence,
        "_source_file": source_file,
    }


def _extract_candidate_tests(
    raw_candidates: Any,
    *,
    evidence_by_id: Mapping[str, str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    buckets: dict[str, list[dict[str, Any]]] = {
        "unit": [],
        "functional": [],
        "fuzz": [],
    }
    if not raw_candidates:
        return buckets

    if isinstance(raw_candidates, Mapping) or any(
        hasattr(raw_candidates, cat) for cat in ("unit", "functional", "fuzz")
    ):
        for cat in ("unit", "functional", "fuzz"):
            raw_list = get_field(raw_candidates, cat, default=[]) or []
            try:
                seq = list(raw_list)
            except TypeError:
                seq = []
            for item in seq:
                buckets[cat].append(_normalize_candidate_item(item, evidence_by_id=evidence_by_id))
    elif isinstance(raw_candidates, Sequence) and not isinstance(raw_candidates, (str, bytes)):
        for item in raw_candidates:
            cat = _enum_str(
                get_field(item, "category", "suite", "kind", "type", default="unit"),
                "unit",
            ).lower()
            if cat not in buckets:
                cat = "unit"
            buckets[cat].append(_normalize_candidate_item(item, evidence_by_id=evidence_by_id))

    result: dict[str, list[dict[str, Any]]] = {}
    for cat, items in buckets.items():
        deduped: dict[str, dict[str, Any]] = {}
        for item in items:
            tid = item["test_id"]
            if not tid:
                continue
            rank = (_STRENGTH_RANK.get(item["strength"], 3), -item["score"], tid)
            existing = deduped.get(tid)
            if existing is None:
                deduped[tid] = item
            else:
                existing_rank = (_STRENGTH_RANK.get(existing["strength"], 3), -existing["score"], tid)
                if rank < existing_rank:
                    deduped[tid] = item

        sorted_items = sorted(
            deduped.values(),
            key=lambda x: (_STRENGTH_RANK.get(x["strength"], 3), -x["score"], x["test_id"]),
        )

        # Enforce <= MAX_CANDIDATES_PER_FILE per source file, and <= MAX_CANDIDATES_PER_CATEGORY total.
        per_file_counts: dict[str, int] = {}
        final_list: list[dict[str, Any]] = []
        for item in sorted_items:
            src_file = item.pop("_source_file", "")
            if src_file:
                count = per_file_counts.get(src_file, 0)
                if count >= MAX_CANDIDATES_PER_FILE:
                    continue
                per_file_counts[src_file] = count + 1
            final_list.append(item)
            if len(final_list) >= MAX_CANDIDATES_PER_CATEGORY:
                break
        result[cat] = final_list

    return result


def _sanitize_unattributed_value(val: Any) -> Any:
    if isinstance(val, bool) or isinstance(val, int):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else 0.0
    if isinstance(val, str):
        return val[:MAX_SHORT_TEXT_CHARS]
    if isinstance(val, list):
        return [_sanitize_unattributed_value(v) for v in val[:200]]
    return None


def _extract_unattributed_changes(raw_unattributed: Any) -> list[Any]:
    if not raw_unattributed:
        return []
    try:
        seq = list(raw_unattributed)
    except TypeError:
        return []
    out: list[Any] = []
    for item in seq[:MAX_UNATTRIBUTED_CHANGES]:
        if isinstance(item, (str, int, float, bool)):
            out.append(_sanitize_unattributed_value(item))
        elif isinstance(item, Mapping):
            cleaned: dict[str, Any] = {}
            for k, v in item.items():
                if isinstance(v, (str, int, float, bool, list)):
                    cleaned[str(k)] = _sanitize_unattributed_value(v)
            out.append(cleaned)
        else:
            file_path = get_field(item, "file", "file_path", "path", default="")
            lines = _to_int_list(get_field(item, "lines", "changed_lines", default=[]))
            count = get_field(item, "count", "line_count", default=None)
            entry: dict[str, Any] = {}
            if file_path:
                entry["file"] = str(file_path)[:MAX_SHORT_TEXT_CHARS]
            if lines:
                entry["lines"] = lines
            if count is not None and not isinstance(count, bool):
                entry["count"] = _safe_int(count, 0)
            out.append(entry if entry else str(item)[:MAX_SHORT_TEXT_CHARS])
    return out


def extract_static_payload(ctx: Any) -> dict[str, Any]:
    """Convert a mutation_planner build_context result into a bounded JSON dict."""
    analysis_complete = bool(get_field(ctx, "analysis_complete", default=True))
    analysis_limitations = _to_str_list(
        get_field(ctx, "analysis_limitations", "limitations", default=[]),
        limit=25,
        max_item_chars=MAX_SHORT_TEXT_CHARS,
    )
    warnings = _to_str_list(
        get_field(ctx, "warnings", default=[]),
        limit=25,
        max_item_chars=MAX_SHORT_TEXT_CHARS,
    )

    raw_counts = get_field(ctx, "file_counts_by_class", default=None)
    file_counts_by_class: dict[str, int] = {}
    if isinstance(raw_counts, Mapping) and raw_counts:
        for k, v in raw_counts.items():
            if isinstance(v, bool):
                continue
            try:
                if isinstance(v, float) and not math.isfinite(v):
                    continue
                file_counts_by_class[_enum_str(k)] = int(v)
            except (TypeError, ValueError, OverflowError):
                continue
    else:
        raw_changed_files = get_field(ctx, "changed_files", default=[]) or []
        try:
            changed_files_seq = list(raw_changed_files)
        except TypeError:
            changed_files_seq = []
        for cf in changed_files_seq:
            cls_name = _enum_str(get_field(cf, "classification", "file_class", default="other"), "other")
            if cls_name:
                file_counts_by_class[cls_name] = file_counts_by_class.get(cls_name, 0) + 1

    raw_functions = get_field(ctx, "changed_functions", "functions", default=None)
    raw_prod_files = get_field(ctx, "production_files", default=None)
    nested_affected_classes: list[str] = []
    nested_string_literals: list[str] = []
    nested_unattributed: list[dict[str, Any]] = []

    if not raw_functions and raw_prod_files:
        collected_fns: list[dict[str, Any]] = []
        try:
            prod_files_seq = list(raw_prod_files)
        except TypeError:
            prod_files_seq = []
        for pf in prod_files_seq:
            pf_path = str(get_field(pf, "path", "file", "file_path", default="") or "")
            pf_class = _enum_str(get_field(pf, "classification", default="production_cpp"), "production_cpp")
            pf_fns = get_field(pf, "functions", default=[]) or []
            for fn in pf_fns:
                collected_fns.append(
                    {
                        "file": pf_path,
                        "file_class": pf_class,
                        "is_production": pf_class in {"production_cpp", "production_header"},
                        "name": get_field(fn, "name", "qualified_name", default=""),
                        "short_name": get_field(fn, "short_name", default=""),
                        "enclosing_scope": get_field(fn, "enclosing_scope", default=[]),
                        "kind": get_field(fn, "kind", default="function"),
                        "start_line": get_field(fn, "start_line", default=0),
                        "end_line": get_field(fn, "end_line", default=0),
                        "changed_lines": get_field(fn, "changed_lines", default=[]),
                        "rpc_name": get_field(fn, "rpc_name", default=""),
                        "snippet": get_field(fn, "snippet", default=""),
                    }
                )
            for cls_item in _to_str_list(
                get_field(pf, "affected_classes", default=[]),
                max_item_chars=MAX_SHORT_TEXT_CHARS,
            ):
                if cls_item not in nested_affected_classes:
                    nested_affected_classes.append(cls_item)
            for lit in _to_str_list(
                get_field(pf, "changed_string_literals", default=[]),
                max_item_chars=MAX_STRING_LITERAL_CHARS,
            ):
                if lit not in nested_string_literals:
                    nested_string_literals.append(lit)
            unattr_lines = _to_int_list(get_field(pf, "unattributed_changed_lines", default=[]))
            if unattr_lines:
                nested_unattributed.append({"file": pf_path, "lines": unattr_lines, "count": len(unattr_lines)})
        raw_functions = collected_fns

    changed_functions, computed_prod_count = _extract_changed_functions(raw_functions or [])

    explicit_prod_count = get_field(ctx, "changed_prod_functions_count", default=None)
    if explicit_prod_count is not None and not isinstance(explicit_prod_count, bool):
        try:
            changed_prod_functions_count = int(explicit_prod_count)
        except (TypeError, ValueError):
            changed_prod_functions_count = computed_prod_count
    else:
        changed_prod_functions_count = computed_prod_count

    explicit_has_prod = get_field(ctx, "has_prod_cpp_changes", default=None)
    if isinstance(explicit_has_prod, bool):
        has_prod_cpp_changes = explicit_has_prod
    else:
        has_prod_cpp_changes = (
            changed_prod_functions_count > 0
            or file_counts_by_class.get("production_cpp", 0) > 0
            or file_counts_by_class.get("production_header", 0) > 0
        )

    raw_affected = get_field(ctx, "affected_classes", default=None)
    if raw_affected is not None:
        affected_classes = _to_str_list(raw_affected, limit=50, max_item_chars=MAX_SHORT_TEXT_CHARS)
    elif nested_affected_classes:
        affected_classes = nested_affected_classes[:50]
    else:
        seen_classes: list[str] = []
        for fn in changed_functions:
            scope = fn.get("enclosing_scope", "")
            if scope and scope not in seen_classes:
                seen_classes.append(scope[:MAX_SHORT_TEXT_CHARS])
        affected_classes = seen_classes[:50]

    raw_literals = get_field(ctx, "changed_string_literals", "string_literals", default=None)
    changed_string_literals = (
        _to_str_list(raw_literals, limit=MAX_STRING_LITERALS, max_item_chars=MAX_STRING_LITERAL_CHARS)
        if raw_literals is not None
        else [s[:MAX_STRING_LITERAL_CHARS] for s in nested_string_literals[:MAX_STRING_LITERALS]]
    )

    evidence_by_id: dict[str, str] = {}
    for ev in get_field(ctx, "evidence", default=[]) or []:
        ev_id = str(get_field(ev, "id", default="") or "")
        ev_desc = str(get_field(ev, "description", default="") or "")
        if ev_id and ev_desc:
            evidence_by_id[ev_id] = ev_desc

    candidate_tests = _extract_candidate_tests(
        get_field(ctx, "candidate_tests", "candidates", default={}),
        evidence_by_id=evidence_by_id,
    )
    raw_unattributed = get_field(ctx, "unattributed_changes", default=None)
    unattributed_changes = _extract_unattributed_changes(
        raw_unattributed if raw_unattributed is not None else nested_unattributed
    )

    return {
        "analysis_complete": analysis_complete,
        "analysis_limitations": analysis_limitations,
        "warnings": warnings,
        "file_counts_by_class": file_counts_by_class,
        "has_prod_cpp_changes": has_prod_cpp_changes,
        "changed_prod_functions_count": changed_prod_functions_count,
        "changed_functions": changed_functions,
        "affected_classes": affected_classes,
        "changed_string_literals": changed_string_literals,
        "candidate_tests": candidate_tests,
        "unattributed_changes": unattributed_changes,
    }


class StaticAnalyzer:
    """In-process wrapper for bcore-mutation-plan AST and test-mapping analysis."""

    def __init__(
        self,
        *,
        build_context_fn: Callable[..., Any] | None = None,
        planner_config_cls: Any = None,
    ) -> None:
        self._build_context_fn = build_context_fn
        self._planner_config_cls = planner_config_cls

    def analyze(
        self,
        repo_path: Path | str,
        base_sha: str,
        head_sha: str,
        *,
        pr_meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run static AST analysis on repo_path between base_sha and head_sha."""
        if self._build_context_fn is not None:
            build_context = self._build_context_fn
            planner_config_cls = self._planner_config_cls
            context_limits_cls = None
            pr_metadata_cls = None
        else:
            (
                build_context,
                resolved_cfg_cls,
                context_limits_cls,
                pr_metadata_cls,
            ) = _resolve_planner_callables()
            planner_config_cls = self._planner_config_cls or resolved_cfg_cls

        planner_cfg = _build_planner_config(planner_config_cls, context_limits_cls)
        meta = _build_pr_metadata(pr_metadata_cls, pr_meta)
        ctx = build_context(Path(repo_path), base_sha, head_sha, meta, planner_cfg)
        payload = extract_static_payload(ctx)
        if payload.get("has_prod_cpp_changes"):
            payload["in_tree_callers"] = extract_in_tree_callers(
                Path(repo_path),
                head_sha,
                payload.get("changed_functions", []),
            )
        else:
            payload["in_tree_callers"] = []
        guard_info = analyze_uncompiled_guards_and_cmake_blast_radius(
            Path(repo_path),
            base_sha,
            head_sha,
        )
        payload["uncompiled_guards"] = guard_info["uncompiled_guards"]
        payload["cmake_blast_radius"] = guard_info["cmake_blast_radius"]
        return payload


def _strip_trailing_signature_suffix(raw_name: str) -> str:
    """Strip trailing function qualifiers, parameter parens, and template arguments."""
    base = _TRAILING_QUALIFIERS_RE.sub("", raw_name.strip()).strip()
    if base.endswith(")"):
        depth = 0
        for idx in range(len(base) - 1, -1, -1):
            ch = base[idx]
            if ch == ")":
                depth += 1
            elif ch == "(":
                depth -= 1
                if depth == 0:
                    base = base[:idx].strip()
                    break
    if base.endswith(">") and "operator" not in base:
        depth = 0
        for idx in range(len(base) - 1, -1, -1):
            ch = base[idx]
            if ch == ">":
                depth += 1
            elif ch == "<":
                depth -= 1
                if depth == 0:
                    base = base[:idx].strip()
                    break
    return base


def _derive_caller_names(fn: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return (short_name, qualified_name, enclosing_scope) from a changed_functions entry."""
    raw_name = str(fn.get("name") or fn.get("short_name") or "").strip()
    enclosing_scope = str(fn.get("enclosing_scope") or "").strip()
    if not raw_name:
        return "", "", enclosing_scope
    base_name = _strip_trailing_signature_suffix(raw_name)
    short_name = base_name.split("::")[-1].strip()
    if not short_name:
        return "", "", enclosing_scope
    if "::" in base_name:
        qualified_name = base_name
    elif enclosing_scope:
        qualified_name = f"{enclosing_scope}::{short_name}"
    else:
        qualified_name = short_name
    return short_name, qualified_name, enclosing_scope


def _is_eligible_caller_symbol(short_name: str, base_name: str, enclosing_scope: str) -> bool:
    if not short_name or len(short_name) < 4:
        return False
    if short_name.startswith(("~", "operator")):
        return False
    if not _IDENT_RE.fullmatch(short_name):
        return False
    scope_leaf = enclosing_scope.split("::")[-1].strip() if enclosing_scope else ""
    if scope_leaf and short_name == scope_leaf:
        return False
    base_parts = base_name.split("::")
    if len(base_parts) >= 2 and base_parts[-2].strip() == short_name:
        return False
    if short_name.lower() in _GENERIC_CALLER_STOPLIST:
        return False
    return True


def _parse_git_grep_line(line: str, head_sha: str) -> tuple[str, int, str] | None:
    if not line:
        return None
    rest = line.rstrip("\r\n")
    if head_sha and rest.startswith(f"{head_sha}:"):
        rest = rest[len(head_sha) + 1 :]
    parts = rest.split(":", 2)
    if len(parts) < 3:
        return None
    file_part, line_str, text = parts
    if not line_str.isdigit():
        sub_parts = text.split(":", 1)
        if len(sub_parts) == 2 and sub_parts[0].isdigit():
            file_part = line_str
            line_str = sub_parts[0]
            text = sub_parts[1]
        else:
            return None
    try:
        line_no = int(line_str)
    except ValueError:
        return None
    if line_no <= 0:
        return None
    norm_file = file_part.replace("\\", "/").lstrip("./")
    if not norm_file:
        return None
    return norm_file, line_no, text


def _subsystem_key(file_path: str) -> str:
    norm = file_path.replace("\\", "/").lstrip("./")
    parts = [p for p in norm.split("/") if p]
    if len(parts) >= 3 and parts[0] == "src":
        return f"src/{parts[1]}/"
    if len(parts) >= 2:
        return f"{parts[0]}/"
    return "src/"


def extract_in_tree_callers(
    repo_path: Path,
    head_sha: str,
    changed_functions: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Bounded lexical caller lookup via `git grep -n -w -F` for changed production C++ symbols."""
    if not repo_path:
        return []
    repo_dir = Path(repo_path)
    if not repo_dir.is_dir() or not (repo_dir / ".git").exists():
        return []
    sha = str(head_sha or "").strip()
    if not sha or sha.startswith("-") or any(ch.isspace() for ch in sha):
        return []
    if not changed_functions:
        return []

    def_spans: dict[str, list[tuple[str, int, int]]] = {}
    candidates: list[tuple[str, str]] = []
    seen_symbols: set[str] = set()

    for fn in changed_functions:
        if not isinstance(fn, Mapping):
            continue
        file_path = str(fn.get("file") or "").replace("\\", "/").lstrip("./")
        short_name, qualified_name, enclosing_scope = _derive_caller_names(fn)
        if not short_name:
            continue

        start_line = _safe_int(fn.get("start_line"), 0)
        end_line = _safe_int(fn.get("end_line"), 0)
        if file_path and start_line > 0:
            eff_end = end_line if end_line >= start_line else start_line
            def_spans.setdefault(short_name, []).append((file_path, start_line, eff_end))

        if not is_production_cpp_path(file_path):
            continue
        base_name = _strip_trailing_signature_suffix(
            str(fn.get("name") or fn.get("short_name") or "").strip()
        )
        if not _is_eligible_caller_symbol(short_name, base_name, enclosing_scope):
            continue
        if short_name in seen_symbols:
            continue
        seen_symbols.add(short_name)
        if len(candidates) < MAX_CALLER_SYMBOLS:
            candidates.append((short_name, qualified_name))

    if not candidates:
        return []

    results: list[dict[str, Any]] = []
    for short_name, qualified_name in candidates:
        try:
            proc = run_git(
                ["grep", "-n", "-w", "-F", "--", short_name, sha, "--", "src/"],
                cwd=repo_dir,
                timeout_s=5.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired, GitSyncError) as exc:
            logger.debug("extract_in_tree_callers git grep failed for %s: %s", short_name, exc)
            continue

        if proc.returncode not in (0, 1):
            logger.debug(
                "extract_in_tree_callers git grep returned %s for %s",
                proc.returncode,
                short_name,
            )
            continue

        spans = def_spans.get(short_name, [])
        prod_hits: list[dict[str, Any]] = []
        test_hits: list[dict[str, Any]] = []
        subsystem_counts: dict[str, int] = {}

        if proc.returncode == 0 and proc.stdout:
            for raw_line in proc.stdout.splitlines():
                parsed = _parse_git_grep_line(raw_line, sha)
                if parsed is None:
                    continue
                match_file, line_no, raw_text = parsed
                if any(
                    match_file == def_file and def_start <= line_no <= def_end
                    for def_file, def_start, def_end in spans
                ):
                    continue
                is_test = not is_production_cpp_path(match_file)
                snippet = " ".join(raw_text.split())
                if len(snippet) > MAX_CALLER_LINE_CHARS:
                    snippet = snippet[:MAX_CALLER_LINE_CHARS]
                site = {
                    "file": match_file,
                    "line": line_no,
                    "is_test": is_test,
                    "text": snippet,
                }
                if is_test:
                    test_hits.append(site)
                else:
                    prod_hits.append(site)
                sub_key = _subsystem_key(match_file)
                subsystem_counts[sub_key] = subsystem_counts.get(sub_key, 0) + 1

        total_hits = len(prod_hits) + len(test_hits)
        if total_hits > MAX_INLINE_CALLER_SITES:
            top_subsystems = dict(
                sorted(subsystem_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
            )
            results.append(
                {
                    "symbol": short_name,
                    "qualified_name": qualified_name,
                    "total_hits": total_hits,
                    "prod_hits": len(prod_hits),
                    "test_hits": len(test_hits),
                    "high_fanout": True,
                    "sites": [],
                    "subsystem_counts": top_subsystems,
                }
            )
        else:
            results.append(
                {
                    "symbol": short_name,
                    "qualified_name": qualified_name,
                    "total_hits": total_hits,
                    "prod_hits": len(prod_hits),
                    "test_hits": len(test_hits),
                    "high_fanout": False,
                    "sites": prod_hits + test_hits,
                    "subsystem_counts": {},
                }
            )

    return results


# ---------------------------------------------------------------------------
# Mode A: Changed-file uncompiled #ifdef guard walker
# Mode B: CMake warning-flag & build-config blast-radius scanner
# ---------------------------------------------------------------------------

MAX_IFDEF_SCAN_FILES = 30
MAX_UNCOMPILED_GUARDS = 15
MAX_BLAST_RADIUS_HEURISTIC_LEADS = 10
MAX_BLAST_RADIUS_HEURISTIC_FILES = 60
MAX_IFDEF_FILE_BYTES = 2 * 1024 * 1024

_VENDORED_SUBTREES: tuple[str, ...] = (
    "src/secp256k1/",
    "src/leveldb/",
    "src/crc32c/",
    "src/minisketch/",
    "src/univalue/",
    "src/ipc/libmultiprocess/",
)

# Primary Linux/Clang ASan+UBSan worker build macro truth table.
_PRIMARY_DEFINED_MACROS: frozenset[str] = frozenset(
    {
        "ENABLE_WALLET",
        "ENABLE_ZMQ",
        "USE_DBUS",
        "USE_QRCODE",
        "ENABLE_EXTERNAL_SIGNER",
        "ENABLE_EMBEDDED_ASMAP",
        "ARENA_DEBUG",
        "DEBUG_LOCKORDER",
        "DEBUG_LOCKCONTENTION",
        "RPC_DOC_CHECK",
        "ABORT_ON_FAILED_ASSUME",
        "__linux__",
        "__clang__",
        "__GNUC__",
        "HAVE_IFADDRS",
        "HAVE_SOCKADDR_UN",
        "HAVE_GETRANDOM",
        "PROVIDE_FUZZ_MAIN_FUNCTION",
    }
)

_PRIMARY_UNDEFINED_MACROS: frozenset[str] = frozenset(
    {
        "WIN32",
        "_WIN32",
        "WIN64",
        "_WIN64",
        "_MSC_VER",
        "Q_OS_WIN",
        "__MINGW32__",
        "__MINGW64__",
        "__APPLE__",
        "Q_OS_MACOS",
        "MAC_OSX",
        "__FreeBSD__",
        "__OpenBSD__",
        "__NetBSD__",
        "__DragonFly__",
        "__illumos__",
        "__AFL_LOOP",
        "__AFL_FUZZ_INIT",
        "__AFL_COMPILER",
        "HF_ITER",
        "ENABLE_TRACING",
        "FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
        "__arm__",
        "__i386__",
        "ENABLE_ARM_SHANI",
        "DISABLE_OPTIMIZED_SHA256",
        "NDEBUG",
        "PRINT_SIGHASH_JSON",
        "UPDATE_JSON_TESTS",
    }
)

_IGNORED_GUARD_TOKENS: frozenset[str] = frozenset(
    {
        "__cplusplus",
        "RC_INVOKED",
    }
)
_INCLUDE_GUARD_NAME_RE = re.compile(r"^(?:BITCOIN_[A-Z0-9_]+_H|H_[A-Z0-9_]+|[A-Z0-9_]+_H(?:PP)?)$")
_RAW_STRING_START_RE = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s]{0,16})\(')
_PP_DIRECTIVE_RE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elifdef|elifndef|elif|else|endif)\b(.*)$")
_PP_TOKEN_RE = re.compile(
    r"defined\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"
    r"|defined\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"|(&&|\|\||==|!=|<=|>=|[!()<>])"
    r"|([A-Za-z_][A-Za-z0-9_]*)"
    r"|((?:0[xX][0-9A-Fa-f']+|0[bB][01']+|\d[\d']*)[uUlL]*)"
)
_DIFF_HUNK_HDR_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")
_SAFE_COMPILER_FLAG_RE = re.compile(
    r"^(?:-W(?!(?:l|a|p)$)[A-Za-z0-9_+=-]+|/W[0-4]|-std=[A-Za-z0-9_+]+)$"
)
_CMAKE_TRIGGER_TOKENS: tuple[str, ...] = (
    "CMAKE_COMPILE_WARNING_AS_ERROR",
    "APPEND_CPPFLAGS",
    "target_compile_definitions",
    "add_compile_options",
)
_CMAKEDEFINE_RE = re.compile(r"^\s*#\s*cmakedefine(?:01)?\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_EXTRA_SEMI_FLAGS: frozenset[str] = frozenset(
    {
        "-Wextra-semi",
        "-Wextra-semi-stmt",
        "-Werror=extra-semi",
        "-Werror=extra-semi-stmt",
    }
)
_TRAILING_SEMI_MACRO_RE = re.compile(r"^([A-Z_][A-Z0-9_]{3,})\s*\([^;]*\)\s*;\s*$")
_TRAILING_SEMI_SPECIAL_PREFIXES: tuple[str, ...] = (
    "__AFL_",
    "TRACEPOINT_SEMAPHORE",
    "Q_IMPORT_",
    "Q_DECLARE_",
    "BOOST_",
    "DECLARE_",
    "DEFINE_",
    "REGISTER_",
)
_TRAILING_SEMI_EXCLUDED_MACROS: frozenset[str] = frozenset(
    {
        "ASSERT",
        "ASSUME",
        "CHECK",
        "CHECK_NONFATAL",
        "LOCK",
        "LOCK2",
        "WAIT_LOCK",
        "TRY_LOCK",
        "WITH_LOCK",
        "REVERSE_LOCK",
        "EXCLUSIVE_LOCKS_REQUIRED",
        "LOCKS_EXCLUDED",
    }
)

_BLAST_RADIUS_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("fuzz_alt", r"__AFL_LOOP|__AFL_FUZZ_INIT|__AFL_COMPILER|HF_ITER"),
    ("usdt_tracing", r"ENABLE_TRACING"),
    ("windows", r"WIN32|_WIN32|_MSC_VER|Q_OS_WIN|__MINGW32__"),
    ("macos", r"__APPLE__|Q_OS_MACOS|MAC_OSX"),
    ("bsd", r"__FreeBSD__|__OpenBSD__|__NetBSD__|__DragonFly__|__illumos__"),
    ("optional_features", r"ENABLE_WALLET|ENABLE_ZMQ|USE_DBUS|USE_QRCODE"),
)


def _normalize_repo_path(path_str: str) -> str:
    norm = (path_str or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_vendored_path(rel_path: str) -> bool:
    norm = _normalize_repo_path(rel_path).lower()
    return any(norm.startswith(pref) for pref in _VENDORED_SUBTREES)


def _is_cmake_build_file(rel_path: str) -> bool:
    norm = _normalize_repo_path(rel_path).lower()
    if not norm:
        return False
    return norm == "cmakelists.txt" or norm.endswith("/cmakelists.txt") or norm.startswith("cmake/")


def _sanitize_single_line(text: str, *, limit: int = 120) -> str:
    cleaned = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", text or "")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 3] + "..."
    return cleaned


def _splice_and_strip_cpp_comments(source: str) -> list[tuple[int, int, str, str]]:
    """Return logical lines as (start_line, end_line, raw_spliced, comment_stripped)."""
    normalized = (source or "").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.split("\n")

    # ISO C++ Phase 2: join trailing backslash continuations.
    spliced: list[tuple[int, int, str]] = []
    idx = 0
    n_lines = len(raw_lines)
    while idx < n_lines:
        start_ln = idx + 1
        buf = raw_lines[idx]
        end_ln = start_ln
        while buf.endswith("\\") and idx + 1 < n_lines:
            idx += 1
            end_ln = idx + 1
            buf = buf[:-1] + raw_lines[idx]
        spliced.append((start_ln, end_ln, buf))
        idx += 1

    # ISO C++ Phase 3: strip /* ... */ and // comments outside string/char/raw-string literals,
    # handling C++14 numeric digit separators (e.g. 100'000) and multiline R"delim(...)delim".
    out: list[tuple[int, int, str, str]] = []
    in_block = False
    raw_delim: str | None = None
    for start_ln, end_ln, line in spliced:
        chars: list[str] = []
        i = 0
        ln_len = len(line)
        in_str: str | None = None
        in_num = False
        while i < ln_len:
            if raw_delim is not None:
                end_seq = f"){raw_delim}\""
                pos = line.find(end_seq, i)
                if pos == -1:
                    break
                chars.append('"')
                raw_delim = None
                i = pos + len(end_seq)
                continue
            ch = line[i]
            nxt = line[i + 1] if i + 1 < ln_len else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    chars.append(" ")
                    i += 2
                else:
                    i += 1
                continue
            if in_str is not None:
                chars.append(ch)
                if ch == "\\" and i + 1 < ln_len:
                    chars.append(nxt)
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                in_num = False
                chars.append(" ")
                i += 2
                continue
            if not in_num and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                rm = _RAW_STRING_START_RE.match(line, i)
                if rm is not None:
                    raw_delim = rm.group(1)
                    chars.append('"')
                    i = rm.end()
                    continue
            if ch == "'" and in_num:
                chars.append(ch)
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                in_num = False
                chars.append(ch)
                i += 1
                continue
            if not in_num:
                if ch.isdigit() and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                    in_num = True
            else:
                if not (ch.isalnum() or ch in ("_", ".")):
                    in_num = False
            chars.append(ch)
            i += 1
        out.append((start_ln, end_ln, line, "".join(chars)))
    return out


def _kleene_not(val: bool | None) -> bool | None:
    if val is None:
        return None
    return not val


def _kleene_and(lhs: bool | None, rhs: bool | None) -> bool | None:
    if lhs is False or rhs is False:
        return False
    if lhs is True and rhs is True:
        return True
    return None


def _kleene_or(lhs: bool | None, rhs: bool | None) -> bool | None:
    if lhs is True or rhs is True:
        return True
    if lhs is False and rhs is False:
        return False
    return None


def _lookup_macro_truth(name: str) -> bool | None:
    if name in _PRIMARY_DEFINED_MACROS:
        return True
    if name in _PRIMARY_UNDEFINED_MACROS:
        return False
    return None


def _is_ignored_guard(
    directive: str,
    expr: str,
    *,
    rel_path: str,
    line_no: int,
) -> bool:
    expr_s = expr.strip()
    if not expr_s:
        return True
    if "__has_" in expr_s:
        return True
    idents = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", expr_s)
    non_kw = [tok for tok in idents if tok != "defined"]
    if not non_kw:
        return False
    if all(tok in _IGNORED_GUARD_TOKENS for tok in non_kw):
        return True
    if (
        directive == "ifndef"
        and line_no <= 15
        and rel_path.lower().endswith((".h", ".hpp", ".hh"))
        and len(non_kw) == 1
        and _INCLUDE_GUARD_NAME_RE.fullmatch(non_kw[0]) is not None
    ):
        return True
    return False


def _eval_pp_condition(directive: str, expr: str) -> bool | None:
    """Evaluate a C/C++ preprocessor condition under the primary Linux/Clang build truth table.

    Returns True (compiled), False (uncompiled/dead), or None (unknown).
    """
    cleaned = expr.strip()
    if not cleaned:
        return None
    if directive in ("ifdef", "elifdef"):
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", cleaned)
        return _lookup_macro_truth(m.group(1)) if m else None
    if directive in ("ifndef", "elifndef"):
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", cleaned)
        return _kleene_not(_lookup_macro_truth(m.group(1))) if m else None

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(cleaned):
        if cleaned[pos].isspace():
            pos += 1
            continue
        m = _PP_TOKEN_RE.match(cleaned, pos)
        if not m:
            return None
        pos = m.end()
        if m.group(1):
            tokens.append(("DEFINED", m.group(1)))
        elif m.group(2):
            tokens.append(("DEFINED", m.group(2)))
        elif m.group(3):
            tokens.append(("OP", m.group(3)))
        elif m.group(4):
            tokens.append(("IDENT", m.group(4)))
        elif m.group(5):
            tokens.append(("NUM", m.group(5)))

    if not tokens:
        return None

    cursor = 0

    def _peek() -> tuple[str, str] | None:
        return tokens[cursor] if cursor < len(tokens) else None

    def _parse_or() -> bool | None:
        nonlocal cursor
        val = _parse_and()
        while (tok := _peek()) is not None and tok == ("OP", "||"):
            cursor += 1
            rhs = _parse_and()
            val = _kleene_or(val, rhs)
        return val

    def _parse_and() -> bool | None:
        nonlocal cursor
        val = _parse_unary()
        while (tok := _peek()) is not None and tok == ("OP", "&&"):
            cursor += 1
            rhs = _parse_unary()
            val = _kleene_and(val, rhs)
        return val

    def _parse_unary() -> bool | None:
        nonlocal cursor
        tok = _peek()
        if tok == ("OP", "!"):
            cursor += 1
            return _kleene_not(_parse_unary())
        return _parse_cmp()

    def _parse_cmp() -> bool | None:
        nonlocal cursor
        lhs_val, lhs_is_num = _parse_atom()
        tok = _peek()
        if tok is not None and tok[0] == "OP" and tok[1] in ("==", "!=", "<", ">", "<=", ">="):
            cursor += 1
            _rhs_val, _rhs_is_num = _parse_atom()
            # Conservatively treat numeric/version comparisons (e.g. __GNUC__ >= 10) as unknown
            return None
        _ = lhs_is_num
        return lhs_val

    def _parse_atom() -> tuple[bool | None, bool]:
        nonlocal cursor
        tok = _peek()
        if tok is None:
            return None, False
        if tok == ("OP", "("):
            cursor += 1
            inner = _parse_or()
            if _peek() == ("OP", ")"):
                cursor += 1
            return inner, False
        if tok[0] == "DEFINED":
            cursor += 1
            return _lookup_macro_truth(tok[1]), False
        if tok[0] == "IDENT":
            cursor += 1
            return _lookup_macro_truth(tok[1]), False
        if tok[0] == "NUM":
            cursor += 1
            num_s = tok[1].replace("'", "").rstrip("uUlL")
            try:
                return (int(num_s, 0) != 0), True
            except ValueError:
                return None, True
        cursor += 1
        return None, False

    res = _parse_or()
    if cursor != len(tokens):
        return None
    return res


def scan_cpp_uncompiled_guards(
    source: str,
    rel_path: str,
    changed_lines: set[int] | None = None,
    *,
    deleted_after_lines: set[int] | None = None,
) -> tuple[list[dict[str, Any]], list[tuple[int, str, str]]]:
    """Walk preprocessor stack in a C/C++ file.

    Returns:
      - dead_blocks: list of uncompiled branch dicts (relation = diff_inside | adjacent_in_file)
      - dead_source_lines: list of (line_no, guard_cond, clean_line) for lines inside dead branches
    """
    logical = _splice_and_strip_cpp_comments(source)
    # Stack frames: [branch_start, cond_label, branch_state, had_active, all_prior_dead, ignored]
    stack: list[list[Any]] = []
    dead_blocks: list[dict[str, Any]] = []
    dead_source_lines: list[tuple[int, str, str]] = []
    chg = changed_lines or set()
    del_after = deleted_after_lines or set()

    def _enclosing_dead_cond(depth_limit: int | None = None) -> str | None:
        frames = stack if depth_limit is None else stack[:depth_limit]
        for frame in frames:
            if frame[2] == "dead" and not frame[5]:
                return str(frame[1])
        return None

    def _close_frame_branch(frame: list[Any], end_line: int, outer_dead: bool) -> None:
        if outer_dead or frame[5] or frame[2] != "dead":
            return
        start_ln = int(frame[0])
        if end_line < start_ln:
            end_line = start_ln
        overlap = sorted(ln for ln in chg if start_ln <= ln <= end_line)
        del_overlap = sorted(ln for ln in del_after if start_ln <= ln < end_line)
        reported = sorted(set(overlap) | set(del_overlap))
        dead_blocks.append(
            {
                "file": rel_path,
                "start_line": start_ln,
                "end_line": end_line,
                "condition": _sanitize_single_line(str(frame[1]), limit=120),
                "relation": "diff_inside" if reported else "adjacent_in_file",
                "changed_lines": reported[:10],
            }
        )

    last_line = 0
    for start_ln, end_ln, _raw_line, clean_line in logical:
        last_line = max(last_line, end_ln)
        m = _PP_DIRECTIVE_RE.match(clean_line)
        if m:
            directive = m.group(1)
            expr = m.group(2).strip()
            if directive in ("if", "ifdef", "ifndef"):
                ignored = _is_ignored_guard(directive, expr, rel_path=rel_path, line_no=start_ln)
                val = None if ignored else _eval_pp_condition(directive, expr)
                state = "active" if val is True else ("dead" if val is False else "unknown")
                cond_label = f"#{directive} {expr}".strip()
                stack.append(
                    [
                        start_ln,
                        cond_label,
                        state,
                        val is True,
                        val is False,
                        ignored,
                    ]
                )
            elif directive in ("elif", "elifdef", "elifndef"):
                if stack:
                    outer_dead = _enclosing_dead_cond(len(stack) - 1) is not None
                    frame = stack[-1]
                    _close_frame_branch(frame, max(frame[0], start_ln - 1), outer_dead)
                    branch_ignored = _is_ignored_guard(
                        directive, expr, rel_path=rel_path, line_no=start_ln
                    )
                    if frame[3]:
                        state = "dead"
                        val = False
                    else:
                        val = None if branch_ignored else _eval_pp_condition(directive, expr)
                        state = "active" if val is True else ("dead" if val is False else "unknown")
                    frame[0] = start_ln
                    frame[1] = f"#{directive} {expr}".strip()
                    frame[2] = state
                    frame[3] = bool(frame[3]) or (val is True)
                    frame[4] = bool(frame[4]) and (val is False)
                    frame[5] = branch_ignored
            elif directive == "else":
                if stack:
                    outer_dead = _enclosing_dead_cond(len(stack) - 1) is not None
                    frame = stack[-1]
                    _close_frame_branch(frame, max(frame[0], start_ln - 1), outer_dead)
                    prior_cond = str(frame[1])
                    if frame[3]:
                        state = "dead"
                    elif frame[4]:
                        state = "active"
                    else:
                        state = "unknown"
                    frame[0] = start_ln
                    frame[1] = f"#else (of {prior_cond})"
                    frame[2] = state
                    frame[5] = False
            elif directive == "endif":
                if stack:
                    outer_dead = _enclosing_dead_cond(len(stack) - 1) is not None
                    frame = stack.pop()
                    _close_frame_branch(frame, end_ln, outer_dead)
            continue

        dead_cond = _enclosing_dead_cond()
        if dead_cond is not None and clean_line.strip():
            dead_source_lines.append((start_ln, dead_cond, clean_line))

    while stack:
        outer_dead = _enclosing_dead_cond(len(stack) - 1) is not None
        frame = stack.pop()
        _close_frame_branch(frame, last_line, outer_dead)

    return dead_blocks, dead_source_lines


def _strip_cmake_comment(line: str) -> str:
    """Strip unquoted CMake # comments from a single diff line."""
    in_quote = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and in_quote and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if ch == "#" and not in_quote:
            return line[:i]
        i += 1
    return line


def _extract_diff_changed_lines_map(
    repo_dir: Path,
    base_sha: str,
    head_sha: str,
    files: Sequence[str],
) -> tuple[dict[str, set[int]], dict[str, set[int]]]:
    if not files:
        return {}, {}
    try:
        proc = run_git(
            ["-c", "core.quotePath=false", "diff", "-U0", f"{base_sha}..{head_sha}", "--", *files],
            cwd=repo_dir,
            timeout_s=30.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, GitSyncError):
        return {}, {}
    if proc.returncode != 0 or not proc.stdout:
        return {}, {}
    changed: dict[str, set[int]] = {}
    deleted_after: dict[str, set[int]] = {}
    current_file: str | None = None
    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            current_file = _normalize_repo_path(target)
            continue
        if current_file is None:
            continue
        m = _DIFF_HUNK_HDR_RE.match(raw_line)
        if not m:
            continue
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        if count <= 0:
            if start > 0:
                deleted_after.setdefault(current_file, set()).add(start)
            continue
        changed.setdefault(current_file, set()).update(range(start, start + count))
    return changed, deleted_after


def _git_show_text(repo_dir: Path, sha: str, rel_path: str) -> str | None:
    try:
        proc = run_git(
            ["show", f"{sha}:{rel_path}"],
            cwd=repo_dir,
            timeout_s=10.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, GitSyncError):
        return None
    if proc.returncode != 0 or proc.stdout is None:
        return None
    if len(proc.stdout.encode("utf-8", errors="replace")) > MAX_IFDEF_FILE_BYTES:
        return None
    return proc.stdout


def _scan_cmake_blast_radius(
    repo_dir: Path,
    base_sha: str,
    head_sha: str,
    cmake_files: Sequence[str],
) -> dict[str, Any]:
    if not cmake_files:
        return {}
    try:
        proc = run_git(
            ["-c", "core.quotePath=false", "diff", "-U0", f"{base_sha}..{head_sha}", "--", *cmake_files],
            cwd=repo_dir,
            timeout_s=30.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, GitSyncError):
        return {}
    if proc.returncode != 0 or not proc.stdout:
        return {}

    added_flags: list[str] = []
    seen_flags: set[str] = set()
    config_triggers: list[str] = []
    seen_triggers: set[str] = set()
    cmakedefine_changes: list[str] = []
    seen_cmakedefines: set[str] = set()

    current_file = ""
    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target.startswith("b/"):
                target = target[2:]
            current_file = "" if target == "/dev/null" else _normalize_repo_path(target)
            continue
        if not current_file:
            continue

        if current_file.lower().endswith(".h.in"):
            if (raw_line.startswith("+") and not raw_line.startswith("+++")) or (
                raw_line.startswith("-") and not raw_line.startswith("---")
            ):
                cm = _CMAKEDEFINE_RE.match(raw_line[1:])
                if cm:
                    macro = cm.group(1)
                    if macro not in seen_cmakedefines:
                        seen_cmakedefines.add(macro)
                        cmakedefine_changes.append(macro)
            continue

        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue
        added_line = raw_line[1:]

        # Strip CMake # comments BEFORE parsing flags/triggers to prevent comment/injection noise.
        code_part = _strip_cmake_comment(added_line)
        if not code_part.strip():
            continue

        for trig in _CMAKE_TRIGGER_TOKENS:
            if trig in code_part and trig not in seen_triggers:
                seen_triggers.add(trig)
                config_triggers.append(trig)

        for tok in re.split(r'[\s"\'();,]+', code_part):
            if not tok:
                continue
            if _SAFE_COMPILER_FLAG_RE.fullmatch(tok) and tok not in seen_flags:
                seen_flags.add(tok)
                added_flags.append(tok)

    if not added_flags and not config_triggers and not cmakedefine_changes:
        return {}

    categories_summary: list[dict[str, Any]] = []
    files_by_category: dict[str, list[str]] = {}

    for cat_name, macro_alt in _BLAST_RADIUS_CATEGORIES:
        pattern = (
            rf"^[[:space:]]*#[[:space:]]*(if|ifdef|ifndef|elif|elifdef|elifndef)"
            rf"([^A-Za-z0-9_].*)?([^A-Za-z0-9_])({macro_alt})([^A-Za-z0-9_]|$)"
        )
        try:
            gproc = run_git(
                ["grep", "-n", "-E", pattern, head_sha, "--", "src/"],
                cwd=repo_dir,
                timeout_s=10.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired, GitSyncError):
            continue
        if gproc.returncode != 0 or not gproc.stdout:
            continue
        cat_files: list[str] = []
        seen_cat_files: set[str] = set()
        for gline in gproc.stdout.splitlines():
            parsed = _parse_git_grep_line(gline, head_sha)
            if parsed is None:
                continue
            mfile, _ln, _txt = parsed
            if _is_vendored_path(mfile):
                continue
            if mfile not in seen_cat_files:
                seen_cat_files.add(mfile)
                cat_files.append(mfile)
        if cat_files:
            files_by_category[cat_name] = cat_files
            categories_summary.append(
                {
                    "category": cat_name,
                    "file_count": len(cat_files),
                    "sample_files": cat_files[:3],
                }
            )

    heuristic_leads: list[dict[str, Any]] = []
    extra_semi_hit = next((f for f in added_flags if f in _EXTRA_SEMI_FLAGS), "")
    if extra_semi_hit:
        scan_queue: list[str] = []
        seen_scan: set[str] = set()
        for priority_cat in ("fuzz_alt", "usdt_tracing", "windows", "macos", "bsd", "optional_features"):
            for fpath in files_by_category.get(priority_cat, ()):
                if fpath not in seen_scan:
                    seen_scan.add(fpath)
                    scan_queue.append(fpath)
                if len(scan_queue) >= MAX_BLAST_RADIUS_HEURISTIC_FILES:
                    break
            if len(scan_queue) >= MAX_BLAST_RADIUS_HEURISTIC_FILES:
                break

        for rel_file in scan_queue:
            if len(heuristic_leads) >= MAX_BLAST_RADIUS_HEURISTIC_LEADS:
                break
            src_text = _git_show_text(repo_dir, head_sha, rel_file)
            if not src_text:
                continue
            _blocks, dead_lines = scan_cpp_uncompiled_guards(src_text, rel_file)
            for ln_no, guard_cond, raw_ln in dead_lines:
                stripped = raw_ln.strip()
                mm = _TRAILING_SEMI_MACRO_RE.match(stripped)
                if not mm:
                    continue
                macro_name = mm.group(1)
                if macro_name in _TRAILING_SEMI_EXCLUDED_MACROS:
                    continue
                is_top_level = not raw_ln[:1].isspace()
                is_special = macro_name.startswith(_TRAILING_SEMI_SPECIAL_PREFIXES)
                if not (is_top_level or is_special):
                    continue
                heuristic_leads.append(
                    {
                        "flag": extra_semi_hit,
                        "file": rel_file,
                        "line": ln_no,
                        "guard": _sanitize_single_line(guard_cond, limit=100),
                        "snippet": _sanitize_single_line(stripped, limit=100),
                    }
                )
                if len(heuristic_leads) >= MAX_BLAST_RADIUS_HEURISTIC_LEADS:
                    break

    return {
        "cmake_files": list(cmake_files[:10]),
        "added_flags": added_flags[:20],
        "config_triggers": config_triggers[:10],
        "cmakedefine_changes": cmakedefine_changes[:15],
        "uncompiled_guard_categories": categories_summary,
        "heuristic_leads": heuristic_leads,
    }


def analyze_uncompiled_guards_and_cmake_blast_radius(
    repo_path: Path | str,
    base_sha: str,
    head_sha: str,
) -> dict[str, Any]:
    """Run Mode A (changed-file #ifdef walker) and Mode B (CMake blast-radius scan).

    Runs independently of has_prod_cpp_changes so CMake-only and fuzz/test-only PRs are covered.
    """
    empty: dict[str, Any] = {"uncompiled_guards": [], "cmake_blast_radius": {}}
    if not repo_path:
        return empty
    repo_dir = Path(repo_path)
    if not repo_dir.is_dir() or not (repo_dir / ".git").exists():
        return empty
    b_sha = str(base_sha or "").strip()
    h_sha = str(head_sha or "").strip()
    if (
        not b_sha
        or not h_sha
        or b_sha == h_sha
        or b_sha.startswith("-")
        or h_sha.startswith("-")
        or any(ch.isspace() for ch in b_sha)
        or any(ch.isspace() for ch in h_sha)
    ):
        return empty

    try:
        name_proc = run_git(
            ["-c", "core.quotePath=false", "diff", "--name-only", f"{b_sha}..{h_sha}"],
            cwd=repo_dir,
            timeout_s=30.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, GitSyncError):
        return empty
    if name_proc.returncode != 0 or not name_proc.stdout:
        return empty

    changed_files = [
        _normalize_repo_path(line)
        for line in name_proc.stdout.splitlines()
        if _normalize_repo_path(line)
    ]
    if not changed_files:
        return empty

    relevant = any(
        p.startswith(("src/", "test/")) or _is_cmake_build_file(p)
        for p in changed_files
    )
    if not relevant:
        return empty

    # Mode A: changed C/C++ files under src/ or test/ (excluding vendored subtrees, <= 30 files)
    cpp_targets = [
        p
        for p in changed_files
        if p.startswith(("src/", "test/"))
        and p.lower().endswith(_CPP_EXTENSIONS)
        and not _is_vendored_path(p)
    ][:MAX_IFDEF_SCAN_FILES]

    all_guards: list[dict[str, Any]] = []
    if cpp_targets:
        changed_lines_map, deleted_after_map = _extract_diff_changed_lines_map(
            repo_dir, b_sha, h_sha, cpp_targets
        )
        for rel_file in cpp_targets:
            src_text = _git_show_text(repo_dir, h_sha, rel_file)
            if not src_text:
                continue
            blocks, _dead_lines = scan_cpp_uncompiled_guards(
                src_text,
                rel_file,
                changed_lines_map.get(rel_file, set()),
                deleted_after_lines=deleted_after_map.get(rel_file, set()),
            )
            all_guards.extend(blocks)

    all_guards.sort(
        key=lambda g: (
            0 if g.get("relation") == "diff_inside" else 1,
            str(g.get("file") or ""),
            int(g.get("start_line") or 0),
        )
    )

    # Mode B: CMake warning-flag & build-config blast-radius scan
    cmake_files = [p for p in changed_files if _is_cmake_build_file(p)]
    blast_radius = _scan_cmake_blast_radius(repo_dir, b_sha, h_sha, cmake_files) if cmake_files else {}

    return {
        "uncompiled_guards": all_guards[:MAX_UNCOMPILED_GUARDS],
        "cmake_blast_radius": blast_radius,
    }
