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
    build_context = getattr(analysis_mod, "build_context")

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
