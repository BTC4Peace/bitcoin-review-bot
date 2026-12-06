"""Defensive wrapper around bcore-mutation-plan (mutation_planner.analysis)."""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

MAX_SNIPPET_CHARS = 1500
MAX_CHANGED_FUNCTIONS = 32
MAX_CANDIDATES_PER_FILE = 40
MAX_CANDIDATES_PER_CATEGORY = 25
MAX_STRING_LITERALS = 25
MAX_UNATTRIBUTED_CHANGES = 50
MAX_CALL_DEPTH = 8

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


def _to_str_list(value: Any, *, limit: int | None = None) -> list[str]:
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
        text = str(item)
        if text:
            out.append(text)
            if limit is not None and len(out) >= limit:
                break
    return out


def _to_int_list(value: Any) -> list[int]:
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
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


def _resolve_planner_callables() -> tuple[Callable[..., Any], Any]:
    """Import build_context and PlannerConfig defensively from mutation_planner."""
    analysis_mod = importlib.import_module("mutation_planner.analysis")
    build_context = getattr(analysis_mod, "build_context")

    planner_config_cls = getattr(analysis_mod, "PlannerConfig", None)
    if planner_config_cls is None:
        for mod_name in ("mutation_planner.config", "mutation_planner"):
            try:
                mod = importlib.import_module(mod_name)
                planner_config_cls = getattr(mod, "PlannerConfig", None)
                if planner_config_cls is not None:
                    break
            except ImportError:
                continue
    return build_context, planner_config_cls


def _build_planner_config(planner_config_cls: Any) -> Any:
    if planner_config_cls is None:
        return {
            "max_call_depth": MAX_CALL_DEPTH,
            "max_candidates_per_file": MAX_CANDIDATES_PER_FILE,
        }
    try:
        return planner_config_cls(
            max_call_depth=MAX_CALL_DEPTH,
            max_candidates_per_file=MAX_CANDIDATES_PER_FILE,
        )
    except TypeError:
        cfg = planner_config_cls()
        for attr, val in (
            ("max_call_depth", MAX_CALL_DEPTH),
            ("max_candidates_per_file", MAX_CANDIDATES_PER_FILE),
        ):
            try:
                setattr(cfg, attr, val)
            except Exception:
                pass
        return cfg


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
        enclosing_scope = str(
            get_field(fn, "enclosing_scope", "scope", "class_name", default="") or ""
        )
        kind = str(get_field(fn, "kind", default="function_definition") or "function_definition")
        start_line = int(get_field(fn, "start_line", default=0) or 0)
        end_line = int(get_field(fn, "end_line", default=0) or 0)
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


def _normalize_candidate_item(item: Any) -> dict[str, Any]:
    test_id = str(get_field(item, "test_id", "id", "name", "target", default="") or "")
    strength = str(get_field(item, "strength", default="weak") or "weak").lower()
    raw_score = get_field(item, "score", default=0.0)
    try:
        score = float(raw_score)
    except (TypeError, ValueError):
        score = 0.0
    relationships = _to_str_list(get_field(item, "relationships", "relations", default=[]))
    evidence = str(get_field(item, "evidence", "reason", "description", default="") or "")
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


def _extract_candidate_tests(raw_candidates: Any) -> dict[str, list[dict[str, Any]]]:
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
                buckets[cat].append(_normalize_candidate_item(item))
    elif isinstance(raw_candidates, Sequence) and not isinstance(raw_candidates, (str, bytes)):
        for item in raw_candidates:
            cat = str(get_field(item, "category", "suite", "kind", "type", default="unit") or "unit").lower()
            if cat not in buckets:
                cat = "unit"
            buckets[cat].append(_normalize_candidate_item(item))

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
            out.append(item)
        elif isinstance(item, Mapping):
            out.append({str(k): v for k, v in item.items() if isinstance(v, (str, int, float, bool, list))})
        else:
            file_path = get_field(item, "file", "file_path", "path", default="")
            lines = _to_int_list(get_field(item, "lines", "changed_lines", default=[]))
            count = get_field(item, "count", "line_count", default=None)
            entry: dict[str, Any] = {}
            if file_path:
                entry["file"] = str(file_path)
            if lines:
                entry["lines"] = lines
            if count is not None:
                entry["count"] = int(count)
            out.append(entry if entry else str(item))
    return out


def extract_static_payload(ctx: Any) -> dict[str, Any]:
    """Convert a mutation_planner build_context result into a bounded JSON dict."""
    analysis_complete = bool(get_field(ctx, "analysis_complete", default=True))
    analysis_limitations = _to_str_list(
        get_field(ctx, "analysis_limitations", "limitations", default=[]),
        limit=25,
    )
    warnings = _to_str_list(get_field(ctx, "warnings", default=[]), limit=25)

    raw_counts = get_field(ctx, "file_counts_by_class", default={}) or {}
    file_counts_by_class: dict[str, int] = {}
    if isinstance(raw_counts, Mapping):
        for k, v in raw_counts.items():
            try:
                file_counts_by_class[str(k)] = int(v)
            except (TypeError, ValueError):
                continue

    changed_functions, computed_prod_count = _extract_changed_functions(
        get_field(ctx, "changed_functions", "functions", default=[])
    )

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
        affected_classes = _to_str_list(raw_affected, limit=50)
    else:
        seen_classes: list[str] = []
        for fn in changed_functions:
            scope = fn.get("enclosing_scope", "")
            if scope and scope not in seen_classes:
                seen_classes.append(scope)
        affected_classes = seen_classes[:50]

    changed_string_literals = _to_str_list(
        get_field(ctx, "changed_string_literals", "string_literals", default=[]),
        limit=MAX_STRING_LITERALS,
    )
    candidate_tests = _extract_candidate_tests(
        get_field(ctx, "candidate_tests", "candidates", default={})
    )
    unattributed_changes = _extract_unattributed_changes(
        get_field(ctx, "unattributed_changes", default=[])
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
        else:
            build_context, resolved_cfg_cls = _resolve_planner_callables()
            planner_config_cls = self._planner_config_cls or resolved_cfg_cls

        planner_cfg = _build_planner_config(planner_config_cls)
        meta = dict(pr_meta) if pr_meta is not None else {}
        ctx = build_context(Path(repo_path), base_sha, head_sha, meta, planner_cfg)
        return extract_static_payload(ctx)
