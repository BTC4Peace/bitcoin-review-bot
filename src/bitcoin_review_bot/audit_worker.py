"""Pure-stdlib HTTP client and deterministic Markdown formatters for bitcoin-audit-worker."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from bitcoin_review_bot.backends.base import redact_secrets
from bitcoin_review_bot.config import AuditWorkerConfig, resolve_secret
from bitcoin_review_bot.http_client import get_json, post_json
from bitcoin_review_bot.models import PreflightResult, WorkerAnalysisResult

_TRUNCATION_NOTICE = "\n... [truncated]"
_HTTP_CODE_RE = re.compile(r"^HTTP\s+(\d{3}):\s*(.*)$", re.DOTALL)
_INDEXING_FIELD_RE = re.compile(r'"(?:status|state)"\s*:\s*"indexing"', re.IGNORECASE)
_ERROR_FIELD_RE = re.compile(r'"(?:status|state)"\s*:\s*"error"', re.IGNORECASE)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without breaking multibyte characters."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    notice_bytes = len(_TRUNCATION_NOTICE.encode("utf-8"))
    if max_bytes <= notice_bytes:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    head = encoded[: max_bytes - notice_bytes].decode("utf-8", errors="ignore").rstrip()
    if not head:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    return head + _TRUNCATION_NOTICE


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


def format_static_analysis(data: Mapping[str, Any] | None, max_bytes: int = 24_000) -> str:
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
                lines.append("  ```cpp")
                for sline in snippet.splitlines():
                    lines.append(f"  {sline}")
                lines.append("  ```")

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
            lines.append("   ```diff")
            for eline in excerpt.splitlines():
                lines.append(f"   {eline}")
            lines.append("   ```")

    return _truncate_utf8("\n".join(lines).strip(), max_bytes)


class AuditWorkerClient:
    """Stdlib-only client for the secret-less bitcoin-audit-worker HTTP JSON API."""

    def __init__(self, config: AuditWorkerConfig) -> None:
        self.config = config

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
                            return api_key.strip()
                    raise RuntimeError("Audit worker token_file JSON missing non-empty 'apiKey'.")
                return raw

        if self.config.token_env:
            secret = resolve_secret(self.config.token_env, required=False)
            if secret:
                return secret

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
                        rag_obj = parsed.get("rag") if isinstance(parsed.get("rag"), Mapping) else {}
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
        rag = data.get("rag") if isinstance(data.get("rag"), Mapping) else {}
        rag_state = str(rag.get("state") or "").lower()
        records = _safe_int(rag.get("records", 0))
        embedder = str(rag.get("embedder") or "unknown")
        rag_error = redact_secrets(str(rag.get("error") or ""), [token])

        if ready:
            return PreflightResult(
                backend_name="audit_worker",
                ok=True,
                summary=f"ready ({records} bugs, {embedder})",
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
    ) -> WorkerAnalysisResult:
        """Query POST /v1/analyze and format bounded static + historical bug Markdown."""
        if not self.config.url:
            return WorkerAnalysisResult(ok=False, error="audit_worker.url is not configured.")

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
            url = f"{self.config.url.rstrip('/')}/v1/analyze"
            data = post_json(
                url,
                headers,
                payload,
                provider_label="audit_worker",
                timeout=self.config.timeout_s,
                max_attempts=2,
                allow_local_http=True,
            )
        except Exception as exc:
            return WorkerAnalysisResult(
                ok=False,
                error=redact_secrets(str(exc), [token]),
            )

        raw_static = data.get("static")
        static_map = raw_static if isinstance(raw_static, Mapping) else None
        raw_rag = data.get("rag")
        rag_map = raw_rag if isinstance(raw_rag, Mapping) else None

        static_md = format_static_analysis(static_map, max_bytes=self.config.max_static_bytes)
        rag_md = format_historical_bugs(rag_map, max_bytes=self.config.max_rag_bytes)

        has_prod_cpp = bool(static_map.get("has_prod_cpp_changes", False)) if static_map else False
        changed_prod_count = (
            _safe_int(static_map.get("changed_prod_functions_count", 0)) if static_map else 0
        )
        candidate_tests_count = 0
        if static_map:
            raw_candidates = static_map.get("candidate_tests")
            if isinstance(raw_candidates, Mapping):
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
        )
