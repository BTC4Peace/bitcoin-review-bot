"""Pure-stdlib Python AST diff-scoped and full-module mutation tester.

Discovers high-signal AST mutations on changed lines (via ``git diff -U0``) or an
entire target module (via ``--full``), executes mapped ``unittest`` suites inside an
isolated shadow package copy with ``PYTHONPATH`` prepended (zero in-place repo edits),
and emits a Markdown summary (plus optional JSON diagnostics).
"""

from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

DEFAULT_MUTANT_MEMORY_LIMIT_MB = 1024
_POSIX_RLIMIT_BOOTSTRAP = (
    "import resource, runpy, sys\n"
    "lim = int(sys.argv[1])\n"
    "try:\n"
    "    _cur_s, cur_h = resource.getrlimit(resource.RLIMIT_AS)\n"
    "    eff = lim if cur_h < 0 else min(lim, cur_h)\n"
    "    resource.setrlimit(resource.RLIMIT_AS, (eff, cur_h))\n"
    "except (AttributeError, OSError, ValueError):\n"
    "    pass\n"
    "sys.argv = ['unittest', *sys.argv[2:]]\n"
    "runpy.run_module('unittest', run_name='__main__')\n"
)

ELIGIBLE_ROOTS: tuple[str, ...] = (
    "src/bitcoin_review_bot/",
    "companion/bitcoin_audit_worker/",
    "fuzzer/bitcoin_fuzz_lab/",
)

MODULE_TEST_MAP: dict[str, list[str]] = {
    # src/bitcoin_review_bot/ (32 modules)
    "src/bitcoin_review_bot/active_breaker.py": ["tests/unit/test_active_breaker.py"],
    "src/bitcoin_review_bot/audit_worker.py": ["tests/unit/test_audit_worker_client.py"],
    "src/bitcoin_review_bot/checklists/loader.py": ["tests/unit/test_checklists.py"],
    "src/bitcoin_review_bot/citation_verify.py": ["tests/unit/test_citation_verify.py"],
    "src/bitcoin_review_bot/cli.py": ["tests/unit/test_cli.py"],
    "src/bitcoin_review_bot/config.py": ["tests/unit/test_config.py", "tests/unit/test_deploy_config.py"],
    "src/bitcoin_review_bot/conflict_auditor.py": ["tests/unit/test_conflict_auditor.py"],
    "src/bitcoin_review_bot/conflict_resolver.py": ["tests/unit/test_conflict_resolver.py"],
    "src/bitcoin_review_bot/credentials.py": ["tests/unit/test_credentials.py"],
    "src/bitcoin_review_bot/direct_sync.py": ["tests/unit/test_direct_sync.py"],
    "src/bitcoin_review_bot/fs_utils.py": ["tests/unit/test_security_audit_regressions.py"],
    "src/bitcoin_review_bot/git_ops.py": ["tests/unit/test_git_ops.py"],
    "src/bitcoin_review_bot/github_app.py": [
        "tests/unit/test_security_audit_regressions.py",
        "tests/unit/test_direct_sync.py",
    ],
    "src/bitcoin_review_bot/github_client.py": ["tests/unit/test_github_client.py"],
    "src/bitcoin_review_bot/http_client.py": ["tests/unit/test_http_client.py"],
    "src/bitcoin_review_bot/lock.py": ["tests/unit/test_lock.py"],
    "src/bitcoin_review_bot/models.py": ["tests/unit/test_config.py", "tests/unit/test_pipeline.py"],
    "src/bitcoin_review_bot/pipeline.py": ["tests/unit/test_pipeline.py"],
    "src/bitcoin_review_bot/post_review.py": ["tests/unit/test_post_review.py"],
    "src/bitcoin_review_bot/prompt.py": ["tests/unit/test_prompt.py"],
    "src/bitcoin_review_bot/repo_mcp_server.py": ["tests/unit/test_repo_mcp_server.py"],
    "src/bitcoin_review_bot/repro_verify.py": ["tests/unit/test_repro_verify.py"],
    "src/bitcoin_review_bot/stats.py": ["tests/unit/test_stats.py"],
    "src/bitcoin_review_bot/tools.py": ["tests/unit/test_tools.py"],
    "src/bitcoin_review_bot/version.py": ["tests/unit/test_version.py"],
    "src/bitcoin_review_bot/webhook.py": ["tests/unit/test_webhook.py"],
    "src/bitcoin_review_bot/backends/agy_cli.py": [
        "tests/unit/test_backends.py",
        "tests/unit/test_credit_preflight.py",
    ],
    "src/bitcoin_review_bot/backends/api_worker.py": [
        "tests/unit/test_backends.py",
        "tests/unit/test_security_audit_regressions.py",
    ],
    "src/bitcoin_review_bot/backends/base.py": ["tests/unit/test_backends.py", "tests/unit/test_providers.py"],
    "src/bitcoin_review_bot/backends/deepseek_api.py": [
        "tests/unit/test_backends.py",
        "tests/unit/test_credit_preflight.py",
    ],
    "src/bitcoin_review_bot/providers/base.py": ["tests/unit/test_providers.py"],
    "src/bitcoin_review_bot/providers/openai_compat.py": [
        "tests/unit/test_providers.py",
        "tests/unit/test_credit_preflight.py",
    ],
    # companion/bitcoin_audit_worker/ (15 modules)
    "companion/bitcoin_audit_worker/alt_macro_probe.py": ["companion/tests/test_alt_macro_probe.py"],
    "companion/bitcoin_audit_worker/dynamic_runner.py": ["companion/tests/test_dynamic_runner.py"],
    "companion/bitcoin_audit_worker/fuzz_deep_runner.py": ["companion/tests/test_fuzz_deep_runner.py"],
    "companion/bitcoin_audit_worker/git_sync.py": ["companion/tests/test_git_sync.py"],
    "companion/bitcoin_audit_worker/log_buffer.py": ["companion/tests/test_log_buffer.py"],
    "companion/bitcoin_audit_worker/mutation_runner.py": ["companion/tests/test_mutation_runner.py"],
    "companion/bitcoin_audit_worker/proc_utils.py": ["companion/tests/test_security_hardening.py"],
    "companion/bitcoin_audit_worker/rag_engine.py": ["companion/tests/test_rag_engine.py"],
    "companion/bitcoin_audit_worker/repro_runner.py": ["companion/tests/test_repro_runner.py"],
    "companion/bitcoin_audit_worker/server.py": ["companion/tests/test_server.py"],
    "companion/bitcoin_audit_worker/static_analyzer.py": ["companion/tests/test_static_analyzer.py"],
    "companion/bitcoin_audit_worker/telemetry.py": [
        "companion/tests/test_dynamic_contract.py",
        "companion/tests/test_security_hardening.py",
    ],
    "companion/bitcoin_audit_worker/tsan_matrix_runner.py": ["companion/tests/test_tsan_matrix_runner.py"],
    "companion/bitcoin_audit_worker/version.py": ["companion/tests/test_version.py"],
    "companion/bitcoin_audit_worker/webhook.py": ["companion/tests/test_webhook.py"],
    # fuzzer/bitcoin_fuzz_lab/ (20 modules)
    "fuzzer/bitcoin_fuzz_lab/audit_worker_watcher.py": ["fuzzer/tests/test_watcher_vault_webhook.py"],
    "fuzzer/bitcoin_fuzz_lab/cli.py": ["fuzzer/tests/test_scheduler_and_server.py"],
    "fuzzer/bitcoin_fuzz_lab/config.py": ["fuzzer/tests/test_config_and_guard.py"],
    "fuzzer/bitcoin_fuzz_lab/crash_vault.py": ["fuzzer/tests/test_watcher_vault_webhook.py"],
    "fuzzer/bitcoin_fuzz_lab/dashboard_html.py": ["fuzzer/tests/test_scheduler_and_server.py"],
    "fuzzer/bitcoin_fuzz_lab/git_builder.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/process_guard.py": ["fuzzer/tests/test_config_and_guard.py"],
    "fuzzer/bitcoin_fuzz_lab/scheduler.py": ["fuzzer/tests/test_scheduler_and_server.py"],
    "fuzzer/bitcoin_fuzz_lab/server.py": ["fuzzer/tests/test_scheduler_and_server.py"],
    "fuzzer/bitcoin_fuzz_lab/target_planner.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/telemetry.py": ["fuzzer/tests/test_config_and_guard.py"],
    "fuzzer/bitcoin_fuzz_lab/webhook.py": ["fuzzer/tests/test_watcher_vault_webhook.py"],
    "fuzzer/bitcoin_fuzz_lab/engines/afl_engine.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/engines/base.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/engines/ephyra_engine.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/engines/honggfuzz_engine.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/engines/libfuzzer_engine.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/engines/replay_engine.py": ["fuzzer/tests/test_git_planner_and_engines.py"],
    "fuzzer/bitcoin_fuzz_lab/llm_author/campaign.py": ["fuzzer/tests/test_llm_author_and_campaign.py"],
    "fuzzer/bitcoin_fuzz_lab/llm_author/providers.py": ["fuzzer/tests/test_llm_author_and_campaign.py"],
}

_COMPARE_FLIPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}

_BOOLOP_FLIPS: dict[type[ast.boolop], type[ast.boolop]] = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}

_ARITH_FLIPS: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
    ast.Mult: ast.FloorDiv,
    ast.FloorDiv: ast.Mult,
}

_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_LOG_ROOT_NAMES: frozenset[str] = frozenset({"logger", "_logger", "logging"})


@dataclass(frozen=True)
class MutantSpec:
    rel_path: str
    line: int
    col: int
    operator: str
    before: str
    after: str
    node_id: int
    op_index: int = 0


@dataclass(frozen=True)
class MutantResult:
    file: str
    line: int
    operator: str
    before: str
    after: str
    status: str  # KILLED | SURVIVED | TIMEOUT
    duration_s: float
    tests: list[str]


def normalize_rel_path(path_str: str) -> str:
    return path_str.replace("\\", "/").lstrip("./")


def is_eligible_module(rel_path: str) -> bool:
    norm = normalize_rel_path(rel_path)
    if not norm.endswith(".py"):
        return False
    if not any(norm.startswith(root) for root in ELIGIBLE_ROOTS):
        return False
    name = Path(norm).name
    if name in ("__init__.py", "__main__.py") or name.startswith("test_"):
        return False
    parts = norm.split("/")
    return "tests" not in parts


def get_package_dir_name(rel_path: str) -> str:
    norm = normalize_rel_path(rel_path)
    if norm.startswith("src/"):
        return "src"
    if norm.startswith("companion/"):
        return "companion"
    if norm.startswith("fuzzer/"):
        return "fuzzer"
    raise ValueError(f"Module outside supported package roots: {rel_path}")


def resolve_target_tests(rel_path: str, repo_root: Path) -> list[str]:
    norm = normalize_rel_path(rel_path)
    mapped = MODULE_TEST_MAP.get(norm)
    if mapped is not None:
        return [t for t in mapped if (repo_root / t).is_file()]

    stem = Path(norm).stem
    if norm.startswith("src/bitcoin_review_bot/"):
        test_dir = "tests/unit"
    elif norm.startswith("companion/bitcoin_audit_worker/"):
        test_dir = "companion/tests"
    elif norm.startswith("fuzzer/bitcoin_fuzz_lab/"):
        test_dir = "fuzzer/tests"
    else:
        return []

    candidate = f"{test_dir}/test_{stem}.py"
    if (repo_root / candidate).is_file():
        return [candidate]
    return []


def parse_unified_diff_lines(diff_text: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    current_file: str | None = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            norm = normalize_rel_path(target)
            current_file = norm if is_eligible_module(norm) else None
            continue

        if current_file is None:
            continue

        match = _DIFF_HUNK_RE.match(raw_line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count <= 0:
            continue
        line_set = changed.setdefault(current_file, set())
        line_set.update(range(start, start + count))

    return {path: lines for path, lines in changed.items() if lines}


def get_git_diff_lines(repo_root: Path, base: str, head: str) -> dict[str, set[int]]:
    if not base or base == head:
        return {}
    proc = subprocess.run(
        ["git", "diff", "-U0", f"{base}..{head}"],
        cwd=str(repo_root),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return {}
    return parse_unified_diff_lines(proc.stdout)


def _clip_snippet(text: str, limit: int = 72) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."


def _is_docstring_stmt(stmt: ast.stmt, idx: int) -> bool:
    return (
        idx == 0
        and isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _is_type_checking_if(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _is_main_guard_if(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    if isinstance(left, ast.Name) and left.id == "__name__":
        return isinstance(right, ast.Constant) and right.value == "__main__"
    if isinstance(right, ast.Name) and right.id == "__name__":
        return isinstance(left, ast.Constant) and left.value == "__main__"
    return False


def _is_logging_or_print_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "print"
    if isinstance(func, ast.Attribute):
        cur: ast.AST = func.value
        while isinstance(cur, ast.Attribute):
            if cur.attr in _LOG_ROOT_NAMES:
                return True
            cur = cur.value
        if isinstance(cur, ast.Name) and cur.id in _LOG_ROOT_NAMES:
            return True
    return False


def _is_numeric_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (int, float)) and not isinstance(node.value, bool)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        return _is_numeric_constant(node.operand)
    return False


def _is_bool_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, bool)


def _contains_str_or_bytes(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes))
    if isinstance(node, ast.BinOp):
        return _contains_str_or_bytes(node.left) or _contains_str_or_bytes(node.right)
    return False


def _is_sentinel_assign(node: ast.Assign) -> bool:
    for target in node.targets:
        if isinstance(target, ast.Name) and "sentinel" in target.id.lower():
            return True
        if isinstance(target, ast.Attribute) and "sentinel" in target.attr.lower():
            return True
    return False


class _MutantDiscoverer:
    """Deterministic preorder AST walker discovering eligible mutations."""

    def __init__(self, rel_path: str, allowed_lines: set[int] | None) -> None:
        self.rel_path = rel_path
        self.allowed_lines = allowed_lines
        self.node_counter = 0
        self.mutants: list[MutantSpec] = []
        self._suppressed_ids: set[int] = set()
        self._no_bool_flip_ids: set[int] = set()

    def _line_allowed(self, line: int) -> bool:
        return self.allowed_lines is None or line in self.allowed_lines

    def _next_id(self) -> int:
        nid = self.node_counter
        self.node_counter += 1
        return nid

    def _mark_suppressed_subtree(self, node: ast.AST | None) -> None:
        if node is None:
            return
        for child in ast.walk(node):
            self._suppressed_ids.add(id(child))

    def _mark_no_bool_flip(self, node: ast.AST | None) -> None:
        if node is None:
            return
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, bool):
                self._no_bool_flip_ids.add(id(child))

    def _add_mutant(
        self,
        *,
        node: ast.AST,
        operator: str,
        before: str,
        after: str,
        node_id: int,
        op_index: int = 0,
    ) -> None:
        line = getattr(node, "lineno", 0)
        col = getattr(node, "col_offset", 0)
        if line <= 0 or not self._line_allowed(line):
            return
        self.mutants.append(
            MutantSpec(
                rel_path=self.rel_path,
                line=line,
                col=col,
                operator=operator,
                before=_clip_snippet(before),
                after=_clip_snippet(after),
                node_id=node_id,
                op_index=op_index,
            )
        )

    def _mark_body_docstring(self, stmts: list[ast.stmt]) -> None:
        if stmts and _is_docstring_stmt(stmts[0], 0):
            self._mark_suppressed_subtree(stmts[0])

    def visit(self, node: ast.AST) -> None:
        nid = self._next_id()

        if id(node) in self._suppressed_ids:
            for child in ast.iter_child_nodes(node):
                self.visit(child)
            return

        # Mark suppressed subtrees before traversing children in ast.iter_child_nodes order
        if isinstance(node, ast.If) and (_is_type_checking_if(node) or _is_main_guard_if(node)):
            self._mark_suppressed_subtree(node)
            for child in ast.iter_child_nodes(node):
                self.visit(child)
            return

        if isinstance(node, ast.Call) and _is_logging_or_print_call(node):
            self._mark_suppressed_subtree(node)
            for child in ast.iter_child_nodes(node):
                self.visit(child)
            return

        if isinstance(node, ast.Module):
            self._mark_body_docstring(node.body)
        elif isinstance(node, ast.ClassDef):
            for tp in getattr(node, "type_params", ()):
                self._mark_suppressed_subtree(tp)
            self._mark_body_docstring(node.body)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for tp in getattr(node, "type_params", ()):
                self._mark_suppressed_subtree(tp)
            self._mark_suppressed_subtree(node.returns)
            self._mark_body_docstring(node.body)
        elif isinstance(node, ast.AnnAssign):
            self._mark_suppressed_subtree(node.annotation)
        elif isinstance(node, ast.arg):
            self._mark_suppressed_subtree(node.annotation)
        elif isinstance(node, ast.arguments):
            for default in node.defaults:
                self._mark_no_bool_flip(default)
            for kw_default in node.kw_defaults:
                self._mark_no_bool_flip(kw_default)
        elif isinstance(node, ast.keyword):
            self._mark_no_bool_flip(node.value)
        elif isinstance(node, ast.Assign) and _is_sentinel_assign(node):
            self._mark_no_bool_flip(node.value)

        # For If nodes, check if node.test produces compare/boolop/not on its line
        if isinstance(node, ast.If):
            before_count = len(self.mutants)
            self.visit(node.test)
            test_mutants = self.mutants[before_count:]
            test_line = getattr(node.test, "lineno", getattr(node, "lineno", 0))
            has_bool_cmp_on_line = any(
                m.line == test_line and m.operator in ("compare", "boolop", "not") for m in test_mutants
            )
            if not has_bool_cmp_on_line:
                before_src = ast.unparse(node.test)
                after_node = ast.UnaryOp(op=ast.Not(), operand=copy.deepcopy(node.test))
                after_src = ast.unparse(after_node)
                self._add_mutant(
                    node=node.test,
                    operator="if_guard",
                    before=f"if {before_src}:",
                    after=f"if {after_src}:",
                    node_id=nid,
                )
            # ast.If child order is always (test, body..., orelse...)
            for stmt in node.body:
                self.visit(stmt)
            for stmt in node.orelse:
                self.visit(stmt)
            return

        # Emit mutations for eligible expression nodes, then recurse in iter_child_nodes order
        if isinstance(node, ast.Compare):
            before_src = ast.unparse(node)
            for idx, op in enumerate(node.ops):
                flipped_cls = _COMPARE_FLIPS.get(type(op))
                if flipped_cls is None:
                    continue
                mutated = copy.deepcopy(node)
                mutated.ops[idx] = flipped_cls()
                self._add_mutant(
                    node=node,
                    operator="compare",
                    before=before_src,
                    after=ast.unparse(mutated),
                    node_id=nid,
                    op_index=idx,
                )

        elif isinstance(node, ast.BoolOp):
            flipped_cls = _BOOLOP_FLIPS.get(type(node.op))
            if flipped_cls is not None:
                mutated = copy.deepcopy(node)
                mutated.op = flipped_cls()
                self._add_mutant(
                    node=node,
                    operator="boolop",
                    before=ast.unparse(node),
                    after=ast.unparse(mutated),
                    node_id=nid,
                )

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self._add_mutant(
                node=node,
                operator="not",
                before=ast.unparse(node),
                after=ast.unparse(node.operand),
                node_id=nid,
            )

        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            if id(node) not in self._no_bool_flip_ids:
                self._add_mutant(
                    node=node,
                    operator="bool_const",
                    before=repr(node.value),
                    after=repr(not node.value),
                    node_id=nid,
                )

        elif isinstance(node, ast.BinOp):
            flipped_cls = _ARITH_FLIPS.get(type(node.op))
            if (
                flipped_cls is not None
                and (_is_numeric_constant(node.left) or _is_numeric_constant(node.right))
                and not _is_bool_constant(node.left)
                and not _is_bool_constant(node.right)
                and not _contains_str_or_bytes(node.left)
                and not _contains_str_or_bytes(node.right)
            ):
                mutated = copy.deepcopy(node)
                mutated.op = flipped_cls()
                self._add_mutant(
                    node=node,
                    operator="arith",
                    before=ast.unparse(node),
                    after=ast.unparse(mutated),
                    node_id=nid,
                )

        for child in ast.iter_child_nodes(node):
            self.visit(child)


def discover_mutants(source: str, rel_path: str, allowed_lines: set[int] | None = None) -> list[MutantSpec]:
    tree = ast.parse(source)
    discoverer = _MutantDiscoverer(rel_path=normalize_rel_path(rel_path), allowed_lines=allowed_lines)
    discoverer.visit(tree)
    return discoverer.mutants


class _MutantApplier(ast.NodeTransformer):
    """Applies a single MutantSpec using the exact same preorder node_id traversal."""

    def __init__(self, spec: MutantSpec) -> None:
        self.spec = spec
        self.node_counter = 0
        self.applied = False

    def _visit_with_id(self, node: ast.AST) -> ast.AST:
        nid = self.node_counter
        self.node_counter += 1

        if nid == self.spec.node_id:
            self.applied = True
            op = self.spec.operator
            if op == "compare" and isinstance(node, ast.Compare):
                flipped_cls = _COMPARE_FLIPS[type(node.ops[self.spec.op_index])]
                node.ops[self.spec.op_index] = flipped_cls()
                return node
            if op == "boolop" and isinstance(node, ast.BoolOp):
                node.op = _BOOLOP_FLIPS[type(node.op)]()
                return node
            if op == "not" and isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                return node.operand
            if op == "bool_const" and isinstance(node, ast.Constant) and isinstance(node.value, bool):
                node.value = not node.value
                return node
            if op == "arith" and isinstance(node, ast.BinOp):
                node.op = _ARITH_FLIPS[type(node.op)]()
                return node
            if op == "if_guard" and isinstance(node, ast.If):
                node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
                return node

        return self.generic_visit(node)

    def visit(self, node: ast.AST) -> ast.AST:
        return self._visit_with_id(node)

    def generic_visit(self, node: ast.AST) -> ast.AST:
        # Must iterate fields in the exact same order as ast.iter_child_nodes
        for field, old_value in ast.iter_fields(node):
            if isinstance(old_value, list):
                new_values = []
                for value in old_value:
                    if isinstance(value, ast.AST):
                        value = self.visit(value)
                        if value is None:
                            continue
                        if not isinstance(value, ast.AST):
                            new_values.extend(value)
                            continue
                    new_values.append(value)
                old_value[:] = new_values
            elif isinstance(old_value, ast.AST):
                new_node = self.visit(old_value)
                if new_node is None:
                    delattr(node, field)
                else:
                    setattr(node, field, new_node)
        return node


def apply_mutant(source: str, spec: MutantSpec) -> str:
    tree = ast.parse(source)
    applier = _MutantApplier(spec)
    mutated = applier.visit(tree)
    if not applier.applied:
        raise RuntimeError(f"Failed to apply mutant node_id={spec.node_id} on {spec.rel_path}:{spec.line}")
    ast.fix_missing_locations(mutated)
    return ast.unparse(mutated)


def select_mutants_round_robin(mutants: list[MutantSpec], max_mutants: int) -> list[MutantSpec]:
    if max_mutants <= 0 or not mutants:
        return []
    by_file: dict[str, list[MutantSpec]] = {}
    for m in mutants:
        by_file.setdefault(m.rel_path, []).append(m)
    for specs in by_file.values():
        specs.sort(key=lambda s: (s.line, s.col, s.node_id, s.op_index))

    ordered_files = sorted(by_file.keys())
    indices = {f: 0 for f in ordered_files}
    selected: list[MutantSpec] = []

    while len(selected) < max_mutants:
        progressed = False
        for rel_file in ordered_files:
            idx = indices[rel_file]
            bucket = by_file[rel_file]
            if idx < len(bucket):
                selected.append(bucket[idx])
                indices[rel_file] = idx + 1
                progressed = True
                if len(selected) >= max_mutants:
                    break
        if not progressed:
            break

    return selected


def select_mutants_even(mutants: list[MutantSpec], max_mutants: int) -> list[MutantSpec]:
    """Deterministically sample up to max_mutants evenly across a sorted mutant list."""
    if max_mutants <= 0 or not mutants:
        return []
    ordered = sorted(mutants, key=lambda s: (s.rel_path, s.line, s.col, s.node_id, s.op_index))
    total = len(ordered)
    if total <= max_mutants:
        return ordered
    if max_mutants == 1:
        return [ordered[0]]
    return [ordered[(i * (total - 1)) // (max_mutants - 1)] for i in range(max_mutants)]


def _build_pythonpath_env(pkg_root: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER"] = "1"
    existing = env.get("PYTHONPATH", "")
    parts = [str(pkg_root)]
    if existing:
        parts.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env


def _run_unittest_file(
    repo_root: Path,
    test_rel: str,
    env: dict[str, str],
    timeout_s: float,
    *,
    memory_limit_mb: int = 0,
) -> int:
    test_path = repo_root / test_rel
    unittest_args = [
        "discover",
        "-s",
        str(test_path.parent),
        "-p",
        test_path.name,
    ]
    if os.name == "posix" and memory_limit_mb > 0:
        cmd = [
            sys.executable,
            "-c",
            _POSIX_RLIMIT_BOOTSTRAP,
            str(int(memory_limit_mb) * 1024 * 1024),
            *unittest_args,
        ]
    else:
        cmd = [sys.executable, "-m", "unittest", *unittest_args]
    proc = subprocess.Popen(
        cmd,
        cwd=str(repo_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        start_new_session=(os.name == "posix"),
    )
    try:
        proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            killpg = getattr(os, "killpg", None)
            if killpg is not None:
                try:
                    killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=5.0)
        except Exception:
            pass
        raise
    return int(proc.returncode if proc.returncode is not None else 1)


def check_baselines(
    repo_root: Path,
    file_tests: dict[str, list[str]],
    timeout_s: float,
) -> tuple[bool, str | None]:
    checked: set[tuple[str, str]] = set()
    for rel_path, test_files in sorted(file_tests.items()):
        pkg_dir = get_package_dir_name(rel_path)
        env = _build_pythonpath_env(repo_root / pkg_dir)
        for test_rel in test_files:
            key = (pkg_dir, test_rel)
            if key in checked:
                continue
            checked.add(key)
            try:
                rc = _run_unittest_file(repo_root, test_rel, env, timeout_s)
            except subprocess.TimeoutExpired:
                return False, f"Baseline test timed out: {test_rel}"
            if rc != 0:
                return False, f"Baseline test failed (exit {rc}): {test_rel}"
    return True, None


def evaluate_mutant(
    repo_root: Path,
    source_text: str,
    spec: MutantSpec,
    target_tests: list[str],
    timeout_s: float,
    *,
    memory_limit_mb: int = DEFAULT_MUTANT_MEMORY_LIMIT_MB,
) -> MutantResult:
    started = time.monotonic()
    pkg_dir_name = get_package_dir_name(spec.rel_path)
    src_pkg_dir = repo_root / pkg_dir_name
    mutated_code = apply_mutant(source_text, spec)

    status = "SURVIVED"
    with tempfile.TemporaryDirectory(prefix="ci_mutate_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        tmp_pkg_dir = tmp_root / pkg_dir_name
        shutil.copytree(
            src_pkg_dir,
            tmp_pkg_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "*.pyc", "*.pyo"),
        )
        mutated_file = tmp_root / spec.rel_path
        mutated_file.write_text(mutated_code, encoding="utf-8")

        env = _build_pythonpath_env(tmp_pkg_dir)
        for test_rel in target_tests:
            try:
                rc = _run_unittest_file(
                    repo_root,
                    test_rel,
                    env,
                    timeout_s,
                    memory_limit_mb=memory_limit_mb,
                )
            except subprocess.TimeoutExpired:
                status = "TIMEOUT"
                break
            if rc != 0:
                status = "KILLED"
                break

    duration = round(time.monotonic() - started, 3)
    return MutantResult(
        file=spec.rel_path,
        line=spec.line,
        operator=spec.operator,
        before=spec.before,
        after=spec.after,
        status=status,
        duration_s=duration,
        tests=list(target_tests),
    )


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("`", "'")


def render_markdown_summary(
    *,
    mode_label: str,
    results: list[MutantResult],
    total_discovered: int,
    skipped_files: list[str],
    note: str | None = None,
) -> str:
    lines: list[str] = [f"### Mutation Testing ({mode_label})", ""]
    if note:
        lines.append(f"> {note}")
        lines.append("")
        return "\n".join(lines)

    killed = sum(1 for r in results if r.status == "KILLED")
    survived = sum(1 for r in results if r.status == "SURVIVED")
    timed_out = sum(1 for r in results if r.status == "TIMEOUT")
    total = len(results)
    kill_pct = (100.0 * killed / total) if total > 0 else 0.0

    lines.append(
        f"- **Selected:** {total} / {total_discovered} discovered mutants | "
        f"**Killed:** {killed} ({kill_pct:.1f}%) | **Survived:** {survived} | **Timeout:** {timed_out}"
    )
    if skipped_files:
        lines.append(f"- **Skipped (no mapped tests):** {', '.join(f'`{f}`' for f in skipped_files)}")
    lines.append("")

    if results:
        lines.append("| Status | Location | Operator | Mutation | Duration |")
        lines.append("| --- | --- | --- | --- | ---: |")
        # Highlight survived/timeout mutants first, then killed
        order_key = {"SURVIVED": 0, "TIMEOUT": 1, "KILLED": 2}
        for res in sorted(results, key=lambda r: (order_key.get(r.status, 3), r.file, r.line)):
            before_esc = _escape_md_cell(res.before)
            after_esc = _escape_md_cell(res.after)
            lines.append(
                f"| {res.status} | `{res.file}:{res.line}` | `{res.operator}` | "
                f"`{before_esc}` -> `{after_esc}` | {res.duration_s:.2f}s |"
            )
        lines.append("")

    return "\n".join(lines)


def _write_summary(summary_file: str, markdown: str) -> None:
    if not summary_file:
        return
    out_path = Path(summary_file)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as handle:
        handle.write(markdown)
        if not markdown.endswith("\n"):
            handle.write("\n")


def _write_json(json_out: str, payload: dict[str, object]) -> None:
    if not json_out:
        return
    out_path = Path(json_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Pure-stdlib AST diff and full-module Python mutator.")
    parser.add_argument("--base", default="", help="Base git SHA/ref for diff mode.")
    parser.add_argument("--head", default="HEAD", help="Head git SHA/ref for diff mode (default: HEAD).")
    parser.add_argument("--full", default="", help="Relative module path for full-module mutation mode.")
    parser.add_argument("--max-mutants", type=int, default=30, help="Maximum mutants to execute (default: 30).")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker threads (default: 4).")
    parser.add_argument("--timeout", type=float, default=45.0, help="Per-mutant unittest timeout in seconds.")
    parser.add_argument(
        "--memory-limit-mb",
        type=int,
        default=DEFAULT_MUTANT_MEMORY_LIMIT_MB,
        help=f"Per-mutant POSIX virtual memory limit in MiB (default: {DEFAULT_MUTANT_MEMORY_LIMIT_MB}; 0 disables).",
    )
    parser.add_argument("--summary-file", default="", help="Optional Markdown summary output file.")
    parser.add_argument("--json-out", default="", help="Optional JSON diagnostics output file.")
    parser.add_argument("--repo-root", default="", help="Optional repository root override.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.max_mutants <= 0:
        parser.error("--max-mutants must be positive")
    if args.workers <= 0:
        parser.error("--workers must be positive")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.memory_limit_mb < 0:
        parser.error("--memory-limit-mb must be non-negative")

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[1]
    full_rel = normalize_rel_path(args.full) if args.full else ""

    if full_rel:
        target_path = (repo_root / full_rel).resolve()
        if not target_path.is_file() or not target_path.is_relative_to(repo_root) or not full_rel.endswith(".py"):
            parser.error(f"Invalid --full module path: {args.full}")
        try:
            get_package_dir_name(full_rel)
        except ValueError as exc:
            parser.error(str(exc))
    elif not args.base.strip():
        parser.error("--base is required when --full is not specified")

    mode_label = f"`{full_rel}`" if full_rel else f"`{args.base}..{args.head}`"

    if full_rel:
        target_lines: dict[str, set[int] | None] = {full_rel: None}
    else:
        diff_lines = get_git_diff_lines(repo_root, args.base.strip(), args.head.strip())
        target_lines = {path: lines for path, lines in diff_lines.items()}

    if not target_lines:
        note = "No eligible production `.py` lines changed; mutation testing skipped."
        md = render_markdown_summary(
            mode_label=mode_label,
            results=[],
            total_discovered=0,
            skipped_files=[],
            note=note,
        )
        print(md)
        _write_summary(args.summary_file, md)
        _write_json(
            args.json_out,
            {
                "mode": "full" if full_rel else "diff",
                "baseline_ok": True,
                "note": note,
                "total_discovered": 0,
                "total_selected": 0,
                "killed": 0,
                "survived": 0,
                "timeout": 0,
                "results": [],
            },
        )
        return 0

    sources: dict[str, str] = {}
    file_tests: dict[str, list[str]] = {}
    skipped_files: list[str] = []
    all_mutants: list[MutantSpec] = []

    for rel_path in sorted(target_lines.keys()):
        mod_path = repo_root / rel_path
        if not mod_path.is_file():
            continue
        tests = resolve_target_tests(rel_path, repo_root)
        if not tests:
            skipped_files.append(rel_path)
            continue
        src_text = mod_path.read_text(encoding="utf-8")
        sources[rel_path] = src_text
        file_tests[rel_path] = tests
        all_mutants.extend(discover_mutants(src_text, rel_path, target_lines[rel_path]))

    if not all_mutants:
        note = "Zero eligible AST mutation sites discovered."
        if skipped_files:
            note += f" Skipped files without mapped tests: {', '.join(skipped_files)}."
        md = render_markdown_summary(
            mode_label=mode_label,
            results=[],
            total_discovered=0,
            skipped_files=skipped_files,
            note=note,
        )
        print(md)
        _write_summary(args.summary_file, md)
        _write_json(
            args.json_out,
            {
                "mode": "full" if full_rel else "diff",
                "baseline_ok": True,
                "note": note,
                "total_discovered": 0,
                "total_selected": 0,
                "killed": 0,
                "survived": 0,
                "timeout": 0,
                "results": [],
            },
        )
        return 0

    selected = (
        select_mutants_even(all_mutants, args.max_mutants)
        if full_rel
        else select_mutants_round_robin(all_mutants, args.max_mutants)
    )
    active_file_tests = {m.rel_path: file_tests[m.rel_path] for m in selected}

    baseline_ok, baseline_err = check_baselines(repo_root, active_file_tests, args.timeout)
    if not baseline_ok:
        note = f"Baseline tests did not pass; skipping mutation run. ({baseline_err})"
        md = render_markdown_summary(
            mode_label=mode_label,
            results=[],
            total_discovered=len(all_mutants),
            skipped_files=skipped_files,
            note=note,
        )
        print(md)
        _write_summary(args.summary_file, md)
        _write_json(
            args.json_out,
            {
                "mode": "full" if full_rel else "diff",
                "baseline_ok": False,
                "note": note,
                "total_discovered": len(all_mutants),
                "total_selected": len(selected),
                "killed": 0,
                "survived": 0,
                "timeout": 0,
                "results": [],
            },
        )
        return 0

    results: list[MutantResult] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [
            pool.submit(
                evaluate_mutant,
                repo_root,
                sources[spec.rel_path],
                spec,
                file_tests[spec.rel_path],
                args.timeout,
                memory_limit_mb=args.memory_limit_mb,
            )
            for spec in selected
        ]
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda r: (r.file, r.line, r.operator, r.before))
    md = render_markdown_summary(
        mode_label=mode_label,
        results=results,
        total_discovered=len(all_mutants),
        skipped_files=skipped_files,
    )
    print(md)
    _write_summary(args.summary_file, md)

    killed = sum(1 for r in results if r.status == "KILLED")
    survived = sum(1 for r in results if r.status == "SURVIVED")
    timed_out = sum(1 for r in results if r.status == "TIMEOUT")
    total = len(results)
    _write_json(
        args.json_out,
        {
            "mode": "full" if full_rel else "diff",
            "baseline_ok": True,
            "total_discovered": len(all_mutants),
            "total_selected": total,
            "killed": killed,
            "survived": survived,
            "timeout": timed_out,
            "kill_rate_pct": round((100.0 * killed / total) if total > 0 else 0.0, 2),
            "results": [asdict(r) for r in results],
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
