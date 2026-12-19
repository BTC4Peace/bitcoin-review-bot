"""Tests for static_analyzer defensive extraction and bounding."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker.static_analyzer import (
    MAX_CALLER_LINE_CHARS,
    MAX_CALLER_SYMBOLS,
    MAX_CANDIDATES_PER_CATEGORY,
    MAX_CHANGED_FUNCTIONS,
    MAX_INLINE_CALLER_SITES,
    MAX_SNIPPET_CHARS,
    MAX_STRING_LITERALS,
    StaticAnalyzer,
    extract_in_tree_callers,
)


@dataclass
class FakePlannerConfig:
    max_call_depth: int = 0
    max_candidates_per_file: int = 0


@dataclass
class FakeChangedFn:
    file: str
    name: str
    enclosing_scope: str
    kind: str
    start_line: int
    end_line: int
    changed_lines: list[int]
    rpc_name: str
    snippet: str


@dataclass
class FakeCandidate:
    test_id: str
    strength: str
    score: float
    relationships: list[str]
    evidence: str
    source_file: str = "src/validation.cpp"


@dataclass
class FakeContext:
    analysis_complete: bool
    analysis_limitations: list[str]
    warnings: list[str]
    file_counts_by_class: dict[str, int]
    changed_functions: list[FakeChangedFn]
    changed_string_literals: list[str]
    candidate_tests: dict[str, list[FakeCandidate]]
    unattributed_changes: list[dict[str, object]]


class TestStaticAnalyzer(unittest.TestCase):
    def test_extracts_bounded_payload_and_prioritizes_prod_cpp(self) -> None:
        captured: dict[str, object] = {}

        def fake_build_context(repo, base_sha, head_sha, pr_meta, cfg):
            captured["repo"] = repo
            captured["base_sha"] = base_sha
            captured["head_sha"] = head_sha
            captured["pr_meta"] = pr_meta
            captured["cfg"] = cfg

            # 25 test functions + 15 prod C++ functions = 40 total (> 32 cap).
            fns: list[FakeChangedFn] = []
            for i in range(25):
                fns.append(
                    FakeChangedFn(
                        file="src/test/validation_tests.cpp",
                        name=f"test_fn_{i}",
                        enclosing_scope="validation_tests",
                        kind="function_definition",
                        start_line=10 + i,
                        end_line=20 + i,
                        changed_lines=[12 + i],
                        rpc_name="",
                        snippet="x" * 2000,
                    )
                )
            for i in range(15):
                fns.append(
                    FakeChangedFn(
                        file="src/validation.cpp",
                        name=f"Chainstate::ConnectBlock_{i}",
                        enclosing_scope="Chainstate",
                        kind="function_definition",
                        start_line=100 + i,
                        end_line=150 + i,
                        changed_lines=[110 + i, 111 + i],
                        rpc_name="submitblock" if i == 0 else "",
                        snippet="y" * 2500,
                    )
                )

            unit_candidates = [
                FakeCandidate(
                    test_id=f"unit_{i}",
                    strength="weak" if i % 3 == 0 else ("inferred" if i % 3 == 1 else "direct"),
                    score=float(i) / 10.0,
                    relationships=["calls"],
                    evidence="matched call",
                )
                for i in range(40)
            ]

            return FakeContext(
                analysis_complete=True,
                analysis_limitations=[],
                warnings=["minor note"],
                file_counts_by_class={"production_cpp": 1, "test_source": 1},
                changed_functions=fns,
                changed_string_literals=[f"lit_{i}" for i in range(40)],
                candidate_tests={
                    "unit": unit_candidates,
                    "functional": [
                        FakeCandidate(
                            test_id="feature_block.py",
                            strength="direct",
                            score=0.95,
                            relationships=["rpc"],
                            evidence="touches submitblock",
                        )
                    ],
                    "fuzz": [],
                },
                unattributed_changes=[{"file": "src/validation.cpp", "lines": [5, 6]}],
            )

        analyzer = StaticAnalyzer(
            build_context_fn=fake_build_context,
            planner_config_cls=FakePlannerConfig,
        )
        result = analyzer.analyze(
            Path("/tmp/fake-repo"),
            "a" * 40,
            "b" * 40,
            pr_meta={"number": 7, "title": "Fix ConnectBlock"},
        )

        # Verify PlannerConfig params.
        cfg = captured["cfg"]
        self.assertIsInstance(cfg, FakePlannerConfig)
        self.assertEqual(cfg.max_call_depth, 8)
        self.assertEqual(cfg.max_candidates_per_file, 40)

        # Verify JSON serializability & bounds.
        encoded = json.dumps(result)
        self.assertTrue(encoded)
        self.assertTrue(result["analysis_complete"])
        self.assertTrue(result["has_prod_cpp_changes"])
        self.assertEqual(result["changed_prod_functions_count"], 15)
        self.assertEqual(len(result["changed_functions"]), MAX_CHANGED_FUNCTIONS)

        # All 15 production C++ functions must be retained before test functions.
        prod_retained = [
            fn for fn in result["changed_functions"] if fn["file"] == "src/validation.cpp"
        ]
        self.assertEqual(len(prod_retained), 15)
        self.assertEqual(prod_retained[0]["short_name"], "ConnectBlock_0")
        self.assertEqual(prod_retained[0]["rpc_name"], "submitblock")
        for fn in result["changed_functions"]:
            self.assertLessEqual(len(fn["snippet"]), MAX_SNIPPET_CHARS)

        self.assertEqual(len(result["changed_string_literals"]), MAX_STRING_LITERALS)
        self.assertEqual(len(result["candidate_tests"]["unit"]), MAX_CANDIDATES_PER_CATEGORY)
        # First unit candidate must be 'direct' with highest score.
        self.assertEqual(result["candidate_tests"]["unit"][0]["strength"], "direct")
        self.assertEqual(result["affected_classes"], ["Chainstate", "validation_tests"])

    def test_imports_stub_mutation_planner_from_sys_modules(self) -> None:
        fake_pkg = types.ModuleType("mutation_planner")
        fake_analysis = types.ModuleType("mutation_planner.analysis")
        fake_analysis.PlannerConfig = FakePlannerConfig  # type: ignore[attr-defined]
        fake_analysis.build_context = lambda repo, base, head, meta, cfg: {  # type: ignore[attr-defined]
            "analysis_complete": True,
            "file_counts_by_class": {"doc": 1},
            "changed_functions": [],
            "candidate_tests": {},
        }
        prev_pkg = sys.modules.get("mutation_planner")
        prev_analysis = sys.modules.get("mutation_planner.analysis")
        sys.modules["mutation_planner"] = fake_pkg
        sys.modules["mutation_planner.analysis"] = fake_analysis
        try:
            res = StaticAnalyzer().analyze("/tmp/repo", "1" * 40, "2" * 40)
            self.assertTrue(res["analysis_complete"])
            self.assertFalse(res["has_prod_cpp_changes"])
            self.assertEqual(res["changed_prod_functions_count"], 0)
        finally:
            if prev_pkg is None:
                sys.modules.pop("mutation_planner", None)
            else:
                sys.modules["mutation_planner"] = prev_pkg
            if prev_analysis is None:
                sys.modules.pop("mutation_planner.analysis", None)
            else:
                sys.modules["mutation_planner.analysis"] = prev_analysis


    def test_upstream_nested_mutation_context_schema(self) -> None:
        """Regression: extract nested production_files, LineRange, Enum, evidence, and PRMetadata."""
        from enum import Enum

        class FileClass(str, Enum):
            production_cpp = "production_cpp"
            test_source = "test_source"

        class TestCategory(str, Enum):
            unit = "unit"
            functional = "functional"
            fuzz = "fuzz"

        class Relationship(str, Enum):
            direct_symbol_reference = "direct_symbol_reference"

        @dataclass
        class LineRange:
            start: int
            end: int

        @dataclass
        class ContextLimits:
            max_call_depth: int = 8
            max_candidates_per_file: int = 40

        @dataclass
        class PlannerConfig:
            limits: ContextLimits

        @dataclass
        class PRMetadata:
            number: int | None = None
            title: str | None = None
            description: str | None = None

        @dataclass
        class ChangedFile:
            path: str
            classification: FileClass

        @dataclass
        class ChangedFunction:
            name: str
            short_name: str
            enclosing_scope: list[str]
            kind: str
            start_line: int
            end_line: int
            changed_lines: list[LineRange]
            rpc_name: str | None
            snippet: str

        @dataclass
        class SourceFileContext:
            path: str
            classification: FileClass
            functions: list[ChangedFunction]
            unattributed_changed_lines: list[LineRange]
            affected_classes: list[str]
            changed_string_literals: list[str]

        @dataclass
        class Evidence:
            id: str
            description: str

        @dataclass
        class Candidate:
            source_file: str
            test_id: str
            category: TestCategory
            relationships: list[Relationship]
            strength: str
            score: float
            evidence: list[str]

        @dataclass
        class MutationContext:
            changed_files: list[ChangedFile]
            production_files: list[SourceFileContext]
            evidence: list[Evidence]
            candidates: list[Candidate]
            analysis_complete: bool = True
            analysis_limitations: list[str] = None  # type: ignore[assignment]
            warnings: list[str] = None  # type: ignore[assignment]

        captured: dict[str, object] = {}

        def fake_build_context(repo, base, head, pr, cfg):
            captured["pr"] = pr
            captured["cfg"] = cfg
            return MutationContext(
                changed_files=[
                    ChangedFile("src/txmempool.cpp", FileClass.production_cpp),
                    ChangedFile("test/functional/mempool_limit.py", FileClass.test_source),
                ],
                production_files=[
                    SourceFileContext(
                        path="src/txmempool.cpp",
                        classification=FileClass.production_cpp,
                        functions=[
                            ChangedFunction(
                                name="CTxMemPool::TrimToSize",
                                short_name="TrimToSize",
                                enclosing_scope=["CTxMemPool"],
                                kind="method",
                                start_line=100,
                                end_line=140,
                                changed_lines=[LineRange(110, 112)],
                                rpc_name=None,
                                snippet="void CTxMemPool::TrimToSize() {}",
                            )
                        ],
                        unattributed_changed_lines=[LineRange(12, 13)],
                        affected_classes=["CTxMemPool"],
                        changed_string_literals=["mempool full"],
                    )
                ],
                evidence=[Evidence("ev-1", "mempool_tests references TrimToSize")],
                candidates=[
                    Candidate(
                        source_file="src/txmempool.cpp",
                        test_id="mempool_tests",
                        category=TestCategory.unit,
                        relationships=[Relationship.direct_symbol_reference],
                        strength="direct",
                        score=0.95,
                        evidence=["ev-1"],
                    )
                ],
                analysis_complete=True,
                analysis_limitations=[],
                warnings=[],
            )

        fake_pkg = types.ModuleType("mutation_planner")
        fake_analysis = types.ModuleType("mutation_planner.analysis")
        fake_config = types.ModuleType("mutation_planner.config")
        fake_schemas = types.ModuleType("mutation_planner.schemas")
        fake_analysis.build_context = fake_build_context  # type: ignore[attr-defined]
        fake_config.PlannerConfig = PlannerConfig  # type: ignore[attr-defined]
        fake_config.ContextLimits = ContextLimits  # type: ignore[attr-defined]
        fake_schemas.PRMetadata = PRMetadata  # type: ignore[attr-defined]

        saved = {
            k: sys.modules.get(k)
            for k in (
                "mutation_planner",
                "mutation_planner.analysis",
                "mutation_planner.config",
                "mutation_planner.schemas",
            )
        }
        sys.modules["mutation_planner"] = fake_pkg
        sys.modules["mutation_planner.analysis"] = fake_analysis
        sys.modules["mutation_planner.config"] = fake_config
        sys.modules["mutation_planner.schemas"] = fake_schemas
        try:
            res = StaticAnalyzer().analyze(
                "/tmp/repo",
                "1" * 40,
                "2" * 40,
                pr_meta={"number": 42, "title": "Fix TrimToSize"},
            )
        finally:
            for k, old in saved.items():
                if old is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = old

        self.assertIsInstance(captured["pr"], PRMetadata)
        self.assertEqual(captured["pr"].number, 42)
        self.assertIsInstance(captured["cfg"], PlannerConfig)
        self.assertEqual(captured["cfg"].limits.max_call_depth, 8)
        self.assertEqual(res["file_counts_by_class"], {"production_cpp": 1, "test_source": 1})
        self.assertTrue(res["has_prod_cpp_changes"])
        self.assertEqual(res["changed_prod_functions_count"], 1)
        self.assertEqual(res["changed_functions"][0]["file"], "src/txmempool.cpp")
        self.assertEqual(res["changed_functions"][0]["enclosing_scope"], "CTxMemPool")
        self.assertEqual(res["changed_functions"][0]["changed_lines"], [110, 111, 112])
        self.assertEqual(res["affected_classes"], ["CTxMemPool"])
        self.assertEqual(res["changed_string_literals"], ["mempool full"])
        self.assertEqual(res["candidate_tests"]["unit"][0]["test_id"], "mempool_tests")
        self.assertEqual(
            res["candidate_tests"]["unit"][0]["relationships"],
            ["direct_symbol_reference"],
        )
        self.assertIn("TrimToSize", res["candidate_tests"]["unit"][0]["evidence"])
        self.assertEqual(res["unattributed_changes"][0]["lines"], [12, 13])


class TestExtractInTreeCallers(unittest.TestCase):
    def _make_git_dir(self, tmp: str) -> Path:
        root = Path(tmp)
        (root / ".git").mkdir()
        return root

    def test_fails_open_on_missing_or_non_git_repo(self) -> None:
        fns = [
            {
                "file": "src/validation.cpp",
                "name": "ConnectBlock",
                "enclosing_scope": "Chainstate",
                "start_line": 10,
                "end_line": 30,
            }
        ]
        self.assertEqual(extract_in_tree_callers(Path("/nonexistent/path/xyz"), "a" * 40, fns), [])
        with tempfile.TemporaryDirectory() as tmp:
            # Exists as directory, but has no .git entry.
            self.assertEqual(extract_in_tree_callers(Path(tmp), "a" * 40, fns), [])

    def test_filters_invalid_symbols_and_caps_at_max_symbols(self) -> None:
        fns = [
            {"file": "src/test/foo_tests.cpp", "name": "TestOnlyHelper", "enclosing_scope": "", "start_line": 1, "end_line": 5},
            {"file": "src/fuzz/tx.cpp", "name": "FuzzOnlyHelper", "enclosing_scope": "", "start_line": 1, "end_line": 5},
            {"file": "src/bench/coin.cpp", "name": "BenchOnlyHelper", "enclosing_scope": "", "start_line": 1, "end_line": 5},
            {"file": "src/wallet/wallet.cpp", "name": "CWallet::CWallet", "enclosing_scope": "CWallet", "start_line": 10, "end_line": 20},
            {"file": "src/wallet/wallet.cpp", "name": "CWallet::~CWallet()", "enclosing_scope": "CWallet", "start_line": 21, "end_line": 25},
            {"file": "src/amount.h", "name": "CAmount::operator+=", "enclosing_scope": "CAmount", "start_line": 30, "end_line": 35},
            {"file": "src/amount.h", "name": "Foo::operator()", "enclosing_scope": "Foo", "start_line": 36, "end_line": 40},
            {"file": "src/util.cpp", "name": "Run", "enclosing_scope": "", "start_line": 41, "end_line": 45},
            {"file": "src/util.cpp", "name": "ToString", "enclosing_scope": "", "start_line": 46, "end_line": 50},
            {"file": "src/util.cpp", "name": "Handle", "enclosing_scope": "", "start_line": 51, "end_line": 55},
            {"file": "src/util.cpp", "name": "init", "enclosing_scope": "", "start_line": 56, "end_line": 60},
            {"file": "src/util.cpp", "name": "bad-ident", "enclosing_scope": "", "start_line": 61, "end_line": 65},
            {"file": "src/util.cpp", "name": "bad$ident", "enclosing_scope": "", "start_line": 66, "end_line": 70},
        ]
        # Add 12 valid unique production symbols (plus 1 duplicate) -> must cap at 10.
        for i in range(12):
            fns.append(
                {
                    "file": "src/node/blockstorage.cpp",
                    "name": f"BlockStorage::ProcessBlock_{i}<int>(const CBlock&)",
                    "enclosing_scope": "BlockStorage",
                    "start_line": 100 + i * 10,
                    "end_line": 108 + i * 10,
                }
            )
        fns.append(
            {
                "file": "src/node/blockstorage.cpp",
                "name": "OtherClass::ProcessBlock_0",
                "enclosing_scope": "OtherClass",
                "start_line": 500,
                "end_line": 510,
            }
        )

        seen_cmds: list[list[str]] = []

        def fake_run_git(args, *, cwd, timeout_s=600.0, check=True, **kwargs):
            seen_cmds.append(list(args))
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_git_dir(tmp)
            with mock.patch("bitcoin_audit_worker.static_analyzer.run_git", side_effect=fake_run_git):
                res = extract_in_tree_callers(repo, "a" * 40, fns)

        self.assertEqual(len(res), MAX_CALLER_SYMBOLS)
        self.assertEqual(
            [entry["symbol"] for entry in res],
            [f"ProcessBlock_{i}" for i in range(MAX_CALLER_SYMBOLS)],
        )
        self.assertEqual(res[0]["qualified_name"], "BlockStorage::ProcessBlock_0")
        for entry in res:
            self.assertEqual(entry["total_hits"], 0)
            self.assertFalse(entry["high_fanout"])
            self.assertEqual(entry["sites"], [])
            self.assertEqual(entry["subsystem_counts"], {})
        self.assertEqual(len(seen_cmds), MAX_CALLER_SYMBOLS)
        self.assertEqual(
            seen_cmds[0],
            ["grep", "-n", "-w", "-F", "--", "ProcessBlock_0", "a" * 40, "--", "src/"],
        )

    def test_excludes_own_definition_span_partitions_prod_test_and_truncates(self) -> None:
        head_sha = "b" * 40
        fns = [
            {
                "file": "src/validation.cpp",
                "name": "Chainstate::ConnectBlock",
                "enclosing_scope": "Chainstate",
                "start_line": 100,
                "end_line": 140,
            },
            {
                # Second overload/definition span in another file must also be excluded.
                "file": "src/node/chain.cpp",
                "name": "ConnectBlock",
                "enclosing_scope": "",
                "start_line": 50,
                "end_line": 60,
            },
        ]
        long_call = "    " + ("x" * 110) + "  ConnectBlock(block);"
        grep_out = "\n".join(
            [
                f"{head_sha}:src/validation.cpp:100:bool Chainstate::ConnectBlock(CBlock& block) {{",
                f"{head_sha}:src/validation.cpp:125:    // inside own definition span",
                f"{head_sha}:src/node/chain.cpp:55:    // inside second definition span",
                f"{head_sha}:src/test/validation_tests.cpp:42:    BOOST_CHECK(ConnectBlock(b));",
                f"{head_sha}:src/validation.cpp:350:    if (!ConnectBlock(block)) return false;",
                f"{head_sha}:src/node/miner.cpp:88:{long_call}",
            ]
        )

        def fake_run_git(args, *, cwd, timeout_s=600.0, check=True, **kwargs):
            return subprocess.CompletedProcess(args=args, returncode=0, stdout=grep_out, stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_git_dir(tmp)
            with mock.patch("bitcoin_audit_worker.static_analyzer.run_git", side_effect=fake_run_git):
                res = extract_in_tree_callers(repo, head_sha, fns)

        self.assertEqual(len(res), 1)
        item = res[0]
        self.assertEqual(item["symbol"], "ConnectBlock")
        self.assertEqual(item["total_hits"], 3)
        self.assertEqual(item["prod_hits"], 2)
        self.assertEqual(item["test_hits"], 1)
        self.assertFalse(item["high_fanout"])
        self.assertEqual(item["subsystem_counts"], {})

        sites = item["sites"]
        self.assertEqual(len(sites), 3)
        # Production sites must come before test sites.
        self.assertEqual(sites[0]["file"], "src/validation.cpp")
        self.assertEqual(sites[0]["line"], 350)
        self.assertFalse(sites[0]["is_test"])
        self.assertEqual(sites[1]["file"], "src/node/miner.cpp")
        self.assertEqual(sites[1]["line"], 88)
        self.assertFalse(sites[1]["is_test"])
        self.assertEqual(len(sites[1]["text"]), MAX_CALLER_LINE_CHARS)
        self.assertEqual(sites[2]["file"], "src/test/validation_tests.cpp")
        self.assertEqual(sites[2]["line"], 42)
        self.assertTrue(sites[2]["is_test"])

    def test_high_fanout_summarizes_top_6_subsystems(self) -> None:
        head_sha = "c" * 40
        fns = [
            {
                "file": "src/validation.cpp",
                "name": "GetTransaction",
                "enclosing_scope": "",
                "start_line": 10,
                "end_line": 20,
            }
        ]
        # Build > 15 hits across 7 subsystems (src/, src/node/, src/wallet/, src/test/, src/rpc/, src/net/, src/index/).
        lines = []
        subsystem_files = [
            ("src/node/block.cpp", 5),
            ("src/wallet/spend.cpp", 4),
            ("src/validation.cpp", 3),  # top-level src/
            ("src/test/tx_tests.cpp", 3),
            ("src/rpc/rawtransaction.cpp", 2),
            ("src/net_processing.cpp", 0),
            ("src/index/txindex.cpp", 2),
            ("src/script/interpreter.cpp", 1),
        ]
        line_num = 100
        for path, count in subsystem_files:
            for _ in range(count):
                lines.append(f"{head_sha}:{path}:{line_num}:  GetTransaction(hash);")
                line_num += 1
        self.assertGreater(len(lines), MAX_INLINE_CALLER_SITES)

        def fake_run_git(args, *, cwd, timeout_s=600.0, check=True, **kwargs):
            return subprocess.CompletedProcess(
                args=args, returncode=0, stdout="\n".join(lines), stderr=""
            )

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_git_dir(tmp)
            with mock.patch("bitcoin_audit_worker.static_analyzer.run_git", side_effect=fake_run_git):
                res = extract_in_tree_callers(repo, head_sha, fns)

        self.assertEqual(len(res), 1)
        item = res[0]
        self.assertTrue(item["high_fanout"])
        self.assertEqual(item["sites"], [])
        self.assertEqual(item["total_hits"], 20)
        self.assertEqual(item["prod_hits"], 17)
        self.assertEqual(item["test_hits"], 3)
        self.assertEqual(len(item["subsystem_counts"]), 6)
        self.assertEqual(
            item["subsystem_counts"],
            {
                "src/node/": 5,
                "src/wallet/": 4,
                "src/": 3,
                "src/test/": 3,
                "src/index/": 2,
                "src/rpc/": 2,
            },
        )

    def test_fails_open_on_git_grep_timeout_or_error_exit(self) -> None:
        fns = [
            {
                "file": "src/validation.cpp",
                "name": "CheckFinalTx",
                "enclosing_scope": "",
                "start_line": 10,
                "end_line": 20,
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_git_dir(tmp)
            with mock.patch(
                "bitcoin_audit_worker.static_analyzer.run_git",
                side_effect=subprocess.TimeoutExpired(cmd="git", timeout=5.0),
            ):
                self.assertEqual(extract_in_tree_callers(repo, "d" * 40, fns), [])

            with mock.patch(
                "bitcoin_audit_worker.static_analyzer.run_git",
                return_value=subprocess.CompletedProcess(
                    args=["git"], returncode=128, stdout="", stderr="fatal: bad object"
                ),
            ):
                self.assertEqual(extract_in_tree_callers(repo, "d" * 40, fns), [])

    def test_static_analyzer_analyze_wires_in_tree_callers_with_real_git_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src" / "node").mkdir(parents=True)
            (repo / "src" / "test").mkdir(parents=True)
            (repo / "src" / "validation.cpp").write_text(
                "bool ValidateSpecialTx(int x) {\n    return x > 0;\n}\n",
                encoding="utf-8",
            )
            (repo / "src" / "node" / "miner.cpp").write_text(
                "bool MineOne() {\n    return ValidateSpecialTx(1);\n}\n",
                encoding="utf-8",
            )
            (repo / "src" / "test" / "val_tests.cpp").write_text(
                "void TestIt() {\n    ValidateSpecialTx(2);\n}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            def fake_build_context(r, base, head, meta, cfg):
                return FakeContext(
                    analysis_complete=True,
                    analysis_limitations=[],
                    warnings=[],
                    file_counts_by_class={"production_cpp": 1},
                    changed_functions=[
                        FakeChangedFn(
                            file="src/validation.cpp",
                            name="ValidateSpecialTx",
                            enclosing_scope="",
                            kind="function_definition",
                            start_line=1,
                            end_line=3,
                            changed_lines=[2],
                            rpc_name="",
                            snippet="bool ValidateSpecialTx(int x) { return x > 0; }",
                        )
                    ],
                    changed_string_literals=[],
                    candidate_tests={"unit": [], "functional": [], "fuzz": []},
                    unattributed_changes=[],
                )

            analyzer = StaticAnalyzer(
                build_context_fn=fake_build_context,
                planner_config_cls=FakePlannerConfig,
            )
            res = analyzer.analyze(repo, head_sha, head_sha)
            self.assertTrue(res["has_prod_cpp_changes"])
            self.assertEqual(len(res["in_tree_callers"]), 1)
            caller = res["in_tree_callers"][0]
            self.assertEqual(caller["symbol"], "ValidateSpecialTx")
            self.assertEqual(caller["total_hits"], 2)
            self.assertEqual(caller["prod_hits"], 1)
            self.assertEqual(caller["test_hits"], 1)
            self.assertEqual(caller["sites"][0]["file"], "src/node/miner.cpp")
            self.assertEqual(caller["sites"][0]["line"], 2)
            self.assertEqual(caller["sites"][1]["file"], "src/test/val_tests.cpp")
            self.assertEqual(caller["sites"][1]["line"], 2)


if __name__ == "__main__":
    unittest.main()
