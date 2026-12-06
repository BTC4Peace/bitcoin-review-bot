"""Tests for static_analyzer defensive extraction and bounding."""

from __future__ import annotations

import json
import sys
import types
import unittest
from dataclasses import dataclass
from pathlib import Path

from bitcoin_audit_worker.static_analyzer import (
    MAX_CANDIDATES_PER_CATEGORY,
    MAX_CHANGED_FUNCTIONS,
    MAX_SNIPPET_CHARS,
    MAX_STRING_LITERALS,
    StaticAnalyzer,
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


if __name__ == "__main__":
    unittest.main()
