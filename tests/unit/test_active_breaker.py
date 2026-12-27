"""Unit tests for Phase 3b proactive Active Breaker."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bitcoin_review_bot.active_breaker import (
    _build_active_breaker_user_content,
    _extract_prioritized_audit_excerpt,
    is_active_breaker_eligible,
    is_high_risk_cpp_path,
    is_production_cpp_path,
    merge_repro_and_breaker_summaries,
    parse_active_breaker_json,
    resolve_active_breaker_max_probes,
    run_active_breaker_loop,
)
from bitcoin_review_bot.backends.base import ReviewerBackend, StageRequest, StageResult
from bitcoin_review_bot.config import BackendConfig, BotConfig, PipelineConfig, RepositoryConfig
from bitcoin_review_bot.models import (
    DiffPayload,
    DynamicVerificationResult,
    PreflightResult,
    PullRequestInfo,
    ReproFindingResult,
    ReproVerificationSummary,
    TokenUsage,
    WorkerReproResult,
)


class _StubBackend(ReviewerBackend):
    def __init__(self, name: str, responses: list[StageResult]) -> None:
        self._name = name
        self._responses = list(responses)
        self.requests: list[StageRequest] = []

    @property
    def name(self) -> str:
        return self._name

    def run_stage(self, request: StageRequest) -> StageResult:
        self.requests.append(request)
        if not self._responses:
            raise AssertionError(f"Unexpected extra LLM call on {self._name}: {request.stage_name}")
        return self._responses.pop(0)

    def check_credits(self, *, force: bool = False) -> PreflightResult:
        return PreflightResult(backend_name=self._name, ok=True, summary="ok")


class _StubWorkerClient:
    def __init__(
        self,
        responses: list[WorkerReproResult],
        *,
        diff_supported: bool | None = True,
    ) -> None:
        self._responses = list(responses)
        self._diff_supported = diff_supported
        self.calls: list[dict[str, object]] = []

    def differential_repro_supported(self) -> bool | None:
        return self._diff_supported

    def run_repro_verification(self, *args: object, **kwargs: object) -> WorkerReproResult:
        self.calls.append({"args": args, "kwargs": dict(kwargs)})
        if not self._responses:
            raise AssertionError("Unexpected extra worker repro call")
        return self._responses.pop(0)


def _make_cfg(
    tmp: Path,
    *,
    active_breaker_max_probes: int = 2,
    active_breaker_high_risk_max_probes: int = 3,
    active_breaker_max_retries: int = 1,
    active_breaker_total_budget_s: float = 1800.0,
) -> BotConfig:
    return BotConfig(
        repository=RepositoryConfig(
            owner_repo="bitcoin-v/bitcoin",
            clone_dir=tmp / "clone",
            work_dir=tmp / "work",
            queue_label="needs-audit",
            reviewed_label="reviewed",
            help_wanted_label="help-wanted",
            diff_exclude_paths=(),
            max_diff_bytes=200_000,
            max_draft_bytes=60_000,
            github_token_env="GH_TOKEN",
        ),
        pipeline=PipelineConfig(
            audit_a="agy_cli",
            audit_b="agy_cli",
            judge="agy_cli",
            repro_verifier="agy_cli",
            active_breaker="agy_cli_xhigh",
            active_breaker_enabled=True,
            active_breaker_max_probes=active_breaker_max_probes,
            active_breaker_high_risk_max_probes=active_breaker_high_risk_max_probes,
            active_breaker_max_retries=active_breaker_max_retries,
            active_breaker_total_budget_s=active_breaker_total_budget_s,
        ),
        backends={
            "agy_cli": BackendConfig(name="agy_cli", kind="agy_cli", model="gemini-4-neon-high"),
            "agy_cli_xhigh": BackendConfig(
                name="agy_cli_xhigh", kind="agy_cli", model="gemini-4-neon-xhigh"
            ),
        },
    )


def _make_pr() -> PullRequestInfo:
    return PullRequestInfo(
        number=142,
        title="refactor: tighten txgraph linearize helper",
        body="Small refactor",
        url="https://github.com/bitcoin-v/bitcoin/pull/142",
        base_ref="master",
        head_ref="mirror/pr-142",
        base_sha="a" * 40,
        head_sha="b" * 40,
        is_cross_repository=False,
        labels=(),
    )


def _make_payload(changed_files: tuple[str, ...] = ("src/util/strencodings.cpp",)) -> DiffPayload:
    return DiffPayload(
        base_sha="a" * 40,
        merge_sha="b" * 40,
        title="PR #142",
        body="Small refactor",
        diff_stat=" src/util/strencodings.cpp | 4 ++--",
        diff="--- a/src/util/strencodings.cpp\n+++ b/src/util/strencodings.cpp\n@@ -1,2 +1,2 @@\n-old\n+new\n",
        diff_mode="full",
        changed_files=changed_files,
        truncated=False,
    )


class ActiveBreakerEligibilityTests(unittest.TestCase):
    def test_production_and_high_risk_path_classification(self) -> None:
        self.assertTrue(is_production_cpp_path("src/validation.cpp"))
        self.assertTrue(is_production_cpp_path("./src/util/strencodings.h"))
        self.assertTrue(is_production_cpp_path("src\\wallet\\spend.cpp"))
        self.assertFalse(is_production_cpp_path("src/test/validation_tests.cpp"))
        self.assertFalse(is_production_cpp_path("src/wallet/test/spend_tests.cpp"))
        self.assertFalse(is_production_cpp_path("src/test/fuzz/tx_in.cpp"))
        self.assertFalse(is_production_cpp_path("src/bench/checkblock.cpp"))
        self.assertFalse(is_production_cpp_path("test/functional/feature_rbf.py"))
        self.assertFalse(is_production_cpp_path("doc/release-notes.md"))
        self.assertFalse(is_production_cpp_path("src/Makefile.am"))
        self.assertFalse(is_production_cpp_path(""))

        self.assertTrue(is_high_risk_cpp_path("src/consensus/tx_check.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/script/interpreter.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/txmempool.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/txgraph.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/net_processing.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/wallet/spend.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/crypto/sha256.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/serialize.h"))
        self.assertFalse(is_high_risk_cpp_path("src/util/strencodings.cpp"))
        self.assertFalse(is_high_risk_cpp_path("src/rpc/misc.cpp"))
        self.assertFalse(is_high_risk_cpp_path("src/test/script_tests.cpp"))

    def test_eligibility_gating_and_probe_caps(self) -> None:
        self.assertFalse(is_active_breaker_eligible(["doc/bips.md", "test/functional/p2p_ping.py"]))
        self.assertFalse(is_active_breaker_eligible(["src/test/tx_tests.cpp", "ci/lint/06_script.sh"]))
        self.assertTrue(is_active_breaker_eligible(["src/util/strencodings.cpp"]))

        iwyu_dyn = DynamicVerificationResult(ok=True, ran=False, iwyu_fast_path=True)
        self.assertFalse(is_active_breaker_eligible(["src/util/strencodings.cpp"], iwyu_dyn))

        comment_dyn = DynamicVerificationResult(ok=True, ran=False, comment_only_fast_path=True)
        self.assertFalse(is_active_breaker_eligible(["src/validation.cpp"], comment_dyn))

        text_comment_dyn = DynamicVerificationResult(
            ok=True,
            ran=False,
            summary_line="pure comment-only C++ diff: skipped heavy dynamic suites",
        )
        self.assertFalse(is_active_breaker_eligible(["src/validation.cpp"], text_comment_dyn))

        broken_build_dyn = DynamicVerificationResult(ok=True, ran=True, build_ok=False, all_passed=False)
        self.assertFalse(is_active_breaker_eligible(["src/validation.cpp"], broken_build_dyn))

        ok_dyn = DynamicVerificationResult(ok=True, ran=True, build_ok=True, all_passed=True)
        self.assertTrue(is_active_breaker_eligible(["src/validation.cpp"], ok_dyn))

        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp), active_breaker_max_probes=2, active_breaker_high_risk_max_probes=3)
            self.assertEqual(resolve_active_breaker_max_probes(cfg, ["src/util/strencodings.cpp"]), 2)
            self.assertEqual(resolve_active_breaker_max_probes(cfg, ["src/script/interpreter.cpp"]), 3)


class ActiveBreakerParserTests(unittest.TestCase):
    def test_parse_empty_probes_and_cap_enforcement(self) -> None:
        self.assertEqual(parse_active_breaker_json('{"probes": []}', max_probes=2), [])

        payload = {
            "probes": [
                {
                    "action": "skip",
                    "skip_reason": "untestable",
                    "title": "skip me",
                    "probe_kind": "assumption_falsify",
                },
                {
                    "title": "Probe 1",
                    "probe_kind": "differential",
                    "mode": "boost_unit",
                    "target_file": "src/test/util_tests.cpp",
                    "test_case_name": "audit_repro_diff_one",
                    "test_code": 'BOOST_AUTO_TEST_CASE(audit_repro_diff_one) { std::cout << "DIFF_OUT:v=1\\n"; }',
                    "differential": True,
                },
                {
                    "title": "Probe 2",
                    "probe_kind": "fuzz_gap",
                    "mode": "fuzz_input",
                    "fuzz_target": "strprintf",
                    "input_builder": "payload = b'\\x00\\x01'",
                    "differential": False,
                },
                {
                    "title": "Probe 3 exceeds cap",
                    "probe_kind": "boundary_exhaustive",
                    "mode": "functional_py",
                    "test_code": "print('hi')\n",
                },
            ]
        }
        raw = f"Here is the plan:\n```json\n{json.dumps(payload)}\n```"
        probes = parse_active_breaker_json(raw, max_probes=2, differential_supported=True)
        self.assertEqual(len(probes), 2)
        self.assertEqual(probes[0]["title"], "Probe 1")
        self.assertTrue(probes[0]["differential"])
        self.assertEqual(probes[1]["mode"], "fuzz_input")
        self.assertEqual(probes[1]["fuzz_target"], "strprintf")

    def test_parse_downgrades_differential_when_worker_unsupported(self) -> None:
        raw = json.dumps(
            {
                "probes": [
                    {
                        "title": "Refactor differential probe",
                        "probe_kind": "differential",
                        "mode": "boost_unit",
                        "target_file": "src/test/util_tests.cpp",
                        "test_case_name": "audit_repro_diff_downgrade",
                        "test_code": "BOOST_AUTO_TEST_CASE(audit_repro_diff_downgrade) {}",
                        "differential": True,
                    }
                ]
            }
        )
        probes = parse_active_breaker_json(raw, max_probes=2, differential_supported=False)
        self.assertEqual(len(probes), 1)
        self.assertFalse(probes[0]["differential"])

    def test_parse_rejects_invalid_specs(self) -> None:
        # differential=True on fuzz_input rejected
        bad_fuzz_diff = json.dumps(
            {
                "probes": [
                    {
                        "title": "Invalid fuzz diff",
                        "probe_kind": "fuzz_gap",
                        "mode": "fuzz_input",
                        "fuzz_target": "tx_in",
                        "input_builder": "payload = b'abc'",
                        "differential": True,
                    }
                ]
            }
        )
        with self.assertRaises(ValueError):
            parse_active_breaker_json(bad_fuzz_diff)

        # path traversal in boost_unit target_file rejected
        bad_target = json.dumps(
            {
                "probes": [
                    {
                        "title": "Traversal target",
                        "probe_kind": "assumption_falsify",
                        "mode": "boost_unit",
                        "target_file": "src/test/../../etc/passwd_tests.cpp",
                        "test_case_name": "audit_repro_bad_path",
                        "test_code": "BOOST_AUTO_TEST_CASE(audit_repro_bad_path) {}",
                    }
                ]
            }
        )
        with self.assertRaises(ValueError):
            parse_active_breaker_json(bad_target)

        # NUL byte in test_code rejected
        bad_nul = json.dumps(
            {
                "probes": [
                    {
                        "title": "NUL probe",
                        "probe_kind": "assumption_falsify",
                        "mode": "functional_py",
                        "test_code": "print('a\x00b')",
                    }
                ]
            }
        )
        with self.assertRaises(ValueError):
            parse_active_breaker_json(bad_nul)

        # Oversized test_code rejected
        bad_size = json.dumps(
            {
                "probes": [
                    {
                        "title": "Huge probe",
                        "probe_kind": "assumption_falsify",
                        "mode": "functional_py",
                        "test_code": "x" * 40_000,
                    }
                ]
            }
        )
        with self.assertRaises(ValueError):
            parse_active_breaker_json(bad_size)

        # Missing probes key rejected
        with self.assertRaises(ValueError):
            parse_active_breaker_json('{"action": "skip", "skip_reason": "wrong schema"}')

        # Invalid probe_kind rejected
        bad_kind = json.dumps(
            {
                "probes": [
                    {
                        "title": "Bad probe kind",
                        "probe_kind": "not_a_valid_kind",
                        "mode": "functional_py",
                        "test_code": "print('hi')\n",
                    }
                ]
            }
        )
        with self.assertRaises(ValueError):
            parse_active_breaker_json(bad_kind)


class ActiveBreakerContextTests(unittest.TestCase):
    def test_prioritized_excerpt_preserves_safety_assumptions_section(self) -> None:
        long_prefix = "## Findings\n\n" + ("No issues in helper A.\n" * 800)
        safety_section = (
            "## Safety Assumptions & Near-Misses\n\n"
            "- Assumed `ParseHex` never receives an odd-length string from caller X.\n"
        )
        body = long_prefix + "\n" + safety_section + "\n## Other\nTrailing notes.\n"
        excerpt = _extract_prioritized_audit_excerpt(body, max_bytes=4096)
        self.assertLessEqual(len(excerpt.encode("utf-8")), 4096)
        self.assertIn("Safety Assumptions & Near-Misses", excerpt)
        self.assertIn("ParseHex", excerpt)

    def test_build_user_content_includes_safety_and_already_tested(self) -> None:
        payload = _make_payload()
        audit_a = StageResult(
            stage_name="Audit A",
            backend_name="agy_cli",
            model="m",
            body="## Safety Assumptions & Near-Misses\n- Assumed non-empty vector.",
            usage=TokenUsage(),
            elapsed_s=1.0,
            rounds_used=1,
            help_wanted=False,
            ok=True,
        )
        tested = [
            ReproFindingResult(
                finding_title="Null deref in foo",
                severity="Bug",
                outcome="NOT_REPRODUCED",
                target_file="src/test/foo_tests.cpp",
            )
        ]
        content = _build_active_breaker_user_content(
            payload,
            "Triage: routine",
            max_probes=3,
            differential_supported=False,
            audit_a=audit_a,
            already_tested_results=tested,
        )
        self.assertIn("<audit_a>", content)
        self.assertIn("Assumed non-empty vector", content)
        self.assertIn("<already_tested_findings>", content)
        self.assertIn("Null deref in foo", content)
        self.assertIn("maximum probes = 3", content)
        self.assertIn("unavailable on this worker", content)


class ActiveBreakerLoopTests(unittest.TestCase):
    def test_ineligible_pr_skips_llm_completely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            backend = _StubBackend("agy_cli_xhigh", [])
            worker = _StubWorkerClient([])
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(changed_files=("doc/README.md",)),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertFalse(summary.breaker_ran)
            self.assertFalse(summary.ran)
            self.assertEqual(len(backend.requests), 0)
            self.assertEqual(len(worker.calls), 0)

    def test_clean_empty_plan_returns_zero_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            plan_res = StageResult(
                stage_name="Active Breaker",
                backend_name="agy_cli_xhigh",
                model="gemini-4-neon-xhigh",
                body='{"probes": []}',
                usage=TokenUsage(prompt=500, completion=20, total=520),
                elapsed_s=2.5,
                rounds_used=2,
                help_wanted=False,
                ok=True,
            )
            backend = _StubBackend("agy_cli_xhigh", [plan_res])
            worker = _StubWorkerClient([])
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertTrue(summary.breaker_ran)
            self.assertFalse(summary.ran)
            self.assertEqual(summary.breaker_probes_planned, 0)
            self.assertEqual(summary.breaker_probes_executed, 0)
            self.assertEqual(summary.breaker_hits_count, 0)
            self.assertEqual(summary.breaker_usage.total, 520)
            self.assertTrue(summary.breaker_ok)

    def test_clean_probes_and_seed_harvest_have_zero_hits_and_zero_disproved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Differential equivalence check",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/util_tests.cpp",
                            "test_case_name": "audit_repro_diff_eq",
                            "test_code": 'BOOST_AUTO_TEST_CASE(audit_repro_diff_eq){ std::cout << "DIFF_OUT:x=1\\n"; }',
                            "differential": True,
                        },
                        {
                            "title": "Fuzz gap probe on strprintf",
                            "probe_kind": "fuzz_gap",
                            "mode": "fuzz_input",
                            "fuzz_target": "strprintf",
                            "input_builder": "payload = b'\\x01\\x02'",
                        },
                    ]
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(prompt=1000, completion=200, total=1200),
                        elapsed_s=4.0,
                        rounds_used=3,
                        help_wanted=False,
                        ok=True,
                    )
                ],
            )
            worker = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="DIFFERENTIAL_EQUIVALENT",
                        mode="boost_unit",
                        target_file="src/test/util_tests.cpp",
                        test_case_name="audit_repro_diff_eq",
                        head_passed=True,
                        base_ran=True,
                        base_passed=True,
                        differential=True,
                        elapsed_s=6.0,
                    ),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="NOT_REPRODUCED",
                        mode="fuzz_input",
                        fuzz_target="strprintf",
                        head_passed=True,
                        seed_harvested=True,
                        elapsed_s=3.0,
                    ),
                ]
            )
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertTrue(summary.ran)
            self.assertTrue(summary.breaker_ran)
            self.assertEqual(summary.breaker_probes_planned, 2)
            self.assertEqual(summary.breaker_probes_executed, 2)
            self.assertEqual(summary.breaker_hits_count, 0)
            self.assertEqual(summary.breaker_seeds_harvested, 1)
            self.assertEqual(summary.disproved_count, 0)
            self.assertEqual(summary.verified_count, 0)
            self.assertFalse(summary.security_hold)
            self.assertTrue(worker.calls[0]["kwargs"]["differential"])
            self.assertFalse(worker.calls[0]["kwargs"]["harvest_fuzz_seed"])
            self.assertFalse(worker.calls[1]["kwargs"]["differential"])
            self.assertTrue(worker.calls[1]["kwargs"]["harvest_fuzz_seed"])

    def test_non_consensus_differential_divergence_does_not_false_hold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "ParseHex whitespace divergence",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/util_tests.cpp",
                            "test_case_name": "audit_repro_diff_div",
                            "test_code": 'BOOST_AUTO_TEST_CASE(audit_repro_diff_div){ std::cout << "DIFF_OUT:r=1\\n"; }',
                            "differential": True,
                            "security_sensitive": False,
                        }
                    ]
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(total=500),
                        elapsed_s=2.0,
                        rounds_used=2,
                        help_wanted=False,
                        ok=True,
                    )
                ],
            )
            worker = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="DIFFERENTIAL_DIVERGENCE",
                        mode="boost_unit",
                        target_file="src/test/util_tests.cpp",
                        test_case_name="audit_repro_diff_div",
                        head_passed=True,
                        base_ran=True,
                        base_passed=True,
                        differential=True,
                        deterministic_security_sensitive=False,
                        head_output_tail="DIFF_OUT:r=1",
                        base_output_tail="DIFF_OUT:r=0",
                        elapsed_s=5.0,
                    )
                ]
            )
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(changed_files=("src/util/strencodings.cpp",)),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertEqual(summary.breaker_hits_count, 1)
            self.assertEqual(summary.verified_count, 1)
            self.assertFalse(summary.security_hold)
            self.assertEqual(summary.results[0].source, "active_breaker")
            self.assertEqual(summary.results[0].probe_kind, "differential")
            self.assertTrue(summary.results[0].differential)

    def test_consensus_or_crash_hit_triggers_security_hold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Script consensus split on OP_CHECKMULTISIG",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/script_tests.cpp",
                            "test_case_name": "audit_repro_script_split",
                            "test_code": 'BOOST_AUTO_TEST_CASE(audit_repro_script_split){ std::cout << "DIFF_OUT:ok=1\\n"; }',
                            "differential": True,
                            "security_sensitive": False,
                        }
                    ]
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(total=500),
                        elapsed_s=2.0,
                        rounds_used=2,
                        help_wanted=False,
                        ok=True,
                    )
                ],
            )
            worker = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="DIFFERENTIAL_DIVERGENCE",
                        mode="boost_unit",
                        target_file="src/test/script_tests.cpp",
                        test_case_name="audit_repro_script_split",
                        head_passed=True,
                        base_ran=True,
                        base_passed=True,
                        differential=True,
                        deterministic_security_sensitive=True,
                        deterministic_security_reason="Differential behavioral divergence in consensus/script/crypto",
                        elapsed_s=5.0,
                    )
                ]
            )
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(changed_files=("src/script/interpreter.cpp",)),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertEqual(summary.breaker_hits_count, 1)
            self.assertTrue(summary.security_hold)
            self.assertTrue(summary.results[0].security_sensitive)
            self.assertIn("consensus/script/crypto", summary.security_hold_reasons[0])

    def test_compile_fix_retry_succeeds_and_preserves_differential(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp), active_breaker_max_retries=1)
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Off-by-one crash in helper",
                            "probe_kind": "assumption_falsify",
                            "mode": "boost_unit",
                            "target_file": "src/test/util_tests.cpp",
                            "test_case_name": "audit_repro_off_by_one",
                            "test_code": "BOOST_AUTO_TEST_CASE(audit_repro_off_by_one){ missing_sym(); }",
                            "differential": True,
                        }
                    ]
                }
            )
            fix_json = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/util_tests.cpp",
                    "test_case_name": "audit_repro_off_by_one",
                    "test_code": "BOOST_AUTO_TEST_CASE(audit_repro_off_by_one){ BOOST_CHECK(false); }",
                    "security_sensitive": False,
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(total=400),
                        elapsed_s=2.0,
                        rounds_used=2,
                        help_wanted=False,
                        ok=True,
                    ),
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=fix_json,
                        usage=TokenUsage(total=300),
                        elapsed_s=1.5,
                        rounds_used=1,
                        help_wanted=False,
                        ok=True,
                    ),
                ],
            )
            worker = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="COMPILE_ERROR",
                        mode="boost_unit",
                        head_compile_ok=False,
                        head_error_tail="error: use of undeclared identifier 'missing_sym'",
                        elapsed_s=2.0,
                    ),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="REPRODUCED_REGRESSION",
                        mode="boost_unit",
                        target_file="src/test/util_tests.cpp",
                        test_case_name="audit_repro_off_by_one",
                        head_compile_ok=True,
                        head_passed=False,
                        base_ran=True,
                        base_compile_ok=True,
                        base_passed=True,
                        differential=True,
                        elapsed_s=4.0,
                    ),
                ]
            )
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertEqual(len(backend.requests), 2)
            self.assertEqual(len(worker.calls), 2)
            self.assertTrue(worker.calls[1]["kwargs"]["differential"])
            self.assertEqual(summary.breaker_probes_executed, 1)
            self.assertEqual(summary.breaker_hits_count, 1)
            self.assertEqual(summary.results[0].attempts, 2)
            self.assertEqual(summary.results[0].outcome, "REPRODUCED_REGRESSION")
            self.assertEqual(summary.breaker_usage.total, 700)

    def test_deduplicates_already_tested_reactive_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Integer overflow in DecodeBase64 length check",
                            "probe_kind": "assumption_falsify",
                            "mode": "boost_unit",
                            "target_file": "src/test/util_tests.cpp",
                            "test_case_name": "audit_repro_dup_check",
                            "test_code": "BOOST_AUTO_TEST_CASE(audit_repro_dup_check){}",
                        }
                    ]
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(total=200),
                        elapsed_s=1.0,
                        rounds_used=1,
                        help_wanted=False,
                        ok=True,
                    )
                ],
            )
            worker = _StubWorkerClient([])
            already = [
                ReproFindingResult(
                    finding_title="Integer overflow in DecodeBase64 length check",
                    severity="Bug",
                    target_file="src/test/util_tests.cpp",
                    outcome="NOT_REPRODUCED",
                )
            ]
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
                already_tested_results=already,
            )
            self.assertEqual(len(worker.calls), 0)
            self.assertEqual(summary.breaker_probes_planned, 1)
            self.assertEqual(summary.breaker_probes_executed, 0)
            self.assertEqual(summary.results[0].outcome, "SKIPPED")

    def test_budget_exhaustion_mid_loop_skips_remaining_probes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp), active_breaker_total_budget_s=10.0)
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Probe A",
                            "probe_kind": "boundary_exhaustive",
                            "mode": "functional_py",
                            "test_code": "print('a')\n",
                        },
                        {
                            "title": "Probe B",
                            "probe_kind": "boundary_exhaustive",
                            "mode": "functional_py",
                            "test_code": "print('b')\n",
                        },
                    ]
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(total=200),
                        elapsed_s=1.0,
                        rounds_used=1,
                        help_wanted=False,
                        ok=True,
                    )
                ],
            )
            worker = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="NOT_REPRODUCED",
                        mode="functional_py",
                        head_passed=True,
                        elapsed_s=9.0,
                    )
                ]
            )
            # Monotonic sequence: deadline=100+10=110; rem_plan=10; rem_probe1=8; probe1_start=102;
            # rem_attempt1=8; probe1_end=111 -> rem_probe2=-1 (exhausted!)
            times = iter([100.0, 100.0, 102.0, 102.0, 102.0, 111.0, 111.0, 111.0])
            with patch("bitcoin_review_bot.active_breaker.time.monotonic", side_effect=lambda: next(times, 115.0)):
                summary = run_active_breaker_loop(
                    cfg,
                    _make_pr(),
                    _make_payload(),
                    "Triage: routine",
                    breaker_backend=backend,
                    worker_client=worker,
                )
            self.assertEqual(len(worker.calls), 1)
            self.assertEqual(summary.breaker_probes_executed, 1)
            self.assertEqual(summary.results[0].outcome, "NOT_REPRODUCED")
            self.assertEqual(summary.results[1].outcome, "SKIPPED")
            self.assertIn("budget exhausted", summary.results[1].head_summary)

    def test_security_flagged_timeout_counts_as_hit_and_holds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Quadratic CPU DoS in txgraph",
                            "probe_kind": "assumption_falsify",
                            "mode": "boost_unit",
                            "target_file": "src/test/txgraph_tests.cpp",
                            "test_case_name": "audit_repro_dos_timeout",
                            "test_code": "BOOST_AUTO_TEST_CASE(audit_repro_dos_timeout){}",
                            "security_sensitive": True,
                            "security_reason": "Remote P2P CPU DoS",
                        }
                    ]
                }
            )
            backend = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=plan_json,
                        usage=TokenUsage(total=200),
                        elapsed_s=1.0,
                        rounds_used=1,
                        help_wanted=False,
                        ok=True,
                    )
                ],
            )
            worker = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="TIMEOUT",
                        mode="boost_unit",
                        head_timed_out=True,
                        elapsed_s=180.0,
                    )
                ]
            )
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                _make_payload(changed_files=("src/txgraph.cpp",)),
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertEqual(summary.breaker_hits_count, 1)
            self.assertTrue(summary.security_hold)
            self.assertIn("Remote P2P CPU DoS", summary.security_hold_reasons[0])

    def test_compile_fix_enforces_safety_rounds_diff_reminder_and_fuzz_mode_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_cfg = _make_cfg(Path(tmp), active_breaker_max_retries=1)
            cfg = BotConfig(
                repository=base_cfg.repository,
                pipeline=PipelineConfig(
                    audit_a="agy_cli",
                    audit_b="agy_cli",
                    judge="agy_cli",
                    repro_verifier="agy_cli",
                    repro_max_rounds=8,
                    active_breaker="agy_cli_xhigh",
                    active_breaker_enabled=True,
                    active_breaker_max_retries=1,
                    active_breaker_max_rounds=4,
                ),
                backends=base_cfg.backends,
            )
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Differential probe hitting compile error",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/util_tests.cpp",
                            "test_case_name": "audit_repro_fix_safe",
                            "test_code": "bad_call();",
                            "differential": True,
                        }
                    ]
                }
            )
            # 1. Unsafe include traversal in compile-fix JSON is rejected before calling worker again
            bad_fix_json = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/util_tests.cpp",
                    "test_case_name": "audit_repro_fix_safe",
                    "includes": ['#include "../secret.h"'],
                    "test_code": 'std::cout << "DIFF_OUT:x=1\\n";',
                    "security_sensitive": False,
                }
            )
            backend_bad = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", bad_fix_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_bad = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True, ran=True, outcome="COMPILE_ERROR", mode="boost_unit",
                        head_compile_ok=False, head_error_tail="undeclared identifier",
                    )
                ]
            )
            sum_bad = run_active_breaker_loop(
                cfg, _make_pr(), _make_payload(), "Triage: routine",
                breaker_backend=backend_bad, worker_client=worker_bad,
            )
            self.assertEqual(len(worker_bad.calls), 1)  # rejected before second worker call
            self.assertEqual(backend_bad.requests[1].max_rounds, 4)  # min(repro_max_rounds=8, active_breaker_max_rounds=4)
            self.assertIn("DIFF_OUT:", backend_bad.requests[1].user_content)
            self.assertFalse(sum_bad.breaker_ok)
            self.assertEqual(sum_bad.results[0].outcome, "INCONCLUSIVE")
            self.assertIn("include is unsafe", sum_bad.results[0].head_summary)

            # 2. Switching mode from boost_unit (differential=True) to fuzz_input mid-retry drops differential & enables seed harvest
            fuzz_fix_json = json.dumps(
                {
                    "action": "run",
                    "mode": "fuzz_input",
                    "fuzz_target": "strprintf",
                    "input_builder": "def build_input(fdp):\n    return b'abc'\n",
                    "security_sensitive": False,
                }
            )
            backend_sw = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", fuzz_fix_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_sw = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True, ran=True, outcome="COMPILE_ERROR", mode="boost_unit",
                        head_compile_ok=False, head_error_tail="compile err",
                    ),
                    WorkerReproResult(
                        ok=True, ran=True, outcome="NOT_REPRODUCED", mode="fuzz_input",
                        fuzz_target="strprintf", head_passed=True, seed_harvested=True,
                    ),
                ]
            )
            sum_sw = run_active_breaker_loop(
                cfg, _make_pr(), _make_payload(), "Triage: routine",
                breaker_backend=backend_sw, worker_client=worker_sw,
            )
            self.assertEqual(len(worker_sw.calls), 2)
            self.assertFalse(worker_sw.calls[1]["kwargs"]["differential"])
            self.assertTrue(worker_sw.calls[1]["kwargs"]["harvest_fuzz_seed"])
            self.assertEqual(sum_sw.breaker_seeds_harvested, 1)

            # 3. Worker unavailable sets breaker_ok=False alongside breaker_error
            backend_down = _StubBackend(
                "agy_cli_xhigh",
                [StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True)],
            )
            worker_down = _StubWorkerClient(
                [WorkerReproResult(ok=False, ran=False, outcome="INCONCLUSIVE", error="connection refused")]
            )
            sum_down = run_active_breaker_loop(
                cfg, _make_pr(), _make_payload(), "Triage: routine",
                breaker_backend=backend_down, worker_client=worker_down,
            )
            self.assertFalse(sum_down.breaker_ok)
            self.assertIn("connection refused", sum_down.breaker_error)


class MergeSummariesTests(unittest.TestCase):
    def test_merge_keeps_reactive_and_breaker_distinct_and_disproved_clean(self) -> None:
        reactive = ReproVerificationSummary(
            ran=True,
            results=(
                ReproFindingResult(
                    finding_title="Reactive false positive",
                    severity="Risk",
                    outcome="NOT_REPRODUCED",
                    source="reactive",
                ),
            ),
            disproved_count=1,
            writer_usage=TokenUsage(prompt=300, total=350),
            writer_elapsed_s=3.0,
            writer_rounds=2,
            writer_model="gemini-4-neon-high",
            total_worker_elapsed_s=4.0,
        )
        breaker = ReproVerificationSummary(
            ran=True,
            results=(
                ReproFindingResult(
                    finding_title="Breaker clean probe",
                    severity="Risk",
                    outcome="NOT_REPRODUCED",
                    source="active_breaker",
                    probe_kind="fuzz_gap",
                    seed_harvested=True,
                ),
                ReproFindingResult(
                    finding_title="Breaker differential divergence",
                    severity="Risk",
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
            ),
            verified_count=1,
            total_worker_elapsed_s=7.0,
            breaker_ran=True,
            breaker_probes_planned=2,
            breaker_probes_executed=2,
            breaker_hits_count=1,
            breaker_seeds_harvested=1,
            breaker_usage=TokenUsage(prompt=900, total=1000),
            breaker_elapsed_s=6.0,
            breaker_rounds=4,
            breaker_model="gemini-4-neon-xhigh",
            breaker_ok=True,
        )
        merged = merge_repro_and_breaker_summaries(reactive, breaker)
        assert merged is not None
        self.assertTrue(merged.ran)
        self.assertTrue(merged.breaker_ran)
        self.assertEqual(len(merged.results), 3)
        self.assertEqual(merged.disproved_count, 1)  # clean breaker probe NOT counted as disproved
        self.assertEqual(merged.verified_count, 1)
        self.assertEqual(merged.writer_usage.total, 350)
        self.assertEqual(merged.breaker_usage.total, 1000)
        self.assertEqual(merged.total_worker_elapsed_s, 11.0)
        self.assertEqual(merged.breaker_seeds_harvested, 1)
        self.assertFalse(merged.security_hold)

        # Single-side security_hold propagates when only breaker (or only reactive) holds
        breaker_hold = ReproVerificationSummary(
            ran=True,
            breaker_ran=True,
            security_hold=True,
            security_hold_reasons=("Consensus divergence",),
        )
        merged_hold = merge_repro_and_breaker_summaries(reactive, breaker_hold)
        assert merged_hold is not None
        self.assertTrue(merged_hold.security_hold)
        self.assertEqual(merged_hold.security_hold_reasons, ("Consensus divergence",))


if __name__ == "__main__":
    unittest.main()
