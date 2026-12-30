"""Unit tests for Phase 3b proactive Active Breaker."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bitcoin_review_bot.active_breaker import (
    _build_active_breaker_user_content,
    _build_breaker_setup_retry_user_content,
    _extract_crash_file_line,
    _extract_diff_changed_lines,
    _extract_prioritized_audit_excerpt,
    _is_functional_calibration_mismatch,
    _is_untouched_setup_abort,
    _make_retry_test_case_name,
    _sync_boost_test_case_name_in_code,
    is_active_breaker_eligible,
    is_high_risk_cpp_path,
    is_production_cpp_path,
    merge_repro_and_breaker_summaries,
    parse_active_breaker_json,
    resolve_active_breaker_max_probes,
    run_active_breaker_loop,
)
from bitcoin_review_bot.prompt import ACTIVE_BREAKER_SETUP_RETRY_PROMPT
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


class ActiveBreakerSetupAbortRetryTests(unittest.TestCase):
    def test_extract_diff_changed_lines_and_crash_file_line(self) -> None:
        diff = (
            "diff --git a/src/txrequest.cpp b/src/txrequest.cpp\n"
            "--- a/src/txrequest.cpp\n"
            "+++ b/src/txrequest.cpp\n"
            "@@ -238,4 +238,5 @@ void ForgetTxHashOfType()\n"
            "     int a = 0;\n"
            "-    old_call();\n"
            "+    new_call_1();\n"
            "+    new_call_2();\n"
            "     return;\n"
            "diff --git a/src/deleted.cpp b/src/deleted.cpp\n"
            "--- a/src/deleted.cpp\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-bye\n"
        )
        changed = _extract_diff_changed_lines(diff)
        self.assertEqual(changed, {"src/txrequest.cpp": {239, 240}})

        self.assertEqual(
            _extract_crash_file_line(
                "/data/worktrees/dynamic/src/txrequest.cpp:117:23: runtime error: implicit conversion"
            ),
            ("src/txrequest.cpp", 117),
        )
        self.assertEqual(
            _extract_crash_file_line("/home/test/repo/src/txrequest.cpp:117: runtime error"),
            ("src/txrequest.cpp", 117),
        )
        self.assertEqual(
            _extract_crash_file_line("src/test/txrequest_tests.cpp(42): fatal error"),
            ("src/test/txrequest_tests.cpp", 42),
        )
        self.assertEqual(
            _extract_crash_file_line(
                'File "/data/worktrees/dynamic/test/functional/p2p_txrequest.py", line 85, in run_test'
            ),
            ("test/functional/p2p_txrequest.py", 85),
        )
        self.assertEqual(
            _extract_crash_file_line("AddressSanitizer: SEGV on unknown address 0x0000"),
            ("", None),
        )
        self.assertEqual(
            _extract_crash_file_line("/data/worktrees/dynamic/src/../etc/passwd.cpp:1"),
            ("", None),
        )
        self.assertEqual(
            _extract_crash_file_line(
                "/data/worktrees/dynamic/src/test/fuzz/txdownloadman.cpp:455 "
                "void txdownloadman_impl_fuzz_target(FuzzBufferType): "
                "`txdownload_impl.m_orphanage->HaveTx(h)` check failed."
            ),
            ("src/test/fuzz/txdownloadman.cpp", 455),
        )
        self.assertEqual(
            _extract_crash_file_line(
                "/data/worktrees/dynamic/src/net_processing.cpp:3465 void Foo(): unreachable."
            ),
            ("src/net_processing.cpp", 3465),
        )

    def test_is_untouched_setup_abort_conditions(self) -> None:
        changed = {"src/txrequest.cpp": {239, 240}}
        diff_probe = {"differential": True, "mode": "boost_unit"}
        non_diff_probe = {"differential": False, "mode": "boost_unit"}

        # Positive: differential PRE_EXISTING with 0 DIFF_OUT: lines
        res_zero_diff = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="boost_unit",
            head_output_tail="Running 1 test case...\n",
            crash_signature="src/txrequest.cpp:240: runtime error",
        )
        self.assertTrue(_is_untouched_setup_abort(diff_probe, res_zero_diff, changed))

        # Positive: untouched line in modified file (outside +-3 context)
        res_untouched_line = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="boost_unit",
            head_output_tail="DIFF_OUT:step=0\n",
            crash_signature="/data/worktrees/dynamic/src/txrequest.cpp:117:23: runtime error",
        )
        self.assertTrue(_is_untouched_setup_abort(non_diff_probe, res_untouched_line, changed))
        self.assertTrue(_is_untouched_setup_abort(diff_probe, res_untouched_line, changed))

        # Positive: untouched file
        res_untouched_file = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="boost_unit",
            crash_signature="src/net.cpp:50: runtime error",
        )
        self.assertTrue(_is_untouched_setup_abort(non_diff_probe, res_untouched_file, changed))

        # Negative: touched diff line (and within +-3 context lines)
        res_touched = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="boost_unit",
            head_output_tail="DIFF_OUT:step=0\n",
            crash_signature="src/txrequest.cpp:243: runtime error",
        )
        self.assertFalse(_is_untouched_setup_abort(non_diff_probe, res_touched, changed))
        self.assertFalse(_is_untouched_setup_abort(diff_probe, res_touched, changed))

        # Negative: fuzz_input mode
        res_fuzz = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="fuzz_input",
            crash_signature="src/txrequest.cpp:117: runtime error",
        )
        self.assertFalse(_is_untouched_setup_abort(non_diff_probe, res_fuzz, changed))

        # Negative: REPRODUCED_REGRESSION
        res_reg = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="REPRODUCED_REGRESSION",
            mode="boost_unit",
            crash_signature="src/txrequest.cpp:117: runtime error",
        )
        self.assertFalse(_is_untouched_setup_abort(diff_probe, res_reg, changed))

        # Negative: truncated file in truncated_changed_files
        self.assertFalse(
            _is_untouched_setup_abort(
                non_diff_probe,
                res_untouched_file,
                changed,
                truncated_changed_files=frozenset({"src/net.cpp"}),
            )
        )

    def test_make_retry_test_case_name_uniqueness_and_length_cap(self) -> None:
        self.assertEqual(
            _make_retry_test_case_name("audit_repro_other_name", "audit_repro_orig"),
            "audit_repro_other_name",
        )
        self.assertEqual(
            _make_retry_test_case_name("audit_repro_txreq_diff", "audit_repro_txreq_diff"),
            "audit_repro_txreq_diff_domain",
        )
        long_a1 = "audit_repro_" + ("a" * 48)
        renamed = _make_retry_test_case_name(long_a1, long_a1)
        self.assertNotEqual(renamed, long_a1)
        self.assertTrue(renamed.endswith("_domain"))
        self.assertLessEqual(len(renamed) - len("audit_repro_"), 48)

        long_dom = "audit_repro_" + ("b" * 41) + "_domain"
        renamed2 = _make_retry_test_case_name(long_dom, long_dom)
        self.assertNotEqual(renamed2, long_dom)
        self.assertLessEqual(len(renamed2) - len("audit_repro_"), 48)

    def test_dual_track_setup_abort_preserves_attempt1_security_hold_and_records_attempt2_equiv(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            payload = DiffPayload(
                base_sha="a" * 40,
                merge_sha="b" * 40,
                title="PR #122",
                body="txrequest ForgetTxHashOfType refactor",
                diff_stat=" src/txrequest.cpp | 6 +++---",
                diff=(
                    "diff --git a/src/txrequest.cpp b/src/txrequest.cpp\n"
                    "--- a/src/txrequest.cpp\n"
                    "+++ b/src/txrequest.cpp\n"
                    "@@ -238,2 +238,3 @@\n"
                    "-old();\n"
                    "+new_forget();\n"
                ),
                diff_mode="full",
                changed_files=("src/txrequest.cpp",),
                truncated=False,
            )
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Differential check on ForgetTxHashOfType",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/txrequest_tests.cpp",
                            "test_case_name": "audit_repro_txreq_forget_type_diff",
                            "includes": ["#include <iostream>"],
                            "test_code": "NodeId p = std::numeric_limits<NodeId>::min();",
                            "differential": True,
                            "security_sensitive": False,
                        }
                    ]
                }
            )
            retry_json = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txrequest_tests.cpp",
                    "test_case_name": "audit_repro_txreq_forget_type_diff",
                    "includes": ["#include <iostream>"],
                    "test_code": 'NodeId p = 0; std::cout << "DIFF_OUT:ok=1\\n";',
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
                        usage=TokenUsage(total=500),
                        elapsed_s=2.0,
                        rounds_used=2,
                        help_wanted=False,
                        ok=True,
                    ),
                    StageResult(
                        stage_name="Active Breaker",
                        backend_name="agy_cli_xhigh",
                        model="gemini-4-neon-xhigh",
                        body=retry_json,
                        usage=TokenUsage(total=400),
                        elapsed_s=1.5,
                        rounds_used=2,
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
                        outcome="PRE_EXISTING",
                        mode="boost_unit",
                        target_file="src/test/txrequest_tests.cpp",
                        test_case_name="audit_repro_txreq_forget_type_diff",
                        head_passed=False,
                        base_ran=True,
                        base_passed=False,
                        differential=True,
                        head_output_tail="",
                        crash_signature="/data/worktrees/dynamic/src/txrequest.cpp:117:23: runtime error: implicit conversion",
                        deterministic_security_sensitive=True,
                        deterministic_security_reason="PRE_EXISTING UBSan crash in production src/txrequest.cpp",
                        elapsed_s=4.0,
                    ),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="DIFFERENTIAL_EQUIVALENT",
                        mode="boost_unit",
                        target_file="src/test/txrequest_tests.cpp",
                        test_case_name="audit_repro_txreq_forget_type_diff_domain",
                        head_passed=True,
                        base_ran=True,
                        base_passed=True,
                        differential=True,
                        head_output_tail="DIFF_OUT:ok=1\n",
                        base_output_tail="DIFF_OUT:ok=1\n",
                        deterministic_security_sensitive=False,
                        elapsed_s=5.0,
                    ),
                ]
            )
            summary = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend,
                worker_client=worker,
            )
            self.assertEqual(len(backend.requests), 2)
            self.assertEqual(backend.requests[1].system_prompt, ACTIVE_BREAKER_SETUP_RETRY_PROMPT)
            self.assertIn("<repro_verification>", backend.requests[1].user_content)
            self.assertIn("<previous_repro_spec>", backend.requests[1].user_content)
            self.assertIn("src/txrequest.cpp:117", backend.requests[1].user_content)
            self.assertEqual(len(worker.calls), 2)
            self.assertEqual(
                worker.calls[1]["kwargs"]["test_case_name"],
                "audit_repro_txreq_forget_type_diff_domain",
            )
            self.assertTrue(worker.calls[1]["kwargs"]["differential"])

            # BOTH Attempt 1 and Attempt 2 recorded; security_hold preserved fail-closed from Attempt 1!
            self.assertEqual(len(summary.results), 2)
            self.assertEqual(summary.results[0].outcome, "PRE_EXISTING")
            self.assertTrue(summary.results[0].security_sensitive)
            self.assertEqual(summary.results[1].outcome, "DIFFERENTIAL_EQUIVALENT")
            self.assertEqual(
                summary.results[1].finding_title,
                "Differential check on ForgetTxHashOfType (domain-fixed retry)",
            )
            self.assertFalse(summary.results[1].security_sensitive)
            self.assertTrue(summary.security_hold)
            self.assertEqual(summary.pre_existing_count, 1)
            self.assertEqual(summary.verified_count, 0)
            self.assertEqual(summary.breaker_probes_executed, 2)
            self.assertEqual(summary.breaker_hits_count, 1)
            self.assertEqual(summary.breaker_usage.total, 900)

    def test_dual_track_setup_abort_attempt2_divergence_skip_and_budget_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            payload = _make_payload(changed_files=("src/txrequest.cpp",))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Differential txrequest probe",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/txrequest_tests.cpp",
                            "test_case_name": "audit_repro_txreq_probe",
                            "test_code": "NodeId p = -1;",
                            "differential": True,
                        }
                    ]
                }
            )
            attempt1_worker = WorkerReproResult(
                ok=True,
                ran=True,
                outcome="PRE_EXISTING",
                mode="boost_unit",
                target_file="src/test/txrequest_tests.cpp",
                test_case_name="audit_repro_txreq_probe",
                head_passed=False,
                base_ran=True,
                base_passed=False,
                differential=True,
                head_output_tail="",
                crash_signature="src/txrequest.cpp:117: runtime error",
                deterministic_security_sensitive=True,
                deterministic_security_reason="UBSan crash",
                elapsed_s=2.0,
            )

            # 1. Attempt 2 finds a real DIFFERENTIAL_DIVERGENCE
            retry_div_json = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txrequest_tests.cpp",
                    "test_case_name": "audit_repro_txreq_probe_valid",
                    "test_code": 'std::cout << "DIFF_OUT:x=1\\n";',
                    "security_sensitive": False,
                }
            )
            backend_div = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_div_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_div = _StubWorkerClient(
                [
                    attempt1_worker,
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="DIFFERENTIAL_DIVERGENCE",
                        mode="boost_unit",
                        target_file="src/test/txrequest_tests.cpp",
                        test_case_name="audit_repro_txreq_probe_valid",
                        head_passed=True,
                        base_ran=True,
                        base_passed=True,
                        differential=True,
                        head_output_tail="DIFF_OUT:x=1",
                        base_output_tail="DIFF_OUT:x=2",
                        elapsed_s=3.0,
                    ),
                ]
            )
            sum_div = run_active_breaker_loop(
                cfg, _make_pr(), payload, "Triage: routine",
                breaker_backend=backend_div, worker_client=worker_div,
            )
            self.assertEqual(len(sum_div.results), 2)
            self.assertEqual(sum_div.verified_count, 1)
            self.assertEqual(sum_div.pre_existing_count, 1)
            self.assertEqual(sum_div.breaker_hits_count, 2)
            self.assertTrue(sum_div.security_hold)

            # 2. Setup retry returns action="skip" (confirms real pre-existing bug) -> keep Attempt 1 only
            retry_skip_json = json.dumps(
                {
                    "action": "skip",
                    "skip_reason": "Caller-valid input triggers genuine pre-existing bug.",
                    "security_sensitive": True,
                    "security_reason": "Real pre-existing crash",
                }
            )
            backend_skip = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_skip_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_skip = _StubWorkerClient([attempt1_worker])
            sum_skip = run_active_breaker_loop(
                cfg, _make_pr(), payload, "Triage: routine",
                breaker_backend=backend_skip, worker_client=worker_skip,
            )
            self.assertEqual(len(worker_skip.calls), 1)
            self.assertEqual(len(sum_skip.results), 1)
            self.assertEqual(sum_skip.results[0].outcome, "PRE_EXISTING")
            self.assertTrue(sum_skip.security_hold)

            # 3. Budget exhausted before setup-abort retry -> keeps Attempt 1 cleanly without crashing
            backend_budget = _StubBackend(
                "agy_cli_xhigh",
                [StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True)],
            )
            worker_budget = _StubWorkerClient([attempt1_worker])
            # Monotonic sequence: deadline=100+10=110; rem_plan=10; rem_probe=9; probe_start=101;
            # rem_attempt=8; elapsed=102; then after Attempt 1 -> _remaining() <= 0!
            mono_vals = iter([100.0, 100.0, 101.0, 101.0, 102.0, 102.0, 115.0, 115.0, 115.0])
            with patch("bitcoin_review_bot.active_breaker.time.monotonic", side_effect=lambda: next(mono_vals, 115.0)):
                cfg_short = _make_cfg(Path(tmp), active_breaker_total_budget_s=10.0)
                sum_budget = run_active_breaker_loop(
                    cfg_short, _make_pr(), payload, "Triage: routine",
                    breaker_backend=backend_budget, worker_client=worker_budget,
                )
            self.assertEqual(len(backend_budget.requests), 1)
            self.assertEqual(len(worker_budget.calls), 1)
            self.assertEqual(len(sum_budget.results), 1)
            self.assertEqual(sum_budget.results[0].outcome, "PRE_EXISTING")
            self.assertTrue(sum_budget.security_hold)

    def test_setup_abort_edge_cases_hunk_dashes_py_frames_asan_and_embedded_boost_rename(
        self,
    ) -> None:
        from bitcoin_review_bot.repro_verify import format_repro_xml_for_judge

        # 1. Unified diff hunk containing deleted '-- ' and added '++ ' lines must not corrupt hunk parsing
        diff_with_dashes = (
            "diff --git a/src/foo.cpp b/src/foo.cpp\n"
            "--- a/src/foo.cpp\n"
            "+++ b/src/foo.cpp\n"
            "@@ -10,5 +10,5 @@ void f()\n"
            " int a = 1;\n"
            "--- old banner\n"
            "+++ new banner\n"
            "-int bad = 0;\n"
            "+int good = 1;\n"
            " return;\n"
        )
        self.assertEqual(_extract_diff_changed_lines(diff_with_dashes), {"src/foo.cpp": {11, 12}})

        # 2. Multi-frame Python traceback extracts innermost exception frame, not outer test_framework.py
        py_tb = (
            'Traceback (most recent call last):\n'
            '  File "/data/worktrees/dynamic/test/functional/test_framework/test_framework.py", line 142, in main\n'
            '    self.run_test()\n'
            '  File "/data/worktrees/dynamic/test/functional/p2p_txrequest.py", line 85, in run_test\n'
            '    assert False\n'
        )
        self.assertEqual(_extract_crash_file_line(py_tb), ("test/functional/p2p_txrequest.py", 85))

        # 3. ASan crash_signature without file:line falls back to head_error_tail frame #0
        asan_res = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="boost_unit",
            crash_signature="==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020",
            head_error_tail="    #0 0x555555 in Foo /data/worktrees/dynamic/src/txrequest.cpp:117:9\n",
        )
        self.assertTrue(
            _is_untouched_setup_abort(
                {"differential": False, "mode": "boost_unit"},
                asan_res,
                {"src/txrequest.cpp": {239, 240}},
            )
        )

        # 4. Truncated diff: modified file with partial hunks in changed_lines must NOT false-positive
        res_trunc_partial = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="boost_unit",
            crash_signature="src/txrequest.cpp:245: runtime error",
        )
        self.assertFalse(
            _is_untouched_setup_abort(
                {"differential": False, "mode": "boost_unit"},
                res_trunc_partial,
                {"src/txrequest.cpp": {10, 11, 12}},
                truncated_changed_files=frozenset({"src/txrequest.cpp"}),
            )
        )

        # 5. Embedded BOOST_FIXTURE_TEST_CASE / BOOST_AUTO_TEST_CASE macro sync preserves strings/comments
        raw_cpp = (
            "// BOOST_AUTO_TEST_CASE(audit_repro_orig)\n"
            "BOOST_FIXTURE_TEST_CASE(audit_repro_orig, BasicTestingSetup)\n"
            "{\n"
            '    const char* s = "BOOST_FIXTURE_TEST_CASE(audit_repro_orig, X)";\n'
            '    std::cout << "DIFF_OUT:ok=1\\n";\n'
            "}\n"
        )
        synced_cpp = _sync_boost_test_case_name_in_code(
            raw_cpp,
            "audit_repro_orig_domain",
            old_names=("audit_repro_orig",),
        )
        self.assertIn("BOOST_FIXTURE_TEST_CASE(audit_repro_orig_domain, BasicTestingSetup)", synced_cpp)
        self.assertIn("// BOOST_AUTO_TEST_CASE(audit_repro_orig)", synced_cpp)
        self.assertIn('"BOOST_FIXTURE_TEST_CASE(audit_repro_orig, X)"', synced_cpp)

        # 6. End-to-end Attempt 2 with embedded BOOST_FIXTURE_TEST_CASE + compile-fix retry
        #    AND Attempt 1 compile-fix security_sensitive preservation + Attempt 2 skip security upgrade
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp))
            payload = DiffPayload(
                base_sha="a" * 40,
                merge_sha="b" * 40,
                title="PR #122",
                body="txrequest refactor",
                diff_stat=" src/txrequest.cpp | 2 +-",
                diff=(
                    "diff --git a/src/txrequest.cpp b/src/txrequest.cpp\n"
                    "--- a/src/txrequest.cpp\n"
                    "+++ b/src/txrequest.cpp\n"
                    "@@ -238,2 +238,2 @@\n"
                    "-old();\n"
                    "+new_fn();\n"
                ),
                diff_mode="full",
                changed_files=("src/txrequest.cpp",),
                truncated=False,
            )

            # 6a. Attempt 1 compile-fix drops security_sensitive -> preserved on <previous_repro_spec> & Attempt 2;
            #     Attempt 2 returns embedded BOOST_FIXTURE_TEST_CASE colliding with Attempt 1 name, hits COMPILE_ERROR,
            #     compile-fix ALSO collides with Attempt 1 name -> synced in test_code both times!
            plan_a = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Fixture differential probe",
                            "probe_kind": "differential",
                            "mode": "boost_unit",
                            "target_file": "src/test/txrequest_tests.cpp",
                            "test_case_name": "audit_repro_fix_diff",
                            "test_code": "BOOST_FIXTURE_TEST_CASE(audit_repro_fix_diff, BasicTestingSetup) { bad; }",
                            "differential": True,
                            "security_sensitive": True,
                            "security_reason": "Remote peer crash",
                        }
                    ]
                }
            )
            a1_fix = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txrequest_tests.cpp",
                    "test_case_name": "audit_repro_fix_diff",
                    "test_code": "BOOST_FIXTURE_TEST_CASE(audit_repro_fix_diff, BasicTestingSetup) { NodeId p = -1; }",
                    "security_sensitive": False,
                }
            )
            a2_retry = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txrequest_tests.cpp",
                    "test_case_name": "audit_repro_fix_diff",
                    "test_code": "BOOST_FIXTURE_TEST_CASE(audit_repro_fix_diff, BasicTestingSetup) { typo(); }",
                    "security_sensitive": False,
                }
            )
            a2_fix = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txrequest_tests.cpp",
                    "test_case_name": "audit_repro_fix_diff",
                    "test_code": (
                        "BOOST_FIXTURE_TEST_CASE(audit_repro_fix_diff, BasicTestingSetup)\n"
                        '{ std::cout << "DIFF_OUT:ok=1\\n"; }'
                    ),
                    "security_sensitive": False,
                }
            )
            backend_a = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_a, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", a1_fix, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", a2_retry, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", a2_fix, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_a = _StubWorkerClient(
                [
                    WorkerReproResult(ok=True, ran=False, outcome="COMPILE_ERROR", mode="boost_unit", head_error_tail="err"),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="PRE_EXISTING",
                        mode="boost_unit",
                        target_file="src/test/txrequest_tests.cpp",
                        test_case_name="audit_repro_fix_diff",
                        differential=True,
                        head_output_tail="",
                        crash_signature="src/txrequest.cpp:117: runtime error",
                        deterministic_security_sensitive=False,
                    ),
                    WorkerReproResult(ok=True, ran=False, outcome="COMPILE_ERROR", mode="boost_unit", head_error_tail="typo"),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="DIFFERENTIAL_EQUIVALENT",
                        mode="boost_unit",
                        target_file="src/test/txrequest_tests.cpp",
                        test_case_name="audit_repro_fix_diff_domain",
                        differential=True,
                        head_output_tail="DIFF_OUT:ok=1\n",
                        base_output_tail="DIFF_OUT:ok=1\n",
                        deterministic_security_sensitive=False,
                    ),
                ]
            )
            sum_a = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_a,
                worker_client=worker_a,
            )
            # <previous_repro_spec> sent to Attempt 2 preserved security_sensitive=true after Attempt 1 compile-fix!
            self.assertIn('"security_sensitive": true', backend_a.requests[2].user_content)
            # Both Attempt 2 initial run AND Attempt 2 compile-fix synced BOOST_FIXTURE_TEST_CASE name!
            self.assertEqual(worker_a.calls[2]["kwargs"]["test_case_name"], "audit_repro_fix_diff_domain")
            self.assertIn(
                "BOOST_FIXTURE_TEST_CASE(audit_repro_fix_diff_domain, BasicTestingSetup)",
                worker_a.calls[2]["kwargs"]["test_code"],
            )
            self.assertEqual(worker_a.calls[3]["kwargs"]["test_case_name"], "audit_repro_fix_diff_domain")
            self.assertIn(
                "BOOST_FIXTURE_TEST_CASE(audit_repro_fix_diff_domain, BasicTestingSetup)",
                worker_a.calls[3]["kwargs"]["test_code"],
            )
            self.assertEqual(len(sum_a.results), 2)
            self.assertTrue(sum_a.results[0].security_sensitive)
            self.assertEqual(sum_a.results[1].outcome, "DIFFERENTIAL_EQUIVALENT")
            # Judge Reconcile XML MUST include BOTH Attempt 1 AND Attempt 2!
            judge_xml = format_repro_xml_for_judge(sum_a)
            self.assertIn("Fixture differential probe", judge_xml)
            self.assertIn("Fixture differential probe (domain-fixed retry)", judge_xml)
            self.assertIn("DIFFERENTIAL_EQUIVALENT", judge_xml)

            # 6b. Attempt 2 action="skip" upgrading security_sensitive=True upgrades Attempt 1 fail-closed
            plan_b = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Functional py setup probe",
                            "probe_kind": "assumption_falsify",
                            "mode": "functional_py",
                            "test_code": "print('hi')\n",
                            "security_sensitive": False,
                        }
                    ]
                }
            )
            skip_b = json.dumps(
                {
                    "action": "skip",
                    "skip_reason": "Caller-valid P2P message triggers genuine pre-existing DoS",
                    "security_sensitive": True,
                    "security_reason": "Genuine P2P pre-existing DoS",
                }
            )
            backend_b = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_b, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", skip_b, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_b = _StubWorkerClient(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="PRE_EXISTING",
                        mode="functional_py",
                        crash_signature='File "/data/worktrees/dynamic/test/functional/p2p_txrequest.py", line 85, in run_test',
                        deterministic_security_sensitive=False,
                    )
                ]
            )
            sum_b = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_b,
                worker_client=worker_b,
            )
            self.assertEqual(len(sum_b.results), 1)
            self.assertTrue(sum_b.results[0].security_sensitive)
            self.assertIn("Genuine P2P pre-existing DoS", sum_b.results[0].security_reason)
            self.assertTrue(sum_b.security_hold)

    def test_is_functional_calibration_mismatch_and_retry_user_content(self) -> None:
        non_diff_probe = {"differential": False, "mode": "functional_py", "title": "Mempool trim probe"}
        diff_probe = {"differential": True, "mode": "functional_py", "title": "Diff probe"}

        res_err = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="INCONCLUSIVE",
            mode="functional_py",
            error="functional_py head/base failure mismatch: head=audit_repro_tmp.py:180 (AssertionError) vs base=audit_repro_tmp.py:99 (AssertionError)",
            head_output_tail=("INFO setup log\n" * 200) + "Traceback: head line 180 AssertionError\n",
            base_output_tail=("INFO base log\n" * 200) + "Traceback: base line 99 AssertionError\n",
            base_ran=True,
        )
        self.assertTrue(_is_functional_calibration_mismatch(non_diff_probe, res_err))

        # Tail-only fallback (when top-level error was stripped/absent)
        res_tail_only = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="INCONCLUSIVE",
            mode="functional_py",
            head_output_tail="AssertionError\n[functional_py head/base failure mismatch: head=audit_repro_tmp.py:180 (AssertionError) vs base=audit_repro_tmp.py:99 (AssertionError)]",
        )
        self.assertTrue(_is_functional_calibration_mismatch(non_diff_probe, res_tail_only))

        # Negative cases: PRE_EXISTING, boost_unit, differential, crash_signature, unrelated INCONCLUSIVE
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="PRE_EXISTING",
                    mode="functional_py",
                    error="functional_py head/base failure mismatch: head=... vs base=...",
                ),
            )
        )
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="INCONCLUSIVE",
                    mode="boost_unit",
                    error="functional_py head/base failure mismatch: head=... vs base=...",
                ),
            )
        )
        self.assertFalse(_is_functional_calibration_mismatch(diff_probe, res_err))
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="INCONCLUSIVE",
                    mode="functional_py",
                    differential=True,
                    error="functional_py head/base failure mismatch: head=... vs base=...",
                ),
            )
        )
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="INCONCLUSIVE",
                    mode="functional_py",
                    crash_signature="AddressSanitizer: SEGV",
                    error="functional_py head/base failure mismatch: head=... vs base=...",
                ),
            )
        )
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="INCONCLUSIVE",
                    mode="functional_py",
                    error="functional_py probe skipped (SkipTest exit 77)",
                    head_output_tail="[functional_py head/base failure mismatch: spoofed in stdout]",
                ),
            )
        )
        # Spoofed/mid-log marker or passed/timed-out phase must NOT trigger calibration mismatch
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="INCONCLUSIVE",
                    mode="functional_py",
                    base_timed_out=True,
                    head_output_tail="[functional_py head/base failure mismatch: fake]",
                ),
            )
        )
        self.assertFalse(
            _is_functional_calibration_mismatch(
                non_diff_probe,
                WorkerReproResult(
                    ok=True,
                    ran=True,
                    outcome="INCONCLUSIVE",
                    mode="functional_py",
                    head_output_tail="[functional_py head/base failure mismatch: mid-log]\nTrailing test output",
                ),
            )
        )

        # _build_breaker_setup_retry_user_content includes error + tail-preserved Head & Base tracebacks
        user_ctx = _build_breaker_setup_retry_user_content(
            _make_payload(changed_files=("src/txmempool.cpp",)),
            "Triage: routine",
            non_diff_probe,
            res_err,
        )
        self.assertIn("Attempt 1 outcome: INCONCLUSIVE (non-crash functional_py Head-vs-Base calibration mismatch)", user_ctx)
        self.assertIn("Worker diagnostic: functional_py head/base failure mismatch:", user_ctx)
        self.assertIn("Head output tail:", user_ctx)
        self.assertIn("Traceback: head line 180 AssertionError", user_ctx)
        self.assertIn("Base output tail:", user_ctx)
        self.assertIn("Traceback: base line 99 AssertionError", user_ctx)

        # Even when all earlier bounded error/output/summary fields are full-size, Base output tail survives intact
        res_full_diag = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="PRE_EXISTING",
            mode="functional_py",
            error="E" * 1200,
            crash_signature="C" * 300,
            head_error_tail="H" * 4000,
            head_output_tail=("h" * 3000) + "\nHEAD_TAIL_SURVIVES",
            base_ran=True,
            base_error_tail="B" * 3000,
            base_output_tail=("b" * 1000) + "\nBASE_EARLY_FRAME_SURVIVES\n" + ("x" * 1200) + "\nBASE_TAIL_SURVIVES",
        )
        full_ctx = _build_breaker_setup_retry_user_content(
            _make_payload(changed_files=("src/txmempool.cpp",)),
            "Triage: routine",
            non_diff_probe,
            res_full_diag,
        )
        self.assertIn("Base output tail:", full_ctx)
        self.assertIn("BASE_EARLY_FRAME_SURVIVES", full_ctx)
        self.assertIn("BASE_TAIL_SURVIVES", full_ctx)

    def test_dual_track_functional_calibration_retry_not_reproduced_regression_skip_and_bounded(
        self,
    ) -> None:
        from bitcoin_review_bot.repro_verify import format_repro_xml_for_judge

        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp), active_breaker_max_retries=1)
            payload = _make_payload(changed_files=("src/txmempool.cpp",))
            plan_json = json.dumps(
                {
                    "probes": [
                        {
                            "title": "Mempool trim size threshold invariant",
                            "probe_kind": "assumption_falsify",
                            "mode": "functional_py",
                            "test_code": "print('attempt 1')\n",
                            "security_sensitive": True,
                            "security_reason": "Remote P2P mempool eviction DoS",
                        }
                    ]
                }
            )
            mismatch_worker_res = WorkerReproResult(
                ok=True,
                ran=True,
                outcome="INCONCLUSIVE",
                mode="functional_py",
                head_passed=False,
                base_ran=True,
                base_passed=False,
                head_output_tail=(
                    'File "/wt/test/functional/audit_repro_tmp.py", line 180, in run_test\n'
                    "AssertionError: head assertion\n"
                    "[functional_py head/base failure mismatch: head=audit_repro_tmp.py:180 (AssertionError) vs base=audit_repro_tmp.py:99 (AssertionError)]"
                ),
                base_output_tail=(
                    'File "/wt/test/functional/audit_repro_tmp.py", line 99, in run_test\n'
                    "AssertionError: base setup failed\n"
                ),
                error=(
                    "functional_py head/base failure mismatch: "
                    "head=audit_repro_tmp.py:180 (AssertionError) vs base=audit_repro_tmp.py:99 (AssertionError)"
                ),
                deterministic_security_sensitive=False,
                elapsed_s=6.0,
            )

            # 1. Attempt 2 fixes brittle setup -> NOT_REPRODUCED -> both rows recorded, security_hold=False
            retry_clean_json = json.dumps(
                {
                    "action": "run",
                    "mode": "functional_py",
                    "test_code": "print('attempt 2 clean')\n",
                    "security_sensitive": True,
                    "security_reason": "Remote P2P mempool eviction DoS",
                }
            )
            backend_clean = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(total=300), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_clean_json, TokenUsage(total=250), 1.0, 1, False, True),
                ],
            )
            worker_clean = _StubWorkerClient(
                [
                    mismatch_worker_res,
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="NOT_REPRODUCED",
                        mode="functional_py",
                        head_passed=True,
                        elapsed_s=4.0,
                    ),
                ]
            )
            sum_clean = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_clean,
                worker_client=worker_clean,
            )
            self.assertEqual(len(backend_clean.requests), 2)
            self.assertEqual(backend_clean.requests[1].system_prompt, ACTIVE_BREAKER_SETUP_RETRY_PROMPT)
            self.assertIn("Base output tail:", backend_clean.requests[1].user_content)
            self.assertIn("audit_repro_tmp.py:99", backend_clean.requests[1].user_content)
            self.assertEqual(len(sum_clean.results), 2)
            self.assertEqual(sum_clean.results[0].outcome, "INCONCLUSIVE")
            self.assertFalse(sum_clean.results[0].security_sensitive)
            self.assertEqual(
                sum_clean.results[1].finding_title,
                "Mempool trim size threshold invariant (calibration retry)",
            )
            self.assertEqual(sum_clean.results[1].outcome, "NOT_REPRODUCED")
            self.assertFalse(sum_clean.results[1].security_sensitive)
            self.assertFalse(sum_clean.security_hold)
            self.assertEqual(sum_clean.breaker_hits_count, 0)
            self.assertEqual(sum_clean.inconclusive_count, 1)
            self.assertEqual(sum_clean.breaker_probes_executed, 2)

            # 2. Attempt 2 drops security_sensitive in JSON but reproduces REPRODUCED_REGRESSION ->
            #    Attempt 2 preserves security_sensitive=True -> security_hold=True!
            retry_reg_json = json.dumps(
                {
                    "action": "run",
                    "mode": "functional_py",
                    "test_code": "print('attempt 2 reg')\n",
                    "security_sensitive": False,
                }
            )
            backend_reg = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_reg_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_reg = _StubWorkerClient(
                [
                    mismatch_worker_res,
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="REPRODUCED_REGRESSION",
                        mode="functional_py",
                        head_passed=False,
                        base_ran=True,
                        base_passed=True,
                        head_output_tail="AssertionError: regression on head",
                        base_output_tail="PASS",
                        deterministic_security_sensitive=False,
                        elapsed_s=5.0,
                    ),
                ]
            )
            sum_reg = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_reg,
                worker_client=worker_reg,
            )
            self.assertEqual(len(sum_reg.results), 2)
            self.assertEqual(sum_reg.results[0].outcome, "INCONCLUSIVE")
            self.assertFalse(sum_reg.results[0].security_sensitive)
            self.assertEqual(sum_reg.results[1].outcome, "REPRODUCED_REGRESSION")
            self.assertTrue(sum_reg.results[1].security_sensitive)
            self.assertIn("Remote P2P mempool eviction DoS", sum_reg.results[1].security_reason)
            self.assertTrue(sum_reg.security_hold)
            self.assertEqual(sum_reg.verified_count, 1)
            self.assertEqual(sum_reg.breaker_hits_count, 1)
            judge_xml = format_repro_xml_for_judge(sum_reg)
            self.assertIn("Mempool trim size threshold invariant (calibration retry)", judge_xml)
            self.assertIn("REPRODUCED_REGRESSION", judge_xml)

            # 3. Attempt 2 returns action="skip" (preserving security_sensitive=True) ->
            #    Attempt 1 stays INCONCLUSIVE with security_sensitive=False (NO false security hold!)
            retry_skip_json = json.dumps(
                {
                    "action": "skip",
                    "skip_reason": "Cannot isolate mempool sizing cleanly from pre-existing behavior.",
                    "security_sensitive": True,
                    "security_reason": "Remote P2P mempool eviction DoS",
                }
            )
            backend_skip = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_skip_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_skip = _StubWorkerClient([mismatch_worker_res])
            sum_skip = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_skip,
                worker_client=worker_skip,
            )
            self.assertEqual(len(worker_skip.calls), 1)
            self.assertEqual(len(sum_skip.results), 1)
            self.assertEqual(sum_skip.results[0].outcome, "INCONCLUSIVE")
            self.assertFalse(sum_skip.results[0].security_sensitive)
            self.assertFalse(sum_skip.security_hold)

            # 4. Attempt 2 hits COMPILE_ERROR and compile-fix returns action="skip" (security_sensitive=True) ->
            #    Attempt 1 STILL stays INCONCLUSIVE with security_sensitive=False (NO false hold!)
            backend_fix_skip = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_clean_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_skip_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_fix_skip = _StubWorkerClient(
                [
                    mismatch_worker_res,
                    WorkerReproResult(
                        ok=True,
                        ran=False,
                        outcome="COMPILE_ERROR",
                        mode="functional_py",
                        head_compile_ok=False,
                        head_error_tail="syntax error",
                    ),
                ]
            )
            sum_fix_skip = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_fix_skip,
                worker_client=worker_fix_skip,
            )
            self.assertEqual(len(sum_fix_skip.results), 1)
            self.assertEqual(sum_fix_skip.results[0].outcome, "INCONCLUSIVE")
            self.assertFalse(sum_fix_skip.results[0].security_sensitive)
            self.assertFalse(sum_fix_skip.security_hold)

            # 5. Attempt 2 ALSO returns INCONCLUSIVE mismatch -> strictly bounded to 1 retry (no Attempt 3!)
            backend_bounded = _StubBackend(
                "agy_cli_xhigh",
                [
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", plan_json, TokenUsage(), 1.0, 1, False, True),
                    StageResult("Active Breaker", "agy_cli_xhigh", "m", retry_clean_json, TokenUsage(), 1.0, 1, False, True),
                ],
            )
            worker_bounded = _StubWorkerClient([mismatch_worker_res, mismatch_worker_res])
            sum_bounded = run_active_breaker_loop(
                cfg,
                _make_pr(),
                payload,
                "Triage: routine",
                breaker_backend=backend_bounded,
                worker_client=worker_bounded,
            )
            self.assertEqual(len(backend_bounded.requests), 2)
            self.assertEqual(len(worker_bounded.calls), 2)
            self.assertEqual(len(sum_bounded.results), 2)
            self.assertEqual(sum_bounded.inconclusive_count, 2)
            self.assertFalse(sum_bounded.security_hold)


if __name__ == "__main__":
    unittest.main()
