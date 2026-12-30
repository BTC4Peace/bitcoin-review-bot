"""Unit tests for bitcoin_review_bot.repro_verify."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.backends.base import ReviewerBackend
from bitcoin_review_bot.config import BackendConfig, BotConfig, PipelineConfig, RepositoryConfig
from bitcoin_review_bot.models import (
    DiffPayload,
    DynamicVerificationResult,
    PullRequestInfo,
    ReproFindingResult,
    ReproVerificationSummary,
    StageRequest,
    StageResult,
    TokenUsage,
    WorkerReproResult,
)
from bitcoin_review_bot.repro_verify import (
    HOLD_ID_RE,
    extract_candidate_repro_findings,
    format_repro_xml_for_judge,
    format_verified_repro_details_markdown,
    generate_hold_id,
    has_top_level_repro_candidate,
    load_private_repro_bundle,
    parse_repro_writer_json,
    persist_private_repro_bundle,
    run_repro_verification_loop,
)


def _make_cfg(tmp: Path, *, max_findings: int = 2, max_retries: int = 2, total_budget_s: float = 600.0) -> BotConfig:
    return BotConfig(
        repository=RepositoryConfig(
            owner_repo="owner/repo",
            clone_dir=tmp / "clone",
            work_dir=tmp / "work",
            clone_url="https://github.com/owner/repo.git",
        ),
        pipeline=PipelineConfig(
            repro_verifier="agy_cli",
            repro_max_findings=max_findings,
            repro_max_retries=max_retries,
            repro_max_rounds=6,
            repro_soft_timeout_s=150.0,
            repro_hard_timeout_s=210.0,
            repro_total_budget_s=total_budget_s,
            repro_single_run_timeout_s=180.0,
            repro_reconcile_max_rounds=4,
        ),
        backends={
            "agy_cli": BackendConfig(name="agy_cli", kind="agy_cli", model="gemini-4-neon-high"),
        },
    )


def _make_pr(pr_number: int = 42) -> PullRequestInfo:
    return PullRequestInfo(
        number=pr_number,
        title="Fix txgraph ordering",
        url=f"https://github.com/owner/repo/pull/{pr_number}",
        base_ref="master",
        head_ref="fix-txgraph",
        base_sha="a" * 40,
        head_sha="b" * 40,
        is_cross_repository=False,
    )


def _make_payload() -> DiffPayload:
    return DiffPayload(
        base_sha="a" * 40,
        merge_sha="b" * 40,
        title="Fix txgraph ordering",
        body="Body",
        diff_stat="src/txgraph.cpp | 4 ++--",
        diff="diff --git a/src/txgraph.cpp b/src/txgraph.cpp\n+int x = 1;\n",
        diff_mode="full function context (-W), complete",
        changed_files=("src/txgraph.cpp",),
    )


class _StubReproBackend(ReviewerBackend):
    def __init__(self, outcomes: list[StageResult | Exception]) -> None:
        super().__init__("agy_cli")
        self.outcomes = list(outcomes)
        self.requests: list[StageRequest] = []

    def run_stage(self, request: StageRequest) -> StageResult:
        self.requests.append(request)
        item = self.outcomes.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _StubReproWorker:
    def __init__(self, outcomes: list[WorkerReproResult | Exception]) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[dict[str, object]] = []

    def run_repro_verification(self, repo_url: str, base_sha: str, head_sha: str, **kwargs: object) -> WorkerReproResult:
        self.calls.append({"repo_url": repo_url, "base_sha": base_sha, "head_sha": head_sha, **kwargs})
        item = self.outcomes.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _writer_stage_ok(body: str, *, rounds: int = 2, prompt_toks: int = 500) -> StageResult:
    return StageResult(
        stage_name="Repro Verifier",
        backend_name="agy_cli",
        model="gemini-4-neon-high",
        body=body,
        usage=TokenUsage(prompt=prompt_toks, completion=100, total=prompt_toks + 100, api_calls=1),
        elapsed_s=1.5,
        rounds_used=rounds,
        help_wanted=False,
        ok=True,
    )


class ReproVerifyTests(unittest.TestCase):
    def test_extract_candidate_repro_findings_filters_details_priority_and_phase3a(self) -> None:
        routine_body = "> **Risk:** Low | **Triage:** `routine`\n\n- **`[Risk]`** Minor note.\n\nTriage: routine\n"
        self.assertEqual(extract_candidate_repro_findings(routine_body, None), [])

        judge_body = (
            "> **Risk:** High | **Triage:** `help-wanted`\n\n"
            "## Security, P2P & DoS\n"
            "- **`[Risk]`** *(code-reading)* First risk in `src/net.cpp:10`.\n"
            "- **`[Bug]`** *(dynamic-repro)* `rpc_tests` failed in Phase 3a at `src/rpc/misc.cpp:50`.\n"
            "- **`[Bug]`** *(code-reading)* Null deref in `src/txgraph.cpp:88`.\n"
            "  Triggered when parent index is empty.\n"
            "- **`[Follow-up]`** *(code-reading)* Add fuzz coverage.\n"
            "- **`[Risk]`** *(code-reading)* Second risk in `src/wallet/spend.cpp:44`.\n\n"
            "<details>\n"
            "<summary>Cross-Audit Reconciliation</summary>\n"
            "<details><summary>Nested</summary>inner</details>\n"
            "- **`[Bug]`** Dropped bogus bug inside details `src/foo.cpp:1`.\n"
            "</details>\n\n"
            "Triage: help-wanted\n"
        )
        dyn_fail = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=False,
            failure_summary="ctest_all failed rpc_tests",
            markdown="- **ctest_all**: `FAIL` (0/1 passed)\n  - Failed tests: `rpc_tests`",
        )
        cands = extract_candidate_repro_findings(judge_body, dyn_fail, max_findings=2)
        self.assertEqual(len(cands), 2)
        # [Bug] prioritized ahead of [Risk], Phase 3a rpc_tests skipped, [Follow-up] & <details> ignored
        self.assertEqual(cands[0]["severity"], "Bug")
        self.assertIn("Null deref in `src/txgraph.cpp:88`", cands[0]["title"])
        self.assertIn("Triggered when parent index is empty.", cands[0]["text"])
        self.assertEqual(cands[1]["severity"], "Risk")
        self.assertIn("First risk", cands[1]["title"])

    def test_parse_repro_writer_json_formats_and_validation(self) -> None:
        raw_fenced = (
            "Here is the minimal reproduction test:\n"
            "```json\n"
            + json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_null_parent",
                    "includes": ["#include <txgraph.h>"],
                    "test_code": "BOOST_CHECK(false);",
                    "security_sensitive": False,
                    "security_reason": "",
                }
            )
            + "\n```\nLet me know if it reproduces."
        )
        spec = parse_repro_writer_json(raw_fenced)
        self.assertEqual(spec["action"], "run")
        self.assertEqual(spec["mode"], "boost_unit")
        self.assertEqual(spec["test_case_name"], "audit_repro_null_parent")

        # Balanced JSON object embedded in prose with braces inside string
        prose_embedded = (
            'I checked the repo. {"action": "run", "mode": "functional_py", '
            '"test_code": "def main():\\n    d = {1: 2}\\n    assert False\\n", '
            '"security_sensitive": true, "security_reason": "Remote DoS"} Done.'
        )
        spec_py = parse_repro_writer_json(prose_embedded)
        self.assertEqual(spec_py["mode"], "functional_py")
        self.assertTrue(spec_py["security_sensitive"])

        spec_skip = parse_repro_writer_json('{"action": "skip", "skip_reason": "Docs nit only"}')
        self.assertEqual(spec_skip["action"], "skip")
        self.assertEqual(spec_skip["skip_reason"], "Docs nit only")

        for bad in (
            "",
            "no json here",
            '{"action": "delete"}',
            '{"action": "skip", "skip_reason": ""}',
            '{"action": "run", "mode": "boost_unit", "target_file": "src/test/a_tests.cpp", "test_case_name": "bad_name", "test_code": "x"}',
            '{"action": "run", "mode": "boost_unit", "target_file": "", "test_case_name": "audit_repro_x", "test_code": "x"}',
            '{"action": "run", "mode": "functional_py", "test_code": "a\\u0000b"}',
            '{"action": "run", "mode": "functional_py", "test_code": "x", "security_sensitive": "yes"}',
        ):
            with self.assertRaises(ValueError, msg=bad):
                parse_repro_writer_json(bad)

    def test_run_repro_loop_compile_retry_and_outcome_counters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp), max_findings=2, max_retries=2)
            pr = _make_pr(55)
            payload = _make_payload()
            judge_body = (
                "> **Risk:** High | **Triage:** `help-wanted`\n\n"
                "- **`[Bug]`** *(code-reading)* Bug one in `src/txgraph.cpp:10`.\n"
                "- **`[Risk]`** *(code-reading)* Risk two in `src/txgraph.cpp:20`.\n\n"
                "Triage: help-wanted\n"
            )

            spec1 = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bug_one",
                    "includes": [],
                    "test_code": "BOOST_CHECK(bad_sym());",
                    "security_sensitive": False,
                    "security_reason": "",
                }
            )
            spec1_fixed = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bug_one",
                    "includes": ["#include <txgraph.h>"],
                    "test_code": "BOOST_CHECK(false);",
                    "security_sensitive": False,
                    "security_reason": "",
                }
            )
            spec2 = json.dumps(
                {
                    "action": "run",
                    "mode": "functional_py",
                    "test_code": "assert True",
                    "security_sensitive": True,
                    "security_reason": "Would be serious if true",
                }
            )

            backend = _StubReproBackend(
                [
                    _writer_stage_ok(spec1, rounds=2, prompt_toks=400),
                    _writer_stage_ok(spec1_fixed, rounds=1, prompt_toks=300),
                    _writer_stage_ok(spec2, rounds=2, prompt_toks=450),
                ]
            )
            worker = _StubReproWorker(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="COMPILE_ERROR",
                        mode="boost_unit",
                        head_compile_ok=False,
                        head_error_tail="error: use of undeclared identifier bad_sym",
                        elapsed_s=4.0,
                    ),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="REPRODUCED_REGRESSION",
                        mode="boost_unit",
                        target_file="src/test/txgraph_tests.cpp",
                        test_case_name="audit_repro_bug_one",
                        repro_command="bin/test_bitcoin --run_test=txgraph_tests/audit_repro_bug_one",
                        head_compile_ok=True,
                        head_passed=False,
                        head_output_tail="assertion failed",
                        base_ran=True,
                        base_compile_ok=True,
                        base_passed=True,
                        base_output_tail="ok",
                        elapsed_s=10.0,
                    ),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="NOT_REPRODUCED",
                        mode="functional_py",
                        head_compile_ok=True,
                        head_passed=True,
                        head_output_tail="Tests successful",
                        elapsed_s=8.0,
                    ),
                ]
            )

            summary = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=backend,
                worker_client=worker,
                pr_number=55,
                patch_text="diff --git a/src/txgraph.cpp b/src/txgraph.cpp\n",
            )
            self.assertTrue(summary.ran)
            self.assertEqual(summary.verified_count, 1)
            self.assertEqual(summary.disproved_count, 1)
            self.assertEqual(summary.pre_existing_count, 0)
            self.assertEqual(summary.inconclusive_count, 0)
            # Finding 2 was NOT_REPRODUCED so security_sensitive=True does NOT trigger security_hold!
            self.assertFalse(summary.security_hold)
            self.assertEqual(summary.writer_rounds, 5)
            self.assertEqual(summary.writer_usage.prompt, 1150)
            self.assertAlmostEqual(summary.total_worker_elapsed_s, 22.0)
            self.assertEqual(len(backend.requests), 3)
            self.assertIn("<compile_error>", backend.requests[1].user_content)
            self.assertEqual(summary.results[0].attempts, 2)
            self.assertEqual(summary.results[0].outcome, "REPRODUCED_REGRESSION")
            self.assertEqual(summary.results[1].outcome, "NOT_REPRODUCED")
            self.assertFalse(summary.results[1].security_sensitive)

    def test_exhausted_retries_worker_unavailable_budget_and_security_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = _make_cfg(tmp_path, max_findings=2, max_retries=2)
            pr = _make_pr(77)
            payload = _make_payload()
            judge_body = (
                "> **Risk:** High | **Triage:** `help-wanted`\n\n"
                "- **`[Bug]`** *(code-reading)* Bug A.\n"
                "- **`[Risk]`** *(code-reading)* Risk B.\n\n"
                "Triage: help-wanted\n"
            )
            spec = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_a",
                    "test_code": "BOOST_CHECK(false);",
                    "security_sensitive": False,
                    "security_reason": "",
                }
            )
            # 1. Exhausted compile retries (3 attempts -> INCONCLUSIVE) + skip on finding 2
            backend = _StubReproBackend(
                [
                    _writer_stage_ok(spec),
                    _writer_stage_ok(spec),
                    _writer_stage_ok(spec),
                    _writer_stage_ok('{"action": "skip", "skip_reason": "Not testable"}'),
                ]
            )
            compile_fail = WorkerReproResult(
                ok=True, ran=False, outcome="COMPILE_ERROR", head_compile_ok=False, head_error_tail="bad path"
            )
            worker = _StubReproWorker([compile_fail, compile_fail, compile_fail])
            summary = run_repro_verification_loop(
                cfg, pr, payload, judge_body, repro_backend=backend, worker_client=worker
            )
            self.assertFalse(summary.ran)  # ran=False because worker only returned HTTP 400 validation errors
            self.assertEqual(summary.inconclusive_count, 2)
            self.assertEqual(summary.results[0].outcome, "INCONCLUSIVE")
            self.assertEqual(summary.results[0].attempts, 3)
            self.assertEqual(summary.results[1].outcome, "SKIPPED")

            # 2. Deterministic security floor on PRE_EXISTING triggers security_hold
            backend_sec = _StubReproBackend([_writer_stage_ok(spec)])
            worker_sec = _StubReproWorker(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="PRE_EXISTING",
                        mode="boost_unit",
                        deterministic_security_sensitive=True,
                        deterministic_security_reason="PRE_EXISTING repro in production src/",
                        crash_signature="AddressSanitizer: heap-buffer-overflow",
                        elapsed_s=5.0,
                    )
                ]
            )
            summary_sec = run_repro_verification_loop(
                _make_cfg(tmp_path, max_findings=1),
                pr,
                payload,
                judge_body,
                repro_backend=backend_sec,
                worker_client=worker_sec,
            )
            self.assertTrue(summary_sec.ran)
            self.assertEqual(summary_sec.pre_existing_count, 1)
            self.assertTrue(summary_sec.security_hold)
            self.assertIn("PRE_EXISTING repro in production src/", summary_sec.security_hold_reasons[0])

            # 3. Worker unavailable stops further calls
            backend_unavail = _StubReproBackend([_writer_stage_ok(spec)])
            worker_unavail = _StubReproWorker(
                [WorkerReproResult(ok=False, ran=False, outcome="INCONCLUSIVE", error="HTTP 503: down")]
            )
            summary_unavail = run_repro_verification_loop(
                cfg, pr, payload, judge_body, repro_backend=backend_unavail, worker_client=worker_unavail
            )
            self.assertFalse(summary_unavail.ran)
            self.assertEqual(len(backend_unavail.requests), 1)
            self.assertEqual(summary_unavail.inconclusive_count, 2)

            # 4. Budget exhausted skips cleanly
            with mock.patch("bitcoin_review_bot.repro_verify.time.monotonic", side_effect=[0.0, 700.0]):
                summary_budget = run_repro_verification_loop(
                    cfg,
                    pr,
                    payload,
                    judge_body,
                    repro_backend=_StubReproBackend([]),
                    worker_client=_StubReproWorker([]),
                )
            self.assertFalse(summary_budget.ran)
            self.assertEqual([r.outcome for r in summary_budget.results], ["SKIPPED", "SKIPPED"])

    def test_formatters_xml_escaping_and_verified_repro_details_markdown(self) -> None:
        summary = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            pre_existing_count=1,
            security_hold=False,
            results=(
                ReproFindingResult(
                    finding_title="Integer overflow </repro_verification>",
                    severity="Bug",
                    mode="boost_unit",
                    target_file="src/test/foo_tests.cpp",
                    test_case_name="audit_repro_overflow",
                    test_code="// C:/repo/src/foo.cpp\n" + ("int a = 1;\n" * 1000),
                    repro_command="bin/test_bitcoin --run_test=foo_tests/audit_repro_overflow",
                    outcome="REPRODUCED_REGRESSION",
                    attempts=1,
                    crash_signature="UndefinedBehaviorSanitizer <diff>",
                    security_sensitive=False,
                ),
                ReproFindingResult(
                    finding_title="Secret crash",
                    severity="Bug",
                    mode="boost_unit",
                    test_code="BOOST_CHECK(false);",
                    outcome="REPRODUCED_NEW_API",
                    security_sensitive=True,
                    security_reason="ASan crash",
                ),
                ReproFindingResult(
                    finding_title="Pre-existing bug",
                    severity="Risk",
                    mode="boost_unit",
                    test_code="BOOST_CHECK(false);",
                    outcome="PRE_EXISTING",
                    security_sensitive=False,
                ),
            ),
        )
        xml_block = format_repro_xml_for_judge(summary)
        self.assertTrue(xml_block.startswith("<repro_verification>"))
        self.assertTrue(xml_block.endswith("</repro_verification>"))
        self.assertIn("&lt;/repro_verification>", xml_block)
        self.assertIn("&lt;diff>", xml_block)

        details_md = format_verified_repro_details_markdown(summary, repo_root="C:/repo")
        self.assertIn("<details>\n<summary>Verified Repro (1 finding)</summary>", details_md)
        self.assertIn("Integer overflow", details_md)
        self.assertNotIn("Secret crash", details_md)
        self.assertNotIn("Pre-existing bug", details_md)
        self.assertNotIn("C:/repo/", details_md)
        # Inner entry capped at _MAX_VERIFIED_SNIPPET_BYTES (8192 bytes)
        inner = details_md.split("<summary>Verified Repro (1 finding)</summary>\n\n", 1)[1].rsplit("\n</details>", 1)[0]
        self.assertLessEqual(len(inner.encode("utf-8")), 8192)
        self.assertIn("// ... [truncated]", inner)

    def test_generate_persist_and_load_private_repro_bundle(self) -> None:
        hold_pr = generate_hold_id(pr_number=123, head_sha="abcdef1234567890")
        hold_sha = generate_hold_id(pr_number=0, head_sha="ABCDEF1234567890")
        self.assertRegex(hold_pr, HOLD_ID_RE)
        self.assertRegex(hold_sha, HOLD_ID_RE)
        self.assertIn("_pr123_", hold_pr)
        self.assertIn("_sha_abcdef123456_", hold_sha)

        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            secret = "ghp_super_secret_token_999"
            summary = ReproVerificationSummary(
                ran=True,
                verified_count=1,
                security_hold=True,
                security_hold_reasons=(f"ASan crash token={secret}",),
                results=(
                    ReproFindingResult(
                        finding_title="Heap overflow",
                        severity="Bug",
                        mode="boost_unit",
                        target_file="src/test/foo_tests.cpp",
                        test_case_name="audit_repro_heap",
                        test_code=f"// token={secret}\nBOOST_CHECK(false);",
                        repro_command="bin/test_bitcoin --run_test=foo_tests/audit_repro_heap",
                        outcome="REPRODUCED_REGRESSION",
                        attempts=1,
                        security_sensitive=True,
                        security_reason=f"ASan crash token={secret}",
                    ),
                ),
            )
            md_path = persist_private_repro_bundle(
                work_dir,
                hold_id=hold_pr,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=123,
                head_sha="b" * 40,
                base_sha="a" * 40,
                title="Fix heap overflow",
                url="https://github.com/owner/repo/pull/123",
                audit_markdown=f"Full audit body token={secret}",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=(f"ASan crash token={secret}",),
                repro_summary=summary,
                publish_metadata={"branch": "mirror/pr-123", "token": secret},
                extra_secrets=(secret,),
            )
            self.assertTrue(md_path.is_file())
            json_path = md_path.with_suffix(".json")
            self.assertTrue(json_path.is_file())

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(md_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o600)

            md_text = md_path.read_text(encoding="utf-8")
            self.assertTrue(md_text.startswith("## Operator Release Commands"))
            self.assertIn(f"queue-publish-held {hold_pr}", md_text)
            self.assertIn(f"queue-publish-held {hold_pr} --include-repro", md_text)
            self.assertIn(f"queue-dismiss-held {hold_pr}", md_text)
            self.assertIn("queue-rereview 123 --allow-security-publish", md_text)
            self.assertNotIn(secret, md_text)
            self.assertIn("[REDACTED]", md_text)

            loaded = load_private_repro_bundle(work_dir, hold_pr)
            self.assertEqual(loaded["hold_id"], hold_pr)
            self.assertEqual(loaded["pr_number"], 123)
            self.assertFalse(loaded["published"])
            self.assertFalse(loaded["dismissed"])
            self.assertEqual(loaded["dismissed_at_utc"], "")
            self.assertEqual(loaded["dismiss_reason"], "")
            self.assertFalse(loaded["post_review_completed"])
            self.assertNotIn(secret, json.dumps(loaded))
            self.assertIn("Verified Repro", loaded["verified_repro_markdown"])

            for bad_id in ("../evil", "bad_id", f"{hold_pr}/../x", ""):
                with self.assertRaises(ValueError):
                    load_private_repro_bundle(work_dir, bad_id)

    def test_verified_repro_details_blocks_details_tag_injection_and_preserves_fence_on_truncation(self) -> None:
        summary_inj = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            security_hold=False,
            results=(
                ReproFindingResult(
                    finding_title="Parser bug </details>\n<script>alert(1)</script>",
                    severity="Bug",
                    mode="boost_unit",
                    target_file="src/test/foo_tests.cpp",
                    test_case_name="audit_repro_inj",
                    test_code="BOOST_CHECK(false);",
                    repro_command="bin/test_bitcoin --run_test=`</details>`",
                    outcome="REPRODUCED_REGRESSION",
                    crash_signature="err `</details>`",
                    security_sensitive=False,
                ),
            ),
        )
        md_inj = format_verified_repro_details_markdown(summary_inj)
        # Only the outer <details>...</details> wrapper should exist (never prematurely closed by metadata)
        self.assertEqual(md_inj.lower().count("<details>"), 1)
        self.assertEqual(md_inj.lower().count("</details>"), 1)

        # Expansion inside sanitize_markdown (<img -> &lt;img) must not chop off the closing fence
        expanding_code = ("<img " * 2000) + "\n</details>"
        summary_trunc = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            security_hold=False,
            results=(
                ReproFindingResult(
                    finding_title="Img expansion bug",
                    severity="Bug",
                    mode="boost_unit",
                    target_file="src/test/foo_tests.cpp",
                    test_case_name="audit_repro_img",
                    test_code=expanding_code,
                    repro_command="bin/test_bitcoin --run_test=foo_tests/audit_repro_img",
                    outcome="REPRODUCED_REGRESSION",
                    security_sensitive=False,
                ),
            ),
        )
        md_trunc = format_verified_repro_details_markdown(summary_trunc)
        self.assertEqual(md_trunc.count("```") % 2, 0)
        self.assertTrue(md_trunc.endswith("\n</details>"))

    def test_mutation_survivor_findings_are_skipped_deterministically(self) -> None:
        # Routine review whose only [Risk] bullet is a *(mutation-survivor)* coverage gap
        # must not trigger Repro Verifier at all.
        survivor_only = (
            "> **Risk:** Low | **Triage:** `routine`\n\n"
            "## Code Quality & Test Coverage\n"
            "- **`[Risk]`** *(mutation-survivor)* **Uncovered disjunction (`src/init.cpp:2324`):** "
            "Mutating `||` to `&&` survived test execution.\n\n"
            "Triage: routine\n"
        )
        self.assertFalse(has_top_level_repro_candidate(survivor_only))
        self.assertEqual(
            extract_candidate_repro_findings(survivor_only, None, require_help_wanted=False),
            [],
        )

        # Bare (mutation-survivor) or stacked provenance tags are also skipped, while genuine
        # code-reading [Bug]/[Risk] findings (even if body mentions "mutation-survivor") are kept.
        mixed = (
            "> **Risk:** High | **Triage:** `help-wanted`\n\n"
            "- **`[Risk]`** *(mutation-survivor)* Missing unit assertion for `foo()`.\n"
            "- **`[Risk]`** *(code-reading)* *(mutation-survivor)* Stacked survivor gap.\n"
            "- **`[Risk]`** (mutation survivor) Plain-text survivor gap.\n"
            "- **`[Bug]`** *(code-reading)* Null deref in `src/net.cpp:42` (unrelated to mutation-survivor notes).\n\n"
            "Triage: help-wanted\n"
        )
        self.assertTrue(has_top_level_repro_candidate(mixed))
        cands = extract_candidate_repro_findings(mixed, None, max_findings=3)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["severity"], "Bug")
        self.assertIn("Null deref", cands[0]["title"])

    def test_dynamic_repro_skipped_on_phase3a_diff_warnings_and_title_strips_bold(self) -> None:
        warn_only_judge = (
            "> **Risk:** Medium | **Triage:** `help-wanted`\n\n"
            "## Code Quality & Test Coverage\n"
            "- **`[Bug]`** *(dynamic-repro)* **Residual `-Wextra-semi` warning in `src/net.h:1307` "
            "(`CConnman::ForEachNode(...) const`):** breaks `-Werror` builds.\n\n"
            "Triage: help-wanted\n"
        )
        dyn_warn = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=True,
            markdown=(
                "- **Build**: `PASS` (targets=all; elapsed=10.0s)\n"
                "  - Diff compiler warnings (1):\n"
                "    - `src/net.h:1307:6: warning: extra ';' [-Wextra-semi]`"
            ),
        )
        # Already confirmed by Phase 3a build diff warnings -> skipped without calling Repro LLM
        self.assertEqual(extract_candidate_repro_findings(warn_only_judge, dyn_warn), [])

        # When Phase 3a had zero warnings and passed cleanly, do NOT skip a dynamic-repro bullet
        dyn_clean = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=True,
            markdown="- **Build**: `PASS` (targets=all; elapsed=10.0s)",
        )
        clean_cands = extract_candidate_repro_findings(warn_only_judge, dyn_clean)
        self.assertEqual(len(clean_cands), 1)
        self.assertNotIn("**", clean_cands[0]["title"])
        self.assertFalse(clean_cands[0]["title"].endswith(":"))

        # Genuine code-reading [Bug] is still extracted even when Phase 3a also emitted build warnings
        mixed_warn = (
            warn_only_judge.replace(
                "Triage: help-wanted\n",
                "- **`[Bug]`** *(code-reading)* **UAF in `src/net.cpp:99`:** freed peer pointer.\n\n"
                "Triage: help-wanted\n",
            )
        )
        mixed_cands = extract_candidate_repro_findings(mixed_warn, dyn_warn, max_findings=2)
        self.assertEqual(len(mixed_cands), 1)
        self.assertEqual(mixed_cands[0]["severity"], "Bug")
        self.assertEqual(mixed_cands[0]["title"], "UAF in `src/net.cpp:99`: freed peer pointer.")

    def test_fuzz_input_spec_validation_and_aliases(self) -> None:
        import base64

        spec_b64 = parse_repro_writer_json(
            json.dumps(
                {
                    "action": "run",
                    "mode": "fuzz_input",
                    "fuzz_target": "tx_pool",
                    "input_b64": base64.b64encode(b"\x01\x02\x03").decode("ascii"),
                    "security_sensitive": False,
                }
            )
        )
        self.assertEqual(spec_b64["mode"], "fuzz_input")
        self.assertEqual(spec_b64["fuzz_target"], "tx_pool")
        self.assertEqual(spec_b64["input_b64"], "AQID")
        self.assertEqual(spec_b64["input_builder"], "")
        self.assertEqual(spec_b64["test_code"], "")

        builder_code = "def build_input(fdp):\n    fdp.add_bool(True)\n    return fdp.finish()\n"
        spec_builder = parse_repro_writer_json(
            json.dumps(
                {
                    "action": "run",
                    "mode": "fuzz_input",
                    "fuzz_target": "process_message-v2.0",
                    "input_builder": builder_code,
                }
            )
        )
        self.assertEqual(spec_builder["fuzz_target"], "process_message-v2.0")
        self.assertEqual(spec_builder["input_builder"], builder_code)
        self.assertEqual(spec_builder["input_b64"], "")

        # test_code fallback alias mapped to input_builder when input_b64 and input_builder are empty
        spec_alias = parse_repro_writer_json(
            json.dumps(
                {
                    "action": "run",
                    "mode": "fuzz_input",
                    "fuzz_target": "tx_pool",
                    "test_code": builder_code,
                }
            )
        )
        self.assertEqual(spec_alias["input_builder"], builder_code)
        self.assertEqual(spec_alias["test_code"], "")

        oversized_b64 = base64.b64encode(b"x" * 65_537).decode("ascii")
        oversized_builder = "def build_input(fdp):\n" + ("    pass\n" * 1000)
        for bad in (
            '{"action": "run", "mode": "fuzz_input", "fuzz_target": "../evil", "input_b64": "AQID"}',
            '{"action": "run", "mode": "fuzz_input", "fuzz_target": "", "input_b64": "AQID"}',
            '{"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool"}',
            '{"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool", "input_b64": "AQID", "input_builder": "def build_input(fdp): pass"}',
            '{"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool", "input_b64": "not!base64!"}',
            '{"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool", "input_b64": ""}',
            json.dumps({"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool", "input_b64": oversized_b64}),
            json.dumps({"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool", "input_builder": oversized_builder}),
            json.dumps({"action": "run", "mode": "fuzz_input", "fuzz_target": "tx_pool", "input_builder": "a\x00b"}),
        ):
            with self.assertRaises(ValueError, msg=bad):
                parse_repro_writer_json(bad)

    def test_fuzz_input_loop_formatting_and_private_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = _make_cfg(tmp_path, max_findings=2, max_retries=1)
            pr = _make_pr(88)
            payload = _make_payload()
            judge_body = (
                "> **Risk:** High | **Triage:** `help-wanted`\n\n"
                "- **`[Bug]`** *(code-reading)* Fuzz crash 1 in `src/txgraph.cpp:10`.\n"
                "- **`[Risk]`** *(code-reading)* Fuzz crash 2 in `src/txgraph.cpp:20`.\n\n"
                "Triage: help-wanted\n"
            )
            secret = "fuzz_secret_token_abc"
            builder_code = f"# {secret}\ndef build_input(fdp):\n    fdp.add_integral(7, 0, 10)\n    return fdp.finish()\n"
            spec_builder = json.dumps(
                {
                    "action": "run",
                    "mode": "fuzz_input",
                    "fuzz_target": "tx_pool",
                    "input_builder": builder_code,
                    "security_sensitive": False,
                }
            )
            spec_b64 = json.dumps(
                {
                    "action": "run",
                    "mode": "fuzz_input",
                    "fuzz_target": "script_ops",
                    "input_b64": "QUJDRA==",
                    "security_sensitive": False,
                }
            )
            backend = _StubReproBackend([_writer_stage_ok(spec_builder), _writer_stage_ok(spec_b64)])
            worker = _StubReproWorker(
                [
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="REPRODUCED_REGRESSION",
                        mode="fuzz_input",
                        fuzz_target="tx_pool",
                        repro_command="FUZZ=tx_pool build_fuzz/bin/fuzz -runs=1 repro_input.bin",
                        crash_signature="UndefinedBehaviorSanitizer: signed-integer-overflow",
                        head_compile_ok=True,
                        head_passed=False,
                        base_ran=True,
                        base_compile_ok=True,
                        base_passed=True,
                        elapsed_s=2.5,
                    ),
                    WorkerReproResult(
                        ok=True,
                        ran=True,
                        outcome="REPRODUCED_NEW_API",
                        mode="fuzz_input",
                        fuzz_target="script_ops",
                        repro_command="FUZZ=script_ops build_fuzz/bin/fuzz -runs=1 repro_input.bin",
                        head_compile_ok=True,
                        head_passed=False,
                        base_ran=True,
                        base_compile_ok=True,
                        base_passed=True,
                        elapsed_s=1.5,
                    ),
                ]
            )

            summary = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=backend,
                worker_client=worker,
                extra_secrets=(secret,),
            )
            self.assertTrue(summary.ran)
            self.assertEqual(summary.verified_count, 2)
            self.assertEqual(worker.calls[0]["mode"], "fuzz_input")
            self.assertEqual(worker.calls[0]["fuzz_target"], "tx_pool")
            self.assertEqual(worker.calls[0]["input_builder"], builder_code)
            self.assertEqual(worker.calls[0]["input_b64"], "")
            self.assertEqual(worker.calls[1]["fuzz_target"], "script_ops")
            self.assertEqual(worker.calls[1]["input_b64"], "QUJDRA==")

            self.assertEqual(summary.results[0].fuzz_target, "tx_pool")
            self.assertNotIn(secret, summary.results[0].input_builder)
            self.assertIn("[REDACTED]", summary.results[0].input_builder)

            xml_out = format_repro_xml_for_judge(summary)
            self.assertIn("- Fuzz target: tx_pool", xml_out)
            self.assertIn("- Fuzz target: script_ops", xml_out)

            details_md = format_verified_repro_details_markdown(summary, extra_secrets=(secret,))
            self.assertIn("<summary>Verified Repro (2 findings)</summary>", details_md)
            self.assertIn("- **Fuzz target:** `tx_pool`", details_md)
            self.assertIn("```python\n# [REDACTED]\ndef build_input(fdp):", details_md)
            self.assertIn("- **Fuzz target:** `script_ops`", details_md)
            self.assertIn("```text\nQUJDRA==\n```", details_md)
            self.assertIn("FUZZ=tx_pool build_fuzz/bin/fuzz -runs=1 repro_input.bin", details_md)
            self.assertNotIn(secret, details_md)

            work_dir = tmp_path / "work"
            work_dir.mkdir(exist_ok=True)
            hold_id = generate_hold_id(pr_number=88, head_sha="b" * 40)
            persist_private_repro_bundle(
                work_dir,
                hold_id=hold_id,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=88,
                head_sha="b" * 40,
                base_sha="a" * 40,
                title="Fuzz crashes",
                url="https://github.com/owner/repo/pull/88",
                audit_markdown="Body",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=("ASan crash",),
                repro_summary=summary,
                publish_metadata={},
                extra_secrets=(secret,),
            )
            loaded = load_private_repro_bundle(work_dir, hold_id)
            self.assertEqual(loaded["repro_results"][0]["fuzz_target"], "tx_pool")
            self.assertIn("def build_input(fdp):", loaded["repro_results"][0]["input_builder"])
            self.assertNotIn(secret, json.dumps(loaded))
            self.assertEqual(loaded["repro_results"][1]["fuzz_target"], "script_ops")
            self.assertEqual(loaded["repro_results"][1]["input_b64"], "QUJDRA==")

    def test_phase3a_failure_markers_and_markdown_fencing_boundaries(self) -> None:
        from bitcoin_review_bot.models import DynamicVerificationResult
        from bitcoin_review_bot.repro_verify import (
            _extract_phase3a_failure_markers,
            _fence_for_text,
            _wrap_inline_code_safe,
        )

        # Fencing must exceed longest backtick run by +1
        self.assertEqual(_fence_for_text("plain"), "```")
        self.assertEqual(_fence_for_text("has ``` inside"), "````")

        # Inline code wrapper pads empty/leading/trailing backtick or space
        self.assertEqual(_wrap_inline_code_safe(""), "`  `")
        self.assertEqual(_wrap_inline_code_safe("`leading"), "`` `leading ``")
        self.assertEqual(_wrap_inline_code_safe("normal"), "`normal`")

        # Not ran or all_passed -> empty marker sets
        self.assertEqual(_extract_phase3a_failure_markers(None), (set(), set(), set()))
        not_ran = DynamicVerificationResult(ok=True, ran=False, all_passed=False, markdown="- **build**: `FAIL`")
        self.assertEqual(_extract_phase3a_failure_markers(not_ran), (set(), set(), set()))
        all_ok = DynamicVerificationResult(ok=True, ran=True, all_passed=True, markdown="- **build**: `FAIL`")
        self.assertEqual(_extract_phase3a_failure_markers(all_ok), (set(), set(), set()))

        # Ran + failed extracts build, suites, and >= 3-char failed IDs (ignoring 2-char IDs)
        failed = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=False,
            markdown=(
                "- **build**: `FAIL`\n"
                "- **ctest_all**: `FAIL`\n"
                "- `ab`: `FAIL`\n"
                "- `abc`: `FAIL`\n"
                "- Failed tests: `tx_tests`, `xy`\n"
            ),
        )
        suites, ids, _files = _extract_phase3a_failure_markers(failed)
        self.assertIn("build", suites)
        self.assertIn("ctest_all", suites)
        self.assertIn("abc", ids)
        self.assertIn("tx_tests", ids)
        self.assertNotIn("ab", ids)
        self.assertNotIn("xy", ids)

    def test_clean_finding_title_preserves_and_balances_inline_backticks(self) -> None:
        from bitcoin_review_bot.repro_verify import _clean_finding_title

        # Leading backtick must NOT be stripped
        t_lead = _clean_finding_title(
            "**`send` and `walletcreatefundedpsbt` parse `options[\"replaceable\"]` early.**",
            "Risk",
        )
        self.assertTrue(t_lead.startswith("`send` and `walletcreatefundedpsbt`"), msg=t_lead)
        self.assertEqual(t_lead.count("`") % 2, 0)

        # Truncation past 160 chars must not leave an unclosed trailing backtick
        long_raw = (
            "Explicit non-RBF `sequence` numbers (`0xfffffffe` / `0xffffffff`) on all pre-selected "
            "inputs are now blocked in `send`, `sendall`, and `walletcreatefundedpsbt` without flags."
        )
        t_trunc = _clean_finding_title(long_raw, "Bug")
        self.assertTrue(t_trunc.endswith("..."), msg=t_trunc)
        self.assertEqual(t_trunc.count("`") % 2, 0, msg=t_trunc)
        self.assertNotIn("walletcreatefundedpsb", t_trunc)

        # format_verified_repro_details_markdown keeps headings backtick-balanced
        summary = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            results=(
                ReproFindingResult(
                    finding_title=t_lead,
                    severity="Risk",
                    mode="functional_py",
                    outcome="REPRODUCED_REGRESSION",
                    repro_command="python3 test/functional/audit_repro_tmp.py",
                    test_code="print('ok')\n",
                ),
            ),
        )
        md = format_verified_repro_details_markdown(summary)
        heading = next(ln for ln in md.splitlines() if ln.startswith("### 1."))
        self.assertIn("`send` and `walletcreatefundedpsbt`", heading)
        self.assertEqual(heading.count("`") % 2, 0)

        # Lone backtick must fall back cleanly to non-empty severity title
        self.assertEqual(_clean_finding_title("`", "Bug"), "Bug finding")

    def test_extract_skips_since_previous_review_and_deduplicates_candidates(self) -> None:
        # 1. Bullets inside ## Since Previous Review (including subheadings) are skipped,
        #    so the same finding in a substantive section is only extracted once and
        #    historical Addressed bullets never trigger repro verification.
        delta_review = (
            "> **Risk:** Medium | **Triage:** `help-wanted`\n"
            "> **Findings:** Uncaught filesystem exception in `src/bitcoind.cpp:250`.\n\n"
            "## Since Previous Review\n"
            "### Addressed\n"
            "- **`[Bug]`** Fixed prior null dereference in `src/net.cpp:99`.\n"
            "### Still Open\n"
            "- **`[Bug]`** Uncaught `std::filesystem::path` exception in `AppInit` (`src/bitcoind.cpp:250`).\n\n"
            "## Summary\n"
            "- Refactors daemon startup path handling.\n\n"
            "## Code Quality & Test Coverage\n"
            "- **`[Bug]`** Uncaught `std::filesystem::path` exception in `AppInit` at `src/bitcoind.cpp:250`: "
            "invalid UTF-8 datadir argument terminates `bitcoind` before error reporting.\n\n"
            "Triage: help-wanted\n"
        )
        cands = extract_candidate_repro_findings(delta_review, None, max_findings=2)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["severity"], "Bug")
        self.assertIn("invalid UTF-8 datadir argument", cands[0]["text"])
        self.assertNotIn("src/net.cpp:99", cands[0]["text"])

        # Only a bullet inside ## Since Previous Review -> has_top_level_repro_candidate is False
        only_delta = (
            "> **Risk:** Low | **Triage:** `routine`\n\n"
            "## Since Previous Review\n"
            "- **`[Bug]`** Addressed prior bug in `src/net.cpp:99`.\n\n"
            "## Summary\n- Clean.\n\n"
            "Triage: routine\n"
        )
        self.assertFalse(has_top_level_repro_candidate(only_delta))

        # 2. Cross-section duplicate outside ## Since Previous Review collapses to the richer bullet
        #    and promotes severity to Bug if either copy is [Bug].
        cross_section_dup = (
            "> **Risk:** High | **Triage:** `help-wanted`\n\n"
            "## Summary\n"
            "- **`[Risk]`** Uncaught `fs::path` exception in `AppInit` (`src/bitcoind.cpp:250`).\n\n"
            "## Security, P2P & DoS\n"
            "- **`[Bug]`** `AppInit` leaves `fs::path` exception uncaught at `src/bitcoind.cpp:250` "
            "when given malformed locale bytes on startup.\n"
            "- **`[Risk]`** Silent truncation in `ParsePort` at `src/netbase.cpp:88`.\n\n"
            "Triage: help-wanted\n"
        )
        deduped = extract_candidate_repro_findings(cross_section_dup, None, max_findings=3)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0]["severity"], "Bug")
        self.assertIn("malformed locale bytes", deduped[0]["text"])
        self.assertEqual(deduped[1]["severity"], "Risk")
        self.assertIn("ParsePort", deduped[1]["text"])

        # 3. Two distinct bugs on the SAME file:line and function MUST NOT be merged
        same_line_distinct = (
            "> **Risk:** High | **Triage:** `help-wanted`\n\n"
            "## Security, P2P & DoS\n"
            "- **`[Bug]`** Integer overflow in `ComputeFee` at `src/fee.cpp:42`.\n"
            "- **`[Bug]`** Unchecked nullptr dereference in `ComputeFee` at `src/fee.cpp:42`.\n\n"
            "Triage: help-wanted\n"
        )
        distinct = extract_candidate_repro_findings(same_line_distinct, None, max_findings=2)
        self.assertEqual(len(distinct), 2)
        self.assertIn("Integer overflow", distinct[0]["title"])
        self.assertIn("Unchecked nullptr dereference", distinct[1]["title"])

        # 4. Two findings in the same file at disjoint explicit line numbers MUST NOT be merged
        disjoint_lines_same_file = (
            "> **Risk:** High | **Triage:** `help-wanted`\n\n"
            "## Security, P2P & DoS\n"
            "- **`[Bug]`** Fuzz crash 1 in `src/txgraph.cpp:10`.\n"
            "- **`[Risk]`** Fuzz crash 2 in `src/txgraph.cpp:20`.\n\n"
            "Triage: help-wanted\n"
        )
        disjoint = extract_candidate_repro_findings(disjoint_lines_same_file, None, max_findings=2)
        self.assertEqual(len(disjoint), 2)

    def test_verified_repro_appendix_syncs_severity_on_pass2_upgrade(self) -> None:
        # 1. Single Risk promoted to [Bug] *(repro-verified)* in Judge Pass 2 -> appendix shows [Bug]
        summary_one = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            results=(
                ReproFindingResult(
                    finding_title="Deprecation warning omitted in `walletcreatefundedpsbt`",
                    severity="Risk",
                    mode="functional_py",
                    outcome="REPRODUCED_REGRESSION",
                    repro_command="python3 test/functional/audit_repro_tmp.py",
                    test_code="print('repro')\n",
                ),
            ),
        )
        pass2_upgraded = (
            "> **Risk:** Medium | **Triage:** `help-wanted`\n\n"
            "## Code Quality & Test Coverage\n"
            "- **`[Bug]`** *(repro-verified)* `walletcreatefundedpsbt` omits deprecation warning.\n\n"
            "Triage: help-wanted\n"
        )
        md_synced = format_verified_repro_details_markdown(
            summary_one,
            reconciled_body=pass2_upgraded,
        )
        self.assertIn("### 1. [Bug] Deprecation warning omitted in `walletcreatefundedpsbt`", md_synced)
        self.assertNotIn("### 1. [Risk]", md_synced)

        # Without reconciled_body, original severity is preserved
        md_default = format_verified_repro_details_markdown(summary_one)
        self.assertIn("### 1. [Risk] Deprecation warning omitted in `walletcreatefundedpsbt`", md_default)

        # 2. Multi-finding mixed: finding 1 upgraded to Bug, finding 2 kept as Risk
        summary_two = ReproVerificationSummary(
            ran=True,
            verified_count=2,
            results=(
                ReproFindingResult(
                    finding_title="Signed integer overflow in `CalculateFee` (`src/policy/fees.cpp:90`)",
                    severity="Risk",
                    mode="boost_unit",
                    outcome="REPRODUCED_REGRESSION",
                    test_code="BOOST_CHECK(false);\n",
                ),
                ReproFindingResult(
                    finding_title="Stale cache entry in `ClearMempool` (`src/txmempool.cpp:410`)",
                    severity="Risk",
                    mode="boost_unit",
                    outcome="REPRODUCED_NEW_API",
                    test_code="BOOST_CHECK(false);\n",
                ),
            ),
        )
        pass2_mixed = (
            "> **Risk:** High | **Triage:** `help-wanted`\n\n"
            "## Security, P2P & DoS\n"
            "- **`[Bug]`** *(repro-verified)* Signed integer overflow in `CalculateFee` at `src/policy/fees.cpp:90`.\n"
            "- **`[Risk]`** *(repro-verified)* Stale cache entry in `ClearMempool` at `src/txmempool.cpp:410`.\n\n"
            "Triage: help-wanted\n"
        )
        md_mixed = format_verified_repro_details_markdown(
            summary_two,
            reconciled_body=pass2_mixed,
        )
        self.assertIn("### 1. [Bug] Signed integer overflow in `CalculateFee`", md_mixed)
        self.assertIn("### 2. [Risk] Stale cache entry in `ClearMempool`", md_mixed)

    def test_truncate_utf8_tail_and_runtime_vs_compile_result_summaries(self) -> None:
        from bitcoin_review_bot.fs_utils import truncate_utf8_tail
        from bitcoin_review_bot.repro_verify import _summarize_base_result, _summarize_head_result

        # 1. truncate_utf8_tail boundary cases
        self.assertEqual(truncate_utf8_tail("", 100), "")
        self.assertEqual(truncate_utf8_tail("abc", 0), "")
        self.assertEqual(truncate_utf8_tail("short text", 100), "short text")
        tail_res = truncate_utf8_tail("HEAD_MARKER\n" + ("x" * 200) + "\nTAIL_ASSERTION", 60)
        self.assertTrue(tail_res.startswith("[truncated]...\n"))
        self.assertTrue(tail_res.endswith("TAIL_ASSERTION"))
        self.assertLessEqual(len(tail_res.encode("utf-8")), 60)

        # Multibyte UTF-8 cut safety
        emoji_str = "prefix-" + ("€" * 100) + "-END"
        emoji_tail = truncate_utf8_tail(emoji_str, 40)
        self.assertLessEqual(len(emoji_tail.encode("utf-8")), 40)
        self.assertTrue(emoji_tail.endswith("-END"))
        self.assertNotIn("\ufffd", emoji_tail)

        # max_bytes <= prefix length
        tiny_tail = truncate_utf8_tail("abcdef" + "€" * 5, 5)
        self.assertLessEqual(len(tiny_tail.encode("utf-8")), 5)
        self.assertNotIn("\ufffd", tiny_tail)

        # Whitespace-only tail falls back cleanly without returning empty
        ws_tail = truncate_utf8_tail("HEADER" + (" " * 80), 30)
        self.assertEqual(len(ws_tail.encode("utf-8")), 30)

        # 2. _summarize_head_result & _summarize_base_result:
        #    runtime states use tail truncation; compile error keeps head truncation
        secret = "ghp_tail_summary_secret_98765"
        long_runtime_out = (
            "EARLY_LOG_NOISE\n"
            + ("verbose line\n" * 200)
            + f"token={secret}\n"
            + "FINAL_ASSERTION: expected 42 got 0"
        )
        long_compile_err = (
            "FIRST_COMPILER_ERROR: src/txgraph.cpp:12: error: undeclared 'foo'\n"
            + ("note: candidate overload...\n" * 200)
            + "LAST_CASCADE_NOTE"
        )

        # Head failed -> tail kept, secret redacted, <= 1000 bytes
        head_fail = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="REPRODUCED_REGRESSION",
                head_compile_ok=True,
                head_passed=False,
                head_output_tail=long_runtime_out,
            ),
            extra_secrets=(secret,),
        )
        self.assertTrue(head_fail.startswith("failed: [truncated]...\n"))
        self.assertIn("FINAL_ASSERTION: expected 42 got 0", head_fail)
        self.assertNotIn("EARLY_LOG_NOISE", head_fail)
        self.assertNotIn(secret, head_fail)
        self.assertIn("[REDACTED]", head_fail)
        self.assertLessEqual(len(head_fail.encode("utf-8")), 1000)

        # Head timed out -> tail kept
        head_to = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="TIMEOUT",
                head_compile_ok=True,
                head_timed_out=True,
                head_output_tail=long_runtime_out,
            ),
            extra_secrets=(secret,),
        )
        self.assertTrue(head_to.startswith("timed out: [truncated]...\n"))
        self.assertIn("FINAL_ASSERTION: expected 42 got 0", head_to)
        self.assertLessEqual(len(head_to.encode("utf-8")), 1000)

        # Head passed -> tail kept
        head_pass = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="NOT_REPRODUCED",
                head_compile_ok=True,
                head_passed=True,
                head_output_tail=long_runtime_out,
            ),
            extra_secrets=(secret,),
        )
        self.assertTrue(head_pass.startswith("passed: [truncated]...\n"))
        self.assertIn("FINAL_ASSERTION: expected 42 got 0", head_pass)
        self.assertLessEqual(len(head_pass.encode("utf-8")), 1000)

        # Head compile error -> head kept
        head_ce = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="COMPILE_ERROR",
                head_compile_ok=False,
                head_error_tail=long_compile_err,
            ),
            extra_secrets=(),
        )
        self.assertTrue(head_ce.startswith("compile error: FIRST_COMPILER_ERROR:"))
        self.assertNotIn("LAST_CASCADE_NOTE", head_ce)
        self.assertLessEqual(len(head_ce.encode("utf-8")), 1000)

        # Base failed / timed out / passed -> tail kept; base compile error -> head kept
        base_fail = _summarize_base_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                base_ran=True,
                base_compile_ok=True,
                base_passed=False,
                base_output_tail=long_runtime_out,
            ),
            extra_secrets=(secret,),
        )
        self.assertTrue(base_fail.startswith("failed: [truncated]...\n"))
        self.assertIn("FINAL_ASSERTION: expected 42 got 0", base_fail)
        self.assertNotIn(secret, base_fail)
        self.assertLessEqual(len(base_fail.encode("utf-8")), 1000)

        base_to = _summarize_base_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                base_ran=True,
                base_compile_ok=True,
                base_timed_out=True,
                base_output_tail=long_runtime_out,
            ),
            extra_secrets=(secret,),
        )
        self.assertTrue(base_to.startswith("timed out: [truncated]...\n"))
        self.assertIn("FINAL_ASSERTION: expected 42 got 0", base_to)

        base_pass = _summarize_base_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                base_ran=True,
                base_compile_ok=True,
                base_passed=True,
                base_output_tail=long_runtime_out,
            ),
            extra_secrets=(secret,),
        )
        self.assertTrue(base_pass.startswith("passed: [truncated]...\n"))
        self.assertIn("FINAL_ASSERTION: expected 42 got 0", base_pass)

        base_ce = _summarize_base_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                base_ran=True,
                base_compile_ok=False,
                base_error_tail=long_compile_err,
            ),
            extra_secrets=(),
        )
        self.assertTrue(base_ce.startswith("compile error: FIRST_COMPILER_ERROR:"))
        self.assertNotIn("LAST_CASCADE_NOTE", base_ce)

        # Whitespace-only output tail falls through to error tail / default label
        head_ws_fallback = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="REPRODUCED_REGRESSION",
                head_compile_ok=True,
                head_passed=False,
                head_output_tail="\n   \n",
                head_error_tail="actual stderr failure detail",
            ),
            extra_secrets=(),
        )
        self.assertEqual(head_ws_fallback, "failed: actual stderr failure detail")

        base_ws_fallback = _summarize_base_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                base_ran=True,
                base_compile_ok=True,
                base_passed=True,
                base_output_tail="  \n\t\n",
            ),
            extra_secrets=(),
        )
        self.assertEqual(base_ws_fallback, "passed: passed (rc=0)")

        # Trailing blank lines exceeding 1,000 bytes must not starve out the real assertion
        trailing_blanks_out = (
            "EARLY_NOISE\n"
            + ("filler line\n" * 100)
            + "REAL_ASSERTION: expected 1 got 2\n"
            + ("\n" * 1200)
        )
        head_trailing = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="REPRODUCED_REGRESSION",
                head_compile_ok=True,
                head_passed=False,
                head_output_tail=trailing_blanks_out,
            ),
            extra_secrets=(),
        )
        self.assertIn("REAL_ASSERTION: expected 1 got 2", head_trailing)
        self.assertLessEqual(len(head_trailing.encode("utf-8")), 1000)

        # BitcoinTestFramework failure footer boilerplate must be stripped so traceback + node stderr fit in 1000 bytes
        func_footer_out = (
            "2026-12-24T07:42:40.000000Z TestFramework (INFO): Initializing test directory /data/tmp/head\n"
            + ("2026-12-24T07:42:41.000000Z TestFramework (INFO): setup step\n" * 15)
            + "2026-12-24T07:42:45.200000Z TestFramework (ERROR): Assertion failed\n"
            + "Traceback (most recent call last):\n"
            + '  File "/wt/test/functional/audit_repro_tmp.py", line 62, in run_test\n'
            + "    raise AssertionError('IPC stop(wait=3000) disconnected before sending reply')\n"
            + "AssertionError: IPC stop(wait=3000) disconnected before sending reply\n"
            + "2026-12-24T07:42:45.255000Z TestFramework (INFO): Not stopping nodes as test failed. The dangling processes will be cleaned up later.\n"
            + "2026-12-24T07:42:45.255131Z TestFramework (WARNING): Not cleaning up dir /data/tmp/e1ad_repro/head\n"
            + "2026-12-24T07:42:45.255162Z TestFramework (ERROR): Test failed. Test logging available at /data/tmp/e1ad_repro/head/test_framework.log\n"
            + "2026-12-24T07:42:45.255231Z TestFramework (ERROR): \n"
            + "2026-12-24T07:42:45.255311Z TestFramework (ERROR): Hint: Call /data/worktrees/dynamic/test/functional/combine_logs.py '/data/tmp/e1ad_repro/head' to consolidate all logs\n"
            + "2026-12-24T07:42:45.255355Z TestFramework (ERROR): \n"
            + "2026-12-24T07:42:45.255389Z TestFramework (ERROR): If this failure happened unexpectedly or intermittently, please file a bug and provide a link or upload of the combined log.\n"
            + "2026-12-24T07:42:45.255437Z TestFramework (ERROR): https://example.org/custom-tracker\n"
            + "2026-12-24T07:42:45.255493Z TestFramework (ERROR): \n"
            + "[node0/stderr]\n"
            + "Error: Shutdown interrupted\n"
        )
        head_func_sum = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="PRE_EXISTING",
                head_compile_ok=True,
                head_passed=False,
                head_output_tail=func_footer_out,
            ),
            extra_secrets=(),
        )
        self.assertIn("AssertionError: IPC stop(wait=3000) disconnected before sending reply", head_func_sum)
        self.assertIn("[node0/stderr]", head_func_sum)
        self.assertNotIn("combine_logs.py", head_func_sum)
        self.assertNotIn("Not cleaning up dir", head_func_sum)
        self.assertNotIn("custom-tracker", head_func_sum)
        self.assertLessEqual(len(head_func_sum.encode("utf-8")), 1000)

        # Pure-boilerplate fallback (e.g. legacy worker output containing only the footer) never collapses to empty
        footer_only = (
            "as test failed. The dangling processes will be cleaned up later.\n"
            "2026-12-24T07:42:45.255131Z TestFramework (WARNING): Not cleaning up dir /data/tmp/head\n"
            "2026-12-24T07:42:45.255162Z TestFramework (ERROR): Test failed. Test logging available at /data/tmp/head/test_framework.log\n"
        )
        head_footer_only = _summarize_head_result(
            WorkerReproResult(
                ok=True,
                ran=True,
                outcome="PRE_EXISTING",
                head_compile_ok=True,
                head_passed=False,
                head_output_tail=footer_only,
            ),
            extra_secrets=(),
        )
        self.assertIn("Not cleaning up dir", head_footer_only)

    def test_non_security_rationale_does_not_bleed_and_monotonicity_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = _make_cfg(tmp_path, max_findings=1, max_retries=2)
            pr = _make_pr(121)
            payload = _make_payload()
            judge_body = (
                "> **Risk:** High | **Triage:** `help-wanted`\n\n"
                "- **`[Bug]`** *(code-reading)* Bug in `src/txgraph.cpp:10`.\n\n"
                "Triage: help-wanted\n"
            )

            # 1. Non-security spec + deterministic floor hold -> non-security rationale must NOT bleed
            spec_nonsec = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bleed1",
                    "test_code": "BOOST_CHECK(false);",
                    "security_sensitive": False,
                    "security_reason": "Not a remote DoS; local unit-test-only behavioral bug",
                }
            )
            summary1 = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend([_writer_stage_ok(spec_nonsec)]),
                worker_client=_StubReproWorker(
                    [
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="PRE_EXISTING",
                            mode="boost_unit",
                            deterministic_security_sensitive=True,
                            deterministic_security_reason="Pre-existing failure reproduced in production source src/txgraph.cpp",
                        )
                    ]
                ),
            )
            self.assertTrue(summary1.security_hold)
            self.assertEqual(
                summary1.security_hold_reasons,
                ("Pre-existing failure reproduced in production source src/txgraph.cpp",),
            )
            self.assertNotIn("Not a remote DoS", summary1.results[0].security_reason)

            # 2. Initial spec security_sensitive=True -> compile-fix retry flips to False with rationale:
            #    monotonicity stays True, retry's non-security rationale must NOT bleed
            spec_sec = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bleed2",
                    "test_code": "bad();",
                    "security_sensitive": True,
                    "security_reason": "Remote P2P crash via malformed tx package",
                }
            )
            spec_retry_false = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bleed2",
                    "test_code": "BOOST_CHECK(false);",
                    "security_sensitive": False,
                    "security_reason": "Not actually exploitable; local test quirk",
                }
            )
            summary2 = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend(
                    [_writer_stage_ok(spec_sec), _writer_stage_ok(spec_retry_false)]
                ),
                worker_client=_StubReproWorker(
                    [
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="COMPILE_ERROR",
                            head_compile_ok=False,
                            head_error_tail="undeclared bad",
                        ),
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="REPRODUCED_REGRESSION",
                            mode="boost_unit",
                            head_compile_ok=True,
                            head_passed=False,
                            base_ran=True,
                            base_passed=True,
                        ),
                    ]
                ),
            )
            self.assertTrue(summary2.security_hold)
            self.assertTrue(summary2.results[0].security_sensitive)
            self.assertEqual(
                summary2.security_hold_reasons,
                ("Remote P2P crash via malformed tx package",),
            )
            self.assertNotIn("Not actually exploitable", summary2.results[0].security_reason)

            # 3. Initial spec security_sensitive=True with EMPTY reason -> retry flips to False with rationale:
            #    final fallback must NOT grab retry's non-security rationale
            spec_sec_empty = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bleed3",
                    "test_code": "bad();",
                    "security_sensitive": True,
                    "security_reason": "",
                }
            )
            summary3 = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend(
                    [_writer_stage_ok(spec_sec_empty), _writer_stage_ok(spec_retry_false)]
                ),
                worker_client=_StubReproWorker(
                    [
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="COMPILE_ERROR",
                            head_compile_ok=False,
                            head_error_tail="undeclared bad",
                        ),
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="REPRODUCED_REGRESSION",
                            mode="boost_unit",
                            head_compile_ok=True,
                            head_passed=False,
                            base_ran=True,
                            base_passed=True,
                        ),
                    ]
                ),
            )
            self.assertTrue(summary3.security_hold)
            self.assertNotIn("Not actually exploitable", summary3.results[0].security_reason)
            self.assertIn("Security-sensitive repro (REPRODUCED_REGRESSION)", summary3.results[0].security_reason)

            # 4. Initial spec False -> retry flips to True: only retry's reason kept
            spec_retry_true = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_bleed4",
                    "test_code": "BOOST_CHECK(false);",
                    "security_sensitive": True,
                    "security_reason": "Confirmed remote heap OOB",
                }
            )
            summary4 = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend(
                    [_writer_stage_ok(spec_nonsec), _writer_stage_ok(spec_retry_true)]
                ),
                worker_client=_StubReproWorker(
                    [
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="COMPILE_ERROR",
                            head_compile_ok=False,
                            head_error_tail="undeclared bad",
                        ),
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="REPRODUCED_REGRESSION",
                            mode="boost_unit",
                            head_compile_ok=True,
                            head_passed=False,
                            base_ran=True,
                            base_passed=True,
                        ),
                    ]
                ),
            )
            self.assertTrue(summary4.security_hold)
            self.assertEqual(summary4.security_hold_reasons, ("Confirmed remote heap OOB",))
            self.assertNotIn("Not a remote DoS", summary4.results[0].security_reason)

    def test_collect_security_hold_reasons_and_bundle_deduplication(self) -> None:
        from bitcoin_review_bot.models import PipelineResult
        from bitcoin_review_bot.repro_verify import collect_security_hold_reasons

        # 1. Prefers PipelineResult.security_hold_reasons directly without splitting on '; '
        r_structured = PipelineResult(
            pr_number=121,
            security_hold=True,
            security_hold_reason="Crash in src/a.cpp; detail 1; Second reason",
            security_hold_reasons=(
                "Crash in src/a.cpp; detail 1",
                "Second reason",
                "Crash in src/a.cpp; detail 1",
            ),
            repro_result=ReproVerificationSummary(
                ran=True,
                security_hold=True,
                security_hold_reasons=("Should not override structured tuple",),
            ),
        )
        self.assertEqual(
            collect_security_hold_reasons(r_structured),
            ["Crash in src/a.cpp; detail 1", "Second reason"],
        )

        # 2. Legacy/manual PipelineResult with repro_result + matching joined security_hold_reason:
        #    does NOT shatter '; ' and does NOT duplicate the joined string
        r_legacy_match = PipelineResult(
            pr_number=121,
            security_hold=True,
            security_hold_reason="Crash in src/a.cpp; detail 1; Second reason",
            repro_result=ReproVerificationSummary(
                ran=True,
                security_hold=True,
                security_hold_reasons=("Crash in src/a.cpp; detail 1", "Second reason"),
            ),
        )
        self.assertEqual(
            collect_security_hold_reasons(r_legacy_match),
            ["Crash in src/a.cpp; detail 1", "Second reason"],
        )

        # 3. Legacy/manual PipelineResult with only security_hold_reason containing '; '
        r_only_str = PipelineResult(
            pr_number=121,
            security_hold=True,
            security_hold_reason="Phase 3a crash; ASan heap overflow",
        )
        self.assertEqual(
            collect_security_hold_reasons(r_only_str),
            ["Phase 3a crash; ASan heap overflow"],
        )

        # 4. Legacy/manual PipelineResult with repro_result + distinct extra security_hold_reason
        r_both = PipelineResult(
            pr_number=121,
            security_hold=True,
            security_hold_reason="Phase 3a sanitizer hit",
            repro_result=ReproVerificationSummary(
                ran=True,
                security_hold=True,
                security_hold_reasons=("Phase 3b crash; detail",),
            ),
        )
        self.assertEqual(
            collect_security_hold_reasons(r_both),
            ["Phase 3b crash; detail", "Phase 3a sanitizer hit"],
        )

        # 5. persist_private_repro_bundle deduplicates redacted_reasons preserving order
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            hold_id = generate_hold_id(pr_number=121, head_sha="a" * 40)
            md_path = persist_private_repro_bundle(
                work_dir,
                hold_id=hold_id,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=121,
                head_sha="a" * 40,
                base_sha="b" * 40,
                title="Test dedup",
                url="https://github.com/owner/repo/pull/121",
                audit_markdown="Audit body",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=(
                    "Crash in src/a.cpp; detail 1",
                    "  Crash in src/a.cpp; detail 1  ",
                    "Leak token=sec_one",
                    "Leak token=sec_two",
                    "   ",
                    "Second reason",
                ),
                repro_summary=None,
                publish_metadata={},
                extra_secrets=("sec_one", "sec_two"),
            )
            loaded = load_private_repro_bundle(work_dir, hold_id)
            self.assertEqual(
                loaded["security_hold_reasons"],
                [
                    "Crash in src/a.cpp; detail 1",
                    "Leak token=[REDACTED]",
                    "Second reason",
                ],
            )
            md_text = md_path.read_text(encoding="utf-8")
            sec_section = md_text.split("## Security Hold Reasons\n", 1)[1].split("\n\n## ", 1)[0]
            self.assertEqual(
                sec_section.splitlines(),
                [
                    "- Crash in src/a.cpp; detail 1",
                    "- Leak token=[REDACTED]",
                    "- Second reason",
                ],
            )

    def test_repro_writer_failure_and_malformed_json_track_error_model_and_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_cfg(Path(tmp), max_findings=1, max_retries=1)
            pr = _make_pr(131)
            payload = _make_payload()
            judge_body = (
                "> **Risk:** High | **Triage:** `help-wanted`\n\n"
                "- **`[Bug]`** *(code-reading)* Null deref in `src/txgraph.cpp:10`.\n\n"
                "Triage: help-wanted\n"
            )
            secret = "ghp_secret_repro_writer_tok"

            # 1. Initial writer timeout -> writer_ok=False, writer_model populated, error propagated & redacted
            timeout_stage = StageResult(
                stage_name="Repro Verifier",
                backend_name="agy_cli",
                model="gemini-4-neon-xhigh",
                body="",
                usage=TokenUsage(tool_calls=4),
                elapsed_s=210.0,
                rounds_used=2,
                help_wanted=False,
                ok=False,
                error=f"agy_cli exceeded hard timeout (210.0s) token={secret}",
            )
            summary_to = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend([timeout_stage]),
                worker_client=_StubReproWorker([]),
                extra_secrets=(secret,),
            )
            self.assertFalse(summary_to.ran)
            self.assertFalse(summary_to.writer_ok)
            self.assertEqual(summary_to.writer_model, "gemini-4-neon-xhigh")
            self.assertAlmostEqual(summary_to.writer_elapsed_s, 210.0)
            self.assertEqual(summary_to.writer_rounds, 2)
            self.assertIn("exceeded hard timeout", summary_to.error)
            self.assertNotIn(secret, summary_to.error)
            self.assertIn("[REDACTED]", summary_to.error)

            # 2. Initial writer returns malformed JSON -> writer_ok=False & error populated
            summary_bad_json = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend([_writer_stage_ok("not valid json at all")]),
                worker_client=_StubReproWorker([]),
            )
            self.assertFalse(summary_bad_json.writer_ok)
            self.assertEqual(summary_bad_json.writer_model, "gemini-4-neon-high")
            self.assertIn("Malformed repro writer JSON", summary_bad_json.error)

            # 3. Compile-fix writer failure -> writer_ok=False & error populated
            valid_spec = json.dumps(
                {
                    "action": "run",
                    "mode": "boost_unit",
                    "target_file": "src/test/txgraph_tests.cpp",
                    "test_case_name": "audit_repro_fix_fail",
                    "test_code": "bad_call();",
                    "security_sensitive": False,
                }
            )
            fix_fail_stage = StageResult(
                stage_name="Repro Verifier",
                backend_name="agy_cli",
                model="gemini-4-neon-high",
                body="",
                usage=TokenUsage(),
                elapsed_s=30.0,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error="fix timed out",
            )
            summary_fix_fail = run_repro_verification_loop(
                cfg,
                pr,
                payload,
                judge_body,
                repro_backend=_StubReproBackend([_writer_stage_ok(valid_spec), fix_fail_stage]),
                worker_client=_StubReproWorker(
                    [
                        WorkerReproResult(
                            ok=True,
                            ran=True,
                            outcome="COMPILE_ERROR",
                            head_compile_ok=False,
                            head_error_tail="undeclared bad_call",
                        )
                    ]
                ),
            )
            self.assertTrue(summary_fix_fail.ran)
            self.assertFalse(summary_fix_fail.writer_ok)
            self.assertIn("Compile fix writer failed: fix timed out", summary_fix_fail.error)

    def test_private_repro_bundle_persists_redacted_dynamic_summary_and_round_trips(self) -> None:
        from bitcoin_review_bot.repro_verify import (
            deserialize_dynamic_summary,
            serialize_dynamic_summary,
        )

        secret_tok = "ghp_secret_dyn_summary_token_987"
        dyn = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=False,
            timed_out=False,
            elapsed_s=142.4567,
            summary_line=f"ctest failed token={secret_tok}",
            survivors_count=3,
            mutation_stage2_untested=1,
            mutation_stage2_timed_out=True,
            mutation_untested=6,
            mutation_aborted=True,
            uncovered_lines_count=7,
            worker_log_summary=f"line1\n[OOM-GUARD] tripped key={secret_tok}\n[WARNING] slow",
            telemetry_summary=f"min_mem_avail_mb=1800, peak_cpu_temp_c=82.5, tok={secret_tok}",
        )
        expected_keys = {
            "ran",
            "ok",
            "all_passed",
            "timed_out",
            "elapsed_s",
            "summary_line",
            "survivors_count",
            "mutation_stage2_untested",
            "mutation_stage2_timed_out",
            "mutation_untested",
            "mutation_aborted",
            "uncovered_lines_count",
            "worker_log_summary",
            "telemetry_summary",
        }
        serialized = serialize_dynamic_summary(dyn, extra_secrets=(secret_tok,))
        self.assertIsNotNone(serialized)
        assert serialized is not None
        self.assertEqual(set(serialized.keys()), expected_keys)
        for field in ("summary_line", "worker_log_summary", "telemetry_summary"):
            self.assertNotIn(secret_tok, serialized[field])
            self.assertIn("[REDACTED]", serialized[field])

        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            hold_id = generate_hold_id(pr_number=212, head_sha="d" * 40)
            persist_private_repro_bundle(
                work_dir,
                hold_id=hold_id,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=212,
                head_sha="d" * 40,
                base_sha="e" * 40,
                title="Held with dynamic summary",
                url="https://github.com/owner/repo/pull/212",
                audit_markdown="Audit body",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=("Verified crash",),
                repro_summary=None,
                publish_metadata={},
                dynamic_result=dyn,
                extra_secrets=(secret_tok,),
            )
            bundle = load_private_repro_bundle(work_dir, hold_id)
            self.assertIn("dynamic_summary", bundle)
            self.assertEqual(set(bundle["dynamic_summary"].keys()), expected_keys)
            self.assertNotIn(secret_tok, json.dumps(bundle))

            reconstructed = deserialize_dynamic_summary(bundle.get("dynamic_summary"))
            self.assertIsNotNone(reconstructed)
            assert reconstructed is not None
            self.assertTrue(reconstructed.ran)
            self.assertTrue(reconstructed.ok)
            self.assertFalse(reconstructed.all_passed)
            self.assertFalse(reconstructed.timed_out)
            self.assertAlmostEqual(reconstructed.elapsed_s, 142.457)
            self.assertEqual(reconstructed.survivors_count, 3)
            self.assertEqual(reconstructed.mutation_stage2_untested, 1)
            self.assertTrue(reconstructed.mutation_stage2_timed_out)
            self.assertEqual(reconstructed.mutation_untested, 6)
            self.assertTrue(reconstructed.mutation_aborted)
            self.assertEqual(reconstructed.uncovered_lines_count, 7)
            self.assertIn("[OOM-GUARD]", reconstructed.worker_log_summary)
            self.assertIn("min_mem_avail_mb=1800", reconstructed.telemetry_summary)

            # Without dynamic_result -> dynamic_summary omitted, deserialize(None) -> None
            hold_id_plain = generate_hold_id(pr_number=213, head_sha="f" * 40)
            persist_private_repro_bundle(
                work_dir,
                hold_id=hold_id_plain,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=213,
                head_sha="f" * 40,
                base_sha="e" * 40,
                title="Legacy without dynamic",
                url="https://github.com/owner/repo/pull/213",
                audit_markdown="Audit body",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=("Verified crash",),
                repro_summary=None,
                publish_metadata={},
            )
            plain_bundle = load_private_repro_bundle(work_dir, hold_id_plain)
            self.assertNotIn("dynamic_summary", plain_bundle)
            self.assertIsNone(deserialize_dynamic_summary(plain_bundle.get("dynamic_summary")))

        # Secret straddling the 16 KiB worker_log_summary tail boundary is redacted BEFORE slicing (zero fragment leak)
        boundary_secret = "ghp_BOUNDARY_SECRET_TOKEN_XYZ_9876543210"
        tail_filler = "Z" * 16_370
        straddling_log = ("A" * 200) + boundary_secret + tail_filler
        dyn_boundary = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=True,
            worker_log_summary=straddling_log,
        )
        ser_boundary = serialize_dynamic_summary(dyn_boundary, extra_secrets=(boundary_secret,))
        assert ser_boundary is not None
        self.assertNotIn(boundary_secret, ser_boundary["worker_log_summary"])
        self.assertNotIn("XYZ_9876543210", ser_boundary["worker_log_summary"])
        self.assertLessEqual(len(ser_boundary["worker_log_summary"].encode("utf-8")), 16_384)

        # Defensive deserialization on malformed values (bool-as-int, non-bool strings/None, NaN, empty, non-mapping)
        self.assertIsNone(deserialize_dynamic_summary(None))
        self.assertIsNone(deserialize_dynamic_summary({}))
        self.assertIsNone(deserialize_dynamic_summary("invalid"))
        malformed = deserialize_dynamic_summary(
            {
                "ran": "false",
                "ok": None,
                "all_passed": "false",
                "timed_out": "false",
                "mutation_stage2_timed_out": "false",
                "mutation_untested": True,
                "mutation_aborted": "true",
                "elapsed_s": float("nan"),
                "survivors_count": True,
                "uncovered_lines_count": "not-an-int",
                "summary_line": 123,
            }
        )
        assert malformed is not None
        self.assertFalse(malformed.ran)
        self.assertTrue(malformed.ok)
        self.assertTrue(malformed.all_passed)
        self.assertFalse(malformed.timed_out)
        self.assertFalse(malformed.mutation_stage2_timed_out)
        self.assertEqual(malformed.mutation_untested, 0)
        self.assertFalse(malformed.mutation_aborted)
        self.assertEqual(malformed.elapsed_s, 0.0)
        self.assertEqual(malformed.survivors_count, 0)
        self.assertEqual(malformed.uncovered_lines_count, 0)
        self.assertEqual(malformed.summary_line, "")

        # Legacy persisted dynamic_summary missing mutation_untested/mutation_aborted defaults cleanly
        legacy = deserialize_dynamic_summary({"ran": True, "ok": True, "all_passed": True, "survivors_count": 1})
        assert legacy is not None
        self.assertEqual(legacy.mutation_untested, 0)
        self.assertFalse(legacy.mutation_aborted)

    def test_active_breaker_xml_omits_clean_probes_and_verified_details_filters_dismissed_divergence(self) -> None:
        summary = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            breaker_ran=True,
            breaker_probes_planned=2,
            breaker_probes_executed=2,
            breaker_hits_count=1,
            breaker_seeds_harvested=1,
            results=(
                ReproFindingResult(
                    finding_title="Clean fuzz gap probe",
                    severity="Risk",
                    mode="fuzz_input",
                    fuzz_target="strprintf",
                    outcome="NOT_REPRODUCED",
                    source="active_breaker",
                    probe_kind="fuzz_gap",
                    seed_harvested=True,
                ),
                ReproFindingResult(
                    finding_title="Differential split in ParseHex",
                    severity="Risk",
                    mode="boost_unit",
                    target_file="src/test/util_tests.cpp",
                    test_case_name="audit_repro_parsehex_diff",
                    test_code='std::cout << "DIFF_OUT:ok=1\\n";',
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
            ),
        )
        xml = format_repro_xml_for_judge(summary)
        self.assertIn("active_breaker_ran=true", xml)
        self.assertIn("breaker_seeds_harvested=1", xml)
        self.assertIn("Active Breaker clean/non-hit probes omitted: 1", xml)
        self.assertNotIn("Clean fuzz gap probe", xml)
        self.assertIn("[Proactive Active Breaker Probe]", xml)
        self.assertIn("- Source: active_breaker", xml)
        self.assertIn("- Probe kind: differential", xml)
        self.assertIn("- Differential: true", xml)

        # Confirmed in reconciled_body -> renders Verified Repro with Proactive Active Breaker label
        confirmed_body = "- **`[Bug]`** *(repro-verified)* Differential split in `ParseHex`.\nTriage: help-wanted"
        md_conf = format_verified_repro_details_markdown(summary, reconciled_body=confirmed_body)
        self.assertIn("Verified Repro (1 finding)", md_conf)
        self.assertIn("Proactive Active Breaker (`differential`)", md_conf)
        self.assertIn("- **Differential:** `true`", md_conf)

        # Dismissed in reconciled_body (no repro-verified) -> empty string (zero bloat!)
        dismissed_body = (
            "> **Risk:** Low | **Triage:** `routine`\n"
            "<details><summary>Cross-Audit Reconciliation</summary>Intentional PR behavior.</details>\n"
            "Triage: routine"
        )
        self.assertEqual(format_verified_repro_details_markdown(summary, reconciled_body=dismissed_body), "")

        # Dismissed prose mentioning raw 'repro-verified' (without *(repro-verified)*) must NOT confirm!
        prose_dismissed = (
            "> **Risk:** Low | **Triage:** `routine`\n\n"
            "## Summary\nThe differential divergence is intentional and NOT marked repro-verified.\n\n"
            "Triage: routine"
        )
        self.assertEqual(format_verified_repro_details_markdown(summary, reconciled_body=prose_dismissed), "")

    def test_sibling_differential_divergences_filter_dismissed_and_head_summary_keeps_diff_out_error(self) -> None:
        from bitcoin_review_bot.models import WorkerReproResult
        from bitcoin_review_bot.repro_verify import _summarize_head_result

        two_div = ReproVerificationSummary(
            ran=True,
            verified_count=2,
            breaker_ran=True,
            breaker_hits_count=2,
            results=(
                ReproFindingResult(
                    finding_title="Unintended regression in ParseHex",
                    severity="Risk",
                    mode="boost_unit",
                    target_file="src/test/util_tests.cpp",
                    test_case_name="audit_repro_parsehex_bug",
                    test_code='std::cout << "DIFF_OUT:a=1\\n";',
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
                ReproFindingResult(
                    finding_title="Intentional formatting change in FormatMoney",
                    severity="Risk",
                    mode="boost_unit",
                    target_file="src/test/util_tests.cpp",
                    test_case_name="audit_repro_formatmoney_ok",
                    test_code='std::cout << "DIFF_OUT:b=2\\n";',
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
            ),
        )
        reconciled_one = (
            "## Correctness\n"
            "- **`[Bug]`** *(repro-verified)* Unintended regression in `ParseHex` (`src/util/strencodings.cpp:10`).\n\n"
            "<details><summary>Cross-Audit Reconciliation</summary>\n"
            "Dismissed FormatMoney divergence as intentional.\n"
            "</details>\n\nTriage: help-wanted\n"
        )
        md = format_verified_repro_details_markdown(two_div, reconciled_body=reconciled_one)
        self.assertIn("Verified Repro (1 finding)", md)
        self.assertIn("ParseHex", md)
        self.assertNotIn("FormatMoney", md)

        w_nodiff = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="INCONCLUSIVE",
            mode="boost_unit",
            head_compile_ok=True,
            head_passed=True,
            head_output_tail="*** No errors detected",
            head_error_tail="Differential probe exited 0 without emitting any DIFF_OUT: lines",
            differential=True,
        )
        head_sum = _summarize_head_result(w_nodiff, ())
        self.assertIn("DIFF_OUT:", head_sum)
        self.assertTrue(head_sum.startswith("inconclusive:"))

    def test_format_repro_xml_emits_paired_domain_fixed_retry_while_omitting_unrelated_clean_probes(
        self,
    ) -> None:
        summary = ReproVerificationSummary(
            ran=True,
            pre_existing_count=1,
            security_hold=True,
            security_hold_reasons=("PRE_EXISTING UBSan crash",),
            breaker_ran=True,
            breaker_probes_planned=2,
            breaker_probes_executed=3,
            breaker_hits_count=1,
            results=(
                ReproFindingResult(
                    finding_title="Differential ForgetTxHashOfType",
                    severity="Risk",
                    mode="boost_unit",
                    outcome="PRE_EXISTING",
                    security_sensitive=True,
                    security_reason="PRE_EXISTING UBSan crash",
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
                ReproFindingResult(
                    finding_title="Differential ForgetTxHashOfType (domain-fixed retry)",
                    severity="Risk",
                    mode="boost_unit",
                    outcome="DIFFERENTIAL_EQUIVALENT",
                    security_sensitive=False,
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
                ReproFindingResult(
                    finding_title="Unrelated clean probe",
                    severity="Risk",
                    mode="boost_unit",
                    outcome="DIFFERENTIAL_EQUIVALENT",
                    security_sensitive=False,
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
            ),
        )
        xml = format_repro_xml_for_judge(summary)
        self.assertIn("Differential ForgetTxHashOfType", xml)
        self.assertIn("Differential ForgetTxHashOfType (domain-fixed retry)", xml)
        self.assertIn("DIFFERENTIAL_EQUIVALENT", xml)
        self.assertNotIn("Unrelated clean probe", xml)
        self.assertIn("Active Breaker clean/non-hit probes omitted: 1", xml)

    def test_phase3a_warning_signal_recognizes_alt_macro_new_diagnostics(self) -> None:
        from bitcoin_review_bot.repro_verify import _has_phase3a_warning_signal

        dyn_clean = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=True,
            markdown="- **Build**: `PASS`",
        )
        self.assertFalse(_has_phase3a_warning_signal(dyn_clean))

        dyn_diff_warn = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=True,
            markdown="- **Build**: `PASS`\n  - Diff compiler warnings (1):\n    - `src/a.cpp:1: warning: ...`",
        )
        self.assertTrue(_has_phase3a_warning_signal(dyn_diff_warn))

        dyn_alt_macro = DynamicVerificationResult(
            ok=True,
            ran=True,
            all_passed=True,
            markdown=(
                "- **Build**: `PASS`\n"
                "  - **Alternate-macro probes** (advisory): `PASS`\n"
                "    - Alternate-macro new diagnostics (1):\n"
                "      - [afl_persistent] `src/test/fuzz/fuzz.cpp`: `src/test/fuzz/fuzz.cpp:44: warning: extra ';'`"
            ),
        )
        self.assertTrue(_has_phase3a_warning_signal(dyn_alt_macro))

        # Dynamic-repro tagged finding should be skipped by Phase 3b when Phase 3a already proved it via alt-macro probes
        cands = extract_candidate_repro_findings(
            "- **`[Bug]`** *(dynamic-repro)* AFL++ `-Wextra-semi` error at `src/test/fuzz/fuzz.cpp:44`.\n",
            dyn_res=dyn_alt_macro,
            max_findings=4,
        )
        self.assertEqual(cands, [])

    def test_verified_repro_water_filling_preserves_4x_5kb_and_caps_appendix_at_24kb(self) -> None:
        from bitcoin_review_bot.repro_verify import (
            _MAX_VERIFIED_APPENDIX_BYTES,
            _MAX_VERIFIED_SNIPPET_BYTES,
            _allocate_verified_entry_budgets,
        )

        self.assertEqual(_allocate_verified_entry_budgets([], 24_000, 8_192), [])
        self.assertEqual(_allocate_verified_entry_budgets([100, 200], 0, 8_192), [0, 0])
        self.assertEqual(_allocate_verified_entry_budgets([4_500, 4_800, 4_200, 4_400], 23_900, 8_192), [4_500, 4_800, 4_200, 4_400])
        mixed_alloc = _allocate_verified_entry_budgets([1_500, 9_000, 9_000, 9_000, 9_000], 23_900, 8_192)
        self.assertEqual(mixed_alloc[0], 1_500)
        self.assertEqual(mixed_alloc[1:], [5_600, 5_600, 5_600, 5_600])
        self.assertLessEqual(sum(mixed_alloc), 23_900)

        # 4 real-sized ~4.6 KB C++ Boost.Test PoCs (like PR #130) must ALL stay 100% untruncated.
        four_results = tuple(
            ReproFindingResult(
                finding_title=f"Wallet bug #{idx}",
                severity="Bug",
                mode="boost_unit",
                target_file="src/wallet/test/walletload_tests.cpp",
                test_case_name=f"audit_repro_case_{idx}",
                test_code=(f"// setup line {idx}\n" * 240) + f"BOOST_CHECK_MESSAGE(false, \"END_MARKER_{idx}\");\n",
                repro_command=f"bin/test_bitcoin --run_test=walletload_tests/audit_repro_case_{idx}",
                outcome="REPRODUCED_NEW_API",
                security_sensitive=False,
            )
            for idx in range(1, 5)
        )
        md_four = format_verified_repro_details_markdown(
            ReproVerificationSummary(ran=True, verified_count=4, results=four_results)
        )
        self.assertIn("<summary>Verified Repro (4 findings)</summary>", md_four)
        self.assertNotIn("// ... [truncated]", md_four)
        for idx in range(1, 5):
            self.assertIn(f"END_MARKER_{idx}", md_four)
        self.assertLessEqual(len(md_four.encode("utf-8")), _MAX_VERIFIED_APPENDIX_BYTES)
        self.assertEqual(md_four.count("```") % 2, 0)
        self.assertTrue(md_four.endswith("\n</details>"))

        # Water-filling: 1 short PoC (~1.2 KB) + 4 huge PoCs (~9.5 KB each) keeps the short PoC
        # 100% untruncated while evenly trimming the 4 huge ones within the 24 KB overall cap.
        short_entry = ReproFindingResult(
            finding_title="Short concise bug",
            severity="Bug",
            mode="boost_unit",
            test_code=("int x = 1;\n" * 80) + 'BOOST_CHECK_MESSAGE(false, "SHORT_END_MARKER");\n',
            repro_command="bin/test_bitcoin --run_test=wallet_tests/audit_repro_short",
            outcome="REPRODUCED_REGRESSION",
            security_sensitive=False,
        )
        huge_entries = tuple(
            ReproFindingResult(
                finding_title=f"Huge repro #{idx}",
                severity="Bug",
                mode="boost_unit",
                test_code=(f"// verbose setup {idx}\n" * 450) + f'BOOST_CHECK_MESSAGE(false, "HUGE_END_{idx}");\n',
                repro_command=f"bin/test_bitcoin --run_test=wallet_tests/audit_repro_huge_{idx}",
                outcome="REPRODUCED_NEW_API",
                security_sensitive=False,
            )
            for idx in range(1, 5)
        )
        md_water = format_verified_repro_details_markdown(
            ReproVerificationSummary(
                ran=True,
                verified_count=5,
                results=(short_entry, *huge_entries),
            )
        )
        self.assertIn("<summary>Verified Repro (5 findings)</summary>", md_water)
        self.assertIn("SHORT_END_MARKER", md_water)
        self.assertIn("// ... [truncated]", md_water)
        self.assertLessEqual(len(md_water.encode("utf-8")), _MAX_VERIFIED_APPENDIX_BYTES)
        self.assertLessEqual(_MAX_VERIFIED_SNIPPET_BYTES, _MAX_VERIFIED_APPENDIX_BYTES)
        self.assertEqual(md_water.count("```") % 2, 0)
        self.assertEqual(md_water.lower().count("<details>"), 1)
        self.assertEqual(md_water.lower().count("</details>"), 1)

    def test_verified_repro_excludes_pre_existing_even_on_security_held_bundles(self) -> None:
        summary = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            pre_existing_count=2,
            security_hold=True,
            security_hold_reasons=("PRE_EXISTING crash on base",),
            results=(
                ReproFindingResult(
                    finding_title="PR-introduced UAF in new RPC",
                    severity="Bug",
                    mode="boost_unit",
                    test_code='BOOST_CHECK_MESSAGE(false, "PR_NEW_BUG_POC");',
                    repro_command="bin/test_bitcoin --run_test=rpc_tests/audit_repro_pr_uaf",
                    outcome="REPRODUCED_NEW_API",
                    security_sensitive=True,
                    security_reason="ASan UAF on new PR RPC",
                ),
                ReproFindingResult(
                    finding_title="Pre-existing master crash",
                    severity="Bug",
                    mode="boost_unit",
                    test_code='BOOST_CHECK_MESSAGE(false, "LIVE_MASTER_EXPLOIT_POC");',
                    repro_command="bin/test_bitcoin --run_test=net_tests/audit_repro_master_crash",
                    outcome="PRE_EXISTING",
                    head_summary="failed: crash on head",
                    base_summary="failed: crash on base",
                    security_sensitive=True,
                    security_reason="PRE_EXISTING crash on base",
                ),
                ReproFindingResult(
                    finding_title="Pre-existing err_string reuse nit",
                    severity="Risk",
                    mode="boost_unit",
                    test_code='BOOST_CHECK_MESSAGE(false, "PRE_EXISTING_NIT_POC");',
                    repro_command="bin/test_bitcoin --run_test=wallet_tests/audit_repro_err_string",
                    outcome="PRE_EXISTING",
                    head_summary="failed: err_string retained",
                    base_summary="failed: err_string retained on base",
                    security_sensitive=False,
                ),
            ),
        )

        # Even with include_security_sensitive=True, PRE_EXISTING must NEVER appear in Verified Repro.
        md_sec = format_verified_repro_details_markdown(
            summary,
            include_security_sensitive=True,
            reconciled_body="- **`[Bug]`** *(repro-verified)* PR-introduced UAF in new RPC.\nTriage: help-wanted\n",
        )
        self.assertIn("<summary>Verified Repro (1 finding)</summary>", md_sec)
        self.assertIn("PR_NEW_BUG_POC", md_sec)
        self.assertNotIn("LIVE_MASTER_EXPLOIT_POC", md_sec)
        self.assertNotIn("PRE_EXISTING_NIT_POC", md_sec)
        self.assertNotIn("Pre-existing", md_sec)

        # A hold containing ONLY PRE_EXISTING results yields an empty Verified Repro appendix,
        # while persist_private_repro_bundle still archives full PRE_EXISTING PoCs privately.
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            hold_id = generate_hold_id(pr_number=130, head_sha="09aeab50023e")
            md_path = persist_private_repro_bundle(
                work_dir,
                hold_id=hold_id,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=130,
                head_sha="09aeab50023e" + "0" * 28,
                base_sha="1e0b31245155" + "0" * 28,
                title="Test held bundle",
                url="https://github.com/owner/repo/pull/130",
                audit_markdown="- **`[Bug]`** *(repro-verified)* PR-introduced UAF in new RPC.\nTriage: help-wanted\n",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=("PRE_EXISTING crash on base",),
                repro_summary=summary,
                publish_metadata={"pr_number": 130},
            )
            loaded = load_private_repro_bundle(work_dir, hold_id)
            self.assertIn("PR_NEW_BUG_POC", loaded["verified_repro_markdown"])
            self.assertNotIn("LIVE_MASTER_EXPLOIT_POC", loaded["verified_repro_markdown"])
            self.assertNotIn("PRE_EXISTING_NIT_POC", loaded["verified_repro_markdown"])
            # Private archive still retains full PRE_EXISTING PoCs for responsible disclosure.
            private_md = md_path.read_text(encoding="utf-8")
            self.assertIn("LIVE_MASTER_EXPLOIT_POC", private_md)
            self.assertIn("PRE_EXISTING_NIT_POC", private_md)
            self.assertEqual(len(loaded["repro_results"]), 3)
            self.assertTrue(any("LIVE_MASTER_EXPLOIT_POC" in r["test_code"] for r in loaded["repro_results"]))

    def test_verified_repro_filters_dismissed_differential_divergence_even_when_security_sensitive(self) -> None:
        summary = ReproVerificationSummary(
            ran=True,
            verified_count=2,
            security_hold=True,
            results=(
                ReproFindingResult(
                    finding_title="Confirmed regression in ParseHex",
                    severity="Risk",
                    mode="boost_unit",
                    test_case_name="audit_repro_parsehex_div",
                    test_code='std::cout << "DIFF_OUT:confirm=1\\n";',
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    security_sensitive=True,
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
                ReproFindingResult(
                    finding_title="Intentional FormatMoney change",
                    severity="Risk",
                    mode="boost_unit",
                    test_case_name="audit_repro_formatmoney_div",
                    test_code='std::cout << "DIFF_OUT:dismiss=2\\n";',
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    security_sensitive=True,
                    source="active_breaker",
                    probe_kind="differential",
                    differential=True,
                ),
            ),
        )
        reconciled_one = (
            "## Correctness\n"
            "- **`[Bug]`** *(repro-verified)* Confirmed regression in `ParseHex` (`src/util/strencodings.cpp:10`).\n\n"
            "<details><summary>Cross-Review Reconciliation</summary>\n"
            "Dismissed Intentional FormatMoney change.\n"
            "</details>\n\nTriage: help-wanted\n"
        )
        md_one = format_verified_repro_details_markdown(
            summary,
            include_security_sensitive=True,
            reconciled_body=reconciled_one,
        )
        self.assertIn("<summary>Verified Repro (1 finding)</summary>", md_one)
        self.assertIn("DIFF_OUT:confirm=1", md_one)
        self.assertNotIn("DIFF_OUT:dismiss=2", md_one)

        reconciled_none = (
            "> **Risk:** Low | **Triage:** `routine`\n\n"
            "<details><summary>Cross-Review Reconciliation</summary>\n"
            "Both divergences are intentional.\n"
            "</details>\n\nTriage: routine\n"
        )
        self.assertEqual(
            format_verified_repro_details_markdown(
                summary,
                include_security_sensitive=True,
                reconciled_body=reconciled_none,
            ),
            "",
        )

    def test_persist_private_repro_bundle_wraps_backtick_crash_signature_safely(self) -> None:
        bt_sig = (
            "/data/worktrees/dynamic/src/test/fuzz/txdownloadman.cpp:455 "
            "void txdownloadman_impl_fuzz_target(FuzzBufferType): "
            "`txdownload_impl.m_orphanage->HaveTx(tx->GetWitnessHash())` check failed."
        )
        summary = ReproVerificationSummary(
            ran=True,
            verified_count=1,
            security_hold=True,
            results=(
                ReproFindingResult(
                    finding_title="Orphanage check failure",
                    severity="Bug",
                    mode="fuzz_input",
                    fuzz_target="txdownloadman_impl",
                    outcome="REPRODUCED_REGRESSION",
                    crash_signature=bt_sig,
                    security_sensitive=True,
                    security_reason=f"Crash/sanitizer signature in high-risk subsystem src/node/txdownloadman_impl.cpp: {bt_sig[:120]}",
                ),
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            hold_id = generate_hold_id(pr_number=162, head_sha="abcdef123456")
            md_path = persist_private_repro_bundle(
                work_dir,
                hold_id=hold_id,
                target_repo="owner/repo",
                source_kind="p2_target_pr",
                pr_number=162,
                head_sha="abcdef123456" + "0" * 28,
                base_sha="123456abcdef" + "0" * 28,
                title="Test backtick crash signature",
                url="https://github.com/owner/repo/pull/162",
                audit_markdown="Audit body\n",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=("High-risk crash",),
                repro_summary=summary,
                publish_metadata={"pr_number": 162},
            )
            report_md = md_path.read_text(encoding="utf-8")
            self.assertIn(f"- **Crash Signature:** ``{bt_sig}``", report_md)


if __name__ == "__main__":
    unittest.main()
