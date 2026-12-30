"""Unit tests for bitcoin_review_bot.audit_worker."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_review_bot.audit_worker import (
    ADVISORY_DYNAMIC_SUITES,
    AuditWorkerClient,
    format_dynamic_verification,
    format_fuzz_coverage,
    format_historical_bugs,
    format_mutation_testing,
    format_static_analysis,
    format_worker_telemetry,
)
from bitcoin_review_bot.config import AuditWorkerConfig


class AuditWorkerClientTests(unittest.TestCase):
    def test_resolve_token_supports_json_plain_text_env_and_redacts_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            json_tok = root / "creds.json"
            json_tok.write_text('{"apiKey": "  json-secret-9999  "}\n', encoding="utf-8")
            plain_tok = root / "token.txt"
            plain_tok.write_text("  plain-secret-8888 \n", encoding="utf-8")
            bad_json_tok = root / "bad.json"
            bad_json_tok.write_text("{not-json secret-leak-check", encoding="utf-8")

            c1 = AuditWorkerClient(AuditWorkerConfig(url="http://127.0.0.1:8787", token_file=json_tok))
            self.assertEqual(c1.resolve_token(), "json-secret-9999")

            c2 = AuditWorkerClient(AuditWorkerConfig(url="http://127.0.0.1:8787", token_file=plain_tok))
            self.assertEqual(c2.resolve_token(), "plain-secret-8888")

            with mock.patch.dict("os.environ", {"WORKER_KEY_TEST": "env-secret-7777"}):
                c3 = AuditWorkerClient(
                    AuditWorkerConfig(
                        url="http://127.0.0.1:8787",
                        token_file=root / "missing.json",
                        token_env="WORKER_KEY_TEST",
                    )
                )
                self.assertEqual(c3.resolve_token(), "env-secret-7777")

            c_bad = AuditWorkerClient(AuditWorkerConfig(url="http://127.0.0.1:8787", token_file=bad_json_tok))
            with self.assertRaises(RuntimeError) as ctx_bad:
                c_bad.resolve_token()
            self.assertNotIn("secret-leak-check", str(ctx_bad.exception))

            c_empty = AuditWorkerClient(AuditWorkerConfig(url="http://127.0.0.1:8787"))
            with self.assertRaises(RuntimeError):
                c_empty.resolve_token()

    def test_check_health_ready_indexing_truncated_503_auth_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "super-secret-worker-token-12345"
            tok_path.write_text(json.dumps({"apiKey": secret}), encoding="utf-8")

            cfg = AuditWorkerConfig(url="http://10.0.3.1:8787", token_file=tok_path, health_timeout_s=7.5)
            client = AuditWorkerClient(cfg)

            # 1. Healthy 200 ready
            with mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "status": "ok",
                    "ready": True,
                    "rag": {"state": "ready", "records": 412, "embedder": "BAAI/bge-base-en-v1.5"},
                },
            ) as get_mock:
                res = client.check_health()
            self.assertTrue(res.ok)
            self.assertEqual(res.backend_name, "audit_worker")
            self.assertEqual(res.summary, "ready (412 bugs, BAAI/bge-base-en-v1.5)")
            get_mock.assert_called_once()
            self.assertTrue(get_mock.call_args.kwargs["allow_local_http"])
            self.assertEqual(get_mock.call_args.kwargs["timeout"], 7.5)
            self.assertEqual(get_mock.call_args.args[1]["Authorization"], f"Bearer {secret}")

            # 2. HTTP 503 with complete JSON indexing status
            err_503_full = RuntimeError(
                'HTTP 503: {"status": "indexing", "ready": false, "rag": {"state": "indexing", "records": 0, "error": ""}}'
            )
            with mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=err_503_full):
                res_idx = client.check_health()
            self.assertFalse(res_idx.ok)
            self.assertEqual(res_idx.summary, "indexing")

            # 3. HTTP 503 with 500-byte truncated JSON body (invalid JSON) still detected as indexing
            truncated_body = (
                'HTTP 503: {"status": "indexing", "ready": false, "rag": {"state": "indexing", '
                '"details": "' + ("x" * 420)
            )[:510]
            with mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=RuntimeError(truncated_body)):
                res_trunc = client.check_health()
            self.assertFalse(res_trunc.ok)
            self.assertEqual(res_trunc.summary, "indexing")

            # 4. HTTP 503 with error state (even if message mentions indexing) -> unavailable
            err_503_fail = RuntimeError(
                f'HTTP 503: {{"status": "error", "rag": {{"state": "error", "error": "failed while indexing {secret}"}}}}'
            )
            with mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=err_503_fail):
                res_err = client.check_health()
            self.assertFalse(res_err.ok)
            self.assertEqual(res_err.summary, "unavailable")
            self.assertNotIn(secret, res_err.reason)
            self.assertIn("[REDACTED]", res_err.reason)

            # 5. HTTP 401/403 -> auth failed + redaction
            for code in (401, 403):
                with mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    side_effect=RuntimeError(f"HTTP {code}: denied {secret}"),
                ):
                    res_auth = client.check_health()
                self.assertFalse(res_auth.ok)
                self.assertEqual(res_auth.summary, "auth failed")
                self.assertNotIn(secret, res_auth.reason)
                self.assertIn("[REDACTED]", res_auth.reason)

            # 6. Network exception redacts token
            with mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                side_effect=RuntimeError(f"connection refused with {secret}"),
            ):
                res_net = client.check_health()
            self.assertFalse(res_net.ok)
            self.assertEqual(res_net.summary, "unavailable")
            self.assertNotIn(secret, res_net.reason)

            # 7. Disabled URL
            dis_res = AuditWorkerClient(AuditWorkerConfig(url="")).check_health()
            self.assertFalse(dis_res.ok)
            self.assertEqual(dis_res.summary, "disabled")

    def test_analyze_sends_suites_top_k_formats_markdown_and_redacts_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "worker-analyze-secret-67890"
            tok_path.write_text(secret, encoding="utf-8")

            cfg = AuditWorkerConfig(
                url="http://startos.internal:8787",
                token_file=tok_path,
                timeout_s=45.0,
                max_static_bytes=2000,
                max_rag_bytes=2000,
                rag_top_k=7,
                suites=("static", "rag"),
            )
            client = AuditWorkerClient(cfg)

            sample_response = {
                "schema_version": "1.0",
                "elapsed_s": 1.42,
                "static": {
                    "analysis_complete": True,
                    "has_prod_cpp_changes": True,
                    "changed_prod_functions_count": 1,
                    "file_counts_by_class": {"production_cpp": 1, "test_source": 1},
                    "affected_classes": ["Chainstate"],
                    "changed_functions": [
                        {
                            "file": "src/validation.cpp",
                            "name": "ConnectBlock",
                            "short_name": "ConnectBlock",
                            "enclosing_scope": "Chainstate",
                            "kind": "function_definition",
                            "start_line": 100,
                            "end_line": 140,
                            "changed_lines": [120, 121],
                            "rpc_name": "submitblock",
                            "snippet": "bool ConnectBlock() { return true; }",
                        }
                    ],
                    "changed_string_literals": ["bad-txns"],
                    "candidate_tests": {
                        "unit": [
                            {
                                "test_id": "validation_tests",
                                "strength": "direct",
                                "score": 1.0,
                                "relationships": ["calls ConnectBlock"],
                                "evidence": "src/test/validation_tests.cpp",
                            }
                        ],
                        "functional": [],
                        "fuzz": [],
                    },
                    "unattributed_changes": [],
                },
                "rag": {
                    "enabled": True,
                    "embedder": "BAAI/bge-base-en-v1.5",
                    "queried_functions": 1,
                    "matches": [
                        {
                            "record_id": "rec-1",
                            "commit_sha": "a" * 40,
                            "file_path": "src/validation.cpp",
                            "function_name": "ConnectBlock",
                            "subsystem": "validation",
                            "subject": "Fix UTXO edge case",
                            "score": 0.912,
                            "triage_bug_pattern": "missing check",
                            "triage_reason": "unvalidated input",
                            "diff_excerpt": "-old\n+new",
                        }
                    ],
                },
            }

            with mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value=sample_response) as post_mock:
                res = client.analyze(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    pr_number=123,
                    pr_title="Fix ConnectBlock",
                )

            post_mock.assert_called_once()
            self.assertTrue(post_mock.call_args.kwargs["allow_local_http"])
            self.assertEqual(post_mock.call_args.kwargs["timeout"], 45.0)
            sent_payload = post_mock.call_args.args[2]
            self.assertEqual(sent_payload["suites"], ["static", "rag"])
            self.assertEqual(sent_payload["rag_top_k"], 7)
            self.assertEqual(sent_payload["pr_number"], 123)

            self.assertTrue(res.ok)
            self.assertTrue(res.has_prod_cpp_changes)
            self.assertEqual(res.changed_prod_functions_count, 1)
            self.assertEqual(res.candidate_tests_count, 1)
            self.assertEqual(res.rag_matches_count, 1)
            self.assertTrue(res.analysis_complete)
            self.assertAlmostEqual(res.elapsed_s, 1.42)
            self.assertIn("ConnectBlock", res.static_markdown)
            self.assertIn("submitblock", res.static_markdown)
            self.assertIn("validation_tests", res.static_markdown)
            self.assertIn("Fix UTXO edge case", res.historical_bugs_markdown)
            self.assertIn("0.912", res.historical_bugs_markdown)

            # Error path redacts token
            with mock.patch(
                "bitcoin_review_bot.audit_worker.post_json",
                side_effect=RuntimeError(f"boom {secret}"),
            ):
                err_res = client.analyze("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertFalse(err_res.ok)
            self.assertNotIn(secret, err_res.error)
            self.assertIn("[REDACTED]", err_res.error)

    def test_analyze_normalizes_non_positive_or_bool_pr_number_to_none(self) -> None:
        cfg = AuditWorkerConfig(url="http://127.0.0.1:8787")
        client = AuditWorkerClient(cfg)

        for raw_pr, expected_pr in (
            (0, None),
            (-5, None),
            (False, None),
            (True, None),
            (None, None),
            (42, 42),
        ):
            with (
                self.subTest(raw_pr=raw_pr),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.post_json",
                    return_value={"schema_version": "1.0", "elapsed_s": 0.1, "static": None, "rag": None},
                ) as post_mock,
            ):
                res = client.analyze(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    pr_number=raw_pr,  # type: ignore[arg-type]
                )
            self.assertTrue(res.ok)
            sent_payload = post_mock.call_args.args[2]
            self.assertIs(sent_payload["pr_number"], expected_pr) if expected_pr is None else self.assertEqual(
                sent_payload["pr_number"], expected_pr
            )
            self.assertIn(f'"pr_number": {json.dumps(expected_pr)}', json.dumps(sent_payload))

    def test_formatters_handle_none_and_multibyte_utf8_byte_caps(self) -> None:
        self.assertEqual(format_static_analysis(None, 1000), "")
        self.assertEqual(format_historical_bugs(None, 1000), "")
        self.assertEqual(format_historical_bugs({"matches": []}, 1000), "")

        static_mb = {
            "analysis_complete": True,
            "has_prod_cpp_changes": True,
            "changed_prod_functions_count": 1,
            "changed_functions": [
                {
                    "file": "src/utf8.cpp",
                    "name": "Parse",
                    "start_line": 1,
                    "end_line": 10,
                    "snippet": "😀" * 100,
                }
            ],
        }
        static_out = format_static_analysis(static_mb, max_bytes=120)
        encoded_static = static_out.encode("utf-8")
        self.assertLessEqual(len(encoded_static), 120)
        self.assertEqual(encoded_static.decode("utf-8"), static_out)

        rag_mb = {
            "embedder": "BAAI/bge-base-en-v1.5",
            "queried_functions": 1,
            "matches": [
                {
                    "commit_sha": "b" * 40,
                    "file_path": "src/utf8.cpp",
                    "function_name": "Parse",
                    "subject": "Fix " + ("é" * 80),
                    "score": 0.85,
                    "diff_excerpt": "😀" * 60,
                }
            ],
        }
        rag_out = format_historical_bugs(rag_mb, max_bytes=110)
        encoded_rag = rag_out.encode("utf-8")
        self.assertLessEqual(len(encoded_rag), 110)
        self.assertEqual(encoded_rag.decode("utf-8"), rag_out)

    def test_check_health_with_dynamic_and_analyze_candidate_test_extraction(self) -> None:
        cfg = AuditWorkerConfig(url="http://127.0.0.1:8787")
        client = AuditWorkerClient(cfg)

        health_dyn = {
            "status": "ok",
            "ready": True,
            "version": "0.2.0",
            "suites_available": ["static", "rag", "ctest_all", "functional_all"],
            "rag": {"state": "ready", "records": 161, "embedder": "BAAI/bge-base-en-v1.5"},
            "dynamic": {"enabled": True, "state": "warming"},
        }
        with mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=health_dyn):
            res = client.check_health()
        self.assertTrue(res.ok)
        self.assertIn("dynamic=warming", res.summary)
        self.assertIn("suites=static,rag,ctest_all,functional_all", res.summary)

        analyze_resp = {
            "schema_version": "1.0",
            "elapsed_s": 0.5,
            "static": {
                "analysis_complete": True,
                "has_prod_cpp_changes": True,
                "changed_prod_functions_count": 1,
                "candidate_tests": {
                    "unit": [{"test_id": "mempool_tests"}, {"test_id": "mempool_tests"}],
                    "functional": [{"test_id": "mempool_limit.py"}, "feature_pruning.py"],
                    "fuzz": [{"test_id": "tx_pool"}, {"test_id": "process_message"}],
                },
            },
            "rag": {"matches": []},
        }
        with mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value=analyze_resp):
            ares = client.analyze("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
        self.assertTrue(ares.ok)
        self.assertEqual(ares.candidate_unit_tests, ("mempool_tests",))
        self.assertEqual(ares.candidate_functional_tests, ("mempool_limit.py", "feature_pruning.py"))
        self.assertEqual(ares.candidate_fuzz_targets, ("tx_pool", "process_message"))

    def test_format_dynamic_verification_and_run_dynamic_job_lifecycle(self) -> None:
        self.assertEqual(format_dynamic_verification(None, 1000), ("", ""))

        sample_job = {
            "job_id": "abc123",
            "status": "completed",
            "all_passed": False,
            "failure_summary": "flake_stress failed on mempool_limit.py",
            "elapsed_s": 123.4,
            "patch_applied": True,
            "build": {
                "ran": True,
                "ok": True,
                "sanitizers": "address,undefined",
                "targets": ["all"],
                "elapsed_s": 40.0,
                "ccache_hit_rate": "94.2%",
                "diff_warnings": ["src/txmempool.cpp:12: warning: unused variable 'x'"],
            },
            "fuzz_build": {"ran": True, "ok": True, "elapsed_s": 12.0, "error_tail": ""},
            "suites": {
                "ctest_all": {"ran": True, "ok": True, "total": 14, "passed": 14, "failed": 0, "elapsed_s": 20.0, "timed_out": False, "failed_tests": []},
                "unit_stress": {"ran": True, "ok": True, "runs_per_suite": 5, "elapsed_s": 10.0, "timed_out": False, "results": [{"suite": "mempool_tests", "runs": 5, "passed": 5, "failed": 0}]},
                "functional_all": {"ran": True, "ok": True, "total": 308, "passed": 306, "skipped": 2, "failed": 0, "elapsed_s": 30.0, "timed_out": False, "skipped_tests": ["interface_usdt_coinselection.py"], "failed_results": []},
                "flake_stress": {
                    "ran": True,
                    "ok": False,
                    "runs_per_file": 10,
                    "elapsed_s": 11.4,
                    "timed_out": False,
                    "results": [
                        {"test": "skipped_only.py", "runs": 10, "passed": 0, "failed": 0, "skipped": 10, "skipped_all": True, "failure_tail": ""},
                        {"test": "mempool_limit.py", "runs": 10, "passed": 9, "failed": 1, "skipped": 0, "skipped_all": False, "failure_tail": "AssertionError 😀"},
                    ],
                },
                "fuzz_smoke": {"ran": True, "ok": True, "seconds_per_target": 30, "elapsed_s": 30.5, "timed_out": False, "results": [{"target": "tx_pool", "ok": True, "seeded_corpus": True, "runs": 14820, "elapsed_s": 30.5}]},
            },
        }
        md, summary = format_dynamic_verification(sample_job, max_bytes=16_000)
        self.assertIn("ccache_hit=94.2%", md)
        self.assertIn("unused variable", md)
        self.assertIn("interface_usdt_coinselection.py", md)
        self.assertIn("[WARNING: SKIPPED ALL]", md)
        self.assertIn("AssertionError", md)
        self.assertIn("seeded_corpus=true", md)
        self.assertIn("build 1 warn", summary)
        self.assertIn("FAILED", summary)
        self.assertIn("123.4s", summary)

        # Clean build with 0 diff warnings omits "build N warn" from the one-line summary
        clean_job = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 42.0,
            "build": {"ran": True, "ok": True, "diff_warnings": [], "elapsed_s": 10.0},
            "suites": {
                "ctest_all": {"ran": True, "ok": True, "total": 10, "passed": 10, "failed": 0, "elapsed_s": 5.0},
            },
        }
        _, clean_summary = format_dynamic_verification(clean_job, max_bytes=4000)
        self.assertNotIn("build ", clean_summary)
        self.assertIn("ctest 10/10", clean_summary)

        # UTF-8 byte cap enforcement
        capped_md, _ = format_dynamic_verification(sample_job, max_bytes=350)
        self.assertLessEqual(len(capped_md.encode("utf-8")), 350)
        capped_md.encode("utf-8").decode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "dyn-secret-token-xyz"
            tok_path.write_text(json.dumps({"apiKey": secret}), encoding="utf-8")
            cfg = AuditWorkerConfig(
                url="http://127.0.0.1:8787",
                token_file=tok_path,
                dynamic_enabled=True,
                dynamic_timeout_s=60.0,
                dynamic_poll_interval_s=0.01,
            )
            client = AuditWorkerClient(cfg)

            # 1. 404 / 503 graceful fallback (old worker or dynamic disabled)
            for code in (404, 503):
                with mock.patch("bitcoin_review_bot.audit_worker.post_json", side_effect=RuntimeError(f"HTTP {code}: nope")):
                    fb = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
                self.assertTrue(fb.ok)
                self.assertFalse(fb.ran)
                self.assertTrue(fb.all_passed)

            # 2. Submit network/auth error redacts token
            with mock.patch("bitcoin_review_bot.audit_worker.post_json", side_effect=RuntimeError(f"HTTP 401: bad {secret}")):
                err_sub = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertFalse(err_sub.ok)
            self.assertFalse(err_sub.ran)
            self.assertNotIn(secret, err_sub.error)
            self.assertIn("[REDACTED]", err_sub.error)

            # 3. 202 + running -> completed (checks 30s per-request HTTP timeout)
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j1", "status": "queued"}) as p_mock,
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    side_effect=[
                        {"job_id": "j1", "status": "running"},
                        {
                            "job_id": "j1",
                            "status": "completed",
                            "all_passed": True,
                            "elapsed_s": 5.0,
                            "build": {"ran": True, "ok": True},
                            "suites": {"ctest_all": {"ran": True, "ok": True, "total": 10, "passed": 10, "failed": 0}},
                        },
                    ],
                ) as g_mock,
            ):
                ok_res = client.run_dynamic_job(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    pr_number=0,
                    suites=["ctest_all"],
                )
            self.assertTrue(ok_res.ok)
            self.assertTrue(ok_res.ran)
            self.assertTrue(ok_res.all_passed)
            self.assertTrue(ok_res.build_ok)
            self.assertEqual(p_mock.call_args.kwargs["timeout"], 30.0)
            self.assertEqual(p_mock.call_args.kwargs["max_attempts"], 1)
            self.assertIsNone(p_mock.call_args.args[2]["pr_number"])
            self.assertEqual(g_mock.call_args.kwargs["timeout"], 30.0)
            self.assertEqual(g_mock.call_args.kwargs["max_attempts"], 1)

            # 4. Failed build with build.ran=False (e.g. git apply failure) populates compile_error & redacts secret
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j2", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j2",
                        "status": "failed",
                        "all_passed": False,
                        "failure_summary": "git apply failed",
                        "build": {"ran": False, "ok": False, "error_tail": f"error: patch failed {secret}"},
                        "suites": {},
                    },
                ),
            ):
                bld_fail = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertTrue(bld_fail.ok)
            self.assertTrue(bld_fail.ran)
            self.assertFalse(bld_fail.all_passed)
            self.assertFalse(bld_fail.build_ok)
            self.assertNotIn(secret, bld_fail.compile_error)
            self.assertIn("[REDACTED]", bld_fail.compile_error)

            # 5. status == "timed_out" ALWAYS forces all_passed=False
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j3", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={"job_id": "j3", "status": "timed_out", "all_passed": True, "build": {"ran": True, "ok": True}, "suites": {}},
                ),
            ):
                to_res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertTrue(to_res.ok)
            self.assertTrue(to_res.ran)
            self.assertFalse(to_res.all_passed)

            # 6. Wall-clock polling deadline exceeded while job remains running -> ran=True, all_passed=False
            short_client = AuditWorkerClient(
                AuditWorkerConfig(
                    url="http://127.0.0.1:8787",
                    token_file=tok_path,
                    dynamic_enabled=True,
                    dynamic_timeout_s=0.05,
                    dynamic_poll_interval_s=0.02,
                )
            )
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j4", "status": "queued"}),
                mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value={"job_id": "j4", "status": "running"}),
            ):
                dl_res = short_client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertTrue(dl_res.ok)
            self.assertTrue(dl_res.ran)
            self.assertFalse(dl_res.all_passed)
            self.assertIn("deadline exceeded", dl_res.failure_summary.lower())

            # 7. Long dynamic_timeout_s (>= 300s) gets bounded finalization grace (+120s cap)
            # so a worker finalizing just past dynamic_timeout_s still returns completed partial suites.
            long_client = AuditWorkerClient(
                AuditWorkerConfig(
                    url="http://127.0.0.1:8787",
                    token_file=tok_path,
                    dynamic_enabled=True,
                    dynamic_timeout_s=4800.0,
                    dynamic_poll_interval_s=5.0,
                )
            )
            fake_clock = iter([1000.0, 5810.0, 5815.0, 5820.0])
            finalized_partial = {
                "job_id": "j5",
                "status": "timed_out",
                "all_passed": False,
                "elapsed_s": 4800.5,
                "build": {"ran": True, "ok": True, "elapsed_s": 250.0},
                "suites": {
                    "ctest_all": {"ran": True, "ok": True, "passed": 389, "total": 389, "elapsed_s": 380.0},
                },
                "failure_summary": "overall timeout exceeded",
            }
            with (
                mock.patch("bitcoin_review_bot.audit_worker.time.monotonic", side_effect=lambda: next(fake_clock)),
                mock.patch("bitcoin_review_bot.audit_worker.time.sleep"),
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j5", "status": "queued"}),
                mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=finalized_partial),
            ):
                grace_res = long_client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertTrue(grace_res.ok)
            self.assertTrue(grace_res.ran)
            self.assertTrue(grace_res.timed_out)
            self.assertFalse(grace_res.all_passed)
            self.assertIn("389", grace_res.markdown)
            self.assertNotIn("polling deadline exceeded", grace_res.failure_summary.lower())

    def test_phase3_formatters_suite_negotiation_and_advisory_gating(self) -> None:
        self.assertEqual(ADVISORY_DYNAMIC_SUITES, frozenset({"mutation_test", "fuzz_coverage", "clang_tidy"}))
        self.assertEqual(format_mutation_testing(None), "")
        self.assertEqual(format_mutation_testing({"ran": False}), "")
        self.assertEqual(format_fuzz_coverage(None), "")
        self.assertEqual(format_fuzz_coverage({"ran": False}), "")

        phase3_job = {
            "job_id": "p3-job",
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 420.5,
            "build": {"ran": True, "ok": True, "elapsed_s": 30.0},
            "suites": {
                "fuzz_smoke": {
                    "ran": True,
                    "ok": False,
                    "seconds_per_target": 180,
                    "elapsed_s": 190.0,
                    "nondeterminism_ok": False,
                    "results": [
                        {
                            "target": "tx_pool",
                            "ok": False,
                            "seeded_corpus": True,
                            "used_dict": True,
                            "replay_runs": 640,
                            "runs": 12000,
                            "new_seeds_merged": 3,
                            "elapsed_s": 190.0,
                            "failure_tail": "AddressSanitizer: heap-buffer-overflow",
                            "minimized_reproducer": {
                                "reproduced": True,
                                "artifact_path": "/data/fuzz_crashes/c1.bin",
                                "size_bytes": 12,
                                "repro_command": "FUZZ=tx_pool fuzz /data/fuzz_crashes/c1.bin",
                                "base64_payload": "QUJDRA==",
                            },
                        }
                    ],
                },
                "tsan_verify": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "elapsed_s": 95.0,
                    "build_ok": True,
                    "ctest_total": 100,
                    "ctest_passed": 99,
                    "ctest_failed": 1,
                    "functional_total": 4,
                    "functional_passed": 4,
                    "functional_failed": 0,
                    "failed_tests": ["mempool_tests"],
                    "failure_tail": "WARNING: ThreadSanitizer: data race",
                },
                "nowallet_compile": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 18.2,
                    "ccache_hit_rate": "97.0%",
                    "error_tail": "",
                },
                "gcc_compile": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "elapsed_s": 22.1,
                    "ccache_hit_rate": "95.0%",
                    "error_tail": "error: missing include",
                },
                "valgrind_fuzz": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 55.0,
                    "results": [{"target": "tx_pool", "ok": True, "seeds_checked": 64, "elapsed_s": 55.0}],
                },
                "clang_tidy": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "elapsed_s": 7.5,
                    "files_checked": 1,
                    "warning_count": 1,
                    "diagnostics": [
                        {
                            "file": "src/txmempool.cpp",
                            "line": 425,
                            "column": 9,
                            "check": "bugprone-use-after-move",
                            "message": "moved-from variable used",
                        }
                    ],
                },
                "mutation_test": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "elapsed_s": 110.0,
                    "total_mutants": 20,
                    "killed": 17,
                    "survived": 2,
                    "timeout": 1,
                    "unviable": 0,
                    "mutation_score": 0.895,
                    "coverage_guided": True,
                    "survivors": [
                        {
                            "id": 17,
                            "file_path": "src/txmempool.cpp",
                            "operator": "RelationalOperator",
                            "diff": "-if (a < b)\n+if (a <= b)",
                            "command_to_test": "test_bitcoin --run_test=mempool_tests",
                        }
                    ],
                },
                "fuzz_coverage": {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "elapsed_s": 25.0,
                    "changed_lines_total": 40,
                    "changed_lines_covered": 32,
                    "coverage_pct": 80.0,
                    "uncovered_hunks": [{"file": "src/txmempool.cpp", "lines": [418, 419]}],
                },
            },
        }
        dyn_md, dyn_sum = format_dynamic_verification(phase3_job, max_bytes=20_000)
        self.assertIn("nondeterminism_ok=false", dyn_md)
        self.assertIn("used_dict=true", dyn_md)
        self.assertIn("replay_runs=640", dyn_md)
        self.assertIn("new_seeds_merged=3", dyn_md)
        self.assertIn("Minimized reproducer: reproduced=true, size=12B", dyn_md)
        self.assertIn("Base64 payload: `QUJDRA==`", dyn_md)
        self.assertIn("**tsan_verify**: `FAIL`", dyn_md)
        self.assertIn("ThreadSanitizer: data race", dyn_md)
        self.assertIn("**nowallet_compile**: `PASS`", dyn_md)
        self.assertIn("**gcc_compile**: `FAIL`", dyn_md)
        self.assertIn("**valgrind_fuzz**: `PASS`", dyn_md)
        self.assertIn("**clang_tidy** (advisory)", dyn_md)
        self.assertIn("bugprone-use-after-move", dyn_md)
        self.assertIn("tsan ctest 99/100", dyn_sum)

        # Qt-aware formatting: nowallet qt_test ok/fail/timeout + mixed 5-10x unit_stress
        qt_ok_job = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 40.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 12.0, "ccache_hit_rate": "98.0%"},
            "suites": {
                "nowallet_compile": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 15.0,
                    "ccache_hit_rate": "96.0%",
                    "qt_test_ran": True,
                    "qt_test_ok": True,
                    "qt_test_elapsed_s": 0.5,
                    "error_tail": "",
                },
                "unit_stress": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "runs_per_suite": 5,
                    "elapsed_s": 8.0,
                    "results": [
                        {"suite": "mempool_tests", "ok": True, "target_runs": 5, "runs": 5, "passed": 5, "failed": 0},
                        {"suite": "test_bitcoin-qt", "ok": True, "target_runs": 10, "runs": 10, "passed": 10, "failed": 0},
                    ],
                },
            },
        }
        qt_ok_md, qt_ok_sum = format_dynamic_verification(qt_ok_job, max_bytes=12_000)
        self.assertIn("**nowallet_compile**: `PASS` (15.0s, ccache_hit=96.0%, qt_test=PASS)", qt_ok_md)
        self.assertIn("nowallet ok (qt test ok)", qt_ok_sum)
        self.assertIn("**unit_stress**: `PASS` (5-10x across 2 suite(s), 8.0s)", qt_ok_md)
        self.assertIn("`mempool_tests`: 5/5 passed", qt_ok_md)
        self.assertIn("`test_bitcoin-qt`: 10/10 passed", qt_ok_md)
        self.assertIn("unit 5-10x (2 suites)", qt_ok_sum)

        qt_fail_job = {
            "status": "completed",
            "all_passed": False,
            "elapsed_s": 30.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 10.0},
            "suites": {
                "nowallet_compile": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "elapsed_s": 14.0,
                    "qt_test_ran": True,
                    "qt_test_ok": False,
                    "qt_test_elapsed_s": 0.6,
                    "error_tail": "[nowallet test_bitcoin-qt]\nFAIL! : AppTests::appTests() nullptr",
                },
                "unit_stress": {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "runs_per_suite": 5,
                    "elapsed_s": 6.0,
                    "results": [
                        {"suite": "mempool_tests", "ok": True, "runs": 5, "passed": 5, "failed": 0},
                        {"suite": "wallet_tests", "ok": False, "runs": 1, "passed": 0, "failed": 1, "failure_tail": "timeout"},
                    ],
                },
            },
        }
        qt_fail_md, qt_fail_sum = format_dynamic_verification(qt_fail_job, max_bytes=12_000)
        self.assertIn("**nowallet_compile**: `FAIL` (14.0s, qt_test=FAIL)", qt_fail_md)
        self.assertIn("[nowallet test_bitcoin-qt]", qt_fail_md)
        self.assertIn("nowallet FAIL (qt test FAIL)", qt_fail_sum)
        # Legacy unit_stress payload without target_runs keeps uniform runs_per_suite label (not 1-5x)
        self.assertIn("**unit_stress**: `TIMED_OUT` (5x across 2 suite(s), 6.0s)", qt_fail_md)
        self.assertIn("unit 5x (2 suites) (TIMEOUT)", qt_fail_sum)

        # OOM-GUARD during nowallet test_bitcoin-qt renders OOM-GUARD (not FAIL), and uniform explicit target_runs wins
        qt_oom_job = {
            "status": "completed",
            "all_passed": False,
            "elapsed_s": 25.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 10.0},
            "suites": {
                "nowallet_compile": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "oom_guarded": True,
                    "elapsed_s": 12.0,
                    "qt_test_ran": True,
                    "qt_test_ok": False,
                    "qt_test_elapsed_s": 0.4,
                    "error_tail": "[nowallet test_bitcoin-qt]\n[OOM-GUARD] host_avail=1200MB dropped below reserve=4096MB",
                },
                "unit_stress": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "runs_per_suite": 5,
                    "elapsed_s": 3.0,
                    "results": [
                        {"suite": "test_bitcoin-qt", "ok": True, "target_runs": 10, "runs": 10, "passed": 10, "failed": 0},
                    ],
                },
            },
        }
        qt_oom_md, qt_oom_sum = format_dynamic_verification(qt_oom_job, max_bytes=12_000)
        self.assertIn("**nowallet_compile**: `OOM-GUARD` (12.0s, qt_test=OOM-GUARD)", qt_oom_md)
        self.assertIn("nowallet OOM-GUARD (qt test OOM-GUARD)", qt_oom_sum)
        self.assertIn("**unit_stress**: `PASS` (10x across 1 suite(s), 3.0s)", qt_oom_md)
        self.assertIn("unit 10x (1 suite)", qt_oom_sum)

        mut_md = format_mutation_testing(phase3_job, max_bytes=12_000)
        self.assertIn("score=89.5%", mut_md)
        self.assertIn("Mutant #17", mut_md)
        self.assertIn("RelationalOperator", mut_md)
        self.assertIn("test_bitcoin --run_test=mempool_tests", mut_md)
        self.assertLessEqual(len(format_mutation_testing(phase3_job, max_bytes=120).encode("utf-8")), 120)

        cov_md = format_fuzz_coverage(phase3_job, max_bytes=8_000)
        self.assertIn("coverage=32/40 (80.0%)", cov_md)
        self.assertIn("`src/txmempool.cpp`: lines 418, 419", cov_md)
        self.assertLessEqual(len(format_fuzz_coverage(phase3_job, max_bytes=100).encode("utf-8")), 100)

        # Suite negotiation: 0.1.0 worker (suites_available=["static","rag"]) short-circuits without POST
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "p3-secret-token"
            tok_path.write_text(json.dumps({"apiKey": secret}), encoding="utf-8")
            cfg = AuditWorkerConfig(
                url="http://127.0.0.1:8787",
                token_file=tok_path,
                dynamic_enabled=True,
                dynamic_poll_interval_s=0.01,
            )

            c_010 = AuditWorkerClient(cfg)
            with mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "ready": True,
                    "status": "ok",
                    "suites_available": ["static", "rag"],
                    "rag": {"records": 10, "embedder": "bge"},
                },
            ):
                h_010 = c_010.check_health()
            self.assertTrue(h_010.ok)
            with mock.patch("bitcoin_review_bot.audit_worker.post_json") as post_010:
                res_010 = c_010.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            post_010.assert_not_called()
            self.assertTrue(res_010.ok)
            self.assertFalse(res_010.ran)
            self.assertTrue(res_010.all_passed)

            # 0.2.0 worker without prior check_health -> 400 supported_suites caches & retries once
            c_400 = AuditWorkerClient(cfg)
            err_400 = RuntimeError(
                'HTTP 400: {"error": "Unsupported dynamic suite(s)", "supported_suites": ["ctest_all", "functional_all"]}'
            )
            with (
                mock.patch(
                    "bitcoin_review_bot.audit_worker.post_json",
                    side_effect=[err_400, {"job_id": "j-retry", "status": "queued"}],
                ) as p_400,
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j-retry",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 4.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {
                            "ctest_all": {"ran": True, "ok": True, "total": 5, "passed": 5, "failed": 0},
                            "mutation_test": {
                                "ran": True,
                                "ok": False,
                                "timed_out": True,
                                "survived": 1,
                                "survivors": [
                                    {
                                        "id": 1,
                                        "file_path": "src/a.cpp",
                                        "operator": "Op",
                                        "diff": f"+{secret}",
                                    }
                                ],
                            },
                            "fuzz_coverage": {
                                "ran": True,
                                "ok": False,
                                "timed_out": True,
                                "changed_lines_total": 10,
                                "changed_lines_covered": 7,
                                "coverage_pct": 70.0,
                                "uncovered_hunks": [{"file": "src/a.cpp", "lines": [1, 2, 3]}],
                            },
                            "clang_tidy": {"ran": True, "ok": False, "timed_out": True, "files_checked": 1, "warning_count": 1},
                        },
                    },
                ),
            ):
                res_400 = c_400.run_dynamic_job(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    suites=["ctest_all", "mutation_test", "tsan_verify"],
                )
            self.assertEqual(p_400.call_count, 2)
            self.assertEqual(p_400.call_args_list[1].args[2]["suites"], ["ctest_all"])
            # Advisory suite ok=False/timed_out=True must NEVER fail all_passed
            self.assertTrue(res_400.ok)
            self.assertTrue(res_400.ran)
            self.assertTrue(res_400.all_passed)
            self.assertEqual(res_400.survivors_count, 1)
            self.assertEqual(res_400.uncovered_lines_count, 3)
            self.assertNotIn(secret, res_400.mutation_markdown)
            self.assertIn("[REDACTED]", res_400.mutation_markdown)
            self.assertIn("coverage=7/10 (70.0%)", res_400.coverage_markdown)

            # Subsequent call uses cached _suites_available directly without 400
            with mock.patch("bitcoin_review_bot.audit_worker.post_json") as p_cached:
                res_empty_inter = c_400.run_dynamic_job(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    suites=["mutation_test", "tsan_verify"],
                )
            p_cached.assert_not_called()
            self.assertTrue(res_empty_inter.ok)
            self.assertFalse(res_empty_inter.ran)
            self.assertTrue(res_empty_inter.all_passed)

            # Hard-gating failure on tsan_verify forces all_passed=False even if raw all_passed=True
            c_tsan = AuditWorkerClient(cfg)
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j-tsan", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j-tsan",
                        "status": "completed",
                        "all_passed": True,
                        "build": {"ran": True, "ok": True},
                        "suites": {"tsan_verify": {"ran": True, "ok": False, "timed_out": False}},
                    },
                ),
            ):
                res_tsan = c_tsan.run_dynamic_job(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    suites=["tsan_verify"],
                )
            self.assertTrue(res_tsan.ran)
            self.assertFalse(res_tsan.all_passed)

    def test_analyze_patch_capability_and_legacy_worker_guard(self) -> None:
        cfg = AuditWorkerConfig(url="http://127.0.0.1:8787")

        # 1. Legacy worker (no capabilities in /v1/health) skips patch_text cleanly
        client_legacy = AuditWorkerClient(cfg)
        with mock.patch(
            "bitcoin_review_bot.audit_worker.get_json",
            return_value={"status": "ok", "ready": True, "rag": {"state": "ready", "records": 10}},
        ):
            pf = client_legacy.check_health()
        self.assertTrue(pf.ok)
        self.assertIs(client_legacy.supports_analyze_patch(), False)
        with mock.patch("bitcoin_review_bot.audit_worker.post_json") as p_mock:
            res_skip = client_legacy.analyze(
                "https://github.com/example-org/bitcoin.git",
                "1" * 40,
                "1" * 40,
                patch_text="diff --git a/src/a.cpp b/src/a.cpp\n",
            )
        p_mock.assert_not_called()
        self.assertFalse(res_skip.ok)

        # 2. If health wasn't checked yet and legacy worker returns 200 without patch_applied=True,
        #    reject empty-diff response and cache capability as unsupported
        client_probe = AuditWorkerClient(cfg)
        with mock.patch(
            "bitcoin_review_bot.audit_worker.post_json",
            return_value={"schema_version": "1.0", "static": {"has_prod_cpp_changes": False}, "rag": None},
        ):
            res_ignored = client_probe.analyze(
                "https://github.com/example-org/bitcoin.git",
                "1" * 40,
                "1" * 40,
                patch_text="diff --git a/src/a.cpp b/src/a.cpp\n",
            )
        self.assertFalse(res_ignored.ok)
        self.assertIs(client_probe.supports_analyze_patch(), False)

        # 3. Updated worker advertising analyze_patch and returning patch_applied=True succeeds
        client_new = AuditWorkerClient(cfg)
        with mock.patch(
            "bitcoin_review_bot.audit_worker.get_json",
            return_value={
                "status": "ok",
                "ready": True,
                "capabilities": ["analyze_patch"],
                "rag": {"state": "ready", "records": 10},
            },
        ):
            pf_new = client_new.check_health()
        self.assertTrue(pf_new.ok)
        self.assertIs(client_new.supports_analyze_patch(), True)
        with mock.patch(
            "bitcoin_review_bot.audit_worker.post_json",
            return_value={
                "schema_version": "1.0",
                "patch_applied": True,
                "static": {"analysis_complete": True, "has_prod_cpp_changes": True, "changed_prod_functions_count": 2},
                "rag": None,
            },
        ) as p_ok:
            res_ok = client_new.analyze(
                "https://github.com/example-org/bitcoin.git",
                "1" * 40,
                "1" * 40,
                patch_text="diff --git a/src/a.cpp b/src/a.cpp\n",
            )
        self.assertTrue(res_ok.ok)
        self.assertTrue(res_ok.patch_applied)
        self.assertEqual(res_ok.changed_prod_functions_count, 2)
        self.assertEqual(p_ok.call_args.args[2]["patch_text"], "diff --git a/src/a.cpp b/src/a.cpp\n")

    def test_format_dynamic_verification_bench_sanity_and_lint_check(self) -> None:
        md, one_line = format_dynamic_verification(
            {
                "status": "completed",
                "all_passed": True,
                "elapsed_s": 12.5,
                "build": {"ran": True, "ok": True, "targets": ["all"], "elapsed_s": 5.0},
                "suites": {
                    "bench_sanity": {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 6.0},
                    "lint_check": {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 1.2,
                        "files_checked": 2,
                        "syntax_errors": [],
                        "conflict_markers": [],
                        "ruff_warnings": ["test/functional/rpc_foo.py:12:1: F401 unused import"],
                    },
                },
            }
        )
        self.assertIn("**bench_sanity**: `PASS`", md)
        self.assertIn("**lint_check**: `PASS` (2 py file(s), 0 syntax error(s), 1 ruff warning(s)", md)
        self.assertIn("F401 unused import", md)
        self.assertIn("bench ok", one_line)
        self.assertIn("lint ok, 1 ruff", one_line)

    def test_format_dynamic_verification_flake_skipped_and_repo_wide_lint(self) -> None:
        # 1. flake_stress banner surfaces skipped_all count when > 0 and omits it when 0
        flake_with_skip = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 42.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 5.0},
            "suites": {
                "flake_stress": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "runs_per_file": 10,
                    "elapsed_s": 37.0,
                    "results": [
                        {"test": "feature_a.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0, "skipped_all": False},
                        {"test": "feature_b.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0, "skipped_all": False},
                        {"test": "wallet_migration.py", "runs": 10, "passed": 0, "failed": 0, "skipped": 10, "skipped_all": True},
                    ],
                }
            },
        }
        md_skip, sum_skip = format_dynamic_verification(flake_with_skip)
        self.assertIn("[WARNING: SKIPPED ALL]", md_skip)
        self.assertIn("flake 10x (3 scripts, 1 skipped)", sum_skip)

        flake_no_skip = {
            **flake_with_skip,
            "suites": {
                "flake_stress": {
                    **flake_with_skip["suites"]["flake_stress"],
                    "results": [
                        {"test": "feature_a.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0, "skipped_all": False},
                        {"test": "feature_b.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0, "skipped_all": False},
                        {"test": "feature_c.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0, "skipped_all": False},
                    ],
                }
            },
        }
        _, sum_no_skip = format_dynamic_verification(flake_no_skip)
        self.assertIn("flake 10x (3 scripts)", sum_no_skip)
        self.assertNotIn("skipped", sum_no_skip)

        # 2. lint_check with ruff_scope="repo" surfaces repo-wide count in both markdown and banner
        repo_lint_clean = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 0.8,
            "build": {"ran": False, "ok": True, "skipped_no_cpp_changes": True, "elapsed_s": 0.0},
            "suites": {
                "lint_check": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 0.6,
                    "files_checked": 4,
                    "ruff_scope": "repo",
                    "ruff_files_checked": 382,
                    "syntax_errors": [],
                    "conflict_markers": [],
                    "ruff_warnings": [],
                }
            },
        }
        md_clean, sum_clean = format_dynamic_verification(repo_lint_clean)
        self.assertIn(
            "**lint_check**: `PASS` (4 modified py file(s); repo-wide ruff: 382 py file(s), 0 syntax error(s), 0 ruff warning(s), 0.6s)",
            md_clean,
        )
        self.assertIn("lint ok (repo-wide 382 py)", sum_clean)

        repo_lint_warns = {
            **repo_lint_clean,
            "suites": {
                "lint_check": {
                    **repo_lint_clean["suites"]["lint_check"],
                    "files_checked": 0,
                    "ruff_warnings": [
                        "test/functional/a.py:10:1: COM818 error tuple",
                        "test/functional/b.py:20:1: COM818 error tuple",
                    ],
                }
            },
        }
        md_warns, sum_warns = format_dynamic_verification(repo_lint_warns)
        self.assertIn(
            "**lint_check**: `PASS` (0 modified py file(s); repo-wide ruff: 382 py file(s), 0 syntax error(s), 2 ruff warning(s), 0.6s)",
            md_warns,
        )
        self.assertIn("lint ok (repo-wide 382 py, 2 ruff)", sum_warns)

        # 3. diff-scoped lint_check keeps legacy formatting unchanged
        diff_lint = {
            **repo_lint_clean,
            "suites": {
                "lint_check": {
                    **repo_lint_clean["suites"]["lint_check"],
                    "files_checked": 2,
                    "ruff_scope": "diff",
                    "ruff_files_checked": 2,
                }
            },
        }
        md_diff, sum_diff = format_dynamic_verification(diff_lint)
        self.assertIn("**lint_check**: `PASS` (2 py file(s), 0 syntax error(s), 0 ruff warning(s), 0.6s)", md_diff)
        self.assertIn("lint ok in 0.8s", sum_diff)
        self.assertNotIn("repo-wide", md_diff)
        self.assertNotIn("repo-wide", sum_diff)

        # 4. repo-wide exit-2 notice + negative ruff_files_checked clamping
        repo_lint_exit2 = {
            **repo_lint_clean,
            "suites": {
                "lint_check": {
                    **repo_lint_clean["suites"]["lint_check"],
                    "files_checked": 0,
                    "ruff_files_checked": -5,
                    "ruff_warnings": ["ruff config/version error (exit 2): Cause: bad toml"],
                }
            },
        }
        md_e2, sum_e2 = format_dynamic_verification(repo_lint_exit2)
        self.assertIn("repo-wide ruff: 0 py file(s)", md_e2)
        self.assertIn("lint ok (repo-wide 0 py, 1 ruff)", sum_e2)
        self.assertIn("ruff config/version error (exit 2): Cause: bad toml", md_e2)

    def test_run_dynamic_job_pauses_execution_timeout_while_queued_or_warming(self) -> None:
        cfg = AuditWorkerConfig(
            url="http://127.0.0.1:8787",
            dynamic_enabled=True,
            dynamic_timeout_s=600.0,
            dynamic_queue_wait_timeout_s=14400.0,
            dynamic_poll_interval_s=5.0,
        )
        client = AuditWorkerClient(cfg)

        # Spend 3000s (> 5x dynamic_timeout_s) in warming/queued, then run 550s and pass.
        clock_vals = iter([
            0.0,     # submitted_at
            100.0,   # poll 1 pre-get (warming)
            100.0,   # poll 1 post-get
            2000.0,  # poll 2 pre-get (queued)
            2000.0,  # poll 2 post-get
            3000.0,  # poll 3 pre-get (running -> starts 600s + 30s grace clock)
            3000.0,  # poll 3 post-get
            3550.0,  # poll 4 pre-get (completed 550s after running started)
        ])
        poll_responses = [
            {"job_id": "jq1", "status": "warming"},
            {"job_id": "jq1", "status": "queued"},
            {"job_id": "jq1", "status": "running"},
            {
                "job_id": "jq1",
                "status": "completed",
                "all_passed": True,
                "elapsed_s": 550.0,
                "build": {"ran": True, "ok": True},
                "suites": {"ctest_all": {"ran": True, "ok": True, "total": 10, "passed": 10, "failed": 0}},
            },
        ]
        with (
            mock.patch("bitcoin_review_bot.audit_worker.time.monotonic", side_effect=lambda: next(clock_vals)),
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep"),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "jq1", "status": "queued"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=poll_responses),
        ):
            res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)

        self.assertTrue(res.ok)
        self.assertTrue(res.ran)
        self.assertTrue(res.all_passed)
        self.assertFalse(res.timed_out)

    def test_run_dynamic_job_enforces_execution_timeout_after_leaving_queue(self) -> None:
        cfg = AuditWorkerConfig(
            url="http://127.0.0.1:8787",
            dynamic_enabled=True,
            dynamic_timeout_s=600.0,  # +30s grace => 630s exec budget
            dynamic_queue_wait_timeout_s=14400.0,
            dynamic_poll_interval_s=5.0,
        )
        client = AuditWorkerClient(cfg)

        clock_vals = iter([
            0.0,     # submitted_at
            2000.0,  # poll 1 pre-get (queued)
            2000.0,  # poll 1 post-get
            2100.0,  # poll 2 pre-get (running -> run_deadline = 2100 + 630 = 2730)
            2100.0,  # poll 2 post-get
            2735.0,  # poll 3 pre-get (past run_deadline -> timeout)
        ])
        poll_responses = [
            {"job_id": "jq2", "status": "queued"},
            {"job_id": "jq2", "status": "running"},
        ]
        with (
            mock.patch("bitcoin_review_bot.audit_worker.time.monotonic", side_effect=lambda: next(clock_vals)),
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep"),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "jq2", "status": "queued"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=poll_responses),
        ):
            res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)

        self.assertTrue(res.ok)
        self.assertTrue(res.ran)
        self.assertFalse(res.all_passed)
        self.assertTrue(res.timed_out)
        self.assertIn("polling deadline exceeded", res.failure_summary.lower())

    def test_run_dynamic_job_enforces_queue_wait_cap_when_stuck_queued(self) -> None:
        cfg = AuditWorkerConfig(
            url="http://127.0.0.1:8787",
            dynamic_enabled=True,
            dynamic_timeout_s=60.0,
            dynamic_queue_wait_timeout_s=300.0,
            dynamic_poll_interval_s=5.0,
        )
        client = AuditWorkerClient(cfg)

        clock_vals = iter([
            0.0,    # submitted_at (queue_deadline = 300.0)
            150.0,  # poll 1 pre-get (queued)
            150.0,  # poll 1 post-get
            305.0,  # poll 2 pre-get (exceeds queue_deadline)
        ])
        with (
            mock.patch("bitcoin_review_bot.audit_worker.time.monotonic", side_effect=lambda: next(clock_vals)),
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep"),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "jq3", "status": "queued"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value={"job_id": "jq3", "status": "queued"}),
        ):
            res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)

        self.assertFalse(res.ok)
        self.assertFalse(res.ran)
        self.assertFalse(res.all_passed)
        self.assertTrue(res.timed_out)
        self.assertIn("queue/warm-up wait deadline exceeded", res.failure_summary.lower())

    def test_analyze_waits_and_retries_on_503_busy_or_indexing(self) -> None:
        cfg = AuditWorkerConfig(url="http://127.0.0.1:8787")
        client = AuditWorkerClient(cfg)
        responses: list[Any] = [
            RuntimeError('HTTP 503: {"error": "Worker git clone/sync in progress", "status": "busy", "retryable": true}'),
            RuntimeError('HTTP 503: {"error": "RAG index is not ready", "state": "indexing"}'),
            {"schema_version": "1.0", "elapsed_s": 1.2, "static": {"has_prod_cpp_changes": False}, "rag": None},
        ]
        clock_vals = iter([0.0, 10.0, 20.0, 30.0])
        with (
            mock.patch("bitcoin_review_bot.audit_worker.time.monotonic", side_effect=lambda: next(clock_vals)),
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep") as sleep_mock,
            mock.patch("bitcoin_review_bot.audit_worker.post_json", side_effect=responses) as post_mock,
        ):
            res = client.analyze("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)

        self.assertTrue(res.ok)
        self.assertEqual(post_mock.call_count, 3)
        self.assertEqual(sleep_mock.call_count, 2)

        # Permanent HTTP 503 error state must fail immediately without waiting
        with (
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep") as sleep_mock2,
            mock.patch(
                "bitcoin_review_bot.audit_worker.post_json",
                side_effect=RuntimeError('HTTP 503: {"status": "error", "error": "corrupt index"}'),
            ),
        ):
            res_err = client.analyze("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
        self.assertFalse(res_err.ok)
        sleep_mock2.assert_not_called()

    def test_formatters_render_prefilter_skipped_fuzz_smoke_and_coverage_summary(self) -> None:
        job = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 42.0,
            "build": {"ran": True, "ok": True, "targets": ["all"], "elapsed_s": 10.0},
            "suites": {
                "fuzz_smoke": {
                    "ran": False,
                    "ok": True,
                    "seconds_per_target": 180,
                    "elapsed_s": 0.0,
                    "timed_out": False,
                    "filtered_out_targets": ["dbwrapper", "key", "rpc"],
                    "skip_reason": "0/3 candidate fuzz target(s) reached any changed file in coverage pre-filter",
                    "results": [],
                },
                "fuzz_coverage": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 12.4,
                    "changed_lines_total": 233,
                    "changed_lines_covered": 0,
                    "coverage_pct": 0.0,
                    "uncovered_hunks": [{"file": "src/wallet/sqlite.cpp", "lines": [10, 11]}],
                    "targets_checked": ["dbwrapper", "key", "rpc"],
                    "targets_reaching_changed_files": [],
                    "targets_filtered_out": ["dbwrapper", "key", "rpc"],
                    "prefilter_complete": True,
                    "error": "",
                },
            },
        }
        md, one_line = format_dynamic_verification(job)
        self.assertIn("**fuzz_smoke**: `SKIPPED`", md)
        self.assertIn("`dbwrapper`, `key`, `rpc`", md)
        self.assertIn("fuzz 0 reachable targets (skipped)", one_line)

        cov_md = format_fuzz_coverage(job)
        self.assertIn("Reachability pre-filter: 0/3 candidate target(s) reached changed files", cov_md)
        self.assertIn("filtered out (0 hits): `dbwrapper`, `key`, `rpc`", cov_md)

    def test_format_worker_telemetry_and_dynamic_job_log_telemetry_extraction(self) -> None:
        self.assertEqual(format_worker_telemetry(None), "")
        self.assertEqual(format_worker_telemetry({}), "")
        self.assertEqual(
            format_worker_telemetry({"samples_count": 0, "peak_cpu_temp_c": None, "max_load_1m": None}),
            "",
        )

        formatted = format_worker_telemetry(
            {
                "samples_count": 12,
                "peak_cpu_temp_c": 88.4,
                "avg_cpu_temp_c": 79.2,
                "peak_nvme_temp_c": 52.0,
                "max_load_1m": 14.25,
                "min_mem_avail_mb": 3120.5,
                "samples_above_85c": 3,
                "samples_above_90c": 0,
                "by_phase": {
                    "build": {"samples": 4, "peak_cpu_temp_c": 76.0, "max_load_1m": 8.5},
                    "ctest_all": {
                        "samples": 8,
                        "peak_cpu_temp_c": 88.4,
                        "max_load_1m": 14.25,
                        "min_mem_avail_mb": 3120.5,
                    },
                },
            }
        )
        self.assertIn("peak_cpu_temp_c=88.4C", formatted)
        self.assertIn("avg_cpu_temp_c=79.2C", formatted)
        self.assertIn("peak_nvme_temp_c=52.0C", formatted)
        self.assertIn("max_load_1m=14.25", formatted)
        self.assertIn("min_mem_avail_mb=3120.5MB", formatted)
        self.assertIn("samples_count=12", formatted)
        self.assertIn("samples_above_85c=3", formatted)
        self.assertIn("samples_above_90c=0", formatted)
        self.assertIn("hottest_phase=ctest_all(peak_cpu=88.4C, load=14.25, min_mem=3120.5MB)", formatted)

        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "worker-dyn-log-secret-55555"
            tok_path.write_text(secret, encoding="utf-8")
            cfg = AuditWorkerConfig(
                url="http://127.0.0.1:8787",
                token_file=tok_path,
                dynamic_enabled=True,
            )
            client = AuditWorkerClient(cfg)
            long_log = ("é" * 9000) + f"\n[job jlog] DONE token={secret}\n"
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "jlog", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "jlog",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 10.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {"ctest_all": {"ran": True, "ok": True, "total": 1, "passed": 1, "failed": 0}},
                        "worker_log_summary": long_log,
                        "telemetry": {
                            "samples_count": 4,
                            "peak_cpu_temp_c": 81.0,
                            "min_mem_avail_mb": 4096.0,
                            "max_load_1m": 6.5,
                            "by_phase": {f"phase_{secret}": {"samples": 4, "peak_cpu_temp_c": 81.0}},
                        },
                    },
                ),
            ):
                res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)

        self.assertTrue(res.ok)
        self.assertLessEqual(len(res.worker_log_summary.encode("utf-8")), 16_384)
        self.assertTrue(res.worker_log_summary.endswith("... [truncated]"))
        self.assertNotIn(secret, res.worker_log_summary)
        self.assertIn("peak_cpu_temp_c=81.0C", res.telemetry_summary)
        self.assertIn("min_mem_avail_mb=4096.0MB", res.telemetry_summary)
        self.assertIn("[REDACTED]", res.telemetry_summary)
        self.assertNotIn(secret, res.telemetry_summary)

    def test_format_dynamic_verification_candidate_scope_and_skip_states(self) -> None:
        # 1. functional_all candidate scope (with skipped > 0) + valgrind_fuzz new-seeds-only
        cand_job = {
            "job_id": "cand1",
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 85.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 20.0},
            "suites": {
                "functional_all": {
                    "ran": True,
                    "ok": True,
                    "scope": "candidate",
                    "total": 4,
                    "passed": 3,
                    "skipped": 1,
                    "failed": 0,
                    "elapsed_s": 25.0,
                    "timed_out": False,
                    "skipped_tests": ["interface_usdt_mempool.py"],
                    "failed_results": [],
                },
                "valgrind_fuzz": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 14.5,
                    "new_seeds_only": True,
                    "results": [
                        {"target": "tx_pool", "ok": True, "seeds_checked": 5, "elapsed_s": 9.0},
                        {"target": "script", "ok": True, "seeds_checked": 2, "elapsed_s": 5.5},
                    ],
                },
            },
        }
        md_cand, sum_cand = format_dynamic_verification(cand_job, max_bytes=16_000)
        self.assertIn(
            "- **functional_all**: `PASS` (candidate; 3/4 passed, 1 skipped, 0 failed, 25.0s)",
            md_cand,
        )
        self.assertIn("func 3/4 (candidate, 1 skipped)", sum_cand)
        self.assertIn(
            "- **valgrind_fuzz**: `PASS` (new-seeds-only; 2 target(s), 7 seed(s), 14.5s)",
            md_cand,
        )
        self.assertIn("valgrind 2 targets (7 new seeds)", sum_cand)

        # 2. functional_all candidate scope with skipped == 0
        cand_no_skip = {
            "job_id": "cand2",
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 30.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 10.0},
            "suites": {
                "functional_all": {
                    "ran": True,
                    "ok": True,
                    "scope": "candidate",
                    "total": 2,
                    "passed": 2,
                    "skipped": 0,
                    "failed": 0,
                    "elapsed_s": 12.0,
                    "timed_out": False,
                },
            },
        }
        md_c2, sum_c2 = format_dynamic_verification(cand_no_skip, max_bytes=16_000)
        self.assertIn("(candidate; 2/2 passed, 0 skipped, 0 failed, 12.0s)", md_c2)
        self.assertIn("func 2/2 (candidate)", sum_c2)

        # 3. functional_all SKIPPED + valgrind_fuzz SKIPPED
        skipped_job = {
            "job_id": "skip1",
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 40.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 15.0},
            "suites": {
                "functional_all": {
                    "ran": False,
                    "ok": True,
                    "scope": "candidate",
                    "skip_reason": "0 candidate/changed functional scripts; full sweep delegated to CI",
                },
                "valgrind_fuzz": {
                    "ran": False,
                    "ok": True,
                    "new_seeds_only": True,
                    "skip_reason": "0 new seeds discovered in fuzz_smoke; static qa-assets covered by CI MSan, fuzz",
                },
            },
        }
        md_skip, sum_skip = format_dynamic_verification(skipped_job, max_bytes=16_000)
        self.assertIn(
            "- **functional_all**: `SKIPPED` (0 candidate/changed functional scripts; full sweep delegated to CI)",
            md_skip,
        )
        self.assertIn("func 0 candidate scripts (skipped)", sum_skip)
        self.assertIn(
            "- **valgrind_fuzz**: `SKIPPED` (0 new seeds discovered in fuzz_smoke; static qa-assets covered by CI MSan, fuzz)",
            md_skip,
        )
        self.assertIn("valgrind 0 new seeds (skipped)", sum_skip)

        # 4. Full/legacy functional_all and valgrind_fuzz preserve existing format
        legacy_job = {
            "job_id": "leg1",
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 90.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 20.0},
            "suites": {
                "functional_all": {
                    "ran": True,
                    "ok": True,
                    "scope": "full",
                    "total": 506,
                    "passed": 505,
                    "skipped": 1,
                    "failed": 0,
                    "elapsed_s": 50.0,
                    "timed_out": False,
                },
                "valgrind_fuzz": {
                    "ran": True,
                    "ok": True,
                    "new_seeds_only": False,
                    "elapsed_s": 20.0,
                    "results": [{"target": "tx_pool", "ok": True, "seeds_checked": 64, "elapsed_s": 20.0}],
                },
            },
        }
        md_leg, sum_leg = format_dynamic_verification(legacy_job, max_bytes=16_000)
        self.assertIn("- **functional_all**: `PASS` (505/506 passed, 1 skipped, 0 failed, 50.0s)", md_leg)
        self.assertIn("func 505/506 (1 skipped)", sum_leg)
        self.assertIn("- **valgrind_fuzz**: `PASS` (1 target(s), 20.0s)", md_leg)
        self.assertIn("valgrind 1 target", sum_leg)
        self.assertNotIn("1 targets", sum_leg)
        self.assertNotIn("new-seeds-only", md_leg)
        self.assertNotIn("new seeds", sum_leg)

    def test_flake_stress_summary_pluralizes_script_count(self) -> None:
        one_job = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 50.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 10.0},
            "suites": {
                "flake_stress": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "runs_per_file": 10,
                    "elapsed_s": 40.0,
                    "results": [{"test": "p2p_orphan_handling.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0}],
                }
            },
        }
        _, sum_one = format_dynamic_verification(one_job, max_bytes=16_000)
        self.assertIn("flake 10x (1 script)", sum_one)
        self.assertNotIn("1 scripts", sum_one)

        two_job = {
            **one_job,
            "suites": {
                "flake_stress": {
                    **one_job["suites"]["flake_stress"],
                    "results": [
                        {"test": "a.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0},
                        {"test": "b.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0},
                    ],
                }
            },
        }
        _, sum_two = format_dynamic_verification(two_job, max_bytes=16_000)
        self.assertIn("flake 10x (2 scripts)", sum_two)

        unit_fuzz_one = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 40.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 5.0},
            "suites": {
                "unit_stress": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "runs_per_suite": 5,
                    "elapsed_s": 10.0,
                    "results": [{"suite": "miniminer_tests", "runs": 5, "passed": 5, "failed": 0}],
                },
                "fuzz_smoke": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "seconds_per_target": 60,
                    "elapsed_s": 15.0,
                    "results": [{"target": "tx_pool", "ok": True, "runs": 100, "elapsed_s": 15.0}],
                },
                "valgrind_fuzz": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "new_seeds_only": True,
                    "elapsed_s": 10.0,
                    "results": [{"target": "tx_pool", "ok": True, "seeds_checked": 1, "elapsed_s": 10.0}],
                },
            },
        }
        _, sum_uf_one = format_dynamic_verification(unit_fuzz_one, max_bytes=16_000)
        self.assertIn("unit 5x (1 suite)", sum_uf_one)
        self.assertNotIn("1 suites", sum_uf_one)
        self.assertIn("fuzz 1 target", sum_uf_one)
        self.assertNotIn("1 targets", sum_uf_one)
        self.assertIn("valgrind 1 target (1 new seed)", sum_uf_one)
        self.assertNotIn("1 new seeds", sum_uf_one)

    def test_repro_verify_supported_and_run_repro_verification_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "repro-secret-token-4242"
            tok_path.write_text(json.dumps({"apiKey": secret}), encoding="utf-8")
            cfg = AuditWorkerConfig(
                url="http://127.0.0.1:8787",
                token_file=tok_path,
                dynamic_enabled=True,
                dynamic_poll_interval_s=0.01,
            )

            # 1. repro_verify_supported() across unknown / legacy / top-level / nested health payloads
            c_unknown = AuditWorkerClient(cfg)
            self.assertIsNone(c_unknown.repro_verify_supported())

            with mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={"status": "ok", "ready": True, "rag": {"state": "ready", "records": 5}},
            ):
                c_unknown.check_health()
            self.assertIsNone(c_unknown.repro_verify_supported())

            with mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "status": "ok",
                    "ready": True,
                    "repro_verify_enabled": True,
                    "capabilities": ["analyze_patch", "verify_repro"],
                    "rag": {"state": "ready", "records": 5},
                },
            ):
                c_unknown.check_health()
            self.assertIs(c_unknown.repro_verify_supported(), True)

            with mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "status": "ok",
                    "ready": True,
                    "dynamic": {"enabled": True, "repro_verify_enabled": False},
                    "rag": {"state": "ready", "records": 5},
                },
            ):
                c_unknown.check_health()
            self.assertIs(c_unknown.repro_verify_supported(), False)

            # 2. Disabled URL and exhausted budget
            dis_res = AuditWorkerClient(AuditWorkerConfig(url="")).run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="boost_unit",
                test_code="BOOST_CHECK(false);",
            )
            self.assertFalse(dis_res.ok)
            self.assertFalse(dis_res.ran)
            self.assertEqual(dis_res.outcome, "INCONCLUSIVE")

            budget_res = c_unknown.run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="boost_unit",
                test_code="BOOST_CHECK(false);",
                budget_s=0.0,
            )
            self.assertFalse(budget_res.ok)
            self.assertEqual(budget_res.outcome, "INCONCLUSIVE")

            # 3. HTTP 400 validation error -> retryable COMPILE_ERROR with redaction
            err_400 = RuntimeError(f'HTTP 400: {{"error": "invalid target_file {secret}"}}')
            with mock.patch("bitcoin_review_bot.audit_worker.post_json", side_effect=err_400):
                res_400 = c_unknown.run_repro_verification(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    mode="boost_unit",
                    target_file="CMakeLists.txt",
                    test_case_name="audit_repro_bad",
                    test_code="BOOST_CHECK(false);",
                )
            self.assertTrue(res_400.ok)
            self.assertFalse(res_400.ran)
            self.assertEqual(res_400.outcome, "COMPILE_ERROR")
            self.assertFalse(res_400.head_compile_ok)
            self.assertEqual(res_400.error, "")
            self.assertNotIn(secret, res_400.head_error_tail)
            self.assertIn("[REDACTED]", res_400.head_error_tail)

            # 4. HTTP 404 / 503 -> INCONCLUSIVE (ok=False, ran=False) with redaction
            for code in (404, 503):
                with mock.patch(
                    "bitcoin_review_bot.audit_worker.post_json",
                    side_effect=RuntimeError(f"HTTP {code}: unavailable {secret}"),
                ):
                    res_unavail = c_unknown.run_repro_verification(
                        "https://github.com/bitcoin/bitcoin.git",
                        "1" * 40,
                        "2" * 40,
                        mode="boost_unit",
                        test_code="BOOST_CHECK(false);",
                    )
                self.assertFalse(res_unavail.ok)
                self.assertFalse(res_unavail.ran)
                self.assertEqual(res_unavail.outcome, "INCONCLUSIVE")
                self.assertNotIn(secret, res_unavail.error)
                self.assertIn("[REDACTED]", res_unavail.error)

            # 5. Completed 202 + poll -> REPRODUCED_REGRESSION with pr_number, head/base & secret redaction
            with (
                mock.patch(
                    "bitcoin_review_bot.audit_worker.post_json",
                    return_value={"job_id": "rep-1", "status": "queued", "job_type": "verify_repro"},
                ) as p_mock,
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    side_effect=[
                        {"job_id": "rep-1", "status": "running"},
                        {
                            "job_id": "rep-1",
                            "job_type": "verify_repro",
                            "status": "completed",
                            "elapsed_s": 18.4,
                            "repro_result": {
                                "mode": "boost_unit",
                                "target_file": "src/test/foo_tests.cpp",
                                "test_case_name": "audit_repro_overflow",
                                "outcome": "REPRODUCED_REGRESSION",
                                "repro_command": "bin/test_bitcoin --run_test=foo_tests/audit_repro_overflow",
                                "crash_signature": f"AddressSanitizer: heap-buffer-overflow {secret}",
                                "deterministic_security_sensitive": True,
                                "deterministic_security_reason": f"ASan crash in high-risk subsystem {secret}",
                                "elapsed_s": 18.4,
                                "head_result": {
                                    "ran": True,
                                    "compile_ok": True,
                                    "passed": False,
                                    "timed_out": False,
                                    "output_tail": f"head crash {secret}",
                                    "error_tail": "",
                                },
                                "base_result": {
                                    "ran": True,
                                    "compile_ok": True,
                                    "passed": True,
                                    "timed_out": False,
                                    "output_tail": "All tests passed",
                                    "error_tail": "",
                                },
                            },
                        },
                    ],
                ),
            ):
                res_ok = c_unknown.run_repro_verification(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    pr_number=321,
                    patch_text="diff --git a/src/a.cpp b/src/a.cpp\n",
                    mode="boost_unit",
                    target_file="src/test/foo_tests.cpp",
                    test_case_name="audit_repro_overflow",
                    includes=["#include <test/util/setup_common.h>"],
                    test_code="BOOST_CHECK(false);",
                    changed_files=["src/txgraph.cpp"],
                    timeout_s=120.0,
                    budget_s=300.0,
                )
            sent = p_mock.call_args.args[2]
            self.assertEqual(sent["pr_number"], 321)
            self.assertEqual(sent["changed_files"], ["src/txgraph.cpp"])
            self.assertEqual(sent["timeout_s"], 120.0)
            self.assertTrue(res_ok.ok)
            self.assertTrue(res_ok.ran)
            self.assertEqual(res_ok.outcome, "REPRODUCED_REGRESSION")
            self.assertTrue(res_ok.deterministic_security_sensitive)
            self.assertTrue(res_ok.head_compile_ok)
            self.assertFalse(res_ok.head_passed)
            self.assertTrue(res_ok.base_ran)
            self.assertTrue(res_ok.base_passed)
            self.assertAlmostEqual(res_ok.elapsed_s, 18.4)
            self.assertNotIn(secret, res_ok.crash_signature)
            self.assertNotIn(secret, res_ok.deterministic_security_reason)
            self.assertNotIn(secret, res_ok.head_output_tail)
            self.assertIn("[REDACTED]", res_ok.head_output_tail)

            # 6. Top-level job timed_out / failed -> ok=False, ran=True, TIMEOUT / INCONCLUSIVE
            for top_status, expected_outcome in (("timed_out", "TIMEOUT"), ("failed", "INCONCLUSIVE")):
                with (
                    mock.patch(
                        "bitcoin_review_bot.audit_worker.post_json",
                        return_value={"job_id": "rep-fail", "status": "queued"},
                    ),
                    mock.patch(
                        "bitcoin_review_bot.audit_worker.get_json",
                        return_value={
                            "job_id": "rep-fail",
                            "status": top_status,
                            "elapsed_s": 5.0,
                            "error": f"worker {top_status} {secret}",
                        },
                    ),
                ):
                    res_top = c_unknown.run_repro_verification(
                        "https://github.com/bitcoin/bitcoin.git",
                        "1" * 40,
                        "2" * 40,
                        pr_number=0,
                        mode="functional_py",
                        test_code="assert False",
                    )
                self.assertFalse(res_top.ok)
                self.assertTrue(res_top.ran)
                self.assertEqual(res_top.outcome, expected_outcome)
                self.assertNotIn(secret, res_top.error)
                self.assertIn("[REDACTED]", res_top.error)

    def test_format_mutation_testing_stage2_split_and_legacy_fallback(self) -> None:
        legacy = {
            "ran": True,
            "total_mutants": 5,
            "killed": 4,
            "survived": 1,
            "timeout": 0,
            "unviable": 0,
            "mutation_score": 0.8,
        }
        legacy_md = format_mutation_testing(legacy)
        self.assertIn("killed=4;", legacy_md)
        self.assertNotIn("unit +", legacy_md)
        self.assertNotIn("Functional-Only Kills", legacy_md)

        two_stage = {
            "ran": True,
            "total_mutants": 16,
            "killed": 14,
            "killed_by_unit": 11,
            "killed_by_functional": 3,
            "survived": 2,
            "timeout": 0,
            "unviable": 0,
            "mutation_score": 0.875,
            "coverage_guided": True,
            "survivors": [
                {"id": 99, "file_path": "src/txmempool.cpp", "operator": "Op", "diff": "-a\n+b"}
            ],
            "functional_only_kills": [
                {
                    "id": i,
                    "file_path": "src/validation.cpp",
                    "operator": "LogicalOrToAnd",
                    "diff": f"-if (x || y)\n+if (x && y) // item {i}",
                    "killed_by_scripts": ["feature_block.py", "mempool_limit.py"],
                }
                for i in range(1, 13)
            ],
        }
        mut_md = format_mutation_testing(two_stage, max_bytes=12_000)
        self.assertIn("killed=14 (11 unit + 3 func)", mut_md)
        self.assertIn("### Surviving Mutants", mut_md)
        self.assertIn("### Functional-Only Kills (escaped unit suites, killed by functional tests)", mut_md)
        self.assertIn("Killed by functional tests: `feature_block.py`, `mempool_limit.py`", mut_md)
        # Capped at 10 entries
        self.assertIn("**Mutant #10**", mut_md)
        self.assertNotIn("**Mutant #11**", mut_md)

        capped_mut = format_mutation_testing(two_stage, max_bytes=220)
        self.assertLessEqual(len(capped_mut.encode("utf-8")), 220)

        # Stage-2 untested / deadline metadata and per-survivor status annotations
        self.assertNotIn("stage2_tested=", legacy_md)
        self.assertNotIn("stage2_untested=", legacy_md)
        self.assertNotIn("stage2_deadline_hit=", legacy_md)

        partial_stage2 = {
            "ran": True,
            "total_mutants": 12,
            "killed": 7,
            "killed_by_unit": 5,
            "killed_by_functional": 2,
            "survived": 5,
            "timeout": 0,
            "unviable": 0,
            "mutation_score": 0.583,
            "coverage_guided": True,
            "stage2_tested": 4,
            "stage2_untested": 3,
            "stage2_timed_out": True,
            "survivors": [
                {
                    "id": 10,
                    "file_path": "src/wallet/sqlite.cpp",
                    "operator": "ReturnVal",
                    "diff": "-return true;\n+return false;",
                    "stage2_status": "survived",
                },
                {
                    "id": 11,
                    "file_path": "src/wallet/sqlite.cpp",
                    "operator": "CondNeg",
                    "diff": "-if (ok)\n+if (!ok)",
                    "stage2_status": "untested",
                },
            ],
        }
        partial_md = format_mutation_testing(partial_stage2, max_bytes=12_000)
        self.assertIn("stage2_tested=4", partial_md)
        self.assertIn("stage2_untested=3", partial_md)
        self.assertIn("stage2_deadline_hit=true", partial_md)
        self.assertIn("**Mutant #10** in `src/wallet/sqlite.cpp` (operator: `ReturnVal`) *(confirmed: survived unit + Stage-2 functional)*", partial_md)
        self.assertIn("**Mutant #11** in `src/wallet/sqlite.cpp` (operator: `CondNeg`) *(Stage-2 functional test not completed: cap/deadline/skip)*", partial_md)

        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            tok_path.write_text(json.dumps({"apiKey": "tok"}), encoding="utf-8")
            client = AuditWorkerClient(
                AuditWorkerConfig(
                    url="http://127.0.0.1:8787",
                    token_file=tok_path,
                    dynamic_enabled=True,
                    dynamic_timeout_s=60.0,
                    dynamic_poll_interval_s=0.01,
                )
            )
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j_s2", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j_s2",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 50.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {"mutation_test": partial_stage2},
                    },
                ),
            ):
                s2_res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertEqual(s2_res.survivors_count, 5)
            self.assertEqual(s2_res.mutation_stage2_untested, 3)
            self.assertTrue(s2_res.mutation_stage2_timed_out)
            self.assertIn("stage2_deadline_hit=true", s2_res.mutation_markdown)

    def test_format_static_analysis_in_tree_callers(self) -> None:
        static_with_callers = {
            "analysis_complete": True,
            "has_prod_cpp_changes": True,
            "changed_prod_functions_count": 3,
            "in_tree_callers": [
                {
                    "symbol": "NewHelper",
                    "qualified_name": "NewHelper",
                    "total_hits": 0,
                    "prod_hits": 0,
                    "test_hits": 0,
                    "high_fanout": False,
                    "sites": [],
                    "subsystem_counts": {},
                },
                {
                    "symbol": "CheckBlock",
                    "qualified_name": "Chainstate::CheckBlock",
                    "total_hits": 2,
                    "prod_hits": 1,
                    "test_hits": 1,
                    "high_fanout": False,
                    "sites": [
                        {
                            "file": "src/node/miner.cpp",
                            "line": 210,
                            "is_test": False,
                            "text": "if (!CheckBlock(block)) return false;",
                        },
                        {
                            "file": "src/test/validation_tests.cpp",
                            "line": 88,
                            "is_test": True,
                            "text": "BOOST_CHECK(CheckBlock(b));",
                        },
                    ],
                    "subsystem_counts": {},
                },
                {
                    "symbol": "GetMainSignals",
                    "qualified_name": "GetMainSignals",
                    "total_hits": 42,
                    "prod_hits": 30,
                    "test_hits": 12,
                    "high_fanout": True,
                    "sites": [],
                    "subsystem_counts": {"src/node/": 18, "src/wallet/": 12, "src/test/": 12},
                },
            ],
        }
        md = format_static_analysis(static_with_callers, max_bytes=8_000)
        self.assertIn(
            "### In-Tree Callers (lexical, non-exhaustive — verify templates/macros/overloads via grep_code)",
            md,
        )
        self.assertIn("`NewHelper`: (0 lexical hits in src/)", md)
        self.assertIn("`Chainstate::CheckBlock`: 2 hits (1 prod, 1 test)", md)
        self.assertIn("[prod] `src/node/miner.cpp:210`: `if (!CheckBlock(block)) return false;`", md)
        self.assertIn("[test] `src/test/validation_tests.cpp:88`: `BOOST_CHECK(CheckBlock(b));`", md)
        self.assertIn("`GetMainSignals`: HIGH FANOUT (42 hits: 30 prod, 12 test)", md)
        self.assertIn("`src/node/`: 18", md)

        capped = format_static_analysis(static_with_callers, max_bytes=180)
        self.assertLessEqual(len(capped.encode("utf-8")), 180)

    def test_format_dynamic_verification_fuzz_cov_summary_and_reachable_telemetry(self) -> None:
        job = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 55.0,
            "build": {"ran": True, "ok": True, "elapsed_s": 10.0},
            "suites": {
                "fuzz_smoke": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "seconds_per_target": 30,
                    "elapsed_s": 25.0,
                    "results": [{"target": "tx_pool", "ok": True, "runs": 1000, "elapsed_s": 25.0}],
                },
                "fuzz_coverage": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 20.0,
                    "changed_lines_total": 22,
                    "changed_lines_covered": 18,
                    "coverage_pct": 81.8,
                    "targets_checked": ["tx_pool", "script_ops"],
                    "targets_reaching_changed_files": ["tx_pool"],
                    "targets_filtered_out": ["script_ops"],
                    "prefilter_complete": False,
                },
            },
        }
        _md, one_line = format_dynamic_verification(job, max_bytes=16_000)
        self.assertIn("fuzz 1 target", one_line)
        self.assertNotIn("fuzz 1 targets", one_line)
        self.assertIn("cov 18/22 (82%)", one_line)

        cov_md_incomplete = format_fuzz_coverage(job, max_bytes=8_000)
        self.assertIn("reachable=1/2", cov_md_incomplete)
        self.assertNotIn("Reachability pre-filter:", cov_md_incomplete)

        job_complete = {
            "suites": {
                "fuzz_coverage": {
                    **job["suites"]["fuzz_coverage"],
                    "prefilter_complete": True,
                }
            }
        }
        cov_md_complete = format_fuzz_coverage(job_complete, max_bytes=8_000)
        self.assertIn("reachable=1/2", cov_md_complete)
        self.assertIn("Reachability pre-filter: 1/2 candidate target(s) reached changed files", cov_md_complete)

    def test_run_repro_verification_forwards_fuzz_input_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            secret = "fuzz-repro-secret-9001"
            tok_path.write_text(secret, encoding="utf-8")
            cfg = AuditWorkerConfig(
                url="http://127.0.0.1:8787",
                token_file=tok_path,
                dynamic_enabled=True,
                dynamic_poll_interval_s=0.01,
            )
            client = AuditWorkerClient(cfg)

            with (
                mock.patch(
                    "bitcoin_review_bot.audit_worker.post_json",
                    return_value={"job_id": "rep-fuzz-1", "status": "queued"},
                ) as p_mock,
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "rep-fuzz-1",
                        "status": "completed",
                        "elapsed_s": 3.2,
                        "repro_result": {
                            "mode": "fuzz_input",
                            "target_file": "",
                            "test_case_name": "tx_pool",
                            "fuzz_target": "tx_pool",
                            "outcome": "REPRODUCED_REGRESSION",
                            "repro_command": "FUZZ=tx_pool build_fuzz/bin/fuzz -runs=1 repro_input.bin",
                            "head_result": {"ran": True, "compile_ok": True, "passed": False},
                            "base_result": {"ran": True, "compile_ok": True, "passed": True},
                        },
                    },
                ),
            ):
                res = client.run_repro_verification(
                    "https://github.com/bitcoin/bitcoin.git",
                    "1" * 40,
                    "2" * 40,
                    mode="fuzz_input",
                    fuzz_target="tx_pool",
                    input_b64="QUJD",
                    input_builder="",
                )

            sent = p_mock.call_args.args[2]
            self.assertEqual(sent["mode"], "fuzz_input")
            self.assertEqual(sent["test_code"], "")
            self.assertEqual(sent["fuzz_target"], "tx_pool")
            self.assertEqual(sent["input_b64"], "QUJD")
            self.assertEqual(sent["input_builder"], "")
            self.assertTrue(res.ok)
            self.assertEqual(res.mode, "fuzz_input")
            self.assertEqual(res.fuzz_target, "tx_pool")
            self.assertEqual(res.outcome, "REPRODUCED_REGRESSION")

    def test_is_transient_poll_error_status_boundaries(self) -> None:
        from bitcoin_review_bot.audit_worker import _is_transient_poll_error

        # Transient HTTP 429 & 5xx
        for transient in (
            "HTTP 429: too many requests",
            "HTTP 500: internal server error",
            "HTTP 502: bad gateway",
            "HTTP 503: service unavailable",
            "HTTP 599: custom server error",
            "URLError: connection reset by peer",
            "timed out",
        ):
            self.assertTrue(_is_transient_poll_error(transient), msg=transient)

        # Non-transient 4xx and out-of-range status codes
        for permanent in (
            "HTTP 400: bad request",
            "HTTP 401: unauthorized",
            "HTTP 403: forbidden",
            "HTTP 404: not found",
            "HTTP 499: client closed",
            "HTTP 600: out of 5xx range",
        ):
            self.assertFalse(_is_transient_poll_error(permanent), msg=permanent)

    def test_format_dynamic_verification_renders_iwyu_fast_path_cleanly(self) -> None:
        job = {
            "status": "completed",
            "all_passed": True,
            "iwyu_fast_path": True,
            "elapsed_s": 120.5,
            "build": {"ran": True, "ok": True, "targets": ["all"], "elapsed_s": 40.0},
            "suites": {
                "ctest_all": {"ran": True, "ok": True, "timed_out": False, "total": 163, "passed": 163, "failed": 0, "elapsed_s": 60.0},
                "fuzz_smoke": {"ran": False, "ok": True, "elapsed_s": 0.0, "results": []},
            },
        }
        md, one_line = format_dynamic_verification(job)
        self.assertIn("pure IWYU/comment-only C++ diff", md)
        self.assertIn("ctest 163/163", one_line)
        self.assertNotIn("0 reachable", one_line)

        comment_job = {
            "status": "completed",
            "all_passed": True,
            "iwyu_fast_path": False,
            "comment_only_fast_path": True,
            "elapsed_s": 18.2,
            "build": {"ran": True, "ok": True, "targets": ["all"], "elapsed_s": 14.0},
            "suites": {
                "clang_tidy": {"ran": True, "ok": True, "timed_out": False, "files_checked": 1, "warning_count": 0, "elapsed_s": 4.0},
                "ctest_all": {"ran": False, "ok": True, "timed_out": False, "total": 0, "passed": 0, "failed": 0, "elapsed_s": 0.0},
            },
        }
        md_c, _ = format_dynamic_verification(comment_job)
        self.assertIn("pure comment-only C++ diff", md_c)
        self.assertIn("build + clang-tidy only", md_c)

    def test_dynamic_poll_exponential_backoff_recovers_after_many_503s_and_fails_fast_on_404(self) -> None:
        from bitcoin_review_bot.audit_worker import _MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS

        cfg = AuditWorkerConfig(
            url="http://127.0.0.1:8787",
            token_env="AUDIT_WORKER_TOKEN",
            dynamic_enabled=True,
            dynamic_poll_interval_s=5.0,
            dynamic_timeout_s=600.0,
        )
        client = AuditWorkerClient(cfg)

        # 1. Recovers after 6 consecutive HTTP 503 overload responses with exponential backoff (5, 10, 20, 30, 30, 30)
        sleeps: list[float] = []
        poll_seq: list[Any] = [
            *[RuntimeError('HTTP 503: {"error": "Worker overloaded; retry shortly."}') for _ in range(6)],
            {"job_id": "job_503_ok", "status": "completed", "all_passed": True, "build": {"ok": True}},
        ]
        with (
            mock.patch.dict(os.environ, {"AUDIT_WORKER_TOKEN": "tok_503_test"}, clear=False),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "job_503_ok", "status": "running"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=poll_seq),
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep", side_effect=sleeps.append),
        ):
            res = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
        self.assertTrue(res.ok)
        self.assertTrue(res.ran)
        self.assertTrue(res.all_passed)
        self.assertEqual(sleeps, [5.0, 10.0, 20.0, 30.0, 30.0, 30.0])

        # 2. Non-transient HTTP 404 (e.g. worker restarted) fails immediately on attempt 1
        with (
            mock.patch.dict(os.environ, {"AUDIT_WORKER_TOKEN": "tok_503_test"}, clear=False),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "job_404", "status": "running"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=RuntimeError("HTTP 404: Dynamic job not found")) as m_get,
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep") as m_sleep,
        ):
            res_404 = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
        self.assertFalse(res_404.ok)
        self.assertFalse(res_404.ran)
        self.assertEqual(m_get.call_count, 1)
        self.assertEqual(m_sleep.call_count, 0)

        # 3. Repeated per-request TimeoutError before active_deadline returns unavailable (ok=False, ran=False), not fake job timeout
        with (
            mock.patch.dict(os.environ, {"AUDIT_WORKER_TOKEN": "tok_503_test"}, clear=False),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "job_to", "status": "running"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=TimeoutError("read timed out")) as m_get_to,
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep"),
        ):
            res_to = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
        self.assertFalse(res_to.ok)
        self.assertFalse(res_to.ran)
        self.assertFalse(res_to.timed_out)
        self.assertEqual(m_get_to.call_count, _MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS)
        self.assertIn("consecutive request timeout", res_to.error)

        # 4. run_repro_verification also backs off and recovers after >3 transient 503 poll errors
        repro_sleeps: list[float] = []
        repro_seq: list[Any] = [
            *[RuntimeError('HTTP 503: {"error": "Worker overloaded; retry shortly."}') for _ in range(5)],
            {
                "job_id": "repro_503_ok",
                "status": "completed",
                "repro_result": {
                    "ok": True,
                    "ran": True,
                    "outcome": "REPRODUCED_REGRESSION",
                    "mode": "unit_cpp",
                    "target_file": "src/test/foo_tests.cpp",
                    "test_case_name": "foo_repro",
                },
            },
        ]
        with (
            mock.patch.dict(os.environ, {"AUDIT_WORKER_TOKEN": "tok_503_test"}, clear=False),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "repro_503_ok", "status": "running"}),
            mock.patch("bitcoin_review_bot.audit_worker.get_json", side_effect=repro_seq),
            mock.patch("bitcoin_review_bot.audit_worker.time.sleep", side_effect=repro_sleeps.append),
        ):
            rres = client.run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="unit_cpp",
                target_file="src/test/foo_tests.cpp",
                test_case_name="foo_repro",
                test_code="BOOST_AUTO_TEST_CASE(foo_repro) {}",
                timeout_s=180.0,
            )
        self.assertTrue(rres.ok)
        self.assertEqual(rres.outcome, "REPRODUCED_REGRESSION")
        self.assertEqual(repro_sleeps, [5.0, 10.0, 20.0, 30.0, 30.0])

    def test_format_dynamic_verification_standalone_replay_tail_timeout_oom_and_mixed_crash(self) -> None:
        # 1. Standalone replay timeout renders TIMED_OUT + nondeterminism_timed_out=true + tail (NOT FAIL)
        job_nd_to = {
            "job_id": "nd-to",
            "status": "timed_out",
            "all_passed": False,
            "elapsed_s": 1200.0,
            "failure_summary": "fuzz_smoke timed out",
            "build": {"ran": True, "ok": True, "elapsed_s": 30.0},
            "suites": {
                "fuzz_smoke": {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "oom_guarded": False,
                    "seconds_per_target": 180,
                    "elapsed_s": 1170.0,
                    "nondeterminism_ok": True,
                    "nondeterminism_timed_out": True,
                    "nondeterminism_tail": "[utxo_snapshot] standalone primary fuzz replay timed out (23 seed(s))",
                    "results": [
                        {
                            "target": "utxo_snapshot",
                            "ok": True,
                            "timed_out": False,
                            "oom_guarded": False,
                            "seeded_corpus": True,
                            "runs": 1715,
                            "elapsed_s": 420.0,
                        }
                    ],
                }
            },
        }
        md_to, sum_to = format_dynamic_verification(job_nd_to, max_bytes=20_000)
        self.assertIn("- **fuzz_smoke**: `TIMED_OUT`", md_to)
        self.assertIn("nondeterminism_ok=true, nondeterminism_timed_out=true", md_to)
        self.assertIn("standalone primary fuzz replay tail", md_to)
        self.assertIn("[utxo_snapshot] standalone primary fuzz replay timed out (23 seed(s))", md_to)
        self.assertIn("fuzz 1 target (TIMEOUT)", sum_to)

        # 2. Persistent OOM-GUARD on fuzz_smoke (including empty-results wait_for_host_memory abort) & valgrind_fuzz
        job_oom = {
            "job_id": "fz-oom",
            "status": "failed",
            "all_passed": False,
            "elapsed_s": 300.0,
            "failure_summary": "fuzz_smoke aborted by [OOM-GUARD]; valgrind_fuzz aborted by [OOM-GUARD]",
            "build": {"ran": True, "ok": True, "elapsed_s": 30.0},
            "suites": {
                "fuzz_smoke": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "oom_guarded": True,
                    "seconds_per_target": 180,
                    "elapsed_s": 0.0,
                    "failure_tail": "[OOM-GUARD] Host free RAM below reserve before fuzz_smoke",
                    "results": [],
                },
                "valgrind_fuzz": {
                    "ran": True,
                    "ok": False,
                    "timed_out": False,
                    "oom_guarded": True,
                    "elapsed_s": 25.0,
                    "results": [
                        {
                            "target": "tx_pool",
                            "ok": False,
                            "timed_out": False,
                            "oom_guarded": True,
                            "seeds_checked": 0,
                            "elapsed_s": 25.0,
                            "failure_tail": "[OOM-GUARD] valgrind build killed",
                        }
                    ],
                },
            },
        }
        md_oom, sum_oom = format_dynamic_verification(job_oom, max_bytes=20_000)
        self.assertIn("- **fuzz_smoke**: `OOM-GUARD`", md_oom)
        self.assertIn("Host free RAM below reserve before fuzz_smoke", md_oom)
        self.assertIn("- **valgrind_fuzz**: `OOM-GUARD`", md_oom)
        self.assertIn("  - `tx_pool`: `OOM-GUARD`", md_oom)
        self.assertIn("(OOM-GUARD)", sum_oom)

        # 3. Real crash + standalone timeout/OOM MUST still render FAIL (never mask crash behind TIMED_OUT/OOM-GUARD)
        job_mixed = {
            "job_id": "fz-mixed",
            "status": "timed_out",
            "all_passed": False,
            "elapsed_s": 400.0,
            "failure_summary": "fuzz_smoke failed; fuzz_smoke timed out",
            "build": {"ran": True, "ok": True, "elapsed_s": 30.0},
            "suites": {
                "fuzz_smoke": {
                    "ran": True,
                    "ok": False,
                    "timed_out": True,
                    "oom_guarded": True,
                    "seconds_per_target": 180,
                    "elapsed_s": 360.0,
                    "nondeterminism_ok": False,
                    "nondeterminism_timed_out": True,
                    "nondeterminism_tail": "[tx_pool] standalone primary fuzz replay exited -6: CheckGlobals",
                    "results": [
                        {
                            "target": "tx_pool",
                            "ok": True,
                            "timed_out": False,
                            "oom_guarded": False,
                            "seeded_corpus": True,
                            "runs": 500,
                            "elapsed_s": 100.0,
                        }
                    ],
                }
            },
        }
        md_mix, _ = format_dynamic_verification(job_mixed, max_bytes=20_000)
        self.assertIn("- **fuzz_smoke**: `FAIL`", md_mix)
        self.assertIn("nondeterminism_ok=false, nondeterminism_timed_out=true", md_mix)
        self.assertIn("standalone primary fuzz replay exited -6: CheckGlobals", md_mix)

    def test_differential_repro_capability_forwarding_and_fast_path_flags(self) -> None:
        cfg = AuditWorkerConfig(
            url="http://127.0.0.1:8787",
            dynamic_enabled=True,
            dynamic_poll_interval_s=0.01,
        )

        # 1. Modern worker advertises differential_repro_supported=True
        client_new = AuditWorkerClient(cfg)
        self.assertIsNone(client_new.differential_repro_supported())
        with mock.patch(
            "bitcoin_review_bot.audit_worker.get_json",
            return_value={
                "status": "ok",
                "ready": True,
                "differential_repro_supported": True,
                "capabilities": ["analyze_patch", "differential_repro"],
                "rag": {"state": "ready", "records": 5},
                "dynamic": {"enabled": True, "repro_verify_enabled": True, "differential_repro_supported": True},
            },
        ):
            pf = client_new.check_health()
        self.assertTrue(pf.ok)
        self.assertIs(client_new.differential_repro_supported(), True)

        with (
            mock.patch(
                "bitcoin_review_bot.audit_worker.post_json",
                return_value={"job_id": "repro_diff_1", "status": "queued"},
            ) as p_new,
            mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "job_id": "repro_diff_1",
                    "status": "completed",
                    "repro_result": {
                        "outcome": "DIFFERENTIAL_EQUIVALENT",
                        "mode": "boost_unit",
                        "target_file": "src/test/util_tests.cpp",
                        "test_case_name": "audit_repro_eq",
                        "differential": True,
                        "seed_harvested": True,
                        "head_result": {"compile_ok": True, "passed": True},
                        "base_result": {"ran": True, "compile_ok": True, "passed": True},
                        "elapsed_s": 2.5,
                    },
                },
            ),
        ):
            res_new = client_new.run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="boost_unit",
                target_file="src/test/util_tests.cpp",
                test_case_name="audit_repro_eq",
                test_code='std::cout << "DIFF_OUT:x=1\\n";',
                differential=True,
                harvest_fuzz_seed=True,
            )
        sent_body = p_new.call_args.args[2]
        self.assertTrue(sent_body.get("differential"))
        self.assertTrue(sent_body.get("harvest_fuzz_seed"))
        self.assertTrue(res_new.differential)
        self.assertTrue(res_new.seed_harvested)
        self.assertEqual(res_new.outcome, "DIFFERENTIAL_EQUIVALENT")

        # 2. Legacy worker lacking differential_repro_supported omits those keys cleanly
        client_old = AuditWorkerClient(cfg)
        with mock.patch(
            "bitcoin_review_bot.audit_worker.get_json",
            return_value={
                "status": "ok",
                "ready": True,
                "rag": {"state": "ready", "records": 5},
                "dynamic": {"enabled": True, "repro_verify_enabled": True},
            },
        ):
            client_old.check_health()
        self.assertIs(client_old.differential_repro_supported(), False)

        with (
            mock.patch(
                "bitcoin_review_bot.audit_worker.post_json",
                return_value={"job_id": "repro_old_1", "status": "queued"},
            ) as p_old,
            mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "job_id": "repro_old_1",
                    "status": "completed",
                    "repro_result": {
                        "outcome": "NOT_REPRODUCED",
                        "mode": "boost_unit",
                        "head_result": {"compile_ok": True, "passed": True},
                    },
                },
            ),
        ):
            client_old.run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="boost_unit",
                target_file="src/test/util_tests.cpp",
                test_case_name="audit_repro_old",
                test_code="BOOST_CHECK(true);",
                differential=True,
                harvest_fuzz_seed=True,
            )
        old_sent = p_old.call_args.args[2]
        self.assertNotIn("differential", old_sent)
        self.assertNotIn("harvest_fuzz_seed", old_sent)

        # 3. DynamicVerificationResult parses iwyu_fast_path and comment_only_fast_path
        with (
            mock.patch(
                "bitcoin_review_bot.audit_worker.post_json",
                return_value={"job_id": "dyn_iwyu", "status": "queued"},
            ),
            mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={
                    "job_id": "dyn_iwyu",
                    "status": "completed",
                    "all_passed": True,
                    "iwyu_fast_path": True,
                    "comment_only_fast_path": False,
                    "build": {"ran": True, "ok": True},
                    "suites": {},
                },
            ),
        ):
            dyn_res = client_new.run_dynamic_job(
                "https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40
            )
        self.assertTrue(dyn_res.iwyu_fast_path)
        self.assertFalse(dyn_res.comment_only_fast_path)

    def test_run_repro_verification_allows_270s_and_clamps_at_300s(self) -> None:
        from bitcoin_review_bot.audit_worker import MAX_REPRO_SINGLE_RUN_TIMEOUT_S

        self.assertEqual(MAX_REPRO_SINGLE_RUN_TIMEOUT_S, 300.0)
        cfg = AuditWorkerConfig(url="http://127.0.0.1:8787", dynamic_poll_interval_s=0.01)
        client = AuditWorkerClient(cfg)

        sent_timeouts: list[float] = []

        def fake_post(url: str, headers: dict[str, str], payload: dict[str, object], **kwargs: object) -> dict[str, object]:
            raw_to = payload["timeout_s"]
            assert isinstance(raw_to, (int, float))
            sent_timeouts.append(float(raw_to))
            return {"job_id": f"repro_to_{len(sent_timeouts)}", "status": "queued"}

        with (
            mock.patch.object(client, "differential_repro_supported", return_value=True),
            mock.patch("bitcoin_review_bot.audit_worker.post_json", side_effect=fake_post),
            mock.patch(
                "bitcoin_review_bot.audit_worker.get_json",
                return_value={"job_id": "repro_to_1", "status": "completed", "outcome": "NOT_REPRODUCED"},
            ),
        ):
            client.run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="boost_unit",
                target_file="src/test/util_tests.cpp",
                test_case_name="audit_repro_270",
                test_code="BOOST_CHECK(true);",
                timeout_s=270.0,
            )
            client.run_repro_verification(
                "https://github.com/bitcoin/bitcoin.git",
                "1" * 40,
                "2" * 40,
                mode="boost_unit",
                target_file="src/test/util_tests.cpp",
                test_case_name="audit_repro_500",
                test_code="BOOST_CHECK(true);",
                timeout_s=500.0,
            )
        self.assertEqual(sent_timeouts, [270.0, 300.0])

    def test_format_static_analysis_guards_and_blast_radius_before_changed_functions_and_cap(self) -> None:
        # 1. Default max_static_bytes is 28_000 and empty guards emit 0 extra bytes
        self.assertEqual(AuditWorkerConfig().max_static_bytes, 28_000)
        base_payload = {
            "analysis_complete": True,
            "has_prod_cpp_changes": True,
            "changed_prod_functions_count": 1,
            "affected_classes": ["CChainState"],
            "changed_functions": [
                {
                    "file": "src/validation.cpp",
                    "name": "ConnectBlock",
                    "start_line": 10,
                    "end_line": 50,
                    "changed_lines": [12],
                    "snippet": "int x = 1;\n" * 300,
                }
            ],
        }
        empty_md = format_static_analysis(base_payload)
        self.assertNotIn("### Uncompiled #ifdef Guards", empty_md)
        self.assertNotIn("### Build-Flag Blast Radius", empty_md)
        self.assertEqual(
            empty_md,
            format_static_analysis({**base_payload, "uncompiled_guards": [], "cmake_blast_radius": {}}),
        )

        # 2. Mode A + Mode B render BEFORE ### Changed Functions, survive large Changed Functions,
        #    use CommonMark-safe backtick fencing, and stay capped <= 3 KiB
        rich_payload = {
            **base_payload,
            "uncompiled_guards": [
                {
                    "file": "src/test/fuzz/fuzz.cpp",
                    "start_line": 43,
                    "end_line": 45,
                    "condition": "#ifdef __AFL_FUZZ_INIT\n`injected`",
                    "relation": "diff_inside",
                    "changed_lines": [44],
                }
            ],
            "cmake_blast_radius": {
                "cmake_files": ["CMakeLists.txt"],
                "added_flags": ["-Wextra-semi"],
                "config_triggers": ["CMAKE_COMPILE_WARNING_AS_ERROR"],
                "cmakedefine_changes": ["ENABLE_TRACING"],
                "uncompiled_guard_categories": [
                    {"category": "fuzz_alt", "file_count": 2, "sample_files": ["src/test/fuzz/fuzz.cpp"]}
                ],
                "heuristic_leads": [
                    {
                        "flag": "-Wextra-semi",
                        "file": "src/test/fuzz/fuzz.cpp",
                        "line": 44,
                        "guard": "#ifdef __AFL_FUZZ_INIT",
                        "snippet": "__AFL_FUZZ_INIT();",
                    }
                ],
            },
        }
        md = format_static_analysis(rich_payload, max_bytes=28_000)
        idx_guards = md.index("### Uncompiled #ifdef Guards")
        idx_blast = md.index("### Build-Flag Blast Radius")
        idx_fns = md.index("### Changed Functions")
        self.assertLess(idx_guards, idx_blast)
        self.assertLess(idx_blast, idx_fns)
        self.assertIn("`` #ifdef __AFL_FUZZ_INIT `injected` ``", md)
        self.assertIn("__AFL_FUZZ_INIT();", md)
        guard_slice = md[idx_guards:idx_fns]
        self.assertLessEqual(len(guard_slice.encode("utf-8")), 3100)

        # 3. Tight cap (max_bytes=180) still strictly honored
        tight = format_static_analysis(rich_payload, max_bytes=180)
        self.assertLessEqual(len(tight.encode("utf-8")), 180)

    def test_format_dynamic_verification_renders_alt_macro_probes_and_multi_build_warnings(self) -> None:
        payload = {
            "status": "completed",
            "all_passed": True,
            "elapsed_s": 50.0,
            "build": {
                "ran": True,
                "ok": True,
                "targets": ["all"],
                "elapsed_s": 20.0,
                "diff_warnings": ["src/a.cpp:10:5: warning: primary warn [-Wunused]"],
                "alt_macro_probes": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "oom_guarded": False,
                    "elapsed_s": 12.4,
                    "probed_count": 2,
                    "profiles_run": ["afl_persistent", "no_zmq"],
                    "skipped_profiles": {"no_wallet": "covered by nowallet_compile"},
                    "base_diff_ran": True,
                    "base_diff_skipped_reason": "",
                    "new_diagnostics": [
                        {
                            "profile": "afl_persistent",
                            "tu": "src/test/fuzz/fuzz.cpp",
                            "file": "src/test/fuzz/fuzz.cpp",
                            "line": 44,
                            "severity": "warning",
                            "flag": "-Wc++98-compat-extra-semi",
                            "text": "src/test/fuzz/fuzz.cpp:44: warning: extra ';' [-Wc++98-compat-extra-semi]",
                            "unattributed": False,
                        }
                    ],
                    "preexisting_count": 1,
                },
            },
            "fuzz_build": {
                "ran": True,
                "ok": True,
                "elapsed_s": 10.0,
                "diff_warnings": ["src/test/fuzz/fuzz.cpp:12:3: warning: fuzz warn [-Wunused]"],
            },
            "suites": {
                "nowallet_compile": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 8.0,
                    "diff_warnings": ["src/qt/bitcoingui.cpp:30:1: warning: nw warn [-Wunused]"],
                },
                "gcc_compile": {
                    "ran": True,
                    "ok": True,
                    "timed_out": False,
                    "elapsed_s": 12.0,
                    "diff_warnings": [
                        "src/net.cpp:50:9: warning: duplicated branch [-Wduplicated-branches]",
                        "src/net.cpp:60:9: warning: logical op [-Wlogical-op]",
                    ],
                },
            },
        }
        md, summary = format_dynamic_verification(payload, max_bytes=20_000)
        self.assertIn("**Alternate-macro probes** (advisory): `PASS`", md)
        self.assertIn("Pre-existing in BASE: 1", md)
        self.assertIn("Skipped profiles: `no_wallet` (covered by nowallet_compile)", md)
        self.assertIn("Alternate-macro new diagnostics (1):", md)
        self.assertIn("[afl_persistent] `src/test/fuzz/fuzz.cpp`:", md)
        self.assertIn("Diff compiler warnings (1):", md)
        self.assertIn("Diff compiler warnings (2):", md)
        self.assertIn("build 1 warn", summary)
        self.assertIn("alt-macro 1 new", summary)
        self.assertIn("fuzz-build 1 warn", summary)
        self.assertIn("gcc ok (2 warn)", summary)

        # Large Mode A guards must NOT starve Mode B Build-Flag Blast Radius under 3 KiB cap
        many_guards = [
            {
                "file": f"src/very/long/path/module_{i:02d}/component_impl.cpp",
                "start_line": 100 + i,
                "end_line": 200 + i,
                "condition": "#if defined(WIN32) || defined(_MSC_VER) || defined(__MINGW32__) " + "X" * 40,
                "relation": "diff_inside",
                "changed_lines": [101, 102, 103, 104],
            }
            for i in range(15)
        ]
        mixed_md = format_static_analysis(
            {
                "analysis_complete": True,
                "has_prod_cpp_changes": True,
                "uncompiled_guards": many_guards,
                "cmake_blast_radius": {
                    "cmake_files": ["CMakeLists.txt"],
                    "added_flags": ["-Wextra-semi"],
                    "heuristic_leads": [
                        {
                            "flag": "-Wextra-semi",
                            "file": "src/test/fuzz/fuzz.cpp",
                            "line": 44,
                            "guard": "#ifdef __AFL_FUZZ_INIT",
                            "snippet": "__AFL_FUZZ_INIT();",
                        }
                    ],
                },
                "changed_functions": [],
            },
            max_bytes=28_000,
        )
        self.assertIn("### Uncompiled #ifdef Guards", mixed_md)
        self.assertIn("### Build-Flag Blast Radius", mixed_md)
        self.assertIn("__AFL_FUZZ_INIT();", mixed_md)

        # Dynamic renderer sanitizes newlines in skip reasons and shows ERROR when alt_macro_probes.ok is False
        err_md, _ = format_dynamic_verification(
            {
                "status": "completed",
                "all_passed": True,
                "build": {
                    "ran": True,
                    "ok": True,
                    "alt_macro_probes": {
                        "ran": True,
                        "ok": False,
                        "timed_out": False,
                        "oom_guarded": False,
                        "probed_count": 0,
                        "profiles_run": [],
                        "base_diff_skipped_reason": "git failed\n- injected bullet",
                        "skipped_profiles": {"usdt_tracing": "err line\n- injected skip"},
                        "new_diagnostics": [],
                    },
                },
            }
        )
        self.assertIn("**Alternate-macro probes** (advisory): `ERROR`", err_md)
        self.assertNotIn("\n- injected", err_md)

    def test_worker_build_parsing_deduped_connect_logging_and_legacy_compat(self) -> None:
        import io
        from bitcoin_review_bot.audit_worker import (
            _LAST_LOGGED_WORKER_BUILD,
            _format_worker_build_from_health,
        )

        # Formatter edge cases
        self.assertEqual(_format_worker_build_from_health({}), "")
        self.assertEqual(_format_worker_build_from_health({"version": "0.3.0"}), "0.3.0")
        self.assertEqual(
            _format_worker_build_from_health(
                {
                    "version": "0.3.0",
                    "build": {
                        "git_sha": "23763b9",
                        "src_sha": "9f8e7d6c5b4a",
                        "built_at": "2026-12-29T01:30:00Z",
                    },
                }
            ),
            "0.3.0 (git=23763b9, src=9f8e7d6c5b4a, built=2026-12-29T01:30:00Z)",
        )
        self.assertEqual(
            _format_worker_build_from_health(
                {
                    "build": {
                        "git_sha": "",
                        "src_sha": "9f8e7d6c5b4a",
                        "built_at": "2026-12-29T01:30:00Z",
                    }
                }
            ),
            "src=9f8e7d6c5b4a, built=2026-12-29T01:30:00Z",
        )
        # Control characters stripped and lengths bounded
        sanitized = _format_worker_build_from_health(
            {
                "version": "0.3.0\r\ninjected",
                "build": {"git_sha": "abc\tdef" + ("0" * 60), "src_sha": "1234567890ab"},
            }
        )
        self.assertNotIn("\n", sanitized)
        self.assertNotIn("\r", sanitized)
        self.assertLess(len(sanitized), 160)

        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "tok.txt"
            tok_path.write_text("worker-secret-build-test", encoding="utf-8")
            cfg = AuditWorkerConfig(url="http://127.0.0.1:18787/", token_file=tok_path)
            client = AuditWorkerClient(cfg)

            build1 = {
                "status": "ok",
                "ready": True,
                "version": "0.3.0",
                "build": {
                    "git_sha": "23763b9",
                    "src_sha": "111111111111",
                    "built_at": "2026-12-29T01:00:00Z",
                },
                "rag": {"state": "ready", "records": 100, "embedder": "bge"},
                "dynamic": {"enabled": True, "state": "idle"},
                "suites_available": ["static", "rag"],
            }
            build2 = {
                **build1,
                "build": {
                    "git_sha": "9999999",
                    "src_sha": "222222222222",
                    "built_at": "2026-12-29T02:00:00Z",
                },
            }

            with mock.patch.dict(_LAST_LOGGED_WORKER_BUILD, {}, clear=True):
                # 1. Initial connect logs once and includes build in summary & worker_build_label()
                out1 = io.StringIO()
                with (
                    mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=build1),
                    mock.patch("sys.stdout", out1),
                ):
                    res1 = client.check_health()
                self.assertTrue(res1.ok)
                expected1 = "0.3.0 (git=23763b9, src=111111111111, built=2026-12-29T01:00:00Z)"
                self.assertEqual(client.worker_build_label(), expected1)
                self.assertIn(f"connected: bitcoin-audit-worker {expected1}", out1.getvalue())
                self.assertIn(f"ready ({expected1}; 100 bugs, bge; dynamic=idle; suites=static,rag)", res1.summary)

                # 2. Repeat check with identical build (even via a fresh client with normalized URL) stays silent
                client_same_url = AuditWorkerClient(
                    AuditWorkerConfig(url="HTTP://127.0.0.1:18787", token_file=tok_path)
                )
                self.assertEqual(client_same_url.worker_build_label(), expected1)
                out2 = io.StringIO()
                with (
                    mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=build1),
                    mock.patch("sys.stdout", out2),
                ):
                    res2 = client_same_url.check_health()
                self.assertTrue(res2.ok)
                self.assertEqual(out2.getvalue(), "")

                # 3. Worker rebuild onto a new build logs again with the new build identity
                out3 = io.StringIO()
                with (
                    mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=build2),
                    mock.patch("sys.stdout", out3),
                ):
                    res3 = client.check_health()
                self.assertTrue(res3.ok)
                expected2 = "0.3.0 (git=9999999, src=222222222222, built=2026-12-29T02:00:00Z)"
                self.assertEqual(client.worker_build_label(), expected2)
                self.assertIn(f"connected: bitcoin-audit-worker {expected2}", out3.getvalue())

                # 4. Legacy / downgraded worker without version/build clears stale build metadata
                legacy_payload = {
                    "status": "ok",
                    "ready": True,
                    "rag": {"state": "ready", "records": 100, "embedder": "bge"},
                }
                out4 = io.StringIO()
                with (
                    mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=legacy_payload),
                    mock.patch("sys.stdout", out4),
                ):
                    res4 = client.check_health()
                self.assertTrue(res4.ok)
                self.assertEqual(client.worker_build_label(), "")
                self.assertEqual(
                    AuditWorkerClient(
                        AuditWorkerConfig(url="HTTP://127.0.0.1:18787", token_file=tok_path)
                    ).worker_build_label(),
                    "",
                )
                self.assertEqual(out4.getvalue(), "")
                self.assertEqual(res4.summary, "ready (100 bugs, bge)")

                # 5. Subsequent upgrade back to build2 logs connected again
                out5 = io.StringIO()
                with (
                    mock.patch("bitcoin_review_bot.audit_worker.get_json", return_value=build2),
                    mock.patch("sys.stdout", out5),
                ):
                    res5 = client.check_health()
                self.assertTrue(res5.ok)
                self.assertEqual(client.worker_build_label(), expected2)
                self.assertIn(f"connected: bitcoin-audit-worker {expected2}", out5.getvalue())

                # 6. Disabled client returns empty worker_build_label
                self.assertEqual(AuditWorkerClient(AuditWorkerConfig(url="")).worker_build_label(), "")

    def test_format_mutation_testing_and_dynamic_result_for_aborted_partial_run(self) -> None:
        # 1. Aborted OOM-GUARD partial mutation run surfaces untested + oom_guarded + Error
        aborted_mut = {
            "ran": True,
            "ok": False,
            "timed_out": False,
            "oom_guarded": True,
            "elapsed_s": 42.5,
            "total_mutants": 1,
            "killed": 1,
            "killed_by_unit": 0,
            "killed_by_functional": 1,
            "survived": 0,
            "timeout": 0,
            "unviable": 0,
            "untested": 6,
            "mutation_score": 1.0,
            "coverage_guided": False,
            "survivors": [],
            "error": "bcore-mutation analyze exited -9 (run_id=1): [OOM-GUARD] host_avail=1479MB dropped below reserve=2048MB",
        }
        md = format_mutation_testing(aborted_mut, max_bytes=12_000)
        self.assertIn("untested=6", md)
        self.assertIn("oom_guarded=true", md)
        self.assertIn("Error: bcore-mutation analyze exited -9", md)
        self.assertIn("[OOM-GUARD]", md)

        # Clean legacy payload omitting ok/timed_out/oom_guarded/untested omits new summary tokens
        legacy_mut = {
            "ran": True,
            "total_mutants": 7,
            "killed": 7,
            "survived": 0,
            "mutation_score": 1.0,
        }
        legacy_md = format_mutation_testing(legacy_mut, max_bytes=12_000)
        self.assertNotIn("untested=", legacy_md)
        self.assertNotIn("oom_guarded=", legacy_md)

        # 2. AuditWorkerClient.run_dynamic_job populates mutation_untested & mutation_aborted
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "creds.json"
            tok_path.write_text(json.dumps({"apiKey": "tok"}), encoding="utf-8")
            client = AuditWorkerClient(
                AuditWorkerConfig(
                    url="http://127.0.0.1:8787",
                    token_file=tok_path,
                    dynamic_enabled=True,
                    dynamic_timeout_s=60.0,
                    dynamic_poll_interval_s=0.01,
                )
            )

            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j_ab", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j_ab",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 50.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {"mutation_test": aborted_mut},
                    },
                ),
            ):
                res_ab = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertTrue(res_ab.all_passed)
            self.assertEqual(res_ab.survivors_count, 0)
            self.assertEqual(res_ab.mutation_untested, 6)
            self.assertTrue(res_ab.mutation_aborted)
            self.assertIn("untested=6", res_ab.mutation_markdown)
            self.assertIn("oom_guarded=true", res_ab.mutation_markdown)

            # Timed out mutation_test with 0 untested still sets mutation_aborted=True
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j_to", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j_to",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 50.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {
                            "mutation_test": {
                                "ran": True,
                                "ok": False,
                                "timed_out": True,
                                "untested": 0,
                                "total_mutants": 0,
                                "killed": 0,
                                "survived": 0,
                            }
                        },
                    },
                ),
            ):
                res_to = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertEqual(res_to.mutation_untested, 0)
            self.assertTrue(res_to.mutation_aborted)

            # Clean legacy mutation_test truly omitting ok/timed_out/oom_guarded/untested sets 0 / False
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j_ok", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j_ok",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 50.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {"mutation_test": legacy_mut},
                    },
                ),
            ):
                res_ok = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertEqual(res_ok.mutation_untested, 0)
            self.assertFalse(res_ok.mutation_aborted)

            # When mutation_test did not run (ran=False), mutation_untested=0 and mutation_aborted=False
            with (
                mock.patch("bitcoin_review_bot.audit_worker.post_json", return_value={"job_id": "j_nr", "status": "queued"}),
                mock.patch(
                    "bitcoin_review_bot.audit_worker.get_json",
                    return_value={
                        "job_id": "j_nr",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 10.0,
                        "build": {"ran": True, "ok": True},
                        "suites": {"mutation_test": {"ran": False}},
                    },
                ),
            ):
                res_nr = client.run_dynamic_job("https://github.com/bitcoin/bitcoin.git", "1" * 40, "2" * 40)
            self.assertEqual(res_nr.mutation_untested, 0)
            self.assertFalse(res_nr.mutation_aborted)

    def test_has_real_fuzz_or_valgrind_failure_legacy_tail_regex(self) -> None:
        from bitcoin_review_bot.audit_worker import _has_real_fuzz_or_valgrind_failure

        legacy_timed_out_suite = {"timed_out": True}

        # Real crash signatures in legacy timed-out items (without per-item timed_out key) -> True
        crash_tails = (
            "NOTE: Combine libFuzzer with AddressSanitizer or similar.\nSUMMARY: libFuzzer: deadly signal\n",
            "==123== ERROR: libFuzzer: out-of-memory (used: 2049Mb; limit: 2048Mb)",
            "==1==ERROR: LeakSanitizer: detected memory leaks",
            "==1==AddressSanitizer CHECK failed: /src/asan.cpp:12",
            "==1==ERROR: HWAddressSanitizer: tag-mismatch",
            (
                "/data/worktrees/dynamic/src/test/fuzz/txdownloadman.cpp:455 "
                "void txdownloadman_impl_fuzz_target(FuzzBufferType): `have_tx` check failed."
            ),
            "progress\r`have_tx` check failed.",
            "/data/worktrees/dynamic/src/net_processing.cpp:3465 void Foo(): unreachable.",
        )
        for tail in crash_tails:
            with self.subTest(crash_tail=tail):
                self.assertTrue(
                    _has_real_fuzz_or_valgrind_failure(
                        legacy_timed_out_suite,
                        [{"ok": False, "failure_tail": tail}],
                    )
                )

        # Advisory-only prose, libFuzzer timeouts, and non-crash lines -> False
        benign_tails = (
            "NOTE: libFuzzer has rudimentary signal handlers.\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.",
            "==12345==LeakSanitizer has encountered a fatal error.",
            "==123== ERROR: libFuzzer: timeout after 60 seconds",
            "==123== ERROR: libFuzzer:   TIMEOUT after 60 seconds",
            "==123== ERROR: libFuzzer: ",
            "SUMMARY: libFuzzer: timeout",
            "SUMMARY: libFuzzer:   timeout",
            "SUMMARY: libFuzzer: ",
            "the `foo` check failed earlier",
            "src/net_processing.cpp:42 fn(): `   ` check failed.",
            "src/net_processing.cpp:42     : unreachable.",
            "Compiling src/net_processing.cpp:3465\nwarning: something: unreachable.",
        )
        for tail in benign_tails:
            with self.subTest(benign_tail=tail):
                self.assertFalse(
                    _has_real_fuzz_or_valgrind_failure(
                        legacy_timed_out_suite,
                        [{"ok": False, "failure_tail": tail}],
                    )
                )


if __name__ == "__main__":
    unittest.main()
