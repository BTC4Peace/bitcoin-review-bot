"""Cross-package loopback contract tests between AuditWorkerClient and AuditWorkerServer."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src"
try:
    import bitcoin_review_bot  # noqa: F401
except ImportError:
    if str(_SRC_DIR) not in sys.path:
        sys.path.insert(0, str(_SRC_DIR))

from bitcoin_audit_worker import __version__
from bitcoin_audit_worker.dynamic_runner import (
    DYNAMIC_SUITES,
    DynamicJobManager,
    DynamicRunner,
)
from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import (
    WorkerConfig,
    build_server,
    serve_until_stopped,
)
from bitcoin_review_bot.audit_worker import AuditWorkerClient
from bitcoin_review_bot.config import AuditWorkerConfig
from bitcoin_review_bot.git_ops import format_audit_user_content
from bitcoin_review_bot.models import DiffPayload

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
except ImportError:
    _TESTS_DIR = Path(__file__).resolve().parent
    if str(_TESTS_DIR) not in sys.path:
        sys.path.insert(0, str(_TESTS_DIR))
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl


def _http_get_json(port: int, path: str, token: str) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


class TestDynamicContractLoopback(unittest.TestCase):
    def _start_worker(
        self,
        root: Path,
        *,
        secret_token: str = "contract-secret-token-987654",
    ):
        upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
        bugs_path = root / "bugs.jsonl"
        _write_bugs_jsonl(bugs_path)

        token_file = root / "credentials.json"
        token_file.write_text(json.dumps({"apiKey": secret_token}), encoding="utf-8")

        cfg = WorkerConfig(
            host="127.0.0.1",
            port=0,
            auth_mode="bearer",
            token_file=token_file,
            clone_dir=root / "clone",
            rag_index_dir=root / "rag_index",
            bugs_jsonl_path=bugs_path,
            embedder_name="hashing",
            allow_local_repos=True,
            dynamic_enabled=True,
            worktree_dir=root / "wt",
            build_dir=root / "build",
            fuzz_build_dir=root / "build-fuzz",
            ccache_dir=root / "ccache",
            fuzz_corpora_dir=root / "fuzz_corpora",
            tmp_dir=root / "tmp",
            unit_runs=2,
            flake_runs=2,
            fuzz_jobs=1,
            fuzz_seconds=5,
            dynamic_timeout_s=60.0,
        )
        fake_mod = _make_fake_mutant_rag()
        rag = RagEngine(
            cfg.rag_index_dir,
            bugs_jsonl_path=bugs_path,
            embedder_name="hashing",
            use_hashing_embedder=True,
            mutant_rag_mod=fake_mod,
        )
        rag.start(async_=False)

        gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
        dyn_cfg = cfg.to_dynamic_config()
        runner = DynamicRunner(dyn_cfg, gm)
        dm = DynamicJobManager(dyn_cfg, gm, runner=runner)

        server = build_server(
            cfg,
            git_manager=gm,
            rag_engine=rag,
            dynamic_manager=dm,
            start_rag=False,
            start_dynamic_warmup=False,
        )
        port = server.server_address[1]
        stop = threading.Event()
        thread = threading.Thread(
            target=serve_until_stopped,
            args=(server,),
            kwargs={"stop_event": stop, "install_signals": False},
            daemon=True,
        )
        thread.start()
        return {
            "upstream": upstream,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "pr_sha": pr_sha,
            "token_file": token_file,
            "secret": secret_token,
            "cfg": cfg,
            "dm": dm,
            "port": port,
            "stop": stop,
            "thread": thread,
        }

    def _stop_worker(self, ctx: dict) -> None:
        ctx["stop"].set()
        ctx["thread"].join(timeout=5.0)
        ctx["dm"].shutdown()

    def _make_client(
        self,
        port: int,
        token_file: Path,
        *,
        dynamic_timeout_s: float = 30.0,
        poll_interval_s: float = 0.02,
    ) -> AuditWorkerClient:
        return AuditWorkerClient(
            AuditWorkerConfig(
                url=f"http://127.0.0.1:{port}",
                token_file=token_file,
                health_timeout_s=5.0,
                timeout_s=10.0,
                dynamic_enabled=True,
                dynamic_timeout_s=dynamic_timeout_s,
                dynamic_poll_interval_s=poll_interval_s,
                max_dynamic_bytes=16_000,
            )
        )

    def test_health_and_dynamic_pass_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                # Pre-seed fuzz corpus so offline test never tries to clone qa-assets.
                seed_dir = ctx["cfg"].fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
                seed_dir.mkdir(parents=True, exist_ok=True)
                (seed_dir / "seed0").write_bytes(b"010203")

                client = self._make_client(ctx["port"], ctx["token_file"])

                # 1. check_health() returns ok=True and advertises all 6 dynamic suites + dynamic object.
                health_res = client.check_health()
                self.assertTrue(health_res.ok)
                self.assertIn("3 bugs, hashing", health_res.summary)
                self.assertIn("dynamic=idle", health_res.summary)
                for suite in DYNAMIC_SUITES:
                    self.assertIn(suite, health_res.summary)

                code, raw_health = _http_get_json(ctx["port"], "/v1/health", ctx["secret"])
                self.assertEqual(code, 200)
                self.assertEqual(raw_health["version"], __version__)
                self.assertEqual(raw_health["status"], "ok")
                self.assertIsInstance(raw_health["dynamic"], dict)
                self.assertTrue(raw_health["dynamic"]["enabled"])
                for suite in DYNAMIC_SUITES:
                    self.assertIn(suite, raw_health["suites_available"])

                # 2. run_dynamic_job() pass path: 202 -> poll -> completed + all_passed=True.
                def fake_pass_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    exe = Path(cmd_list[0]).name
                    if exe == "ctest":
                        return 0, "100% tests passed, 0 tests failed out of 14\n", False, 0.2
                    if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                        res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                        Path(res_arg.split("=", 1)[1]).write_text(
                            "test,status,duration(seconds)\n"
                            "mempool_limit.py,Passed,1.1\n"
                            "interface_usdt_coinselection.py,Skipped,0.1\n"
                            "ALL,Passed,1.2\n",
                            encoding="utf-8",
                        )
                        return 0, "ALL Passed\n", False, 0.2
                    if exe.startswith("fuzz"):
                        if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                            return 0, "tx_pool\n", False, 0.05
                        return 0, "Done 4200 runs in 1 second(s)\n", False, 0.2
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return 0, "[100/100] Linking CXX executable bin/bitcoind\n", False, 0.2
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_pass_subproc,
                    ):
                        dyn_res = client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["base_sha"],
                            ctx["head_sha"],
                            pr_number=101,
                            has_prod_cpp_changes=True,
                            suites=["ctest_all", "functional_all", "fuzz_smoke"],
                            changed_files=["src/validation.cpp"],
                            candidate_fuzz_targets=["tx_pool"],
                        )

                self.assertTrue(dyn_res.ok)
                self.assertTrue(dyn_res.ran)
                self.assertTrue(dyn_res.all_passed)
                self.assertTrue(dyn_res.build_ok)
                self.assertEqual(dyn_res.compile_error, "")
                self.assertEqual(dyn_res.failure_summary, "")
                self.assertIn("status=`completed`", dyn_res.markdown)
                self.assertIn("all_passed=`true`", dyn_res.markdown)
                self.assertIn("ctest 14/14", dyn_res.summary_line)
                self.assertIn("func 1/2 (1 skipped)", dyn_res.summary_line)
                self.assertIn("fuzz 1 targets", dyn_res.summary_line)

                rendered = format_audit_user_content(
                    DiffPayload(
                        base_sha=ctx["base_sha"],
                        merge_sha=ctx["head_sha"],
                        title="Test PR",
                        body="",
                        diff_stat="1 file changed",
                        diff="diff --git a/src/validation.cpp b/src/validation.cpp\n",
                        diff_mode="W",
                        changed_files=("src/validation.cpp",),
                        dynamic_verification=dyn_res.markdown,
                    )
                )
                self.assertIn("<dynamic_verification>", rendered)
                self.assertIn("</dynamic_verification>", rendered)
                self.assertIn("tx_pool", rendered)
            finally:
                self._stop_worker(ctx)

    def test_dynamic_failure_preserves_symbolized_asan_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])
                asan_tail = (
                    "==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x60400001\n"
                    "    #0 0x5555558a1234 in ConnectBlock(CValidationState&) src/validation.cpp:42:5\n"
                    "SUMMARY: AddressSanitizer: heap-use-after-free src/validation.cpp:42:5\n"
                )

                def fake_asan_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    exe = Path(cmd_list[0]).name
                    if exe == "ctest":
                        return (
                            8,
                            "50% tests passed, 1 tests failed out of 2\n"
                            "The following tests FAILED:\n"
                            "\t  2 - validation_tests (Subprocess aborted)\n"
                            + asan_tail,
                            False,
                            0.3,
                        )
                    if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                        res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                        Path(res_arg.split("=", 1)[1]).write_text(
                            "test,status,duration(seconds)\n"
                            "feature_block.py,Failed,2.5\n"
                            "ALL,Failed,2.5\n",
                            encoding="utf-8",
                        )
                        return 1, "feature_block.py failed!\n" + asan_tail, False, 0.3
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_asan_subproc,
                    ):
                        dyn_res = client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["base_sha"],
                            ctx["head_sha"],
                            has_prod_cpp_changes=True,
                            suites=["ctest_all", "functional_all"],
                            changed_files=["src/validation.cpp"],
                        )

                self.assertTrue(dyn_res.ok)
                self.assertTrue(dyn_res.ran)
                self.assertFalse(dyn_res.all_passed)
                self.assertTrue(dyn_res.build_ok)
                self.assertTrue(dyn_res.failure_summary)
                self.assertIn("AddressSanitizer: heap-use-after-free", dyn_res.markdown)
                self.assertIn("ConnectBlock", dyn_res.markdown)
                self.assertIn("FAILED", dyn_res.summary_line)
            finally:
                self._stop_worker(ctx)

    def test_dynamic_timeout_forces_all_passed_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])

                def fake_timeout_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    if Path(cmd[0]).name == "ctest":
                        return -1, "ctest hung after 600s\n", True, 600.0
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_timeout_subproc,
                    ):
                        dyn_res = client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["base_sha"],
                            ctx["head_sha"],
                            has_prod_cpp_changes=True,
                            suites=["ctest_all"],
                            changed_files=["src/validation.cpp"],
                        )

                self.assertTrue(dyn_res.ok)
                self.assertTrue(dyn_res.ran)
                self.assertFalse(dyn_res.all_passed)
                self.assertIn("status=`timed_out`", dyn_res.markdown)
                self.assertIn("TIMED OUT", dyn_res.summary_line)
                self.assertTrue(dyn_res.failure_summary)
            finally:
                self._stop_worker(ctx)

    def test_draft_compile_check_failure_and_retry_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])

                # Build two real unified diffs against head_sha: broken first, fixed second.
                upstream = ctx["upstream"]
                (upstream / "src" / "validation.cpp").write_text(
                    "int ConnectBlock() { return MISSING_SYMBOL; }\n",
                    encoding="utf-8",
                )
                broken_patch = run_git(["diff"], cwd=upstream).stdout
                (upstream / "src" / "validation.cpp").write_text(
                    "int ConnectBlock() { return 99; }\n",
                    encoding="utf-8",
                )
                fixed_patch = run_git(["diff"], cwd=upstream).stdout
                run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

                def fake_compile_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    exe = Path(cmd_list[0]).name
                    if cmd_list[:2] == ["cmake", "--build"]:
                        src_text = (Path(cwd) / "src" / "validation.cpp").read_text(encoding="utf-8")
                        if "MISSING_SYMBOL" in src_text:
                            return (
                                1,
                                "src/validation.cpp:1:29: error: use of undeclared identifier 'MISSING_SYMBOL'\n",
                                False,
                                0.3,
                            )
                        return 0, "[1/1] Building CXX object src/validation.cpp.o\n", False, 0.2
                    if exe == "ctest":
                        return 0, "100% tests passed, 0 tests failed out of 8\n", False, 0.1
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_compile_subproc,
                    ):
                        fail_res = client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["head_sha"],
                            ctx["head_sha"],
                            has_prod_cpp_changes=True,
                            suites=["draft_compile_check", "ctest_all"],
                            changed_files=["src/validation.cpp"],
                            patch_text=broken_patch,
                        )
                        retry_res = client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["head_sha"],
                            ctx["head_sha"],
                            has_prod_cpp_changes=True,
                            suites=["draft_compile_check", "ctest_all"],
                            changed_files=["src/validation.cpp"],
                            patch_text=fixed_patch,
                        )

                self.assertTrue(fail_res.ok)
                self.assertTrue(fail_res.ran)
                self.assertFalse(fail_res.build_ok)
                self.assertFalse(fail_res.all_passed)
                self.assertIn("MISSING_SYMBOL", fail_res.compile_error)

                self.assertTrue(retry_res.ok)
                self.assertTrue(retry_res.ran)
                self.assertTrue(retry_res.build_ok)
                self.assertTrue(retry_res.all_passed)
                self.assertEqual(retry_res.compile_error, "")
                self.assertIn("patch_applied=true", retry_res.markdown)
                self.assertIn("ctest 8/8", retry_res.summary_line)
            finally:
                self._stop_worker(ctx)

    def test_token_redaction_across_loopback_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = "super-secret-loopback-token-424242"
            ctx = self._start_worker(root, secret_token=secret)
            try:
                # 1. Wrong Bearer token on loopback HTTP 401 never leaks token.
                wrong_tok = root / "wrong_creds.json"
                wrong_secret = "wrong-client-token-999999"
                wrong_tok.write_text(json.dumps({"apiKey": wrong_secret}), encoding="utf-8")
                bad_client = self._make_client(ctx["port"], wrong_tok)

                bad_health = bad_client.check_health()
                self.assertFalse(bad_health.ok)
                self.assertEqual(bad_health.summary, "auth failed")
                self.assertNotIn(wrong_secret, bad_health.reason)
                self.assertNotIn(secret, bad_health.reason)

                bad_dyn = bad_client.run_dynamic_job(
                    ctx["upstream"].as_uri(),
                    ctx["base_sha"],
                    ctx["head_sha"],
                    suites=["ctest_all"],
                )
                self.assertFalse(bad_dyn.ok)
                self.assertFalse(bad_dyn.ran)
                self.assertIn("401", bad_dyn.error)
                self.assertNotIn(wrong_secret, bad_dyn.error)
                self.assertNotIn(secret, bad_dyn.error)

                # 2. If worker failure output echoes the client's Bearer token, client redacts it.
                good_client = self._make_client(ctx["port"], ctx["token_file"])

                def fake_leaking_compile(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return 1, f"fatal error: leaked {secret} in compiler log\n", False, 0.1
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_leaking_compile,
                    ):
                        leak_res = good_client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["base_sha"],
                            ctx["head_sha"],
                            has_prod_cpp_changes=True,
                            suites=["ctest_all"],
                            changed_files=["src/validation.cpp"],
                        )

                self.assertTrue(leak_res.ok)
                self.assertTrue(leak_res.ran)
                self.assertFalse(leak_res.build_ok)
                self.assertIn("[REDACTED]", leak_res.compile_error)
                for field in (
                    leak_res.compile_error,
                    leak_res.failure_summary,
                    leak_res.markdown,
                    leak_res.summary_line,
                    leak_res.error,
                ):
                    self.assertNotIn(secret, field)
            finally:
                self._stop_worker(ctx)


if __name__ == "__main__":
    unittest.main()
