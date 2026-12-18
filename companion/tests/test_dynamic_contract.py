"""Cross-package loopback contract tests between AuditWorkerClient and AuditWorkerServer."""

from __future__ import annotations

import base64
import http.client
import json
import logging
import sqlite3
import sys
import tempfile
import threading
import time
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

from bitcoin_audit_worker import __version__, fuzz_deep_runner
from bitcoin_audit_worker.dynamic_runner import (
    ADVISORY_DYNAMIC_SUITES,
    DYNAMIC_SUITES,
    DynamicJobManager,
    DynamicRunner,
)
from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer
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


def _http_post_json(
    port: int,
    path: str,
    token: str,
    payload: dict | None = None,
) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


def _init_contract_mutants_db(db_path: Path, *, run_id: int, file_path: str, count: int) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mutants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                operator TEXT NOT NULL,
                diff TEXT NOT NULL,
                command_to_test TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        for idx in range(count):
            conn.execute(
                "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    file_path,
                    "RelationalOperator",
                    f"@@ -{idx + 1} +{idx + 1} @@\n-return 1;\n+return 2;",
                    "test_bitcoin --run_test=validation_tests",
                    "pending",
                ),
            )
        conn.commit()
    finally:
        conn.close()


class TestDynamicContractLoopback(unittest.TestCase):
    def _start_worker(
        self,
        root: Path,
        *,
        secret_token: str = "contract-secret-token-987654",
        log_buffer: WorkerLogRingBuffer | None = None,
        functional_scope: str = "candidate",
        tsan_enabled: bool = False,
        compile_matrix_enabled: bool = False,
        valgrind_new_seeds_only: bool = True,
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
            functional_scope=functional_scope,
            tsan_enabled=tsan_enabled,
            compile_matrix_enabled=compile_matrix_enabled,
            valgrind_new_seeds_only=valgrind_new_seeds_only,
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
        if log_buffer is None:
            runner = DynamicRunner(dyn_cfg, gm)
            dm: DynamicJobManager | None = DynamicJobManager(dyn_cfg, gm, runner=runner)
        else:
            dm = None

        server = build_server(
            cfg,
            git_manager=gm,
            rag_engine=rag,
            dynamic_manager=dm,
            log_buffer=log_buffer,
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
            "dm": server.dynamic_manager,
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
            ctx = self._start_worker(root, functional_scope="full")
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
            ctx = self._start_worker(root, functional_scope="full")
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

    def test_health_0_3_0_fields_and_idle_fuzzer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])
                health_res = client.check_health()
                self.assertTrue(health_res.ok)

                code, raw_health = _http_get_json(ctx["port"], "/v1/health", ctx["secret"])
                self.assertEqual(code, 200)
                self.assertEqual(raw_health["version"], "0.3.0")
                self.assertEqual(
                    raw_health["suites_available"],
                    ["static", "rag", *DYNAMIC_SUITES],
                )
                self.assertEqual(len(DYNAMIC_SUITES), 15)
                self.assertIn("bench_sanity", DYNAMIC_SUITES)
                self.assertIn("lint_check", DYNAMIC_SUITES)

                dyn = raw_health["dynamic"]
                for key in (
                    "fuzz_nosan_warmed_sha",
                    "cov_warmed_sha",
                    "tsan_warmed_sha",
                    "nowallet_warmed_sha",
                    "gcc_warmed_sha",
                    "idle_fuzzer",
                ):
                    self.assertIn(key, dyn)

                idle = dyn["idle_fuzzer"]
                self.assertIsInstance(idle, dict)
                for key in (
                    "enabled",
                    "state",
                    "current_target",
                    "targets_fuzzed_count",
                    "discovered_seeds_total",
                    "crashes_found",
                    "last_crash_at",
                ):
                    self.assertIn(key, idle)
                self.assertTrue(idle["enabled"])
                self.assertIn(idle["state"], ("disabled", "idle", "running", "preempted", "error"))
            finally:
                self._stop_worker(ctx)

    def test_phase3_advisory_vs_hard_gating_suites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(
                root,
                functional_scope="full",
                tsan_enabled=True,
                compile_matrix_enabled=True,
                valgrind_new_seeds_only=False,
            )
            try:
                cfg = ctx["cfg"]
                seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
                seed_dir.mkdir(parents=True, exist_ok=True)
                (seed_dir / "seed0").write_bytes(b"010203")
                (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

                cfg.build_dir.mkdir(parents=True, exist_ok=True)
                (cfg.build_dir / "compile_commands.json").write_text(
                    json.dumps(
                        [
                            {
                                "directory": str(cfg.worktree_dir),
                                "command": "clang++ -c src/validation.cpp",
                                "file": str(cfg.worktree_dir / "src" / "validation.cpp"),
                            }
                        ]
                    ),
                    encoding="utf-8",
                )

                client = self._make_client(ctx["port"], ctx["token_file"])

                # 1. Advisory findings (surviving mutants, clang-tidy warnings, uncovered fuzz lines)
                # must NOT fail all_passed when all hard-gating suites pass.
                def fake_advisory_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    exe = Path(cmd_list[0]).name
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return 0, "[100/100] Built\n", False, 0.1
                    if exe == "ctest":
                        return 0, "100% tests passed, 0 tests failed out of 12\n", False, 0.1
                    if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                        res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                        Path(res_arg.split("=", 1)[1]).write_text(
                            "test,status,duration(seconds)\n"
                            "mempool_limit.py,Passed,1.0\n"
                            "ALL,Passed,1.0\n",
                            encoding="utf-8",
                        )
                        return 0, "ALL Passed\n", False, 0.1
                    if exe == "clang-tidy":
                        return (
                            0,
                            f"{cwd}/src/validation.cpp:1:5: warning: potential move issue [bugprone-use-after-move]\n",
                            False,
                            0.1,
                        )
                    if exe == "valgrind":
                        return 0, "", False, 0.1
                    if exe.startswith("fuzz"):
                        if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                            return 0, "tx_pool\n", False, 0.05
                        if env and env.get("LLVM_PROFILE_FILE"):
                            Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                            return 0, "", False, 0.05
                        return 0, "Done 1500 runs in 1 second(s)\n", False, 0.1
                    if cmd_list[:2] == ["llvm-profdata", "merge"]:
                        out_p = Path(cmd_list[cmd_list.index("-o") + 1])
                        out_p.write_bytes(b"profdata")
                        return 0, "", False, 0.05
                    if cmd_list[:2] == ["llvm-cov", "export"]:
                        return (
                            0,
                            json.dumps(
                                {
                                    "data": [
                                        {
                                            "files": [
                                                {
                                                    "filename": f"{cwd}/src/validation.cpp",
                                                    "segments": [
                                                        [1, 1, 0, True, True, False],
                                                    ],
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ),
                            False,
                            0.05,
                        )
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rel_file = cmd_list[cmd_list.index("--file") + 1]
                        _init_contract_mutants_db(db_path, run_id=1, file_path=rel_file, count=2)
                        return 0, "", False, 0.05
                    if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rid = int(cmd_list[cmd_list.index("--run-id") + 1])
                        conn = sqlite3.connect(str(db_path))
                        try:
                            rows = conn.execute(
                                "SELECT id FROM mutants WHERE run_id = ? ORDER BY id",
                                (rid,),
                            ).fetchall()
                            for idx, (mid,) in enumerate(rows):
                                st = "survived" if idx == 0 else "killed"
                                conn.execute("UPDATE mutants SET status = ? WHERE id = ?", (st, mid))
                            conn.commit()
                        finally:
                            conn.close()
                        return 0, "", False, 0.1
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_advisory_subproc,
                    ):
                        adv_res = client.run_dynamic_job(
                            ctx["upstream"].as_uri(),
                            ctx["base_sha"],
                            ctx["head_sha"],
                            pr_number=201,
                            has_prod_cpp_changes=True,
                            suites=list(DYNAMIC_SUITES),
                            changed_files=["src/validation.cpp"],
                            candidate_unit_tests=["validation_tests"],
                            candidate_fuzz_targets=["tx_pool"],
                        )

                self.assertTrue(adv_res.ok)
                self.assertTrue(adv_res.ran)
                self.assertTrue(adv_res.all_passed)
                self.assertTrue(adv_res.build_ok)
                self.assertEqual(adv_res.survivors_count, 1)
                self.assertEqual(adv_res.uncovered_lines_count, 1)
                self.assertIn("Surviving Mutants", adv_res.mutation_markdown)
                self.assertIn("Mutant #1", adv_res.mutation_markdown)
                self.assertIn("Uncovered Changed Lines", adv_res.coverage_markdown)
                self.assertIn("src/validation.cpp", adv_res.coverage_markdown)
                self.assertIn("clang_tidy", adv_res.markdown)
                self.assertIn("bugprone-use-after-move", adv_res.markdown)

                rendered = format_audit_user_content(
                    DiffPayload(
                        base_sha=ctx["base_sha"],
                        merge_sha=ctx["head_sha"],
                        title="Phase 3 Advisory PR",
                        body="",
                        diff_stat="1 file changed",
                        diff="diff --git a/src/validation.cpp b/src/validation.cpp\n",
                        diff_mode="W",
                        changed_files=("src/validation.cpp",),
                        dynamic_verification=adv_res.markdown,
                        mutation_testing=adv_res.mutation_markdown,
                        fuzz_coverage=adv_res.coverage_markdown,
                    )
                )
                self.assertIn("<mutation_testing>", rendered)
                self.assertIn("</mutation_testing>", rendered)
                self.assertIn("<fuzz_coverage>", rendered)
                self.assertIn("</fuzz_coverage>", rendered)

                # 2. Hard-gating suites (tsan_verify, nowallet_compile, gcc_compile, valgrind_fuzz)
                # MUST force all_passed=False over loopback.
                dyn_cfg = ctx["dm"].config
                for failing_suite in ("tsan_verify", "nowallet_compile", "gcc_compile", "valgrind_fuzz"):
                    def fake_hard_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, target_fail=failing_suite):
                        cmd_list = list(cmd)
                        exe = Path(cmd_list[0]).name
                        if target_fail == "nowallet_compile" and cmd_list[:2] == ["cmake", "--build"] and str(dyn_cfg.nowallet_build_dir) in cmd_list[2]:
                            return 1, "src/wallet_stub.cpp:12: error: missing stub\n", False, 0.1
                        if target_fail == "gcc_compile" and cmd_list[:2] == ["cmake", "--build"] and str(dyn_cfg.gcc_build_dir) in cmd_list[2]:
                            return 1, "src/validation.cpp:9: error: gcc warning as error\n", False, 0.1
                        if target_fail == "tsan_verify" and exe == "ctest" and str(dyn_cfg.tsan_build_dir) in cmd_list:
                            return 8, "50% tests passed, 1 tests failed out of 2\nThe following tests FAILED:\n\t  1 - sync_tests\nWARNING: ThreadSanitizer: data race\n", False, 0.1
                        if target_fail == "valgrind_fuzz" and exe == "valgrind":
                            return 1, "==999== Conditional jump or move depends on uninitialised value(s)\n", False, 0.1
                        if exe == "ctest":
                            return 0, "100% tests passed, 0 tests failed out of 5\n", False, 0.05
                        if exe.startswith("fuzz") and env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                            return 0, "tx_pool\n", False, 0.05
                        return 0, "", False, 0.05

                    with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                        with mock.patch(
                            "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                            side_effect=fake_hard_fail,
                        ):
                            fail_res = client.run_dynamic_job(
                                ctx["upstream"].as_uri(),
                                ctx["base_sha"],
                                ctx["head_sha"],
                                has_prod_cpp_changes=True,
                                suites=[failing_suite],
                                changed_files=["src/validation.cpp"],
                                candidate_fuzz_targets=["tx_pool"] if failing_suite == "valgrind_fuzz" else (),
                            )
                    self.assertTrue(fail_res.ok, msg=f"HTTP transport should succeed for {failing_suite}")
                    self.assertTrue(fail_res.ran, msg=f"Suite {failing_suite} should have run")
                    self.assertFalse(fail_res.all_passed, msg=f"{failing_suite} must fail all_passed")
                    self.assertIn(failing_suite, fail_res.failure_summary)
            finally:
                self._stop_worker(ctx)

    def test_backwards_compatible_suites_available_negotiation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                # Simulate a 0.2.0 worker supporting only the 6 Phase 2 dynamic suites
                # and verify cold 400 supported_suites negotiation + retry works over loopback.
                phase2_only = (
                    "ctest_all",
                    "unit_stress",
                    "functional_all",
                    "flake_stress",
                    "fuzz_smoke",
                    "draft_compile_check",
                )
                client_cold = self._make_client(ctx["port"], ctx["token_file"])

                def fake_pass(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    if Path(cmd[0]).name == "ctest":
                        return 0, "100% tests passed, 0 tests failed out of 4\n", False, 0.05
                    return 0, "", False, 0.05

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch("bitcoin_audit_worker.server.DYNAMIC_SUITES", phase2_only):
                        with mock.patch(
                            "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                            side_effect=fake_pass,
                        ):
                            res_020 = client_cold.run_dynamic_job(
                                ctx["upstream"].as_uri(),
                                ctx["base_sha"],
                                ctx["head_sha"],
                                has_prod_cpp_changes=True,
                                suites=["ctest_all", "tsan_verify", "mutation_test", "gcc_compile"],
                                changed_files=["src/validation.cpp"],
                            )
                self.assertTrue(res_020.ok)
                self.assertTrue(res_020.ran)
                self.assertTrue(res_020.all_passed)
                self.assertIn("ctest 4/4", res_020.summary_line)

                # Simulate a 0.1.0 worker advertising only ["static", "rag"] on /v1/health:
                # check_health() caches suites_available and run_dynamic_job() short-circuits cleanly
                # without hitting POST /v1/dynamic/jobs (no 400 Bad Request).
                client_010 = self._make_client(ctx["port"], ctx["token_file"])
                orig_status = ctx["dm"].status

                def fake_010_status():
                    st = orig_status()
                    st["enabled"] = False
                    return st

                with mock.patch.object(ctx["dm"], "status", side_effect=fake_010_status):
                    health_010 = client_010.check_health()
                self.assertTrue(health_010.ok)
                with mock.patch.object(
                    ctx["dm"],
                    "submit_job",
                    side_effect=AssertionError("0.1.0 client must short-circuit without POST /v1/dynamic/jobs"),
                ):
                    res_010 = client_010.run_dynamic_job(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                        has_prod_cpp_changes=True,
                        suites=list(DYNAMIC_SUITES),
                        changed_files=["src/validation.cpp"],
                    )
                self.assertTrue(res_010.ok)
                self.assertFalse(res_010.ran)
                self.assertTrue(res_010.all_passed)
                self.assertTrue(res_010.build_ok)
                self.assertIn("not supported/disabled", res_010.summary_line)
            finally:
                self._stop_worker(ctx)

    def test_fuzz_crashes_and_idle_fuzzer_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                cfg = ctx["cfg"]
                # Unauthorized requests fail closed with 401
                code_unauth, _ = _http_get_json(ctx["port"], "/v1/dynamic/fuzz/crashes", "wrong-token")
                self.assertEqual(code_unauth, 401)
                code_unauth_post, _ = _http_post_json(
                    ctx["port"],
                    "/v1/dynamic/fuzz/idle",
                    "wrong-token",
                    {"action": "status"},
                )
                self.assertEqual(code_unauth_post, 401)

                # Save a private crash artifact locally in fuzz_crashes_dir
                dyn_cfg = ctx["dm"].config
                art = root / "crash_input.bin"
                art.write_bytes(b"\xde\xad\xbe\xef")
                fuzz_deep_runner._save_private_crash(
                    fuzz_crashes_dir=dyn_cfg.fuzz_crashes_dir,
                    target="process_message",
                    commit_sha=ctx["head_sha"],
                    reproduced=True,
                    artifact_path=art,
                    repro_command="FUZZ=process_message /data/build-fuzz/bin/fuzz crash_input.bin",
                    stack_tail="==1==ERROR: AddressSanitizer: heap-buffer-overflow\n",
                )

                code_crashes, crashes_payload = _http_get_json(
                    ctx["port"],
                    "/v1/dynamic/fuzz/crashes",
                    ctx["secret"],
                )
                self.assertEqual(code_crashes, 200)
                self.assertEqual(crashes_payload["count"], 1)
                rec = crashes_payload["crashes"][0]
                self.assertEqual(rec["target"], "process_message")
                self.assertEqual(rec["commit_sha"], ctx["head_sha"])
                self.assertTrue(rec["reproduced"])
                self.assertEqual(rec["size_bytes"], 4)
                self.assertEqual(
                    base64.b64decode(rec["base64_payload"]),
                    b"\xde\xad\xbe\xef",
                )
                self.assertIn("heap-buffer-overflow", rec["stack_tail"])

                # Idle fuzzer status / stop / start / invalid action
                code_st, st_body = _http_post_json(
                    ctx["port"],
                    "/v1/dynamic/fuzz/idle",
                    ctx["secret"],
                    {"action": "status"},
                )
                self.assertEqual(code_st, 200)
                self.assertEqual(st_body["crashes_found"], 1)

                code_stop, stop_body = _http_post_json(
                    ctx["port"],
                    "/v1/dynamic/fuzz/idle",
                    ctx["secret"],
                    {"action": "stop"},
                )
                self.assertEqual(code_stop, 200)
                self.assertEqual(stop_body["state"], "idle")

                code_start, start_body = _http_post_json(
                    ctx["port"],
                    "/v1/dynamic/fuzz/idle",
                    ctx["secret"],
                    {"action": "start"},
                )
                self.assertEqual(code_start, 200)
                self.assertIn(start_body["state"], ("idle", "running"))

                code_bad, _ = _http_post_json(
                    ctx["port"],
                    "/v1/dynamic/fuzz/idle",
                    ctx["secret"],
                    {"action": "restart_bogus"},
                )
                self.assertEqual(code_bad, 400)
            finally:
                self._stop_worker(ctx)

    def test_eval_harness_endpoints_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                repo_uri = ctx["upstream"].as_uri()
                head_sha = ctx["head_sha"]

                # Validation checks (400 / 413)
                bad_cases = [
                    (
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "invalid_mode",
                            "target": "mempool_limit",
                            "payload_b64": base64.b64encode(b"print(1)").decode("ascii"),
                        },
                        400,
                    ),
                    (
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "functional_script",
                            "target": "../escape",
                            "payload_b64": base64.b64encode(b"print(1)").decode("ascii"),
                        },
                        400,
                    ),
                    (
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "functional_script",
                            "target": "mempool_limit",
                            "timeout_s": 500.0,
                            "payload_b64": base64.b64encode(b"print(1)").decode("ascii"),
                        },
                        400,
                    ),
                    (
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "functional_script",
                            "target": "mempool_limit",
                            "payload_b64": "not-valid-base64!!!",
                        },
                        400,
                    ),
                    (
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "fuzz_inputs",
                            "target": "tx_pool",
                            "payload_b64": base64.b64encode(b"A" * 262_145).decode("ascii"),
                        },
                        413,
                    ),
                ]
                for body, expected_code in bad_cases:
                    code, _ = _http_post_json(ctx["port"], "/v1/dynamic/eval-harness", ctx["secret"], body)
                    self.assertEqual(code, expected_code, msg=f"Expected {expected_code} for {body}")

                # Functional script eval-harness: 202 -> poll GET /v1/dynamic/jobs/{job_id} -> 200
                script_b64 = base64.b64encode(
                    b"import os\nassert 'BUILD_DIR' in os.environ\nprint('eval_ok')\n"
                ).decode("ascii")
                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    code_202, sub_resp = _http_post_json(
                        ctx["port"],
                        "/v1/dynamic/eval-harness",
                        ctx["secret"],
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "functional_script",
                            "target": "mempool_limit",
                            "timeout_s": 30.0,
                            "payload_b64": script_b64,
                        },
                    )
                    self.assertEqual(code_202, 202)
                    self.assertEqual(sub_resp["status"], "queued")
                    self.assertEqual(sub_resp["priority"], "low")
                    self.assertEqual(sub_resp["job_type"], "eval_harness")
                    job_id = sub_resp["job_id"]

                    final_job = None
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        code_get, job_body = _http_get_json(
                            ctx["port"],
                            f"/v1/dynamic/jobs/{job_id}",
                            ctx["secret"],
                        )
                        self.assertEqual(code_get, 200)
                        if job_body["status"] in ("completed", "failed", "timed_out"):
                            final_job = job_body
                            break
                        time.sleep(0.05)
                    self.assertIsNotNone(final_job)
                    assert final_job is not None
                    self.assertEqual(final_job["status"], "completed")
                    self.assertTrue(final_job["all_passed"])
                    self.assertEqual(final_job["priority"], "low")
                    self.assertEqual(final_job["job_type"], "eval_harness")
                    self.assertTrue(final_job["eval_result"]["ok"])
                    self.assertFalse(final_job["eval_result"]["crashed"])

                # fuzz_inputs with seeds_b64 JSON payload
                seeds_json = json.dumps(
                    {
                        "seeds_b64": [
                            base64.b64encode(b"seed-one").decode("ascii"),
                            base64.b64encode(b"seed-two").decode("ascii"),
                        ]
                    }
                ).encode("utf-8")
                with mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    return_value=(0, "Done 2 runs in 0 second(s)\n", False, 0.05),
                ):
                    code_f202, fsub = _http_post_json(
                        ctx["port"],
                        "/v1/dynamic/eval-harness",
                        ctx["secret"],
                        {
                            "repo_url": repo_uri,
                            "head_sha": head_sha,
                            "mode": "fuzz_inputs",
                            "target": "tx_pool",
                            "timeout_s": 20.0,
                            "payload_b64": base64.b64encode(seeds_json).decode("ascii"),
                        },
                    )
                    self.assertEqual(code_f202, 202)
                    fjob_id = fsub["job_id"]
                    final_fjob = None
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        _, job_body = _http_get_json(
                            ctx["port"],
                            f"/v1/dynamic/jobs/{fjob_id}",
                            ctx["secret"],
                        )
                        if job_body["status"] in ("completed", "failed", "timed_out"):
                            final_fjob = job_body
                            break
                        time.sleep(0.05)
                    self.assertIsNotNone(final_fjob)
                    assert final_fjob is not None
                    self.assertEqual(final_fjob["status"], "completed")
                    self.assertTrue(final_fjob["all_passed"])
                    self.assertEqual(final_fjob["eval_result"]["mode"], "fuzz_inputs")
                    self.assertFalse(final_fjob["eval_result"]["crashed"])
            finally:
                self._stop_worker(ctx)

    def test_clear_cache_with_active_idle_fuzzer_and_phase3_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                dm = ctx["dm"]
                cfg = ctx["cfg"]
                # Mark worker ready + warmed and simulate an active idle fuzzer
                with dm._lock:
                    dm._state = "ready"
                    dm._warmed_sha = ctx["head_sha"]
                    dm._fuzz_warmed_sha = ctx["head_sha"]
                    dm._fuzz_nosan_warmed_sha = ctx["head_sha"]
                    dm._tsan_warmed_sha = ctx["head_sha"]
                    dm._nowallet_warmed_sha = ctx["head_sha"]
                    dm._gcc_warmed_sha = ctx["head_sha"]
                with dm.idle_fuzzer._lock:
                    dm.idle_fuzzer._state = "running"
                    dm.idle_fuzzer._current_target = "tx_pool"

                marker = dm.config.tsan_build_dir / "stale.txt"
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text("stale", encoding="utf-8")

                # Must pause idle fuzzer cleanly and return 200, NOT 409 Conflict
                code, res = _http_post_json(
                    ctx["port"],
                    "/v1/dynamic/clear-cache",
                    ctx["secret"],
                    {
                        "clear_build": False,
                        "clear_fuzz_build": False,
                        "clear_ccache": False,
                        "clear_tsan_build": True,
                        "clear_nowallet_build": True,
                        "clear_gcc_build": True,
                        "clear_fuzz_nosan_build": True,
                        "clear_valgrind_build": True,
                        "clear_cov_build": True,
                        "clear_fuzz_discovered": True,
                        "clear_mutation": True,
                    },
                )
                self.assertEqual(code, 200)
                self.assertEqual(res["status"], "cleared")
                self.assertFalse(marker.exists())
                for flag in (
                    "cleared_tsan_build",
                    "cleared_nowallet_build",
                    "cleared_gcc_build",
                    "cleared_fuzz_nosan_build",
                    "cleared_valgrind_build",
                    "cleared_cov_build",
                    "cleared_fuzz_discovered",
                    "cleared_mutation",
                ):
                    self.assertTrue(res[flag], msg=f"Expected {flag}=True")

                _, health_after = _http_get_json(ctx["port"], "/v1/health", ctx["secret"])
                self.assertEqual(health_after["dynamic"]["tsan_warmed_sha"], "")
                self.assertEqual(health_after["dynamic"]["nowallet_warmed_sha"], "")
                self.assertEqual(health_after["dynamic"]["gcc_warmed_sha"], "")
                self.assertEqual(health_after["dynamic"]["fuzz_nosan_warmed_sha"], "")
                self.assertEqual(health_after["dynamic"]["warmed_sha"], ctx["head_sha"])
            finally:
                self._stop_worker(ctx)

    def test_two_tier_priority_queue_high_before_low(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = self._start_worker(root)
            try:
                dm = ctx["dm"]
                blocker_started = threading.Event()
                release_blocker = threading.Event()
                exec_order: list[str] = []

                orig_run_job = dm.runner.run_job

                def ordered_run_job(*, job_id: str, **kwargs):
                    if kwargs.get("changed_files") == ["doc/blocker.md"]:
                        blocker_started.set()
                        release_blocker.wait(timeout=10.0)
                    exec_order.append(job_id)
                    return orig_run_job(job_id=job_id, **kwargs)

                def ordered_eval_harness(*, job_id: str, **kwargs):
                    exec_order.append(job_id)
                    return {
                        "job_id": job_id,
                        "job_type": "eval_harness",
                        "priority": "low",
                        "status": "completed",
                        "all_passed": True,
                        "failure_summary": "",
                        "repo_url": kwargs["repo_url"],
                        "base_sha": kwargs["head_sha"],
                        "head_sha": kwargs["head_sha"],
                        "suites_requested": [],
                        "patch_applied": False,
                        "elapsed_s": 0.01,
                        "error": "",
                        "eval_result": {
                            "mode": kwargs["mode"],
                            "target": kwargs["target"],
                            "ok": True,
                            "crashed": False,
                            "coverage_delta": {
                                "lines_added": 0,
                                "branches_added": 0,
                                "coverage_pct_before": 0.0,
                                "coverage_pct_after": 0.0,
                            },
                            "failure_tail": "",
                            "elapsed_s": 0.01,
                        },
                    }

                with _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]):
                    with mock.patch.object(dm.runner, "run_job", side_effect=ordered_run_job):
                        with mock.patch(
                            "bitcoin_audit_worker.fuzz_deep_runner.run_eval_harness",
                            side_effect=ordered_eval_harness,
                        ):
                            # 1. Submit blocker job to occupy worker thread
                            c_blk, blk = _http_post_json(
                                ctx["port"],
                                "/v1/dynamic/jobs",
                                ctx["secret"],
                                {
                                    "repo_url": ctx["upstream"].as_uri(),
                                    "base_sha": ctx["base_sha"],
                                    "head_sha": ctx["head_sha"],
                                    "suites": ["ctest_all"],
                                    "changed_files": ["doc/blocker.md"],
                                },
                            )
                            self.assertEqual(c_blk, 202)
                            self.assertTrue(blocker_started.wait(timeout=5.0))

                            # 2. Enqueue low-priority eval-harness job FIRST, then high-priority PR job SECOND
                            c_low, low_sub = _http_post_json(
                                ctx["port"],
                                "/v1/dynamic/eval-harness",
                                ctx["secret"],
                                {
                                    "repo_url": ctx["upstream"].as_uri(),
                                    "head_sha": ctx["head_sha"],
                                    "mode": "functional_script",
                                    "target": "mempool_limit",
                                    "timeout_s": 10.0,
                                    "payload_b64": base64.b64encode(b"print(1)").decode("ascii"),
                                },
                            )
                            self.assertEqual(c_low, 202)

                            c_high, high_sub = _http_post_json(
                                ctx["port"],
                                "/v1/dynamic/jobs",
                                ctx["secret"],
                                {
                                    "repo_url": ctx["upstream"].as_uri(),
                                    "base_sha": ctx["base_sha"],
                                    "head_sha": ctx["head_sha"],
                                    "priority": "high",
                                    "suites": ["ctest_all"],
                                    "changed_files": ["doc/high.md"],
                                },
                            )
                            self.assertEqual(c_high, 202)
                            self.assertEqual(high_sub["priority"], "high")

                            # 3. Release blocker and wait for both queued jobs to complete
                            release_blocker.set()
                            deadline = time.monotonic() + 10.0
                            while time.monotonic() < deadline and len(exec_order) < 3:
                                time.sleep(0.05)

                self.assertEqual(
                    exec_order,
                    [blk["job_id"], high_sub["job_id"], low_sub["job_id"]],
                )
            finally:
                self._stop_worker(ctx)

    def test_worker_log_summary_and_telemetry_loopback_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = "loopback-log-secret-token-777888"
            log_buf = WorkerLogRingBuffer(maxlen=500, pre_job_cap=20)
            log_buf.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))

            worker_logger = logging.getLogger("bitcoin_audit_worker")
            prev_level = worker_logger.level
            worker_logger.addHandler(log_buf)
            if worker_logger.getEffectiveLevel() > logging.INFO:
                worker_logger.setLevel(logging.INFO)

            ctx = self._start_worker(root, secret_token=secret, log_buffer=log_buf)
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])

                # 1. GET /v1/health advertises worker_log_summary in capabilities.
                code, raw_health = _http_get_json(ctx["port"], "/v1/health", ctx["secret"])
                self.assertEqual(code, 200)
                self.assertIn("analyze_patch", raw_health.get("capabilities", []))
                self.assertIn("worker_log_summary", raw_health.get("capabilities", []))
                self.assertIs(ctx["dm"].runner.log_buffer, log_buf)

                health_res = client.check_health()
                self.assertTrue(health_res.ok)

                # Emit pre-job warmup (kept) and ordinary INFO (excluded).
                worker_logger.info("[warmup] Stage 1/1: primary DONE (1.5s)")
                worker_logger.info("ordinary pre-job info line that must not be included")

                fake_snap = {
                    "cpu_temp_c": 86.5,
                    "cpu_sensor": "k10temp",
                    "nvme_temp_c": 49.0,
                    "sys_max_temp_c": 86.5,
                    "sensors": {"k10temp:tctl": 86.5, "nvme:composite": 49.0},
                    "load_1m": 7.5,
                    "load_5m": 6.2,
                    "mem_total_mb": 61440.0,
                    "mem_avail_mb": 4096.0,
                }

                def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, on_line=None):
                    cmd_list = list(cmd)
                    exe = Path(cmd_list[0]).name
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return 0, "[100/100] Built\n", False, 0.1
                    if exe == "ctest":
                        if on_line is not None:
                            on_line("  1/100 Test #1: first_test ............   Passed    0.01 sec\n")
                            on_line(" 51/100 Test #51: mid_test .............   Passed    0.02 sec\n")
                            on_line("100/100 Test #100: last_test ...........   Passed    0.03 sec\n")
                        worker_logger.info("[job other999] unrelated concurrent job progress")
                        worker_logger.warning("worker note echoing token=%s", secret)
                        return 0, "100% tests passed, 0 tests failed out of 100\n", False, 0.2
                    return 0, "", False, 0.05

                with (
                    _sandbox_safe_file_transport(ctx["upstream"], ctx["pr_sha"]),
                    mock.patch(
                        "bitcoin_audit_worker.telemetry.read_system_snapshot",
                        return_value=fake_snap,
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=fake_subproc,
                    ),
                ):
                    dyn_res = client.run_dynamic_job(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                        pr_number=303,
                        has_prod_cpp_changes=True,
                        suites=["ctest_all"],
                        changed_files=["src/validation.cpp"],
                    )

                self.assertTrue(dyn_res.ok)
                self.assertTrue(dyn_res.ran)
                self.assertTrue(dyn_res.all_passed)

                last_done = ctx["dm"].status().get("last_completed_job")
                self.assertIsInstance(last_done, dict)
                job_id = str(last_done["job_id"])
                job_tag = job_id[:8]

                # 2. Verify raw GET /v1/dynamic/jobs/<id> payload contains worker_log_summary & telemetry.
                code_job, raw_job = _http_get_json(ctx["port"], f"/v1/dynamic/jobs/{job_id}", ctx["secret"])
                self.assertEqual(code_job, 200)
                self.assertIn(f"[job {job_tag}] DONE status=completed", raw_job.get("worker_log_summary", ""))
                self.assertEqual(raw_job["telemetry"]["peak_cpu_temp_c"], 86.5)
                self.assertEqual(raw_job["telemetry"]["min_mem_avail_mb"], 4096.0)

                # 3. Verify DynamicVerificationResult populated & redacted over loopback.
                self.assertIn("[warmup] Stage 1/1: primary DONE", dyn_res.worker_log_summary)
                self.assertNotIn("ordinary pre-job info line", dyn_res.worker_log_summary)
                self.assertNotIn("[job other999]", dyn_res.worker_log_summary)
                self.assertIn(f"[job {job_tag}] START", dyn_res.worker_log_summary)
                self.assertIn("[... 3 progress ticks omitted ...]", dyn_res.worker_log_summary)
                self.assertIn(f"[job {job_tag}] ctest_all -> OK", dyn_res.worker_log_summary)
                self.assertIn(f"[job {job_tag}] DONE status=completed", dyn_res.worker_log_summary)
                self.assertIn("[REDACTED]", dyn_res.worker_log_summary)
                self.assertNotIn(secret, dyn_res.worker_log_summary)

                self.assertIn("peak_cpu_temp_c=86.5C", dyn_res.telemetry_summary)
                self.assertIn("avg_cpu_temp_c=86.5C", dyn_res.telemetry_summary)
                self.assertIn("peak_nvme_temp_c=49.0C", dyn_res.telemetry_summary)
                self.assertIn("max_load_1m=7.50", dyn_res.telemetry_summary)
                self.assertIn("min_mem_avail_mb=4096.0MB", dyn_res.telemetry_summary)
                self.assertIn("samples_above_85c=", dyn_res.telemetry_summary)
                self.assertIn("hottest_phase=", dyn_res.telemetry_summary)
                self.assertNotIn(secret, dyn_res.telemetry_summary)

                # 4. Prompt isolation (R3): audit prompt formatting never receives worker_log_summary or telemetry_summary.
                rendered = format_audit_user_content(
                    DiffPayload(
                        base_sha=ctx["base_sha"],
                        merge_sha=ctx["head_sha"],
                        title="Loopback Log Contract PR",
                        body="",
                        diff_stat="1 file changed",
                        diff="diff --git a/src/validation.cpp b/src/validation.cpp\n",
                        diff_mode="W",
                        changed_files=("src/validation.cpp",),
                        dynamic_verification=dyn_res.markdown,
                    )
                )
                self.assertNotIn("[warmup] Stage 1/1", rendered)
                self.assertNotIn("peak_cpu_temp_c=86.5C", rendered)
            finally:
                self._stop_worker(ctx)
                worker_logger.removeHandler(log_buf)
                worker_logger.setLevel(prev_level)


if __name__ == "__main__":
    unittest.main()
