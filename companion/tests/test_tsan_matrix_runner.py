"""Unit tests for TSan verification, diff-scoped clang-tidy, and secondary compile matrix."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker.dynamic_runner import DynamicConfig
from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.tsan_matrix_runner import (
    MAX_TIDY_DIAGNOSTICS,
    build_gcc_cmake_configure_cmd,
    build_nowallet_cmake_configure_cmd,
    build_tsan_cmake_configure_cmd,
    build_tsan_env,
    run_clang_tidy,
    run_gcc_compile,
    run_nowallet_compile,
    run_tsan_verify,
)

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
except ImportError:
    from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport


class TestTsanAndMatrixRunner(unittest.TestCase):
    def test_tsan_env_and_cmake_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                tsan_libcxx_dir=Path("/opt/tsan-libcxx"),
            )
            env = build_tsan_env(cfg.worktree_dir, cfg)
            self.assertIn("halt_on_error=1", env["TSAN_OPTIONS"])
            self.assertIn("second_deadlock_stack=1", env["TSAN_OPTIONS"])
            self.assertIn("enable_adaptive_delay=1", env["TSAN_OPTIONS"])
            self.assertIn("test/sanitizer_suppressions/tsan", env["TSAN_OPTIONS"].replace("\\", "/"))

            tsan_cmd = build_tsan_cmake_configure_cmd(cfg.worktree_dir, cfg.tsan_build_dir, cfg)
            self.assertIn("-DSANITIZERS=thread", tsan_cmd)
            self.assertIn("-DENABLE_IPC=OFF", tsan_cmd)
            self.assertIn("-DWITH_ZMQ=OFF", tsan_cmd)
            self.assertIn("-DBUILD_GUI=OFF", tsan_cmd)
            self.assertIn(f"-DCMAKE_JOB_POOLS=compile={cfg.build_jobs};link=1", tsan_cmd)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", tsan_cmd)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", tsan_cmd)
            self.assertFalse(any("-g1" in arg or "-gline-tables-only" in arg for arg in tsan_cmd))
            cxx_flag = next(a for a in tsan_cmd if a.startswith("-DCMAKE_CXX_FLAGS="))
            self.assertIn("/opt/tsan-libcxx/include/c++/v1", cxx_flag)
            self.assertIn("/opt/tsan-libcxx/lib", cxx_flag)

            nw_cmd = build_nowallet_cmake_configure_cmd(cfg.worktree_dir, cfg.nowallet_build_dir, cfg)
            self.assertIn("-DCMAKE_COMPILE_WARNING_AS_ERROR=ON", nw_cmd)
            self.assertIn("-DENABLE_WALLET=OFF", nw_cmd)
            self.assertIn("-DENABLE_IPC=OFF", nw_cmd)
            self.assertIn("-DBUILD_GUI=OFF", nw_cmd)
            self.assertIn("-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld", nw_cmd)

            gcc_cmd = build_gcc_cmake_configure_cmd(cfg.worktree_dir, cfg.gcc_build_dir, cfg)
            self.assertIn("-DCMAKE_C_COMPILER=gcc", gcc_cmd)
            self.assertIn("-DCMAKE_CXX_COMPILER=g++", gcc_cmd)
            self.assertIn("-DENABLE_WALLET=ON", gcc_cmd)
            self.assertIn("-DENABLE_IPC=ON", gcc_cmd)
            self.assertFalse(any("fuse-ld=lld" in a for a in gcc_cmd))

    def test_run_tsan_verify_dispatch_and_race_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seen_cmds: list[list[str]] = []

            def fake_pass(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                exe = Path(cmd_list[0]).name
                if exe == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 50\n", False, 0.5
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text(
                        "test,status,duration(seconds)\n"
                        "p2p_handshake.py,Passed,1.0\n"
                        "mempool_limit.py,Passed,1.2\n"
                        "ALL,Passed,2.2\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 0.5
                return 0, "", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_pass):
                res, to = run_tsan_verify(
                    cfg.worktree_dir,
                    ["src/txmempool.cpp", "test/functional/feature_pruning.py"],
                    {"functional": ["p2p_handshake.py", "mempool_limit.py", "feature_other.py"]},
                    cfg,
                    job_id="tsan1",
                    deadline=time.monotonic() + 120.0,
                )
            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["ctest_total"], 50)
            self.assertEqual(res["functional_total"], 2)
            self.assertEqual(res["functional_passed"], 2)
            runner_cmds = [c for c in seen_cmds if len(c) > 1 and "test_runner.py" in str(c[1])]
            self.assertEqual(len(runner_cmds), 1)
            # Non-secp256k1 PR must exclude single-threaded secp256k1.* from TSan ctest
            ctest_cmds = [c for c in seen_cmds if Path(c[0]).name == "ctest"]
            self.assertEqual(len(ctest_cmds), 1)
            self.assertIn("-E", ctest_cmds[0])
            self.assertIn(r"^secp256k1\.", ctest_cmds[0])
            # Must invoke <tsan_build_dir>/test/functional/test_runner.py
            self.assertIn(str(cfg.tsan_build_dir), runner_cmds[0][1])
            self.assertIn("p2p_handshake.py", runner_cmds[0])
            self.assertIn("mempool_limit.py", runner_cmds[0])
            self.assertNotIn("feature_other.py", runner_cmds[0])

            # PR touching src/secp256k1/ must NOT exclude secp256k1.*
            seen_cmds.clear()
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_pass):
                res_secp, _ = run_tsan_verify(
                    cfg.worktree_dir,
                    ["src/secp256k1/src/secp256k1.c"],
                    {},
                    cfg,
                    job_id="tsan_secp",
                    deadline=time.monotonic() + 120.0,
                )
            self.assertTrue(res_secp["ok"])
            secp_ctest = next(c for c in seen_cmds if Path(c[0]).name == "ctest")
            self.assertNotIn("-E", secp_ctest)

            # Data race failure in ctest -> ok=False
            def fake_race(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name == "ctest":
                    return 8, "50% tests passed, 1 tests failed out of 2\nWARNING: ThreadSanitizer: data race\n", False, 0.3
                return 0, "", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_race):
                res_fail, _ = run_tsan_verify(
                    cfg.worktree_dir,
                    ["src/txmempool.cpp"],
                    {},
                    cfg,
                    job_id="tsan2",
                    deadline=time.monotonic() + 120.0,
                )
            self.assertFalse(res_fail["ok"])
            self.assertIn("ThreadSanitizer: data race", res_fail["failure_tail"])

    def test_clang_tidy_header_mapping_line_filter_and_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "src" / "validation.h").write_text("int ConnectBlock();\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "edit header"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(worktree_dir=root / "wt", build_dir=root / "build", tmp_dir=root / "tmp")
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)

                # Missing compile_commands.json -> graceful ran=False, ok=True
                res_missing, _ = run_clang_tidy(wt, ["src/validation.h"], head_sha, new_head, cfg, deadline=time.monotonic() + 60.0)
                self.assertFalse(res_missing["ran"])
                self.assertTrue(res_missing["ok"])

                cfg.build_dir.mkdir(parents=True, exist_ok=True)
                (cfg.build_dir / "compile_commands.json").write_text(
                    json.dumps(
                        [
                            {
                                "directory": str(cfg.build_dir),
                                "command": "clang++ -c src/validation.cpp",
                                "file": str(wt / "src" / "validation.cpp"),
                            }
                        ]
                    ),
                    encoding="utf-8",
                )

                seen_tidy_cmds: list[list[str]] = []
                diag_lines = "\n".join(
                    f"{wt}/src/validation.h:{i}:5: warning: issue #{i} [bugprone-use-after-move]"
                    for i in range(1, 70)
                )

                def fake_tidy(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    seen_tidy_cmds.append(list(cmd))
                    return 0, diag_lines, False, 0.2

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tidy):
                    res, to = run_clang_tidy(
                        wt,
                        ["src/validation.h"],
                        head_sha,
                        new_head,
                        cfg,
                        deadline=time.monotonic() + 60.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["files_checked"], 1)
            self.assertEqual(res["warning_count"], MAX_TIDY_DIAGNOSTICS)
            self.assertEqual(len(res["diagnostics"]), MAX_TIDY_DIAGNOSTICS)
            self.assertEqual(res["diagnostics"][0]["check"], "bugprone-use-after-move")
            tidy_cmd = seen_tidy_cmds[0]
            self.assertIn("--checks=-bitcoin-*", tidy_cmd)
            self.assertTrue(any(a.startswith("--line-filter=") for a in tidy_cmd))
            self.assertTrue(any(a.startswith("--header-filter=") and "validation\\.h" in a for a in tidy_cmd))
            self.assertIn(str(wt / "src" / "validation.cpp"), tidy_cmd)

    def test_nowallet_and_gcc_compile_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(worktree_dir=root / "wt", build_dir=root / "build", tmp_dir=root / "tmp")
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)

            def fake_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if list(cmd)[:2] == ["cmake", "--build"]:
                    return 1, "error: implicit instantiation of undefined template\n", False, 0.2
                return 0, "", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fail):
                nw_res, nw_to = run_nowallet_compile(cfg.worktree_dir, cfg, deadline=time.monotonic() + 60.0)
                gcc_res, gcc_to = run_gcc_compile(cfg.worktree_dir, cfg, deadline=time.monotonic() + 60.0)

            self.assertFalse(nw_to)
            self.assertTrue(nw_res["ran"])
            self.assertFalse(nw_res["ok"])
            self.assertIn("undefined template", nw_res["error_tail"])

            self.assertFalse(gcc_to)
            self.assertTrue(gcc_res["ran"])
            self.assertFalse(gcc_res["ok"])
            self.assertIn("undefined template", gcc_res["error_tail"])

    def test_tsan_verify_uses_bounded_jobs_low_priority_and_oom_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                build_jobs=12,
                ctest_jobs=12,
                functional_jobs=10,
                functional_timeout_factor=2,
                tsan_ctest_jobs=2,
                tsan_functional_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seen_calls: list[tuple[list[str], bool]] = []
            progress_events: list[str] = []

            def fake_pass(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, on_line=None):
                cmd_list = list(cmd)
                seen_calls.append((cmd_list, bool(low_priority)))
                exe = Path(cmd_list[0]).name
                if exe == "ctest":
                    if on_line:
                        on_line("10/10 Test #10: txmempool_tests .... Passed 0.5 sec\n")
                    return 0, "100% tests passed, 0 tests failed out of 10\n", False, 0.5
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text(
                        "test,status,duration(seconds)\np2p_handshake.py,Passed,1.0\nALL,Passed,1.0\n",
                        encoding="utf-8",
                    )
                    if on_line:
                        on_line("1/1 - p2p_handshake.py passed, 1 s\n")
                    return 0, "1/1 - p2p_handshake.py passed, 1 s\n", False, 0.5
                return 0, "", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_pass):
                res, to = run_tsan_verify(
                    cfg.worktree_dir,
                    ["src/txmempool.cpp"],
                    {"functional": ["p2p_handshake.py"]},
                    cfg,
                    job_id="tsan_caps",
                    deadline=time.monotonic() + 120.0,
                    progress_cb=progress_events.append,
                )
            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertFalse(res["oom_guarded"])
            # Every single TSan subprocess must run at low_priority=True
            self.assertTrue(all(lp for _, lp in seen_calls))
            ctest_cmd = next(c for c, _ in seen_calls if Path(c[0]).name == "ctest")
            self.assertIn("-j2", ctest_cmd)
            self.assertNotIn("-j12", ctest_cmd)
            func_cmd = next(c for c, _ in seen_calls if len(c) > 1 and "test_runner.py" in str(c[1]))
            self.assertIn("--jobs=1", func_cmd)
            self.assertIn("--timeout-factor=4", func_cmd)
            self.assertTrue(any("ctest 10/10" in p for p in progress_events))
            self.assertTrue(any("func 1/1" in p for p in progress_events))

            # OOM-guard return code (-9) marks tsan_verify oom_guarded=True and skips functional step
            def fake_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name == "ctest":
                    return -9, "[OOM-GUARD] Terminated subprocess group (pgid=123)\n", False, 0.2
                return 0, "", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom):
                res_oom, to_oom = run_tsan_verify(
                    cfg.worktree_dir,
                    ["src/txmempool.cpp"],
                    {"functional": ["p2p_handshake.py"]},
                    cfg,
                    job_id="tsan_oom",
                    deadline=time.monotonic() + 120.0,
                )
            self.assertFalse(to_oom)
            self.assertFalse(res_oom["ok"])
            self.assertTrue(res_oom["oom_guarded"])
            self.assertEqual(res_oom["functional_total"], 0)
            self.assertIn("[OOM-GUARD]", res_oom["failure_tail"])

    def test_tsan_expanded_concurrency_prefixes_exclude_ipc_zmq_and_dbcrash(self) -> None:
        from bitcoin_audit_worker.tsan_matrix_runner import _collect_concurrency_functional_scripts

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            tsan_dir = root / "build-tsan"
            wt.mkdir()
            tsan_dir.mkdir()
            scripts = _collect_concurrency_functional_scripts(
                wt,
                tsan_dir,
                [
                    "test/functional/mining_basic.py",
                    "test/functional/feature_reindex.py",
                    "test/functional/interface_ipc_cli.py",
                    "test/functional/interface_zmq.py",
                    "test/functional/feature_dbcrash.py",
                ],
                {"functional": ["rest_getutxos.py", "interface_http.py", "wallet_migration.py"]},
            )
            self.assertIn("mining_basic.py", scripts)
            self.assertIn("feature_reindex.py", scripts)
            self.assertIn("rest_getutxos.py", scripts)
            self.assertIn("interface_http.py", scripts)
            self.assertNotIn("interface_ipc_cli.py", scripts)
            self.assertNotIn("interface_zmq.py", scripts)
            self.assertNotIn("feature_dbcrash.py", scripts)
            self.assertNotIn("wallet_migration.py", scripts)

    def test_clang_tidy_parallel_shards_and_preserves_partial_warnings_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "src" / "a.cpp").write_text("int fa() { return 1; }\n", encoding="utf-8")
            (upstream / "src" / "b.cpp").write_text("int fb() { return 2; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add a and b"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                build_jobs=4,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                cfg.build_dir.mkdir(parents=True, exist_ok=True)
                (cfg.build_dir / "compile_commands.json").write_text(
                    json.dumps(
                        [
                            {"directory": str(cfg.build_dir), "command": "clang++ -c src/a.cpp", "file": str(wt / "src" / "a.cpp")},
                            {"directory": str(cfg.build_dir), "command": "clang++ -c src/b.cpp", "file": str(wt / "src" / "b.cpp")},
                        ]
                    ),
                    encoding="utf-8",
                )

                called_tus: list[str] = []

                def fake_tidy(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    tu = cmd[-1]
                    called_tus.append(Path(tu).name)
                    if Path(tu).name == "a.cpp":
                        return 0, f"{wt}/src/a.cpp:1:10: warning: redundant return [misc-redundant]\n", False, 0.1
                    return 124, "", True, 120.0

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tidy):
                    res, to = run_clang_tidy(
                        wt,
                        ["src/a.cpp", "src/b.cpp"],
                        head_sha,
                        new_head,
                        cfg,
                        deadline=time.monotonic() + 120.0,
                    )

            self.assertTrue(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertTrue(res["timed_out"])
            self.assertEqual(sorted(called_tus), ["a.cpp", "b.cpp"])
            # Partial warning from completed TU a.cpp is preserved even though b.cpp timed out
            self.assertEqual(res["files_checked"], 1)
            self.assertEqual(res["warning_count"], 1)
            self.assertEqual(res["diagnostics"][0]["file"], "src/a.cpp")
            self.assertIn("1/2 files checked", res["error"])

    def test_clang_tidy_workers_scaled_by_host_memory(self) -> None:
        from bitcoin_audit_worker.tsan_matrix_runner import _compute_clang_tidy_workers

        cfg_12g = DynamicConfig(build_jobs=4, max_worker_ram_gb=9, min_host_free_ram_gb=2)
        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(11964.0, 9500.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_12g, 67), 2)

        # Even with 10.2GB free on a 12GB/9GB-cap host, never launch 3 parallel clang-tidy workers
        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(11964.0, 10444.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_12g, 22), 2)

        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(8192.0, 4000.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_12g, 67), 1)

        cfg_32g = DynamicConfig(build_jobs=6, max_worker_ram_gb=20, min_host_free_ram_gb=4)
        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(32768.0, 24000.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_32g, 67), 4)
            self.assertEqual(_compute_clang_tidy_workers(cfg_32g, 2), 2)

    def test_clang_tidy_oom_guard_retries_sequentially_and_reports_persistent_oom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "src" / "a.cpp").write_text("int fa() { return 1; }\n", encoding="utf-8")
            (upstream / "src" / "b.cpp").write_text("int fb() { return 2; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add a and b"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                build_jobs=4,
                max_worker_ram_gb=9,
                min_host_free_ram_gb=2,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                cfg.build_dir.mkdir(parents=True, exist_ok=True)
                (cfg.build_dir / "compile_commands.json").write_text(
                    json.dumps(
                        [
                            {"directory": str(cfg.build_dir), "command": "clang++ -c src/a.cpp", "file": str(wt / "src" / "a.cpp")},
                            {"directory": str(cfg.build_dir), "command": "clang++ -c src/b.cpp", "file": str(wt / "src" / "b.cpp")},
                        ]
                    ),
                    encoding="utf-8",
                )

                # Case 1: b.cpp hits OOM-GUARD during parallel run -> retried sequentially and succeeds
                attempts: dict[str, int] = {"a.cpp": 0, "b.cpp": 0}

                def fake_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    name = Path(cmd[-1]).name
                    attempts[name] += 1
                    if name == "b.cpp" and attempts[name] == 1:
                        return -9, "[OOM-GUARD] Terminated subprocess group: child_rss=9228MB\n", False, 1.0
                    if name == "b.cpp":
                        return 0, f"{wt}/src/b.cpp:1:10: warning: recovered warning [bugprone-test]\n", False, 0.2
                    return 0, "", False, 0.1

                with (
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb", return_value=(11964.0, 10444.0)),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")) as wait_mock,
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom_then_ok),
                ):
                    res_ok, to_ok = run_clang_tidy(
                        wt,
                        ["src/a.cpp", "src/b.cpp"],
                        head_sha,
                        new_head,
                        cfg,
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertFalse(to_ok)
                self.assertEqual(attempts, {"a.cpp": 1, "b.cpp": 2})
                wait_mock.assert_called_once()
                self.assertFalse(res_ok["oom_guarded"])
                self.assertEqual(res_ok["files_checked"], 2)
                self.assertEqual(res_ok["warning_count"], 1)
                self.assertEqual(res_ok["diagnostics"][0]["file"], "src/b.cpp")
                self.assertEqual(res_ok["error"], "")

                # Case 2: persistent OOM-GUARD even on sequential retry reports honest files_checked and oom_guarded
                def fake_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    name = Path(cmd[-1]).name
                    if name == "b.cpp":
                        return -9, "[OOM-GUARD] Terminated subprocess group\n", False, 1.0
                    return 0, "", False, 0.1

                with (
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb", return_value=(11964.0, 10444.0)),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")),
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_always_oom),
                ):
                    res_oom, to_oom = run_clang_tidy(
                        wt,
                        ["src/a.cpp", "src/b.cpp"],
                        head_sha,
                        new_head,
                        cfg,
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertFalse(to_oom)
                self.assertTrue(res_oom["oom_guarded"])
                self.assertEqual(res_oom["files_checked"], 1)
                self.assertIn("clang-tidy OOM-guarded (1/2 files checked)", res_oom["error"])


if __name__ == "__main__":
    unittest.main()
