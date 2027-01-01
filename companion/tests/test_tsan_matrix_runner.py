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
            self.assertIn("-DBUILD_GUI=ON", nw_cmd)
            self.assertIn("-DBUILD_GUI_TESTS=ON", nw_cmd)
            self.assertIn("-DWITH_QRENCODE=ON", nw_cmd)
            self.assertIn("-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld", nw_cmd)

            gcc_cmd = build_gcc_cmake_configure_cmd(cfg.worktree_dir, cfg.gcc_build_dir, cfg)
            self.assertIn("-DCMAKE_C_COMPILER=gcc", gcc_cmd)
            self.assertIn("-DCMAKE_CXX_COMPILER=g++", gcc_cmd)
            self.assertIn("-DENABLE_WALLET=ON", gcc_cmd)
            self.assertIn("-DENABLE_IPC=ON", gcc_cmd)
            self.assertIn("-DBUILD_GUI=ON", gcc_cmd)
            self.assertIn("-DBUILD_GUI_TESTS=ON", gcc_cmd)
            self.assertIn("-DWITH_QRENCODE=ON", gcc_cmd)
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

        # 12 GB host (9 GB worker cap, 2 GB reserve) stays at workers=1 to avoid [OOM-GUARD] spikes
        cfg_12g = DynamicConfig(build_jobs=4, max_worker_ram_gb=9, min_host_free_ram_gb=2)
        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(11964.0, 9500.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_12g, 67), 1)

        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(11964.0, 10444.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_12g, 22), 1)

        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(8192.0, 4000.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_12g, 67), 1)

        # 16 GB host (12 GB cap, 3 GB reserve, 13 GB avail) scales to workers=2
        cfg_16g = DynamicConfig(build_jobs=4, max_worker_ram_gb=12, min_host_free_ram_gb=3)
        with mock.patch(
            "bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb",
            return_value=(16384.0, 13000.0),
        ):
            self.assertEqual(_compute_clang_tidy_workers(cfg_16g, 67), 2)

        # 32 GB host (20 GB cap, 4 GB reserve, 24 GB avail) scales to workers=4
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
                max_worker_ram_gb=12,
                min_host_free_ram_gb=3,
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

                # Case 1: b.cpp hits OOM-GUARD during parallel run (workers=2 on 16 GB host) -> retried sequentially and succeeds
                attempts: dict[str, int] = {"a.cpp": 0, "b.cpp": 0}

                def fake_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    name = Path(cmd[-1]).name
                    attempts[name] += 1
                    if name == "b.cpp" and attempts[name] == 1:
                        return -9, "[OOM-GUARD] Terminated subprocess group: child_rss=12288MB\n", False, 1.0
                    if name == "b.cpp":
                        return 0, f"{wt}/src/b.cpp:1:10: warning: recovered warning [bugprone-test]\n", False, 0.2
                    return 0, "", False, 0.1

                with (
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb", return_value=(16384.0, 13000.0)),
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
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb", return_value=(16384.0, 13000.0)),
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

    def test_tsan_verify_and_compile_matrix_oom_guard_retries(self) -> None:
        from bitcoin_audit_worker.proc_utils import DEFAULT_ACTIVE_OOM_WAIT_S, OOM_GUARD_RETURN_CODE

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir(parents=True, exist_ok=True)
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                tsan_build_dir=root / "build-tsan",
                nowallet_build_dir=root / "build-nowallet",
                gcc_build_dir=root / "build-gcc",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=6,
                tsan_ctest_jobs=2,
                tsan_functional_jobs=1,
                min_host_free_ram_gb=2,
            )
            (cfg.tsan_build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg.tsan_build_dir / "test" / "functional" / "test_runner.py").write_text(
                "BASE_SCRIPTS = ['p2p_a.py', 'p2p_b.py']\nEXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )

            # 1. TSan build (-j6 -> -j2), ctest (-j2 -> -j1), and jobs=1 functional host-reserve OOM retry
            #    with already-passed script carry-over; verifies 300s active wait ceiling.
            tsan_build_cmds: list[list[str]] = []
            tsan_ctest_cmds: list[list[str]] = []
            tsan_func_cmds: list[list[str]] = []

            def fake_tsan_oom_recover(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, on_line=None):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    tsan_build_cmds.append(cmd_list)
                    if len(tsan_build_cmds) == 1:
                        return (
                            OOM_GUARD_RETURN_CODE,
                            "[OOM-GUARD] Terminated subprocess group (pgid=11): child_rss=29000MB exceeded limit=28672MB\n",
                            False,
                            1.0,
                        )
                    return 0, "", False, 0.5
                if Path(cmd_list[0]).name == "ctest":
                    tsan_ctest_cmds.append(cmd_list)
                    if len(tsan_ctest_cmds) == 1:
                        return (
                            OOM_GUARD_RETURN_CODE,
                            "[OOM-GUARD] Terminated subprocess group (pgid=12): child_rss=29000MB exceeded limit=28672MB\n",
                            False,
                            1.0,
                        )
                    return 0, "100% tests passed, 0 tests failed out of 10\n", False, 0.5
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    tsan_func_cmds.append(cmd_list)
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    csv_p = Path(res_arg.split("=", 1)[1])
                    if len(tsan_func_cmds) == 1:
                        # Host-reserve kill after p2p_a.py already passed
                        lines = [
                            "1/2 - p2p_a.py passed, 1 s\n",
                            "[OOM-GUARD] Terminated subprocess group (pgid=13): host_avail=1800MB dropped below reserve=2048MB\n",
                        ]
                        if on_line is not None:
                            for ln in lines:
                                on_line(ln)
                        return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0
                    csv_p.write_text(
                        "test,status,duration(seconds)\np2p_b.py,Passed,1.0\nALL,Passed,1.0\n",
                        encoding="utf-8",
                    )
                    return 0, "1/1 - p2p_b.py passed, 1 s\n", False, 0.5
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tsan_oom_recover),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
            ):
                res_ok, to_ok = run_tsan_verify(
                    wt,
                    ["src/net.cpp"],
                    {"functional": ["p2p_a.py", "p2p_b.py"]},
                    cfg,
                    job_id="tsan_retry_all",
                    deadline=time.monotonic() + 600.0,
                )

            self.assertFalse(to_ok)
            self.assertTrue(res_ok["ok"], msg=res_ok.get("failure_tail"))
            self.assertFalse(res_ok["oom_guarded"])
            self.assertEqual(len(tsan_build_cmds), 2)
            self.assertEqual(tsan_build_cmds[0][-2:], ["-j", "6"])
            self.assertEqual(tsan_build_cmds[1][-2:], ["-j", "2"])
            self.assertEqual(len(tsan_ctest_cmds), 2)
            self.assertIn("-j2", tsan_ctest_cmds[0])
            self.assertIn("-j1", tsan_ctest_cmds[1])
            self.assertEqual(len(tsan_func_cmds), 2)
            self.assertIn("--jobs=1", tsan_func_cmds[0])
            self.assertIn("--jobs=1", tsan_func_cmds[1])
            # Carried over p2p_a.py; only ran p2p_b.py on retry in fresh tmpdir/csv
            self.assertNotIn("p2p_a.py", tsan_func_cmds[1])
            self.assertIn("p2p_b.py", tsan_func_cmds[1])
            tmp1 = next(a for a in tsan_func_cmds[0] if a.startswith("--tmpdirprefix="))
            tmp2 = next(a for a in tsan_func_cmds[1] if a.startswith("--tmpdirprefix="))
            self.assertNotEqual(tmp1, tmp2)
            self.assertEqual(res_ok["functional_passed"], 2)
            self.assertEqual(res_ok["functional_total"], 2)
            self.assertEqual(res_ok["functional_failed"], 0)
            self.assertEqual(m_wait.call_count, 3)
            for call in m_wait.call_args_list:
                self.assertEqual(call.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            # 2. TSan ctest real failure BEFORE OOM-GUARD must NOT retry
            ctest_fail_calls = 0

            def fake_tsan_ctest_fail_then_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, on_line=None):
                nonlocal ctest_fail_calls
                if Path(cmd[0]).name == "ctest":
                    ctest_fail_calls += 1
                    lines = [
                        "1/2 Test #1: a_tests ..........................   Passed    0.20 sec\n",
                        "2/2 Test #2: race_tests .......................***Failed    0.40 sec\n",
                        "[OOM-GUARD] Terminated subprocess group (pgid=14): host_avail=1800MB dropped below reserve=2048MB\n",
                    ]
                    if on_line is not None:
                        for ln in lines:
                            on_line(ln)
                    return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tsan_ctest_fail_then_oom),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory") as m_wait_ct_fail,
            ):
                res_ct_fail, _ = run_tsan_verify(
                    wt,
                    ["src/net.cpp"],
                    {"functional": ["p2p_a.py"]},
                    cfg,
                    job_id="tsan_ct_fail",
                    deadline=time.monotonic() + 600.0,
                )
            self.assertEqual(ctest_fail_calls, 1)
            m_wait_ct_fail.assert_not_called()
            self.assertFalse(res_ct_fail["ok"])
            self.assertEqual(res_ct_fail["ctest_failed"], 1)
            self.assertIn("race_tests", res_ct_fail["failed_tests"])

            # 3. TSan functional at jobs=1 FAILS FAST on solo child_rss breach (no retry!)
            func_rss_calls = 0

            def fake_tsan_func_child_rss_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, on_line=None):
                nonlocal func_rss_calls
                cmd_list = list(cmd)
                if Path(cmd_list[0]).name == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 5\n", False, 0.2
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    func_rss_calls += 1
                    return (
                        OOM_GUARD_RETURN_CODE,
                        "[OOM-GUARD] Terminated subprocess group (pgid=15): child_rss=29500MB exceeded limit=28672MB\n",
                        False,
                        1.0,
                    )
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tsan_func_child_rss_oom),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory") as m_wait_rss,
            ):
                res_rss, _ = run_tsan_verify(
                    wt,
                    ["src/net.cpp"],
                    {"functional": ["p2p_a.py"]},
                    cfg,
                    job_id="tsan_func_rss",
                    deadline=time.monotonic() + 600.0,
                )
            self.assertEqual(func_rss_calls, 1)
            m_wait_rss.assert_not_called()
            self.assertFalse(res_rss["ok"])
            self.assertTrue(res_rss["oom_guarded"])

            # 4. nowallet_compile & gcc_compile build OOM-GUARD step-down retry (-j6 -> -j2)
            #    plus persistent OOM propagation (oom_guarded=True)
            for runner_fn, label_name in ((run_nowallet_compile, "nowallet"), (run_gcc_compile, "gcc")):
                b_cmds: list[list[str]] = []

                def fake_cm_oom_then_ok(
                    cmd,
                    *,
                    cwd,
                    env=None,
                    timeout_s=600.0,
                    low_priority=False,
                    _b_cmds=b_cmds,
                ):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["cmake", "--build"]:
                        _b_cmds.append(cmd_list)
                        if len(_b_cmds) == 1:
                            return (
                                OOM_GUARD_RETURN_CODE,
                                "[OOM-GUARD] Terminated subprocess group (pgid=21): child_rss=29000MB exceeded limit=28672MB\n",
                                False,
                                1.0,
                            )
                        return 0, "", False, 0.5
                    return 0, "", False, 0.1

                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cm_oom_then_ok),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")) as m_cm_wait,
                    mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="90%"),
                ):
                    cm_res, cm_to = runner_fn(wt, cfg, deadline=time.monotonic() + 600.0)

                self.assertFalse(cm_to, msg=label_name)
                self.assertTrue(cm_res["ok"], msg=label_name)
                self.assertFalse(cm_res["oom_guarded"], msg=label_name)
                self.assertEqual(len(b_cmds), 2, msg=label_name)
                self.assertEqual(b_cmds[0][-2:], ["-j", "6"])
                self.assertEqual(b_cmds[1][-2:], ["-j", "2"])
                m_cm_wait.assert_called_once()
                self.assertEqual(m_cm_wait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

                # Persistent OOM propagates oom_guarded=True
                def fake_cm_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    if list(cmd)[:2] == ["cmake", "--build"]:
                        return (
                            OOM_GUARD_RETURN_CODE,
                            "[OOM-GUARD] Terminated subprocess group (pgid=22): child_rss=29000MB exceeded limit=28672MB\n",
                            False,
                            1.0,
                        )
                    return 0, "", False, 0.1

                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cm_always_oom),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")),
                    mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
                ):
                    cm_poom, _ = runner_fn(wt, cfg, deadline=time.monotonic() + 600.0)
                self.assertFalse(cm_poom["ok"], msg=label_name)
                self.assertTrue(cm_poom["oom_guarded"], msg=label_name)

    def test_tsan_ctest_timeout_named_pass_multivariant_carryover_and_solo_clang_tidy_oom(self) -> None:
        from bitcoin_audit_worker.proc_utils import DEFAULT_ACTIVE_OOM_WAIT_S, OOM_GUARD_RETURN_CODE

        host_oom_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=31): "
            "host_avail=1700MB dropped below reserve=2048MB\n"
        )
        rss_oom_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=32): "
            "child_rss=29500MB exceeded limit=28672MB\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            tsan_dir = root / "build-tsan"
            build_dir = root / "build"
            (wt / "test" / "functional").mkdir(parents=True)
            (wt / "src").mkdir(parents=True)
            (wt / "src" / "net.cpp").write_text("int f() { return 1; }\n", encoding="utf-8")
            (wt / "test" / "functional" / "p2p_a.py").write_text("pass\n", encoding="utf-8")
            (wt / "test" / "functional" / "p2p_multi.py").write_text("pass\n", encoding="utf-8")
            (tsan_dir / "test" / "functional").mkdir(parents=True)
            runner_code = (
                "BASE_SCRIPTS = [\n"
                "    'p2p_a.py',\n"
                "    'p2p_multi.py --v1',\n"
                "    'p2p_multi.py --v2',\n"
                "]\n"
                "EXTENDED_SCRIPTS = []\n"
            )
            (tsan_dir / "test" / "functional" / "test_runner.py").write_text(runner_code, encoding="utf-8")
            (wt / "test" / "functional" / "test_runner.py").write_text(runner_code, encoding="utf-8")
            build_dir.mkdir(parents=True)
            (build_dir / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(build_dir),
                            "command": f"clang++ -c {wt / 'src' / 'net.cpp'}",
                            "file": str(wt / "src" / "net.cpp"),
                        }
                    ]
                ),
                encoding="utf-8",
            )

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build_dir,
                tsan_build_dir=tsan_dir,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=4,
                tsan_ctest_jobs=2,
                tsan_functional_jobs=1,
                clang_tidy_timeout_s=600,
                min_host_free_ram_gb=2,
            )

            # 1. TSan ctest with a PASSED test named "NetTimeoutTests" followed by OOM-GUARD still retries
            #    AND TSan functional carries over single-variant p2p_a.py while re-running multi-variant p2p_multi.py
            ctest_cmds: list[list[str]] = []
            func_cmds: list[list[str]] = []

            def fake_tsan_timeout_name_and_multivariant(
                cmd,
                *,
                cwd,
                env=None,
                timeout_s=600.0,
                low_priority=False,
                on_line=None,
            ):
                cmd_list = list(cmd)
                if Path(cmd_list[0]).name == "ctest":
                    ctest_cmds.append(cmd_list)
                    if len(ctest_cmds) == 1:
                        lines = [
                            "1/2 Test #1: NetTimeoutTests ................   Passed    0.20 sec\n",
                            host_oom_msg,
                        ]
                        if on_line is not None:
                            for ln in lines:
                                on_line(ln)
                        return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0
                    return 0, "100% tests passed, 0 tests failed out of 2\n", False, 0.5
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    func_cmds.append(cmd_list)
                    if len(func_cmds) == 1:
                        # No CSV written before SIGKILL; stdout shows p2p_a.py passed and only 1 variant of p2p_multi.py passed
                        lines = [
                            "1/3 - p2p_a.py passed, Duration: 2 s\n",
                            "2/3 - p2p_multi.py --v1 passed, Duration: 3 s\n",
                            host_oom_msg,
                        ]
                        if on_line is not None:
                            for ln in lines:
                                on_line(ln)
                        return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0
                    csv_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(csv_arg.split("=", 1)[1]).write_text(
                        "TEST,STATUS,DURATION\np2p_multi.py --v1,Passed,3\np2p_multi.py --v2,Passed,4\n",
                        encoding="utf-8",
                    )
                    return 0, "", False, 0.5
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tsan_timeout_name_and_multivariant),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
            ):
                res_tm, to_tm = run_tsan_verify(
                    wt,
                    ["src/net.cpp"],
                    {"functional": ["p2p_a.py", "p2p_multi.py"]},
                    cfg,
                    job_id="tsan_tm",
                    deadline=time.monotonic() + 600.0,
                )

            self.assertFalse(to_tm)
            self.assertTrue(res_tm["ok"], msg=res_tm)
            self.assertFalse(res_tm["oom_guarded"])
            self.assertEqual(len(ctest_cmds), 2)
            self.assertIn("-j2", ctest_cmds[0])
            self.assertIn("-j1", ctest_cmds[1])
            self.assertEqual(len(func_cmds), 2)
            self.assertNotIn("p2p_a.py", func_cmds[1])
            self.assertIn("p2p_multi.py", func_cmds[1])
            self.assertEqual(res_tm["functional_passed"], 3)
            self.assertEqual(res_tm["functional_total"], 3)
            self.assertEqual(m_wait.call_count, 2)

            # 2. Single-TU clang_tidy retries once on host-reserve OOM (300s cap), fails fast on solo child_rss
            tidy_host_calls = 0

            def fake_tidy_host_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal tidy_host_calls
                tidy_host_calls += 1
                if tidy_host_calls == 1:
                    return OOM_GUARD_RETURN_CODE, host_oom_msg, False, 0.5
                return 0, "", False, 0.2

            with (
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges", return_value={"src/net.cpp": [(1, 1)]}),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tidy_host_oom_then_ok),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")) as m_twait,
            ):
                ct_ok, ct_to = run_clang_tidy(
                    wt,
                    ["src/net.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                )
            self.assertFalse(ct_to)
            self.assertTrue(ct_ok["ok"])
            self.assertFalse(ct_ok["oom_guarded"])
            self.assertEqual(ct_ok["files_checked"], 1)
            self.assertEqual(tidy_host_calls, 2)
            m_twait.assert_called_once()
            self.assertEqual(m_twait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            tidy_rss_calls = 0

            def fake_tidy_rss_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal tidy_rss_calls
                tidy_rss_calls += 1
                return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.5

            with (
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges", return_value={"src/net.cpp": [(1, 1)]}),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tidy_rss_oom),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory") as m_trss_wait,
            ):
                ct_rss, _ = run_clang_tidy(
                    wt,
                    ["src/net.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                )
            self.assertTrue(ct_rss["oom_guarded"])
            self.assertEqual(ct_rss["files_checked"], 0)
            self.assertEqual(tidy_rss_calls, 1)
            m_trss_wait.assert_not_called()

    def test_nowallet_compile_run_qt_tests_pass_fail_missing_and_oom_retry(self) -> None:
        from bitcoin_audit_worker.proc_utils import DEFAULT_ACTIVE_OOM_WAIT_S, OOM_GUARD_RETURN_CODE

        host_oom_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=41): "
            "host_avail=1600MB dropped below reserve=2048MB\n"
        )
        rss_oom_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=42): "
            "child_rss=29500MB exceeded limit=28672MB\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                min_host_free_ram_gb=2,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            qt_bin = cfg.nowallet_build_dir / "bin" / "test_bitcoin-qt"

            # 1. Missing test_bitcoin-qt binary reports graceful failure
            def fake_build_only(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_only),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="95.0%"),
            ):
                res_missing, to_missing = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_missing)
            self.assertFalse(res_missing["ok"])
            self.assertTrue(res_missing["qt_test_ran"])
            self.assertFalse(res_missing["qt_test_ok"])
            self.assertIn("[nowallet test_bitcoin-qt]", res_missing["error_tail"])
            self.assertIn("binary not found", res_missing["error_tail"])

            # Create fake binary for execution tests
            qt_bin.parent.mkdir(parents=True, exist_ok=True)
            qt_bin.write_text("", encoding="utf-8")

            # 2. Pass path sets QT_QPA_PLATFORM=minimal and records qt_test_* fields
            seen_qt_envs: list[dict[str, str]] = []
            seen_qt_cmds: list[list[str]] = []

            def fake_pass_with_qt(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if Path(cmd_list[0]).name.startswith("test_bitcoin-qt"):
                    seen_qt_cmds.append(cmd_list)
                    seen_qt_envs.append(dict(env) if env else {})
                    return 0, "All tests passed.\n", False, 0.2
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_pass_with_qt),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
            ):
                res_ok, to_ok = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_ok)
            self.assertTrue(res_ok["ok"])
            self.assertTrue(res_ok["qt_test_ran"])
            self.assertTrue(res_ok["qt_test_ok"])
            self.assertGreaterEqual(res_ok["qt_test_elapsed_s"], 0.0)
            self.assertEqual(len(seen_qt_cmds), 1)
            self.assertEqual(seen_qt_envs[0]["QT_QPA_PLATFORM"], "minimal")

            # 3. Runtime failure hard-gates nowallet_compile ok=False
            def fake_qt_crash(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    return 1, "FAIL! : AppTests::appTests() WalletModel was nullptr\n", False, 0.2
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_crash),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
            ):
                res_fail, to_fail = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_fail)
            self.assertFalse(res_fail["ok"])
            self.assertTrue(res_fail["qt_test_ran"])
            self.assertFalse(res_fail["qt_test_ok"])
            self.assertIn("[nowallet test_bitcoin-qt]", res_fail["error_tail"])
            self.assertIn("WalletModel was nullptr", res_fail["error_tail"])

            # 4. Timeout sets timed_out=True and returns timed_out=True
            def fake_qt_timeout(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    return -1, "hang\n", True, 5.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_timeout),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
            ):
                res_to, to_flag = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertTrue(to_flag)
            self.assertTrue(res_to["timed_out"])
            self.assertFalse(res_to["ok"])
            self.assertTrue(res_to["qt_test_ran"])
            self.assertFalse(res_to["qt_test_ok"])

            # 5. Host-reserve OOM-GUARD retries once (300s wait cap) and recovers
            qt_host_calls = 0

            def fake_qt_host_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal qt_host_calls
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    qt_host_calls += 1
                    if qt_host_calls == 1:
                        return OOM_GUARD_RETURN_CODE, host_oom_msg, False, 0.2
                    return 0, "All tests passed.\n", False, 0.2
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_host_oom_then_ok),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
            ):
                res_rec, to_rec = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_rec)
            self.assertTrue(res_rec["ok"])
            self.assertFalse(res_rec["oom_guarded"])
            self.assertTrue(res_rec["qt_test_ran"])
            self.assertTrue(res_rec["qt_test_ok"])
            self.assertEqual(qt_host_calls, 2)
            m_wait.assert_called_once()
            self.assertEqual(m_wait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            # 6. Solo child_rss OOM-GUARD fails fast without retry
            qt_rss_calls = 0

            def fake_qt_rss_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal qt_rss_calls
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    qt_rss_calls += 1
                    return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.2
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_rss_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory") as m_wait_rss,
            ):
                res_rss, to_rss = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_rss)
            self.assertFalse(res_rss["ok"])
            self.assertTrue(res_rss["oom_guarded"])
            self.assertTrue(res_rss["qt_test_ran"])
            self.assertFalse(res_rss["qt_test_ok"])
            self.assertEqual(qt_rss_calls, 1)
            m_wait_rss.assert_not_called()

            # 7. Huge Qt failure output (> MAX_TAIL_BYTES) preserves [nowallet test_bitcoin-qt] prefix within budget
            from bitcoin_audit_worker.tsan_matrix_runner import MAX_TAIL_BYTES

            huge_out = "QDEBUG verbose line\n" * 800 + "FINAL_ASSERT_SENTINEL\n"

            def fake_qt_huge_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    return 1, huge_out, False, 0.2
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_huge_fail),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
            ):
                res_huge, to_huge = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_huge)
            self.assertFalse(res_huge["ok"])
            self.assertTrue(res_huge["error_tail"].startswith("[nowallet test_bitcoin-qt]\n"))
            self.assertIn("FINAL_ASSERT_SENTINEL", res_huge["error_tail"])
            self.assertLessEqual(len(res_huge["error_tail"].encode("utf-8")), MAX_TAIL_BYTES)

            # 8. Whitespace-only Qt failure output falls back to rc diagnostic instead of blank detail
            def fake_qt_ws_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    return -11, "   \n  \t\n", False, 0.2
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_ws_fail),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
            ):
                res_ws, to_ws = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_ws)
            self.assertFalse(res_ws["ok"])
            self.assertIn("rc=-11", res_ws["error_tail"])

            # 9. OSError launching test_bitcoin-qt fails gracefully with sanitized error
            def fake_qt_oserror(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name.startswith("test_bitcoin-qt"):
                    raise PermissionError(13, "Permission denied", "/secret/path/test_bitcoin-qt")
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_oserror),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="98.0%"),
            ):
                res_perm, to_perm = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 600.0,
                    run_qt_tests=True,
                )
            self.assertFalse(to_perm)
            self.assertFalse(res_perm["ok"])
            self.assertTrue(res_perm["qt_test_ran"])
            self.assertFalse(res_perm["qt_test_ok"])
            self.assertIn("Permission denied", res_perm["error_tail"])
            self.assertNotIn("/secret/path/", res_perm["error_tail"])

    def test_tsan_and_nowallet_fsize_caps_short_tmpdir_and_txindex_exclusion(self) -> None:
        import os

        from bitcoin_audit_worker.tsan_matrix_runner import (
            _TSAN_EXCLUDED_FUNC_SUBSTRINGS,
            _collect_concurrency_functional_scripts,
        )

        # B1: narrowed feature_txindex_compatibility exclusion (not broad "compatibility")
        self.assertIn("feature_txindex_compatibility", _TSAN_EXCLUDED_FUNC_SUBSTRINGS)
        self.assertNotIn("compatibility", _TSAN_EXCLUDED_FUNC_SUBSTRINGS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                tsan_build_dir=root / "build-tsan",
                nowallet_build_dir=root / "build-nowallet",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.tsan_build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg.tsan_build_dir / "test" / "functional" / "test_runner.py").write_text(
                'BASE_SCRIPTS = ["feature_txindex_compatibility.py", "p2p_compatibility_check.py", "p2p_compactblocks.py"]\n'
                "EXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            scripts = _collect_concurrency_functional_scripts(
                cfg.worktree_dir,
                cfg.tsan_build_dir,
                changed_files=[],
                candidate_tests={
                    "functional": [
                        "feature_txindex_compatibility.py",
                        "p2p_compatibility_check.py",
                        "p2p_compactblocks.py",
                    ]
                },
            )
            self.assertNotIn("feature_txindex_compatibility.py", scripts)
            self.assertIn("p2p_compatibility_check.py", scripts)
            self.assertIn("p2p_compactblocks.py", scripts)

            # A2 + A3: tsan_verify caps ctest & functional at 512MB with short TMPDIR cleaned in finally; builds stay uncapped
            observed: list[tuple[list[str], dict[str, str], int | None]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None, max_file_size_mb=None):
                cmd_list = list(cmd)
                env_dict = dict(env or {})
                observed.append((cmd_list, env_dict, max_file_size_mb))
                if cmd_list[0] == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 10\n", False, 0.2
                if any("test_runner.py" in a for a in cmd_list):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text("Test,Status,Duration\np2p_compactblocks.py,Passed,1\n", encoding="utf-8")
                    return 0, "1/1 - p2p_compactblocks.py passed, 1 s\n", False, 0.2
                return 0, "", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                tsan_res, tsan_to = run_tsan_verify(
                    cfg.worktree_dir,
                    changed_files=["src/net.cpp"],
                    candidate_tests={"functional": ["p2p_compactblocks.py"]},
                    config=cfg,
                    job_id="0123456789abcdef_extra_long",
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(tsan_to)
            self.assertTrue(tsan_res["ok"])

            cmake_calls = [item for item in observed if item[0][0] == "cmake"]
            ctest_calls = [item for item in observed if item[0][0] == "ctest"]
            func_calls = [item for item in observed if any("test_runner.py" in a for a in item[0])]
            self.assertTrue(cmake_calls)
            for _cmd, _env, fsize in cmake_calls:
                self.assertIsNone(fsize)
            self.assertEqual(len(ctest_calls), 1)
            self.assertEqual(ctest_calls[0][2], 512)
            ctest_tmpdir = Path(ctest_calls[0][1]["TMPDIR"])
            self.assertEqual(ctest_tmpdir.parent, cfg.tmp_dir)
            self.assertEqual(ctest_tmpdir.name, "0123456789ab_tc")
            self.assertFalse(ctest_tmpdir.exists())

            self.assertEqual(len(func_calls), 1)
            self.assertEqual(func_calls[0][2], 512)
            func_tmpdir = Path(func_calls[0][1]["TMPDIR"])
            self.assertEqual(func_tmpdir.parent, cfg.tmp_dir)
            self.assertEqual(func_tmpdir.name, "0123456789ab_tf")
            self.assertFalse(func_tmpdir.exists())

            # A2 + A3: nowallet test_bitcoin-qt gets 512MB cap & cleaned TMPDIR; cmake build stays uncapped
            observed.clear()
            qt_bin = cfg.nowallet_build_dir / "bin" / ("test_bitcoin-qt.exe" if os.name == "nt" else "test_bitcoin-qt")
            qt_bin.parent.mkdir(parents=True, exist_ok=True)
            qt_bin.write_text("", encoding="utf-8")
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="99.0%"),
            ):
                nw_res, nw_to = run_nowallet_compile(
                    cfg.worktree_dir,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                    run_qt_tests=True,
                )
            self.assertFalse(nw_to)
            self.assertTrue(nw_res["ok"])
            nw_cmake = [item for item in observed if item[0][0] == "cmake"]
            nw_qt = [item for item in observed if Path(item[0][0]).name.startswith("test_bitcoin-qt")]
            self.assertTrue(nw_cmake)
            for _cmd, _env, fsize in nw_cmake:
                self.assertIsNone(fsize)
            self.assertEqual(len(nw_qt), 1)
            self.assertEqual(nw_qt[0][2], 512)
            qt_tmpdir = Path(nw_qt[0][1]["TMPDIR"])
            self.assertEqual(qt_tmpdir.parent, cfg.tmp_dir)
            self.assertTrue(qt_tmpdir.name.endswith("_nw"))
            self.assertFalse(qt_tmpdir.exists())

    def test_gcc_compile_keeps_non_werror_and_extracts_diff_warnings_across_retry(self) -> None:
        from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            (wt / "src").mkdir(parents=True)
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                nowallet_build_dir=root / "build-nowallet",
                gcc_build_dir=root / "build-gcc",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=4,
            )

            # GCC builder intentionally stays non--Werror to avoid Debian GCC 14 false positives
            gcc_cmd = build_gcc_cmake_configure_cmd(wt, cfg.gcc_build_dir, cfg)
            self.assertFalse(any("CMAKE_COMPILE_WARNING_AS_ERROR" in arg for arg in gcc_cmd))

            calls = 0

            def fake_gcc_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal calls
                if list(cmd)[:2] == ["cmake", "--build"]:
                    calls += 1
                    if calls == 1:
                        return (
                            OOM_GUARD_RETURN_CODE,
                            f"{wt}/src/net.cpp:50:9: warning: duplicated branch [-Wduplicated-branches]\n"
                            "[OOM-GUARD] Terminated subprocess group\n",
                            False,
                            0.2,
                        )
                    return (
                        0,
                        f"{wt}/src/net.cpp:62:9: warning: logical 'or' of equal expressions [-Wlogical-op]\n"
                        "/usr/include/c++/14/bits/stl_algo.h:10:1: warning: system warn [-Wmaybe-uninitialized]\n",
                        False,
                        0.2,
                    )
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_gcc_oom_then_ok),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="85.0%"),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                gc_res, gc_to = run_gcc_compile(
                    wt,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                    changed_files=["CMakeLists.txt"],
                )
            self.assertFalse(gc_to)
            self.assertTrue(gc_res["ok"])
            self.assertEqual(
                gc_res["diff_warnings"],
                [
                    "src/net.cpp:50:9: warning: duplicated branch [-Wduplicated-branches]",
                    "src/net.cpp:62:9: warning: logical 'or' of equal expressions [-Wlogical-op]",
                ],
            )

    def test_clang_tidy_timeout_scales_with_timeout_scale_and_sequential_workers(self) -> None:
        from bitcoin_audit_worker.tsan_matrix_runner import _compute_clang_tidy_timeout_s

        # Fast parallel host (scale=1.0, workers=2, 16 TUs -> 8 batches * 30s = 240s)
        self.assertEqual(_compute_clang_tidy_timeout_s(120.0, 16, 2), 240.0)
        # High-parallel host never drops below base timeout
        self.assertEqual(_compute_clang_tidy_timeout_s(120.0, 16, 4), 120.0)
        # Small PR on 1.5x sequential host stays at base 180s
        self.assertEqual(_compute_clang_tidy_timeout_s(180.0, 3, 1), 180.0)
        # 16 heavy TUs on 1.5x sequential host (workers=1): 16 * 45s = 720s (instead of 240s)
        self.assertEqual(_compute_clang_tidy_timeout_s(180.0, 16, 1), 720.0)
        # Huge PR on sequential host caps cleanly at 900s
        self.assertEqual(_compute_clang_tidy_timeout_s(180.0, 30, 1), 900.0)
        # Explicit base > cap is always respected as a floor
        self.assertEqual(_compute_clang_tidy_timeout_s(1200.0, 2, 1), 1200.0)

        # End-to-end check: run_clang_tidy wires workers=1 + 1.5x scale into subprocess timeout_s
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            build_dir = root / "build"
            (wt / "src").mkdir(parents=True)
            build_dir.mkdir(parents=True)
            entries = []
            changed = []
            for idx in range(16):
                rel = f"src/mod_{idx}.cpp"
                p = wt / rel
                p.write_text(f"int fn_{idx}() {{ return {idx}; }}\n", encoding="utf-8")
                entries.append(
                    {
                        "directory": str(build_dir),
                        "command": f"clang++ -c {p}",
                        "file": str(p),
                    }
                )
                changed.append(rel)
            (build_dir / "compile_commands.json").write_text(json.dumps(entries), encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build_dir,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=6,
                clang_tidy_timeout_s=180.0,
                max_worker_ram_gb=9,
                min_host_free_ram_gb=2,
            )
            seen_timeouts: list[float] = []

            def fake_tidy(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                seen_timeouts.append(float(timeout_s))
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.read_host_memory_mb", return_value=(16384.0, 12000.0)),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges", return_value={rel: [[1, 1]] for rel in changed}),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tidy),
            ):
                res, to = run_clang_tidy(
                    wt,
                    changed,
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 3600.0,
                )
            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertEqual(res["files_checked"], 16)
            self.assertEqual(len(seen_timeouts), 16)
            # First TU should receive ~720s (well above old 240s cap)
            self.assertGreater(seen_timeouts[0], 700.0)
            self.assertLessEqual(seen_timeouts[0], 720.5)

    def test_bitcoin_tidy_plugin_build_cache_invalidation_and_fallbacks(self) -> None:
        import contextlib
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            build_dir = root / "build"
            tidy_src = wt / "contrib" / "devtools" / "bitcoin-tidy"
            llvm_cmake = root / "llvm_cmake"
            (wt / "src").mkdir(parents=True)
            build_dir.mkdir(parents=True)
            tidy_src.mkdir(parents=True)
            llvm_cmake.mkdir(parents=True)

            (wt / "src" / "thread.cpp").write_text(
                "#include <string>\nthread_local std::string foo;\n",
                encoding="utf-8",
            )
            (tidy_src / "CMakeLists.txt").write_text("project(bitcoin-tidy LANGUAGES CXX)\n", encoding="utf-8")
            (tidy_src / "bitcoin-tidy.cpp").write_text("// v1\n", encoding="utf-8")
            (build_dir / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(build_dir),
                            "command": f"clang++ -c {wt / 'src' / 'thread.cpp'}",
                            "file": str(wt / "src" / "thread.cpp"),
                        }
                    ]
                ),
                encoding="utf-8",
            )

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build_dir,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=4,
            )
            tidy_build_dir = root / "build-tidy"
            seen_cmds: list[list[str]] = []

            def fake_build_and_tidy(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["llvm-config", "--cmakedir"]:
                    return 0, f"{llvm_cmake}\n", False, 0.01
                if cmd_list[:2] == ["clang-tidy", "--version"]:
                    return 0, "Ubuntu LLVM version 23.1.8\n", False, 0.01
                if cmd_list[0] == "cmake" and "-S" in cmd_list:
                    return 0, "-- Configuring done\n", False, 0.1
                if cmd_list[:2] == ["cmake", "--build"]:
                    bdir = Path(cmd_list[2])
                    bdir.mkdir(parents=True, exist_ok=True)
                    (bdir / "libbitcoin-tidy.so").write_bytes(b"\x7fELFfake-plugin")
                    return 0, "[2/2] Linking CXX shared module libbitcoin-tidy.so\n", False, 0.2
                if cmd_list[0] == "clang-tidy":
                    return (
                        0,
                        f"{wt}/src/thread.cpp:2:1: warning: Variable with non-trivial destructor cannot be thread_local. "
                        "[bitcoin-nontrivial-threadlocal]\n",
                        False,
                        0.1,
                    )
                return 0, "", False, 0.01

            # 1. Cache miss: configures & builds plugin, writes .plugin_stamp, passes --load=<so> without --checks=-bitcoin-*
            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[2, 2]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_and_tidy),
            ):
                res1, to1 = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )

            self.assertFalse(to1)
            self.assertTrue(res1["ran"])
            self.assertTrue(res1["ok"])
            self.assertTrue(res1["bitcoin_tidy_plugin"])
            self.assertEqual(res1["warning_count"], 1)
            self.assertEqual(res1["diagnostics"][0]["check"], "bitcoin-nontrivial-threadlocal")
            self.assertTrue((tidy_build_dir / ".plugin_stamp").is_file())
            self.assertTrue((tidy_build_dir / "libbitcoin-tidy.so").is_file())
            cmake_calls_1 = [c for c in seen_cmds if c[0] == "cmake"]
            self.assertEqual(len(cmake_calls_1), 2)
            self.assertIn(f"-DLLVM_DIR={llvm_cmake}", cmake_calls_1[0])
            self.assertIn("--target", cmake_calls_1[1])
            self.assertIn("bitcoin-tidy", cmake_calls_1[1])
            tidy_cmd_1 = [c for c in seen_cmds if c[0] == "clang-tidy" and "--version" not in c][0]
            self.assertIn(f"--load={tidy_build_dir / 'libbitcoin-tidy.so'}", tidy_cmd_1)
            self.assertNotIn("--checks=-bitcoin-*", tidy_cmd_1)
            self.assertIn("--warnings-as-errors=-*", tidy_cmd_1)

            # 2. Cache hit: unchanged source tree skips cmake completely while keeping --load=<so>
            seen_cmds.clear()
            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[2, 2]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_and_tidy),
            ):
                res2, to2 = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )

            self.assertFalse(to2)
            self.assertTrue(res2["bitcoin_tidy_plugin"])
            self.assertEqual([c for c in seen_cmds if c[0] == "cmake"], [])
            tidy_cmd_2 = [c for c in seen_cmds if c[0] == "clang-tidy" and "--version" not in c][0]
            self.assertIn(f"--load={tidy_build_dir / 'libbitcoin-tidy.so'}", tidy_cmd_2)
            self.assertNotIn("--checks=-bitcoin-*", tidy_cmd_2)

            # 3. Content change in contrib/devtools/bitcoin-tidy/ invalidates .plugin_stamp and rebuilds
            old_stamp = (tidy_build_dir / ".plugin_stamp").read_text(encoding="utf-8").strip()
            (tidy_src / "bitcoin-tidy.cpp").write_text("// v2 new check\n", encoding="utf-8")
            seen_cmds.clear()
            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[2, 2]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_and_tidy),
            ):
                res3, to3 = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )

            self.assertFalse(to3)
            self.assertTrue(res3["bitcoin_tidy_plugin"])
            self.assertEqual(len([c for c in seen_cmds if c[0] == "cmake"]), 2)
            new_stamp = (tidy_build_dir / ".plugin_stamp").read_text(encoding="utf-8").strip()
            self.assertNotEqual(old_stamp, new_stamp)

            # 4a. Missing llvm-config -> graceful fallback to --checks=-bitcoin-*
            seen_cmds.clear()

            def fake_no_llvm_config(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[0] == "llvm-config":
                    raise FileNotFoundError(2, "No such file or directory", "llvm-config")
                return 0, "", False, 0.05

            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[2, 2]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_no_llvm_config),
            ):
                res_nollvm, to_nollvm = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(to_nollvm)
            self.assertTrue(res_nollvm["ok"])
            self.assertFalse(res_nollvm["bitcoin_tidy_plugin"])
            tidy_cmd_nollvm = [c for c in seen_cmds if c[0] == "clang-tidy"][0]
            self.assertIn("--checks=-bitcoin-*", tidy_cmd_nollvm)
            self.assertFalse(any(a.startswith("--load=") for a in tidy_cmd_nollvm))

            # 4b. cmake build failure -> graceful fallback to --checks=-bitcoin-*
            (tidy_src / "bitcoin-tidy.cpp").write_text("// v3 broken\n", encoding="utf-8")
            seen_cmds.clear()

            def fake_cmake_fail(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["llvm-config", "--cmakedir"]:
                    return 0, f"{llvm_cmake}\n", False, 0.01
                if cmd_list[:2] == ["clang-tidy", "--version"]:
                    return 0, "Ubuntu LLVM version 23.1.8\n", False, 0.01
                if cmd_list[:2] == ["cmake", "--build"]:
                    return 1, "fatal error: clang-tidy/ClangTidyModule.h not found\n", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[2, 2]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cmake_fail),
            ):
                res_fail, to_fail = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(to_fail)
            self.assertTrue(res_fail["ok"])
            self.assertFalse(res_fail["bitcoin_tidy_plugin"])
            tidy_cmd_fail = [c for c in seen_cmds if c[0] == "clang-tidy" and "--version" not in c][0]
            self.assertIn("--checks=-bitcoin-*", tidy_cmd_fail)
            self.assertFalse(any(a.startswith("--load=") for a in tidy_cmd_fail))

            # 4c. Symlink escape inside contrib/devtools/bitcoin-tidy/ -> rejected, falls back cleanly
            outside_file = root / "outside.cpp"
            outside_file.write_text("// outside\n", encoding="utf-8")
            evil_link = tidy_src / "escape.cpp"
            created_real_symlink = False
            try:
                os.symlink(outside_file, evil_link)
                created_real_symlink = True
            except OSError:
                evil_link.write_text("// simulated symlink on unprivileged Windows\n", encoding="utf-8")

            seen_cmds.clear()
            orig_is_symlink = Path.is_symlink

            def _sim_is_symlink(path_self: Path) -> bool:
                if path_self.name == "escape.cpp":
                    return True
                return orig_is_symlink(path_self)

            cm_symlink = (
                mock.patch.object(Path, "is_symlink", autospec=True, side_effect=_sim_is_symlink)
                if not created_real_symlink
                else contextlib.nullcontext()
            )
            with (
                cm_symlink,
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[2, 2]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_and_tidy),
            ):
                res_sym, to_sym = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(to_sym)
            self.assertTrue(res_sym["ok"])
            self.assertFalse(res_sym["bitcoin_tidy_plugin"])
            self.assertEqual([c for c in seen_cmds if c[0] == "cmake"], [])
            tidy_cmd_sym = [c for c in seen_cmds if c[0] == "clang-tidy" and "--version" not in c][0]
            self.assertIn("--checks=-bitcoin-*", tidy_cmd_sym)
            self.assertFalse(any(a.startswith("--load=") for a in tidy_cmd_sym))

    def test_bitcoin_tidy_plugin_hardening_oom_retry_corruption_load_fallback_and_tight_deadline(self) -> None:
        from bitcoin_audit_worker.tsan_matrix_runner import _hash_bitcoin_tidy_tree

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            build_dir = root / "build"
            tidy_src = wt / "contrib" / "devtools" / "bitcoin-tidy"
            llvm_cmake = root / "llvm_cmake"
            (wt / "src").mkdir(parents=True)
            build_dir.mkdir(parents=True)
            tidy_src.mkdir(parents=True)
            llvm_cmake.mkdir(parents=True)

            (wt / "src" / "thread.cpp").write_text("int x = 0;\n", encoding="utf-8")
            (tidy_src / "CMakeLists.txt").write_text("project(bitcoin-tidy LANGUAGES CXX)\n", encoding="utf-8")
            (tidy_src / "bitcoin-tidy.cpp").write_text("// v1\n", encoding="utf-8")
            (build_dir / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(build_dir),
                            "command": f"clang++ -c {wt / 'src' / 'thread.cpp'}",
                            "file": str(wt / "src" / "thread.cpp"),
                        }
                    ]
                ),
                encoding="utf-8",
            )

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build_dir,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=4,
            )
            tidy_build_dir = root / "build-tidy"

            # 1. OOM-GUARD on -j 4 retries once at -j 1 and succeeds
            seen_cmds: list[list[str]] = []
            build_attempts = 0

            def fake_oom_then_ok(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                nonlocal build_attempts
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["llvm-config", "--cmakedir"]:
                    return 0, f"{llvm_cmake}\n", False, 0.01
                if cmd_list[:2] == ["clang-tidy", "--version"]:
                    return 0, "Debian LLVM version 23.1.9\n", False, 0.01
                if cmd_list[0] == "cmake" and "-S" in cmd_list:
                    return 0, "-- Configuring done\n", False, 0.05
                if cmd_list[:2] == ["cmake", "--build"]:
                    build_attempts += 1
                    if build_attempts == 1:
                        return -9, "[OOM-GUARD] killed plugin compile\n", False, 0.1
                    bdir = Path(cmd_list[2])
                    bdir.mkdir(parents=True, exist_ok=True)
                    (bdir / "libbitcoin-tidy.so").write_bytes(b"\x7fELFgood-plugin-v1")
                    return 0, "[2/2] Linking CXX shared module libbitcoin-tidy.so\n", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "ok")),
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[1, 1]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom_then_ok),
            ):
                res_oom, to_oom = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )

            self.assertFalse(to_oom)
            self.assertTrue(res_oom["bitcoin_tidy_plugin"])
            build_cmds = [c for c in seen_cmds if c[:2] == ["cmake", "--build"]]
            self.assertEqual(len(build_cmds), 2)
            self.assertEqual(build_cmds[0][-2:], ["-j", "4"])
            self.assertEqual(build_cmds[1][-2:], ["-j", "1"])

            # 2. Warm cache hit succeeds even under tight deadline (15s < 30s cold-build threshold)
            seen_cmds.clear()
            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[1, 1]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom_then_ok),
            ):
                res_tight_hit, to_tight_hit = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 15.0,
                )
            self.assertFalse(to_tight_hit)
            self.assertTrue(res_tight_hit["bitcoin_tidy_plugin"])
            self.assertEqual([c for c in seen_cmds if c[0] == "cmake"], [])

            # 3. Corrupted/truncated cached libbitcoin-tidy.so invalidates cache even with unchanged .plugin_stamp
            (tidy_build_dir / "libbitcoin-tidy.so").write_bytes(b"corrupt")
            # 3a. Under tight deadline (< 30s), cold rebuild is skipped rather than starving clang-tidy
            seen_cmds.clear()
            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[1, 1]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom_then_ok),
            ):
                res_tight_miss, to_tight_miss = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 18.0,
                )
            self.assertFalse(to_tight_miss)
            self.assertFalse(res_tight_miss["bitcoin_tidy_plugin"])
            self.assertEqual([c for c in seen_cmds if c[0] == "cmake"], [])

            # 3b. With ample deadline, corrupted .so triggers automatic clean rebuild
            seen_cmds.clear()
            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[1, 1]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom_then_ok),
            ):
                res_rebuilt, to_rebuilt = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(to_rebuilt)
            self.assertTrue(res_rebuilt["bitcoin_tidy_plugin"])
            self.assertEqual(len([c for c in seen_cmds if c[0] == "cmake"]), 2)
            self.assertEqual((tidy_build_dir / "libbitcoin-tidy.so").read_bytes(), b"\x7fELFgood-plugin-v1")

            # 4. Runtime '-load request ignored' triggers clean retry with --checks=-bitcoin-*
            seen_cmds.clear()

            def fake_runtime_load_error(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["llvm-config", "--cmakedir"]:
                    return 0, f"{llvm_cmake}\n", False, 0.01
                if cmd_list[:2] == ["clang-tidy", "--version"]:
                    return 0, "Debian LLVM version 23.1.9\n", False, 0.01
                if cmd_list[0] == "clang-tidy" and any(a.startswith("--load=") for a in cmd_list):
                    return (
                        1,
                        "Error opening 'libbitcoin-tidy.so': undefined symbol\n  -load request ignored.\n",
                        False,
                        0.05,
                    )
                if cmd_list[0] == "clang-tidy":
                    return (
                        0,
                        f"{wt}/src/thread.cpp:1:1: warning: fallback check [bugprone-integer-division]\n",
                        False,
                        0.05,
                    )
                return 0, "", False, 0.01

            with (
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner._extract_diff_line_ranges",
                    return_value={"src/thread.cpp": [[1, 1]]},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_runtime_load_error),
            ):
                res_load_err, to_load_err = run_clang_tidy(
                    wt,
                    ["src/thread.cpp"],
                    "a" * 40,
                    "b" * 40,
                    cfg,
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(to_load_err)
            self.assertTrue(res_load_err["ok"])
            self.assertFalse(res_load_err["bitcoin_tidy_plugin"])
            self.assertEqual(res_load_err["warning_count"], 1)
            self.assertEqual(res_load_err["diagnostics"][0]["check"], "bugprone-integer-division")
            tidy_invocations = [c for c in seen_cmds if c[0] == "clang-tidy" and "--version" not in c]
            self.assertEqual(len(tidy_invocations), 2)
            self.assertTrue(any(a.startswith("--load=") for a in tidy_invocations[0]))
            self.assertIn("--checks=-bitcoin-*", tidy_invocations[1])
            self.assertFalse(any(a.startswith("--load=") for a in tidy_invocations[1]))

            # 5. os.walk onerror fails closed (returns None instead of partial hash)
            def fake_walk_err(_top, *, followlinks=False, onerror=None):
                if onerror is not None:
                    onerror(PermissionError(13, "Permission denied"))
                return iter([])

            with mock.patch("bitcoin_audit_worker.tsan_matrix_runner.os.walk", side_effect=fake_walk_err):
                self.assertIsNone(_hash_bitcoin_tidy_tree(tidy_src, str(llvm_cmake), "23.1.9"))


if __name__ == "__main__":
    unittest.main()
