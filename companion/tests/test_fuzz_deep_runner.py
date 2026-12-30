"""Unit tests for deep 2-stage fuzzing, Valgrind replay, LLVM diff coverage, idle fuzzer, and eval sandbox."""

from __future__ import annotations

import base64
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_audit_worker.dynamic_runner import DynamicConfig
from bitcoin_audit_worker.fuzz_deep_runner import (
    FUZZ_SMOKE_TOTAL_BUDGET_S,
    IdleFuzzerController,
    build_cov_cmake_configure_cmd,
    build_fuzz_nosan_cmake_configure_cmd,
    build_valgrind_cmake_configure_cmd,
    list_private_crashes,
    normalize_cov_path,
    run_deep_fuzz,
    run_eval_harness,
    run_fuzz_coverage,
    run_valgrind_fuzz,
)
from bitcoin_audit_worker.git_sync import GitCloneManager

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
except ImportError:
    try:
        from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    except ImportError:
        from companion.tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport


class TestFuzzDeepRunner(unittest.TestCase):
    def test_cmake_cmds_and_cov_path_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(worktree_dir=root / "wt", build_dir=root / "build", tmp_dir=root / "tmp")
            nosan = build_fuzz_nosan_cmake_configure_cmd(cfg.worktree_dir, cfg.fuzz_nosan_build_dir, cfg)
            self.assertIn("-DBUILD_FOR_FUZZING=ON", nosan)
            self.assertIn("-DSANITIZERS=fuzzer", nosan)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", nosan)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", nosan)
            self.assertFalse(any("-g1" in a or "-gline-tables-only" in a for a in nosan))

            vg = build_valgrind_cmake_configure_cmd(cfg.worktree_dir, cfg.valgrind_build_dir, cfg)
            self.assertIn("-DBUILD_FOR_FUZZING=ON", vg)
            self.assertIn("-DBUILD_GUI=OFF", vg)
            self.assertIn("-DWITH_USDT=OFF", vg)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", vg)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", vg)
            self.assertFalse(any(a.startswith("-DSANITIZERS=") for a in vg))
            self.assertFalse(any("-g1" in a or "-gline-tables-only" in a for a in vg))

            cov = build_cov_cmake_configure_cmd(cfg.worktree_dir, cfg.cov_build_dir, cfg)
            self.assertIn("-DCMAKE_C_FLAGS=-fprofile-instr-generate -fcoverage-mapping", cov)
            self.assertIn("-DCMAKE_CXX_FLAGS=-fprofile-instr-generate -fcoverage-mapping", cov)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", cov)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", cov)
            self.assertFalse(any("-g1" in a or "-gline-tables-only" in a for a in cov))

            self.assertEqual(
                normalize_cov_path("/data/worktrees/dynamic/src/txmempool.cpp", Path("/data/worktrees/dynamic")),
                "src/txmempool.cpp",
            )
            self.assertEqual(
                normalize_cov_path("C:\\build\\wt\\src\\consensus\\tx_verify.cpp", Path("C:/build/wt")),
                "src/consensus/tx_verify.cpp",
            )
            self.assertEqual(
                normalize_cov_path("/any/prefix/src/script/interpreter.cpp"),
                "src/script/interpreter.cpp",
            )
            # Case-insensitive drive-letter stripping must not match an outer /src/
            self.assertEqual(
                normalize_cov_path("c:\\src\\wt\\src\\txmempool.cpp", Path("C:\\src\\wt")),
                "src/txmempool.cpp",
            )

    def test_two_stage_deep_fuzz_addrman_dict_merge_and_nondet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin" / "fuzz").write_text("", encoding="utf-8")

            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "addrman"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (seed_dir / "seed_a").write_bytes(b"seedA")
            dicts_dir = cfg.fuzz_corpora_dir / "fuzz_dicts"
            dicts_dir.mkdir(parents=True, exist_ok=True)
            (dicts_dir / "addrman.dict").write_text('k="v"\n', encoding="utf-8")

            fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"
            calls: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                calls.append((cmd_list, dict(env) if env else None))
                if "-max_total_time=180" in cmd_list:
                    # Simulate discovering a new seed in work_corpus
                    work_dir = next(Path(a) for a in cmd_list if "work" in a and not a.startswith("-"))
                    (work_dir / "new_seed").write_bytes(b"xyz")
                    return (
                        0,
                        "INFO: seed corpus: files: 10 min: 1b max: 5b total: 50b\nDone 5000 runs in 2 second(s)\n",
                        False,
                        1.0,
                    )
                if "-merge=1" in cmd_list:
                    disc_dir = Path(cmd_list[cmd_list.index("-prefer_small=1") + 1])
                    (disc_dir / "merged_seed").write_bytes(b"xyz")
                    return 0, "", False, 0.1
                return 0, "", False, 0.05

            lock = threading.Lock()
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                res, to = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["addrman"],
                    seconds_per_target=180,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fz1",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=lock,
                )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertTrue(res["nondeterminism_ok"])
            r0 = res["results"][0]
            self.assertEqual(r0["target"], "addrman")
            self.assertTrue(r0["seeded_corpus"])
            self.assertTrue(r0["used_dict"])
            self.assertEqual(r0["replay_runs"], 10)
            self.assertEqual(r0["runs"], 5000)
            self.assertEqual(r0["new_seeds_merged"], 1)
            self.assertEqual(r0["new_seed_files"], ["merged_seed"])

            # Verify single-pass libFuzzer run (no redundant -runs=1 replay pass) with --checkaddrman=5
            self.assertFalse(any("-runs=1" in c for c, _ in calls))
            fuzz_idx = next(i for i, (c, _) in enumerate(calls) if "-max_total_time=180" in c)
            self.assertIn("--checkaddrman=5", calls[fuzz_idx][0])
            self.assertIn("-max_len=65536", calls[fuzz_idx][0])
            self.assertIn("-rss_limit_mb=4096", calls[fuzz_idx][0])
            self.assertIn("-reload=0", calls[fuzz_idx][0])
            self.assertTrue(any(a.startswith("-dict=") for a in calls[fuzz_idx][0]))
            self.assertIn(str(seed_dir), calls[fuzz_idx][0])
            primary_fuzz = cfg.build_dir / "bin" / "fuzz"
            primary_calls = [(c, e) for c, e in calls if Path(c[0]) == primary_fuzz]
            self.assertEqual(len(primary_calls), 1)
            nd_cmd, nd_env = primary_calls[0]
            # Standalone primary /data/build/bin/fuzz must NOT pass libFuzzer -runs=* flags
            # and must NOT set FUZZ_NONDETERMINISM=1 (which disables dynamic fuzz determinism).
            self.assertFalse(any(a.startswith("-runs=") for a in nd_cmd), f"Unexpected libFuzzer flag in {nd_cmd}")
            self.assertNotIn("FUZZ_NONDETERMINISM", nd_env or {})
            self.assertGreaterEqual(len(nd_cmd), 2)
            self.assertEqual(res["nondeterminism_tail"], "")

    def test_crash_reproduce_minimize_and_private_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"

            def fake_crash(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if "-max_total_time=60" in cmd_list:
                    art_arg = next(a for a in cmd_list if a.startswith("-artifact_prefix="))
                    art_dir = Path(art_arg.split("=", 1)[1])
                    (art_dir / "crash-deadbeef").write_bytes(b"BIG_CRASH_PAYLOAD")
                    return 77, "==1==ERROR: AddressSanitizer: SEGV\n", False, 0.2
                if "-minimize_crash=1" in cmd_list:
                    exact_arg = next(a for a in cmd_list if a.startswith("-exact_artifact_path="))
                    Path(exact_arg.split("=", 1)[1]).write_bytes(b"MIN")
                    return 0, "", False, 0.1
                # Single-artifact reproduction
                return 77, "reproduced", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_crash):
                res, _ = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    seconds_per_target=60,
                    head_sha="b" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fz_crash",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(res["ok"])
            min_rep = res["results"][0]["minimized_reproducer"]
            self.assertTrue(min_rep["reproduced"])
            self.assertEqual(min_rep["size_bytes"], 3)
            self.assertEqual(base64.b64decode(min_rep["base64_payload"]), b"MIN")
            self.assertIn("FUZZ=tx_pool", min_rep["repro_command"])

            crashes = list_private_crashes(cfg.fuzz_crashes_dir)
            self.assertEqual(crashes["count"], 1)
            self.assertEqual(crashes["crashes"][0]["target"], "tx_pool")
            self.assertEqual(crashes["crashes"][0]["commit_sha"], "b" * 40)

    def test_valgrind_fuzz_and_llvm_cov_diff_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            for i in range(70):
                (seed_dir / f"s_{i}").write_bytes(b"x" * (i + 1))

            # Valgrind test: cap at 64 smallest seeds, fail on valgrind error
            def fake_vg(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False, 0.05
                if cmd_list[0] == "valgrind":
                    self.assertIn("--error-exitcode=1", cmd_list)
                    self.assertIn("--leak-check=no", cmd_list)
                    return 1, "==123== Conditional jump or move depends on uninitialised value(s)\n", False, 0.2
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg):
                vg_res, vg_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg1",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vg_to)
            self.assertTrue(vg_res["ran"])
            self.assertFalse(vg_res["ok"])
            self.assertEqual(vg_res["results"][0]["seeds_checked"], 64)
            self.assertIn("uninitialised value", vg_res["results"][0]["failure_tail"])

    def test_valgrind_build_timeout_split_and_default_900s(self) -> None:
        self.assertEqual(DynamicConfig().valgrind_timeout_s, 900.0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_timeout_s=900.0,
                valgrind_timeout_s=100.0,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            (seed_dir / "s_0").write_bytes(b"abc")

            now = [1000.0]
            recorded_timeouts: dict[str, float] = {}

            def fake_monotonic() -> float:
                return now[0]

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False, 0.05
                if cmd_list[:2] == ["cmake", "-S"]:
                    recorded_timeouts["configure"] = timeout_s
                    now[0] += 5.0
                    return 0, "", False, 5.0
                if cmd_list[:2] == ["cmake", "--build"]:
                    recorded_timeouts["build"] = timeout_s
                    # Simulate a 400s header rebuild — longer than valgrind_timeout_s (100s)
                    now[0] += 400.0
                    return 0, "", False, 400.0
                if cmd_list[0] == "valgrind":
                    recorded_timeouts["valgrind"] = timeout_s
                    now[0] += 10.0
                    return 0, "", False, 10.0
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.time.monotonic", side_effect=fake_monotonic),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
            ):
                vg_res, vg_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_split",
                    deadline=now[0] + 1500.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(vg_to)
            self.assertTrue(vg_res["ran"])
            self.assertTrue(vg_res["ok"])
            self.assertEqual(vg_res["results"][0]["seeds_checked"], 1)
            # Configure and build use build_timeout_s (bounded by remaining overall deadline), NOT valgrind_timeout_s
            self.assertGreater(recorded_timeouts["configure"], cfg.valgrind_timeout_s)
            self.assertGreater(recorded_timeouts["build"], cfg.valgrind_timeout_s)
            # Replay gets its full valgrind_timeout_s budget after the 400s build finishes
            self.assertAlmostEqual(recorded_timeouts["valgrind"], 100.0, delta=0.5)

    def test_llvm_cov_diff_coverage_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            for i in range(70):
                (seed_dir / f"s_{i}").write_bytes(b"x" * (i + 1))

            # llvm-cov diff coverage test
            def fake_cov(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.1
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    out_p = Path(cmd_list[cmd_list.index("-o") + 1])
                    out_p.write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    cov_payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{cfg.worktree_dir}/src/txmempool.cpp",
                                        "segments": [
                                            [10, 1, 5, True, True, False],
                                            [11, 1, 0, True, True, False],
                                            [12, 1, 2, True, True, False],
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(cov_payload), False, 0.05
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov):
                cov_res, cov_map, cov_to = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10, 11, 12}},
                    cfg,
                    job_id="cov1",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(cov_to)
            self.assertTrue(cov_res["ran"])
            self.assertTrue(cov_res["ok"])
            self.assertEqual(cov_res["changed_lines_total"], 3)
            self.assertEqual(cov_res["changed_lines_covered"], 2)
            self.assertEqual(cov_res["coverage_pct"], 66.7)
            self.assertEqual(cov_res["uncovered_hunks"], [{"file": "src/txmempool.cpp", "lines": [11]}])
            self.assertEqual(cov_map, {"src/txmempool.cpp": {10, 12}})

    def test_idle_fuzzer_controller_preempt_and_eval_harness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            # Test IdleFuzzerController fast preemption (< 5s)
            ready_flag = {"ready": True}
            ctrl = IdleFuzzerController(
                cfg,
                can_run_fn=lambda: (ready_flag["ready"], "a" * 40, "a" * 40),
            )
            try:
                t0 = time.monotonic()
                st = ctrl.pause_and_wait(timeout_s=5.0)
                self.assertLess(time.monotonic() - t0, 5.0)
                self.assertIn(st["state"], ("idle", "preempted"))

                st_manual = ctrl.pause_and_wait(timeout_s=5.0, manual=True)
                self.assertEqual(st_manual["state"], "idle")
                ctrl.resume(clear_manual=True)
            finally:
                ctrl.shutdown()

            # Regression: _run_preemptible replaces leading nice -n 10 without stripping -n or 10 inside command args
            ctrl2 = IdleFuzzerController(cfg, can_run_fn=lambda: (False, "", ""))
            try:
                captured_cmds: list[list[str]] = []

                class _FakePopen:
                    def __init__(self, cmd, **_kw):
                        captured_cmds.append(list(cmd))
                        self.pid = 999
                        self.returncode = 0

                    def poll(self):
                        return 0

                    def communicate(self, timeout=None):
                        return ("", None)

                with mock.patch("bitcoin_audit_worker.fuzz_deep_runner.os.name", "posix"), \
                     mock.patch("bitcoin_audit_worker.dynamic_runner.os.name", "posix"), \
                     mock.patch("bitcoin_audit_worker.fuzz_deep_runner.shutil.which", return_value="/usr/bin/nice"), \
                     mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("nice", "ionice") else None), \
                     mock.patch("bitcoin_audit_worker.fuzz_deep_runner.subprocess.Popen", side_effect=_FakePopen):
                    ctrl2._run_preemptible(
                        ["fuzz", "-n", "10", "-runs=10"],
                        cwd=root,
                        env={},
                        timeout_s=5.0,
                    )
                self.assertEqual(
                    captured_cmds[0],
                    ["nice", "-n", "19", "ionice", "-c", "3", "fuzz", "-n", "10", "-runs=10"],
                )
            finally:
                ctrl2.shutdown()

            # Test eval_harness functional_script & fuzz_inputs
            with _sandbox_safe_file_transport(upstream, pr_sha):
                script = b"import os\nassert 'BUILD_DIR' in os.environ\nprint('eval ok')\n"
                eval_res = run_eval_harness(
                    job_id="eval1",
                    repo_url=upstream.as_uri(),
                    head_sha=head_sha,
                    mode="functional_script",
                    target="mempool_limit",
                    timeout_s=30.0,
                    payload_bytes=script,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(eval_res["status"], "completed")
            self.assertTrue(eval_res["all_passed"])
            self.assertTrue(eval_res["eval_result"]["ok"])
            self.assertFalse(eval_res["eval_result"]["crashed"])
            # Isolated eval worktree must be cleaned up
            self.assertFalse((cfg.tmp_dir / "eval1_eval").exists())

            # fuzz_inputs fallback when /data/build-cov absent
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", return_value=(1, "==1==ERROR: AddressSanitizer: crash\n", False, 0.1)):
                fuzz_eval = run_eval_harness(
                    job_id="eval2",
                    repo_url=upstream.as_uri(),
                    head_sha=head_sha,
                    mode="fuzz_inputs",
                    target="tx_pool",
                    timeout_s=30.0,
                    payload_bytes=b"abc",
                    seed_blobs=[b"seed1", b"seed2"],
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(fuzz_eval["status"], "completed")
            self.assertFalse(fuzz_eval["all_passed"])
            self.assertTrue(fuzz_eval["eval_result"]["crashed"])
            self.assertEqual(fuzz_eval["eval_result"]["coverage_delta"]["lines_added"], 0)

    def test_fuzz_coverage_standalone_driver_args_and_multiline_segment_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "rpc"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            (seed_dir / "s0").write_bytes(b"seed")

            fuzz_cmds: list[list[str]] = []

            def fake_cov(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    fuzz_cmds.append(cmd_list)
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.1
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    # Multi-line executed block lines 10..13, then uncovered branch lines 14..15, then executed line 16
                    cov_payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{cfg.worktree_dir}/src/httprpc.cpp",
                                        "segments": [
                                            [10, 1, 7, True, True, False],
                                            [14, 1, 0, True, True, False],
                                            [16, 1, 3, True, False, False],
                                            [18, 2, 0, False, False, False],
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(cov_payload), False, 0.05
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov):
                cov_res, cov_map, cov_to = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["rpc"],
                    {"src/httprpc.cpp": {10, 11, 12, 13, 14, 15, 16, 17, 18}},
                    cfg,
                    job_id="cov_multi",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(cov_to)
            self.assertEqual(len(fuzz_cmds), 1)
            # Standalone build-cov binary must NOT receive libFuzzer -runs=1 flag
            self.assertNotIn("-runs=1", fuzz_cmds[0])
            # Interior lines 11, 12, 13, 17, 18 must be propagated as covered; 14 & 15 uncovered
            self.assertEqual(cov_map, {"src/httprpc.cpp": {10, 11, 12, 13, 16, 17, 18}})
            self.assertEqual(cov_res["changed_lines_covered"], 7)
            self.assertEqual(cov_res["uncovered_hunks"], [{"file": "src/httprpc.cpp", "lines": [14, 15]}])

    def test_fuzz_auto_budgeting_and_valgrind_seed_scaling(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import (
            _prepare_inline_seed_dir,
            compute_effective_fuzz_seconds,
            compute_valgrind_seeds_per_target,
        )

        self.assertEqual(FUZZ_SMOKE_TOTAL_BUDGET_S, 1500.0)
        # Normal PR with 4 targets keeps full requested 180s/target
        self.assertEqual(
            compute_effective_fuzz_seconds(180, 4, workers=2, remaining_s=2400.0, reserve_downstream=True),
            180,
        )
        # Wide 25-target PR even with huge 9000s overall timeout stays capped (~25 min wall budget -> 105s/target)
        eff_25_big_rem = compute_effective_fuzz_seconds(180, 25, workers=2, remaining_s=4738.0, reserve_downstream=True)
        self.assertGreaterEqual(eff_25_big_rem, 95)
        self.assertLessEqual(eff_25_big_rem, 115)
        # Wide 28-target header PR at jobs=1 scales down smoothly within total wall budget (~38s/target)
        eff_28_j1 = compute_effective_fuzz_seconds(180, 28, workers=1, remaining_s=2460.0, reserve_downstream=True)
        self.assertLess(eff_28_j1, 180)
        self.assertGreaterEqual(eff_28_j1, 30)
        self.assertLessEqual(eff_28_j1, 45)
        # Same 28 targets at jobs=2 increases per-target live fuzz time (~92s/target)
        eff_28_j2 = compute_effective_fuzz_seconds(180, 28, workers=2, remaining_s=2460.0, reserve_downstream=True)
        self.assertGreater(eff_28_j2, eff_28_j1)
        self.assertLessEqual(eff_28_j2, 105)
        # Tight remaining time still floors at 15s (or 5s when <60s left)
        self.assertEqual(
            compute_effective_fuzz_seconds(180, 40, workers=1, remaining_s=120.0, reserve_downstream=True),
            15,
        )
        self.assertEqual(
            compute_effective_fuzz_seconds(180, 40, workers=1, remaining_s=30.0, reserve_downstream=True),
            5,
        )
        # Valgrind seeds per target stay 64 for <=10 targets, scale down smoothly for >10 targets, floor 16
        self.assertEqual(compute_valgrind_seeds_per_target(1), 64)
        self.assertEqual(compute_valgrind_seeds_per_target(10), 64)
        self.assertEqual(compute_valgrind_seeds_per_target(28), 22)
        self.assertEqual(compute_valgrind_seeds_per_target(100), 16)

        # Inline seed corpus cap: small corpus returned as-is; oversized corpus stages smallest seeds
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            small_dir = root / "small"
            small_dir.mkdir()
            for idx in range(5):
                (small_dir / f"s{idx}").write_bytes(b"x" * 10)
            self.assertEqual(
                _prepare_inline_seed_dir(small_dir, root / "stage_small", target="t1", max_seeds=10, max_bytes=1000),
                small_dir,
            )

            big_dir = root / "big"
            big_dir.mkdir()
            for idx in range(12):
                (big_dir / f"seed_{idx:02d}").write_bytes(b"a" * ((idx + 1) * 10))
            staged = _prepare_inline_seed_dir(big_dir, root / "stage_big", target="cmpctblock", max_seeds=5, max_bytes=100)
            self.assertEqual(staged, root / "stage_big")
            staged_names = sorted(p.name for p in staged.iterdir())
            # Smallest sizes: 10 + 20 + 30 + 40 = 100 bytes (4 files, fifth would be 150 > 100)
            self.assertEqual(staged_names, ["seed_00", "seed_01", "seed_02", "seed_03"])

    def test_stage_a_max_len_diff_scoped_checkaddrman_and_iwyu_high_risk_guard(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _is_iwyu_or_comment_only_diff
        from bitcoin_audit_worker.fuzz_deep_runner import _pr_touches_addrman
        from bitcoin_audit_worker.git_sync import run_git

        # 1. Diff-scoped addrman detection
        self.assertTrue(_pr_touches_addrman(None))
        self.assertTrue(_pr_touches_addrman(["src/addrman.cpp"]))
        self.assertTrue(_pr_touches_addrman(["src/netaddress.h"]))
        self.assertFalse(_pr_touches_addrman(["src/merkleblock.h", "src/chain.h"]))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                fuzz_crashes_dir=root / "fuzz_crashes",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_build_dir / "bin" / "fuzz").write_text("", encoding="utf-8")
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "addrman"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (seed_dir / "s0").write_bytes(b"abc")
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

            captured_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                captured_cmds.append(list(cmd))
                return 0, "Done 10 runs in 0 second(s)\n", False, 0.05

            # Stage A includes -max_len=65536 and omits --checkaddrman=5 when PR didn't touch addrman
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                res, to = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["addrman"],
                    seconds_per_target=60,
                    head_sha="a" * 40,
                    fuzz_bin=cfg.fuzz_build_dir / "bin" / "fuzz",
                    config=cfg,
                    job_id="am_skip",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                    changed_files=["src/merkleblock.h", "src/chain.h"],
                )
            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertEqual(DynamicConfig().fuzz_timeout_s, 1200.0)
            self.assertFalse(any("-runs=1" in c for c in captured_cmds))
            fuzz_cmd = next(c for c in captured_cmds if any(a.startswith("-max_total_time=") for a in c))
            self.assertIn("-max_len=65536", fuzz_cmd)
            self.assertNotIn("--checkaddrman=5", fuzz_cmd)

            # 2. _is_iwyu_or_comment_only_diff distinguishes pure IWYU from real consensus constant edits
            repo = root / "iwyu_repo"
            repo.mkdir()
            run_git(["init"], cwd=repo)
            run_git(["config", "user.name", "Test"], cwd=repo)
            run_git(["config", "user.email", "t@example.com"], cwd=repo)
            (repo / "src").mkdir()
            (repo / "src" / "chain.h").write_text(
                "#include <consensus/params.h>\nstatic constexpr int MAX_X = 10;\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=repo)
            run_git(["commit", "-m", "base"], cwd=repo)
            sha_base = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            # Pure IWYU change -> True (skips 180s escalation)
            (repo / "src" / "chain.h").write_text(
                "#include <util/check.h>\nnamespace Consensus {\nstruct Params;\n}\nstatic constexpr int MAX_X = 10;\n",
                encoding="utf-8",
            )
            run_git(["commit", "-am", "iwyu"], cwd=repo)
            sha_iwyu = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
            self.assertTrue(_is_iwyu_or_comment_only_diff(repo, sha_base, sha_iwyu, ["src/chain.h"]))

            # Consensus constant edit -> False (keeps 180s deep fuzzing)
            (repo / "src" / "chain.h").write_text(
                "#include <util/check.h>\nnamespace Consensus {\nstruct Params;\n}\nstatic constexpr int MAX_X = 20;\n",
                encoding="utf-8",
            )
            run_git(["commit", "-am", "const change"], cwd=repo)
            sha_const = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
            self.assertFalse(_is_iwyu_or_comment_only_diff(repo, sha_base, sha_const, ["src/chain.h"]))

    def test_reachability_helpers_and_per_target_prefilter(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import (
            expand_reachability_files,
            find_directly_relevant_fuzz_targets,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            (wt / "src" / "wallet" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "wallet" / "sqlite.h").write_text("struct SQLiteStatement {};\n", encoding="utf-8")
            (wt / "src" / "wallet" / "sqlite.cpp").write_text("int f() { return 1; }\n", encoding="utf-8")
            (wt / "src" / "wallet" / "test" / "fuzz" / "sqlite_direct.cpp").write_text(
                '#include <wallet/sqlite.h>\nFUZZ_TARGET(sqlite_direct) {}\n',
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "dbwrapper.cpp").write_text(
                '#include <dbwrapper.h>\nFUZZ_TARGET(dbwrapper) {}\n',
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "modified_fuzz.cpp").write_text(
                'FUZZ_TARGET(modified_target) {}\n',
                encoding="utf-8",
            )

            # Header-only edit pairs with sibling .cpp when present
            expanded = expand_reachability_files(["src/wallet/sqlite.h"], wt)
            self.assertEqual(expanded, {"src/wallet/sqlite.h", "src/wallet/sqlite.cpp"})

            # Direct #include of changed header + directly modified fuzz .cpp are pinned
            pinned = find_directly_relevant_fuzz_targets(
                wt,
                ["src/wallet/sqlite.h", "src/test/fuzz/modified_fuzz.cpp"],
                ["sqlite_direct", "dbwrapper", "modified_target"],
            )
            self.assertEqual(pinned, {"sqlite_direct", "modified_target"})

            # Per-target pre-filter: reachable kept, 0-hit filtered out, timed-out fails open
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_jobs=2,
            )
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            seen_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "reachable_t\nunreachable_t\nuncertain_t\n", False, 0.01
                if env and env.get("LLVM_PROFILE_FILE"):
                    tgt = env.get("FUZZ", "")
                    if tgt == "uncertain_t":
                        return 124, "", True, 0.2
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    out_p = Path(cmd_list[cmd_list.index("-o") + 1])
                    out_p.write_bytes(b"profdata")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    prof_arg = next(a for a in cmd_list if a.startswith("-instr-profile="))
                    if "-summary-only" in cmd_list:
                        prof_name = Path(prof_arg.split("=", 1)[1]).name
                        if prof_name == "reachable_t.profdata":
                            cov_json = {
                                "data": [
                                    {
                                        "files": [
                                            {
                                                "filename": f"{wt}/src/wallet/sqlite.cpp",
                                                "summary": {"lines": {"count": 10, "covered": 4}},
                                            }
                                        ]
                                    }
                                ]
                            }
                        else:
                            cov_json = {
                                "data": [
                                    {
                                        "files": [
                                            {
                                                "filename": f"{wt}/src/dbwrapper.cpp",
                                                "summary": {"lines": {"count": 20, "covered": 12}},
                                            },
                                            {
                                                "filename": f"{wt}/src/wallet/sqlite.cpp",
                                                "summary": {"lines": {"count": 10, "covered": 0}},
                                            },
                                        ]
                                    }
                                ]
                            }
                        return 0, json.dumps(cov_json), False, 0.01
                    merged_json = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{wt}/src/wallet/sqlite.cpp",
                                        "segments": [
                                            [1, 1, 3, True, True, False],
                                            [2, 1, 0, True, True, False],
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(merged_json), False, 0.01
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                fc_res, cov_map, fc_to = run_fuzz_coverage(
                    wt,
                    ["reachable_t", "unreachable_t", "uncertain_t"],
                    {"src/wallet/sqlite.cpp": {1, 2}},
                    cfg,
                    job_id="pf1",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                    reachability_files=sorted(expanded),
                )

            self.assertTrue(fc_to)
            self.assertTrue(fc_res["ran"])
            self.assertTrue(fc_res["prefilter_complete"])
            self.assertEqual(fc_res["targets_checked"], ["reachable_t", "unreachable_t", "uncertain_t"])
            self.assertEqual(fc_res["targets_reaching_changed_files"], ["reachable_t", "uncertain_t"])
            self.assertEqual(fc_res["targets_filtered_out"], ["unreachable_t"])
            self.assertEqual(fc_res["target_hits"], {"reachable_t": 4, "unreachable_t": 0})
            self.assertEqual(cov_map, {"src/wallet/sqlite.cpp": {1}})

            # skip_build=True must skip cmake configure and cmake --build
            seen_cmds.clear()
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                fc_post, _, _ = run_fuzz_coverage(
                    wt,
                    ["reachable_t"],
                    {"src/wallet/sqlite.cpp": {1, 2}},
                    cfg,
                    job_id="pf1_post",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                    skip_build=True,
                )
            self.assertTrue(fc_post["ran"])
            self.assertFalse(any(c[:1] == ["cmake"] for c in seen_cmds))

    def test_deep_fuzz_records_new_seed_files_and_valgrind_new_seeds_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                valgrind_build_dir=root / "build-valgrind",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                fuzz_crashes_dir=root / "fuzz_crashes",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            static_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            static_dir.mkdir(parents=True, exist_ok=True)
            (static_dir / "static_seed").write_bytes(b"static0")

            disc_tx = cfg.fuzz_discovered_dir / "tx_pool"
            disc_tx.mkdir(parents=True, exist_ok=True)
            (disc_tx / "old_seed").write_bytes(b"old0")

            # 1. run_deep_fuzz() records ONLY newly merged filenames (excludes pre-existing old_seed)
            def fake_deep(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    work_dir = next(Path(a) for a in cmd_list if "work" in a and not a.startswith("-"))
                    (work_dir / "cand1").write_bytes(b"new1")
                    return 0, "Done 100 runs in 1 second(s)\n", False, 0.2
                if "-merge=1" in cmd_list:
                    d_dir = Path(cmd_list[cmd_list.index("-prefer_small=1") + 1])
                    (d_dir / "fresh_b").write_bytes(b"bb")
                    (d_dir / "fresh_a").write_bytes(b"a")
                    return 0, "", False, 0.1
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_deep):
                fz_res, fz_to = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    seconds_per_target=60,
                    head_sha="c" * 40,
                    fuzz_bin=cfg.fuzz_build_dir / "bin" / "fuzz",
                    config=cfg,
                    job_id="new_seeds_rec",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(fz_to)
            self.assertTrue(fz_res["ok"])
            r0 = fz_res["results"][0]
            self.assertEqual(r0["new_seeds_merged"], 2)
            self.assertEqual(r0["new_seed_files"], ["fresh_a", "fresh_b"])

            # 2. run_valgrind_fuzz with 0 new seeds skips BEFORE building valgrind_build_dir
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess") as m_sub:
                vg_skip, vg_skip_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool", "script"],
                    cfg,
                    job_id="vg_skip0",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                    new_seeds_by_target={"tx_pool": [], "script": ["   "]},
                )
            m_sub.assert_not_called()
            self.assertFalse(vg_skip_to)
            self.assertFalse(vg_skip["ran"])
            self.assertTrue(vg_skip["ok"])
            self.assertTrue(vg_skip["new_seeds_only"])
            self.assertIn("0 new seeds", vg_skip["skip_reason"])
            self.assertFalse(cfg.valgrind_build_dir.exists())

            # 3. run_valgrind_fuzz with new_seeds_by_target replays ONLY newly discovered seeds
            #    and sanitizes entries (ignoring '.', '..', path prefixes, and missing files)
            outside_dir = cfg.fuzz_discovered_dir / "etc"
            outside_dir.mkdir(parents=True, exist_ok=True)
            (outside_dir / "passwd").write_bytes(b"evil")
            (disc_tx / "fresh_a").write_bytes(b"a")
            (disc_tx / "fresh_b").write_bytes(b"bb")

            replayed_names: list[list[str]] = []

            def fake_vg(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\nscript\n", False, 0.02
                if cmd_list[0] == "valgrind":
                    subset_dir = Path(cmd_list[-1])
                    replayed_names.append(sorted(p.name for p in subset_dir.iterdir() if p.is_file()))
                    return 0, "", False, 0.1
                return 0, "", False, 0.02

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg):
                vg_new, vg_new_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool", "script"],
                    cfg,
                    job_id="vg_new_only",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                    new_seeds_by_target={
                        "tx_pool": ["fresh_a", "../etc/passwd", ".", "..", "sub/fresh_b", "missing_seed", "fresh_a"],
                        "script": [],
                    },
                )
            self.assertFalse(vg_new_to)
            self.assertTrue(vg_new["ran"])
            self.assertTrue(vg_new["ok"])
            self.assertTrue(vg_new["new_seeds_only"])
            self.assertEqual(len(vg_new["results"]), 1)
            self.assertEqual(vg_new["results"][0]["target"], "tx_pool")
            self.assertEqual(vg_new["results"][0]["seeds_checked"], 2)
            self.assertEqual(replayed_names, [["000_fresh_a", "001_fresh_b"]])

            # 4. Vanished new seeds edge case: no valgrind subprocess invocation, seeds_checked=0
            replayed_names.clear()
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg):
                vg_vanished, vg_van_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_vanished",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                    new_seeds_by_target={"tx_pool": ["vanished_seed"]},
                )
            self.assertFalse(vg_van_to)
            self.assertTrue(vg_vanished["ran"])
            self.assertTrue(vg_vanished["ok"])
            self.assertTrue(vg_vanished["new_seeds_only"])
            self.assertEqual(vg_vanished["results"][0]["seeds_checked"], 0)
            self.assertEqual(replayed_names, [])

            # 5. Standalone fallback (new_seeds_by_target=None) replays static + discovered seeds
            replayed_names.clear()
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg):
                vg_all, vg_all_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_full",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                    new_seeds_by_target=None,
                )
            self.assertFalse(vg_all_to)
            self.assertTrue(vg_all["ran"])
            self.assertTrue(vg_all["ok"])
            self.assertFalse(vg_all["new_seeds_only"])
            # static_seed + old_seed + fresh_a + fresh_b = 4
            self.assertEqual(vg_all["results"][0]["seeds_checked"], 4)
            self.assertEqual(len(replayed_names[0]), 4)

    def test_select_top_fuzz_smoke_targets_and_adaptive_slow_seed_cap(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import (
            MAX_FUZZ_SMOKE_TARGETS,
            SLOW_INLINE_CORPUS_SEEDS,
            select_top_fuzz_smoke_targets,
        )

        # 1. Under cap -> unchanged order
        small = [f"t{i}" for i in range(5)]
        kept_s, def_s = select_top_fuzz_smoke_targets(small, max_targets=12)
        self.assertEqual(kept_s, small)
        self.assertEqual(def_s, [])

        # 2. Over cap -> modified fuzzers > pinned > highest diff hits
        many = [f"t{i}" for i in range(20)]
        hits = {f"t{i}": i for i in range(20)}
        kept, deferred = select_top_fuzz_smoke_targets(
            many,
            modified_fuzz_targets={"t0"},
            pinned_targets={"t1"},
            target_hits=hits,
            max_targets=MAX_FUZZ_SMOKE_TARGETS,
        )
        self.assertEqual(len(kept), MAX_FUZZ_SMOKE_TARGETS)
        self.assertEqual(len(deferred), 8)
        self.assertIn("t0", kept)
        self.assertIn("t1", kept)
        # Highest hit targets t19..t10 (10 of them) + t0 + t1 = 12
        for high_i in range(10, 20):
            self.assertIn(f"t{high_i}", kept)
        for low_i in range(2, 10):
            self.assertIn(f"t{low_i}", deferred)

        # 3. Adaptive seed cap trims slow coverage-replay target to 200 seeds while keeping fast target at full corpus
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            for tgt in ("slow_db", "fast_rpc"):
                sdir = cfg.fuzz_corpora_dir / "fuzz_corpora" / tgt
                sdir.mkdir(parents=True, exist_ok=True)
                for idx in range(300):
                    (sdir / f"seed_{idx:03d}").write_bytes(b"x")

            staged_counts: dict[str, int] = {}

            def fake_fuzz(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    # Last positional arg is the seed corpus directory
                    seed_arg = Path(cmd_list[-1])
                    staged_counts[tgt] = sum(1 for p in seed_arg.iterdir() if p.is_file())
                    return 0, "Done 100 runs in 1 second(s)\n", False, 1.0
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fuzz):
                res, to = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["slow_db", "fast_rpc"],
                    seconds_per_target=60,
                    head_sha="a" * 40,
                    fuzz_bin=cfg.fuzz_build_dir / "bin" / "fuzz",
                    config=cfg,
                    job_id="adapt1",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                    target_replay_s={"slow_db": 45.0, "fast_rpc": 2.5},
                )
            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertEqual(staged_counts["slow_db"], SLOW_INLINE_CORPUS_SEEDS)
            self.assertEqual(staged_counts["fast_rpc"], 300)

    def test_fuzz_coverage_silent_drop_warnings_and_quiet_disabled(self) -> None:
        import logging

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

            expected_keys = {
                "ran",
                "ok",
                "timed_out",
                "elapsed_s",
                "changed_lines_total",
                "changed_lines_covered",
                "coverage_pct",
                "uncovered_hunks",
                "targets_checked",
                "targets_reaching_changed_files",
                "targets_filtered_out",
                "target_hits",
                "target_replay_s",
                "prefilter_complete",
                "error",
            }

            # 1. Quiet when disabled or empty inputs (no warning emitted)
            cfg_off = DynamicConfig(
                worktree_dir=cfg.worktree_dir,
                build_dir=cfg.build_dir,
                tmp_dir=cfg.tmp_dir,
                fuzz_coverage_enabled=False,
            )
            cov_logger = logging.getLogger("bitcoin_audit_worker.fuzz_deep")
            with self.assertNoLogs(cov_logger, level="WARNING"):
                r_off, _, to_off = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg_off,
                    job_id="cov_off",
                    deadline=time.monotonic() + 30.0,
                )
            self.assertFalse(r_off["ran"])
            self.assertFalse(to_off)
            self.assertEqual(set(r_off.keys()), expected_keys)
            self.assertNotIn("skipped", r_off)

            # 2. Configure failure logs explicit warning
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                return_value=(1, "cmake error: missing clang", False, 0.1),
            ):
                with self.assertLogs(cov_logger, level="WARNING") as cm_cfg:
                    r_cfg, _, _ = run_fuzz_coverage(
                        cfg.worktree_dir,
                        ["tx_pool"],
                        {"src/txmempool.cpp": {10}},
                        cfg,
                        job_id="cov_cfg_fail",
                        deadline=time.monotonic() + 30.0,
                        corpora_lock=threading.Lock(),
                    )
            self.assertFalse(r_cfg["ran"])
            self.assertTrue(any("fuzz_coverage aborted:" in msg and "cmake configure" in msg for msg in cm_cfg.output))

            # 3. Missing profraw files logs explicit warning
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                return_value=(0, "", False, 0.05),
            ):
                with self.assertLogs(cov_logger, level="WARNING") as cm_profraw:
                    r_pr, _, _ = run_fuzz_coverage(
                        cfg.worktree_dir,
                        ["tx_pool"],
                        {"src/txmempool.cpp": {10}},
                        cfg,
                        job_id="cov_no_profraw",
                        deadline=time.monotonic() + 30.0,
                        corpora_lock=threading.Lock(),
                        skip_build=True,
                    )
            self.assertFalse(r_pr["ran"])
            self.assertTrue(any("fuzz_coverage aborted:" in msg and "profraw" in msg for msg in cm_profraw.output))

            # 4. llvm-profdata unavailable (OSError) logs explicit warning
            def fake_missing_profdata(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    raise FileNotFoundError("llvm-profdata not found")
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_missing_profdata):
                with self.assertLogs(cov_logger, level="WARNING") as cm_pd:
                    r_pd, _, _ = run_fuzz_coverage(
                        cfg.worktree_dir,
                        ["tx_pool"],
                        {"src/txmempool.cpp": {10}},
                        cfg,
                        job_id="cov_no_pd",
                        deadline=time.monotonic() + 30.0,
                        corpora_lock=threading.Lock(),
                        skip_build=True,
                    )
            self.assertFalse(r_pd["ran"])
            self.assertTrue(any("fuzz_coverage aborted:" in msg and "llvm-profdata" in msg for msg in cm_pd.output))

            # 5. llvm-cov JSON parse failure logs explicit warning
            def fake_bad_json(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    return 0, "{not-valid-json", False, 0.05
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_bad_json):
                with self.assertLogs(cov_logger, level="WARNING") as cm_json:
                    r_js, _, _ = run_fuzz_coverage(
                        cfg.worktree_dir,
                        ["tx_pool"],
                        {"src/txmempool.cpp": {10}},
                        cfg,
                        job_id="cov_bad_json",
                        deadline=time.monotonic() + 30.0,
                        corpora_lock=threading.Lock(),
                        skip_build=True,
                    )
            self.assertFalse(r_js["ran"])
            self.assertTrue(any("fuzz_coverage aborted:" in msg and "JSON" in msg for msg in cm_json.output))
            self.assertTrue(any("[job cov_bad_]" in msg for msg in cm_json.output))

    def test_llvm_cov_export_scopes_changed_files_tolerates_stderr_and_preserves_prefilter(self) -> None:
        import logging

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            (wt / "src" / "rpc").mkdir(parents=True)
            req_cpp = wt / "src" / "rpc" / "request.cpp"
            req_cpp.write_text("int parse() { return 0; }\n", encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
            )
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

            # 1. Scoped llvm-cov export flags + positional source filter + stderr warning tolerance
            export_cmds: list[list[str]] = []

            def fake_scoped(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, max_capture_bytes=None):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    export_cmds.append(cmd_list)
                    payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": str(req_cpp),
                                        "segments": [[1, 1, 5, True, True, False]],
                                    }
                                ]
                            }
                        ]
                    }
                    # Simulate merged stderr warning preceding top-level JSON
                    out = "warning: 2 functions have mismatched data\n" + json.dumps(payload) + "\n"
                    return 0, out, False, 0.01
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_scoped):
                res, cov_map, to = run_fuzz_coverage(
                    wt,
                    ["rpc"],
                    {"src/rpc/request.cpp": {1}},
                    cfg,
                    job_id="7b00a34fabcd",
                    deadline=time.monotonic() + 60.0,
                    corpora_lock=threading.Lock(),
                    skip_build=True,
                )
            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertEqual(res["changed_lines_covered"], 1)
            self.assertEqual(cov_map, {"src/rpc/request.cpp": {1}})
            self.assertEqual(len(export_cmds), 1)
            cmd0 = export_cmds[0]
            self.assertIn("-skip-expansions", cmd0)
            self.assertIn("-skip-functions", cmd0)
            self.assertEqual(cmd0[-1], str(req_cpp))
            # Binary precedes positional source filter
            self.assertLess(cmd0.index(str(cfg.cov_build_dir / "bin" / "fuzz")), cmd0.index(str(req_cpp)))

            # 2. Fallback to unfiltered -skip-expansions -skip-functions when source-filtered export exits non-zero
            fb_cmds: list[list[str]] = []

            def fake_fallback(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, max_capture_bytes=None):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    fb_cmds.append(cmd_list)
                    if str(req_cpp) in cmd_list:
                        return 1, "error: No coverage data found", False, 0.01
                    return 0, json.dumps({"data": [{"files": []}]}), False, 0.01
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fallback):
                res_fb, _, _ = run_fuzz_coverage(
                    wt,
                    ["rpc"],
                    {"src/rpc/request.cpp": {1}},
                    cfg,
                    job_id="fb123456",
                    deadline=time.monotonic() + 60.0,
                    corpora_lock=threading.Lock(),
                    skip_build=True,
                )
            self.assertTrue(res_fb["ran"])
            self.assertEqual(len(fb_cmds), 2)
            self.assertIn(str(req_cpp), fb_cmds[0])
            self.assertNotIn(str(req_cpp), fb_cmds[1])
            self.assertIn("-skip-expansions", fb_cmds[1])
            self.assertIn("-skip-functions", fb_cmds[1])

            # 3. Pre-filter reachability results are preserved even if merged export fails JSON parsing
            def fake_prefilter_ok_merged_truncated(
                cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, max_capture_bytes=None
            ):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.01
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    if "-summary-only" in cmd_list:
                        prof_arg = next(a for a in cmd_list if a.startswith("-instr-profile="))
                        hits = 3 if Path(prof_arg.split("=", 1)[1]).name == "rpc.profdata" else 0
                        return (
                            0,
                            json.dumps(
                                {
                                    "data": [
                                        {
                                            "files": [
                                                {
                                                    "filename": str(req_cpp),
                                                    "summary": {"lines": {"count": 10, "covered": hits}},
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ),
                            False,
                            0.01,
                        )
                    # Truncated mid-JSON tail matching real Extra data: line 1 column 2 (char 1)
                    return 0, '0,true,false],["x":1]}', False, 0.01
                return 0, "", False, 0.01

            cov_logger = logging.getLogger("bitcoin_audit_worker.fuzz_deep")
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                side_effect=fake_prefilter_ok_merged_truncated,
            ):
                with self.assertLogs(cov_logger, level="WARNING") as cm_trunc:
                    res_pf, cov_map_pf, _ = run_fuzz_coverage(
                        wt,
                        ["rpc", "string"],
                        {"src/rpc/request.cpp": {1}},
                        cfg,
                        job_id="7b00a34f9999",
                        deadline=time.monotonic() + 60.0,
                        corpora_lock=threading.Lock(),
                        reachability_files=["src/rpc/request.cpp"],
                        skip_build=True,
                    )
            self.assertTrue(res_pf["ran"])
            self.assertTrue(res_pf["prefilter_complete"])
            self.assertEqual(res_pf["targets_checked"], ["rpc", "string"])
            self.assertEqual(res_pf["targets_reaching_changed_files"], ["rpc"])
            self.assertEqual(res_pf["targets_filtered_out"], ["string"])
            self.assertEqual(cov_map_pf, {})
            self.assertIn("JSON parse error", res_pf["error"])
            self.assertTrue(any("[job 7b00a34f] fuzz_coverage aborted:" in m for m in cm_trunc.output))

    def test_discovered_corpus_compaction_preserves_crashes_and_fails_safe(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import _compact_discovered_corpus

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            tmp_dir = root / "tmp"
            tmp_dir.mkdir()
            disc = root / "discovered" / "rpc"
            disc.mkdir(parents=True)
            fuzz_bin = root / "build-fuzz" / "bin" / "fuzz"

            for idx in range(5):
                (disc / f"seed_{idx}").write_bytes(b"a" * (idx + 10))
            crash_art = disc / "crash_deadbeef"
            crash_art.write_bytes(b"CRASH_BYTES")

            # 1. Below thresholds -> no-op, zero subprocess calls
            seen: list[list[str]] = []

            def _noop_run(cmd, cwd, env, timeout_s):
                seen.append(cmd)
                return 0, "", False

            self.assertEqual(
                _compact_discovered_corpus(
                    fuzz_bin,
                    disc,
                    wt,
                    {"FUZZ": "rpc"},
                    target="rpc",
                    tmp_parent=tmp_dir,
                    max_files=5,
                    max_bytes=1024,
                    run_fn=_noop_run,
                ),
                (5, 5),
            )
            self.assertEqual(seen, [])

            # 2. Timeout / failure / empty output -> 100% fail-safe (zero seeds removed)
            for rc_val, aborted_val in ((0, True), (1, False), (0, False)):
                res = _compact_discovered_corpus(
                    fuzz_bin,
                    disc,
                    wt,
                    {"FUZZ": "rpc"},
                    target="rpc",
                    tmp_parent=tmp_dir,
                    max_files=3,
                    max_bytes=1024,
                    run_fn=lambda cmd, cwd, env, to, r=rc_val, a=aborted_val: (r, "", a),
                )
                self.assertEqual(res, (5, 5))
                self.assertEqual(len(list(disc.iterdir())), 6)
                self.assertTrue(crash_art.is_file())

            # 3. Clean set-cover merge removes only redundant non-crash seeds & never passes crash_* into input
            seen_in_names: list[str] = []

            def _fake_compact(cmd, cwd, env, timeout_s):
                self.assertIn("-merge=1", cmd)
                self.assertIn("-set_cover_merge=1", cmd)
                out_dir = Path(cmd[-2])
                in_dir = Path(cmd[-1])
                seen_in_names.extend(sorted(p.name for p in in_dir.iterdir()))
                (out_dir / "seed_0").write_bytes(b"a" * 10)
                (out_dir / "seed_2").write_bytes(b"a" * 12)
                return 0, "", False

            before_c, after_c = _compact_discovered_corpus(
                fuzz_bin,
                disc,
                wt,
                {"FUZZ": "rpc"},
                target="rpc",
                tmp_parent=tmp_dir,
                max_files=3,
                max_bytes=1024,
                run_fn=_fake_compact,
            )
            self.assertEqual((before_c, after_c), (5, 2))
            self.assertNotIn("crash_deadbeef", seen_in_names)
            self.assertEqual(
                sorted(p.name for p in disc.iterdir()),
                ["crash_deadbeef", "seed_0", "seed_2"],
            )

    def test_per_seed_slow_target_cap_and_discovered_inline_staging(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import (
            MAX_INLINE_CORPUS_SEEDS,
            MAX_INLINE_DISCOVERED_SEEDS,
            SLOW_INLINE_CORPUS_SEEDS,
            _compute_eff_inline_seed_cap,
        )

        # Fast target with big corpus (tx_pool: 3.0s / 2000 seeds = 1.5 ms/seed) keeps full 1000 cap
        cap_fast, ms_fast = _compute_eff_inline_seed_cap(3.0, 2000)
        self.assertEqual(cap_fast, MAX_INLINE_CORPUS_SEEDS)
        self.assertAlmostEqual(ms_fast, 1.5, places=2)

        # Slow full-node target (process_message: 4.8s / 1338 seeds = 3.59 ms/seed) drops to 200
        cap_slow, ms_slow = _compute_eff_inline_seed_cap(4.8, 1338)
        self.assertEqual(cap_slow, SLOW_INLINE_CORPUS_SEEDS)
        self.assertGreater(ms_slow, 3.5)

        # Below min wall seconds (2.5s) stays uncapped even on tiny seed count
        cap_tiny, _ = _compute_eff_inline_seed_cap(2.5, 300)
        self.assertEqual(cap_tiny, MAX_INLINE_CORPUS_SEEDS)

        # End-to-end: fast tx_pool keeps 1000 qa seeds & caps oversized discovered_dir to 1000 (skipping crash_*),
        # while slow process_message (3.5s / 500 seeds = 7.0 ms/seed) caps qa seeds to 200.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

            pm_seed = cfg.fuzz_corpora_dir / "fuzz_corpora" / "process_message"
            pm_seed.mkdir(parents=True, exist_ok=True)
            for idx in range(500):
                (pm_seed / f"pm_{idx:04d}").write_bytes(b"p")

            tx_seed = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            tx_seed.mkdir(parents=True, exist_ok=True)
            for idx in range(1050):
                (tx_seed / f"tx_{idx:04d}").write_bytes(b"t")

            tx_disc = cfg.fuzz_discovered_dir / "tx_pool"
            tx_disc.mkdir(parents=True, exist_ok=True)
            for idx in range(1050):
                (tx_disc / f"disc_{idx:04d}").write_bytes(b"d")
            (tx_disc / "crash_saved").write_bytes(b"c")

            seen_replay_counts: dict[str, list[int]] = {}
            seen_crash_in_replay: list[bool] = []

            def fake_fuzz(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    # Positional dirs after flags: [work_corpus, staged_qa, (optional) staged_disc]
                    pos_dirs = [Path(a) for a in cmd_list[1:] if not a.startswith("-")]
                    replay_only = pos_dirs[1:]
                    seen_replay_counts[tgt] = [
                        sum(1 for p in d.iterdir() if p.is_file()) for d in replay_only
                    ]
                    seen_crash_in_replay.append(
                        any(
                            p.name.startswith("crash_")
                            for d in replay_only
                            for p in d.iterdir()
                        )
                    )
                    return 0, "Done 100 runs in 1 second(s)\n", False, 1.0
                # Compaction call returns non-zero here so on-disk files remain untouched
                return 1, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fuzz):
                res, to = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["process_message", "tx_pool"],
                    seconds_per_target=60,
                    head_sha="a" * 40,
                    fuzz_bin=cfg.fuzz_build_dir / "bin" / "fuzz",
                    config=cfg,
                    job_id="adapt_ms",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                    target_replay_s={"process_message": 3.5, "tx_pool": 3.0},
                )
            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertEqual(seen_replay_counts["process_message"], [SLOW_INLINE_CORPUS_SEEDS])
            self.assertEqual(
                seen_replay_counts["tx_pool"],
                [MAX_INLINE_CORPUS_SEEDS, MAX_INLINE_DISCOVERED_SEEDS],
            )
            self.assertFalse(any(seen_crash_in_replay))
            self.assertTrue((tx_disc / "crash_saved").is_file())

    def test_idle_fuzzer_status_caches_discovered_seeds_async_and_crashes_by_mtime(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import (
            IdleFuzzerController,
            _count_discovered_seeds,
            _save_private_crash,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disc_dir = root / "fuzz_discovered"
            (disc_dir / "tx_pool").mkdir(parents=True)
            (disc_dir / "process_message").mkdir(parents=True)
            for i in range(3):
                (disc_dir / "tx_pool" / f"s{i}").write_bytes(b"a")
            for i in range(2):
                (disc_dir / "process_message" / f"p{i}").write_bytes(b"b")
            self.assertEqual(_count_discovered_seeds(disc_dir), 5)
            self.assertEqual(_count_discovered_seeds(root / "missing_dir"), 0)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                fuzz_discovered_dir=disc_dir,
                fuzz_crashes_dir=root / "fuzz_crashes",
                idle_fuzz_enabled=False,
            )
            ctrl = IdleFuzzerController(cfg)

            gate = threading.Event()
            started = threading.Event()
            seed_calls = 0

            def slow_count(path: Path) -> int:
                nonlocal seed_calls
                seed_calls += 1
                started.set()
                gate.wait(timeout=3.0)
                return _count_discovered_seeds(path)

            with mock.patch("bitcoin_audit_worker.fuzz_deep_runner._count_discovered_seeds", side_effect=slow_count):
                t0 = time.monotonic()
                st1 = ctrl.status()
                elapsed = time.monotonic() - t0
                # First call returns immediately without blocking on slow disk walk
                self.assertLess(elapsed, 0.5)
                self.assertEqual(st1["discovered_seeds_total"], 0)
                self.assertTrue(started.wait(timeout=2.0))
                # Concurrent status call while refresh is in-flight does not spawn a second walk
                _ = ctrl.status()
                gate.set()
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and ctrl.status()["discovered_seeds_total"] != 5:
                    time.sleep(0.02)
                self.assertEqual(ctrl.status()["discovered_seeds_total"], 5)
                self.assertEqual(seed_calls, 1)

            # Invalidation resets cached seed count
            ctrl.invalidate_discovered_cache()
            self.assertEqual(ctrl._discovered_seeds_cached, 0)
            self.assertEqual(ctrl._discovered_seeds_cached_at, 0.0)

            # Crash summary uses metadata signature: avoids re-parsing when unchanged, updates immediately on new crash
            with mock.patch(
                "bitcoin_audit_worker.fuzz_deep_runner.list_private_crashes",
                wraps=list_private_crashes,
            ) as spy_crashes:
                self.assertEqual(ctrl.status()["crashes_found"], 0)
                self.assertEqual(spy_crashes.call_count, 0)

                art = root / "crash_art.bin"
                art.write_bytes(b"\x01\x02")
                _save_private_crash(
                    fuzz_crashes_dir=cfg.fuzz_crashes_dir,
                    target="tx_pool",
                    commit_sha="a" * 40,
                    reproduced=True,
                    artifact_path=art,
                    repro_command="FUZZ=tx_pool ./fuzz crash_art.bin",
                    stack_tail="ERROR",
                )
                st_after = ctrl.status()
                self.assertEqual(st_after["crashes_found"], 1)
                self.assertEqual(spy_crashes.call_count, 1)
                # Second call with unchanged crash dir skips list_private_crashes
                st_again = ctrl.status()
                self.assertEqual(st_again["crashes_found"], 1)
                self.assertEqual(spy_crashes.call_count, 1)

    def test_fuzz_smoke_oom_guard_sequential_retry_nondet_oom_and_crash_preservation(self) -> None:
        import logging

        from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                fuzz_crashes_dir=root / "fuzz_crashes",
                tmp_dir=root / "tmp",
                fuzz_jobs=2,
                min_host_free_ram_gb=2,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin" / "fuzz").write_text("", encoding="utf-8")
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            for pre_tgt in ("t_ok", "t_oom", "t_nd_oom", "t_crash", "t_persist", "t_a", "t_b"):
                sdir = cfg.fuzz_corpora_dir / "fuzz_corpora" / pre_tgt
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "seed0").write_bytes(b"seed")
            fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"

            # 1. Parallel workers=2: t_oom hits OOM-GUARD after writing stale work/art files ->
            #    only t_oom is retried sequentially with clean work_corpus & art_dir and [retry 1/1] log.
            attempts: dict[str, int] = {"t_ok": 0, "t_oom": 0}
            retry_dirs_were_clean: list[bool] = []

            def fake_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    attempts[tgt] = attempts.get(tgt, 0) + 1
                    art_arg = next(a for a in cmd_list if a.startswith("-artifact_prefix="))
                    art_dir = Path(art_arg.split("=", 1)[1])
                    work_dir = next(Path(a) for a in cmd_list if "work" in a and not a.startswith("-"))
                    if tgt == "t_oom" and attempts[tgt] == 1:
                        (work_dir / "stale_seed").write_bytes(b"stale")
                        (art_dir / "crash-stale").write_bytes(b"stale_crash")
                        return (
                            OOM_GUARD_RETURN_CODE,
                            "[OOM-GUARD] Terminated subprocess group (pgid=201): child_rss=29000MB\n",
                            False,
                            1.0,
                        )
                    if tgt == "t_oom" and attempts[tgt] == 2:
                        retry_dirs_were_clean.append(
                            not any(work_dir.iterdir()) and not any(art_dir.iterdir())
                        )
                    return 0, "Done 1200 runs in 1 second(s)\n", False, 0.2
                return 0, "", False, 0.05

            fuzz_logger = logging.getLogger("bitcoin_audit_worker.fuzz_deep")
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_oom_then_ok),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
                self.assertLogs(fuzz_logger, level="INFO") as cm,
            ):
                res_ok, to_ok = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["t_ok", "t_oom"],
                    seconds_per_target=30,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fzoom1",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(to_ok)
            self.assertTrue(res_ok["ok"])
            self.assertFalse(res_ok["oom_guarded"])
            self.assertTrue(res_ok["nondeterminism_ok"])
            self.assertEqual(attempts, {"t_ok": 1, "t_oom": 2})
            self.assertEqual(retry_dirs_were_clean, [True])
            m_wait.assert_called_once()
            self.assertTrue(any("[retry 1/1] t_oom -> OK" in line for line in cm.output))
            self.assertEqual(list_private_crashes(cfg.fuzz_crashes_dir)["count"], 0)

            # 2. Standalone primary-binary replay (nd_rc == -9) treated as fuzz_oom (NOT false nondeterminism),
            #    retried sequentially, and preserves new_seed_files merged during attempt 1.
            nd_attempts: dict[str, int] = {"t_ok": 0, "t_nd_oom": 0}
            primary_fuzz = cfg.build_dir / "bin" / "fuzz"

            def fake_nondet_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    nd_attempts[tgt] = nd_attempts.get(tgt, 0) + 1
                    if tgt == "t_nd_oom" and nd_attempts[tgt] == 1:
                        work_dir = next(Path(a) for a in cmd_list if "work" in a and not a.startswith("-"))
                        (work_dir / "fresh_seed").write_bytes(b"seed1")
                    return 0, "Done 800 runs in 1 second(s)\n", False, 0.2
                if "-merge=1" in cmd_list:
                    disc_dir = Path(cmd_list[cmd_list.index("-prefer_small=1") + 1])
                    (disc_dir / "seed_from_attempt1").write_bytes(b"seed1")
                    return 0, "", False, 0.05
                if Path(cmd_list[0]) == primary_fuzz and tgt == "t_nd_oom" and nd_attempts[tgt] == 1:
                    return (
                        OOM_GUARD_RETURN_CODE,
                        "[OOM-GUARD] Terminated subprocess group on standalone replay\n",
                        False,
                        0.3,
                    )
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_nondet_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_nd_wait,
            ):
                res_nd, to_nd = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["t_ok", "t_nd_oom"],
                    seconds_per_target=30,
                    head_sha="b" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fzoom_nd",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(to_nd)
            self.assertTrue(res_nd["ok"])
            self.assertFalse(res_nd["oom_guarded"])
            self.assertTrue(res_nd["nondeterminism_ok"])
            self.assertEqual(res_nd["nondeterminism_tail"], "")
            self.assertEqual(nd_attempts, {"t_ok": 1, "t_nd_oom": 2})
            m_nd_wait.assert_called_once()
            by_tgt_nd = {r["target"]: r for r in res_nd["results"]}
            self.assertEqual(by_tgt_nd["t_nd_oom"]["new_seed_files"], ["seed_from_attempt1"])
            self.assertEqual(by_tgt_nd["t_nd_oom"]["new_seeds_merged"], 1)

            # 3. Real crash on t_crash + OOM on t_oom: t_crash is NOT retried and crash is preserved;
            #    only t_oom is retried and succeeds.
            mixed_attempts: dict[str, int] = {"t_crash": 0, "t_oom": 0}

            def fake_crash_plus_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if "-minimize_crash=1" in cmd_list:
                    exact_arg = next(a for a in cmd_list if a.startswith("-exact_artifact_path="))
                    Path(exact_arg.split("=", 1)[1]).write_bytes(b"BM")
                    return 0, "", False, 0.05
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    mixed_attempts[tgt] = mixed_attempts.get(tgt, 0) + 1
                    if tgt == "t_crash":
                        art_arg = next(a for a in cmd_list if a.startswith("-artifact_prefix="))
                        (Path(art_arg.split("=", 1)[1]) / "crash-real").write_bytes(b"BOOM")
                        return 77, "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n", False, 0.2
                    if tgt == "t_oom" and mixed_attempts[tgt] == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated subprocess group\n", False, 0.2
                    return 0, "Done 500 runs in 1 second(s)\n", False, 0.2
                if tgt == "t_crash":
                    return 77, "reproduced", False, 0.05
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_crash_plus_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_mix, _ = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["t_crash", "t_oom"],
                    seconds_per_target=30,
                    head_sha="c" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fzoom_mix",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertEqual(mixed_attempts, {"t_crash": 1, "t_oom": 2})
            self.assertFalse(res_mix["ok"])
            self.assertFalse(res_mix["oom_guarded"])
            by_mix = {r["target"]: r for r in res_mix["results"]}
            self.assertFalse(by_mix["t_crash"]["ok"])
            self.assertTrue(by_mix["t_crash"]["minimized_reproducer"]["reproduced"])
            self.assertTrue(by_mix["t_oom"]["ok"])

            # 4. Persistent OOM on sequential retry surfaces oom_guarded=True and never saves crash
            crashes_before = list_private_crashes(cfg.fuzz_crashes_dir)["count"]
            persist_attempts: dict[str, int] = {"t_ok": 0, "t_persist": 0}

            def fake_persist_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    persist_attempts[tgt] = persist_attempts.get(tgt, 0) + 1
                    if tgt == "t_persist":
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated subprocess group\n", False, 0.2
                    return 0, "Done 500 runs in 1 second(s)\n", False, 0.2
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_persist_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_poom, _ = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["t_ok", "t_persist"],
                    seconds_per_target=30,
                    head_sha="d" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fzoom_persist",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertEqual(persist_attempts, {"t_ok": 1, "t_persist": 2})
            self.assertFalse(res_poom["ok"])
            self.assertTrue(res_poom["oom_guarded"])
            self.assertEqual(list_private_crashes(cfg.fuzz_crashes_dir)["count"], crashes_before)

            # 5. workers=1 must NOT retry on OOM-GUARD
            cfg_w1 = DynamicConfig(
                worktree_dir=cfg.worktree_dir,
                build_dir=cfg.build_dir,
                fuzz_build_dir=cfg.fuzz_build_dir,
                ccache_dir=cfg.ccache_dir,
                fuzz_corpora_dir=cfg.fuzz_corpora_dir,
                fuzz_discovered_dir=cfg.fuzz_discovered_dir,
                fuzz_crashes_dir=cfg.fuzz_crashes_dir,
                tmp_dir=cfg.tmp_dir,
                fuzz_jobs=1,
            )
            w1_calls = 0

            def fake_w1_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal w1_calls
                w1_calls += 1
                return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated\n", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_w1_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory") as m_w1_wait,
            ):
                res_w1, _ = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["t_a", "t_b"],
                    seconds_per_target=30,
                    head_sha="e" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg_w1,
                    job_id="fzoom_w1",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertEqual(w1_calls, 2)
            m_w1_wait.assert_not_called()
            self.assertFalse(res_w1["ok"])
            self.assertTrue(res_w1["oom_guarded"])

    def test_valgrind_and_cov_builds_oom_guard_step_down_retry(self) -> None:
        from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                valgrind_build_dir=root / "build-valgrind",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                build_jobs=6,
                min_host_free_ram_gb=2,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (seed_dir / "s0").write_bytes(b"abc")
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

            # 1. Valgrind build OOM at -j 6 -> steps down to -j 2 and succeeds
            vg_build_cmds: list[list[str]] = []

            def fake_vg_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    vg_build_cmds.append(cmd_list)
                    if len(vg_build_cmds) == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated valgrind build\n", False, 1.0
                    return 0, "", False, 1.0
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False, 0.05
                if cmd_list[0] == "valgrind":
                    return 0, "", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_oom_then_ok),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_vg_wait,
            ):
                vg_res, vg_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_oom1",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vg_to)
            self.assertTrue(vg_res["ok"])
            self.assertEqual(len(vg_build_cmds), 2)
            self.assertEqual(vg_build_cmds[0][-2:], ["-j", "6"])
            self.assertEqual(vg_build_cmds[1][-2:], ["-j", "2"])
            m_vg_wait.assert_called_once()

            # 2. Valgrind persistent OOM surfaces oom_guarded=True; compile error (rc=1) does NOT retry
            vg_build_cmds.clear()

            def fake_vg_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    vg_build_cmds.append(cmd_list)
                    return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated\n", False, 1.0
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_always_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                vg_poom, _ = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_oom2",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vg_poom["ok"])
            self.assertTrue(vg_poom["oom_guarded"])
            self.assertEqual(len(vg_build_cmds), 2)

            vg_build_cmds.clear()

            def fake_vg_compile_err(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    vg_build_cmds.append(cmd_list)
                    return 1, "fatal error: syntax\n", False, 0.5
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_compile_err),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory") as m_vg_no,
            ):
                vg_err, _ = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_err",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vg_err["ok"])
            self.assertFalse(vg_err["oom_guarded"])
            self.assertEqual(len(vg_build_cmds), 1)
            m_vg_no.assert_not_called()

            # 3. Coverage build OOM at -j 6 -> steps down to -j 2 and succeeds
            cov_build_cmds: list[list[str]] = []

            def fake_cov_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    cov_build_cmds.append(cmd_list)
                    if len(cov_build_cmds) == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated cov build\n", False, 1.0
                    return 0, "", False, 1.0
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{cfg.worktree_dir}/src/txmempool.cpp",
                                        "segments": [[10, 1, 3, True, True, False]],
                                    }
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(payload), False, 0.05
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov_oom_then_ok),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_cov_wait,
            ):
                cov_res, cov_map, cov_to = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov_oom1",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(cov_to)
            self.assertTrue(cov_res["ran"])
            self.assertTrue(cov_res["ok"])
            self.assertEqual(cov_map, {"src/txmempool.cpp": {10}})
            self.assertEqual(len(cov_build_cmds), 2)
            self.assertEqual(cov_build_cmds[0][-2:], ["-j", "6"])
            self.assertEqual(cov_build_cmds[1][-2:], ["-j", "2"])
            m_cov_wait.assert_called_once()

            # 4. Coverage build compile error (rc=1) must NOT retry; persistent build OOM retries once
            cov_build_cmds.clear()

            def fake_cov_compile_err(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    cov_build_cmds.append(cmd_list)
                    return 1, "fatal error: bad cov code\n", False, 0.5
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov_compile_err),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory") as m_cov_no,
            ):
                cov_err, _, _ = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov_err",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(cov_err["ran"])
            self.assertEqual(len(cov_build_cmds), 1)
            m_cov_no.assert_not_called()

            cov_build_cmds.clear()

            def fake_cov_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    cov_build_cmds.append(cmd_list)
                    return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated cov build\n", False, 0.5
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov_always_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                cov_poom, _, _ = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov_poom",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(cov_poom["ran"])
            self.assertEqual(len(cov_build_cmds), 2)

            # 5. Parallel valgrind_fuzz replay (vg_workers=2): OOM-GUARD retries ONLY OOM target sequentially,
            #    persistent replay OOM surfaces oom_guarded=True (for failure summary), and real error does NOT retry.
            from bitcoin_audit_worker.dynamic_runner import _build_failure_summary

            cfg_par = DynamicConfig(
                worktree_dir=cfg.worktree_dir,
                build_dir=cfg.build_dir,
                fuzz_build_dir=cfg.fuzz_build_dir,
                valgrind_build_dir=cfg.valgrind_build_dir,
                cov_build_dir=cfg.cov_build_dir,
                ccache_dir=cfg.ccache_dir,
                fuzz_corpora_dir=cfg.fuzz_corpora_dir,
                fuzz_discovered_dir=root / "fuzz_discovered",
                tmp_dir=cfg.tmp_dir,
                build_jobs=6,
                fuzz_jobs=2,
                min_host_free_ram_gb=2,
            )
            for tgt in ("vg_a", "vg_b"):
                sdir = cfg_par.fuzz_corpora_dir / "fuzz_corpora" / tgt
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "s0").write_bytes(b"seed")

            vg_attempts: dict[str, int] = {"vg_a": 0, "vg_b": 0}
            vg_lock = threading.Lock()

            def fake_vg_replay_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "vg_a\nvg_b\n", False, 0.05
                if cmd_list[0] == "valgrind":
                    with vg_lock:
                        vg_attempts[tgt] = vg_attempts.get(tgt, 0) + 1
                        cnt = vg_attempts[tgt]
                    if tgt == "vg_b" and cnt == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated valgrind target\n", False, 0.2
                    return 0, "", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_replay_oom_then_ok),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_vgr_wait,
            ):
                vgr_ok, vgr_to = run_valgrind_fuzz(
                    cfg_par.worktree_dir,
                    ["vg_a", "vg_b"],
                    cfg_par,
                    job_id="vg_rep_ok",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vgr_to)
            self.assertTrue(vgr_ok["ok"])
            self.assertFalse(vgr_ok["oom_guarded"])
            self.assertEqual(vg_attempts, {"vg_a": 1, "vg_b": 2})
            m_vgr_wait.assert_called_once()

            # Persistent valgrind replay OOM surfaces oom_guarded=True and failure summary
            def fake_vg_replay_persist_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "vg_a\nvg_b\n", False, 0.05
                if cmd_list[0] == "valgrind" and tgt == "vg_b":
                    return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated valgrind target\n", False, 0.2
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_replay_persist_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                vgr_poom, _ = run_valgrind_fuzz(
                    cfg_par.worktree_dir,
                    ["vg_a", "vg_b"],
                    cfg_par,
                    job_id="vg_rep_poom",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vgr_poom["ok"])
            self.assertTrue(vgr_poom["oom_guarded"])
            self.assertEqual(
                _build_failure_summary(
                    status="failed",
                    error="",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={"valgrind_fuzz": vgr_poom},
                ),
                "valgrind_fuzz aborted by [OOM-GUARD]",
            )

            # 6. Parallel fuzz_coverage replay (cov_workers=2): OOM-GUARD retries ONLY OOM target sequentially
            cov_attempts: dict[str, int] = {"vg_a": 0, "vg_b": 0}
            cov_lock = threading.Lock()

            def fake_cov_replay_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "vg_a\nvg_b\n", False, 0.05
                if env and env.get("LLVM_PROFILE_FILE"):
                    with cov_lock:
                        cov_attempts[tgt] = cov_attempts.get(tgt, 0) + 1
                        cnt = cov_attempts[tgt]
                    if tgt == "vg_b" and cnt == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated cov replay\n", False, 0.2
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{cfg_par.worktree_dir}/src/txmempool.cpp",
                                        "segments": [[10, 1, 3, True, True, False]],
                                    }
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(payload), False, 0.05
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov_replay_oom_then_ok),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_covr_wait,
            ):
                covr_res, covr_map, covr_to = run_fuzz_coverage(
                    cfg_par.worktree_dir,
                    ["vg_a", "vg_b"],
                    {"src/txmempool.cpp": {10}},
                    cfg_par,
                    job_id="cov_rep_ok",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                    skip_build=True,
                )
            self.assertFalse(covr_to)
            self.assertTrue(covr_res["ran"])
            self.assertEqual(covr_map, {"src/txmempool.cpp": {10}})
            self.assertEqual(cov_attempts, {"vg_a": 1, "vg_b": 2})
            m_covr_wait.assert_called_once()

            # 7. _prepare_inline_seed_dir retry safety: discovered_dir with crash_* keeps filtering on retry
            disc_t = cfg_par.fuzz_discovered_dir / "t_stage_oom"
            disc_t.mkdir(parents=True, exist_ok=True)
            (disc_t / "good_seed").write_bytes(b"good")
            (disc_t / "crash_old").write_bytes(b"boom")
            for pre_t in ("t_stage_ok", "t_stage_oom"):
                sd = cfg_par.fuzz_corpora_dir / "fuzz_corpora" / pre_t
                sd.mkdir(parents=True, exist_ok=True)
                (sd / "s0").write_bytes(b"seed")
            (cfg_par.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            fuzz_bin_st = cfg_par.fuzz_build_dir / "bin" / "fuzz"
            stage_attempts: dict[str, int] = {"t_stage_ok": 0, "t_stage_oom": 0}
            retry_used_staged_discovered: list[bool] = []
            stage_lock = threading.Lock()

            def fake_stage_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    with stage_lock:
                        stage_attempts[tgt] = stage_attempts.get(tgt, 0) + 1
                        cnt = stage_attempts[tgt]
                    if tgt == "t_stage_oom" and cnt == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated\n", False, 0.2
                    if tgt == "t_stage_oom" and cnt == 2:
                        # Must still pass staged_discovered/t_stage_oom (excluding crash_old), NOT raw disc_t!
                        used_staged = any("staged_discovered" in a for a in cmd_list) and str(disc_t) not in cmd_list
                        staged_path = next((Path(a) for a in cmd_list if "staged_discovered" in a), None)
                        no_crash_in_staged = (
                            staged_path is not None
                            and not (staged_path / "crash_old").exists()
                            and (staged_path / "good_seed").exists()
                        )
                        retry_used_staged_discovered.append(used_staged and no_crash_in_staged)
                    return 0, "Done 300 runs in 1 second(s)\n", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_stage_oom_then_ok),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                st_res, st_to = run_deep_fuzz(
                    cfg_par.worktree_dir,
                    ["t_stage_ok", "t_stage_oom"],
                    seconds_per_target=30,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_bin_st,
                    config=cfg_par,
                    job_id="fz_stage_retry",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(st_to)
            self.assertTrue(st_res["ok"])
            self.assertEqual(retry_used_staged_discovered, [True])

    def test_fuzz_smoke_real_watchdog_kill_and_sequential_retry(self) -> None:
        """Real subprocesses + real RAM watchdog summing concurrent active PIDs -> kill + workers=1 retry."""
        import sys

        from bitcoin_audit_worker import dynamic_runner as dr
        from bitcoin_audit_worker import proc_utils

        prev_max_gb, prev_min_free_gb = proc_utils.get_ram_guard_config()
        try:
            proc_utils.configure_ram_guard(28.0, 2.0)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                cfg = DynamicConfig(
                    worktree_dir=root / "wt",
                    build_dir=root / "build",
                    fuzz_build_dir=root / "build-fuzz",
                    ccache_dir=root / "ccache",
                    fuzz_corpora_dir=root / "fuzz_corpora",
                    fuzz_discovered_dir=root / "fuzz_discovered",
                    fuzz_crashes_dir=root / "fuzz_crashes",
                    tmp_dir=root / "tmp",
                    fuzz_jobs=2,
                    max_worker_ram_gb=28,
                    min_host_free_ram_gb=2,
                )
                cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
                (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
                for pre_tgt in ("target_a", "target_b"):
                    sdir = cfg.fuzz_corpora_dir / "fuzz_corpora" / pre_tgt
                    sdir.mkdir(parents=True, exist_ok=True)
                    (sdir / "seed0").write_bytes(b"seed")
                (cfg.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
                fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"
                fuzz_bin.write_text("", encoding="utf-8")

                barrier_dir = root / "barrier"
                barrier_dir.mkdir(parents=True, exist_ok=True)
                fuzz_shim = root / "fuzz_shim.py"
                fuzz_shim.write_text(
                    "import os, pathlib, sys, time\n"
                    "if '--help' in sys.argv[1:]:\n"
                    "    sys.exit(0)\n"
                    f"bdir = pathlib.Path({str(barrier_dir)!r})\n"
                    "tgt = os.environ.get('FUZZ', 'unknown')\n"
                    "attempt = int(os.environ.get('TEST_FUZZ_ATTEMPT', '1'))\n"
                    "if attempt == 1:\n"
                    "    (bdir / f'ready_{tgt}').write_text('1', encoding='utf-8')\n"
                    "    # Hold briefly while both parallel workers overlap so real RAM watchdog sums 2x16GB > 28GB\n"
                    "    t0 = time.monotonic()\n"
                    "    while time.monotonic() - t0 < 5.0:\n"
                    "        if (bdir / 'ready_target_a').exists() and (bdir / 'ready_target_b').exists():\n"
                    "            break\n"
                    "        time.sleep(0.02)\n"
                    "    time.sleep(1.0)\n"
                    "print('Done 500 runs in 1 second(s)', flush=True)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )

                real_subproc = dr._run_subprocess
                shim_lock = threading.Lock()
                shim_counts: dict[str, int] = {}

                def _run_real_fuzz_shim(cmd, **kwargs):
                    cmd_list = [sys.executable, str(fuzz_shim), *list(cmd)[1:]]
                    env_in = dict(kwargs.get("env") or {})
                    if "--help" not in cmd_list:
                        tgt = env_in.get("FUZZ", "unknown")
                        with shim_lock:
                            shim_counts[tgt] = shim_counts.get(tgt, 0) + 1
                            env_in["TEST_FUZZ_ATTEMPT"] = str(shim_counts[tgt])
                    kwargs = dict(kwargs)
                    kwargs["env"] = env_in
                    return real_subproc(cmd_list, **kwargs)

                with (
                    mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05),
                    mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 40000.0)),
                    # Each active fuzz PID reports 16 GB: 2 concurrent = 32 GB (> 28 GB -> real watchdog kill),
                    # 1 sequential retry = 16 GB (< 28 GB -> passes cleanly!).
                    mock.patch.object(dr, "read_process_group_rss_mb", return_value=16_000.0),
                    mock.patch.object(dr, "_run_subprocess", side_effect=_run_real_fuzz_shim),
                    mock.patch(
                        "bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory",
                        wraps=dr.wait_for_host_memory,
                    ) as spy_wait,
                ):
                    res, to = run_deep_fuzz(
                        cfg.worktree_dir,
                        ["target_a", "target_b"],
                        seconds_per_target=30,
                        head_sha="f" * 40,
                        fuzz_bin=fuzz_bin,
                        config=cfg,
                        job_id="fz_real_oom",
                        deadline=time.monotonic() + 60.0,
                        corpora_lock=threading.Lock(),
                    )

                self.assertFalse(to)
                self.assertTrue(res["ok"])
                self.assertFalse(res["oom_guarded"])
                self.assertEqual(len(res["results"]), 2)
                for item in res["results"]:
                    self.assertTrue(item["ok"])
                    self.assertFalse(item["oom_guarded"])
                    self.assertEqual(item["runs"], 500)
                # Proves at least one parallel child was genuinely killed by real watchdog and retried sequentially
                self.assertEqual(spy_wait.call_count, 1)
                self.assertEqual(proc_utils.get_active_child_pids(), frozenset())
        finally:
            proc_utils.configure_ram_guard(prev_max_gb, prev_min_free_gb)

    def test_adaptive_standalone_replay_cap_balanced_seed_mix_and_timeout_classification(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import (
            MAX_NONDET_SEEDS_PER_TARGET,
            MIN_NONDET_SEEDS_PER_TARGET,
            NONDET_REPLAY_TIMEOUT_S,
            _compute_eff_nondet_seed_cap,
            run_valgrind_fuzz,
        )

        # 1. Pure speed-cap math across fast, slow, ultra-slow, coverage-only, and zero inputs
        fast_cap, _ = _compute_eff_nondet_seed_cap(340.0, 320_930, cov_ms_per_seed=0.5)
        self.assertEqual(fast_cap, MAX_NONDET_SEEDS_PER_TARGET)

        pm_cap, pm_est = _compute_eff_nondet_seed_cap(383.0, 3993, cov_ms_per_seed=3.87)
        self.assertEqual(pm_cap, 52)
        self.assertGreater(pm_est, 500.0)

        utxo_cap, utxo_est = _compute_eff_nondet_seed_cap(367.0, 1715, cov_ms_per_seed=11.93)
        self.assertEqual(utxo_cap, 23)
        self.assertGreater(utxo_est, 1200.0)

        floor_cap, _ = _compute_eff_nondet_seed_cap(300.0, 50, cov_ms_per_seed=40.0)
        self.assertEqual(floor_cap, MIN_NONDET_SEEDS_PER_TARGET)

        cov_only_cap, _ = _compute_eff_nondet_seed_cap(0.0, 0, cov_ms_per_seed=20.0)
        self.assertEqual(cov_only_cap, 100)

        zero_cap, zero_est = _compute_eff_nondet_seed_cap(0.0, 0, cov_ms_per_seed=0.0)
        self.assertEqual(zero_cap, MAX_NONDET_SEEDS_PER_TARGET)
        self.assertEqual(zero_est, 0.0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                valgrind_build_dir=root / "build-valgrind",
                fuzz_corpora_dir=root / "corpora",
                fuzz_discovered_dir=root / "discovered",
                fuzz_crashes_dir=root / "crashes",
                tmp_dir=root / "tmp",
                ccache_dir=root / "ccache",
                fuzz_jobs=1,
            )
            cfg.worktree_dir.mkdir(parents=True)
            (cfg.build_dir / "bin").mkdir(parents=True)
            primary_fuzz = cfg.build_dir / "bin" / "fuzz"
            primary_fuzz.write_text("#!/bin/sh\n", encoding="utf-8")
            (cfg.fuzz_build_dir / "bin").mkdir(parents=True)
            fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"
            fuzz_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "utxo_snapshot"
            seed_dir.mkdir(parents=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True)
            for i in range(210):
                (seed_dir / f"qa_{i:03d}").write_bytes(b"q" * (i + 1))

            # 2. Slow target gets adaptive seed cap (23 seeds), balanced work_corpus/qa split, and 120s timeout
            seen_nd_calls: list[tuple[list[str], float]] = []

            def fake_slow_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    work_dir = next(Path(a) for a in cmd_list if "work" in a and not a.startswith("-"))
                    for i in range(60):
                        (work_dir / f"fresh_{i:03d}").write_bytes(b"w" * (i + 1))
                    return 0, "Done 1715 runs in 367 second(s)\n", False, 367.0
                if "-merge=1" in cmd_list:
                    return 0, "", False, 0.1
                if Path(cmd_list[0]) == primary_fuzz:
                    seen_nd_calls.append((cmd_list, float(timeout_s)))
                    return 0, "", False, 1.0
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_slow_ok):
                res_slow, to_slow = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["utxo_snapshot"],
                    seconds_per_target=180,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="nd_cap",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                    target_replay_s={"utxo_snapshot": 15.0},
                )

            self.assertFalse(to_slow)
            self.assertTrue(res_slow["ok"])
            self.assertTrue(res_slow["nondeterminism_ok"])
            self.assertFalse(res_slow["nondeterminism_timed_out"])
            self.assertEqual(len(seen_nd_calls), 1)
            nd_cmd, nd_timeout = seen_nd_calls[0]
            self.assertEqual(nd_timeout, NONDET_REPLAY_TIMEOUT_S)
            seed_args = [Path(p).name for p in nd_cmd[1:]]
            self.assertEqual(len(seed_args), 23)
            # 23 // 2 == 11 fresh Stage B seeds + 12 baseline qa-assets seeds (balanced mix)
            fresh_count = sum(1 for n in seed_args if n.startswith("fresh_"))
            qa_count = sum(1 for n in seed_args if n.startswith("qa_"))
            self.assertEqual(fresh_count, 11)
            self.assertEqual(qa_count, 12)

            # 3. Standalone primary replay timeout (Option 2A): sets timed_out=True & nondeterminism_timed_out=True,
            #    while leaving nondeterminism_ok=True (never misclassified as a determinism crash).
            def fake_nd_timeout(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    return 0, "Done 1715 runs in 367 second(s)\n", False, 367.0
                if Path(cmd_list[0]) == primary_fuzz:
                    return -1, "", True, 120.0
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_nd_timeout):
                res_nd_to, to_nd = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["utxo_snapshot"],
                    seconds_per_target=180,
                    head_sha="b" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="nd_to",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertTrue(to_nd)
            self.assertTrue(res_nd_to["timed_out"])
            self.assertFalse(res_nd_to["ok"])
            self.assertTrue(res_nd_to["nondeterminism_ok"])
            self.assertTrue(res_nd_to["nondeterminism_timed_out"])
            self.assertIn("standalone primary fuzz replay timed out (23 seed(s))", res_nd_to["nondeterminism_tail"])
            self.assertTrue(res_nd_to["results"][0]["ok"])
            self.assertFalse(res_nd_to["results"][0]["timed_out"])

            # 4. Mixed: one target standalone timeout + second target real standalone exit -6
            def fake_nd_mixed(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                tgt = (env or {}).get("FUZZ", "")
                if any(a.startswith("-max_total_time=") for a in cmd_list):
                    return 0, "Done 2000 runs in 10 second(s)\n", False, 10.0
                if Path(cmd_list[0]) == primary_fuzz:
                    if tgt == "utxo_snapshot":
                        return -1, "", True, 120.0
                    return -6, "CheckGlobals: global state mutated!", False, 0.4
                return 0, "", False, 0.05

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_nd_mixed):
                res_mix, to_mix = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["utxo_snapshot", "tx_pool"],
                    seconds_per_target=180,
                    head_sha="c" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="nd_mix",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertTrue(to_mix)
            self.assertFalse(res_mix["ok"])
            self.assertFalse(res_mix["nondeterminism_ok"])
            self.assertTrue(res_mix["nondeterminism_timed_out"])
            self.assertIn("exited -6", res_mix["nondeterminism_tail"])
            self.assertIn("timed out", res_mix["nondeterminism_tail"])

            # 5. run_valgrind_fuzz propagates per-target timed_out and oom_guarded on build OOM
            from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE

            def fake_vg_build_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if "--build" in cmd_list:
                    return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] build killed\n", False, 1.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_build_oom),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                vg_res, vg_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["utxo_snapshot"],
                    cfg,
                    job_id="vg_oom",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(vg_to)
            self.assertFalse(vg_res["ok"])
            self.assertTrue(vg_res["oom_guarded"])
            self.assertTrue(vg_res["results"][0]["oom_guarded"])
            self.assertFalse(vg_res["results"][0]["timed_out"])

    def test_fuzz_coverage_excludes_pure_cpp_comment_and_blank_lines(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _merge_fuzz_coverage_refresh
        from bitcoin_audit_worker.fuzz_deep_runner import (
            filter_cpp_comment_and_blank_lines,
            strip_cpp_comments_with_lines,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "coinselection"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            (seed_dir / "s0").write_bytes(b"seed")

            # Write a real C++ file in worktree_dir with pure comments, blank lines,
            # trailing comment on code, multi-line raw string containing comment-like text, and code lines.
            cpp_lines = [
                "// Line 1: pure single-line comment",                     # 1 (exclude)
                "",                                                         # 2 (exclude)
                "/** Line 3: multi-line Doxygen comment",                   # 3 (exclude)
                " *  Line 4: comment body",                                 # 4 (exclude)
                " */",                                                      # 5 (exclude)
                "int64_t a = 100'000; // Line 6: code + trailing comment",  # 6 (keep - covered)
                "const char* s = R\"(",                                     # 7 (keep - covered)
                "/* Line 8: inside raw string literal */",                  # 8 (keep - uncovered!)
                ")\";",                                                     # 9 (keep - covered)
                "int b = 2;",                                               # 10 (keep - uncovered!)
                "   /* Line 11: inline block comment only */   ",           # 11 (exclude)
            ]
            target_file = cfg.worktree_dir / "src" / "wallet" / "coinselection.cpp"
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text("\n".join(cpp_lines) + "\n", encoding="utf-8")

            # Also write a file with backslash continuation touching a comment -> must fail safe (keep all lines)
            unsafe_file = cfg.worktree_dir / "src" / "wallet" / "unsafe_cont.cpp"
            unsafe_file.write_text("// spliced \\\nint keep_me = 1;\n", encoding="utf-8")
            self.assertIsNone(strip_cpp_comments_with_lines("// spliced \\\nint keep_me = 1;\n"))
            self.assertEqual(
                filter_cpp_comment_and_blank_lines(cfg.worktree_dir, "src/wallet/unsafe_cont.cpp", {1, 2}),
                {1, 2},
            )
            # File absent from worktree_dir (mock fixture) -> lines left untouched
            self.assertEqual(
                filter_cpp_comment_and_blank_lines(cfg.worktree_dir, "src/missing_mock.cpp", {1, 2, 3}),
                {1, 2, 3},
            )

            def fake_cov(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if env and env.get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    cov_payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{cfg.worktree_dir}/src/wallet/coinselection.cpp",
                                        "segments": [
                                            [6, 1, 5, True, True, False],
                                            [7, 1, 5, True, True, False],
                                            [8, 1, 0, True, True, False],
                                            [9, 1, 5, True, True, False],
                                            [10, 1, 0, True, True, False],
                                        ],
                                    },
                                    {
                                        "filename": f"{cfg.worktree_dir}/src/absent_mock.cpp",
                                        "segments": [
                                            [1, 1, 1, True, True, False],
                                            [2, 1, 0, True, True, False],
                                        ],
                                    },
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(cov_payload), False, 0.05
                return 0, "", False, 0.05

            changed = {
                "src/wallet/coinselection.cpp": set(range(1, 12)),
                "src/absent_mock.cpp": {1, 2},
            }
            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov):
                cov_res, cov_map, cov_to = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["coinselection"],
                    changed,
                    cfg,
                    job_id="cov_comment_filter",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )

            self.assertFalse(cov_to)
            self.assertTrue(cov_res["ran"])
            self.assertTrue(cov_res["ok"])
            # coinselection.cpp executable/literal lines = {6, 7, 8, 9, 10} (5 lines; 1-5 & 11 excluded)
            # absent_mock.cpp untouched = {1, 2} (2 lines) -> total 7, covered {6, 7, 9} + {1} = 4
            self.assertEqual(cov_res["changed_lines_total"], 7)
            self.assertEqual(cov_res["changed_lines_covered"], 4)
            self.assertEqual(cov_res["coverage_pct"], 57.1)
            self.assertEqual(
                cov_res["uncovered_hunks"],
                [
                    {"file": "src/absent_mock.cpp", "lines": [2]},
                    {"file": "src/wallet/coinselection.cpp", "lines": [8, 10]},
                ],
            )
            self.assertEqual(cov_map["src/wallet/coinselection.cpp"], {6, 7, 9})

            # _merge_fuzz_coverage_refresh with worktree_dir applies the exact same filter
            merged, merged_lines = _merge_fuzz_coverage_refresh(
                cov_res,
                cov_map,
                dict(cov_res),
                {"src/wallet/coinselection.cpp": {10}},
                changed,
                worktree_dir=cfg.worktree_dir,
            )
            self.assertEqual(merged["changed_lines_total"], 7)
            self.assertEqual(merged["changed_lines_covered"], 5)
            self.assertEqual(merged_lines["src/wallet/coinselection.cpp"], {6, 7, 9, 10})
            self.assertEqual(
                merged["uncovered_hunks"],
                [
                    {"file": "src/absent_mock.cpp", "lines": [2]},
                    {"file": "src/wallet/coinselection.cpp", "lines": [8]},
                ],
            )

    def test_single_target_host_reserve_oom_retry_and_solo_child_rss_fail_fast(self) -> None:
        from bitcoin_audit_worker.proc_utils import DEFAULT_ACTIVE_OOM_WAIT_S, OOM_GUARD_RETURN_CODE

        host_oom_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=81): "
            "host_avail=1600MB dropped below reserve=2048MB\n"
        )
        rss_oom_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=82): "
            "child_rss=29500MB exceeded limit=28672MB\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                valgrind_build_dir=root / "build-valgrind",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                fuzz_crashes_dir=root / "fuzz_crashes",
                tmp_dir=root / "tmp",
                fuzz_jobs=2,
                build_jobs=1,
                min_host_free_ram_gb=2,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            sdir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "solo_tgt"
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "seed0").write_bytes(b"seed")
            for bdir in (cfg.fuzz_build_dir, cfg.valgrind_build_dir, cfg.cov_build_dir):
                (bdir / "bin").mkdir(parents=True, exist_ok=True)
                (bdir / "bin" / "fuzz").write_text("", encoding="utf-8")

            # 1. fuzz_smoke single target: retries once on host-reserve OOM (300s cap), fails fast on child_rss
            fs_host_calls = 0

            def fake_fs_host(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal fs_host_calls
                if any(a.startswith("-max_total_time=") for a in cmd):
                    fs_host_calls += 1
                    if fs_host_calls == 1:
                        return OOM_GUARD_RETURN_CODE, host_oom_msg, False, 0.2
                    return 0, "Done 100 runs in 1 second(s)\n", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fs_host),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_fsw,
            ):
                fs_res, _ = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["solo_tgt"],
                    seconds_per_target=30,
                    head_sha="a" * 40,
                    fuzz_bin=cfg.fuzz_build_dir / "bin" / "fuzz",
                    config=cfg,
                    job_id="fz_solo_host",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertTrue(fs_res["ok"])
            self.assertFalse(fs_res["oom_guarded"])
            self.assertEqual(fs_host_calls, 2)
            m_fsw.assert_called_once()
            self.assertEqual(m_fsw.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            fs_rss_calls = 0

            def fake_fs_rss(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal fs_rss_calls
                if any(a.startswith("-max_total_time=") for a in cmd):
                    fs_rss_calls += 1
                    return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.2
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fs_rss),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory") as m_fsr,
            ):
                fs_rres, _ = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["solo_tgt"],
                    seconds_per_target=30,
                    head_sha="a" * 40,
                    fuzz_bin=cfg.fuzz_build_dir / "bin" / "fuzz",
                    config=cfg,
                    job_id="fz_solo_rss",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(fs_rres["ok"])
            self.assertTrue(fs_rres["oom_guarded"])
            self.assertEqual(fs_rss_calls, 1)
            m_fsr.assert_not_called()

            # 2. valgrind_fuzz single target: retries once on host-reserve OOM, fails fast on solo child_rss
            vg_host_calls = 0

            def fake_vg_host(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal vg_host_calls
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "solo_tgt\n", False, 0.05
                if Path(cmd[0]).name == "valgrind":
                    vg_host_calls += 1
                    if vg_host_calls == 1:
                        return OOM_GUARD_RETURN_CODE, host_oom_msg, False, 0.2
                    return 0, "", False, 0.1
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_host),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_vgw,
            ):
                vg_res, _ = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["solo_tgt"],
                    cfg,
                    job_id="vg_solo_host",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertTrue(vg_res["ok"])
            self.assertEqual(vg_host_calls, 2)
            m_vgw.assert_called_once()
            self.assertEqual(m_vgw.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            vg_rss_calls = 0

            def fake_vg_rss(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal vg_rss_calls
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "solo_tgt\n", False, 0.05
                if Path(cmd[0]).name == "valgrind":
                    vg_rss_calls += 1
                    return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.2
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg_rss),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory") as m_vgr,
            ):
                vg_rres, _ = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["solo_tgt"],
                    cfg,
                    job_id="vg_solo_rss",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(vg_rres["ok"])
            self.assertTrue(vg_rres["oom_guarded"])
            self.assertEqual(vg_rss_calls, 1)
            m_vgr.assert_not_called()

            # 3. fuzz_coverage single target: retries once on host-reserve OOM, fails fast on solo child_rss
            cov_host_calls = 0

            def fake_cov_host(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal cov_host_calls
                cmd_list = list(cmd)
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "solo_tgt\n", False, 0.05
                if env and env.get("LLVM_PROFILE_FILE"):
                    cov_host_calls += 1
                    if cov_host_calls == 1:
                        return OOM_GUARD_RETURN_CODE, host_oom_msg, False, 0.2
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-profdata", "merge"]:
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["llvm-cov", "export"]:
                    payload = {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": f"{cfg.worktree_dir}/src/txmempool.cpp",
                                        "segments": [[10, 1, 1, True, True, False]],
                                    }
                                ]
                            }
                        ]
                    }
                    return 0, json.dumps(payload), False, 0.05
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov_host),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory", return_value=(True, "")) as m_covw,
            ):
                cov_res, cov_map, _ = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["solo_tgt"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov_solo_host",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                    skip_build=True,
                )
            self.assertTrue(cov_res["ran"])
            self.assertEqual(cov_map, {"src/txmempool.cpp": {10}})
            self.assertEqual(cov_host_calls, 2)
            m_covw.assert_called_once()
            self.assertEqual(m_covw.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            cov_rss_calls = 0

            def fake_cov_rss(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal cov_rss_calls
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "solo_tgt\n", False, 0.05
                if env and env.get("LLVM_PROFILE_FILE"):
                    cov_rss_calls += 1
                    return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.2
                return 0, "", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov_rss),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.wait_for_host_memory") as m_covr,
            ):
                cov_rres, _, _ = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["solo_tgt"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov_solo_rss",
                    deadline=time.monotonic() + 600.0,
                    corpora_lock=threading.Lock(),
                    skip_build=True,
                )
            self.assertFalse(cov_rres["ran"])
            self.assertEqual(cov_rss_calls, 1)
            m_covr.assert_not_called()

    def test_fsize_caps_fuzz_smoke_and_valgrind_while_keeping_builds_and_fuzz_coverage_uncapped(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                valgrind_build_dir=root / "build-valgrind",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                fuzz_crashes_dir=root / "fuzz_crashes",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.valgrind_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.cov_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            fuzz_bin = cfg.fuzz_build_dir / "bin" / ("fuzz.exe" if os.name == "nt" else "fuzz")
            primary_bin = cfg.build_dir / "bin" / ("fuzz.exe" if os.name == "nt" else "fuzz")
            vg_bin = cfg.valgrind_build_dir / "bin" / ("fuzz.exe" if os.name == "nt" else "fuzz")
            cov_bin = cfg.cov_build_dir / "bin" / ("fuzz.exe" if os.name == "nt" else "fuzz")
            for b in (fuzz_bin, primary_bin, vg_bin, cov_bin):
                b.write_text("", encoding="utf-8")

            disc_dir = cfg.fuzz_discovered_dir / "tx_pool"
            disc_dir.mkdir(parents=True, exist_ok=True)
            (disc_dir / "seed_a").write_bytes(b"abc")

            seen: list[tuple[list[str], int | None]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_capture_bytes=None, max_file_size_mb=None):
                cmd_list = list(cmd)
                seen.append((cmd_list, max_file_size_mb))
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False, 0.01
                if cmd_list[0] == "llvm-profdata" and "-o" in cmd_list:
                    out_p = Path(cmd_list[cmd_list.index("-o") + 1])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_bytes(b"merged")
                    return 0, "", False, 0.01
                if cmd_list[0] == "llvm-cov":
                    payload = {"data": [{"files": [{"filename": str(cfg.worktree_dir / "src" / "txmempool.cpp"), "segments": [[10, 1, 1, True, True, False]]}]}]}
                    return 0, json.dumps(payload), False, 0.01
                if env and env.get("LLVM_PROFILE_FILE"):
                    prof_p = Path(env["LLVM_PROFILE_FILE"])
                    prof_p.parent.mkdir(parents=True, exist_ok=True)
                    prof_p.write_bytes(b"prof")
                return 0, "Done 100 runs in 1 second(s)\n", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.ensure_fuzz_corpus_and_dicts", return_value=(None, None)),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner._probe_lsan_supported", return_value=False),
            ):
                # 1. fuzz_smoke: libFuzzer + standalone primary replay get 512MB cap
                fs_res, fs_to = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    seconds_per_target=15,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="fsize_smoke",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
                self.assertFalse(fs_to)
                self.assertTrue(fs_res["ok"])
                smoke_fuzz_calls = [c for c in seen if Path(c[0][0]).name.startswith("fuzz")]
                self.assertGreaterEqual(len(smoke_fuzz_calls), 2)
                for _cmd, fsize in smoke_fuzz_calls:
                    self.assertEqual(fsize, 512)

                # 1b. _compact_discovered_corpus (called inside fuzz_smoke) also caps libFuzzer -merge=1 at 512MB
                from bitcoin_audit_worker.fuzz_deep_runner import _compact_discovered_corpus

                seen.clear()
                compact_dir = root / "compact_disc"
                compact_dir.mkdir(parents=True, exist_ok=True)
                for idx in range(5):
                    (compact_dir / f"seed_{idx}").write_bytes(b"payload")
                _compact_discovered_corpus(
                    fuzz_bin,
                    compact_dir,
                    cfg.worktree_dir,
                    {"FUZZ": "tx_pool"},
                    target="tx_pool",
                    tmp_parent=cfg.tmp_dir,
                    timeout_s=30.0,
                    max_files=2,
                )
                self.assertEqual(len(seen), 1)
                self.assertIn("-merge=1", seen[0][0])
                self.assertEqual(seen[0][1], 512)

                # 2. valgrind_fuzz: cmake configure/build + list uncapped; valgrind execution capped at 512MB
                seen.clear()
                vg_res, vg_to = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="fsize_vg",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
                self.assertFalse(vg_to)
                self.assertTrue(vg_res["ok"])
                vg_cmake = [c for c in seen if c[0][0] == "cmake"]
                vg_exec = [c for c in seen if c[0][0] == "valgrind"]
                self.assertTrue(vg_cmake)
                for _cmd, fsize in vg_cmake:
                    self.assertIsNone(fsize)
                self.assertEqual(len(vg_exec), 1)
                self.assertEqual(vg_exec[0][1], 512)

                # 3. fuzz_coverage: ALL calls (cmake, cov target run, llvm-profdata, llvm-cov) remain UNCAPPED
                seen.clear()
                cov_res, _cov_lines, cov_to = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="fsize_cov",
                    deadline=time.monotonic() + 300.0,
                    corpora_lock=threading.Lock(),
                )
                self.assertFalse(cov_to)
                self.assertTrue(cov_res["ran"])
                self.assertTrue(any(c[0][0] == "llvm-profdata" for c in seen))
                self.assertTrue(any(c[0][0] == "llvm-cov" for c in seen))
                for _cmd, fsize in seen:
                    self.assertIsNone(fsize)

    def test_all_five_execution_paths_route_tmpdir_to_short_job_dir_and_cleanup(self) -> None:
        from bitcoin_audit_worker.proc_utils import short_job_tmp_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                fuzz_nosan_build_dir=root / "build-fuzz-nosan",
                valgrind_build_dir=root / "build-valgrind",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                fuzz_crashes_dir=root / "fuzz_crashes",
                tmp_dir=root / "tmp",
                fuzz_jobs=1,
                idle_fuzz_enabled=False,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            for bdir in (cfg.build_dir, cfg.fuzz_build_dir, cfg.fuzz_nosan_build_dir, cfg.valgrind_build_dir, cfg.cov_build_dir):
                (bdir / "bin").mkdir(parents=True, exist_ok=True)
                (bdir / "bin" / "fuzz").write_text("", encoding="utf-8")
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (seed_dir / "s0").write_bytes(b"seed")
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"

            # 1. run_deep_fuzz sets TMPDIR = short_job_tmp_dir(..., "fz"), exists during run, cleaned up in finally
            expected_fz_tmp = short_job_tmp_dir(cfg.tmp_dir, "job_fz_tmp", "fz")
            fz_seen_tmpdirs: list[tuple[str, bool]] = []

            def fake_fz(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                td = (env or {}).get("TMPDIR", "")
                fz_seen_tmpdirs.append((td, bool(td and Path(td).is_dir())))
                return 0, "Done 10 runs in 1 second(s)\n", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner._probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fz),
            ):
                res_fz, to_fz = run_deep_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    seconds_per_target=15,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_bin,
                    config=cfg,
                    job_id="job_fz_tmp",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(to_fz)
            self.assertTrue(res_fz["ok"])
            self.assertGreaterEqual(len(fz_seen_tmpdirs), 2)
            for td, existed in fz_seen_tmpdirs:
                self.assertEqual(td, str(expected_fz_tmp))
                self.assertTrue(existed)
            self.assertFalse(expected_fz_tmp.exists())

            # Exception during run_deep_fuzz still cleans up fuzz_tmpdir
            expected_fz_err_tmp = short_job_tmp_dir(cfg.tmp_dir, "job_fz_err", "fz")
            with (
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner._probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=RuntimeError("boom")),
            ):
                with self.assertRaises(RuntimeError):
                    run_deep_fuzz(
                        cfg.worktree_dir,
                        ["tx_pool"],
                        seconds_per_target=15,
                        head_sha="a" * 40,
                        fuzz_bin=fuzz_bin,
                        config=cfg,
                        job_id="job_fz_err",
                        deadline=time.monotonic() + 120.0,
                        corpora_lock=threading.Lock(),
                    )
            self.assertFalse(expected_fz_err_tmp.exists())

            # 2. run_valgrind_fuzz sets TMPDIR = short_job_tmp_dir(..., "vgt") (distinct from _vg), cleaned up on success & early fail
            expected_vg_tmp = short_job_tmp_dir(cfg.tmp_dir, "vg1", "vgt")
            self.assertNotEqual(expected_vg_tmp, cfg.tmp_dir / "vg1_vg")
            vg_seen_tmpdirs: list[tuple[str, bool]] = []

            def fake_vg(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                td = (env or {}).get("TMPDIR", "")
                vg_seen_tmpdirs.append((td, bool(td and Path(td).is_dir())))
                if (env or {}).get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False, 0.01
                return 0, "", False, 0.02

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_vg):
                res_vg, _ = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg1",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertTrue(res_vg["ok"])
            self.assertGreaterEqual(len(vg_seen_tmpdirs), 4)
            for td, existed in vg_seen_tmpdirs:
                self.assertEqual(td, str(expected_vg_tmp))
                self.assertTrue(existed)
            self.assertFalse(expected_vg_tmp.exists())

            # Early failure in run_valgrind_fuzz (cmake configure fail) still cleans up vg_tmpdir
            expected_vg_fail_tmp = short_job_tmp_dir(cfg.tmp_dir, "vg_fail", "vgt")
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                return_value=(1, "cmake fail", False, 0.01),
            ):
                res_vg_fail, _ = run_valgrind_fuzz(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    cfg,
                    job_id="vg_fail",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(res_vg_fail["ok"])
            self.assertFalse(expected_vg_fail_tmp.exists())

            # 3. run_fuzz_coverage sets TMPDIR = short_job_tmp_dir(..., "cv"), cleaned up on success & early fail
            expected_cov_tmp = short_job_tmp_dir(cfg.tmp_dir, "cov1", "cv")
            cov_seen_tmpdirs: list[tuple[str, bool]] = []

            def fake_cov(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_capture_bytes=None):
                cmd_list = list(cmd)
                td = (env or {}).get("TMPDIR", "")
                cov_seen_tmpdirs.append((td, bool(td and Path(td).is_dir())))
                if (env or {}).get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False, 0.01
                if (env or {}).get("LLVM_PROFILE_FILE"):
                    Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                    return 0, "", False, 0.02
                if cmd_list[0] == "llvm-profdata":
                    Path(cmd_list[cmd_list.index("-o") + 1]).write_bytes(b"profdata")
                    return 0, "", False, 0.01
                if cmd_list[0] == "llvm-cov":
                    return (
                        0,
                        json.dumps({"data": [{"files": [{"filename": "src/txmempool.cpp", "lines": [{"line": 10, "count": 1}]}]}]}),
                        False,
                        0.01,
                    )
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov):
                res_cov, _, _ = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov1",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertTrue(res_cov["ran"])
            self.assertGreaterEqual(len(cov_seen_tmpdirs), 5)
            for td, existed in cov_seen_tmpdirs:
                self.assertEqual(td, str(expected_cov_tmp))
                self.assertTrue(existed)
            self.assertFalse(expected_cov_tmp.exists())

            # Early failure in run_fuzz_coverage (cmake configure fail) still cleans up cov_tmpdir
            expected_cov_fail_tmp = short_job_tmp_dir(cfg.tmp_dir, "cov_fail", "cv")
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                return_value=(1, "cov cmake fail", False, 0.01),
            ):
                res_cov_fail, _, _ = run_fuzz_coverage(
                    cfg.worktree_dir,
                    ["tx_pool"],
                    {"src/txmempool.cpp": {10}},
                    cfg,
                    job_id="cov_fail",
                    deadline=time.monotonic() + 120.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertFalse(res_cov_fail["ran"])
            self.assertFalse(expected_cov_fail_tmp.exists())

            # 4. IdleFuzzerController._run_idle_iteration routes TMPDIR (list + per-target) and cleans up
            #    idle_list_tmpdir immediately after listing (before target fuzzing starts)
            idle_ctrl = IdleFuzzerController(cfg, can_run_fn=lambda: (True, "a" * 40, "a" * 40))
            idle_seen_tmpdirs: list[tuple[str, str, bool]] = []
            list_dir_already_removed_at_target_start: list[bool] = []

            def fake_preemptible(cmd, *, cwd, env, timeout_s):
                td = env.get("TMPDIR", "")
                role = "list" if env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1" else "target"
                idle_seen_tmpdirs.append((role, td, bool(td and Path(td).is_dir())))
                if role == "list":
                    return 0, "tx_pool\n", False
                list_dir_already_removed_at_target_start.append(not Path(idle_seen_tmpdirs[0][1]).exists())
                return 0, "", False

            with mock.patch.object(idle_ctrl, "_run_preemptible", side_effect=fake_preemptible):
                idle_ctrl._run_idle_iteration("a" * 40)

            self.assertEqual(len(idle_seen_tmpdirs), 2)
            list_role, list_td, list_existed = idle_seen_tmpdirs[0]
            tgt_role, tgt_td, tgt_existed = idle_seen_tmpdirs[1]
            self.assertEqual(list_role, "list")
            self.assertEqual(tgt_role, "target")
            self.assertTrue(list_existed)
            self.assertTrue(tgt_existed)
            self.assertEqual(list_dir_already_removed_at_target_start, [True])
            self.assertTrue(Path(list_td).is_relative_to(cfg.tmp_dir))
            self.assertTrue(Path(tgt_td).is_relative_to(cfg.tmp_dir))
            self.assertTrue(Path(list_td).name.endswith("_idl"))
            self.assertTrue(Path(tgt_td).name.endswith("_id"))
            self.assertFalse(Path(list_td).exists())
            self.assertFalse(Path(tgt_td).exists())

            # Preemption during IdleFuzzerController._run_idle_iteration cleans up BOTH list and target TMPDIRs
            idle_preempt_tmpdirs: list[str] = []

            def fake_preempted(cmd, *, cwd, env, timeout_s):
                td = env.get("TMPDIR", "")
                idle_preempt_tmpdirs.append(td)
                if env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\n", False
                return -1, "", True

            with mock.patch.object(idle_ctrl, "_run_preemptible", side_effect=fake_preempted):
                idle_ctrl._run_idle_iteration("a" * 40)
            self.assertEqual(len(idle_preempt_tmpdirs), 2)
            for td in idle_preempt_tmpdirs:
                self.assertTrue(td)
                self.assertFalse(Path(td).exists())

            # 5. run_eval_harness sets TMPDIR = short_job_tmp_dir(..., "ev") for BOTH modes and cleans up
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            ev_seen_tmpdirs: list[tuple[str, bool]] = []

            def fake_eval(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True, max_capture_bytes=None):
                td = (env or {}).get("TMPDIR", "")
                ev_seen_tmpdirs.append((td, bool(td and Path(td).is_dir())))
                return 0, "ok", False, 0.02

            for eval_mode, jid, payload in (
                ("fuzz_inputs", "ev_fuzz", b"seedbytes"),
                ("functional_script", "ev_func", b"print('hello')\n"),
            ):
                expected_ev_tmp = short_job_tmp_dir(cfg.tmp_dir, jid, "ev")
                ev_seen_tmpdirs.clear()
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_eval),
                ):
                    ev_res = run_eval_harness(
                        job_id=jid,
                        repo_url=upstream.as_uri(),
                        head_sha=head_sha,
                        mode=eval_mode,
                        target="tx_pool",
                        timeout_s=30.0,
                        payload_bytes=payload,
                        config=cfg,
                        git_manager=gm,
                    )
                self.assertTrue(ev_res["all_passed"], msg=ev_res)
                self.assertGreaterEqual(len(ev_seen_tmpdirs), 1)
                for td, existed in ev_seen_tmpdirs:
                    self.assertEqual(td, str(expected_ev_tmp))
                    self.assertTrue(existed)
                self.assertFalse(expected_ev_tmp.exists())

            # Exception inside run_eval_harness still cleans up eval_tmpdir
            expected_ev_err_tmp = short_job_tmp_dir(cfg.tmp_dir, "ev_err", "ev")
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=RuntimeError("eval boom")),
            ):
                ev_err_res = run_eval_harness(
                    job_id="ev_err",
                    repo_url=upstream.as_uri(),
                    head_sha=head_sha,
                    mode="fuzz_inputs",
                    target="tx_pool",
                    timeout_s=30.0,
                    payload_bytes=b"seedbytes",
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(ev_err_res["status"], "failed")
            self.assertFalse(expected_ev_err_tmp.exists())

    def test_fuzz_coverage_scales_per_target_and_helper_timeouts_keeping_1000_seeds(self) -> None:
        from types import SimpleNamespace

        from bitcoin_audit_worker.fuzz_deep_runner import (
            MAX_INLINE_CORPUS_SEEDS,
            MAX_INLINE_DISCOVERED_SEEDS,
            _effective_fuzz_coverage_timeouts,
        )

        # Invariants: default is 300.0s and 1000 inline seeds remain intact
        self.assertEqual(DynamicConfig().fuzz_coverage_target_timeout_s, 300.0)
        self.assertEqual(MAX_INLINE_CORPUS_SEEDS, 1000)
        self.assertEqual(MAX_INLINE_DISCOVERED_SEEDS, 1000)

        # Invalid/missing fuzz_coverage_target_timeout_s (including bool) falls back cleanly to (300.0, 30.0, 60.0)
        for bad_val in (None, True, False, 0.0, -10.0, float("nan"), float("inf"), "bad"):
            self.assertEqual(
                _effective_fuzz_coverage_timeouts(SimpleNamespace(fuzz_coverage_target_timeout_s=bad_val)),
                (300.0, 30.0, 60.0),
                msg=f"bad_val={bad_val!r}",
            )
        self.assertEqual(_effective_fuzz_coverage_timeouts(SimpleNamespace()), (300.0, 30.0, 60.0))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            src_file = wt / "src" / "txmempool.cpp"
            src_file.parent.mkdir(parents=True, exist_ok=True)
            src_file.write_text("int f() {\n    return 1;\n}\n", encoding="utf-8")

            corpora_dir = root / "fuzz_corpora"
            seed_dir = corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            # Create >1000 seeds to prove all 1000 inline seeds remain staged intact
            for idx in range(1005):
                (seed_dir / f"s{idx:04d}").write_bytes(b"a")

            def _run_case(
                target_timeout_s: float,
                *,
                deadline_offset_s: float = 5000.0,
                fail_first_merged_export: bool = False,
            ) -> tuple[dict[str, Any], dict[str, list[float]], int]:
                cfg = DynamicConfig(
                    worktree_dir=wt,
                    build_dir=root / "build",
                    fuzz_build_dir=root / "build-fuzz",
                    cov_build_dir=root / "build-cov",
                    ccache_dir=root / "ccache",
                    fuzz_corpora_dir=corpora_dir,
                    fuzz_discovered_dir=root / "fuzz_discovered",
                    tmp_dir=root / "tmp",
                    fuzz_coverage_target_timeout_s=target_timeout_s,
                )
                recorded: dict[str, list[float]] = {
                    "target_replay": [],
                    "per_target_profdata": [],
                    "per_target_cov": [],
                    "merged_profdata": [],
                    "merged_cov": [],
                }
                staged_seed_count = 0
                merged_export_attempts = 0

                def fake_cov(
                    cmd,
                    *,
                    cwd,
                    env=None,
                    timeout_s=600.0,
                    low_priority=False,
                    max_capture_bytes=None,
                ):
                    nonlocal staged_seed_count, merged_export_attempts
                    cmd_list = list(cmd)
                    if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                        return 0, "tx_pool\n", False, 0.01
                    if env and env.get("LLVM_PROFILE_FILE"):
                        recorded["target_replay"].append(float(timeout_s))
                        if len(cmd_list) >= 2 and Path(cmd_list[1]).is_dir():
                            staged_seed_count = sum(1 for p in Path(cmd_list[1]).iterdir() if p.is_file())
                        Path(env["LLVM_PROFILE_FILE"]).write_bytes(b"profraw")
                        return 0, "", False, 0.05
                    if cmd_list[:2] == ["llvm-profdata", "merge"]:
                        out_path = Path(cmd_list[cmd_list.index("-o") + 1])
                        out_path.write_bytes(b"profdata")
                        if out_path.name == "merged.profdata":
                            recorded["merged_profdata"].append(float(timeout_s))
                        else:
                            recorded["per_target_profdata"].append(float(timeout_s))
                        return 0, "", False, 0.02
                    if cmd_list[:2] == ["llvm-cov", "export"]:
                        if "-summary-only" in cmd_list:
                            recorded["per_target_cov"].append(float(timeout_s))
                            summary_payload = {
                                "data": [
                                    {
                                        "files": [
                                            {
                                                "filename": f"{wt}/src/txmempool.cpp",
                                                "summary": {"lines": {"covered": 2}},
                                            }
                                        ]
                                    }
                                ]
                            }
                            return 0, json.dumps(summary_payload), False, 0.02
                        recorded["merged_cov"].append(float(timeout_s))
                        merged_export_attempts += 1
                        if fail_first_merged_export and merged_export_attempts == 1:
                            return 1, "unmapped file", False, 0.02
                        cov_payload = {
                            "data": [
                                {
                                    "files": [
                                        {
                                            "filename": f"{wt}/src/txmempool.cpp",
                                            "segments": [[2, 1, 1, True, True, False]],
                                        }
                                    ]
                                }
                            ]
                        }
                        return 0, json.dumps(cov_payload), False, 0.02
                    return 0, "", False, 0.01

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cov):
                    res, _cov_map, timed_out = run_fuzz_coverage(
                        wt,
                        ["tx_pool"],
                        {"src/txmempool.cpp": {2}},
                        cfg,
                        job_id=f"cov_scale_{int(target_timeout_s)}",
                        deadline=time.monotonic() + deadline_offset_s,
                        corpora_lock=threading.Lock(),
                        reachability_files=["src/txmempool.cpp"],
                        skip_build=True,
                    )
                self.assertFalse(timed_out)
                self.assertTrue(res["ran"])
                self.assertTrue(res["ok"])
                return res, recorded, staged_seed_count

            # 1. Scale 1.5x (450.0s target): per-target replay = 450.0s, per-target helpers = 45.0s,
            #    merged helpers (including unfiltered llvm-cov fallback) = 90.0s, 1000 inline seeds intact
            _res_hi, rec_hi, staged_hi = _run_case(450.0, fail_first_merged_export=True)
            self.assertEqual(rec_hi["target_replay"], [450.0])
            self.assertEqual(rec_hi["per_target_profdata"], [45.0])
            self.assertEqual(rec_hi["per_target_cov"], [45.0])
            self.assertEqual(rec_hi["merged_profdata"], [90.0])
            self.assertEqual(rec_hi["merged_cov"], [90.0, 90.0])
            self.assertEqual(staged_hi, MAX_INLINE_CORPUS_SEEDS)

            # 2. Scale 0.5x (150.0s target): per-target replay = 150.0s, while helpers do NOT shrink below 30s/60s
            _res_lo, rec_lo, staged_lo = _run_case(150.0)
            self.assertEqual(rec_lo["target_replay"], [150.0])
            self.assertEqual(rec_lo["per_target_profdata"], [30.0])
            self.assertEqual(rec_lo["per_target_cov"], [30.0])
            self.assertEqual(rec_lo["merged_profdata"], [60.0])
            self.assertEqual(rec_lo["merged_cov"], [60.0])
            self.assertEqual(staged_lo, MAX_INLINE_CORPUS_SEEDS)

            # 3. Tight remaining overall deadline still bounds both replay and helper timeouts
            _res_tight, rec_tight, _ = _run_case(600.0, deadline_offset_s=20.0)
            self.assertEqual(len(rec_tight["target_replay"]), 1)
            self.assertLessEqual(rec_tight["target_replay"][0], 20.0)
            self.assertLessEqual(rec_tight["per_target_profdata"][0], 20.0)
            self.assertLessEqual(rec_tight["merged_cov"][0], 20.0)

    def test_eval_crash_marker_regex_tightened_and_bitcoin_core_aborts(self) -> None:
        from bitcoin_audit_worker.fuzz_deep_runner import _EVAL_CRASH_MARKER_RE

        should_match = (
            "==123== ERROR: libFuzzer: deadly signal",
            "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1",
            "SUMMARY: libFuzzer: deadly signal",
            "SUMMARY: libFuzzer: out-of-memory",
            "==1==AddressSanitizer CHECK failed: /src/asan_allocator.cpp:123",
            "==1==ERROR: LeakSanitizer: detected memory leaks",
            "==1==ERROR: HWAddressSanitizer: tag-mismatch",
            (
                "/data/worktrees/dynamic/src/test/fuzz/txdownloadman.cpp:455 "
                "void txdownloadman_impl_fuzz_target(FuzzBufferType): "
                "`txdownload_impl.m_orphanage->HaveTx(h)` check failed."
            ),
            "INFO: seed\n`x > 0` check failed.\n",
            "progress\r`x > 0` check failed.",
            "/data/worktrees/dynamic/src/net_processing.cpp:3465 void Foo(): unreachable.",
            "INFO: seed\nsrc/net_processing.cpp:3465 void Foo(): unreachable.\n",
        )
        for sample in should_match:
            with self.subTest(match=sample):
                self.assertIsNotNone(_EVAL_CRASH_MARKER_RE.search(sample))

        should_not_match = (
            "Combine libFuzzer with AddressSanitizer or similar for better crash reports.",
            "==12345==LeakSanitizer has encountered a fatal error.",
            "==123== ERROR: libFuzzer: timeout after 60 seconds",
            "==123== ERROR: libFuzzer:   TIMEOUT after 60 seconds",
            "==123== ERROR: libFuzzer: ",
            "==123== ERROR: libFuzzer:\n",
            "==123== ERROR: libFuzzer:   \r\nSUMMARY: libFuzzer: timeout\n",
            "==123== ERROR: libFuzzer:\x0btimeout",
            "==123== ERROR: libFuzzer:\x0ctimeout",
            "==123== ERROR: ",
            "==123==ERROR: ",
            "SUMMARY: libFuzzer: timeout",
            "SUMMARY: libFuzzer:   timeout",
            "SUMMARY: libFuzzer: TIMEOUT",
            "SUMMARY: libFuzzer: ",
            'error: in "suite/case": check false has failed',
            "2026-12-30T00:00:00Z TestFramework (ERROR): Assertion failed",
            "the `foo` check failed earlier",
            "src/net_processing.cpp:42 fn(): `   ` check failed.",
            "src/net_processing.cpp:42     : unreachable.",
            "Compiling src/net_processing.cpp:3465\nwarning: something: unreachable.",
        )
        for sample in should_not_match:
            with self.subTest(no_match=sample):
                self.assertIsNone(_EVAL_CRASH_MARKER_RE.search(sample))


if __name__ == "__main__":
    unittest.main()
