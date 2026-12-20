"""Tests for GitRepoManager, BuildManager, TargetPlanner, and multi-engine runners."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_fuzz_lab.config import FuzzerConfig
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.engines.afl_engine import run_afl_slot
from bitcoin_fuzz_lab.engines.ephyra_engine import run_ephyra_slot
from bitcoin_fuzz_lab.engines.honggfuzz_engine import (
    probe_honggfuzz_supported,
    reset_honggfuzz_probe_cache,
    run_honggfuzz_slot,
)
from bitcoin_fuzz_lab.engines.libfuzzer_engine import run_libfuzzer_slot
from bitcoin_fuzz_lab.engines.replay_engine import (
    reset_lsan_probe_cache,
    run_replay_slot,
)
from bitcoin_fuzz_lab.git_builder import BuildManager, GitRepoManager, run_git as real_run_git
from bitcoin_fuzz_lab.process_guard import SubprocessResult
from bitcoin_fuzz_lab.target_planner import (
    TargetPlanner,
    discover_cpp_fuzz_targets,
    discover_ephyra_suites,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "init.defaultBranch=master",
            *args,
        ],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


class GitAndBuildManagerTests(unittest.TestCase):
    def _create_seed_repos(self, root: Path) -> tuple[Path, Path, str, str, str]:
        upstream_repo = root / "upstream_repo"
        fork_repo = root / "fork_repo"
        upstream_repo.mkdir()
        fork_repo.mkdir()

        for repo in (upstream_repo, fork_repo):
            _git(repo, "init", "-b", "master")
            (repo / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.22)\n", encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "validation.cpp").write_text("int ValidateBlock() { return 1; }\n", encoding="utf-8")
            (repo / "doc").mkdir()
            (repo / "doc" / "README.md").write_text("docs v1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "initial commit")

        sha1 = _git(fork_repo, "rev-parse", "HEAD")

        # Commit 2: docs + python test only -> C++ tree hash must stay identical
        (fork_repo / "doc" / "README.md").write_text("docs v2\n", encoding="utf-8")
        (fork_repo / "test" / "functional").mkdir(parents=True)
        (fork_repo / "test" / "functional" / "feature_test.py").write_text("print('hi')\n", encoding="utf-8")
        _git(fork_repo, "add", ".")
        _git(fork_repo, "commit", "-m", "docs and python only")
        sha2 = _git(fork_repo, "rev-parse", "HEAD")

        # Commit 3: C++ change -> C++ tree hash must change
        (fork_repo / "src" / "validation.cpp").write_text("int ValidateBlock() { return 2; }\n", encoding="utf-8")
        _git(fork_repo, "add", ".")
        _git(fork_repo, "commit", "-m", "cpp change")
        sha3 = _git(fork_repo, "rev-parse", "HEAD")

        return fork_repo, upstream_repo, sha1, sha2, sha3

    @staticmethod
    def _can_git_local_transport(repo: Path, tmp_root: Path) -> bool:
        probe = subprocess.run(
            ["git", "clone", "--no-checkout", repo.resolve().as_uri(), str(tmp_root / "probe_clone")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return probe.returncode == 0

    def test_git_sync_worktree_tree_hash_and_recovery(self) -> None:
        import contextlib
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fork_repo, upstream_repo, sha1, sha2, sha3 = self._create_seed_repos(root)
            cfg = FuzzerConfig(
                data_dir=root / "data",
                target_repo_url=fork_repo.resolve().as_uri(),
                target_branch="master",
                upstream_repo_url=upstream_repo.resolve().as_uri(),
                upstream_branch="master",
                allow_local_repos=True,
            )
            mgr = GitRepoManager(cfg)

            use_real_transport = self._can_git_local_transport(fork_repo, root)

            def _sandbox_run_git(args, *, cwd, timeout_s=600.0, env=None, check=True):
                if args and args[0] == "clone":
                    dest = Path(args[-1])
                    shutil.copytree(fork_repo / ".git", dest / ".git")
                    _git(dest, "remote", "add", "origin", cfg.target_repo_url)
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                if args and args[0] == "fetch":
                    if "refs/heads/master" in args:
                        (Path(cwd) / ".git" / "FETCH_HEAD").write_text(
                            f"{sha3}\t\tbranch 'master' of {cfg.target_repo_url}\n",
                            encoding="utf-8",
                        )
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            ctx = (
                contextlib.nullcontext()
                if use_real_transport
                else mock.patch("bitcoin_fuzz_lab.git_builder.run_git", side_effect=_sandbox_run_git)
            )
            with ctx:
                resolved = mgr.sync_repos()
                self.assertEqual(resolved, sha3)

                wt1 = mgr.prepare_worktree("wt1", sha1)
                wt2 = mgr.prepare_worktree("wt2", sha2)
                wt3 = mgr.prepare_worktree("wt3", sha3)

                h1 = mgr.compute_cpp_tree_hash(wt1)
                h2 = mgr.compute_cpp_tree_hash(wt2)
                h3 = mgr.compute_cpp_tree_hash(wt3)
                self.assertEqual(h1, h2)
                self.assertNotEqual(h2, h3)

                # Stale .lock recovery
                (cfg.clone_dir / ".git" / "index.lock").write_text("stale", encoding="utf-8")
                (cfg.clone_dir / ".git" / "HEAD.lock").write_text("stale", encoding="utf-8")
                self.assertEqual(mgr.sync_repos(), sha3)
                self.assertFalse((cfg.clone_dir / ".git" / "index.lock").exists())

                # Corrupt clone recovery (non-git directory in clone_dir)
                for item in list((cfg.clone_dir / ".git").iterdir()):
                    if item.is_file():
                        item.unlink()
                (cfg.clone_dir / ".git" / "HEAD").write_text("corrupt", encoding="utf-8")
                self.assertEqual(mgr.sync_repos(), sha3)

    def test_build_manager_presets_cmake_flags_and_stamp_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            cfg = FuzzerConfig(
                data_dir=root / "data",
                build_jobs=6,
                link_jobs=3,
                ccache_max_gb=50,
            )
            bm = BuildManager(cfg)
            recorded_calls: list[tuple[list[str], dict[str, str]]] = []

            def fake_run_guarded(cmd, *, cwd, env, **kwargs):
                recorded_calls.append((list(cmd), dict(env)))
                # Create expected build outputs during build step
                if len(cmd) >= 2 and cmd[1] == "--build":
                    bdir = Path(cmd[2])
                    if bdir.name in ("build_ephyra_cov", "build_ephyra_san"):
                        (bdir / "lib").mkdir(parents=True, exist_ok=True)
                        (bdir / "lib" / "libbitcoin_node.a").write_bytes(b"archive")
                    else:
                        (bdir / "bin").mkdir(parents=True, exist_ok=True)
                        fuzz_name = "fuzz.exe" if os.name == "nt" else "fuzz"
                        (bdir / "bin" / fuzz_name).write_bytes(b"bin")
                return SubprocessResult(0, "ok", False, False, False, 0.1)

            with (
                mock.patch("bitcoin_fuzz_lab.git_builder.run_guarded_subprocess", side_effect=fake_run_guarded),
                mock.patch("bitcoin_fuzz_lab.engines.honggfuzz_engine.probe_honggfuzz_supported", return_value=(True, "ok")),
            ):
                results = bm.build_all(wt, tree_hash="deadbeef" * 8, commit_sha="a" * 40)

            expected_presets = {
                "build_ephyra_cov",
                "build_ephyra_san",
                "build_fuzz_nosan",
                "build_fuzz_san",
                "build_afl",
                "build_afl_cmplog",
                "build_hfuzz",
                "build_valgrind",
            }
            self.assertEqual(set(results.keys()), expected_presets)
            for name, res in results.items():
                self.assertTrue(res.ok, name)
                self.assertFalse(res.skipped, name)
                stamp_path = bm.build_dir_for(name) / ".fuzz_lab_stamp.json"
                self.assertTrue(stamp_path.is_file())
                stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
                self.assertEqual(stamp["tree_hash"], "deadbeef" * 8)

            # Inspect CMake configure flags across presets
            cfg_cmds = [" ".join(c) for c, _ in recorded_calls if "-S" in c]
            self.assertTrue(any("-DCMAKE_JOB_POOLS=compile=6;link=3" in c for c in cfg_cmds))
            self.assertTrue(any("-fprofile-instr-generate -fcoverage-mapping" in c and "-DBUILD_FUZZ_BINARY=OFF" in c for c in cfg_cmds))
            self.assertTrue(any("-DSANITIZERS=address,undefined" in c for c in cfg_cmds))
            self.assertTrue(any("-DBUILD_DAEMON=OFF" in c for c in cfg_cmds))
            self.assertTrue(any("-DSANITIZERS=fuzzer" in c and "-DBUILD_FOR_FUZZING=ON" in c for c in cfg_cmds))
            self.assertTrue(any("-DSANITIZERS=fuzzer,address,undefined,float-divide-by-zero,integer" in c for c in cfg_cmds))
            self.assertTrue(any("afl-clang-lto" in c for c in cfg_cmds))
            self.assertTrue(any("hfuzz-clang" in c for c in cfg_cmds))
            self.assertTrue(any("-DWITH_USDT=OFF" in c for c in cfg_cmds))

            cmplog_envs = [e for c, e in recorded_calls if e.get("AFL_LLVM_CMPLOG") == "1"]
            self.assertTrue(cmplog_envs)
            self.assertEqual(cmplog_envs[0]["CCACHE_MAXSIZE"], "50G")
            self.assertEqual(cmplog_envs[0]["HOME"], "/nonexistent")

            # Second call with identical tree_hash must skip all rebuilds
            recorded_calls.clear()
            with mock.patch("bitcoin_fuzz_lab.engines.honggfuzz_engine.probe_honggfuzz_supported", return_value=(True, "ok")):
                results2 = bm.build_all(wt, tree_hash="deadbeef" * 8, commit_sha="a" * 40)
            self.assertEqual(len(recorded_calls), 0)
            for res in results2.values():
                self.assertTrue(res.ok)
                self.assertTrue(res.skipped)
                self.assertEqual(res.skipped_reason, "unchanged_tree_hash")


class TargetPlannerTests(unittest.TestCase):
    def test_discovery_60_40_split_and_override_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            fuzz_dir = wt / "src" / "test" / "fuzz"
            fuzz_dir.mkdir(parents=True)
            (fuzz_dir / "txgraph.cpp").write_text(
                '#include "txgraph.h"\nFUZZ_TARGET(txgraph_fuzz)\n{\n}\n',
                encoding="utf-8",
            )
            (fuzz_dir / "script.cpp").write_text(
                '#include "script/interpreter.h"\nFUZZ_TARGET_INIT(script_eval, init_fn)\n{\n}\n',
                encoding="utf-8",
            )
            (fuzz_dir / "addrman.cpp").write_text(
                '#include "addrman.h"\nFUZZ_TARGET(addrman)\n{\n}\n',
                encoding="utf-8",
            )

            # Runtime PRINT_ALL_FUZZ_TARGETS_AND_ABORT=1 seam
            fake_bin = root / "fuzz"
            fake_bin.write_bytes(b"stub")
            with mock.patch(
                "bitcoin_fuzz_lab.target_planner.run_guarded_subprocess",
                return_value=SubprocessResult(0, "runtime_target\ntxgraph_fuzz\n", False, False, False, 0.01),
            ):
                cpp_targets = discover_cpp_fuzz_targets(wt, fuzz_bin=fake_bin)
            self.assertEqual(cpp_targets[0], "runtime_target")
            self.assertIn("txgraph_fuzz", cpp_targets)
            self.assertIn("script_eval", cpp_targets)
            self.assertIn("addrman", cpp_targets)

            ephyra_dir = root / "ephyra"
            (ephyra_dir / "cluster-mempool").mkdir(parents=True)
            custom_dir = root / "data" / "harnesses" / "custom"
            (custom_dir / "my_custom_suite").mkdir(parents=True)
            (custom_dir / "my_custom_suite" / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
            (custom_dir / "ignored_dir").mkdir(parents=True)

            suites = discover_ephyra_suites(ephyra_dir, custom_dir)
            suite_names = [s.name for s in suites]
            self.assertIn("txgraph_model", suite_names)
            self.assertIn("mini_miner_prop", suite_names)
            self.assertIn("my_custom_suite", suite_names)
            self.assertNotIn("ignored_dir", suite_names)

            cfg = FuzzerConfig(
                data_dir=root / "data",
                ephyra_dir=ephyra_dir,
                fork_tier_a_weight=0.60,
            )
            planner = TargetPlanner(cfg)
            all_desc = planner.refresh(wt, divergent_files=["src/txgraph.cpp"])
            by_name = {d.name: d for d in all_desc}
            self.assertEqual(by_name["txgraph_fuzz"].tier, "A")
            self.assertEqual(by_name["txgraph_model"].tier, "A")
            self.assertEqual(by_name["script_eval"].tier, "B")
            self.assertEqual(by_name["addrman"].tier, "B")

            # Verify exact 60/40 Tier A / Tier B split over 10-slot window
            picks_10 = [planner.select_next(kind="libfuzzer") for _ in range(10)]
            tier_a_count = sum(1 for p in picks_10 if p is not None and p.tier == "A")
            tier_b_count = sum(1 for p in picks_10 if p is not None and p.tier == "B")
            self.assertEqual((tier_a_count, tier_b_count), (6, 4))

            # Override target filtering restricts selection strictly to diff-mapped targets
            ov_targets = planner.targets_for_changed_files(["src/script/interpreter.cpp"])
            self.assertEqual(ov_targets, ["script_eval"])
            ov_picks = [planner.select_next(kind="libfuzzer", override_targets=ov_targets) for _ in range(3)]
            self.assertTrue(all(p is not None and p.name == "script_eval" for p in ov_picks))

    def test_discover_ephyra_suites_prefers_nested_case_studies_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ephyra_dir = root / "ephyra"
            nested = ephyra_dir / "case-studies" / "bitcoin" / "cluster-mempool"
            nested.mkdir(parents=True)
            custom_dir = root / "custom"

            suites = discover_ephyra_suites(ephyra_dir, custom_dir)
            suite_names = [s.name for s in suites]
            self.assertIn("txgraph_model", suite_names)
            self.assertIn("mini_miner_prop", suite_names)
            self.assertTrue(all(s.suite_path == str(nested) for s in suites))


class EnginesTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_honggfuzz_probe_cache()
        reset_lsan_probe_cache()

    def tearDown(self) -> None:
        reset_honggfuzz_probe_cache()
        reset_lsan_probe_cache()

    def test_ephyra_engine_tier1_tier2_env_and_crash_recording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            ephyra_dir = root / "ephyra"
            (ephyra_dir / "cluster-mempool" / "tests").mkdir(parents=True)
            (ephyra_dir / "cluster-mempool" / "tests" / "mempool_cluster.rs").write_text("// test\n", encoding="utf-8")
            (ephyra_dir / "cluster-mempool" / "tests" / "txgraph_model.rs").write_text("// test\n", encoding="utf-8")
            (data_dir / "build_ephyra_san" / "lib").mkdir(parents=True)
            (data_dir / "build_ephyra_cov" / "lib").mkdir(parents=True)

            cfg = FuzzerConfig(
                data_dir=data_dir,
                ephyra_dir=ephyra_dir,
                slot_duration_s=30,
                ephyra_tests_per_slot=500,
                ephyra_failures_cap=5,
            )
            vault = CrashVault(cfg.crashes_dir)
            calls: list[tuple[list[str], dict[str, str]]] = []

            def fake_run(cmd, *, cwd, env, **kwargs):
                calls.append((list(cmd), dict(env)))
                return SubprocessResult(
                    returncode=101,
                    output=(
                        "thread 'prop_fee' panicked at src/lib.rs:9:1: invariant broken\n"
                        "EPHYRA_REPLAY=777:42\n"
                        "executed: 120\n"
                    ),
                    timed_out=False,
                    preempted=False,
                    oom_killed=False,
                    elapsed_s=0.2,
                )

            with (
                mock.patch("bitcoin_fuzz_lab.engines.ephyra_engine.run_guarded_subprocess", side_effect=fake_run),
                mock.patch.dict(os.environ, {"GH_TOKEN": "secret-gh-tok", "DEEPSEEK_API_KEY": "secret-ds"}, clear=False),
            ):
                res_t2 = run_ephyra_slot(
                    cfg,
                    target="mempool_cluster",
                    target_sha="a" * 40,
                    ref_label="master",
                    seed=777,
                    crash_vault=vault,
                )
            self.assertFalse(res_t2.ok)
            self.assertEqual(res_t2.crashes_found, 1)
            self.assertEqual(res_t2.execs, 120)
            cmd_t2, env_t2 = calls[0]
            self.assertEqual(cmd_t2, ["cargo", "test", "--release", "--offline", "--test", "mempool_cluster"])
            self.assertEqual(env_t2["CLUSTER_WORKER_MODE"], "san")
            self.assertEqual(env_t2["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env_t2["CARGO_BUILD_JOBS"], str(cfg.build_jobs))
            self.assertEqual(env_t2["CARGO_HOME"], str(ephyra_dir / ".cargo"))
            self.assertNotIn("GH_TOKEN", env_t2)
            self.assertNotIn("DEEPSEEK_API_KEY", env_t2)
            self.assertEqual(len(vault.list_crashes()), 1)

            calls.clear()
            with mock.patch(
                "bitcoin_fuzz_lab.engines.ephyra_engine.run_guarded_subprocess",
                return_value=SubprocessResult(0, "1 passed; 0 failed", False, False, False, 0.1),
            ) as m_run:
                res_t1 = run_ephyra_slot(cfg, target="txgraph_model", seed=11)
            self.assertTrue(res_t1.ok)
            env_t1 = m_run.call_args.kwargs["env"]
            self.assertNotIn("CLUSTER_WORKER_MODE", env_t1)

    def test_ephyra_engine_tier2_worker_build_failure_returns_slot_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            ephyra_dir = root / "ephyra"
            (ephyra_dir / "cluster-mempool" / "tests").mkdir(parents=True)
            (ephyra_dir / "cluster-mempool" / "tests" / "mempool_cluster.rs").write_text("// test\n", encoding="utf-8")
            (data_dir / "build_ephyra_san" / "lib").mkdir(parents=True)
            cfg = FuzzerConfig(data_dir=data_dir, ephyra_dir=ephyra_dir, slot_duration_s=30)

            with mock.patch(
                "bitcoin_fuzz_lab.engines.ephyra_engine._ensure_ephyra_tier2_workers",
                return_value=(False, "tier2 worker compile failed"),
            ):
                res = run_ephyra_slot(cfg, target="mempool_cluster", target_sha="b" * 40, seed=42)

            self.assertFalse(res.ok)
            self.assertEqual(res.engine, "ephyra")
            self.assertEqual(res.target, "mempool_cluster")
            self.assertEqual(res.skipped_reason, "tier2_workers_failed")
            self.assertEqual(res.details.get("error"), "tier2 worker compile failed")
            self.assertGreaterEqual(res.duration_s, 0.0)

    def test_afl_libfuzzer_and_honggfuzz_seccomp_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            wt = root / "wt"
            wt.mkdir()
            (data_dir / "qa-assets" / "fuzz_dicts").mkdir(parents=True)
            dict_path = data_dir / "qa-assets" / "fuzz_dicts" / "script.dict"
            dict_path.write_text('kw="OP_CHECKSIG"\n', encoding="utf-8")

            (data_dir / "build_afl" / "bin").mkdir(parents=True)
            (data_dir / "build_afl_cmplog" / "bin").mkdir(parents=True)
            (data_dir / "build_fuzz_nosan" / "bin").mkdir(parents=True)
            (data_dir / "build_hfuzz" / "bin").mkdir(parents=True)
            exe_suffix = ".exe" if os.name == "nt" else ""
            (data_dir / "build_afl" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"afl")
            (data_dir / "build_afl_cmplog" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"cmplog")
            (data_dir / "build_fuzz_nosan" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"nosan")
            (data_dir / "build_hfuzz" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"hfuzz")

            cfg = FuzzerConfig(
                data_dir=data_dir,
                slot_duration_s=45,
                fuzz_cores=2,
                fuzz_rss_limit_mb=2048,
            )

            # AFL++ command & env
            with (
                mock.patch("bitcoin_fuzz_lab.engines.afl_engine.shutil.which", return_value="/usr/bin/afl-fuzz"),
                mock.patch(
                    "bitcoin_fuzz_lab.engines.afl_engine.run_guarded_subprocess",
                    return_value=SubprocessResult(0, "ok", False, False, False, 0.2),
                ) as m_afl,
            ):
                afl_res = run_afl_slot(cfg, target="script", worktree_dir=wt)
            self.assertTrue(afl_res.ok)
            afl_cmd = m_afl.call_args.args[0]
            afl_env = m_afl.call_args.kwargs["env"]
            self.assertIn("-c", afl_cmd)
            self.assertIn("-x", afl_cmd)
            self.assertIn(str(dict_path), afl_cmd)
            self.assertEqual(afl_env["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"], "1")
            self.assertEqual(afl_env["AFL_SKIP_CPUFREQ"], "1")
            self.assertEqual(afl_env["AFL_NO_AFFINITY"], "1")
            self.assertEqual(afl_env["AFL_EXIT_ON_TIME"], "1")

            # libFuzzer command & -dict=
            with mock.patch(
                "bitcoin_fuzz_lab.engines.libfuzzer_engine.run_guarded_subprocess",
                return_value=SubprocessResult(0, "Done 1234 runs in 1 second", False, False, False, 0.2),
            ) as m_lf:
                lf_res = run_libfuzzer_slot(cfg, target="script", worktree_dir=wt)
            self.assertTrue(lf_res.ok)
            self.assertEqual(lf_res.execs, 1234)
            lf_cmd = m_lf.call_args.args[0]
            self.assertIn(f"-dict={dict_path}", lf_cmd)
            self.assertIn("-jobs=2", lf_cmd)
            self.assertIn("-workers=2", lf_cmd)
            self.assertIn("-rss_limit_mb=2048", lf_cmd)

            # Honggfuzz seccomp probe graceful fallback without error loop
            with mock.patch(
                "bitcoin_fuzz_lab.engines.honggfuzz_engine.run_guarded_subprocess",
                return_value=SubprocessResult(1, "ptrace: Operation not permitted (seccomp)", False, False, False, 0.1),
            ) as m_probe:
                supported, reason = probe_honggfuzz_supported("honggfuzz")
                self.assertFalse(supported)
                self.assertEqual(reason, "unavailable_seccomp")
                # Cached: second call does not spawn subprocess again
                supported2, reason2 = probe_honggfuzz_supported("honggfuzz")
                self.assertFalse(supported2)
                self.assertEqual(reason2, "unavailable_seccomp")
                self.assertEqual(m_probe.call_count, 1)

                hf_res = run_honggfuzz_slot(cfg, target="script", worktree_dir=wt)
                self.assertTrue(hf_res.ok)
                self.assertEqual(hf_res.skipped_reason, "unavailable_seccomp")
                self.assertEqual(m_probe.call_count, 1)

    def test_afl_and_honggfuzz_exit_code_vs_timeout_ok_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            wt = root / "wt"
            wt.mkdir()
            (data_dir / "build_afl" / "bin").mkdir(parents=True)
            (data_dir / "build_hfuzz" / "bin").mkdir(parents=True)
            exe_suffix = ".exe" if os.name == "nt" else ""
            (data_dir / "build_afl" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"afl")
            (data_dir / "build_hfuzz" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"hfuzz")
            cfg = FuzzerConfig(data_dir=data_dir, slot_duration_s=20)

            with (
                mock.patch("bitcoin_fuzz_lab.engines.afl_engine.shutil.which", return_value="/usr/bin/afl-fuzz"),
                mock.patch(
                    "bitcoin_fuzz_lab.engines.afl_engine.run_guarded_subprocess",
                    return_value=SubprocessResult(1, "afl startup error", False, False, False, 0.1),
                ),
            ):
                afl_fail = run_afl_slot(cfg, target="script", worktree_dir=wt)
            self.assertFalse(afl_fail.ok)

            with (
                mock.patch("bitcoin_fuzz_lab.engines.afl_engine.shutil.which", return_value="/usr/bin/afl-fuzz"),
                mock.patch(
                    "bitcoin_fuzz_lab.engines.afl_engine.run_guarded_subprocess",
                    return_value=SubprocessResult(-1, "time budget elapsed", True, False, False, 20.0),
                ),
            ):
                afl_timeout = run_afl_slot(cfg, target="script", worktree_dir=wt)
            self.assertTrue(afl_timeout.ok)

            with (
                mock.patch("bitcoin_fuzz_lab.engines.honggfuzz_engine.probe_honggfuzz_supported", return_value=(True, "ok")),
                mock.patch(
                    "bitcoin_fuzz_lab.engines.honggfuzz_engine.run_guarded_subprocess",
                    return_value=SubprocessResult(1, "hfuzz fatal error", False, False, False, 0.1),
                ),
            ):
                hf_fail = run_honggfuzz_slot(cfg, target="script", worktree_dir=wt)
            self.assertFalse(hf_fail.ok)

            with (
                mock.patch("bitcoin_fuzz_lab.engines.honggfuzz_engine.probe_honggfuzz_supported", return_value=(True, "ok")),
                mock.patch(
                    "bitcoin_fuzz_lab.engines.honggfuzz_engine.run_guarded_subprocess",
                    return_value=SubprocessResult(-1, "iterations: 500", True, False, False, 20.0),
                ),
            ):
                hf_timeout = run_honggfuzz_slot(cfg, target="script", worktree_dir=wt)
            self.assertTrue(hf_timeout.ok)
            self.assertEqual(hf_timeout.execs, 500)

    def test_replay_engine_merge_san_valgrind_nondeterminism_and_crash_minimization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            wt = root / "wt"
            wt.mkdir()
            (data_dir / "build_fuzz_nosan" / "bin").mkdir(parents=True)
            (data_dir / "build_fuzz_san" / "bin").mkdir(parents=True)
            (data_dir / "build_valgrind" / "bin").mkdir(parents=True)
            exe_suffix = ".exe" if os.name == "nt" else ""
            (data_dir / "build_fuzz_nosan" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"nosan")
            (data_dir / "build_fuzz_san" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"san")
            (data_dir / "build_valgrind" / "bin" / f"fuzz{exe_suffix}").write_bytes(b"vg")

            cfg = FuzzerConfig(data_dir=data_dir, slot_duration_s=30, valgrind_replay_enabled=True)
            vault = CrashVault(cfg.crashes_dir)

            # Seed staged seeds & staged crash from AFL
            afl_seed_dir = cfg.work_dir / "staging_seeds" / "afl" / "script"
            afl_seed_dir.mkdir(parents=True)
            (afl_seed_dir / "seed1").write_bytes(b"seed-data-1")

            afl_crash_dir = cfg.work_dir / "staging_crashes" / "afl" / "script"
            afl_crash_dir.mkdir(parents=True)
            (afl_crash_dir / "crash_01").write_bytes(b"BIG_CRASH_PAYLOAD_1234567890")

            seen_cmds: list[tuple[list[str], dict[str, str]]] = []

            def fake_run(cmd, *, cwd, env, **kwargs):
                seen_cmds.append((list(cmd), dict(env)))
                cmd_str = " ".join(cmd)
                # 1. merge step: copy seed to corp_dir
                if "-merge=1" in cmd:
                    corp_dir = Path(cmd[cmd.index("-prefer_small=1") + 1])
                    (corp_dir / "merged_seed_1").write_bytes(b"seed-data-1")
                    return SubprocessResult(0, "MERGE: 1", False, False, False, 0.05)
                # 2. LSan probe
                if cmd[-1] == "--help":
                    return SubprocessResult(0, "LeakSanitizer has encountered a fatal error: ptrace", False, False, False, 0.02)
                # 3. crash minimization
                if "-minimize_crash=1" in cmd:
                    for arg in cmd:
                        if arg.startswith("-exact_artifact_path="):
                            Path(arg.split("=", 1)[1]).write_bytes(b"MIN")
                    return SubprocessResult(0, "minimized", False, False, False, 0.05)
                # 4. staged crash repro / determinism check
                if "crash_01" in cmd_str or "min_crash_01" in cmd_str:
                    return SubprocessResult(
                        1,
                        "==12==ERROR: AddressSanitizer: heap-buffer-overflow\n#0 0x1234 in EvalScript src/script/interpreter.cpp:99\n",
                        False,
                        False,
                        False,
                        0.02,
                    )
                # 5. FUZZ_NONDETERMINISM=1 failure
                if env.get("FUZZ_NONDETERMINISM") == "1":
                    return SubprocessResult(1, "ERROR: non-deterministic execution detected", False, False, False, 0.02)
                # 6. Valgrind error
                if cmd[0] == "valgrind":
                    return SubprocessResult(1, "==88== Invalid read of size 4\n==88==    at 0x400: ReadFn (src/util.cpp:10)", False, False, False, 0.05)
                # 7. Sanitizer batch replay
                return SubprocessResult(0, "Done 1 runs in 0 second", False, False, False, 0.02)

            with mock.patch("bitcoin_fuzz_lab.engines.replay_engine.run_guarded_subprocess", side_effect=fake_run):
                res = run_replay_slot(
                    cfg,
                    target="script",
                    worktree_dir=wt,
                    target_sha="d" * 40,
                    ref_label="master",
                    crash_vault=vault,
                )

            self.assertFalse(res.ok)
            self.assertEqual(res.new_seeds, 1)
            self.assertEqual(res.crashes_found, 3)  # afl minimized crash + nondeterminism + valgrind
            self.assertFalse(res.details["lsan_supported"])
            self.assertEqual(res.details["valgrind_seeds_checked"], 1)
            self.assertFalse(res.details["nondeterminism_ok"])

            # Verify -merge=1 -set_cover_merge=1 -prefer_small=1 flags used
            merge_cmds = [c for c, _ in seen_cmds if "-merge=1" in c]
            self.assertEqual(len(merge_cmds), 1)
            self.assertIn("-set_cover_merge=1", merge_cmds[0])
            self.assertIn("-prefer_small=1", merge_cmds[0])

            # Verify minimized crash recorded with b"MIN"
            crashes = vault.list_crashes()
            self.assertEqual(len(crashes), 3)
            afl_rec = next(r for r in crashes if r.engine == "afl")
            self.assertEqual(afl_rec.input_size_bytes, 3)
            self.assertTrue(afl_rec.deterministic)
            self.assertIn("replay_nondeterminism", {r.engine for r in crashes})
            self.assertIn("valgrind", {r.engine for r in crashes})

    def test_sync_qa_assets_uses_single_pack_and_long_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = FuzzerConfig(
                data_dir=root / "data",
                qa_assets_url="https://github.com/bitcoin-core/qa-assets.git",
            )
            mgr = GitRepoManager(cfg, git_timeout_s=300.0)
            calls: list[tuple[list[str], float]] = []

            def fake_run_git(args, *, cwd, timeout_s=300.0, **kwargs):
                calls.append((list(args), float(timeout_s)))
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with mock.patch("bitcoin_fuzz_lab.git_builder.run_git", side_effect=fake_run_git):
                mgr.sync_qa_assets()

            clone_args, clone_to = calls[0]
            self.assertEqual(clone_args[0], "clone")
            self.assertIn("--no-checkout", clone_args)
            self.assertIn("--sparse", clone_args)
            self.assertNotIn("--filter=blob:none", clone_args)
            self.assertGreaterEqual(clone_to, 1800.0)

            sparse_set = [c for c in calls if c[0][:2] == ["sparse-checkout", "set"]]
            self.assertEqual(len(sparse_set), 1)
            self.assertGreaterEqual(sparse_set[0][1], 1800.0)
            self.assertEqual(calls[-1][0][:3], ["checkout", "--force", "HEAD"])
            self.assertGreaterEqual(calls[-1][1], 1800.0)


if __name__ == "__main__":
    unittest.main()
