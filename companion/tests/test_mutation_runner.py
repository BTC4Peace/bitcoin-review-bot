"""Unit tests for diff-scoped C++ mutation testing runner (Pillar 1)."""

from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker.dynamic_runner import DynamicConfig
from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.mutation_runner import (
    MAX_MUTATION_SURVIVORS,
    build_mutation_cmake_configure_cmd,
    extract_diff_changed_lines,
    is_high_risk_cpp_path,
    is_production_cpp_path,
    run_mutation_test,
    write_diff_filtered_lcov,
)

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
except ImportError:
    from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport


def _init_mutants_db(db_path: Path, *, run_id: int, file_path: str, count: int) -> None:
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
                    f"@@ -{idx+1} +{idx+1} @@\n-a < b\n+a <= b",
                    "test_bitcoin --run_test=mempool_tests",
                    "pending",
                ),
            )
        conn.commit()
    finally:
        conn.close()


class TestMutationRunner(unittest.TestCase):
    def test_high_risk_and_production_cpp_classifiers(self) -> None:
        self.assertTrue(is_high_risk_cpp_path("src/consensus/tx_verify.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/script/interpreter.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/validation.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/txmempool.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/cluster_linearize.h"))
        self.assertTrue(is_high_risk_cpp_path("src/cluster_linearize.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/txgraph.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/txgraph.h"))
        self.assertTrue(is_high_risk_cpp_path("src/policy/fees.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/net_processing.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/wallet/spend.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/kernel/chain.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/ipc/capnp/init.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/crypto/sha256.cpp"))

        self.assertTrue(is_production_cpp_path("src/util/strencodings.cpp"))
        self.assertFalse(is_high_risk_cpp_path("src/util/strencodings.cpp"))

        # Nested test & fuzz paths MUST NOT be classified as production C++
        self.assertFalse(is_production_cpp_path("src/ipc/test/fuzz/ipc.cpp"))
        self.assertFalse(is_production_cpp_path("src/ipc/test/ipc_tests.cpp"))
        self.assertFalse(is_production_cpp_path("src/kernel/test/chain_tests.cpp"))
        self.assertFalse(is_production_cpp_path("src/wallet/test/coinselector_tests.cpp"))
        self.assertFalse(is_high_risk_cpp_path("src/wallet/test/coinselector_tests.cpp"))
        self.assertFalse(is_high_risk_cpp_path("src/test/txgraph_tests.cpp"))
        self.assertFalse(is_high_risk_cpp_path("src/test/cluster_linearize_tests.cpp"))

    def test_extract_diff_changed_lines_and_lcov_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, _pr_sha = _create_local_repo(root)

            # Modify production file and nested test file
            (upstream / "src" / "ipc" / "test").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "ipc" / "test" / "ipc_tests.cpp").write_text(
                "BOOST_AUTO_TEST_SUITE(ipc_tests)\n",
                encoding="utf-8",
            )
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 42;\n}\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "edit validation and ipc_tests"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            changed = extract_diff_changed_lines(upstream, head_sha, new_head)
            self.assertIn("src/validation.cpp", changed)
            self.assertNotIn("src/ipc/test/ipc_tests.cpp", changed)
            self.assertEqual(changed["src/validation.cpp"], {1, 2, 3})

            # LCOV without coverage map -> all changed lines
            lcov1 = root / "cov1.info"
            write_diff_filtered_lcov(lcov1, changed, None)
            txt1 = lcov1.read_text(encoding="utf-8")
            self.assertIn("SF:src/validation.cpp\n", txt1)
            self.assertIn("DA:1,1\nDA:2,1\nDA:3,1\n", txt1)

            # LCOV intersected with llvm-cov covered lines
            lcov2 = root / "cov2.info"
            write_diff_filtered_lcov(lcov2, changed, {"src/validation.cpp": {2, 99}})
            txt2 = lcov2.read_text(encoding="utf-8")
            self.assertIn("DA:2,1\n", txt2)
            self.assertNotIn("DA:1,1\n", txt2)
            self.assertNotIn("DA:99,1\n", txt2)

    def test_mutation_cmake_cmd_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(tmp_dir=root / "tmp", build_dir=root / "build")
            cmd = build_mutation_cmake_configure_cmd(root / "wt", cfg.mutation_dir / "build", cfg)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g0", cmd)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g0", cmd)
            self.assertIn("-DBUILD_TESTS=ON", cmd)
            self.assertIn("-DBUILD_SHARED_LIBS=ON", cmd)
            self.assertIn("-DBUILD_DAEMON=OFF", cmd)
            self.assertIn("-DENABLE_IPC=OFF", cmd)

    def test_run_mutation_test_caps_survivors_and_patch_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "src" / "util").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "util" / "helper.cpp").write_text("int h() { return 1; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add helper"], cwd=upstream)
            prev_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            # Build patch modifying both high-risk src/validation.cpp and normal src/util/helper.cpp
            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() { return 7; }\n", encoding="utf-8")
            (upstream / "src" / "util" / "helper.cpp").write_text("int h() { return 9; }\n", encoding="utf-8")
            patch_text = run_git(["diff"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp", "src/util/helper.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                mutation_max_high_risk=30,
                mutation_max_normal=10,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), prev_head, prev_head, cfg.worktree_dir)

                seen_cmds: list[list[str]] = []

                def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    seen_cmds.append(cmd_list)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rel_file = cmd_list[cmd_list.index("--file") + 1]
                        if "validation.cpp" in rel_file:
                            _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=45)
                        else:
                            _init_mutants_db(db_path, run_id=2, file_path=rel_file, count=20)
                        return 0, "", False, 0.1
                    if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rid = int(cmd_list[cmd_list.index("--run-id") + 1])
                        conn = sqlite3.connect(str(db_path))
                        try:
                            # Mark first 27 as survived (to test cap=25), rest killed
                            rows = conn.execute(
                                "SELECT id FROM mutants WHERE run_id = ? AND status = 'pending' ORDER BY id",
                                (rid,),
                            ).fetchall()
                            for idx, (mid,) in enumerate(rows):
                                st = "survived" if (rid == 1 and idx < 27) else "killed"
                                conn.execute("UPDATE mutants SET status = ? WHERE id = ?", (st, mid))
                            conn.commit()
                        finally:
                            conn.close()
                        return 0, "", False, 0.2
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, timed_out = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=prev_head,
                        head_sha=prev_head,
                        patch_text=patch_text,
                        candidate_unit_tests=["validation_tests"],
                        cov_covered_lines={"src/validation.cpp": {1}, "src/util/helper.cpp": {1}},
                        config=cfg,
                        git_manager=gm,
                        job_id="mut1",
                        deadline=time.monotonic() + 120.0,
                    )

            self.assertFalse(timed_out)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertTrue(res["coverage_guided"])
            # run_id=1 capped at 30, run_id=2 capped at 10 -> total 40 non-skipped mutants
            self.assertEqual(res["total_mutants"], 40)
            self.assertEqual(res["survived"], 27)
            self.assertEqual(res["killed"], 13)
            self.assertEqual(len(res["survivors"]), MAX_MUTATION_SURVIVORS)

            # High-risk file has NO --one-mutant; normal file HAS --one-mutant
            mutate_cmds = [c for c in seen_cmds if c[:2] == ["bcore-mutation", "mutate"]]
            val_cmd = next(c for c in mutate_cmds if "src/validation.cpp" in c)
            hlp_cmd = next(c for c in mutate_cmds if "src/util/helper.cpp" in c)
            self.assertNotIn("--one-mutant", val_cmd)
            self.assertIn("--one-mutant", hlp_cmd)

            # Analyze kill command includes --catch_system_error=no, integer --timeout, and --survival-threshold 1.0
            analyze_cmds = [c for c in seen_cmds if c[:2] == ["bcore-mutation", "analyze"]]
            self.assertEqual(len(analyze_cmds), 2)
            for ac in analyze_cmds:
                self.assertIn("--survival-threshold", ac)
                self.assertIn("1.0", ac)
                timeout_val = ac[ac.index("--timeout") + 1]
                self.assertTrue(timeout_val.isdigit(), f"expected integer --timeout, got {timeout_val!r}")
                self.assertEqual(timeout_val, "90")
                kill_cmd = ac[ac.index("-c") + 1]
                self.assertIn("--catch_system_error=no", kill_cmd)
                self.assertIn("--run_test=validation_tests", kill_cmd)

            # Verify mutation-base temp commit in mutation worktree
            log_out = run_git(["log", "-1", "--pretty=%s"], cwd=cfg.mutation_dir / "worktree").stdout.strip()
            self.assertEqual(log_out, "mutation-base")

    def test_missing_bcore_mutation_or_empty_diff_degrades_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(tmp_dir=root / "tmp", build_dir=root / "build")
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), base_sha, head_sha, cfg.worktree_dir)

                # Empty diff guard (head == base)
                res_empty, to_empty = run_mutation_test(
                    wt,
                    repo_url=upstream.as_uri(),
                    base_sha=head_sha,
                    head_sha=head_sha,
                    config=cfg,
                    git_manager=gm,
                    job_id="mut_empty",
                    deadline=time.monotonic() + 60.0,
                )
                self.assertFalse(res_empty["ran"])
                self.assertTrue(res_empty["ok"])
                self.assertFalse(to_empty)

                # Mocked subprocess that never creates SQLite DB -> graceful ran=False, ok=True
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", return_value=(0, "", False, 0.05)):
                    res_missing, to_missing = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_missing",
                        deadline=time.monotonic() + 60.0,
                    )
                self.assertFalse(res_missing["ran"])
                self.assertTrue(res_missing["ok"])
                self.assertFalse(to_missing)

    def test_mutation_lcov_starvation_fix_and_functional_kill_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "rpc_whitelist.py").write_text("print('ok')\n", encoding="utf-8")
            (upstream / "src" / "httprpc.cpp").write_text(
                "\n".join(f"int line_{i} = {i};" for i in range(1, 13)) + "\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add httprpc and rpc_whitelist"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            seen_cmds: list[list[str]] = []
            seen_lcov_text: list[str] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    lcov_p = Path(cmd_list[cmd_list.index("--cov") + 1])
                    seen_lcov_text.append(lcov_p.read_text(encoding="utf-8"))
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
                    _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=3)
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'killed'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=[],
                        candidate_functional_tests=["rpc_whitelist.py", "feature_dbcrash.py"],
                        changed_files=["src/httprpc.cpp", "test/functional/rpc_whitelist.py"],
                        # Only 1 of 12 lines covered by fuzz (<25%) -> must NOT starve the other 11 lines!
                        cov_covered_lines={"src/httprpc.cpp": {1}},
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_func",
                        deadline=time.monotonic() + 120.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertFalse(res["coverage_guided"])
            self.assertEqual(res["killed"], 3)
            # LCOV must include all 12 changed lines (not starved down to 1 fuzz-covered line)
            self.assertTrue(seen_lcov_text)
            self.assertIn("DA:12,1", seen_lcov_text[0])
            # Configure enabled bitcoind/bitcoin-cli and analyze kill_cmd invokes rpc_whitelist.py (not dbcrash)
            cfg_cmd = next(c for c in seen_cmds if c[:2] == ["cmake", "-S"])
            self.assertIn("-DBUILD_DAEMON=ON", cfg_cmd)
            self.assertIn("-DBUILD_CLI=ON", cfg_cmd)
            analyze_cmd = next(c for c in seen_cmds if c[:2] == ["bcore-mutation", "analyze"])
            timeout_val = analyze_cmd[analyze_cmd.index("--timeout") + 1]
            self.assertTrue(timeout_val.isdigit(), f"expected integer --timeout, got {timeout_val!r}")
            self.assertEqual(timeout_val, "90")
            kill_arg = analyze_cmd[analyze_cmd.index("-c") + 1]
            self.assertIn("rpc_whitelist.py", kill_arg)
            self.assertNotIn("feature_dbcrash.py", kill_arg)

    def test_analyze_cli_failure_surfaces_error_instead_of_silent_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
                    _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=2)
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    return 2, "error: invalid value for '--timeout'", False, 0.05
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), base_sha, head_sha, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_err",
                        deadline=time.monotonic() + 60.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertFalse(res["ok"])
            self.assertEqual(res["total_mutants"], 0)
            self.assertIn("exited 2", res["error"])

    def test_ccache_compilercheck_content_set_in_all_env_builders(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import build_sanitizer_env
        from bitcoin_audit_worker.mutation_runner import _mutation_env
        from bitcoin_audit_worker.tsan_matrix_runner import _base_ccache_env

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(tmp_dir=root / "tmp", build_dir=root / "build", ccache_dir=root / "ccache")
            for env in (
                build_sanitizer_env(root / "wt", cfg),
                _base_ccache_env(cfg),
                _mutation_env(cfg),
            ):
                self.assertEqual(env.get("CCACHE_COMPILERCHECK"), "content")
                self.assertEqual(env.get("CCACHE_DIR"), str(cfg.ccache_dir))

    def test_boost_run_test_list_content_filtering_and_colon_separator(self) -> None:
        from bitcoin_audit_worker.mutation_runner import (
            _filter_and_format_boost_run_tests,
            _parse_boost_list_content,
        )

        list_out = (
            "wallet_tests*\n"
            "    LoadReceiveRequests*\n"
            "    CreateWallet*\n"
            "feebumper_tests*\n"
            "    bumpfee_test*\n"
            "rpc_tests*\n"
            "    rpc_rawparams*\n"
            "    rpc_rawsign*\n"
        )
        valid = _parse_boost_list_content(list_out)
        self.assertIn("wallet_tests", valid)
        self.assertIn("wallet_tests/LoadReceiveRequests", valid)
        self.assertIn("rpc_tests/rpc_rawparams", valid)
        self.assertNotIn("interfaces_tests", valid)

        # Drops missing interfaces_tests, drops redundant wallet_tests/* when wallet_tests is included,
        # and keeps valid rpc_tests/rpc_rawparams for ':' joining.
        filtered = _filter_and_format_boost_run_tests(
            [
                "wallet_tests/LoadReceiveRequests",
                "wallet_tests/CreateWallet",
                "feebumper_tests",
                "interfaces_tests",
                "rpc_tests/rpc_rawparams",
                "wallet_tests",
            ],
            valid,
        )
        self.assertEqual(filtered, ["feebumper_tests", "rpc_tests/rpc_rawparams", "wallet_tests"])
        self.assertEqual(":".join(filtered), "feebumper_tests:rpc_tests/rpc_rawparams:wallet_tests")


if __name__ == "__main__":
    unittest.main()
