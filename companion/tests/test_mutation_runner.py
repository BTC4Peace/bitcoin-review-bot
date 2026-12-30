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
    MAX_STAGE2_FUNC_SCRIPTS,
    MAX_STAGE2_FUNC_SURVIVORS,
    _default_mutation_result,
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
    try:
        from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    except ImportError:
        from companion.tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport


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
            upstream, _base_sha, head_sha, _pr_sha = _create_local_repo(root)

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
            upstream, _base_sha, _head_sha, pr_sha = _create_local_repo(root)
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
            self.assertFalse(res["coverage_guided"])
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
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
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
                self.assertEqual(
                    env.get("CCACHE_SLOPPINESS"),
                    "include_file_mtime,include_file_ctime,time_macros",
                )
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

    def test_stage1_multi_suite_isolated_chaining_and_bare_fallback(self) -> None:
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
            seen_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if len(cmd_list) >= 2 and cmd_list[1] == "--list_content":
                    return 0, "validation_tests*\ntxvalidation_tests*\n", False, 0.01
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
                    _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=2)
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
                return 0, "", False, 0.01

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), base_sha, head_sha, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests", "txvalidation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_chain",
                        deadline=time.monotonic() + 120.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertEqual(res["killed_by_unit"], 2)
            self.assertEqual(res["killed_by_functional"], 0)
            analyze_cmd = next(c for c in seen_cmds if c[:2] == ["bcore-mutation", "analyze"])
            kill_cmd = analyze_cmd[analyze_cmd.index("-c") + 1]
            self.assertIn("--target test_bitcoin", kill_cmd)
            self.assertIn("--catch_system_error=no --run_test=validation_tests &&", kill_cmd)
            self.assertIn("--catch_system_error=no --run_test=txvalidation_tests", kill_cmd)
            self.assertNotIn("validation_tests:txvalidation_tests", kill_cmd)

            # Bare --catch_system_error=no else branch when no unit suites and no functional scripts
            seen_cmds.clear()
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), base_sha, head_sha, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res_bare, to_bare = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=[],
                        candidate_functional_tests=[],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_bare",
                        deadline=time.monotonic() + 120.0,
                    )
            self.assertFalse(to_bare)
            self.assertTrue(res_bare["ran"])
            analyze_bare = next(c for c in seen_cmds if c[:2] == ["bcore-mutation", "analyze"])
            kill_bare = analyze_bare[analyze_bare.index("-c") + 1]
            self.assertIn("--target test_bitcoin", kill_bare)
            self.assertIn("--catch_system_error=no", kill_bare)
            self.assertNotIn("--run_test=", kill_bare)

    def test_stage2_functional_kill_pass_promotes_survivors_and_respects_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "feature_fast_a.py").write_text("print('a')\n", encoding="utf-8")
            (upstream / "test" / "functional" / "feature_fast_b.py").write_text("print('b')\n", encoding="utf-8")
            (upstream / "test" / "functional" / "feature_dbcrash.py").write_text("print('slow')\n", encoding="utf-8")
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 1;\n}\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add validation lines and func scripts"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            # Build real unified diffs against new_head for realistic git apply
            real_diffs: list[str] = []
            for val in (10, 20, 30, 40, 50):
                (upstream / "src" / "validation.cpp").write_text(
                    f"int ConnectBlock() {{\n    return {val};\n}}\n",
                    encoding="utf-8",
                )
                real_diffs.append(run_git(["diff", "--", "src/validation.cpp"], cwd=upstream).stdout)
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            seen_calls: list[tuple[list[str], dict[str, str] | None]] = []
            func_run_idx = 0

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal func_run_idx
                cmd_list = list(cmd)
                seen_calls.append((cmd_list, dict(env) if env is not None else None))
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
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
                        seed_diffs = [
                            real_diffs[i % len(real_diffs)]
                            for i in range(MAX_STAGE2_FUNC_SURVIVORS + 3)
                        ]
                        for d in seed_diffs:
                            conn.execute(
                                "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (1, rel_file, "ReturnVal", d, "test_bitcoin", "pending"),
                            )
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        rows = conn.execute("SELECT id FROM mutants ORDER BY id").fetchall()
                        # First (MAX_STAGE2_FUNC_SURVIVORS + 2) survive Stage 1, final mutant killed by unit
                        for idx, (mid,) in enumerate(rows):
                            st = "survived" if idx < (MAX_STAGE2_FUNC_SURVIVORS + 2) else "killed"
                            conn.execute("UPDATE mutants SET status = ? WHERE id = ?", (st, mid))
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if "test_runner.py" in " ".join(cmd_list):
                    func_run_idx += 1
                    # Verify tmpdirprefix is inside tmp_job_dir, not system /tmp
                    tp_arg = next(a for a in cmd_list if a.startswith("--tmpdirprefix="))
                    tp_path = Path(tp_arg.split("=", 1)[1])
                    self.assertTrue(tp_path.is_relative_to(cfg.tmp_dir / "mut_stage2_mutation"))
                    # Mutant 1 killed (rc=1), mutant 2 survives (rc=0), mutant 3 killed (rc=2)
                    if func_run_idx in (1, 3):
                        return func_run_idx, "AssertionError: block rejected", False, 0.2
                    return 0, "ok", False, 0.2
                return 0, "", False, 0.02

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=[
                            "feature_dbcrash.py",
                            "feature_fast_a.py",
                            "feature_fast_b.py",
                        ],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_stage2",
                        deadline=time.monotonic() + 180.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertEqual(set(res.keys()), set(_default_mutation_result().keys()))
            self.assertEqual(res["total_mutants"], MAX_STAGE2_FUNC_SURVIVORS + 3)
            self.assertEqual(res["killed_by_unit"], 1)
            self.assertEqual(res["killed_by_functional"], 2)
            self.assertEqual(res["killed"], 3)
            self.assertEqual(res["survived"], MAX_STAGE2_FUNC_SURVIVORS)
            self.assertEqual(res["stage2_tested"], MAX_STAGE2_FUNC_SURVIVORS)
            self.assertEqual(res["stage2_untested"], 2)
            self.assertFalse(res["stage2_timed_out"])
            self.assertEqual(res["mutation_score"], round(3 / (MAX_STAGE2_FUNC_SURVIVORS + 3), 3))
            self.assertEqual(len(res["survivors"]), MAX_STAGE2_FUNC_SURVIVORS)
            self.assertEqual(
                sum(1 for m in res["survivors"] if m.get("stage2_status") == "survived"),
                MAX_STAGE2_FUNC_SURVIVORS - 2,
            )
            self.assertEqual(
                sum(1 for m in res["survivors"] if m.get("stage2_status") == "untested"),
                2,
            )
            self.assertEqual(len(res["functional_only_kills"]), 2)
            for fk in res["functional_only_kills"]:
                self.assertEqual(fk["killed_by_scripts"], ["feature_fast_a.py", "feature_fast_b.py"])
                self.assertIn("file_path", fk)
                self.assertIn("operator", fk)
                self.assertIn("diff", fk)

            # Exactly MAX_STAGE2_FUNC_SURVIVORS (25) functional runs occurred
            func_cmds = [(c, e) for c, e in seen_calls if "test_runner.py" in " ".join(c)]
            self.assertEqual(MAX_STAGE2_FUNC_SURVIVORS, 25)
            self.assertEqual(DynamicConfig().mutation_timeout_s, 1200.0)
            self.assertEqual(len(func_cmds), MAX_STAGE2_FUNC_SURVIVORS)
            self.assertEqual(MAX_STAGE2_FUNC_SCRIPTS, 2)
            for fcmd, fenv in func_cmds:
                self.assertIn("--jobs=1", fcmd)
                self.assertIn("feature_fast_a.py", fcmd)
                self.assertIn("feature_fast_b.py", fcmd)
                self.assertNotIn("feature_dbcrash.py", fcmd)
                self.assertEqual(fenv.get("CCACHE_DIR"), str(cfg.ccache_dir))

            # Stage-2 reconfigured once with BUILD_DAEMON=ON and built bitcoind + bitcoin-cli
            daemon_cfgs = [c for c, _ in seen_calls if c[:2] == ["cmake", "-S"] and "-DBUILD_DAEMON=ON" in c]
            self.assertEqual(len(daemon_cfgs), 1)
            daemon_builds = [
                c for c, _ in seen_calls if c[:2] == ["cmake", "--build"] and "bitcoind" in c and "bitcoin-cli" in c
            ]
            # 1 initial build + MAX_STAGE2_FUNC_SURVIVORS per-mutant incremental rebuilds
            self.assertEqual(len(daemon_builds), 1 + MAX_STAGE2_FUNC_SURVIVORS)
            # Mutation worktree restored cleanly
            self.assertEqual(run_git(["status", "--porcelain"], cwd=cfg.mutation_dir / "worktree").stdout.strip(), "")

    def test_stage2_oom_timeout_apply_fail_and_build_fail_do_not_kill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "feature_fast.py").write_text("print('ok')\n", encoding="utf-8")
            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() {\n    return 1;\n}\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add func script"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() {\n    return 2;\n}\n", encoding="utf-8")
            valid_diff = run_git(["diff", "--", "src/validation.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            func_outcomes = [
                (-9, "", False),                 # OOM return code
                (1, "[OOM-GUARD] rss exceeded", False),  # OOM marker
                (1, "timed out", True),          # Timeout
            ]
            func_idx = 0

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal func_idx
                cmd_list = list(cmd)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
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
                        diffs = [
                            "not a valid git patch",  # Mutant 1: git apply fails
                            valid_diff,               # Mutant 2: OOM rc=-9
                            valid_diff,               # Mutant 3: OOM marker
                        ]
                        for d in diffs:
                            conn.execute(
                                "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (1, rel_file, "ReturnVal", d, "test_bitcoin", "pending"),
                            )
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if "test_runner.py" in " ".join(cmd_list):
                    rc, out, to_flag = func_outcomes[func_idx]
                    func_idx += 1
                    return rc, out, to_flag, 0.1
                return 0, "", False, 0.02

            reset_calls: list[list[str]] = []
            orig_run_git = run_git

            def spy_run_git(args, **kwargs):
                if list(args[:3]) == ["reset", "--hard", "HEAD"]:
                    reset_calls.append(list(args))
                return orig_run_git(args, **kwargs)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_git", side_effect=spy_run_git),
                ):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["feature_fast.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_oom",
                        deadline=time.monotonic() + 180.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertFalse(res["timed_out"])
            self.assertEqual(res["killed_by_functional"], 0)
            self.assertEqual(res["survived"], 3)
            self.assertEqual(res["stage2_tested"], 0)
            self.assertEqual(res["stage2_untested"], 3)
            self.assertFalse(res["stage2_timed_out"])
            self.assertTrue(all(m.get("stage2_status") == "untested" for m in res["survivors"]))
            self.assertEqual(res["functional_only_kills"], [])
            # reset --hard HEAD ran at Stage-2 start + once per mutant in finally + outer finally
            self.assertGreaterEqual(len(reset_calls), 5)

            # Timeout on mutant 3 specifically without counting as kill
            func_outcomes[:] = [(1, "timed out", True), (0, "ok", False)]
            func_idx = 0

            def fake_subproc_build_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and "bitcoind" in cmd_list:
                    return 1, "build failed", False, 0.1
                return fake_subproc(cmd, cwd=cwd, env=env, timeout_s=timeout_s, low_priority=low_priority)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc_build_fail):
                    res_bf, to_bf = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["feature_fast.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_bf",
                        deadline=time.monotonic() + 180.0,
                    )

            self.assertFalse(to_bf)
            self.assertTrue(res_bf["ok"])
            self.assertEqual(res_bf["survived"], 3)
            self.assertEqual(res_bf["killed_by_functional"], 0)
            self.assertEqual(res_bf["stage2_tested"], 0)
            self.assertEqual(res_bf["stage2_untested"], 3)
            self.assertFalse(res_bf["stage2_timed_out"])

            # Also verify timeout in Stage-2 test_runner does not promote kill
            def fake_subproc_timeout(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if "test_runner.py" in " ".join(cmd_list):
                    return 1, "timed out", True, 60.0
                return fake_subproc(cmd, cwd=cwd, env=env, timeout_s=timeout_s, low_priority=low_priority)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc_timeout):
                    res_to, to_flag = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["feature_fast.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_s2to",
                        deadline=time.monotonic() + 180.0,
                    )
            self.assertFalse(to_flag)
            self.assertEqual(res_to["killed_by_functional"], 0)
            self.assertEqual(res_to["survived"], 3)
            self.assertEqual(res_to["stage2_tested"], 0)
            self.assertEqual(res_to["stage2_untested"], 3)
            self.assertFalse(res_to["stage2_timed_out"])

    def test_stage2_skip_conditions_and_stage1_functional_kill_split(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "rpc_whitelist.py").write_text("print('ok')\n", encoding="utf-8")
            (upstream / "src" / "httprpc.cpp").write_text("int line_1 = 1;\n", encoding="utf-8")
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

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
                    _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=3)
                    return 0, "", False, 0.02
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        # 2 killed, 1 survived
                        conn.execute("UPDATE mutants SET status = CASE WHEN id <= 2 THEN 'killed' ELSE 'survived' END")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.02
                return 0, "", False, 0.02

            # Case 1: use_functional_kill=True -> killed_by_unit=0, killed_by_functional=2, Stage-2 skipped
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res_f, to_f = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=[],
                        candidate_functional_tests=["rpc_whitelist.py"],
                        changed_files=["src/httprpc.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_s1f",
                        deadline=time.monotonic() + 180.0,
                    )

            self.assertFalse(to_f)
            self.assertEqual(res_f["killed_by_unit"], 0)
            self.assertEqual(res_f["killed_by_functional"], 2)
            self.assertEqual(res_f["killed"], 2)
            self.assertEqual(res_f["survived"], 1)
            self.assertEqual(res_f["stage2_tested"], 0)
            self.assertEqual(res_f["stage2_untested"], 0)
            self.assertFalse(res_f["stage2_timed_out"])
            self.assertNotIn("stage2_status", res_f["survivors"][0])
            self.assertEqual(res_f["functional_only_kills"], [])
            # Only 1 cmake configure (Stage 1), no Stage 2
            self.assertEqual(len([c for c in seen_cmds if c[:2] == ["cmake", "-S"]]), 1)

            # Case 2: Unit suite with remaining time <= 45s -> Stage-2 skipped even with survivors & func_scripts
            seen_cmds.clear()
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res_low_t, to_low_t = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["rpc_whitelist.py"],
                        changed_files=["src/httprpc.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_lowt",
                        deadline=time.monotonic() + 30.0,
                    )
            self.assertFalse(to_low_t)
            self.assertEqual(res_low_t["killed_by_unit"], 2)
            self.assertEqual(res_low_t["killed_by_functional"], 0)
            self.assertEqual(res_low_t["survived"], 1)
            self.assertEqual(res_low_t["stage2_tested"], 0)
            self.assertEqual(res_low_t["stage2_untested"], 1)
            self.assertTrue(res_low_t["stage2_timed_out"])
            self.assertEqual(res_low_t["survivors"][0].get("stage2_status"), "untested")
            self.assertEqual(len([c for c in seen_cmds if c[:2] == ["cmake", "-S"]]), 1)

    def test_is_safe_unit_suite_and_production_cpp_path_guards(self) -> None:
        from bitcoin_audit_worker.mutation_runner import (
            _is_safe_unit_suite,
            is_production_cpp_path,
        )

        # Valid unit suite names
        for good in ("validation_tests", "txgraph_tests/basic", "a", "foo-bar_1"):
            self.assertTrue(_is_safe_unit_suite(good), msg=good)

        # Unsafe / malformed unit suite names (kills each branch in _is_safe_unit_suite)
        for bad in (
            "",
            "   ",
            "-flag",
            "val;id",
            "foo bar",
            "a..b",
            "../escape",
            "suite//sub",
            "validation_tests/",
        ):
            self.assertFalse(_is_safe_unit_suite(bad), msg=bad)

        self.assertFalse(is_production_cpp_path(""))
        self.assertFalse(is_production_cpp_path("   "))
        self.assertFalse(is_production_cpp_path("src/script.py"))
        self.assertFalse(is_production_cpp_path("src/test/validation_tests.cpp"))
        self.assertTrue(is_production_cpp_path("./src/validation.cpp"))

    def test_write_diff_filtered_lcov_skips_standalone_process_exit_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp) / "wt"
            src_file = wt / "src" / "bitcoind.cpp"
            src_file.parent.mkdir(parents=True, exist_ok=True)
            src_file.write_text(
                "\n".join(
                    [
                        "int AppInit(int argc, bool ok) {",                # 1
                        "    if (argc < 1) {",                              # 2 (guard: keep)
                        "        std::exit(1);",                            # 3 (standalone exit: skip)
                        "    }",                                            # 4
                        "    std::exit(EXIT_FAILURE); // fatal",            # 5 (standalone exit: skip)
                        "    ::abort();",                                   # 6 (standalone abort: skip)
                        "    std::_Exit(0);",                               # 7 (standalone _Exit: skip)
                        "    std::quick_exit(1);",                          # 8 (standalone quick_exit: skip)
                        "    if (!ok) std::exit(1);",                       # 9 (inline guard: keep)
                        "    std::exit(ok ? EXIT_SUCCESS : EXIT_FAILURE);", # 10 (ternary expr: keep)
                        "    return argc + 1;",                             # 11 (logic: keep)
                        "}",                                                # 12
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            changed = {"src/bitcoind.cpp": {2, 3, 5, 6, 7, 8, 9, 10, 11}}

            # With worktree_dir: bare standalone process-exit lines skipped; guards & logic kept
            lcov_filtered = Path(tmp) / "filtered.info"
            write_diff_filtered_lcov(lcov_filtered, changed, worktree_dir=wt)
            filtered_text = lcov_filtered.read_text(encoding="utf-8")
            self.assertEqual(
                filtered_text,
                "SF:src/bitcoind.cpp\n"
                "DA:2,1\n"
                "DA:9,1\n"
                "DA:10,1\n"
                "DA:11,1\n"
                "end_of_record\n",
            )

            # Without worktree_dir: backward-compatible behavior keeps all lines
            lcov_unfiltered = Path(tmp) / "unfiltered.info"
            write_diff_filtered_lcov(lcov_unfiltered, changed)
            unfiltered_text = lcov_unfiltered.read_text(encoding="utf-8")
            self.assertIn("DA:3,1\n", unfiltered_text)
            self.assertIn("DA:5,1\n", unfiltered_text)

            # File where all changed lines are bare exits produces an empty LCOV (no empty SF block)
            lcov_only_exits = Path(tmp) / "only_exits.info"
            write_diff_filtered_lcov(lcov_only_exits, {"src/bitcoind.cpp": {3, 5, 6}}, worktree_dir=wt)
            self.assertEqual(lcov_only_exits.read_text(encoding="utf-8"), "")

    def test_unbuilt_paths_excluded_rpc_stage2_prioritized_deadline_and_usdt_skipped(self) -> None:
        from bitcoin_audit_worker.mutation_runner import (
            MAX_MUTATION_SURVIVORS,
            MAX_STAGE2_RPC_SURVIVORS,
            _is_rpc_cpp_path,
            _is_unbuilt_mutation_path,
            _select_mutation_functional_scripts,
            is_high_risk_cpp_path,
        )

        # 1. Unbuilt path helper matches disabled targets while leaving is_production/is_high_risk untouched
        for unbuilt in (
            "src/qt/sendcoinsdialog.cpp",
            "src/zmq/zmqpublishnotifier.cpp",
            "src/ipc/capnp/init.cpp",
            "src/bench/ccoins_caching.cpp",
            "src/bitcoin-chainstate.cpp",
            "src/bitcoin-tx.cpp",
            "src/bitcoin-util.cpp",
            "src/bitcoin-wallet.cpp",
            "src/bitcoin.cpp",
            "src/kernel/bitcoinkernel.cpp",
            "src/kernel/bitcoinkernel.h",
            "src/kernel/bitcoinkernel_wrapper.h",
        ):
            self.assertTrue(_is_unbuilt_mutation_path(unbuilt), msg=unbuilt)
        self.assertFalse(_is_unbuilt_mutation_path("src/validation.cpp"))
        self.assertFalse(_is_unbuilt_mutation_path("src/rpc/blockchain.cpp"))
        self.assertFalse(_is_unbuilt_mutation_path("src/kernel/chain.cpp"))
        self.assertFalse(_is_unbuilt_mutation_path("src/kernel/cs_main.cpp"))
        self.assertTrue(is_production_cpp_path("src/qt/sendcoinsdialog.cpp"))
        self.assertTrue(is_high_risk_cpp_path("src/ipc/capnp/init.cpp"))

        # RPC path helper matches src/rpc/* and src/*/rpc/*
        self.assertTrue(_is_rpc_cpp_path("src/rpc/blockchain.cpp"))
        self.assertTrue(_is_rpc_cpp_path("src/wallet/rpc/spend.cpp"))
        self.assertFalse(_is_rpc_cpp_path("src/validation.cpp"))
        self.assertFalse(_is_rpc_cpp_path("test/functional/rpc_blockchain.py"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, _pr_sha = _create_local_repo(root)

            # interface_usdt_* excluded from mutation functional kill scripts
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "interface_usdt_coinselection.py").write_text(
                "print('usdt')\n", encoding="utf-8"
            )
            (upstream / "test" / "functional" / "rpc_spend.py").write_text(
                "print('rpc')\n", encoding="utf-8"
            )
            selected_scripts = _select_mutation_functional_scripts(
                upstream,
                changed_files=["test/functional/interface_usdt_coinselection.py"],
                candidate_functional_tests=["interface_usdt_coinselection.py", "rpc_spend.py"],
            )
            self.assertEqual(selected_scripts, ["rpc_spend.py"])

            # 2. PR touching ONLY unbuilt path (src/qt/foo.cpp) skips mutation early (0 subprocess calls)
            (upstream / "src" / "qt").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "qt" / "foo.cpp").write_text("int q() { return 1; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add qt"], cwd=upstream)
            qt_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            (upstream / "src" / "qt" / "foo.cpp").write_text("int q() { return 2; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "edit qt only"], cwd=upstream)
            qt_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                mutation_timeout_s=900.0,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, qt_head):
                wt_qt = gm.prepare_worktree(upstream.as_uri(), qt_base, qt_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess") as m_sub:
                    res_qt, to_qt = run_mutation_test(
                        wt_qt,
                        repo_url=upstream.as_uri(),
                        base_sha=qt_base,
                        head_sha=qt_head,
                        changed_files=["src/qt/foo.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_qt_only",
                        deadline=time.monotonic() + 180.0,
                    )
                self.assertFalse(to_qt)
                self.assertFalse(res_qt["ran"])
                m_sub.assert_not_called()

            # 3. Mixed PR (unbuilt src/bitcoin-tx.cpp + src/validation.cpp + src/wallet/rpc/spend.cpp):
            #    unbuilt file is NOT mutated; 25 non-RPC + 6 RPC survivors -> RPC survivors prioritized first
            #    and NOT dropped before Stage 2, capped cleanly at MAX_MUTATION_SURVIVORS after Stage 2.
            (upstream / "src" / "wallet" / "rpc").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "wallet" / "rpc" / "spend.cpp").write_text("int Spend() { return 1; }\n", encoding="utf-8")
            (upstream / "src" / "bitcoin-tx.cpp").write_text("int TxCli() { return 1; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add rpc and tx"], cwd=upstream)
            mix_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() {\n    return 9;\n}\n", encoding="utf-8")
            (upstream / "src" / "wallet" / "rpc" / "spend.cpp").write_text("int Spend() { return 2; }\n", encoding="utf-8")
            (upstream / "src" / "bitcoin-tx.cpp").write_text("int TxCli() { return 2; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "mixed edit"], cwd=upstream)
            mix_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            # Build real apply-able diffs for both built files
            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() {\n    return 10;\n}\n", encoding="utf-8")
            val_diff = run_git(["diff", "--", "src/validation.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            (upstream / "src" / "wallet" / "rpc" / "spend.cpp").write_text("int Spend() { return 3; }\n", encoding="utf-8")
            rpc_diff = run_git(["diff", "--", "src/wallet/rpc/spend.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/wallet/rpc/spend.cpp"], cwd=upstream)

            mutated_files: list[str] = []
            stage2_order: list[str] = []

            def fake_mix_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and "test_bitcoin" in cmd_list:
                    bin_path = cfg.mutation_dir / "build" / "bin" / "test_bitcoin"
                    bin_path.parent.mkdir(parents=True, exist_ok=True)
                    bin_path.write_text("fake", encoding="utf-8")
                    return 0, "", False, 0.05
                if "--list_content" in cmd_list:
                    return 0, "validation_tests*\n", False, 0.01
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
                    mutated_files.append(rel_file)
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
                        if rel_file == "src/validation.cpp":
                            for _ in range(25):
                                conn.execute(
                                    "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                                    "VALUES (?, ?, ?, ?, ?, ?)",
                                    (1, rel_file, "ReturnVal", val_diff, "test_bitcoin", "pending"),
                                )
                        else:
                            for _ in range(6):
                                conn.execute(
                                    "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                                    "VALUES (?, ?, ?, ?, ?, ?)",
                                    (2, rel_file, "ReturnVal", rpc_diff, "test_bitcoin", "pending"),
                                )
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived' WHERE status != 'skipped'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if "test_runner.py" in " ".join(cmd_list):
                    # Detect which file is currently mutated in the worktree
                    st_out = run_git(["diff", "--name-only"], cwd=cwd).stdout.strip()
                    stage2_order.append(st_out)
                    # Kill all 6 RPC mutants, let non-RPC mutants survive
                    if st_out == "src/wallet/rpc/spend.cpp":
                        return 1, "RPC assertion failed", False, 0.1
                    return 0, "ok", False, 0.1
                return 0, "", False, 0.02

            with _sandbox_safe_file_transport(upstream, mix_head):
                wt_mix = gm.prepare_worktree(upstream.as_uri(), mix_base, mix_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_mix_subproc):
                    res_mix, to_mix = run_mutation_test(
                        wt_mix,
                        repo_url=upstream.as_uri(),
                        base_sha=mix_base,
                        head_sha=mix_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["interface_usdt_coinselection.py", "rpc_spend.py"],
                        changed_files=["src/bitcoin-tx.cpp", "src/validation.cpp", "src/wallet/rpc/spend.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_rpc_prio",
                        deadline=time.monotonic() + 300.0,
                    )

            self.assertFalse(to_mix)
            self.assertEqual(MAX_STAGE2_RPC_SURVIVORS, 20)
            self.assertEqual(MAX_STAGE2_FUNC_SURVIVORS, 25)
            self.assertNotIn("src/bitcoin-tx.cpp", mutated_files)
            self.assertEqual(set(mutated_files), {"src/validation.cpp", "src/wallet/rpc/spend.cpp"})
            # All 6 RPC survivors tested FIRST, followed by non-RPC survivors up to MAX_MUTATION_SURVIVORS (25)
            expected_non_rpc = min(MAX_STAGE2_FUNC_SURVIVORS, MAX_MUTATION_SURVIVORS - 6)
            self.assertEqual(len(stage2_order), 6 + expected_non_rpc)
            self.assertEqual(stage2_order[:6], ["src/wallet/rpc/spend.cpp"] * 6)
            self.assertEqual(stage2_order[6:], ["src/validation.cpp"] * expected_non_rpc)
            self.assertEqual(res_mix["killed_by_functional"], 6)
            self.assertEqual(res_mix["survived"], 25)
            self.assertEqual(res_mix["stage2_tested"], 25)
            self.assertEqual(res_mix["stage2_untested"], 6)
            self.assertFalse(res_mix["stage2_timed_out"])
            self.assertEqual(len(res_mix["survivors"]), MAX_MUTATION_SURVIVORS)
            self.assertEqual(
                sum(1 for m in res_mix["survivors"] if m.get("stage2_status") == "survived"),
                19,
            )
            self.assertEqual(
                sum(1 for m in res_mix["survivors"] if m.get("stage2_status") == "untested"),
                6,
            )

            # 4. Stage-2 explicit wall-clock deadline respects config.mutation_timeout_s even with huge job deadline
            cfg_short = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                mutation_timeout_s=5.0,
            )
            stage2_runs_short = 0
            fake_clock_t = [1000.0]

            def fake_short_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal stage2_runs_short
                cmd_list = list(cmd)
                if "test_runner.py" in " ".join(cmd_list):
                    stage2_runs_short += 1
                    # Advance monotonic clock past 5.0s Stage-2 budget on first functional test run
                    fake_clock_t[0] += 10.0
                    return 0, "ok", False, 10.0
                return fake_mix_subproc(cmd, cwd=cwd, env=env, timeout_s=timeout_s, low_priority=low_priority)

            with _sandbox_safe_file_transport(upstream, mix_head):
                wt_short = gm.prepare_worktree(upstream.as_uri(), mix_base, mix_head, cfg_short.worktree_dir)
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_short_subproc),
                    mock.patch("bitcoin_audit_worker.mutation_runner.time.monotonic", side_effect=lambda: fake_clock_t[0]),
                ):
                    res_short, to_short = run_mutation_test(
                        wt_short,
                        repo_url=upstream.as_uri(),
                        base_sha=mix_base,
                        head_sha=mix_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["rpc_spend.py"],
                        changed_files=["src/validation.cpp", "src/wallet/rpc/spend.cpp"],
                        config=cfg_short,
                        git_manager=gm,
                        job_id="mut_stage2_deadline",
                        deadline=fake_clock_t[0] + 3600.0,
                    )
            self.assertFalse(to_short)
            self.assertTrue(res_short["ran"])
            self.assertEqual(stage2_runs_short, 1)
            self.assertEqual(res_short["stage2_tested"], 1)
            self.assertEqual(res_short["stage2_untested"], 30)
            self.assertTrue(res_short["stage2_timed_out"])
            # Confirmed Stage-2 survivor is prioritized ahead of untested tail mutants
            self.assertEqual(res_short["survivors"][0].get("stage2_status"), "survived")
            self.assertEqual(
                sum(1 for m in res_short["survivors"] if m.get("stage2_status") == "survived"),
                1,
            )
            self.assertEqual(
                sum(1 for m in res_short["survivors"] if m.get("stage2_status") == "untested"),
                MAX_MUTATION_SURVIVORS - 1,
            )

    def test_mutation_baseline_and_stage2_builds_oom_guard_retry(self) -> None:
        from bitcoin_audit_worker.proc_utils import DEFAULT_ACTIVE_OOM_WAIT_S, OOM_GUARD_RETURN_CODE

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "feature_fast.py").write_text("print('ok')\n", encoding="utf-8")
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 1;\n}\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add validation + func script"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 2;\n}\n",
                encoding="utf-8",
            )
            valid_diff = run_git(["diff", "--", "src/validation.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                build_jobs=6,
                min_host_free_ram_gb=2,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            baseline_builds: list[list[str]] = []
            stage2_builds: list[list[str]] = []
            rss_oom_msg = (
                "[OOM-GUARD] Terminated subprocess group (pgid=44): "
                "child_rss=29000MB exceeded limit=28672MB\n"
            )

            def fake_mut_oom_recover(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and "test_bitcoin" in cmd_list:
                    baseline_builds.append(cmd_list)
                    if len(baseline_builds) == 1:
                        return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 1.0
                    return 0, "", False, 0.5
                if cmd_list[:2] == ["cmake", "--build"] and "bitcoind" in cmd_list:
                    stage2_builds.append(cmd_list)
                    if len(stage2_builds) == 1:
                        return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 1.0
                    return 0, "", False, 0.5
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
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
                        conn.execute(
                            "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (1, rel_file, "ReturnVal", valid_diff, "test_bitcoin", "pending"),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if "test_runner.py" in " ".join(cmd_list):
                    # Stage-2 functional test kills the surviving mutant
                    return 1, "AssertionError: mutant killed\n", False, 0.2
                return 0, "", False, 0.02

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_mut_oom_recover),
                    mock.patch("bitcoin_audit_worker.mutation_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
                ):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["feature_fast.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_oom_build_retry",
                        deadline=time.monotonic() + 600.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ok"])
            self.assertEqual(res["total_mutants"], 1)
            self.assertEqual(res["killed_by_functional"], 1)
            self.assertEqual(res["survived"], 0)
            self.assertEqual(len(baseline_builds), 2)
            self.assertEqual(baseline_builds[0][-2:], ["-j", "6"])
            self.assertEqual(baseline_builds[1][-2:], ["-j", "2"])
            # 1 failed + 1 retry for initial Stage-2 daemon build + 1 per-mutant rebuild = 3
            self.assertEqual(len(stage2_builds), 3)
            self.assertEqual(stage2_builds[0][-2:], ["-j", "6"])
            self.assertEqual(stage2_builds[1][-2:], ["-j", "2"])
            self.assertEqual(m_wait.call_count, 2)
            for call in m_wait.call_args_list:
                self.assertEqual(call.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            # Solo build_jobs=1 fails fast on child_rss breach, but retries once on host-reserve OOM
            cfg_j1 = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                build_jobs=1,
                min_host_free_ram_gb=2,
            )
            j1_rss_calls = 0

            def fake_j1_rss_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal j1_rss_calls
                if list(cmd)[:2] == ["cmake", "--build"]:
                    j1_rss_calls += 1
                    return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 1.0
                return fake_mut_oom_recover(cmd, cwd=cwd, env=env, timeout_s=timeout_s, low_priority=low_priority)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt_j1 = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg_j1.worktree_dir)
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_j1_rss_oom),
                    mock.patch("bitcoin_audit_worker.mutation_runner.wait_for_host_memory") as m_j1_no,
                ):
                    res_j1, _ = run_mutation_test(
                        wt_j1,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=[],
                        changed_files=["src/validation.cpp"],
                        config=cfg_j1,
                        git_manager=gm,
                        job_id="mut_j1_rss",
                        deadline=time.monotonic() + 600.0,
                    )
            self.assertEqual(j1_rss_calls, 1)
            m_j1_no.assert_not_called()
            self.assertIn("[OOM-GUARD]", res_j1["error"])

            # Solo build_jobs=1 DOES retry once on host-reserve OOM (dropped below reserve=)
            host_oom_msg = (
                "[OOM-GUARD] Terminated subprocess group (pgid=45): "
                "host_avail=1800MB dropped below reserve=2048MB\n"
            )
            j1_host_calls = 0

            def fake_j1_host_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal j1_host_calls
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and "test_bitcoin" in cmd_list:
                    j1_host_calls += 1
                    if j1_host_calls == 1:
                        return OOM_GUARD_RETURN_CODE, host_oom_msg, False, 1.0
                    return 0, "", False, 0.5
                return fake_mut_oom_recover(cmd, cwd=cwd, env=env, timeout_s=timeout_s, low_priority=low_priority)

            stage2_builds.clear()
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt_j1h = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg_j1.worktree_dir)
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_j1_host_oom_then_ok),
                    mock.patch("bitcoin_audit_worker.mutation_runner.wait_for_host_memory", return_value=(True, "")) as m_j1_yes,
                ):
                    res_j1h, _ = run_mutation_test(
                        wt_j1h,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=[],
                        changed_files=["src/validation.cpp"],
                        config=cfg_j1,
                        git_manager=gm,
                        job_id="mut_j1_host",
                        deadline=time.monotonic() + 600.0,
                    )
            self.assertEqual(j1_host_calls, 2)
            m_j1_yes.assert_called_once()
            self.assertEqual(res_j1h["total_mutants"], 1)

            # Stage-2 per-mutant rebuild OOM-GUARD step-down retry + tight-deadline guard
            from bitcoin_audit_worker.mutation_runner import _build_mutation_targets_with_oom_retry

            tight_calls = 0

            def fake_tight_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                nonlocal tight_calls
                tight_calls += 1
                return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.5

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_tight_oom),
                mock.patch("bitcoin_audit_worker.mutation_runner.wait_for_host_memory") as m_tight_wait,
            ):
                rc_t, _out_t, to_t = _build_mutation_targets_with_oom_retry(
                    root / "mut_build",
                    ("bitcoind", "bitcoin-cli"),
                    cwd=root,
                    env={},
                    config=cfg,
                    deadline=time.monotonic() + 10.0,
                    label="mutation_test Stage-2 mutant 1 rebuild",
                )
            self.assertFalse(to_t)
            self.assertEqual(rc_t, OOM_GUARD_RETURN_CODE)
            self.assertEqual(tight_calls, 1)
            m_tight_wait.assert_not_called()

            # Stage-2 per-mutant rebuild succeeds on step-down retry when deadline has headroom
            rebuild_cmds: list[list[str]] = []

            def fake_stage2_per_mutant_rebuild_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and "bitcoind" in cmd_list:
                    rebuild_cmds.append(cmd_list)
                    # Call 1 = Stage-2 initial daemon build (OK); Call 2 = per-mutant rebuild (OOM); Call 3 = retry (OK)
                    if len(rebuild_cmds) == 2:
                        return OOM_GUARD_RETURN_CODE, rss_oom_msg, False, 0.5
                    return 0, "", False, 0.2
                if cmd_list[:2] == ["cmake", "--build"] and "test_bitcoin" in cmd_list:
                    return 0, "", False, 0.2
                return fake_mut_oom_recover(cmd, cwd=cwd, env=env, timeout_s=timeout_s, low_priority=low_priority)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt_s2m = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_stage2_per_mutant_rebuild_oom),
                    mock.patch("bitcoin_audit_worker.mutation_runner.wait_for_host_memory", return_value=(True, "")) as m_s2m_wait,
                ):
                    res_s2m, _ = run_mutation_test(
                        wt_s2m,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["feature_fast.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_s2_rebuild",
                        deadline=time.monotonic() + 600.0,
                    )
            self.assertEqual(len(rebuild_cmds), 3)
            self.assertEqual(rebuild_cmds[1][-2:], ["-j", "6"])
            self.assertEqual(rebuild_cmds[2][-2:], ["-j", "2"])
            m_s2m_wait.assert_called_once()
            self.assertEqual(res_s2m["killed_by_functional"], 1)

    def test_mutation_kill_cmd_fsize_safety_timeout_tmpdir_and_b1_selection(self) -> None:
        from bitcoin_audit_worker.mutation_runner import (
            _SLOW_OR_SKIPPED_FUNC_SUBSTRINGS,
            _select_mutation_functional_scripts,
            prioritize_candidate_functional_scripts,
        )

        # B1: narrowed substrings + skipped_functional_tests + subsystem prioritization
        self.assertIn("feature_txindex_compatibility", _SLOW_OR_SKIPPED_FUNC_SUBSTRINGS)
        self.assertIn("feature_fee_estimation", _SLOW_OR_SKIPPED_FUNC_SUBSTRINGS)
        self.assertNotIn("compatibility", _SLOW_OR_SKIPPED_FUNC_SUBSTRINGS)

        self.assertEqual(
            prioritize_candidate_functional_scripts(
                ["rpc_net.py", "rpc_psbt.py", "wallet_spend.py", "wallet_basic.py"],
                ["src/wallet/spend.cpp"],
            ),
            ["wallet_spend.py", "wallet_basic.py", "rpc_net.py", "rpc_psbt.py"],
        )
        self.assertEqual(
            prioritize_candidate_functional_scripts(
                ["feature_a.py", "mempool_limit.py", "p2p_sendheaders.py"],
                ["src/policy/rbf.cpp"],
            ),
            ["mempool_limit.py", "feature_a.py", "p2p_sendheaders.py"],
        )
        self.assertEqual(
            prioritize_candidate_functional_scripts(
                ["rpc_a.py", "tool_utils.py"],
                ["src/bitcoin-tx.cpp"],
            ),
            ["tool_utils.py", "rpc_a.py"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            func_dir = upstream / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            for fname in (
                "feature_txindex_compatibility.py",
                "feature_fee_estimation.py",
                "feature_some_compatibility.py",
                "rpc_net.py",
                "wallet_spend.py",
                "wallet_skipped.py",
                "wallet_gcc_skipped.py",
                "wallet_variant.py",
                "p2p_direct.py",
            ):
                (func_dir / fname).write_text("print('ok')\n", encoding="utf-8")

            # Skipped scripts (including ' (gcc)') excluded, multi-variant skip preserved, wallet_* boosted over rpc_net.py
            selected = _select_mutation_functional_scripts(
                upstream,
                changed_files=["src/wallet/spend.cpp"],
                candidate_functional_tests=[
                    "feature_txindex_compatibility.py",
                    "feature_fee_estimation.py",
                    "rpc_net.py",
                    "wallet_skipped.py",
                    "wallet_gcc_skipped.py",
                    "wallet_spend.py",
                    "wallet_variant.py",
                ],
                max_scripts=2,
                skipped_functional_tests=[
                    "wallet_skipped.py",
                    "wallet_gcc_skipped.py (gcc)",
                    "wallet_variant.py --legacy-wallet",
                ],
            )
            self.assertEqual(selected, ["wallet_spend.py", "wallet_variant.py"])

            # Non-txindex compatibility script is NOT excluded by narrowed substring
            selected_compat = _select_mutation_functional_scripts(
                upstream,
                changed_files=["src/validation.cpp"],
                candidate_functional_tests=["feature_txindex_compatibility.py", "feature_some_compatibility.py"],
                max_scripts=2,
            )
            self.assertEqual(selected_compat, ["feature_some_compatibility.py"])

            # Directly changed functional script stays ahead of subsystem-prioritized candidates
            selected_direct = _select_mutation_functional_scripts(
                upstream,
                changed_files=["src/wallet/spend.cpp", "test/functional/p2p_direct.py"],
                candidate_functional_tests=["rpc_net.py", "wallet_spend.py"],
                max_scripts=2,
            )
            self.assertEqual(selected_direct, ["p2p_direct.py", "wallet_spend.py"])

            # A2 + A3: kill_cmd subshell ulimit -f 524288 + timeout --kill-after=5 (T+10), Stage-2 512MB cap, short TMPDIR cleanup
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 1;\n}\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add validation + scripts"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 2;\n}\n",
                encoding="utf-8",
            )
            real_diff = run_git(["diff", "--", "src/validation.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                mutation_dir=root / "mutation",
                mutation_mutant_timeout_s=75.0,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            seen_calls: list[tuple[list[str], dict[str, str], int | None]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                cmd_list = list(cmd)
                env_dict = dict(env or {})
                seen_calls.append((cmd_list, env_dict, max_file_size_mb))
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=1)
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET diff = ?", (real_diff,))
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if any("test_runner.py" in part for part in cmd_list):
                    return 1, "killed in stage 2", False, 0.1
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests", "txvalidation_tests"],
                        candidate_functional_tests=["wallet_skipped.py", "wallet_spend.py"],
                        skipped_functional_tests=["wallet_skipped.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="abcdef1234567890_long",
                        deadline=time.monotonic() + 300.0,
                    )

            self.assertFalse(to)
            self.assertEqual(res["killed_by_functional"], 1)

            analyze_call = next(c for c in seen_calls if c[0][:2] == ["bcore-mutation", "analyze"])
            kill_cmd = analyze_call[0][analyze_call[0].index("-c") + 1]
            # cmake --build is BEFORE && (uncapped); ulimit -f 524288 & timeout --kill-after=5 85 are strictly AFTER &&
            build_part, test_part = kill_cmd.split(" && (", 1)
            self.assertIn("cmake --build", build_part)
            self.assertNotIn("ulimit", build_part)
            self.assertTrue(test_part.startswith("ulimit -f 524288 2>/dev/null || true; "))
            self.assertIn("timeout --kill-after=5 85 ", test_part)
            self.assertIn("--catch_system_error=no --run_test=validation_tests &&", test_part)
            self.assertIn("--catch_system_error=no --run_test=txvalidation_tests", test_part)
            self.assertEqual(analyze_call[0][analyze_call[0].index("--timeout") + 1], "75")
            self.assertIsNone(analyze_call[2])  # analyze itself stays uncapped because cmake --build runs inside it

            # Short TMPDIR set under config.tmp_dir and cleaned in finally
            mut_tmpdir = Path(analyze_call[1]["TMPDIR"])
            self.assertEqual(mut_tmpdir.parent, cfg.tmp_dir)
            self.assertEqual(mut_tmpdir.name, "abcdef123456_mut")
            self.assertFalse(mut_tmpdir.exists())

            # Stage-2 test_runner.py gets 512MB cap & skipped script excluded; Stage-2 cmake --build stays uncapped
            s2_runner_calls = [c for c in seen_calls if any("test_runner.py" in a for a in c[0])]
            self.assertEqual(len(s2_runner_calls), 1)
            self.assertEqual(s2_runner_calls[0][2], 512)
            self.assertIn("wallet_spend.py", s2_runner_calls[0][0])
            self.assertNotIn("wallet_skipped.py", s2_runner_calls[0][0])
            cmake_calls = [c for c in seen_calls if c[0][0] == "cmake"]
            self.assertTrue(cmake_calls)
            for _cmd, _env, fsize in cmake_calls:
                self.assertIsNone(fsize)

            # Functional-kill branch also wraps test_runner.py inside subshell ulimit -f 524288 + timeout --kill-after=5 (T+10)
            seen_calls.clear()
            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt2 = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    run_mutation_test(
                        wt2,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=[],
                        candidate_functional_tests=["wallet_spend.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="funcmut001",
                        deadline=time.monotonic() + 300.0,
                    )
            func_analyze = next(c for c in seen_calls if c[0][:2] == ["bcore-mutation", "analyze"])
            func_kill_cmd = func_analyze[0][func_analyze[0].index("-c") + 1]
            f_build, f_test = func_kill_cmd.split(" && (", 1)
            self.assertIn("--target bitcoind bitcoin-cli", f_build)
            self.assertNotIn("ulimit", f_build)
            self.assertIn("ulimit -f 524288", f_test)
            self.assertIn("timeout --kill-after=5 85 ", f_test)
            self.assertIn("wallet_spend.py", f_test)

            # Stage-2 remains compatible when mutation_runner._exec_subproc is mocked without max_file_size_mb
            legacy_calls: list[list[str]] = []

            def legacy_exec_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                legacy_calls.append(cmd_list)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=1)
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET diff = ?", (real_diff,))
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if any("test_runner.py" in part for part in cmd_list):
                    return 1, "killed", False, 0.05
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt3 = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.mutation_runner._exec_subproc", side_effect=legacy_exec_subproc):
                    res_leg, to_leg = run_mutation_test(
                        wt3,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["wallet_spend.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="legmock001",
                        deadline=time.monotonic() + 300.0,
                    )
            self.assertFalse(to_leg)
            self.assertEqual(res_leg["killed_by_functional"], 1)
            self.assertTrue(any(any("test_runner.py" in p for p in c) for c in legacy_calls))

    def test_fuzz_coverage_never_starves_mutation_lcov_stage2_cap25_and_unbuilt_tools_excluded(self) -> None:
        from bitcoin_audit_worker.mutation_runner import _select_mutation_functional_scripts

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            func_dir = upstream / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            for fname in (
                "tool_wallet.py",
                "tool_utils.py",
                "tool_bitcoin.py",
                "tool_bench_sanity_check.py",
                "tool_bitcoin_chainstate.py",
                "tool_signet_miner.py",
                "interface_gui.py",
                "interface_ipc.py",
                "interface_ipc_cli.py",
                "interface_ipc_init.py",
                "interface_ipc_mining.py",
                "interface_zmq.py",
                "wallet_basic.py",
                "wallet_spend.py",
            ):
                (func_dir / fname).write_text("print('ok')\n", encoding="utf-8")

            # 1. Unbuilt-binary tool_*.py and disabled-feature interface_*.py scripts are excluded
            #    from BOTH changed_files and candidates
            selected = _select_mutation_functional_scripts(
                upstream,
                changed_files=[
                    "src/wallet/sqlite.cpp",
                    "test/functional/tool_wallet.py",
                    "test/functional/tool_utils.py",
                    "test/functional/tool_bitcoin.py",
                    "test/functional/interface_ipc_cli.py",
                    "test/functional/interface_zmq.py",
                ],
                candidate_functional_tests=[
                    "tool_wallet.py",
                    "tool_utils.py",
                    "tool_bitcoin.py",
                    "tool_bench_sanity_check.py",
                    "tool_bitcoin_chainstate.py",
                    "tool_signet_miner.py",
                    "interface_gui.py",
                    "interface_ipc.py",
                    "interface_ipc_cli.py",
                    "interface_ipc_init.py",
                    "interface_ipc_mining.py",
                    "interface_zmq.py",
                    "wallet_basic.py",
                    "wallet_spend.py",
                ],
                max_scripts=MAX_STAGE2_FUNC_SCRIPTS,
            )
            self.assertEqual(selected, ["wallet_basic.py", "wallet_spend.py"])

            # When ONLY unbuilt tool_*.py / disabled interface_*.py scripts exist, selection returns []
            selected_none = _select_mutation_functional_scripts(
                upstream,
                changed_files=["test/functional/tool_wallet.py", "test/functional/interface_gui.py"],
                candidate_functional_tests=[
                    "tool_utils.py",
                    "tool_bitcoin.py",
                    "interface_ipc.py",
                    "interface_zmq.py",
                ],
                max_scripts=MAX_STAGE2_FUNC_SCRIPTS,
            )
            self.assertEqual(selected_none, [])

            # 2. Fuzz coverage >= 25% (e.g. 6/20 = 30%, like PR #142's 27.5% on src/wallet/sqlite.cpp)
            #    MUST NOT filter out fuzz-uncovered changed lines from diff_cov.info, AND all 25/25
            #    non-RPC survivors are evaluated in Stage-2 when budget permits.
            (upstream / "src" / "wallet").mkdir(parents=True, exist_ok=True)
            sqlite_lines = [f"int sqlite_line_{i}() {{ return {i}; }}" for i in range(1, 21)]
            (upstream / "src" / "wallet" / "sqlite.cpp").write_text(
                "\n".join(sqlite_lines) + "\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add wallet sqlite with 20 lines"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            mutated_sqlite = list(sqlite_lines)
            mutated_sqlite[0] = "int sqlite_line_1() { return 999; }"
            (upstream / "src" / "wallet" / "sqlite.cpp").write_text(
                "\n".join(mutated_sqlite) + "\n",
                encoding="utf-8",
            )
            sqlite_diff = run_git(["diff", "--", "src/wallet/sqlite.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/wallet/sqlite.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            captured_lcov: list[str] = []
            stage2_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    lcov_p = Path(cmd_list[cmd_list.index("--cov") + 1])
                    captured_lcov.append(lcov_p.read_text(encoding="utf-8"))
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    rel_file = cmd_list[cmd_list.index("--file") + 1]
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
                        for _ in range(25):
                            conn.execute(
                                "INSERT INTO mutants (run_id, file_path, operator, diff, command_to_test, status) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (1, rel_file, "ReturnVal", sqlite_diff, "test_bitcoin", "pending"),
                            )
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if any("test_runner.py" in p for p in cmd_list):
                    stage2_cmds.append(cmd_list)
                    return 0, "ok", False, 0.05
                return 0, "", False, 0.02

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res, to = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["wallet_tests"],
                        candidate_functional_tests=["tool_wallet.py", "wallet_basic.py", "wallet_spend.py"],
                        changed_files=["src/wallet/sqlite.cpp", "test/functional/tool_wallet.py"],
                        # 6/20 = 30% fuzz coverage (> old 0.25 threshold): must NOT drop lines 7..20!
                        cov_covered_lines={"src/wallet/sqlite.cpp": {1, 2, 3, 4, 5, 6}},
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_no_starve",
                        deadline=time.monotonic() + 300.0,
                    )

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertFalse(res["coverage_guided"])
            self.assertEqual(len(captured_lcov), 1)
            for ln in range(1, 21):
                self.assertIn(f"DA:{ln},1\n", captured_lcov[0])
            # All 25/25 non-RPC survivors evaluated in Stage-2 (0 untested)
            self.assertEqual(MAX_STAGE2_FUNC_SURVIVORS, MAX_MUTATION_SURVIVORS)
            self.assertEqual(res["stage2_tested"], 25)
            self.assertEqual(res["stage2_untested"], 0)
            self.assertEqual(len(stage2_cmds), 25)
            for scmd in stage2_cmds:
                self.assertIn("wallet_basic.py", scmd)
                self.assertIn("wallet_spend.py", scmd)
                self.assertNotIn("tool_wallet.py", scmd)

    def test_zero_mutant_short_circuit_skips_cmake_configure_and_build(self) -> None:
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

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), base_sha, head_sha, cfg.worktree_dir)

                # Case A: bcore-mutation mutate writes empty `mutants` table (0 rows) ->
                # returns ran=True, ok=True, total_mutants=0 with ZERO cmake calls.
                seen_empty_db: list[list[str]] = []

                def fake_zero_mutants(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    seen_empty_db.append(cmd_list)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rel_file = cmd_list[cmd_list.index("--file") + 1]
                        _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=0)
                        return 0, "", False, 0.05
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_zero_mutants):
                    res_zero, to_zero = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_zero_rows",
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertFalse(to_zero)
                self.assertTrue(res_zero["ran"])
                self.assertTrue(res_zero["ok"])
                self.assertEqual(res_zero["total_mutants"], 0)
                self.assertEqual(res_zero["mutation_score"], 1.0)
                self.assertEqual(set(res_zero.keys()), set(_default_mutation_result().keys()))
                self.assertTrue(any(c[:2] == ["bcore-mutation", "mutate"] for c in seen_empty_db))
                self.assertFalse(any(c[0] == "cmake" for c in seen_empty_db))
                self.assertFalse(any(c[:2] == ["bcore-mutation", "analyze"] for c in seen_empty_db))

                # Case B: all mutants in DB already 'skipped' -> short-circuits before cmake
                seen_skipped: list[list[str]] = []

                def fake_all_skipped(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    seen_skipped.append(cmd_list)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rel_file = cmd_list[cmd_list.index("--file") + 1]
                        _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=2)
                        conn = sqlite3.connect(str(db_path))
                        try:
                            conn.execute("UPDATE mutants SET status = 'skipped'")
                            conn.commit()
                        finally:
                            conn.close()
                        return 0, "", False, 0.05
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_all_skipped):
                    res_skip, to_skip = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_all_skipped",
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertFalse(to_skip)
                self.assertTrue(res_skip["ran"])
                self.assertTrue(res_skip["ok"])
                self.assertEqual(res_skip["total_mutants"], 0)
                self.assertFalse(any(c[0] == "cmake" for c in seen_skipped))

                # Case C: bcore-mutation missing (FileNotFoundError) -> graceful skip before cmake
                seen_fnf: list[list[str]] = []

                def fake_fnf(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    seen_fnf.append(cmd_list)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        raise FileNotFoundError("bcore-mutation")
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fnf):
                    res_fnf, to_fnf = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_fnf",
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertFalse(to_fnf)
                self.assertFalse(res_fnf["ran"])
                self.assertTrue(res_fnf["ok"])
                self.assertFalse(any(c[0] == "cmake" for c in seen_fnf))

                # Case D: bcore-mutation mutate times out -> returns timed_out=True before cmake
                seen_to: list[list[str]] = []

                def fake_mutate_timeout(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    seen_to.append(cmd_list)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        return 124, "timed out", True, 60.0
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_mutate_timeout):
                    res_to, to_flag = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_gen_timeout",
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertTrue(to_flag)
                self.assertTrue(res_to["ran"])
                self.assertTrue(res_to["timed_out"])
                self.assertIn("timed out", res_to["error"])
                self.assertFalse(any(c[0] == "cmake" for c in seen_to))

                # Case E: non-zero mutants -> mutate executes strictly BEFORE cmake configure/build/analyze
                order_cmds: list[list[str]] = []

                def fake_nonzero_order(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                    cmd_list = list(cmd)
                    order_cmds.append(cmd_list)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        rel_file = cmd_list[cmd_list.index("--file") + 1]
                        _init_mutants_db(db_path, run_id=1, file_path=rel_file, count=1)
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

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_nonzero_order):
                    res_ok, to_ok = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        candidate_unit_tests=["validation_tests"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_order",
                        deadline=time.monotonic() + 120.0,
                    )

                self.assertFalse(to_ok)
                self.assertTrue(res_ok["ran"])
                self.assertEqual(res_ok["killed"], 1)
                mutate_idx = next(i for i, c in enumerate(order_cmds) if c[:2] == ["bcore-mutation", "mutate"])
                cfg_idx = next(i for i, c in enumerate(order_cmds) if c[:2] == ["cmake", "-S"])
                build_idx = next(i for i, c in enumerate(order_cmds) if c[:2] == ["cmake", "--build"])
                analyze_idx = next(i for i, c in enumerate(order_cmds) if c[:2] == ["bcore-mutation", "analyze"])
                self.assertLess(mutate_idx, cfg_idx)
                self.assertLess(cfg_idx, build_idx)
                self.assertLess(build_idx, analyze_idx)

    def test_vmem_cap_clamping_kill_cmd_guards_and_oom_partial_run_accounting(self) -> None:
        from bitcoin_audit_worker.mutation_runner import _mutation_vmem_cap_mb
        from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE

        # 1. Dynamic vmem cap clamping across host RAM sizes and degenerate inputs
        class _Cfg:
            def __init__(self, ram_gb):
                self.max_worker_ram_gb = ram_gb

        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(2)), 2048)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(4)), 2048)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(6)), 3072)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(9)), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(28)), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(0)), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(-4)), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(None)), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(float("nan"))), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(float("inf"))), 4096)
        self.assertEqual(_mutation_vmem_cap_mb(_Cfg(True)), 4096)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "functional" / "interface_bitcoin_cli.py").write_text(
                "#!/usr/bin/env python3\n",
                encoding="utf-8",
            )
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 1;\n}\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add cli test and validation"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            (upstream / "src" / "validation.cpp").write_text(
                "int ConnectBlock() {\n    return 2;\n}\n",
                encoding="utf-8",
            )
            real_diff = run_git(["diff", "--", "src/validation.cpp"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                mutation_dir=root / "mutation",
                max_worker_ram_gb=6,  # -> 3072 MiB = 3145728 KiB
                mutation_mutant_timeout_s=75.0,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            # 2. All 3 kill_cmd branches (unit-suite, bare-unit, functional-kill) place
            #    ulimit -v + export MALLOC_ARENA_MAX=2 strictly AFTER cmake --build && (
            #    and Stage-2 test_runner.py receives max_vmem_mb=3072 while cmake stays uncapped.
            seen_calls: list[tuple[list[str], int | None, int | None]] = []

            def fake_subproc(
                cmd,
                *,
                cwd,
                env=None,
                timeout_s=600.0,
                low_priority=True,
                max_file_size_mb=None,
                max_vmem_mb=None,
            ):
                cmd_list = list(cmd)
                seen_calls.append((cmd_list, max_file_size_mb, max_vmem_mb))
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=1)
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET diff = ?", (real_diff,))
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE mutants SET status = 'survived'")
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.05
                if any("test_runner.py" in part for part in cmd_list):
                    return 1, "std::bad_alloc killed mutant", False, 0.1
                return 0, "", False, 0.05

            expected_prefix = (
                "ulimit -f 524288 2>/dev/null || true; "
                "ulimit -v 3145728 2>/dev/null || true; "
                "export MALLOC_ARENA_MAX=2; "
            )

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    # 2a. Filtered unit suites + Stage-2 functional
                    res_unit, _ = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["interface_bitcoin_cli.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="vmem_unit",
                        deadline=time.monotonic() + 300.0,
                    )
                    self.assertTrue(res_unit["ok"])
                    self.assertEqual(res_unit["killed_by_functional"], 1)
                    self.assertEqual(res_unit["untested"], 0)
                    self.assertFalse(res_unit["oom_guarded"])
                    self.assertEqual(res_unit["error"], "")

                    analyze_unit = next(c for c in seen_calls if c[0][:2] == ["bcore-mutation", "analyze"])
                    b_unit, t_unit = analyze_unit[0][analyze_unit[0].index("-c") + 1].split(" && (", 1)
                    self.assertNotIn("ulimit", b_unit)
                    self.assertNotIn("MALLOC_ARENA_MAX", b_unit)
                    self.assertTrue(t_unit.startswith(expected_prefix), t_unit)

                    s2_calls = [c for c in seen_calls if any("test_runner.py" in a for a in c[0])]
                    self.assertEqual(len(s2_calls), 1)
                    self.assertEqual(s2_calls[0][1], 512)
                    self.assertEqual(s2_calls[0][2], 3072)
                    for cmd_c, fsize_c, vmem_c in seen_calls:
                        if cmd_c[0] == "cmake":
                            self.assertIsNone(fsize_c)
                            self.assertIsNone(vmem_c)

                    # 2b. Bare unit test branch (no unit suites, no functional scripts)
                    seen_calls.clear()
                    run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=[],
                        candidate_functional_tests=[],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="vmem_bare",
                        deadline=time.monotonic() + 300.0,
                    )
                    analyze_bare = next(c for c in seen_calls if c[0][:2] == ["bcore-mutation", "analyze"])
                    b_bare, t_bare = analyze_bare[0][analyze_bare[0].index("-c") + 1].split(" && (", 1)
                    self.assertNotIn("ulimit", b_bare)
                    self.assertNotIn("MALLOC_ARENA_MAX", b_bare)
                    self.assertTrue(t_bare.startswith(expected_prefix), t_bare)

                    # 2c. Functional-kill branch (no unit suites, with functional scripts)
                    seen_calls.clear()
                    run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=[],
                        candidate_functional_tests=["interface_bitcoin_cli.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="vmem_func",
                        deadline=time.monotonic() + 300.0,
                    )
                    analyze_func = next(c for c in seen_calls if c[0][:2] == ["bcore-mutation", "analyze"])
                    b_func, t_func = analyze_func[0][analyze_func[0].index("-c") + 1].split(" && (", 1)
                    self.assertNotIn("ulimit", b_func)
                    self.assertNotIn("MALLOC_ARENA_MAX", b_func)
                    self.assertTrue(t_func.startswith(expected_prefix), t_func)

            # 3. PR #161 regression: 7 mutants across 2 run_ids (5 in run_id=1, 2 in run_id=2):
            #    mutant 1 'killed', mutant 2 'running', mutants 3..7 'pending',
            #    analyze exits -9 with [OOM-GUARD] -> ok=False, oom_guarded=True,
            #    total_mutants=1, killed=1, untested=6, run_id=2 NOT started, Stage-2 skipped.
            oom_analyze_run_ids: list[str] = []
            stage2_invoked = False

            def fake_pr161_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                nonlocal stage2_invoked
                cmd_list = list(cmd)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=5)
                    _init_mutants_db(db_path, run_id=2, file_path="src/validation.cpp", count=2)
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    rid = cmd_list[cmd_list.index("--run-id") + 1]
                    oom_analyze_run_ids.append(rid)
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        rows = conn.execute("SELECT id FROM mutants ORDER BY id").fetchall()
                        conn.execute("UPDATE mutants SET status = 'killed' WHERE id = ?", (rows[0][0],))
                        conn.execute("UPDATE mutants SET status = 'running' WHERE id = ?", (rows[1][0],))
                        conn.commit()
                    finally:
                        conn.close()
                    return (
                        OOM_GUARD_RETURN_CODE,
                        "[OOM-GUARD] Terminated subprocess group (pgid=99): host_avail=1479MB dropped below reserve=2048MB",
                        False,
                        10.2,
                    )
                if any("test_runner.py" in part for part in cmd_list):
                    stage2_invoked = True
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt_oom = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_pr161_oom):
                    res_oom, to_oom = run_mutation_test(
                        wt_oom,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        candidate_functional_tests=["interface_bitcoin_cli.py"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="pr161_oom",
                        deadline=time.monotonic() + 300.0,
                    )

            self.assertFalse(to_oom)
            self.assertTrue(res_oom["ran"])
            self.assertFalse(res_oom["ok"])
            self.assertTrue(res_oom["oom_guarded"])
            self.assertFalse(res_oom["timed_out"])
            self.assertEqual(res_oom["total_mutants"], 1)
            self.assertEqual(res_oom["killed"], 1)
            self.assertEqual(res_oom["survived"], 0)
            self.assertEqual(res_oom["untested"], 6)
            self.assertIn("[OOM-GUARD]", res_oom["error"])
            self.assertIn("host_avail=1479MB", res_oom["error"])
            self.assertIn("exited -9 (run_id=1):", res_oom["error"])
            self.assertEqual(oom_analyze_run_ids, ["1"])
            self.assertFalse(stage2_invoked)

            # 3b. Multi-run_id: run_id=1 exits 1 (non-OOM), run_id=2 hits kernel SIGKILL -9 (no [OOM-GUARD] marker in stdout)
            #     -> error prioritizes run_id=2's [OOM-GUARD] diagnostic rather than shadowing it with run_id=1's non-OOM error.
            def fake_multi_run_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=2)
                    _init_mutants_db(db_path, run_id=2, file_path="src/validation.cpp", count=2)
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    rid = cmd_list[cmd_list.index("--run-id") + 1]
                    if rid == "1":
                        return 1, "transient analyze error", False, 0.1
                    return OOM_GUARD_RETURN_CODE, "kernel killed", False, 0.2
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt_m2 = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_multi_run_oom):
                    res_m2, _ = run_mutation_test(
                        wt_m2,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="multi_run_oom",
                        deadline=time.monotonic() + 300.0,
                    )
            self.assertFalse(res_m2["ok"])
            self.assertTrue(res_m2["oom_guarded"])
            self.assertIn("terminated by [OOM-GUARD] (rc=-9, run_id=2): kernel killed", res_m2["error"])

            # 4. Non-OOM partial run with unproductive/error/equivalent -> unviable and pending -> untested
            def fake_partial_non_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=6)
                    return 0, "", False, 0.05
                if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                    db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                    conn = sqlite3.connect(str(db_path))
                    try:
                        rows = [r[0] for r in conn.execute("SELECT id FROM mutants ORDER BY id").fetchall()]
                        conn.execute("UPDATE mutants SET status = 'killed' WHERE id = ?", (rows[0],))
                        conn.execute("UPDATE mutants SET status = 'unproductive' WHERE id = ?", (rows[1],))
                        conn.execute("UPDATE mutants SET status = 'error' WHERE id = ?", (rows[2],))
                        conn.execute("UPDATE mutants SET status = 'equivalent' WHERE id = ?", (rows[3],))
                        # rows[4], rows[5] remain 'pending'
                        conn.commit()
                    finally:
                        conn.close()
                    return 0, "", False, 0.1
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt_part = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_partial_non_oom):
                    res_part, to_part = run_mutation_test(
                        wt_part,
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="mut_partial_non_oom",
                        deadline=time.monotonic() + 300.0,
                    )
            self.assertFalse(to_part)
            self.assertTrue(res_part["ran"])
            self.assertFalse(res_part["ok"])
            self.assertFalse(res_part["oom_guarded"])
            self.assertEqual(res_part["killed"], 1)
            self.assertEqual(res_part["unviable"], 3)
            self.assertEqual(res_part["total_mutants"], 4)
            self.assertEqual(res_part["untested"], 2)
            self.assertIn("2 mutant(s) untested", res_part["error"])

    def test_early_step_aborts_timeouts_oom_and_sqlite_failure_accounting(self) -> None:
        from bitcoin_audit_worker.mutation_runner import _default_mutation_result
        from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE

        # Default payload initializes oom_guarded=False and untested=0
        default_res = _default_mutation_result()
        self.assertIs(default_res["oom_guarded"], False)
        self.assertEqual(default_res["untested"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "src" / "validation.cpp").write_text("int f() {\n    return 1;\n}\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "v1"], cwd=upstream)
            h1 = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            (upstream / "src" / "validation.cpp").write_text("int f() {\n    return 2;\n}\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "v2"], cwd=upstream)
            h2 = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                mutation_dir=root / "mutation",
                build_jobs=1,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), h1, h2, cfg.worktree_dir)

                # 1. Pre-worktree deadline exceeded -> ran=True, ok=False, timed_out=True
                res_pre, to_pre = run_mutation_test(
                    wt,
                    repo_url=upstream.as_uri(),
                    base_sha=h1,
                    head_sha=h2,
                    changed_files=["src/validation.cpp"],
                    config=cfg,
                    git_manager=gm,
                    job_id="pre_to",
                    deadline=time.monotonic() - 1.0,
                )
                self.assertTrue(to_pre)
                self.assertTrue(res_pre["ran"])
                self.assertFalse(res_pre["ok"])
                self.assertTrue(res_pre["timed_out"])

                # 2. Step 1 bcore-mutation mutate timeout -> ok=False, timed_out=True
                with mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    return_value=(-1, "", True, 1.0),
                ):
                    res_mto, to_mto = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=h1,
                        head_sha=h2,
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="m_to",
                        deadline=time.monotonic() + 120.0,
                    )
                self.assertTrue(to_mto)
                self.assertFalse(res_mto["ok"])
                self.assertTrue(res_mto["timed_out"])

                # 3. Step 1 bcore-mutation mutate OOM-GUARD (both with marker and bare SIGKILL -9)
                for m_job, m_out, expected_frag in (
                    (
                        "m_oom1",
                        "[OOM-GUARD] host_avail=1100MB dropped below reserve=2048MB",
                        "bcore-mutation mutate exited -9 (src/validation.cpp): [OOM-GUARD] host_avail=1100MB",
                    ),
                    (
                        "m_oom2",
                        "oom killed",
                        "bcore-mutation mutate terminated by [OOM-GUARD] (rc=-9, src/validation.cpp): oom killed",
                    ),
                ):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        return_value=(OOM_GUARD_RETURN_CODE, m_out, False, 1.0),
                    ):
                        res_moom, to_moom = run_mutation_test(
                            wt,
                            repo_url=upstream.as_uri(),
                            base_sha=h1,
                            head_sha=h2,
                            changed_files=["src/validation.cpp"],
                            config=cfg,
                            git_manager=gm,
                            job_id=m_job,
                            deadline=time.monotonic() + 120.0,
                        )
                    self.assertFalse(to_moom)
                    self.assertTrue(res_moom["ran"])
                    self.assertFalse(res_moom["ok"])
                    self.assertTrue(res_moom["oom_guarded"])
                    self.assertIn(expected_frag, res_moom["error"])

                # 4. Step 3 cmake configure OOM-GUARD (bare SIGKILL -9) -> ok=False, oom_guarded=True, untested=4, [OOM-GUARD] tagged
                def fake_cfg_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=4)
                        return 0, "", False, 0.05
                    if cmd_list[0] == "cmake" and "--build" not in cmd_list:
                        return OOM_GUARD_RETURN_CODE, "killed during configure", False, 0.5
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cfg_oom):
                    res_cfg, _ = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=h1,
                        head_sha=h2,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="cfg_oom",
                        deadline=time.monotonic() + 120.0,
                    )
                self.assertTrue(res_cfg["ran"])
                self.assertFalse(res_cfg["ok"])
                self.assertTrue(res_cfg["oom_guarded"])
                self.assertEqual(res_cfg["untested"], 4)
                self.assertIn("mutation cmake configure terminated by [OOM-GUARD] (rc=-9): killed during configure", res_cfg["error"])

                # 4b. Non-OOM cmake configure failure preserves error without injecting [OOM-GUARD]
                def fake_cfg_non_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=4)
                        return 0, "", False, 0.05
                    if cmd_list[0] == "cmake" and "--build" not in cmd_list:
                        return 1, "cmake missing boost", False, 0.5
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cfg_non_oom):
                    res_cfg_err, _ = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=h1,
                        head_sha=h2,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="cfg_err",
                        deadline=time.monotonic() + 120.0,
                    )
                self.assertFalse(res_cfg_err["ok"])
                self.assertFalse(res_cfg_err["oom_guarded"])
                self.assertEqual(res_cfg_err["error"], "cmake missing boost")
                self.assertNotIn("[OOM-GUARD]", res_cfg_err["error"])

                # 5. Step 3 baseline build OOM-GUARD (bare SIGKILL -9) -> ok=False, oom_guarded=True, untested=4, [OOM-GUARD] tagged
                def fake_build_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=4)
                        return 0, "", False, 0.05
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return OOM_GUARD_RETURN_CODE, "killed during build", False, 0.5
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_oom):
                    res_bld, _ = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=h1,
                        head_sha=h2,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="bld_oom",
                        deadline=time.monotonic() + 120.0,
                    )
                self.assertTrue(res_bld["ran"])
                self.assertFalse(res_bld["ok"])
                self.assertTrue(res_bld["oom_guarded"])
                self.assertEqual(res_bld["untested"], 4)
                self.assertIn("mutation target build terminated by [OOM-GUARD] (rc=-9): killed during build", res_bld["error"])

                # 5b. Non-OOM baseline build failure preserves error without injecting [OOM-GUARD]
                def fake_build_non_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=4)
                        return 0, "", False, 0.05
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return 1, "clang compile error", False, 0.5
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_build_non_oom):
                    res_bld_err, _ = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=h1,
                        head_sha=h2,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="bld_err",
                        deadline=time.monotonic() + 120.0,
                    )
                self.assertFalse(res_bld_err["ok"])
                self.assertFalse(res_bld_err["oom_guarded"])
                self.assertEqual(res_bld_err["error"], "clang compile error")
                self.assertNotIn("[OOM-GUARD]", res_bld_err["error"])

                # 6. Step 3 deadline exceeded before configure & before build -> ok=False, timed_out=True, untested=4
                for expire_at, jid in (("before_cfg", "exp_cfg"), ("before_bld", "exp_bld")):
                    clock = {"now": 1000.0}

                    def fake_monotonic(_c=clock):
                        return _c["now"]

                    def fake_step_exp(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, _exp=expire_at, _c=clock, **_kw):
                        cmd_list = list(cmd)
                        if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                            db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                            _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=4)
                            if _exp == "before_cfg":
                                _c["now"] = 2000.0
                            return 0, "", False, 0.05
                        if cmd_list[0] == "cmake" and "--build" not in cmd_list:
                            if _exp == "before_bld":
                                _c["now"] = 2000.0
                            return 0, "", False, 0.05
                        return 0, "", False, 0.05

                    with (
                        mock.patch("bitcoin_audit_worker.mutation_runner.time.monotonic", side_effect=fake_monotonic),
                        mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_step_exp),
                    ):
                        res_exp, to_exp = run_mutation_test(
                            wt,
                            repo_url=upstream.as_uri(),
                            base_sha=h1,
                            head_sha=h2,
                            candidate_unit_tests=["validation_tests"],
                            changed_files=["src/validation.cpp"],
                            config=cfg,
                            git_manager=gm,
                            job_id=jid,
                            deadline=1500.0,
                        )
                    self.assertTrue(to_exp)
                    self.assertTrue(res_exp["ran"])
                    self.assertFalse(res_exp["ok"])
                    self.assertTrue(res_exp["timed_out"])
                    self.assertEqual(res_exp["untested"], 4)

                # 7. Step 5 SQLite read failure -> ran=True, ok=False, untested=4, preserves error
                def fake_corrupt_db(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, **_kw):
                    cmd_list = list(cmd)
                    if cmd_list[:2] == ["bcore-mutation", "mutate"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        _init_mutants_db(db_path, run_id=1, file_path="src/validation.cpp", count=4)
                        return 0, "", False, 0.05
                    if cmd_list[:2] == ["bcore-mutation", "analyze"]:
                        db_path = Path(cmd_list[cmd_list.index("--sqlite") + 1])
                        db_path.write_bytes(b"not-a-valid-sqlite-db")
                        return 0, "", False, 0.05
                    return 0, "", False, 0.05

                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_corrupt_db):
                    res_sq, to_sq = run_mutation_test(
                        wt,
                        repo_url=upstream.as_uri(),
                        base_sha=h1,
                        head_sha=h2,
                        candidate_unit_tests=["validation_tests"],
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                        job_id="sq_fail",
                        deadline=time.monotonic() + 120.0,
                    )
                self.assertFalse(to_sq)
                self.assertTrue(res_sq["ran"])
                self.assertFalse(res_sq["ok"])
                self.assertEqual(res_sq["untested"], 4)
                self.assertIn("mutation SQLite read failed:", res_sq["error"])


if __name__ == "__main__":
    unittest.main()
