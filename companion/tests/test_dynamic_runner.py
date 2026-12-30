"""Unit and HTTP tests for Track A dynamic verification, sanitizer, and fuzz engine."""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_audit_worker import __version__
from bitcoin_audit_worker.dynamic_runner import (
    ADVISORY_DYNAMIC_SUITES,
    DYNAMIC_SUITES,
    JOB_RING_BUFFER_SIZE,
    MAX_DIFF_WARNINGS,
    MAX_PATCH_BYTES,
    MAX_TAIL_BYTES,
    OOM_GUARD_RETURN_CODE,
    DynamicConfig,
    DynamicConflictError,
    DynamicJobManager,
    DynamicRunner,
    _build_failure_summary,
    _compute_all_passed,
    _format_fuzz_cov_detail,
    _run_subprocess,
    _tail_utf8,
    build_fuzz_cmake_configure_cmd,
    build_primary_cmake_configure_cmd,
    build_sanitizer_env,
    classify_changed_files,
    extract_boost_test_suites,
    extract_diff_warnings,
    extract_fuzz_targets,
    parse_test_runner_scripts,
)
from bitcoin_audit_worker.git_sync import GitCloneManager, GitSyncError, run_git
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import (
    MAX_DYNAMIC_REQUEST_BYTES,
    WorkerConfig,
    build_server,
    parse_args,
    serve_until_stopped,
)

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
except ImportError:
    try:
        from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport
        from tests.test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
    except ImportError:
        from companion.tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport
        from companion.tests.test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        req_headers = dict(headers or {})
        if body is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


class TestParsersAndHelpers(unittest.TestCase):
    def test_version_bumped_to_0_3_0(self) -> None:
        self.assertEqual(__version__, "0.3.0")
        self.assertEqual(len(DYNAMIC_SUITES), 15)
        self.assertIn("bench_sanity", DYNAMIC_SUITES)
        self.assertIn("lint_check", DYNAMIC_SUITES)
        cfg = DynamicConfig()
        self.assertEqual(cfg.ccache_max_gb, 80)
        self.assertEqual(cfg.overall_timeout_s, 3600.0)
        self.assertEqual(cfg.fuzz_seconds_per_target, 180)
        self.assertEqual(cfg.fuzz_deep_seconds, 300)
        self.assertEqual(cfg.fuzz_pure_seconds_per_target, 300)
        self.assertEqual(cfg.functional_scope, "candidate")
        self.assertTrue(cfg.valgrind_new_seeds_only)
        self.assertFalse(cfg.tsan_enabled)
        self.assertFalse(cfg.compile_matrix_enabled)
        self.assertFalse(cfg.bench_sanity_enabled)

    def test_parse_test_runner_scripts_ast_without_exec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = Path(tmp) / "test_runner.py"
            runner.write_text(
                "\n".join(
                    [
                        "raise RuntimeError('must never execute target repo python')",
                        "TOOL_BENCH_SANITY_CHECK = 'tool_bench_sanity_check.py'",
                        "TEST_FRAMEWORK_UNIT_TESTS = 'test_framework_unit.py'",
                        "BASE_SCRIPTS = [",
                        "    'mempool_limit.py',",
                        "    'rpc_bind.py --ipv4',",
                        "    TEST_FRAMEWORK_UNIT_TESTS,",
                        "]",
                        "EXTENDED_SCRIPTS = [",
                        "    'feature_pruning.py',",
                        "    TOOL_BENCH_SANITY_CHECK,",
                        "]",
                    ]
                ),
                encoding="utf-8",
            )
            base, ext = parse_test_runner_scripts(runner)
            self.assertEqual(
                base,
                ["mempool_limit.py", "rpc_bind.py", "test_framework_unit.py"],
            )
            self.assertEqual(
                ext,
                ["feature_pruning.py", "tool_bench_sanity_check.py"],
            )

    def test_extract_boost_and_fuzz_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unit_cpp = Path(tmp) / "mempool_tests.cpp"
            unit_cpp.write_text(
                "\n".join(
                    [
                        "BOOST_FIXTURE_TEST_SUITE(mempool_tests, TestingSetup)",
                        "BOOST_AUTO_TEST_SUITE(mempool_extra_tests)",
                        "BOOST_AUTO_TEST_CASE(test_one) {}",
                        "BOOST_AUTO_TEST_SUITE_END()",
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                extract_boost_test_suites(unit_cpp),
                ["mempool_tests", "mempool_extra_tests"],
            )

            fuzz_cpp = Path(tmp) / "tx_pool.cpp"
            fuzz_cpp.write_text(
                "\n".join(
                    [
                        "FUZZ_TARGET_INIT(tx_pool, initialize_tx_pool)",
                        "FUZZ_TARGET(tx_pool_standard)",
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                extract_fuzz_targets(fuzz_cpp),
                ["tx_pool", "tx_pool_standard"],
            )

    def test_classify_changed_files_strict_skip_matrix(self) -> None:
        self.assertEqual(classify_changed_files([]), "empty")
        self.assertEqual(
            classify_changed_files([], has_prod_cpp_changes=True),
            "full",
        )
        self.assertEqual(
            classify_changed_files(
                [
                    "doc/release-notes.md",
                    "README.md",
                    ".github/workflows/ci.yml",
                    "src/qt/locale/bitcoin_en.ts",
                    "src/qt/locale/sub/bitcoin_en.ts",
                ]
            ),
            "docs",
        )
        self.assertEqual(
            classify_changed_files(["doc/fuzzing.md", "src/test/fuzz/tx_pool.cpp"]),
            "fuzz_only",
        )
        self.assertEqual(
            classify_changed_files(["README.md", "src/test/mempool_tests.cpp"]),
            "unit_only",
        )
        self.assertEqual(
            classify_changed_files([".\\test\\functional\\mempool_limit.py", "./test/functional/rpc_bind.py"]),
            "functional_only",
        )
        self.assertEqual(
            classify_changed_files(["test/functional/test_framework/test_node.py", "test/functional/mempool_limit.py"]),
            "framework_or_util",
        )
        self.assertEqual(
            classify_changed_files(["test/util/bitcoin-util-test.py"]),
            "framework_or_util",
        )
        self.assertEqual(
            classify_changed_files(["share/rpcauth/rpcauth.py"]),
            "framework_or_util",
        )
        self.assertEqual(
            classify_changed_files(["depends/README.md", "share/qt/Info.plist.in"]),
            "docs",
        )
        self.assertEqual(
            classify_changed_files(["share/pixmaps/bitcoin.ico", "share/examples/bitcoin.conf", "share/setup.nsi.in"]),
            "docs",
        )
        self.assertEqual(
            classify_changed_files(["src/test/fuzz/tx_pool.cpp"]),
            "fuzz_only",
        )
        # Headers, fuzz/util, and test/util/*_tests.cpp are NOT fuzz_only/unit_only -> full
        self.assertEqual(
            classify_changed_files(["src/test/fuzz/fuzz.h"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/test/fuzz/util/mempool.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/test/fuzz/util/foo_tests.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/test/util/tx_tests.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/test/mempool_tests.cpp", "src/qt/test/wallettests.cpp"]),
            "unit_only",
        )
        self.assertEqual(
            classify_changed_files(["src/test/mempool_tests.cpp", "src/wallet/test/coinselector_tests.cpp", "src/qt/test/wallet_tests.cpp"]),
            "unit_only",
        )
        # Dedicated qt_only class: pure non-locale src/qt/ and src/init/bitcoin-qt.cpp
        self.assertEqual(
            classify_changed_files(["src/qt/test/wallettests.cpp"]),
            "qt_only",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/test/apptests.h", "src/qt/test/test_main.cpp"]),
            "qt_only",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/sendcoinsdialog.cpp"], has_prod_cpp_changes=True),
            "qt_only",
        )
        self.assertEqual(
            classify_changed_files(
                ["src/qt/sendcoinsdialog.cpp", "src/qt/locale/bitcoin_en.ts", "doc/gui.md"],
                has_prod_cpp_changes=True,
            ),
            "qt_only",
        )
        self.assertEqual(
            classify_changed_files(["src/init/bitcoin-qt.cpp"], has_prod_cpp_changes=True),
            "qt_only",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/locale/bitcoin_en.ts"]),
            "docs",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/README.md"]),
            "docs",
        )
        self.assertEqual(
            classify_changed_files(["doc/foo.md"], has_prod_cpp_changes=True),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/sendcoinsdialog.cpp", "src/validation.cpp"], has_prod_cpp_changes=True),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/init/bitcoin-gui.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/test/CMakeLists.txt"]),
            "qt_only",
        )
        self.assertEqual(
            classify_changed_files(["src/qt/test/CMakeLists.txt", "src/test/mempool_tests.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(
                ["src/qt/bitcoingui.cpp", "share/qt/Info.plist.in"],
                has_prod_cpp_changes=True,
            ),
            "qt_only",
        )
        # Phase 2 PR #65 nested subsystem test/fuzz paths
        self.assertEqual(
            classify_changed_files(["src/ipc/test/fuzz/ipc.cpp"]),
            "fuzz_only",
        )
        self.assertEqual(
            classify_changed_files(["src/ipc/test/ipc_tests.cpp", "src/kernel/test/chain_tests.cpp"]),
            "unit_only",
        )
        self.assertEqual(
            classify_changed_files(["src/txmempool.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["doc/foo.md"], draft_compile_check=True),
            "full",
        )
        # has_patch does not override changed_files classification for target-base audits
        self.assertEqual(
            classify_changed_files(["doc/foo.md"], has_patch=True),
            "docs",
        )
        # Pure lint / CI / non-C++ contrib scripts classify as docs (skip C++ & functional suites)
        self.assertEqual(
            classify_changed_files(
                [
                    "ruff.toml",
                    "test/lint/lint-files.py",
                    "ci/test/00_setup_env.sh",
                    "contrib/zmq/zmq_sub.py",
                    "contrib/macdeploy/macdeployqtplus",
                    ".clang-format",
                    ".editorconfig",
                ]
            ),
            "docs",
        )
        # Mixed lint/contrib + standalone functional py -> functional_only
        self.assertEqual(
            classify_changed_files(["ruff.toml", "contrib/zmq/zmq_sub.py", "test/functional/wallet_basic.py"]),
            "functional_only",
        )
        # Mixed lint/contrib + test_framework + functional py (PR #37184 shape) -> framework_or_util
        self.assertEqual(
            classify_changed_files(
                [
                    "contrib/macdeploy/macdeployqtplus",
                    "contrib/zmq/zmq_sub.py",
                    "ruff.toml",
                    "test/functional/test_framework/script.py",
                    "test/functional/wallet_basic.py",
                    "test/lint/lint-files.py",
                ]
            ),
            "framework_or_util",
        )
        # Functional-tested contrib directories classify as framework_or_util (not skipped)
        for tested_contrib in (
            "contrib/linearize/linearize-data.py",
            "contrib/signet/miner",
            "contrib/utxo-tools/utxo_to_sqlite.py",
        ):
            self.assertEqual(classify_changed_files([tested_contrib]), "framework_or_util", msg=tested_contrib)
        # Pure depends/ PRs skip system-package dynamic suites (verified by GitHub Actions depends CI)
        self.assertEqual(
            classify_changed_files(
                [
                    "depends/packages/capnp.mk",
                    "depends/packages/native_capnp.mk",
                    "depends/patches/capnp/macos_accept_dead_socket.patch",
                ]
            ),
            "docs",
        )
        # Mixed depends/ + src/ or cmake/ stays full
        self.assertEqual(
            classify_changed_files(["depends/packages/capnp.mk", "src/ipc/capnp/protocol.cpp"]),
            "full",
        )
        self.assertEqual(
            classify_changed_files(["depends/packages/capnp.mk", "cmake/module/FindCapnp.cmake"]),
            "full",
        )
        # C++/CMake/suppression contrib files, cmake/, .clang-tidy, and sanitizer suppressions stay full
        for full_path in (
            "cmake/module/FindCapnp.cmake",
            "CMakeLists.txt",
            "contrib/devtools/bitcoin-tidy/bitcoin-tidy.cpp",
            "contrib/devtools/bitcoin-tidy/CMakeLists.txt",
            "contrib/valgrind.supp",
            ".clang-tidy",
            "src/.clang-tidy",
            "test/sanitizer_suppressions/tsan",
        ):
            self.assertEqual(classify_changed_files([full_path]), "full", msg=full_path)

    def test_tail_utf8_and_diff_warnings(self) -> None:
        long_text = ("é" * 5000) + "\nERROR: AddressSanitizer: heap-use-after-free\n"
        tailed = _tail_utf8(long_text, MAX_TAIL_BYTES)
        self.assertLessEqual(len(tailed.encode("utf-8")), MAX_TAIL_BYTES)
        self.assertTrue(tailed.startswith("[truncated]...\n"))
        self.assertIn("AddressSanitizer: heap-use-after-free", tailed)

        warnings_output = "\n".join(
            [
                "/data/worktrees/dynamic/src/other.cpp:10:5: warning: unused variable [-Wunused-variable]",
                *[
                    f"/data/worktrees/dynamic/src/txmempool.cpp:{i}:3: warning: warn #{i}"
                    for i in range(1, 70)
                ],
                "/data/worktrees/dynamic/src/txmempool.cpp:1:3: warning: warn #1",
            ]
        )
        diffs = extract_diff_warnings(warnings_output, ["src/txmempool.cpp"])
        self.assertEqual(len(diffs), MAX_DIFF_WARNINGS)
        self.assertTrue(all("txmempool.cpp" in w for w in diffs))
        self.assertFalse(any("other.cpp" in w for w in diffs))

    def test_sanitizer_env_and_cmake_cmds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
            )
            env = build_sanitizer_env(cfg.worktree_dir, cfg)
            self.assertIn("detect_leaks=0", env["ASAN_OPTIONS"])
            self.assertIn("abort_on_error=1", env["ASAN_OPTIONS"])
            self.assertIn("halt_on_error=1", env["UBSAN_OPTIONS"])
            self.assertEqual(env["QT_QPA_PLATFORM"], "minimal")
            self.assertEqual(env["CCACHE_DIR"], str(cfg.ccache_dir))
            self.assertEqual(env["CCACHE_MAXSIZE"], "80G")
            self.assertEqual(
                env["CCACHE_SLOPPINESS"],
                "include_file_mtime,include_file_ctime,time_macros",
            )

            primary_cmd = build_primary_cmake_configure_cmd(cfg.worktree_dir, cfg.build_dir, cfg)
            self.assertIn("-DBUILD_GUI=ON", primary_cmd)
            self.assertIn("-DBUILD_GUI_TESTS=ON", primary_cmd)
            self.assertIn("-DENABLE_IPC=ON", primary_cmd)
            self.assertIn("-DWITH_ZMQ=ON", primary_cmd)
            self.assertIn(f"-DSANITIZERS={cfg.sanitizers}", primary_cmd)
            self.assertIn("-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", primary_cmd)
            self.assertIn("-DCMAKE_COMPILE_WARNING_AS_ERROR=ON", primary_cmd)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", primary_cmd)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", primary_cmd)
            self.assertFalse(any("-g1" in arg or "-gline-tables-only" in arg for arg in primary_cmd))

            fuzz_cmd = build_fuzz_cmake_configure_cmd(cfg.worktree_dir, cfg.fuzz_build_dir, cfg)
            self.assertIn("-DBUILD_FOR_FUZZING=ON", fuzz_cmd)
            self.assertIn("-DSANITIZERS=fuzzer,address,undefined,float-divide-by-zero,integer", fuzz_cmd)
            self.assertIn("-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", fuzz_cmd)
            self.assertIn("-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer", fuzz_cmd)
            self.assertFalse(any("-g1" in arg or "-gline-tables-only" in arg for arg in fuzz_cmd))

    def test_cmake_build_commands_pass_explicit_jobs_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=6,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone", allow_local_repos=True))
            seen_cmds: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> tuple[int, str, bool, float]:
                seen_cmds.append(list(cmd))
                return 0, "", False, 0.01

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_run):
                runner._run_primary_build(wt, [], targets=["all"], deadline=time.monotonic() + 60.0)
                runner._run_fuzz_build(wt, deadline=time.monotonic() + 60.0)
                runner._build_optional_tree(root / "build-cov", ["cmake", "-S", str(wt)], label="cov", deadline=time.monotonic() + 60.0)

            build_cmds = [c for c in seen_cmds if c[:2] == ["cmake", "--build"]]
            self.assertEqual(len(build_cmds), 3)
            for bcmd in build_cmds:
                self.assertIn("-j", bcmd)
                self.assertEqual(bcmd[bcmd.index("-j") + 1], "6")

    def test_run_subprocess_timeout_termination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, timed_out, _elapsed = _run_subprocess(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                cwd=Path(tmp),
                timeout_s=0.3,
            )
            self.assertTrue(timed_out)
            self.assertNotEqual(rc, 0)


class TestGitWorktreeAndRemoteHead(unittest.TestCase):
    def test_prepare_worktree_and_resolve_remote_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            clone_dir = root / "clone"
            wt_dir = root / "worktrees" / "dynamic"
            mgr = GitCloneManager(clone_dir, allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = mgr.prepare_worktree(upstream.as_uri(), base_sha, pr_sha, wt_dir, pr_number=42)
                self.assertEqual(wt, wt_dir)
                self.assertEqual(
                    run_git(["rev-parse", "HEAD"], cwd=wt_dir).stdout.strip().lower(),
                    pr_sha,
                )
                # /data/clone remains untouched without checked out files (only .git)
                self.assertFalse((clone_dir / "src" / "validation.cpp").exists())

            # Test resolve_remote_head via ls-remote
            fake_ls = subprocess.CompletedProcess(
                ["git", "ls-remote"],
                0,
                f"{head_sha}\trefs/heads/master\n",
                "",
            )
            with mock.patch("bitcoin_audit_worker.git_sync.run_git", return_value=fake_ls):
                self.assertEqual(mgr.resolve_remote_head("https://github.com/bitcoin/bitcoin.git", "master"), head_sha)

            fake_empty = subprocess.CompletedProcess(["git", "ls-remote"], 0, "", "")
            with mock.patch("bitcoin_audit_worker.git_sync.run_git", return_value=fake_empty):
                with self.assertRaises(GitSyncError):
                    mgr.resolve_remote_head("https://github.com/bitcoin/bitcoin.git", "missing")


class TestDynamicRunnerSuites(unittest.TestCase):
    def _make_setup(self, tmp: str, *, functional_scope: str = "candidate"):
        root = Path(tmp)
        upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
        cfg = DynamicConfig(
            enabled=True,
            worktree_dir=root / "wt",
            build_dir=root / "build",
            fuzz_build_dir=root / "build-fuzz",
            ccache_dir=root / "ccache",
            fuzz_corpora_dir=root / "fuzz_corpora",
            tmp_dir=root / "tmp",
            unit_runs=2,
            flake_runs=3,
            fuzz_jobs=2,
            fuzz_seconds_per_target=5,
            fuzz_pure_seconds_per_target=10,
            functional_scope=functional_scope,
        )
        gm = GitCloneManager(root / "clone", allow_local_repos=True)
        runner = DynamicRunner(cfg, gm)
        return root, upstream, base_sha, head_sha, pr_sha, cfg, gm, runner

    def _populate_warm_build(
        self,
        cfg: DynamicConfig,
        *,
        runner_body: str = "BASE_SCRIPTS = ['mempool_limit.py']\nEXTENDED_SCRIPTS = []\n",
        stamp_repo: Path | None = None,
    ) -> None:
        from bitcoin_audit_worker.dynamic_runner import compute_cpp_build_tree_stamp

        (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
        (cfg.build_dir / "bin" / "bitcoind").write_text("", encoding="utf-8")
        (cfg.build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
        (cfg.build_dir / "test" / "functional" / "test_runner.py").write_text(runner_body, encoding="utf-8")
        (cfg.build_dir / "test" / "config.ini").write_text("[environment]\n", encoding="utf-8")
        if stamp_repo is not None:
            stamp = compute_cpp_build_tree_stamp(stamp_repo)
            (cfg.build_dir / ".built_cpp_tree_sha").write_text(stamp + "\n", encoding="utf-8")

    def test_pure_python_fast_path_symlink_refresh_and_flake_stress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _root, upstream, base_sha, _head_sha, pr_sha, cfg, _gm, runner = self._make_setup(tmp)
            # Commit a new functional test in upstream
            func_dir = upstream / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            (func_dir / "mempool_limit.py").write_text("print('ok')\n", encoding="utf-8")
            (func_dir / "rpc_bind.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add functional tests"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            self._populate_warm_build(
                cfg,
                runner_body="BASE_SCRIPTS = ['mempool_limit.py', 'rpc_bind.py --ipv4']\nEXTENDED_SCRIPTS = []\n",
                stamp_repo=upstream,
            )
            # Note: mempool_limit.py is intentionally NOT symlinked in build_dir yet!

            seen_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                # Symlink refresh cmake
                if cmd_list[0] == "cmake" and "-B" in cmd_list and "--build" not in cmd_list:
                    (cfg.build_dir / "test" / "functional" / "mempool_limit.py").write_text("", encoding="utf-8")
                    return 0, "Configuring done\n", False, 0.1
                # flake_stress test_runner.py
                if "test_runner.py" in str(cmd_list[1]):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    csv_path = Path(res_arg.split("=", 1)[1])
                    csv_path.write_text(
                        "test,status,duration(seconds)\n"
                        "rpc_bind.py --ipv4,Passed,1.1\n"
                        "rpc_bind.py --ipv4,Passed,1.2\n"
                        "rpc_bind.py --ipv4,Passed,1.3\n"
                        "mempool_limit.py,Skipped,0.1\n"
                        "mempool_limit.py,Skipped,0.1\n"
                        "mempool_limit.py,Skipped,0.1\n"
                        "ALL,Passed,3.9\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 0.2
                return 0, "", False, 0.1

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res = runner.run_job(
                        job_id="job1",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=new_head,
                        suites=["ctest_all", "unit_stress", "functional_all", "flake_stress", "fuzz_smoke"],
                        changed_files=["test/functional/mempool_limit.py", "test/functional/rpc_bind.py"],
                    )

            self.assertTrue(res["all_passed"])
            self.assertTrue(res["build"]["skipped_no_cpp_changes"])
            self.assertFalse(res["build"]["ran"])
            self.assertFalse(res["suites"]["ctest_all"]["ran"])
            self.assertFalse(res["suites"]["functional_all"]["ran"])
            flake = res["suites"]["flake_stress"]
            self.assertTrue(flake["ran"])
            self.assertTrue(flake["ok"])
            by_name = {r["test"]: r for r in flake["results"]}
            self.assertEqual(by_name["rpc_bind.py"]["runs"], 3)
            self.assertFalse(by_name["rpc_bind.py"]["skipped_all"])
            self.assertTrue(by_name["mempool_limit.py"]["skipped_all"])
            # Symlink refresh was called
            self.assertTrue(any(c[0] == "cmake" and "-S" in c for c in seen_cmds))

    def test_full_suites_unit_qt_functional_fuzz_and_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _root, upstream, _base_sha, head_sha, pr_sha, cfg, _gm, runner = self._make_setup(
                tmp,
                functional_scope="full",
            )
            # Create a real patch against base_sha including validation, unit, qt unit, and fuzz files
            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() { return 3; }\n", encoding="utf-8")
            (upstream / "src" / "test").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "test" / "mempool_tests.cpp").write_text(
                "BOOST_FIXTURE_TEST_SUITE(mempool_tests, TestingSetup)\n",
                encoding="utf-8",
            )
            (upstream / "src" / "qt" / "test").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "qt" / "test" / "wallet_tests.cpp").write_text(
                "BOOST_AUTO_TEST_SUITE(qt_wallet)\n",
                encoding="utf-8",
            )
            (upstream / "src" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "test" / "fuzz" / "tx_pool.cpp").write_text(
                "FUZZ_TARGET(tx_pool)\n",
                encoding="utf-8",
            )
            run_git(["add", "-N", "src/test/mempool_tests.cpp", "src/qt/test/wallet_tests.cpp", "src/test/fuzz/tx_pool.cpp"], cwd=upstream)
            patch_text = run_git(["diff"], cwd=upstream).stdout
            run_git(["reset", "HEAD"], cwd=upstream)
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)
            for rel in ("src/test/mempool_tests.cpp", "src/qt/test/wallet_tests.cpp", "src/test/fuzz/tx_pool.cpp"):
                (upstream / rel).unlink()

            # Pre-seed one fuzz corpus to test seeded_corpus=True vs offline fallback
            seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "tx_pool"
            seed_dir.mkdir(parents=True, exist_ok=True)
            (seed_dir / "seed1").write_bytes(b"abc")

            seen_cmds: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append((cmd_list, dict(env) if env else None))
                exe = Path(cmd_list[0]).name
                if exe == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 14\n", False, 1.0
                if exe.startswith("test_bitcoin-qt"):
                    # Must have zero Boost flags
                    self.assertEqual(len(cmd_list), 1)
                    return 0, "PASS qt\n", False, 0.2
                if exe.startswith("test_bitcoin"):
                    self.assertIn("--catch_system_error=no", cmd_list)
                    return 0, "OK\n", False, 0.2
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    csv_path = Path(res_arg.split("=", 1)[1])
                    csv_path.write_text(
                        "test,status,duration(seconds)\n"
                        "feature_pruning.py,Passed,2.0\n"
                        "interface_usdt_coinselection.py,Skipped,0.1\n"
                        "ALL,Passed,2.1\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 0.5
                if exe.startswith("fuzz"):
                    if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                        return 0, "tx_pool\nprocess_message\n", False, 0.05
                    return 0, "Done 1234 runs in 1 second(s)\n", False, 0.3
                if cmd_list[:2] == ["cmake", "--build"]:
                    return 0, f"{cfg.worktree_dir}/src/validation.cpp:1:5: warning: test warning\n", False, 0.4
                return 0, "", False, 0.1

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res = runner.run_job(
                        job_id="job2",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=head_sha,
                        suites=list(DYNAMIC_SUITES),
                        candidate_tests={"fuzz": ["process_message"]},
                        patch_text=patch_text,
                    )

            self.assertTrue(res["patch_applied"])
            self.assertTrue(res["all_passed"])
            self.assertEqual(res["status"], "completed")
            self.assertEqual(len(res["build"]["diff_warnings"]), 1)
            self.assertEqual(res["suites"]["ctest_all"]["total"], 14)
            self.assertEqual(res["suites"]["functional_all"]["passed"], 1)
            self.assertEqual(res["suites"]["functional_all"]["skipped_tests"], ["interface_usdt_coinselection.py"])
            unit_names = {r["suite"] for r in res["suites"]["unit_stress"]["results"]}
            self.assertEqual(unit_names, {"mempool_tests", "test_bitcoin-qt"})
            fuzz_by_t = {r["target"]: r for r in res["suites"]["fuzz_smoke"]["results"]}
            self.assertTrue(fuzz_by_t["tx_pool"]["seeded_corpus"])
            self.assertEqual(fuzz_by_t["tx_pool"]["runs"], 1234)
            self.assertFalse(fuzz_by_t["process_message"]["seeded_corpus"])

    def test_zero_tests_failure_and_timeout_forces_all_passed_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _root, upstream, base_sha, head_sha, pr_sha, _cfg, _gm, runner = self._make_setup(
                tmp,
                functional_scope="full",
            )

            def fake_subproc_zero(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                exe = Path(cmd_list[0]).name
                if exe == "ctest":
                    return 8, "No tests were found!!!\n", False, 0.1
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text("test,status,duration(seconds)\nALL,Passed,0.0\n", encoding="utf-8")
                    return 0, "", False, 0.1
                return 0, "", False, 0.1

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc_zero):
                    res = runner.run_job(
                        job_id="job_zero",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        suites=["ctest_all", "functional_all"],
                        changed_files=["src/validation.cpp"],
                    )
            self.assertFalse(res["all_passed"])
            self.assertFalse(res["suites"]["ctest_all"]["ok"])
            self.assertFalse(res["suites"]["functional_all"]["ok"])

            def fake_subproc_timeout(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                if Path(cmd[0]).name == "ctest":
                    return -1, "hang\n", True, 10.0
                return 0, "", False, 0.1

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc_timeout):
                    res_to = runner.run_job(
                        job_id="job_to",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        suites=["ctest_all"],
                        changed_files=["src/validation.cpp"],
                    )
            self.assertEqual(res_to["status"], "timed_out")
            self.assertFalse(res_to["all_passed"])
            self.assertTrue(res_to["suites"]["ctest_all"]["timed_out"])

    def test_multiline_comment_detection_and_pure_comment_only_fast_path(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            _is_iwyu_or_comment_only_diff,
            _is_pure_comment_only_cpp_pr,
            _is_pure_iwyu_cpp_pr,
        )

        with tempfile.TemporaryDirectory() as tmp:
            import dataclasses

            root, upstream, _base_sha, _head_sha, pr_sha, cfg, gm, _runner = self._make_setup(
                tmp,
                functional_scope="full",
            )
            cfg = dataclasses.replace(cfg, tsan_enabled=True, compile_matrix_enabled=True)
            runner = DynamicRunner(cfg, gm)

            # Seed realistic C++ header with Doxygen /** ... */, digit separators, and literals
            cs_path = upstream / "src" / "wallet" / "coinselection.h"
            cs_path.parent.mkdir(parents=True, exist_ok=True)
            base_header = (
                "#include <vector>\n"
                "#define FOO(x) (x)\n"
                "/** Minimum change amount.\n"
                " * \\param target target value\n"
                " */\n"
                "static constexpr int64_t MIN_CHANGE = 100'000'000;\n"
                "const char* A = \"/* not a comment */\";\n"
                "const char* B = R\"delim(/* raw comment */)delim\";\n"
                "const char C = '/';\n"
            )
            cs_path.write_text(base_header, encoding="utf-8")
            run_git(["add", "src/wallet/coinselection.h"], cwd=upstream)
            run_git(["commit", "-m", "base coinselection.h"], cwd=upstream)
            sha_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            # 1. Pure multi-line /** ... */ Doxygen comment edit
            comment_header = base_header.replace(
                "/** Minimum change amount.\n"
                " * \\param target target value\n"
                " */\n",
                "/** Minimum change amount for coin selection.\n"
                " * Clarifies rounding edge cases.\n"
                " * \\param target target value in satoshis\n"
                " * \\return minimum change threshold\n"
                " */\n",
            )
            cs_path.write_text(comment_header, encoding="utf-8")
            run_git(["add", "src/wallet/coinselection.h"], cwd=upstream)
            run_git(["commit", "-m", "doc: clarify coinselection comment"], cwd=upstream)
            sha_comment = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            self.assertTrue(
                _is_iwyu_or_comment_only_diff(upstream, sha_base, sha_comment, ["src/wallet/coinselection.h"])
            )
            self.assertTrue(
                _is_pure_comment_only_cpp_pr(upstream, sha_base, sha_comment, ["src/wallet/coinselection.h"])
            )
            # Companion doc file is allowed; .py / CMakeLists.txt / .supp / .github are rejected
            self.assertTrue(
                _is_pure_comment_only_cpp_pr(
                    upstream, sha_base, sha_comment, ["src/wallet/coinselection.h", "doc/notes.md"]
                )
            )
            for bad_companion in (
                "test/functional/wallet_coinselection.py",
                "CMakeLists.txt",
                "test/sanitizer_suppressions/tsan.supp",
                ".github/workflows/ci.yml",
                "contrib/devtools/lint.sh",
            ):
                self.assertFalse(
                    _is_pure_comment_only_cpp_pr(
                        upstream, sha_base, sha_comment, ["src/wallet/coinselection.h", bad_companion]
                    ),
                    msg=f"Expected rejection for companion file {bad_companion}",
                )

            # 2. Mixed #include + multi-line comment -> IWYU fast path (NOT pure comment-only)
            iwyu_header = "#include <set>\n" + comment_header
            cs_path.write_text(iwyu_header, encoding="utf-8")
            run_git(["add", "src/wallet/coinselection.h"], cwd=upstream)
            run_git(["commit", "-m", "iwyu + comment"], cwd=upstream)
            sha_iwyu = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            self.assertFalse(
                _is_pure_comment_only_cpp_pr(upstream, sha_base, sha_iwyu, ["src/wallet/coinselection.h"])
            )
            self.assertTrue(
                _is_iwyu_or_comment_only_diff(upstream, sha_base, sha_iwyu, ["src/wallet/coinselection.h"])
            )
            self.assertTrue(
                _is_pure_iwyu_cpp_pr(upstream, sha_base, sha_iwyu, ["src/wallet/coinselection.h"])
            )

            # 3. Literal / macro / backslash-continuation edits MUST fail safe (False)
            unsafe_variants = [
                ("string_lit", base_header.replace("/* not a comment */", "/* changed literal */")),
                ("raw_string_lit", base_header.replace("/* raw comment */", "/* changed raw */")),
                ("char_lit", base_header.replace("const char C = '/';", "const char C = '*';")),
                ("macro_spacing", base_header.replace("#define FOO(x) (x)", "#define FOO (x) (x)")),
                ("bs_in_line_comment", "// spliced \\\n" + base_header),
                ("bs_in_block_comment", "/* spliced *\\\n/\n" + base_header),
                ("bs_before_block_open", "/\\\n* spliced */\n" + base_header),
                ("bs_outside_preproc", base_header + "int foo\\\nbar = 1;\n"),
                ("bs_macro_token_splice", base_header + "#define SPLICE foo\\\nbar\n"),
            ]
            for label, mutated in unsafe_variants:
                cs_path.write_text(mutated, encoding="utf-8")
                run_git(["add", "src/wallet/coinselection.h"], cwd=upstream)
                run_git(["commit", "-m", f"unsafe {label}"], cwd=upstream)
                sha_unsafe = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
                self.assertFalse(
                    _is_pure_comment_only_cpp_pr(upstream, sha_base, sha_unsafe, ["src/wallet/coinselection.h"]),
                    msg=f"pure comment fast path must reject {label}",
                )
                self.assertFalse(
                    _is_iwyu_or_comment_only_diff(upstream, sha_base, sha_unsafe, ["src/wallet/coinselection.h"]),
                    msg=f"iwyu/comment diff check must reject {label}",
                )

            # 3b. Adversarial preprocessor/raw-string/backslash-splice pairs MUST be rejected
            adv_path = upstream / "src" / "wallet" / "adv_lex.h"
            adv_pairs = [
                (
                    "multiline_comment_in_define_removed",
                    "#define FOO /* multi\nline */ bar\n",
                    "#define FOO\nbar\n",
                ),
                (
                    "multiline_comment_in_define_removed_with_include",
                    "#define FOO /* multi\nline */ bar\n",
                    "#include <set>\n#define FOO\nbar\n",
                ),
                (
                    "multiline_comment_splitting_define_expr",
                    "#define FOO 1 /*\ncomment */ + 2\n",
                    "#define FOO 1\n+ 2\n",
                ),
                (
                    "multiline_comment_before_define_midline",
                    "int x = 1; /* comment\n*/ #define FOO 1\n",
                    "int x = 1;\n#define FOO 1\n",
                ),
                (
                    "slash_slash_inside_multiline_raw_string",
                    'const char* s = R"(\n// original runtime string\n)";\n',
                    'const char* s = R"(\n// mutated runtime string\n)";\n',
                ),
                (
                    "include_inside_multiline_raw_string_with_multiline_comment",
                    '/* multi\nline */\nconst char* s = R"(\n#include <old>\n)";\n',
                    '/* multi\nline updated */\nconst char* s = R"(\n#include <evil>\n)";\n',
                ),
                (
                    "backslash_outside_preproc_with_comment",
                    "int foo\\\n/* comment */bar = 1;\n",
                    "int foo\\\nbar = 1;\n",
                ),
            ]
            for label, adv_base, adv_head in adv_pairs:
                adv_path.write_text(adv_base, encoding="utf-8")
                run_git(["add", "src/wallet/adv_lex.h"], cwd=upstream)
                run_git(["commit", "-m", f"adv base {label}"], cwd=upstream)
                sha_adv_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
                adv_path.write_text(adv_head, encoding="utf-8")
                run_git(["add", "src/wallet/adv_lex.h"], cwd=upstream)
                run_git(["commit", "-m", f"adv head {label}"], cwd=upstream)
                sha_adv_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
                self.assertFalse(
                    _is_pure_comment_only_cpp_pr(upstream, sha_adv_base, sha_adv_head, ["src/wallet/adv_lex.h"]),
                    msg=f"pure comment fast path must reject {label}",
                )
                self.assertFalse(
                    _is_iwyu_or_comment_only_diff(upstream, sha_adv_base, sha_adv_head, ["src/wallet/adv_lex.h"]),
                    msg=f"iwyu/comment diff check must reject {label}",
                )

            # Normal multi-line #define macro with unrelated multi-line comment edit STILL passes
            adv_path.write_text(
                "#define M(x) \\\n    do { \\\n        foo(x); \\\n    } while (0)\n/* old\n * doc\n */\nint y = 1;\n",
                encoding="utf-8",
            )
            run_git(["add", "src/wallet/adv_lex.h"], cwd=upstream)
            run_git(["commit", "-m", "macro base ok"], cwd=upstream)
            sha_macro_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            adv_path.write_text(
                "#define M(x) \\\n    do { \\\n        foo(x); \\\n    } while (0)\n/* new\n * doc\n */\nint y = 1;\n",
                encoding="utf-8",
            )
            run_git(["add", "src/wallet/adv_lex.h"], cwd=upstream)
            run_git(["commit", "-m", "macro comment ok"], cwd=upstream)
            sha_macro_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            self.assertTrue(
                _is_pure_comment_only_cpp_pr(upstream, sha_macro_base, sha_macro_head, ["src/wallet/adv_lex.h"])
            )
            self.assertTrue(
                _is_iwyu_or_comment_only_diff(upstream, sha_macro_base, sha_macro_head, ["src/wallet/adv_lex.h"])
            )

            # 4. DynamicRunner.run_job: pure comment-only runs ONLY build + clang_tidy; IWYU keeps tests
            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                exe = Path(cmd_list[0]).name
                if exe == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 5\n", False, 0.2
                if exe.startswith("test_bitcoin"):
                    return 0, "OK\n", False, 0.1
                if len(cmd_list) > 1 and "test_runner.py" in str(cmd_list[1]):
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text(
                        "test,status,duration(seconds)\nwallet_basic.py,Passed,0.2\nALL,Passed,0.2\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 0.2
                return 0, "", False, 0.1

            fake_tidy = (
                {"ran": True, "ok": True, "elapsed_s": 0.1, "warning_count": 0, "warnings": [], "error_tail": ""},
                False,
            )
            non_draft_suites = [s for s in DYNAMIC_SUITES if s != "draft_compile_check"]
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy", return_value=fake_tidy),
            ):
                res_comment = runner.run_job(
                    job_id="job_comment_only",
                    repo_url=upstream.as_uri(),
                    base_sha=sha_base,
                    head_sha=sha_comment,
                    suites=non_draft_suites,
                    changed_files=["src/wallet/coinselection.h"],
                    candidate_tests={"unit": ["coinselector_tests"], "fuzz": ["coinselection"]},
                )
                res_iwyu = runner.run_job(
                    job_id="job_iwyu_only",
                    repo_url=upstream.as_uri(),
                    base_sha=sha_base,
                    head_sha=sha_iwyu,
                    suites=non_draft_suites,
                    changed_files=["src/wallet/coinselection.h"],
                    candidate_tests={"unit": ["coinselector_tests"], "fuzz": ["coinselection"]},
                )

            # Pure comment-only C++ PR: build + clang_tidy ONLY
            self.assertTrue(res_comment["all_passed"])
            self.assertTrue(res_comment["comment_only_fast_path"])
            self.assertFalse(res_comment["iwyu_fast_path"])
            self.assertTrue(res_comment["build"]["ran"])
            self.assertTrue(res_comment["suites"]["clang_tidy"]["ran"])
            for skipped in (
                "nowallet_compile",
                "gcc_compile",
                "ctest_all",
                "bench_sanity",
                "unit_stress",
                "functional_all",
                "flake_stress",
                "fuzz_smoke",
                "valgrind_fuzz",
                "fuzz_coverage",
                "mutation_test",
                "tsan_verify",
            ):
                self.assertFalse(
                    res_comment["suites"][skipped]["ran"],
                    msg=f"Pure comment-only PR should skip {skipped}",
                )

            # Pure IWYU (+ multi-line comment) PR: keeps build + clang_tidy + ctest_all + unit_stress + functional_all
            self.assertTrue(res_iwyu["all_passed"])
            self.assertFalse(res_iwyu["comment_only_fast_path"])
            self.assertTrue(res_iwyu["iwyu_fast_path"])
            self.assertTrue(res_iwyu["build"]["ran"])
            for kept in ("clang_tidy", "ctest_all", "unit_stress", "functional_all"):
                self.assertTrue(
                    res_iwyu["suites"][kept]["ran"],
                    msg=f"Pure IWYU PR should keep {kept}",
                )
            for skipped in ("flake_stress", "fuzz_smoke", "valgrind_fuzz", "fuzz_coverage", "mutation_test", "tsan_verify"):
                self.assertFalse(
                    res_iwyu["suites"][skipped]["ran"],
                    msg=f"Pure IWYU PR should skip {skipped}",
                )

    def test_flake_stress_skips_interface_usdt_for_candidates_but_keeps_direct_edits(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _SLOW_CANDIDATE_FUNC_SUBSTRINGS

        self.assertIn("interface_usdt_", _SLOW_CANDIDATE_FUNC_SUBSTRINGS)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            build = root / "build"
            func_dir = wt / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            (func_dir / "interface_usdt_coinselection.py").write_text("print('usdt')\n", encoding="utf-8")
            (func_dir / "wallet_coinselection.py").write_text("print('wallet')\n", encoding="utf-8")
            (build / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (build / "test" / "functional" / "test_runner.py").write_text(
                "BASE_SCRIPTS = ['interface_usdt_coinselection.py', 'wallet_coinselection.py']\n"
                "EXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                flake_runs=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))
            seen_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                script_args = [a for a in cmd_list if a.endswith(".py") and "test_runner.py" not in a]
                rows = ["test,status,duration(seconds)"]
                for sc in script_args:
                    rows.append(f"{sc},Passed,0.1")
                rows.append("ALL,Passed,0.2")
                Path(res_arg.split("=", 1)[1]).write_text("\n".join(rows) + "\n", encoding="utf-8")
                return 0, "ALL Passed\n", False, 0.1

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                # 1. Candidate-selected flake_stress skips interface_usdt_coinselection.py
                cand_res, cand_to = runner._run_flake_stress(
                    wt,
                    changed_files=["src/wallet/coinselection.cpp"],
                    job_id="flake_cand",
                    deadline=time.monotonic() + 60.0,
                    candidate_functional_tests=["interface_usdt_coinselection.py", "wallet_coinselection.py"],
                )
                # 2. Directly edited interface_usdt_coinselection.py STILL runs
                direct_res, direct_to = runner._run_flake_stress(
                    wt,
                    changed_files=["test/functional/interface_usdt_coinselection.py"],
                    job_id="flake_direct",
                    deadline=time.monotonic() + 60.0,
                    candidate_functional_tests=[],
                )

            self.assertFalse(cand_to)
            self.assertTrue(cand_res["ran"])
            self.assertEqual([r["test"] for r in cand_res["results"]], ["wallet_coinselection.py"])
            self.assertFalse(direct_to)
            self.assertTrue(direct_res["ran"])
            self.assertEqual([r["test"] for r in direct_res["results"]], ["interface_usdt_coinselection.py"])


class TestDynamicJobManagerAndServer(unittest.TestCase):
    def test_two_stage_warmup_busy_guard_and_ring_buffer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                tsan_enabled=True,
                compile_matrix_enabled=True,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            stage2_gate = threading.Event()
            stage2_entered = threading.Event()

            class FakeRunner(DynamicRunner):
                def warm_stage_primary(self, repo_url: str, sha: str) -> None:
                    self.config.build_dir.mkdir(parents=True, exist_ok=True)

                def warm_stage_fuzz(self) -> None:
                    stage2_entered.set()
                    stage2_gate.wait(timeout=5.0)

                def warm_stage_fuzz_nosan(self) -> None:
                    return None

                def warm_stage_valgrind(self) -> None:
                    return None

                def warm_stage_cov(self) -> None:
                    return None

                def warm_stage_tsan(self) -> None:
                    return None

                def warm_stage_nowallet(self) -> None:
                    return None

                def warm_stage_gcc(self) -> None:
                    return None

                def run_job(self, **kwargs):
                    return {
                        "job_id": kwargs["job_id"],
                        "status": "completed",
                        "all_passed": True,
                        "failure_summary": "",
                        "repo_url": kwargs["repo_url"],
                        "base_sha": kwargs["base_sha"],
                        "head_sha": kwargs["head_sha"],
                        "suites_requested": list(kwargs["suites"]),
                        "patch_applied": False,
                        "elapsed_s": 0.01,
                        "error": "",
                        "build": {"ran": True, "ok": True, "skipped_no_cpp_changes": False, "sanitizers": cfg.sanitizers, "targets": ["all"], "elapsed_s": 0.01, "ccache_hit_rate": "", "diff_warnings": [], "error_tail": ""},
                        "fuzz_build": {"ran": False, "ok": True, "elapsed_s": 0.0, "error_tail": ""},
                        "suites": {},
                    }

            mgr = DynamicJobManager(cfg, gm, runner=FakeRunner(cfg, gm))
            try:
                with mock.patch.object(gm, "resolve_remote_head", return_value="a" * 40):
                    mgr.start_warmup(async_=True)
                    self.assertTrue(stage2_entered.wait(timeout=3.0))
                    # Stage 1 is done so state=="ready", yet Stage 2 is active so _busy_or_warming MUST block clear_cache/warmup!
                    st = mgr.status()
                    self.assertEqual(st["state"], "ready")
                    self.assertEqual(st["warmed_sha"], "a" * 40)
                    with self.assertRaises(DynamicConflictError):
                        mgr.clear_cache()
                    with self.assertRaises(DynamicConflictError):
                        mgr.start_warmup()
                    stage2_gate.set()

                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        with mgr._lock:
                            done = (mgr._fuzz_warmed_sha == "a" * 40) and (not mgr._busy_or_warming)
                        if done:
                            break
                        time.sleep(0.02)
                    self.assertEqual(mgr.status()["fuzz_warmed_sha"], "a" * 40)
                    self.assertFalse(mgr._busy_or_warming)

                cleared = mgr.clear_cache(clear_build=True, clear_fuzz_build=True, clear_ccache=True)
                self.assertEqual(cleared["status"], "cleared")
                self.assertEqual(mgr.status()["state"], "idle")

                # Ring buffer keeps at most JOB_RING_BUFFER_SIZE (32) jobs
                ids: list[str] = []
                for idx in range(JOB_RING_BUFFER_SIZE + 5):
                    q = mgr.submit_job(
                        {
                            "repo_url": "https://github.com/bitcoin/bitcoin.git",
                            "base_sha": "a" * 40,
                            "head_sha": "b" * 40,
                            "pr_number": idx + 1,
                            "has_prod_cpp_changes": False,
                            "suites": ["ctest_all"],
                            "changed_files": [],
                            "candidate_tests": {},
                            "patch_text": "",
                        }
                    )
                    ids.append(q["job_id"])
                # Wait for the FIFO worker to finish the last submitted job so completion
                # of ids[0] cannot race after ids[-1] is queued and re-insert ids[0] at the tail.
                rb_deadline = time.monotonic() + 10.0
                while time.monotonic() < rb_deadline:
                    last_job = mgr.get_job(ids[-1])
                    if last_job is not None and last_job.get("status") == "completed":
                        break
                    time.sleep(0.01)
                self.assertLessEqual(len(mgr._jobs), JOB_RING_BUFFER_SIZE)
                self.assertIsNone(mgr.get_job(ids[0]))
                self.assertIsNotNone(mgr.get_job(ids[-1]))
            finally:
                stage2_gate.set()
                mgr.shutdown()

    def test_http_endpoints_and_disabled_503(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            secret = "test-worker-secret-token"
            auth_hdr = {"Authorization": f"Bearer {secret}"}

            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=secret,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                dynamic_enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                tsan_enabled=True,
                compile_matrix_enabled=True,
            )
            rag = RagEngine(
                cfg.rag_index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            gm = GitCloneManager(cfg.clone_dir)

            class InstantRunner(DynamicRunner):
                def run_job(self, **kwargs):
                    return {
                        "job_id": kwargs["job_id"],
                        "status": "completed",
                        "all_passed": True,
                        "failure_summary": "",
                        "repo_url": kwargs["repo_url"],
                        "base_sha": kwargs["base_sha"],
                        "head_sha": kwargs["head_sha"],
                        "suites_requested": list(kwargs["suites"]),
                        "patch_applied": False,
                        "elapsed_s": 0.1,
                        "error": "",
                        "build": {"ran": True, "ok": True, "skipped_no_cpp_changes": False, "sanitizers": cfg.to_dynamic_config().sanitizers, "targets": ["all"], "elapsed_s": 0.1, "ccache_hit_rate": "95.0%", "diff_warnings": [], "error_tail": ""},
                        "fuzz_build": {"ran": False, "ok": True, "elapsed_s": 0.0, "error_tail": ""},
                        "suites": {},
                    }

            dm = DynamicJobManager(cfg.to_dynamic_config(), gm, runner=InstantRunner(cfg.to_dynamic_config(), gm))
            server = build_server(cfg, git_manager=gm, rag_engine=rag, dynamic_manager=dm, start_rag=False)
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(target=serve_until_stopped, args=(server,), kwargs={"stop_event": stop, "install_signals": False}, daemon=True)
            t.start()
            try:
                code, health = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                self.assertEqual(code, 200)
                self.assertEqual(health["version"], "0.3.0")
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health["dynamic"]["enabled"])
                self.assertIn("idle_fuzzer", health["dynamic"])
                for sha_key in ("fuzz_nosan_warmed_sha", "tsan_warmed_sha", "nowallet_warmed_sha", "gcc_warmed_sha"):
                    self.assertIn(sha_key, health["dynamic"])
                for s in DYNAMIC_SUITES:
                    self.assertIn(s, health["suites_available"])

                # Auth enforced
                code, _ = _http_call(port, "POST", "/v1/dynamic/warmup")
                self.assertEqual(code, 401)

                # Bad patch_text with mismatched SHAs -> 400
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/jobs",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "base_sha": "a" * 40,
                            "head_sha": "b" * 40,
                            "suites": ["draft_compile_check"],
                            "patch_text": "diff --git a/x b/x\n",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 400)

                # Oversized patch_text > 1MB -> 413
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/jobs",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "base_sha": "a" * 40,
                            "head_sha": "a" * 40,
                            "suites": ["draft_compile_check"],
                            "patch_text": "x" * (MAX_PATCH_BYTES + 10),
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 413)

                # Oversized body > 2MB -> 413 (repeated to verify zero TCP RST race on Windows/loopback)
                oversized_body = b'{"pad":"' + (b"x" * (MAX_DYNAMIC_REQUEST_BYTES + 10)) + b'"}'
                for _ in range(5):
                    code, err_body = _http_call(
                        port,
                        "POST",
                        "/v1/dynamic/jobs",
                        headers=auth_hdr,
                        body=oversized_body,
                    )
                    self.assertEqual(code, 413)
                    self.assertIn("exceeds", err_body["error"])

                # Valid job -> 202 and poll -> 200
                code, queued = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/jobs",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "base_sha": "a" * 40,
                            "head_sha": "b" * 40,
                            "suites": ["ctest_all"],
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 202)
                self.assertEqual(queued["status"], "queued")
                job_id = queued["job_id"]

                deadline = time.monotonic() + 3.0
                job_data = {}
                while time.monotonic() < deadline:
                    code, job_data = _http_call(port, "GET", f"/v1/dynamic/jobs/{job_id}", headers=auth_hdr)
                    self.assertEqual(code, 200)
                    if job_data["status"] == "completed":
                        break
                    time.sleep(0.02)
                self.assertEqual(job_data["status"], "completed")
                self.assertTrue(job_data["all_passed"])

                # Unknown job -> 404
                code, _ = _http_call(port, "GET", "/v1/dynamic/jobs/nonexistent", headers=auth_hdr)
                self.assertEqual(code, 404)

                # Clear cache -> 200
                code, cleared = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/clear-cache",
                    headers=auth_hdr,
                    body=json.dumps({"clear_fuzz_corpora": False}).encode("utf-8"),
                )
                self.assertEqual(code, 200)
                self.assertEqual(cleared["status"], "cleared")
            finally:
                stop.set()
                t.join(timeout=5.0)

            # Disabled worker -> 503 on dynamic endpoints & suites_available == ["static", "rag"]
            cfg_off = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=secret,
                clone_dir=root / "clone_off",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                dynamic_enabled=False,
            )
            srv_off = build_server(cfg_off, rag_engine=rag, start_rag=False)
            port_off = srv_off.server_address[1]
            stop_off = threading.Event()
            t_off = threading.Thread(target=serve_until_stopped, args=(srv_off,), kwargs={"stop_event": stop_off, "install_signals": False}, daemon=True)
            t_off.start()
            try:
                code, health_off = _http_call(port_off, "GET", "/v1/health", headers=auth_hdr)
                self.assertEqual(code, 200)
                self.assertEqual(health_off["suites_available"], ["static", "rag"])
                self.assertEqual(health_off["dynamic"]["state"], "disabled")

                for ep in ("/v1/dynamic/jobs", "/v1/dynamic/warmup", "/v1/dynamic/clear-cache", "/v1/dynamic/fuzz/idle", "/v1/dynamic/eval-harness"):
                    code, _ = _http_call(port_off, "POST", ep, headers=auth_hdr, body=b"{}")
                    self.assertEqual(code, 503)
                code, _ = _http_call(port_off, "GET", "/v1/dynamic/fuzz/crashes", headers=auth_hdr)
                self.assertEqual(code, 503)
            finally:
                stop_off.set()
                t_off.join(timeout=5.0)

    def test_advisory_vs_hard_gating_and_draft_compile_matrix_fail_fast(self) -> None:
        # Advisory suites never fail _compute_all_passed
        for adv in ADVISORY_DYNAMIC_SUITES:
            self.assertTrue(
                _compute_all_passed(
                    status="completed",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={adv: {"ran": True, "ok": False, "timed_out": True}},
                )
            )
        # Hard-gating Phase 3 suites MUST fail _compute_all_passed
        for hard in ("tsan_verify", "nowallet_compile", "gcc_compile", "valgrind_fuzz"):
            self.assertFalse(
                _compute_all_passed(
                    status="completed",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={hard: {"ran": True, "ok": False, "timed_out": False}},
                )
            )

        # Draft PR fail-fast on nowallet_compile skips slow suites
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() { return 55; }\n", encoding="utf-8")
            patch_text = run_git(["diff"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                compile_matrix_enabled=True,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            seen_cmds: list[list[str]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["cmake", "--build"] and str(cfg.nowallet_build_dir) in cmd_list:
                    return 1, "src/validation.cpp:1:1: error: wallet symbol used without ENABLE_WALLET\n", False, 0.2
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res = runner.run_job(
                        job_id="draft_nw",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=head_sha,
                        suites=["draft_compile_check", "ctest_all", "nowallet_compile", "gcc_compile", "tsan_verify"],
                        patch_text=patch_text,
                    )
            self.assertFalse(res["all_passed"])
            self.assertFalse(res["build"]["ok"])
            self.assertIn("[nowallet_compile]", res["build"]["error_tail"])
            self.assertIn("ENABLE_WALLET", res["build"]["error_tail"])
            self.assertFalse(res["suites"]["ctest_all"]["ran"])
            self.assertFalse(res["suites"]["tsan_verify"]["ran"])

            # Regression: Draft PR compile error containing literal word "timeout" MUST return status="failed" (not "timed_out")
            def fake_subproc_ident_timeout(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and str(cfg.build_dir) in cmd_list:
                    return 1, "src/validation.cpp:1:29: error: use of undeclared identifier 'timeout'\n", False, 0.2
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc_ident_timeout):
                    res_id_to = runner.run_job(
                        job_id="draft_ident_timeout",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=head_sha,
                        suites=["draft_compile_check", "ctest_all"],
                        patch_text=patch_text,
                    )
            self.assertEqual(res_id_to["status"], "failed")
            self.assertFalse(res_id_to["all_passed"])
            self.assertFalse(res_id_to["build"]["ok"])
            self.assertIn("undeclared identifier 'timeout'", res_id_to["build"]["error_tail"])

    def test_two_tier_priority_queue_seven_stage_warmup_and_phase3_endpoints(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            secret = "phase3-secret-token"
            auth_hdr = {"Authorization": f"Bearer {secret}"}

            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=secret,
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
                tsan_enabled=True,
                compile_matrix_enabled=True,
            )
            rag = RagEngine(cfg.rag_index_dir, bugs_jsonl_path=bugs_path, embedder_name="hashing", use_hashing_embedder=True, mutant_rag_mod=fake_mod)
            rag.start(async_=False)
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            dyn_cfg = cfg.to_dynamic_config()

            order_log: list[str] = []
            gate = threading.Event()

            class PriorityRunner(DynamicRunner):
                def warm_stage_primary(self, repo_url: str, sha: str) -> None:
                    self.config.build_dir.mkdir(parents=True, exist_ok=True)

                def warm_stage_fuzz(self) -> None:
                    pass

                def warm_stage_fuzz_nosan(self) -> None:
                    pass

                def warm_stage_cov(self) -> None:
                    pass

                def warm_stage_valgrind(self) -> None:
                    raise RuntimeError("valgrind optional fail")

                def warm_stage_tsan(self) -> None:
                    pass

                def warm_stage_nowallet(self) -> None:
                    pass

                def warm_stage_gcc(self) -> None:
                    pass

                def run_job(self, **kwargs):
                    if kwargs["job_id"] == "blocker" or len(order_log) == 0:
                        gate.wait(timeout=3.0)
                    order_log.append(f"{kwargs.get('priority')}:{kwargs['job_id']}")
                    return {
                        "job_id": kwargs["job_id"],
                        "job_type": "pr_audit",
                        "priority": kwargs.get("priority", "high"),
                        "status": "completed",
                        "all_passed": True,
                        "failure_summary": "",
                        "repo_url": kwargs["repo_url"],
                        "base_sha": kwargs["base_sha"],
                        "head_sha": kwargs["head_sha"],
                        "suites_requested": list(kwargs["suites"]),
                        "patch_applied": False,
                        "elapsed_s": 0.01,
                        "error": "",
                        "build": {"ran": True, "ok": True, "skipped_no_cpp_changes": False, "sanitizers": dyn_cfg.sanitizers, "targets": ["all"], "elapsed_s": 0.01, "ccache_hit_rate": "", "diff_warnings": [], "error_tail": ""},
                        "fuzz_build": {"ran": False, "ok": True, "elapsed_s": 0.0, "error_tail": ""},
                        "suites": {},
                    }

            dm = DynamicJobManager(dyn_cfg, gm, runner=PriorityRunner(dyn_cfg, gm))
            # 7-stage warm-up with failure isolation (valgrind failure leaves state == "ready")
            with mock.patch.object(gm, "resolve_remote_head", return_value=head_sha):
                dm.start_warmup(async_=False)
            st = dm.status()
            self.assertEqual(st["state"], "ready")
            self.assertEqual(st["warmed_sha"], head_sha)
            self.assertEqual(st["fuzz_nosan_warmed_sha"], head_sha)
            self.assertEqual(st["cov_warmed_sha"], head_sha)
            self.assertEqual(st["tsan_warmed_sha"], head_sha)
            self.assertEqual(st["nowallet_warmed_sha"], head_sha)
            self.assertEqual(st["gcc_warmed_sha"], head_sha)
            self.assertIn("Valgrind warm-up failed", st["last_error"])

            # Write a private crash file to test GET /v1/dynamic/fuzz/crashes
            dyn_cfg.fuzz_crashes_dir.mkdir(parents=True, exist_ok=True)
            (dyn_cfg.fuzz_crashes_dir / "c1.json").write_text(
                json.dumps({"crash_id": "c1", "target": "tx_pool", "found_at": "2026-12-10T00:00:00Z"}),
                encoding="utf-8",
            )

            server = build_server(cfg, git_manager=gm, rag_engine=rag, dynamic_manager=dm, start_rag=False)
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(target=serve_until_stopped, args=(server,), kwargs={"stop_event": stop, "install_signals": False}, daemon=True)
            t.start()
            try:
                # 1. GET /v1/dynamic/fuzz/crashes
                code, crash_resp = _http_call(port, "GET", "/v1/dynamic/fuzz/crashes", headers=auth_hdr)
                self.assertEqual(code, 200)
                self.assertEqual(crash_resp["count"], 1)

                # 2. POST /v1/dynamic/fuzz/idle
                code, idle_resp = _http_call(port, "POST", "/v1/dynamic/fuzz/idle", headers=auth_hdr, body=json.dumps({"action": "stop"}).encode("utf-8"))
                self.assertEqual(code, 200)
                self.assertEqual(idle_resp["state"], "idle")

                code, _bad_idle = _http_call(port, "POST", "/v1/dynamic/fuzz/idle", headers=auth_hdr, body=json.dumps({"action": "bogus"}).encode("utf-8"))
                self.assertEqual(code, 400)

                # 3. Priority queue ordering: submit 1st (blocks on gate), then low, then high -> high runs before low
                _http_call(port, "POST", "/v1/dynamic/jobs", headers=auth_hdr, body=json.dumps({"base_sha": base_sha, "head_sha": head_sha, "suites": ["ctest_all"], "priority": "high"}).encode("utf-8"))
                time.sleep(0.05)
                code, low_q = _http_call(port, "POST", "/v1/dynamic/jobs", headers=auth_hdr, body=json.dumps({"base_sha": base_sha, "head_sha": head_sha, "suites": ["ctest_all"], "priority": "low"}).encode("utf-8"))
                self.assertEqual(low_q["priority"], "low")
                code, high_q = _http_call(port, "POST", "/v1/dynamic/jobs", headers=auth_hdr, body=json.dumps({"base_sha": base_sha, "head_sha": head_sha, "suites": ["ctest_all"], "priority": "high"}).encode("utf-8"))
                self.assertEqual(high_q["priority"], "high")
                gate.set()
                deadline = time.monotonic() + 3.0
                while len(order_log) < 3 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(len(order_log), 3)
                self.assertTrue(order_log[1].startswith("high:"))
                self.assertTrue(order_log[2].startswith("low:"))

                # 4. POST /v1/dynamic/eval-harness validation & execution
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/eval-harness",
                    headers=auth_hdr,
                    body=json.dumps({"head_sha": head_sha, "mode": "fuzz_inputs", "target": "../evil", "payload_b64": base64.b64encode(b"x").decode()}).encode("utf-8"),
                )
                self.assertEqual(code, 400)

                with _sandbox_safe_file_transport(upstream, pr_sha):
                    script_b64 = base64.b64encode(b"print('ok')\n").decode("ascii")
                    code, eval_q = _http_call(
                        port,
                        "POST",
                        "/v1/dynamic/eval-harness",
                        headers=auth_hdr,
                        body=json.dumps({"repo_url": upstream.as_uri(), "head_sha": head_sha, "mode": "functional_script", "target": "mempool_limit", "timeout_s": 30, "payload_b64": script_b64}).encode("utf-8"),
                    )
                    self.assertEqual(code, 202)
                    self.assertEqual(eval_q["job_type"], "eval_harness")
                    ev_id = eval_q["job_id"]
                    ev_data = {}
                    dl = time.monotonic() + 5.0
                    while time.monotonic() < dl:
                        c2, ev_data = _http_call(port, "GET", f"/v1/dynamic/jobs/{ev_id}", headers=auth_hdr)
                        if c2 == 200 and ev_data.get("status") == "completed":
                            break
                        time.sleep(0.02)
                    self.assertEqual(ev_data["status"], "completed")
                    self.assertTrue(ev_data["all_passed"])

                # 5. Clear cache while idle fuzzer active/resumed does NOT 409
                _http_call(port, "POST", "/v1/dynamic/fuzz/idle", headers=auth_hdr, body=json.dumps({"action": "start"}).encode("utf-8"))
                code, clr = _http_call(port, "POST", "/v1/dynamic/clear-cache", headers=auth_hdr, body=json.dumps({"clear_tsan_build": True, "clear_mutation": True}).encode("utf-8"))
                self.assertEqual(code, 200)
                self.assertTrue(clr["cleared_tsan_build"])
                self.assertTrue(clr["cleared_mutation"])
                self.assertEqual(dm.status()["tsan_warmed_sha"], "")
            finally:
                gate.set()
                stop.set()
                t.join(timeout=5.0)

    def test_parse_args_dynamic_flags(self) -> None:
        cfg = parse_args(
            [
                "--no-dynamic-enabled",
                "--build-jobs", "4",
                "--link-jobs", "1",
                "--ccache-max-gb", "25",
                "--functional-jobs", "3",
                "--flake-runs", "5",
                "--unit-runs", "3",
                "--no-fuzz-enabled",
                "--fuzz-seconds", "15",
                "--fuzz-deep-seconds", "90",
                "--dynamic-timeout-s", "900",
                "--no-mutation-enabled",
                "--no-tsan-enabled",
                "--no-clang-tidy-enabled",
                "--no-compile-matrix-enabled",
                "--no-valgrind-fuzz-enabled",
                "--no-fuzz-coverage-enabled",
                "--no-idle-fuzz-enabled",
            ]
        )
        self.assertFalse(cfg.dynamic_enabled)
        self.assertEqual(cfg.build_jobs, 4)
        self.assertEqual(cfg.link_jobs, 1)
        self.assertEqual(cfg.ccache_max_gb, 25)
        self.assertEqual(cfg.functional_jobs, 3)
        self.assertEqual(cfg.flake_runs, 5)
        self.assertEqual(cfg.unit_runs, 3)
        self.assertFalse(cfg.fuzz_enabled)
        self.assertEqual(cfg.fuzz_seconds, 15)
        self.assertEqual(cfg.fuzz_deep_seconds, 90)
        self.assertEqual(cfg.dynamic_timeout_s, 900.0)
        self.assertFalse(cfg.mutation_enabled)
        self.assertFalse(cfg.tsan_enabled)
        self.assertFalse(cfg.clang_tidy_enabled)
        self.assertFalse(cfg.compile_matrix_enabled)
        self.assertFalse(cfg.valgrind_fuzz_enabled)
        self.assertFalse(cfg.fuzz_coverage_enabled)
        self.assertFalse(cfg.idle_fuzz_enabled)

    def test_functional_timeout_parses_stdout_progress_and_does_not_skip_downstream_suites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                overall_timeout_s=4800.0,
                functional_timeout_s=2700.0,
                functional_scope="full",
                tsan_enabled=True,
                compile_matrix_enabled=False,
                clang_tidy_enabled=False,
                mutation_enabled=False,
                fuzz_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
            )
            runner = DynamicRunner(cfg, gm)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin" / "bitcoind").write_text("", encoding="utf-8")
            (cfg.build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "test" / "functional" / "test_runner.py").write_text(
                "BASE_SCRIPTS = ['wallet_send.py']\nEXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            (cfg.build_dir / "test" / "functional" / "wallet_send.py").write_text("", encoding="utf-8")
            (cfg.build_dir / "test" / "config.ini").write_text("[environment]\n", encoding="utf-8")

            # Verify WorkerConfig.to_dynamic_config() scales functional_timeout_s cleanly
            wcfg_default = WorkerConfig(dynamic_timeout_s=3600.0)
            self.assertEqual(wcfg_default.to_dynamic_config().functional_timeout_s, 2700.0)
            wcfg_large = WorkerConfig(dynamic_timeout_s=5000.0)
            self.assertEqual(wcfg_large.to_dynamic_config().functional_timeout_s, 3000.0)

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if any("test_runner.py" in str(x) for x in cmd_list):
                    if "--extended" in cmd_list:
                        # Timed out before results.csv was written; stdout contains progress lines.
                        stdout = (
                            "1/507 - wallet_balance.py passed, 8 s\n"
                            "2/507 - interface_usdt_coinselection.py skipped\n"
                            "3/507 - wallet_send.py passed, 11 s\n"
                        )
                        return -1, stdout, True, 2700.0
                    # flake_stress run succeeds and writes results.csv
                    res_arg = next(a for a in cmd_list if str(a).startswith("--resultsfile="))
                    Path(str(res_arg).split("=", 1)[1]).write_text(
                        "test,status,duration(seconds)\nwallet_send.py,Passed,1.0\nALL,Passed,1.0\n",
                        encoding="utf-8",
                    )
                    return 0, "wallet_send.py passed\n", False, 1.0
                if cmd_list and Path(cmd_list[0]).name == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 10\n", False, 1.0
                return 0, "", False, 0.05

            tsan_called = {"ran": False}

            def fake_tsan(wt, changed, cands, dcfg, *, job_id, deadline, **_kw):
                tsan_called["ran"] = True
                return (
                    {
                        "ran": True,
                        "ok": True,
                        "ctest_passed": 5,
                        "ctest_total": 5,
                        "ctest_failed": 0,
                        "functional_passed": 1,
                        "functional_total": 1,
                        "functional_failed": 0,
                        "failed_tests": [],
                        "elapsed_s": 2.0,
                        "timed_out": False,
                        "failure_tail": "",
                    },
                    False,
                )

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_tsan_verify", side_effect=fake_tsan),
                ):
                    res = runner.run_job(
                        job_id="func_to_no_cascade",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        suites=["ctest_all", "functional_all", "flake_stress", "tsan_verify"],
                        changed_files=["src/validation.cpp", "test/functional/wallet_send.py"],
                        has_prod_cpp_changes=True,
                    )

            # Overall job MUST still be timed_out / not all_passed (anti-faulty-PR gate preserved)
            self.assertEqual(res["status"], "timed_out")
            self.assertFalse(res["all_passed"])
            # functional_all parsed stdout fallback progress accurately
            func_res = res["suites"]["functional_all"]
            self.assertTrue(func_res["timed_out"])
            self.assertEqual(func_res["passed"], 2)
            self.assertEqual(func_res["skipped"], 1)
            self.assertEqual(func_res["total"], 507)
            self.assertEqual(func_res["skipped_tests"], ["interface_usdt_coinselection.py"])
            # Downstream independent suites STILL ran because overall deadline remained
            self.assertTrue(tsan_called["ran"])
            self.assertTrue(res["suites"]["tsan_verify"]["ran"])
            self.assertTrue(res["suites"]["tsan_verify"]["ok"])

    def test_pure_python_fast_path_rebuilds_when_cpp_tree_stamp_is_stale_or_missing(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import compute_cpp_build_tree_stamp

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, _head_sha, pr_sha = _create_local_repo(root)
            # Commit a newer C++ change followed by a pure-Python functional test change
            (upstream / "src" / "validation.cpp").write_text("// newer ipc fix\nint val() { return 2; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "newer cpp commit"], cwd=upstream)
            cpp_new_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            new_cpp_stamp = compute_cpp_build_tree_stamp(upstream)

            func_dir = upstream / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            (func_dir / "wallet_birthtime.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "pure python test rename"], cwd=upstream)
            py_head_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                flake_runs=2,
                tsan_enabled=False,
                compile_matrix_enabled=False,
                clang_tidy_enabled=False,
                mutation_enabled=False,
                fuzz_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
            )
            runner = DynamicRunner(cfg, gm)

            # Warm binaries exist, but their stamp is from an OLDER PR's C++ tree (e.g. PR #67 -> PR #68)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin" / "bitcoind").write_text("", encoding="utf-8")
            (cfg.build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "test" / "functional" / "test_runner.py").write_text(
                "BASE_SCRIPTS = ['wallet_birthtime.py']\nEXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            (cfg.build_dir / "test" / "functional" / "wallet_birthtime.py").write_text("", encoding="utf-8")
            (cfg.build_dir / "test" / "config.ini").write_text("[environment]\n", encoding="utf-8")
            (cfg.build_dir / ".built_cpp_tree_sha").write_text("stale_older_pr_cpp_stamp\n", encoding="utf-8")

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if any("test_runner.py" in str(x) for x in cmd_list):
                    res_arg = next(a for a in cmd_list if str(a).startswith("--resultsfile="))
                    Path(str(res_arg).split("=", 1)[1]).write_text(
                        "test,status,duration(seconds)\nwallet_birthtime.py,Passed,1.0\nALL,Passed,1.0\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 0.2
                return 0, "", False, 0.1

            # 1. Stale stamp forces incremental primary build and refreshes .built_cpp_tree_sha
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res_stale = runner.run_job(
                        job_id="py_stale_stamp",
                        repo_url=upstream.as_uri(),
                        base_sha=cpp_new_sha,
                        head_sha=py_head_sha,
                        suites=["flake_stress"],
                        changed_files=["test/functional/wallet_birthtime.py"],
                        has_prod_cpp_changes=False,
                    )
            self.assertEqual(res_stale["status"], "completed")
            self.assertTrue(res_stale["build"]["ran"])
            self.assertFalse(res_stale["build"]["skipped_no_cpp_changes"])
            self.assertEqual(
                (cfg.build_dir / ".built_cpp_tree_sha").read_text(encoding="utf-8").strip(),
                new_cpp_stamp,
            )

            # 2. Second pure-Python run with matching stamp now takes the fast-path build skip!
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res_fresh = runner.run_job(
                        job_id="py_fresh_stamp",
                        repo_url=upstream.as_uri(),
                        base_sha=cpp_new_sha,
                        head_sha=py_head_sha,
                        suites=["flake_stress"],
                        changed_files=["test/functional/wallet_birthtime.py"],
                        has_prod_cpp_changes=False,
                    )
            self.assertEqual(res_fresh["status"], "completed")
            self.assertFalse(res_fresh["build"]["ran"])
            self.assertTrue(res_fresh["build"]["skipped_no_cpp_changes"])

            # 3. Missing stamp file fails safe and triggers rebuild
            (cfg.build_dir / ".built_cpp_tree_sha").unlink()
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res_missing = runner.run_job(
                        job_id="py_missing_stamp",
                        repo_url=upstream.as_uri(),
                        base_sha=cpp_new_sha,
                        head_sha=py_head_sha,
                        suites=["flake_stress"],
                        changed_files=["test/functional/wallet_birthtime.py"],
                        has_prod_cpp_changes=False,
                    )
            self.assertEqual(res_missing["status"], "completed")
            self.assertTrue(res_missing["build"]["ran"])
            self.assertFalse(res_missing["build"]["skipped_no_cpp_changes"])

    def test_subprocess_on_line_streaming_timeout_dry_run_health_and_quiet_poll_logs(self) -> None:
        import urllib.request
        from bitcoin_audit_worker.server import WorkerRequestHandler, build_server

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. _run_subprocess with on_line streams lines in order and handles timeout cleanly
            streamed: list[str] = []
            rc, out, timed_out, _el = _run_subprocess(
                [sys.executable, "-u", "-c", "print('1/2 - a.py passed, 1 s'); print('2/2 - b.py passed, 2 s')"],
                cwd=root,
                timeout_s=10.0,
                on_line=streamed.append,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(timed_out)
            self.assertEqual(len(streamed), 2)
            self.assertIn("1/2 - a.py passed", out)

            streamed_to: list[str] = []
            rc_to, out_to, to_flag, _el_to = _run_subprocess(
                [sys.executable, "-u", "-c", "import time; print('1/10 - early.py passed, 1 s', flush=True); time.sleep(10)"],
                cwd=root,
                timeout_s=0.4,
                on_line=streamed_to.append,
            )
            self.assertTrue(to_flag)
            self.assertNotEqual(rc_to, 0)
            self.assertTrue(any("early.py" in ln for ln in streamed_to))
            self.assertIn("early.py", out_to)

            # 2. HTTP 200 poll endpoints match quiet regex; POST and 404/500 stay at INFO
            self.assertIsNotNone(WorkerRequestHandler._QUIET_POLL_RE.match('"GET /v1/health HTTP/1.1" 200 -'))
            self.assertIsNotNone(
                WorkerRequestHandler._QUIET_POLL_RE.match(
                    '"GET /v1/dynamic/jobs/d771b6016a1941cb911d3ae43fbe28da HTTP/1.1" 200 -'
                )
            )
            self.assertIsNone(WorkerRequestHandler._QUIET_POLL_RE.match('"POST /v1/dynamic/dry-run HTTP/1.1" 202 -'))
            self.assertIsNone(WorkerRequestHandler._QUIET_POLL_RE.match('"GET /v1/health HTTP/1.1" 500 -'))

            # 3. End-to-end POST /v1/dynamic/dry-run + /v1/health last_completed_job suite timings
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            secret = "dry-run-secret"
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=secret,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                default_repo_url=upstream.as_uri(),
                allow_local_repos=True,
                dynamic_enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                functional_scope="full",
                fuzz_enabled=False,
                tsan_enabled=False,
                clang_tidy_enabled=False,
                compile_matrix_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
                mutation_enabled=False,
                idle_fuzz_enabled=False,
            )

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False, on_line=None):
                cmd_list = list(cmd)
                if any("test_runner.py" in str(x) for x in cmd_list):
                    if on_line is not None:
                        on_line("1/1 - wallet_send.py passed, 1 s\n")
                    res_arg = next(a for a in cmd_list if str(a).startswith("--resultsfile="))
                    Path(str(res_arg).split("=", 1)[1]).write_text(
                        "test,status,duration(seconds)\nwallet_send.py,Passed,1.0\nALL,Passed,1.0\n",
                        encoding="utf-8",
                    )
                    return 0, "1/1 - wallet_send.py passed, 1 s\n", False, 1.0
                if cmd_list and Path(cmd_list[0]).name == "ctest":
                    if on_line is not None:
                        on_line("1/2 Test #1: wallet_tests .... Passed 0.5 sec\n")
                    return 0, "100% tests passed, 0 tests failed out of 2\n", False, 0.5
                return 0, "", False, 0.05

            fake_mod = _make_fake_mutant_rag()
            rag = RagEngine(
                cfg.rag_index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
            ):
                srv = build_server(cfg, rag_engine=rag, start_rag=False, start_dynamic_warmup=False)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
                    hdr = {"Authorization": f"Bearer {secret}", "Content-Type": "application/json"}
                    with mock.patch.object(srv.git_manager, "resolve_remote_head", return_value=head_sha):
                        req = urllib.request.Request(
                            f"{base_url}/v1/dynamic/dry-run",
                            data=json.dumps({"mode": "full", "repo_url": upstream.as_uri()}).encode("utf-8"),
                            headers=hdr,
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=15) as resp:
                            self.assertEqual(resp.status, 202)
                            dry_body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(dry_body["mode"], "full")
                    self.assertEqual(dry_body["head_sha"], head_sha)
                    self.assertIn("job_id", dry_body)

                    # Poll until done and verify /v1/health reports last_completed_job with suite timings
                    deadline_t = time.monotonic() + 15.0
                    health_body: dict[str, Any] = {}
                    while time.monotonic() < deadline_t:
                        hreq = urllib.request.Request(f"{base_url}/v1/health", headers=hdr, method="GET")
                        with urllib.request.urlopen(hreq, timeout=10) as hresp:
                            health_body = json.loads(hresp.read().decode("utf-8"))
                        last_done = health_body.get("dynamic", {}).get("last_completed_job")
                        if isinstance(last_done, dict) and last_done.get("job_id") == dry_body["job_id"]:
                            break
                        time.sleep(0.1)

                    last_done = health_body["dynamic"]["last_completed_job"]
                    self.assertIsNotNone(last_done)
                    self.assertTrue(last_done["dry_run"])
                    self.assertEqual(last_done["status"], "completed")
                    self.assertTrue(last_done["all_passed"])
                    self.assertIn("ctest_all", last_done["suite_timings"])
                    self.assertIn("functional_all", last_done["suite_timings"])
                    self.assertEqual(last_done["suite_timings"]["functional_all"]["passed"], 1)
                    ram_guard = health_body["dynamic"]["ram_guard"]
                    self.assertEqual(ram_guard["max_worker_ram_gb"], 28)
                    self.assertEqual(ram_guard["min_host_free_ram_gb"], 12)
                    self.assertEqual(ram_guard["tsan_ctest_jobs"], 2)
                    self.assertEqual(ram_guard["tsan_functional_jobs"], 1)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    srv.dynamic_manager.shutdown()

    def test_ram_guard_thresholds_oom_wrapper_and_watchdog_kill(self) -> None:
        from bitcoin_audit_worker import dynamic_runner as dr
        from bitcoin_audit_worker.server import parse_args

        # 60 GB Start9 host -> keeps exact 12 GB reserve and 28 GB child cap
        max_mb, min_free_mb = dr._effective_ram_limits_mb(28, 12, 61440.0)
        self.assertEqual(max_mb, 28 * 1024.0)
        self.assertEqual(min_free_mb, 12 * 1024.0)

        # Small 16 GB CI host -> adapts 12 GB reserve (>= 60% of total) down to 20%
        _, ci_free_mb = dr._effective_ram_limits_mb(28, 12, 16384.0)
        self.assertAlmostEqual(ci_free_mb, round(16384.0 * 0.20, 1))

        # Breach on child RSS > 28 GB
        with (
            mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 25000.0)),
            mock.patch.object(dr, "read_process_group_rss_mb", return_value=30000.0),
        ):
            breached, reason = dr.check_ram_guard(4242, max_ram_gb=28.0, min_host_free_ram_gb=12.0)
            self.assertTrue(breached)
            self.assertIn("[OOM-GUARD]", reason)
            self.assertIn("child_rss=30000MB", reason)

        # Breach on host MemAvailable < 12 GB
        with (
            mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 10000.0)),
            mock.patch.object(dr, "read_process_group_rss_mb", return_value=8000.0),
        ):
            breached, reason = dr.check_ram_guard(4242, max_ram_gb=28.0, min_host_free_ram_gb=12.0)
            self.assertTrue(breached)
            self.assertIn("host_avail=10000MB", reason)
            self.assertIn("reserve=12288MB", reason)

        # Pre-suite wait_for_host_memory fails cleanly when host memory stays below reserve
        with mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 4096.0)):
            ok_mem, mem_reason = dr.wait_for_host_memory(12.0, max_wait_s=0.05, suite_name="tsan_verify")
            self.assertFalse(ok_mem)
            self.assertIn("[OOM-GUARD]", mem_reason)
            self.assertIn("tsan_verify", mem_reason)

        # Live _run_subprocess watchdog terminates a sleeping child immediately when breach is detected
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05),
            mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 4096.0)),
            mock.patch.object(dr, "read_process_group_rss_mb", return_value=500.0),
        ):
            rc, out, timed_out, _ = dr._run_subprocess(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cwd=Path(tmp),
                timeout_s=15.0,
                low_priority=False,
                max_ram_gb=28.0,
                min_host_free_ram_gb=12.0,
                oom_score_adj=None,
            )
            self.assertEqual(rc, dr.OOM_GUARD_RETURN_CODE)
            self.assertFalse(timed_out)
            self.assertIn("[OOM-GUARD]", out)

        # POSIX priority wrapper uses nice -n 15 + ionice -c 3, and oom_score_adj wrapper sets 900
        with (
            mock.patch.object(dr.os, "name", "posix"),
            mock.patch.object(dr.shutil, "which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("nice", "ionice", "sh") else None),
            mock.patch.object(Path, "exists", return_value=True),
        ):
            self.assertEqual(
                dr._wrap_low_priority(["ctest", "-j2"]),
                ["nice", "-n", "15", "ionice", "-c", "3", "ctest", "-j2"],
            )
            oom_cmd = dr._wrap_oom_score_adj(["ctest", "-j2"], 900)
            self.assertEqual(oom_cmd[0], "/usr/bin/sh")
            self.assertIn("900 > /proc/self/oom_score_adj", oom_cmd[2])
            self.assertEqual(oom_cmd[-2:], ["ctest", "-j2"])

        # Server CLI/env parsing wires all new hardening flags into DynamicConfig
        cfg = parse_args(
            [
                "--tsan-ctest-jobs",
                "3",
                "--tsan-functional-jobs",
                "2",
                "--fuzz-jobs",
                "2",
                "--fuzz-rss-limit-mb",
                "4096",
                "--max-worker-ram-gb",
                "30",
                "--min-host-free-ram-gb",
                "14",
                "--startup-warmup-delay-s",
                "45",
            ]
        )
        dcfg = cfg.to_dynamic_config()
        self.assertEqual(dcfg.tsan_ctest_jobs, 3)
        self.assertEqual(dcfg.tsan_functional_jobs, 2)
        self.assertEqual(dcfg.fuzz_jobs, 2)
        self.assertEqual(dcfg.fuzz_rss_limit_mb, 4096)
        self.assertEqual(dcfg.max_worker_ram_gb, 30)
        self.assertEqual(dcfg.min_host_free_ram_gb, 14)
        self.assertEqual(dcfg.startup_warmup_delay_s, 45.0)

        # Unconditional feature_dbcrash.py exclusion under ASan (matching Bitcoin Core ASan CI),
        # with non-ASan GCC offload when DB/chainstate/coins files changed.
        self.assertTrue(dr.should_exclude_dbcrash_under_asan(["src/bench/tx.cpp"], "address,undefined"))
        self.assertTrue(dr.should_exclude_dbcrash_under_asan(["src/txdb.cpp"], "address,undefined"))
        self.assertTrue(dr.should_exclude_dbcrash_under_asan(["src/coins.cpp"], "address,undefined"))
        self.assertTrue(dr.should_exclude_dbcrash_under_asan([], "address,undefined"))
        self.assertFalse(dr.should_exclude_dbcrash_under_asan(["src/bench/tx.cpp"], "undefined"))

        self.assertFalse(dr.is_dbcrash_relevant(["src/bench/tx.cpp"]))
        self.assertFalse(dr.is_dbcrash_relevant(["src/wallet/spend.cpp"]))
        self.assertFalse(dr.is_dbcrash_relevant([]))
        self.assertTrue(dr.is_dbcrash_relevant(["src/txdb.cpp"]))
        self.assertTrue(dr.is_dbcrash_relevant(["src/coins.cpp"]))
        self.assertTrue(dr.is_dbcrash_relevant(["src/validation.cpp"]))
        self.assertTrue(dr.is_dbcrash_relevant(["src/leveldb/db/db_impl.cc"]))
        self.assertTrue(dr.is_dbcrash_relevant(["test/functional/feature_dbcrash.py"]))

        self.assertTrue(dr.should_run_gcc_dbcrash(["src/coins.cpp"], "address,undefined", gcc_build_ready=True))
        self.assertFalse(dr.should_run_gcc_dbcrash(["src/coins.cpp"], "address,undefined", gcc_build_ready=False))
        self.assertFalse(dr.should_run_gcc_dbcrash(["src/wallet/spend.cpp"], "address,undefined", gcc_build_ready=True))
        self.assertFalse(dr.should_run_gcc_dbcrash(["src/coins.cpp"], "undefined", gcc_build_ready=True))

    def test_patch_text_without_draft_compile_runs_full_phase3_and_fails_fast_on_build_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                ccache_dir=root / "ccache",
                fuzz_enabled=False,
                tsan_enabled=True,
                compile_matrix_enabled=True,
                clang_tidy_enabled=False,
                mutation_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
            )
            runner = DynamicRunner(cfg, gm)
            (upstream / "src" / "bench.cpp").write_text("const CTransaction tx{1, 2};\n", encoding="utf-8")
            run_git(["add", "src/bench.cpp"], cwd=upstream)
            patch_text = run_git(["diff", "--cached"], cwd=upstream).stdout
            run_git(["reset", "--hard", head_sha], cwd=upstream)

            seen_cmds: list[list[str]] = []

            def fake_compile_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if cmd_list[:2] == ["cmake", "--build"]:
                    return 1, "src/bench.cpp:1:20: error: no matching constructor\n", False, 0.2
                return 0, "", False, 0.1

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_compile_fail),
            ):
                res = runner.run_job(
                    job_id="target_patch_fail",
                    repo_url=upstream.as_uri(),
                    base_sha=head_sha,
                    head_sha=head_sha,
                    suites=["ctest_all", "functional_all", "tsan_verify", "nowallet_compile", "gcc_compile"],
                    has_prod_cpp_changes=False,
                    patch_text=patch_text,
                )

            self.assertTrue(res["patch_applied"])
            self.assertEqual(res["status"], "failed")
            self.assertFalse(res["build"]["ok"])
            self.assertIn("no matching constructor", res["build"]["error_tail"])
            # Primary compile failure short-circuits immediately before secondary matrix or test suites
            self.assertFalse(res["suites"]["ctest_all"]["ran"])
            self.assertFalse(res["suites"]["functional_all"]["ran"])
            self.assertFalse(res["suites"]["tsan_verify"]["ran"])
            self.assertFalse(res["suites"]["nowallet_compile"]["ran"])

    def test_flake_stress_runs_before_functional_all(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                tmp_dir=root / "tmp",
                ccache_dir=root / "ccache",
                fuzz_enabled=False,
                tsan_enabled=False,
                compile_matrix_enabled=False,
                clang_tidy_enabled=False,
                mutation_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
            )
            runner = DynamicRunner(cfg, gm)
            order: list[str] = []

            def fake_flake(*args, **kwargs):
                order.append("flake_stress")
                return (
                    {
                        "ran": True,
                        "ok": True,
                        "runs_per_file": 10,
                        "elapsed_s": 0.2,
                        "timed_out": False,
                        "results": [{"test": "feature_torcontrol.py", "runs": 10, "passed": 10, "failed": 0, "skipped": 0, "skipped_all": False, "elapsed_s": 0.2, "failure_tail": ""}],
                    },
                    False,
                )

            def fake_func(*args, **kwargs):
                order.append("functional_all")
                return (
                    {
                        "ran": True,
                        "ok": True,
                        "total": 1,
                        "passed": 1,
                        "failed": 0,
                        "skipped": 0,
                        "elapsed_s": 0.3,
                        "timed_out": False,
                        "failed_tests": [],
                        "failure_tail": "",
                    },
                    False,
                )

            def fake_build(*args, **kwargs):
                order.append("build")
                return (
                    {
                        "ran": True,
                        "ok": True,
                        "skipped_no_cpp_changes": False,
                        "sanitizers": cfg.sanitizers,
                        "targets": ["all"],
                        "elapsed_s": 0.1,
                        "ccache_hit_rate": "",
                        "diff_warnings": [],
                        "error_tail": "",
                    },
                    False,
                )

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner, "_run_primary_build", side_effect=fake_build),
                mock.patch.object(runner, "_run_flake_stress", side_effect=fake_flake),
                mock.patch.object(runner, "_run_functional_all", side_effect=fake_func),
            ):
                res = runner.run_job(
                    job_id="flake_order_test",
                    repo_url=upstream.as_uri(),
                    base_sha=_base_sha,
                    head_sha=head_sha,
                    suites=["functional_all", "flake_stress"],
                    changed_files=["test/functional/test_framework/script.py", "test/functional/feature_torcontrol.py"],
                    has_prod_cpp_changes=False,
                )

            self.assertEqual(res["status"], "completed", msg=res.get("error") or res.get("failure_summary"))
            self.assertTrue(res["all_passed"])
            self.assertEqual(order, ["build", "flake_stress", "functional_all"])

    def test_lsan_auto_probe_bench_sanity_lint_check_and_candidate_stress(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            probe_lsan_supported,
            reset_lsan_probe_cache,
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
                unit_runs=5,
                flake_runs=10,
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            fake_bin = cfg.build_dir / "bin" / "test_bitcoin"
            fake_bin.write_text("", encoding="utf-8")
            fake_bench = cfg.build_dir / "bin" / "bench_bitcoin"
            fake_bench.write_text("", encoding="utf-8")

            # 1. LSan auto-probe disables cleanly on ptrace failure and caches result
            reset_lsan_probe_cache()
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                return_value=(1, "LeakSanitizer has encountered a fatal error: ptrace failed", False, 0.05),
            ) as p_blocked:
                self.assertFalse(probe_lsan_supported(fake_bin, cfg.worktree_dir, cfg))
                # Cached on second call
                self.assertFalse(probe_lsan_supported(fake_bin, cfg.worktree_dir, cfg))
            self.assertEqual(p_blocked.call_count, 1)

            reset_lsan_probe_cache()
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                return_value=(0, "Usage: test_bitcoin", False, 0.05),
            ):
                self.assertTrue(probe_lsan_supported(fake_bin, cfg.worktree_dir, cfg))
            reset_lsan_probe_cache()

            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            # 2. bench_sanity invokes bench_bitcoin -sanity-check
            bench_cmds: list[list[str]] = []

            def fake_bench_proc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                bench_cmds.append(list(cmd))
                return 0, "sanity ok", False, 0.2

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_bench_proc):
                b_res, b_to = runner._run_bench_sanity(cfg.worktree_dir, time.monotonic() + 60.0)
            self.assertFalse(b_to)
            self.assertTrue(b_res["ran"])
            self.assertTrue(b_res["ok"])
            self.assertTrue(any("-sanity-check" in c for c in bench_cmds))
            reset_lsan_probe_cache()

            # 3. lint_check catches real Python syntax errors
            (cfg.worktree_dir / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            (cfg.worktree_dir / "good.py").write_text("x = 1\n", encoding="utf-8")
            with mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value=None):
                l_good, _ = runner._run_lint_check(cfg.worktree_dir, ["good.py"], "", "", time.monotonic() + 30.0)
                l_bad, _ = runner._run_lint_check(cfg.worktree_dir, ["bad.py"], "", "", time.monotonic() + 30.0)
            self.assertTrue(l_good["ran"])
            self.assertTrue(l_good["ok"])
            self.assertTrue(l_bad["ran"])
            self.assertFalse(l_bad["ok"])
            self.assertTrue(bool(l_bad["syntax_errors"]))

            # 4. Candidate unit_stress fallback runs top 3 candidate suites even when no *_tests.cpp changed
            unit_cmds: list[list[str]] = []

            def fake_unit_proc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                unit_cmds.append(list(cmd))
                return 0, "No errors detected", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_unit_proc),
            ):
                u_res, u_to = runner._run_unit_stress(
                    cfg.worktree_dir,
                    ["src/net.cpp"],
                    time.monotonic() + 60.0,
                    candidate_unit_tests=["net_tests", "peerman_tests", "txrequest_tests", "extra_ignored_tests"],
                )
            self.assertFalse(u_to)
            self.assertTrue(u_res["ran"])
            self.assertTrue(u_res["ok"])
            self.assertEqual(len(u_res["results"]), 3)
            self.assertEqual([r["suite"] for r in u_res["results"]], ["net_tests", "peerman_tests", "txrequest_tests"])

            # 5. unit_stress strips Boost.Test "is skipped because disabled" spam before _tail_utf8()
            disabled_spam = "".join(
                f'test/streams_tests.cpp({20 + i}): Test suite "skip_suite_{i}" is skipped because disabled\n'
                f'wallet/test/db_tests.cpp({61 + i}): Test suite "db_skip_{i}" is skipped because disabled\n'
                f'/data/worktrees/dynamic/src/test/net_tests.cpp({10 + i}): Test suite "abs_skip_{i}" is skipped because disabled\n'
                f'unknown location(0): Test case "skip_suite_{i}/c_{i}" is skipped because disabled\n'
                f'Test case "bare_skip_{i}/c_{i}" is skipped because disabled\n'
                for i in range(150)
            )
            fail_out = (
                'Entering test suite "net_tests"\n'
                'src/test/net_tests.cpp(42): error: in "net_tests/case1": check ok has failed\n'
                'Leaving test suite "net_tests"\n'
                + disabled_spam
            )
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    return_value=(201, fail_out, False, 0.1),
                ),
            ):
                u_fail, u_fail_to = runner._run_unit_stress(
                    cfg.worktree_dir,
                    ["src/net.cpp"],
                    time.monotonic() + 60.0,
                    candidate_unit_tests=["net_tests"],
                )
            self.assertFalse(u_fail_to)
            self.assertFalse(u_fail["ok"])
            fail_tail = u_fail["results"][0]["failure_tail"]
            self.assertIn('Entering test suite "net_tests"', fail_tail)
            self.assertIn("check ok has failed", fail_tail)
            self.assertIn('Leaving test suite "net_tests"', fail_tail)
            self.assertNotIn("is skipped because disabled", fail_tail)

            # Timeout with only disabled spam (including surrounding blank lines) falls back to descriptive message
            for spam_payload in (disabled_spam, f"\n{disabled_spam}\n   \n"):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                    mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        return_value=(-1, spam_payload, True, 0.1),
                    ),
                ):
                    u_to_res, u_to_flag = runner._run_unit_stress(
                        cfg.worktree_dir,
                        ["src/net.cpp"],
                        time.monotonic() + 60.0,
                        candidate_unit_tests=["net_tests"],
                    )
                self.assertTrue(u_to_flag)
                self.assertEqual(u_to_res["results"][0]["failure_tail"], "unit_stress run timed out")

    def test_candidate_prefix_stripping_empty_fuzz_validation_and_dry_run_suites(self) -> None:
        from bitcoin_audit_worker import dynamic_runner as dr

        # 1. Strip fuzz:/unit:/functional: prefixes from mutation_planner candidate IDs
        self.assertEqual(
            dr._normalize_candidate_list(
                [{"test_id": "fuzz:rpc"}, "fuzz:i2p", "rpc", {"name": "FUZZ:connman"}]
            ),
            ["rpc", "i2p", "connman"],
        )
        self.assertEqual(
            dr._normalize_candidate_list(["unit:net_tests", {"test_id": "unit:peerman_tests/case1"}]),
            ["net_tests", "peerman_tests/case1"],
        )
        self.assertEqual(
            dr._normalize_candidate_list(["functional:interface_ipc.py", "functional:test/functional/p2p_ibd.py"]),
            ["interface_ipc.py", "test/functional/p2p_ibd.py"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                fuzz_nosan_build_dir=root / "build-fuzz-nosan",
                valgrind_build_dir=root / "build-valgrind",
                tsan_build_dir=root / "build-tsan",
                nowallet_build_dir=root / "build-nowallet",
                gcc_build_dir=root / "build-gcc",
                mutation_dir=root / "mutation",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                qa_assets_url="",
                tmp_dir=root / "tmp",
                fuzz_enabled=True,
                valgrind_fuzz_enabled=True,
                fuzz_coverage_enabled=True,
                tsan_enabled=False,
                clang_tidy_enabled=False,
                compile_matrix_enabled=False,
                mutation_enabled=False,
                idle_fuzz_enabled=False,
            )
            git_mgr = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, git_mgr)

            # 2. _collect_fuzz_targets returns bare target names from prefixed candidate dicts
            collected = runner._collect_fuzz_targets(
                root / "wt",
                ["src/ipc/capnp/protocol.cpp"],
                {"fuzz": [{"test_id": "fuzz:rpc"}, "fuzz:torcontrol"]},
            )
            self.assertEqual(collected, ["rpc", "torcontrol"])

            # 3. If coverage pre-filter fails open and fuzz_smoke finds 0 valid targets,
            #    valgrind_fuzz and post-smoke fuzz_coverage are skipped.
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                        {"ran": False, "ok": True, "seconds_per_target": 10, "elapsed_s": 0.0, "timed_out": False, "nondeterminism_ok": True, "results": []},
                        False,
                        [],
                    ),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz") as m_vg,
                mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage",
                    return_value=({"ran": False, "ok": True, "prefilter_complete": False}, {}, False),
                ) as m_fc,
            ):
                job_res = runner.run_job(
                    job_id="fuzz_empty_test",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "valgrind_fuzz", "fuzz_coverage"],
                    changed_files=["src/wallet/wallet.cpp"],
                    candidate_tests={"fuzz": ["fuzz:nonexistent_target"]},
                )
            self.assertEqual(job_res["status"], "completed", msg=str(job_res))
            m_vg.assert_not_called()
            # Called once for pre-filter (returned ran=False), NOT called again after 0 valid targets
            self.assertEqual(m_fc.call_count, 1)

            # 4. submit_dry_run_job excludes bench_sanity by default, includes it when
            #    bench_sanity_enabled=True or explicitly requested in suites
            mgr = DynamicJobManager(cfg, git_mgr)
            try:
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch.object(git_mgr, "resolve_remote_head", return_value=head_sha),
                    mock.patch.object(mgr, "submit_job", return_value={"job_id": "dry1", "status": "queued"}) as m_sub,
                ):
                    dry = mgr.submit_dry_run_job(mode="full", repo_url=upstream.as_uri())
                    dry_explicit = mgr.submit_dry_run_job(
                        mode="full",
                        repo_url=upstream.as_uri(),
                        suites=["ctest_all", "bench_sanity"],
                    )
                self.assertNotIn("bench_sanity", dry["suites"])
                self.assertIn("lint_check", dry["suites"])
                self.assertIn("bench_sanity", dry_explicit["suites"])
                self.assertEqual(m_sub.call_count, 2)
            finally:
                mgr.shutdown()

            from dataclasses import replace as dc_replace

            mgr_bench = DynamicJobManager(dc_replace(cfg, bench_sanity_enabled=True), git_mgr)
            try:
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch.object(git_mgr, "resolve_remote_head", return_value=head_sha),
                    mock.patch.object(mgr_bench, "submit_job", return_value={"job_id": "dry2", "status": "queued"}),
                ):
                    dry_b = mgr_bench.submit_dry_run_job(mode="full", repo_url=upstream.as_uri())
                self.assertIn("bench_sanity", dry_b["suites"])
            finally:
                mgr_bench.shutdown()

    def test_telemetry_snapshot_rolling_jsonl_trim_reload_and_health(self) -> None:
        from bitcoin_audit_worker import telemetry as tel

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Synthetic /sys/class/hwmon parsing (k10temp + nvme + labels)
            hwmon = root / "hwmon"
            h0 = hwmon / "hwmon0"
            h0.mkdir(parents=True)
            (h0 / "name").write_text("k10temp\n", encoding="utf-8")
            (h0 / "temp1_input").write_text("91400\n", encoding="utf-8")
            (h0 / "temp1_label").write_text("Tctl\n", encoding="utf-8")
            h1 = hwmon / "hwmon1"
            h1.mkdir(parents=True)
            (h1 / "name").write_text("nvme\n", encoding="utf-8")
            (h1 / "temp1_input").write_text("47500\n", encoding="utf-8")
            (h1 / "temp1_label").write_text("Composite\n", encoding="utf-8")

            snap = tel.read_system_snapshot(hwmon_root=hwmon, thermal_root=root / "none")
            self.assertEqual(snap["cpu_temp_c"], 91.4)
            self.assertEqual(snap["cpu_sensor"], "k10temp")
            self.assertEqual(snap["nvme_temp_c"], 47.5)
            self.assertEqual(snap["sys_max_temp_c"], 91.4)
            self.assertIn("k10temp:tctl", snap["sensors"])
            self.assertIn("nvme:composite", snap["sensors"])
            inline = tel.format_snapshot_inline(snap)
            self.assertIn("cpu=91.4C(k10temp)", inline)
            self.assertIn("nvme=47.5C", inline)

            # 2. Rolling JSONL trimming, persistence/reload, and recent_summary / by_phase
            jsonl = root / "telemetry.jsonl"
            rec = tel.TelemetryRecorder(jsonl, sample_interval_s=60.0, max_lines=100, trim_to_lines=60)
            try:
                base_seq = rec.current_seq()
                fake_hot = {
                    "cpu_temp_c": 92.5,
                    "cpu_sensor": "k10temp",
                    "nvme_temp_c": 48.0,
                    "sys_max_temp_c": 92.5,
                    "sensors": {"k10temp:tctl": 92.5, "nvme:composite": 48.0},
                    "load_1m": 4.5,
                    "load_5m": 3.8,
                    "mem_total_mb": 32768.0,
                    "mem_avail_mb": 18432.0,
                }
                fake_warm = {
                    **fake_hot,
                    "cpu_temp_c": 78.0,
                    "sys_max_temp_c": 78.0,
                    "sensors": {"k10temp:tctl": 78.0, "nvme:composite": 46.0},
                    "nvme_temp_c": 46.0,
                    "load_1m": 2.0,
                    "mem_avail_mb": 20480.0,
                }
                with mock.patch.object(tel, "read_system_snapshot", return_value=fake_hot):
                    for _ in range(60):
                        rec.record_sample("functional_all", target="jobs=4", event="sample")
                with mock.patch.object(tel, "read_system_snapshot", return_value=fake_warm):
                    for _ in range(55):
                        rec.record_sample("ctest_all", target="jobs=4", event="done")

                # Exceeded 100 lines -> trimmed cleanly <= 100
                lines_on_disk = [ln for ln in jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertLessEqual(len(lines_on_disk), 100)
                self.assertGreaterEqual(len(lines_on_disk), 60)

                summary = rec.recent_summary()
                self.assertTrue(summary["sensor_readable"])
                self.assertEqual(summary["peak_cpu_temp_c"], 92.5)
                self.assertEqual(summary["peak_nvme_temp_c"], 48.0)
                self.assertEqual(summary["max_load_1m"], 4.5)
                self.assertEqual(summary["min_mem_avail_mb"], 18432.0)
                self.assertIn("functional_all", summary["by_phase"])
                self.assertIn("ctest_all", summary["by_phase"])

                since = rec.summarize_since(base_seq)
                self.assertGreater(since["samples_count"], 0)
                self.assertEqual(since["peak_cpu_temp_c"], 92.5)
            finally:
                rec.shutdown()

            # Reload from disk preserves summary across restart
            reloaded = tel.TelemetryRecorder(jsonl, sample_interval_s=60.0, max_lines=100, trim_to_lines=60)
            try:
                rs = reloaded.recent_summary()
                self.assertEqual(rs["peak_cpu_temp_c"], 92.5)
                self.assertGreaterEqual(rs["samples_count"], 60)
            finally:
                reloaded.shutdown()

            # 3. DynamicJobManager.status() exposes telemetry (surfaced in /v1/health & StartOS Check Health)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            mgr = DynamicJobManager(
                DynamicConfig(
                    worktree_dir=root / "wt",
                    build_dir=root / "build",
                    fuzz_build_dir=root / "build-fuzz",
                    ccache_dir=root / "ccache",
                    fuzz_corpora_dir=root / "corpora",
                    tmp_dir=root / "tmp",
                ),
                gm,
            )
            try:
                with mock.patch.object(tel, "read_system_snapshot", return_value=fake_hot):
                    st = mgr.status()
                self.assertIn("telemetry", st)
                self.assertEqual(st["telemetry"]["current"]["cpu_temp_c"], 92.5)
                self.assertIn("recent_summary", st["telemetry"])
            finally:
                mgr.shutdown()

    def test_status_caches_ccache_size_asynchronously(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            mgr = DynamicJobManager(cfg, gm)
            started = threading.Event()
            release = threading.Event()
            calls = 0

            def fake_ccache_size(_path: Path) -> float:
                nonlocal calls
                calls += 1
                started.set()
                release.wait(timeout=5.0)
                return 123.4

            try:
                with mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._ccache_size_mb",
                    side_effect=fake_ccache_size,
                ):
                    t0 = time.monotonic()
                    st1 = mgr.status()
                    elapsed = time.monotonic() - t0
                    # Must return immediately without blocking on the slow ccache walk
                    self.assertLess(elapsed, 1.0)
                    self.assertEqual(st1["ccache_size_mb"], 0.0)
                    self.assertTrue(started.wait(timeout=2.0))

                    # Second call while refresh is in flight must not spawn a duplicate scan
                    _ = mgr.status()
                    release.set()

                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        if mgr.status()["ccache_size_mb"] == 123.4:
                            break
                        time.sleep(0.02)
                    self.assertEqual(mgr.status()["ccache_size_mb"], 123.4)
                    # Within 60s TTL, repeated status() calls reuse cached value (single scan)
                    self.assertEqual(mgr.status()["ccache_size_mb"], 123.4)
                    self.assertEqual(calls, 1)

                    # clear_cache(clear_ccache=True) resets cached size
                    mgr.clear_cache(clear_ccache=True)
                    with mgr._lock:
                        self.assertEqual(mgr._ccache_size_mb_cached, 0.0)
                        self.assertEqual(mgr._ccache_size_cached_at, 0.0)
            finally:
                release.set()
                mgr.shutdown()

    def test_functional_all_offloads_dbcrash_to_non_asan_gcc_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                gcc_build_dir=root / "build-gcc",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")
            (cfg.gcc_build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg.gcc_build_dir / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")
            (cfg.gcc_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.gcc_build_dir / "bin" / "bitcoind").write_text("", encoding="utf-8")

            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            # 1. DB/coins PR with GCC build ready: excludes from ASan, runs on GCC without ASAN_OPTIONS
            seen: list[tuple[list[str], dict[str, str]]] = []

            def fake_call(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                seen.append((cmd_list, dict(env or {})))
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                csv_path = Path(res_arg.split("=", 1)[1])
                if "feature_dbcrash.py" in cmd_list:
                    csv_path.write_text(
                        "test,status,duration(seconds)\nfeature_dbcrash.py,Passed,12.3\nALL,Passed,12.3\n",
                        encoding="utf-8",
                    )
                    return 0, "1/1 - feature_dbcrash.py passed, 12 s\n", False, 12.3
                csv_path.write_text(
                    "test,status,duration(seconds)\nmempool_limit.py,Passed,1.0\nALL,Passed,1.0\n",
                    encoding="utf-8",
                )
                return 0, "1/1 - mempool_limit.py passed, 1 s\n", False, 1.0

            with mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call):
                res, timed_out = runner._run_functional_all(
                    cfg.worktree_dir,
                    "jobdb001",
                    time.monotonic() + 600.0,
                    changed_files=["src/coins.cpp"],
                    gcc_build_ready=True,
                )
            self.assertFalse(timed_out)
            self.assertTrue(res["ok"])
            self.assertEqual(res["total"], 2)
            self.assertEqual(res["passed"], 2)
            self.assertTrue(res["dbcrash_gcc"]["ran"])
            self.assertTrue(res["dbcrash_gcc"]["ok"])
            self.assertEqual(len(seen), 2)
            asan_entry = next(item for item in seen if "--exclude=feature_dbcrash.py" in item[0])
            gcc_entry = next(item for item in seen if "feature_dbcrash.py" in item[0])
            self.assertIn("ASAN_OPTIONS", asan_entry[1])
            self.assertIn(f"--jobs={max(1, cfg.functional_jobs - 1)}", asan_entry[0])
            self.assertEqual(gcc_entry[0][1], str(cfg.gcc_build_dir / "test" / "functional" / "test_runner.py"))
            self.assertNotIn("ASAN_OPTIONS", gcc_entry[1])

            # 2. Non-DB PR with GCC build ready: excludes from ASan and does NOT run GCC dbcrash
            seen.clear()
            with mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call):
                res2, timed_out2 = runner._run_functional_all(
                    cfg.worktree_dir,
                    "jobdb002",
                    time.monotonic() + 600.0,
                    changed_files=["src/wallet/spend.cpp"],
                    gcc_build_ready=True,
                )
            self.assertFalse(timed_out2)
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["total"], 1)
            self.assertNotIn("dbcrash_gcc", res2)
            self.assertEqual(len(seen), 1)
            self.assertIn("--exclude=feature_dbcrash.py", seen[0][0])

            # 3. GCC feature_dbcrash.py failure fails functional_all
            def fake_call_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                csv_path = Path(res_arg.split("=", 1)[1])
                if "feature_dbcrash.py" in cmd_list:
                    csv_path.write_text(
                        "test,status,duration(seconds)\nfeature_dbcrash.py,Failed,5.0\nALL,Failed,5.0\n",
                        encoding="utf-8",
                    )
                    return 1, "AssertionError: utxo hash mismatch\n", False, 5.0
                csv_path.write_text(
                    "test,status,duration(seconds)\nmempool_limit.py,Passed,1.0\nALL,Passed,1.0\n",
                    encoding="utf-8",
                )
                return 0, "OK\n", False, 1.0

            with mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call_fail):
                res3, timed_out3 = runner._run_functional_all(
                    cfg.worktree_dir,
                    "jobdb003",
                    time.monotonic() + 600.0,
                    changed_files=["src/txdb.cpp"],
                    gcc_build_ready=True,
                )
            self.assertFalse(timed_out3)
            self.assertFalse(res3["ok"])
            self.assertEqual(res3["failed"], 1)
            self.assertEqual(res3["failed_results"][0]["test"], "feature_dbcrash.py (gcc)")
            self.assertIn("utxo hash mismatch", res3["failure_tail"])

    def test_ctest_all_excludes_unchanged_secp256k1(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import should_exclude_secp256k1_ctest

        self.assertTrue(should_exclude_secp256k1_ctest(["src/coins.cpp", "src/primitives/transaction.h"]))
        self.assertTrue(should_exclude_secp256k1_ctest(["CMakeLists.txt", "src/net.h"]))
        self.assertTrue(should_exclude_secp256k1_ctest(["src/CMakeLists.txt"]))
        self.assertTrue(should_exclude_secp256k1_ctest(["cmake/module/FindCapnp.cmake"]))
        self.assertFalse(should_exclude_secp256k1_ctest(["src/secp256k1/src/ecmult.h"]))
        self.assertFalse(should_exclude_secp256k1_ctest(["src/secp256k1/CMakeLists.txt"]))
        self.assertFalse(should_exclude_secp256k1_ctest([]))
        self.assertEqual(DynamicConfig().ctest_timeout_s, 1200.0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            cfg.worktree_dir.mkdir(parents=True, exist_ok=True)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            cmds: list[list[str]] = []

            def fake_ctest(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmds.append(list(cmd))
                if len(cmds) == 3:
                    # Simulate timeout after 2 streamed tests pass without summary line
                    lines = [
                        "  1/388 Test #1: foo_tests ...............   Passed   1.00 sec",
                        "  2/388 Test #2: bar_tests ...............   Passed   2.00 sec",
                    ]
                    if on_line is not None:
                        for ln in lines:
                            on_line(ln)
                    return -9, "\n".join(lines), True, 1200.0
                return 0, "100% tests passed, 0 tests failed out of 160\n", False, 1.0

            with mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_ctest):
                res_skip, _ = runner._run_ctest_all(cfg.worktree_dir, time.monotonic() + 60.0, changed_files=["CMakeLists.txt", "src/coins.cpp"])
                res_keep, _ = runner._run_ctest_all(cfg.worktree_dir, time.monotonic() + 60.0, changed_files=["src/secp256k1/src/secp256k1.c"])
                res_to, timed_out = runner._run_ctest_all(cfg.worktree_dir, time.monotonic() + 60.0, changed_files=["src/secp256k1/src/secp256k1.c"])

            self.assertTrue(res_skip["ok"])
            self.assertTrue(res_keep["ok"])
            self.assertIn("-E", cmds[0])
            self.assertIn(r"^secp256k1\.", cmds[0])
            self.assertNotIn("-E", cmds[1])
            self.assertTrue(timed_out)
            self.assertFalse(res_to["ok"])
            self.assertEqual(res_to["passed"], 2)
            self.assertEqual(res_to["total"], 388)
            self.assertEqual(res_to["failed"], 0)

    def test_coverage_prefilter_skips_unreachable_pins_header_includes_and_refreshes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                idle_fuzz_enabled=False,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            # Case A: 0/2 targets reach changed files -> fuzz_smoke and valgrind_fuzz skipped
            pre_zero = {
                "ran": True,
                "ok": True,
                "timed_out": False,
                "elapsed_s": 4.2,
                "changed_lines_total": 10,
                "changed_lines_covered": 0,
                "coverage_pct": 0.0,
                "uncovered_hunks": [{"file": "src/validation.cpp", "lines": [1, 2]}],
                "targets_checked": ["dbwrapper", "rpc"],
                "targets_reaching_changed_files": [],
                "targets_filtered_out": ["dbwrapper", "rpc"],
                "target_hits": {"dbwrapper": 0, "rpc": 0},
                "prefilter_complete": True,
                "error": "",
            }
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch.object(runner, "_run_fuzz_smoke") as m_smoke_a,
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz") as m_vg_a,
                mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage",
                    return_value=(pre_zero, {}, False),
                ) as m_cov_a,
            ):
                res_a = runner.run_job(
                    job_id="pf_zero",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "valgrind_fuzz", "fuzz_coverage"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["fuzz:dbwrapper", "fuzz:rpc"]},
                )
            self.assertEqual(res_a["status"], "completed")
            m_smoke_a.assert_not_called()
            m_vg_a.assert_not_called()
            self.assertEqual(m_cov_a.call_count, 1)
            self.assertFalse(res_a["suites"]["fuzz_smoke"]["ran"])
            self.assertTrue(res_a["suites"]["fuzz_smoke"]["ok"])
            self.assertEqual(res_a["suites"]["fuzz_smoke"]["filtered_out_targets"], ["dbwrapper", "rpc"])
            self.assertIn("0/2", res_a["suites"]["fuzz_smoke"]["skip_reason"])

            # Case B: mixed reachable + pinned + unreachable, with new_seeds_merged triggering skip_build refresh
            pre_mixed = {
                "ran": True,
                "ok": True,
                "timed_out": False,
                "elapsed_s": 5.0,
                "changed_lines_total": 10,
                "changed_lines_covered": 4,
                "coverage_pct": 40.0,
                "uncovered_hunks": [],
                "targets_checked": ["coinselection", "dbwrapper", "sqlite_direct"],
                "targets_reaching_changed_files": ["coinselection"],
                "targets_filtered_out": ["dbwrapper", "sqlite_direct"],
                "target_hits": {"coinselection": 12, "dbwrapper": 0, "sqlite_direct": 0},
                "prefilter_complete": True,
                "error": "",
            }
            post_refreshed = {
                "ran": True,
                "ok": True,
                "timed_out": False,
                "elapsed_s": 2.5,
                "changed_lines_total": 10,
                "changed_lines_covered": 7,
                "coverage_pct": 70.0,
                "uncovered_hunks": [],
                "error": "",
            }
            cov_calls: list[dict[str, object]] = []

            def fake_cov_b(wt, targets, changed_lines_by_file, config, **kwargs):
                cov_calls.append({"targets": list(targets), "skip_build": kwargs.get("skip_build", False)})
                if len(cov_calls) == 1:
                    return dict(pre_mixed), {"src/validation.cpp": {1, 2, 3, 4}}, False
                return dict(post_refreshed), {"src/validation.cpp": {1, 2, 3, 4, 5, 6, 7}}, False

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner.find_directly_relevant_fuzz_targets",
                    return_value={"sqlite_direct"},
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 1.0, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 10,
                            "elapsed_s": 2.0,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [
                                {"target": "coinselection", "ok": True, "new_seeds_merged": 3},
                                {"target": "sqlite_direct", "ok": True, "new_seeds_merged": 0},
                            ],
                        },
                        False,
                        ["coinselection", "sqlite_direct"],
                    ),
                ) as m_smoke_b,
                mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz",
                    return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 1.0, "results": []}, False),
                ) as m_vg_b,
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=fake_cov_b),
            ):
                res_b = runner.run_job(
                    job_id="pf_mixed",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "valgrind_fuzz", "fuzz_coverage"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["fuzz:coinselection", "fuzz:dbwrapper", "fuzz:sqlite_direct"]},
                )
            self.assertEqual(res_b["status"], "completed")
            # Only reachable + pinned targets passed to fuzz_smoke and valgrind_fuzz (dbwrapper dropped)
            self.assertEqual(m_smoke_b.call_args.args[1], ["coinselection", "sqlite_direct"])
            self.assertEqual(m_vg_b.call_args.args[1], ["coinselection", "sqlite_direct"])
            self.assertEqual(res_b["suites"]["fuzz_smoke"]["filtered_out_targets"], ["dbwrapper"])
            # Post-merge coverage refresh ran with skip_build=True ONLY on targets with new_seeds_merged > 0
            # (skipping unchanged already-covered sqlite_direct) and preserved pre-filter metadata
            self.assertEqual(len(cov_calls), 2)
            self.assertFalse(cov_calls[0]["skip_build"])
            self.assertTrue(cov_calls[1]["skip_build"])
            self.assertEqual(cov_calls[1]["targets"], ["coinselection"])
            self.assertEqual(res_b["suites"]["fuzz_coverage"]["changed_lines_covered"], 7)
            self.assertEqual(res_b["suites"]["fuzz_coverage"]["elapsed_s"], 7.5)
            self.assertEqual(res_b["suites"]["fuzz_coverage"]["targets_filtered_out"], ["dbwrapper"])
            self.assertEqual(res_b["suites"]["fuzz_coverage"]["targets_pinned"], ["sqlite_direct"])

    def test_log_buffer_integration_captures_done_and_collapses_ticks(self) -> None:
        import logging
        from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                enabled=False,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            log_buf = WorkerLogRingBuffer(maxlen=200, pre_job_cap=10)
            log_buf.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))

            # 1. DynamicJobManager forwards log_buffer and attaches onto explicit runner when None
            mgr_default = DynamicJobManager(cfg, gm, log_buffer=log_buf)
            self.assertIs(mgr_default.runner.log_buffer, log_buf)

            explicit_runner = DynamicRunner(cfg, gm)
            self.assertIsNone(explicit_runner.log_buffer)
            mgr_explicit = DynamicJobManager(cfg, gm, runner=explicit_runner, log_buffer=log_buf)
            self.assertIs(mgr_explicit.runner.log_buffer, log_buf)

            other_buf = WorkerLogRingBuffer()
            runner_with_existing = DynamicRunner(cfg, gm, log_buffer=other_buf)
            mgr_preserve = DynamicJobManager(cfg, gm, runner=runner_with_existing, log_buffer=log_buf)
            self.assertIs(mgr_preserve.runner.log_buffer, other_buf)

            # 2. run_job captures log_start_seq, emits DONE before snapshot, and returns worker_log_summary
            dyn_logger = logging.getLogger("bitcoin_audit_worker.dynamic")
            dyn_logger.addHandler(log_buf)
            prev_level = dyn_logger.level
            if dyn_logger.getEffectiveLevel() > logging.INFO:
                dyn_logger.setLevel(logging.INFO)
            try:
                dyn_logger.info("[warmup] Stage 1/1: primary DONE (1.0s)")
                dyn_logger.info("unrelated pre-job info")

                def fake_call(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                    dyn_logger.info("[job joblog01] ctest_all: 1/100 (1s)")
                    dyn_logger.info("[job joblog01] ctest_all: 50/100 (10s)")
                    dyn_logger.info("[job joblog01] ctest_all: 100/100 (20s)")
                    dyn_logger.info("[job other999] ctest_all: 1/10 (1s)")
                    return 0, "100% tests passed, 0 tests failed out of 100\n", False, 1.0

                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch.object(
                        explicit_runner,
                        "_run_primary_build",
                        return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                    ),
                    mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call),
                ):
                    res = explicit_runner.run_job(
                        job_id="joblog01deadbeef",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        has_prod_cpp_changes=True,
                        suites=["ctest_all"],
                        changed_files=["src/validation.cpp"],
                    )

                summary = res.get("worker_log_summary", "")
                self.assertIn("[warmup] Stage 1/1: primary DONE", summary)
                self.assertNotIn("unrelated pre-job info", summary)
                self.assertIn("[job joblog01] START", summary)
                self.assertIn("[... 3 progress ticks omitted ...]", summary)
                self.assertNotIn("[job other999]", summary)
                self.assertIn("[job joblog01] ctest_all -> OK", summary)
                self.assertIn("[job joblog01] DONE status=completed", summary)

                # Without log_buffer, worker_log_summary is ""
                runner_no_buf = DynamicRunner(cfg, gm)
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch.object(
                        runner_no_buf,
                        "_run_primary_build",
                        return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                    ),
                    mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call),
                ):
                    res_no_buf = runner_no_buf.run_job(
                        job_id="jobnobuf0000",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        has_prod_cpp_changes=True,
                        suites=["ctest_all"],
                        changed_files=["src/validation.cpp"],
                    )
                self.assertEqual(res_no_buf["worker_log_summary"], "")
            finally:
                dyn_logger.removeHandler(log_buf)
                dyn_logger.setLevel(prev_level)

    def test_candidate_functional_scope_skip_dbcrash_and_escalation(self) -> None:
        from dataclasses import replace as dc_replace
        from bitcoin_audit_worker import dynamic_runner as dr

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, _head_sha, pr_sha = _create_local_repo(root)
            func_dir = upstream / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            (func_dir / "mempool_limit.py").write_text("print('ok')\n", encoding="utf-8")
            (func_dir / "rpc_bind.py").write_text("print('ok')\n", encoding="utf-8")
            (func_dir / "feature_dbcrash.py").write_text("print('ok')\n", encoding="utf-8")
            (func_dir / "test_runner.py").write_text(
                "BASE_SCRIPTS = ['mempool_limit.py']\nEXTENDED_SCRIPTS = ['feature_dbcrash.py']\n",
                encoding="utf-8",
            )
            (func_dir / "test_framework").mkdir(parents=True, exist_ok=True)
            (func_dir / "test_framework" / "util.py").write_text("def x(): return 1\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add functional scripts"], cwd=upstream)
            head_func = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                gcc_build_dir=root / "build-gcc",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                functional_scope="candidate",
                compile_matrix_enabled=False,
                tsan_enabled=False,
                clang_tidy_enabled=False,
                mutation_enabled=False,
                fuzz_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            # 1. _collect_candidate_functional_scripts collects changed + candidate scripts
            #    and rejects malformed '-'/'..', nested paths, test_runner.py, and missing files
            collected = dr._collect_candidate_functional_scripts(
                upstream,
                ["src/validation.cpp", "test/functional/mempool_limit.py", "test/functional/test_runner.py"],
                {
                    "functional": [
                        "functional:rpc_bind.py",
                        "-evil.py",
                        "../escape.py",
                        "sub/nested.py",
                        "test_runner.py",
                        "missing_script.py",
                        "mempool_limit.py",
                    ]
                },
            )
            self.assertEqual(collected, ["mempool_limit.py", "rpc_bind.py"])

            # 2. Candidate + changed scripts run WITHOUT --extended and with scope="candidate"
            seen_cmds: list[list[str]] = []
            wait_suites: list[str] = []

            def fake_wait_mem(min_gb, *, max_wait_s=30.0, suite_name=""):
                wait_suites.append(suite_name)
                return True, ""

            def fake_call(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if any("test_runner.py" in str(x) for x in cmd_list):
                    res_arg = next(a for a in cmd_list if str(a).startswith("--resultsfile="))
                    csv_p = Path(str(res_arg).split("=", 1)[1])
                    csv_p.parent.mkdir(parents=True, exist_ok=True)
                    csv_p.write_text(
                        "test,status,duration(seconds)\n"
                        "mempool_limit.py,Passed,1.0\n"
                        "rpc_bind.py,Passed,1.0\n"
                        "ALL,Passed,2.0\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 1.0
                return 0, "", False, 0.05

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", side_effect=fake_wait_mem),
                mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call),
            ):
                res_cand = runner.run_job(
                    job_id="cand_run",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_func,
                    has_prod_cpp_changes=True,
                    suites=["functional_all"],
                    changed_files=["src/validation.cpp", "test/functional/mempool_limit.py"],
                    candidate_tests={"functional": ["functional:rpc_bind.py", "-bad.py", "../bad.py"]},
                )
            self.assertTrue(res_cand["all_passed"])
            f_cand = res_cand["suites"]["functional_all"]
            self.assertTrue(f_cand["ran"])
            self.assertEqual(f_cand["scope"], "candidate")
            self.assertEqual(f_cand["scripts_requested"], ["mempool_limit.py", "rpc_bind.py"])
            func_cmd = next(c for c in seen_cmds if any("test_runner.py" in str(x) for x in c))
            self.assertNotIn("--extended", func_cmd)
            self.assertIn("mempool_limit.py", func_cmd)
            self.assertIn("rpc_bind.py", func_cmd)
            self.assertNotIn("-bad.py", func_cmd)

            # 3. 0 candidate/changed scripts skips cleanly WITHOUT wait_for_host_memory or test_runner.py
            seen_cmds.clear()
            wait_suites.clear()
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", side_effect=fake_wait_mem),
                mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call),
            ):
                res_skip = runner.run_job(
                    job_id="cand_skip",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_func,
                    has_prod_cpp_changes=True,
                    suites=["functional_all"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"functional": []},
                )
            self.assertTrue(res_skip["all_passed"])
            self.assertNotIn("functional_all", wait_suites)
            self.assertFalse(any("test_runner.py" in str(x) for c in seen_cmds for x in c))
            f_skip = res_skip["suites"]["functional_all"]
            self.assertFalse(f_skip["ran"])
            self.assertTrue(f_skip["ok"])
            self.assertEqual(f_skip["scope"], "candidate")
            self.assertEqual(f_skip["scripts_requested"], [])
            self.assertIn("0 candidate/changed functional scripts", f_skip["skip_reason"])

            # 4. Only feature_dbcrash.py under ASan+GCC runs ONLY db_thread (never ASan test_runner.py)
            cfg_gcc = dc_replace(cfg, compile_matrix_enabled=True)
            runner_gcc = DynamicRunner(cfg_gcc, gm)
            (cfg_gcc.gcc_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg_gcc.gcc_build_dir / "bin" / "bitcoind").write_text("", encoding="utf-8")
            (cfg_gcc.gcc_build_dir / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (cfg_gcc.gcc_build_dir / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")

            seen_cmds.clear()

            def fake_dbcrash_call(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                seen_cmds.append(cmd_list)
                if any("test_runner.py" in str(x) for x in cmd_list):
                    res_arg = next(a for a in cmd_list if str(a).startswith("--resultsfile="))
                    csv_p = Path(str(res_arg).split("=", 1)[1])
                    csv_p.parent.mkdir(parents=True, exist_ok=True)
                    csv_p.write_text(
                        "test,status,duration(seconds)\nfeature_dbcrash.py,Passed,1.0\nALL,Passed,1.0\n",
                        encoding="utf-8",
                    )
                    return 0, "feature_dbcrash.py passed\n", False, 1.0
                return 0, "", False, 0.05

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner_gcc, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile", return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile", return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_dbcrash_call),
            ):
                res_db = runner_gcc.run_job(
                    job_id="cand_dbcrash",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_func,
                    has_prod_cpp_changes=True,
                    suites=["functional_all", "gcc_compile"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"functional": ["feature_dbcrash.py"]},
                )
            self.assertTrue(res_db["all_passed"])
            f_db = res_db["suites"]["functional_all"]
            self.assertTrue(f_db["ran"])
            self.assertTrue(f_db["ok"])
            self.assertEqual(f_db["scope"], "candidate")
            self.assertEqual(f_db["scripts_requested"], [])
            self.assertEqual(f_db["passed"], 1)
            runner_cmds = [c for c in seen_cmds if any("test_runner.py" in str(x) for x in c)]
            self.assertEqual(len(runner_cmds), 1)
            self.assertIn(str(cfg_gcc.gcc_build_dir), str(runner_cmds[0][1]))
            self.assertIn("feature_dbcrash.py", runner_cmds[0])
            self.assertNotIn("--extended", runner_cmds[0])

            # 5. framework_or_util (even with functional_scope="candidate") escalates to full --extended
            seen_cmds.clear()
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call),
            ):
                res_fw = runner.run_job(
                    job_id="fw_full",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_func,
                    has_prod_cpp_changes=False,
                    suites=["functional_all"],
                    changed_files=["test/functional/test_framework/util.py"],
                )
            self.assertTrue(res_fw["all_passed"])
            self.assertEqual(res_fw["suites"]["functional_all"]["scope"], "full")
            fw_cmd = next(c for c in seen_cmds if any("test_runner.py" in str(x) for x in c))
            self.assertIn("--extended", fw_cmd)

            # 6. Explicit functional_scope="full" on normal C++ PR runs full --extended
            runner_full = DynamicRunner(dc_replace(cfg, functional_scope="full"), gm)
            seen_cmds.clear()
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner_full, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.dynamic_runner._call_subprocess", side_effect=fake_call),
            ):
                res_full = runner_full.run_job(
                    job_id="explicit_full",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_func,
                    has_prod_cpp_changes=True,
                    suites=["functional_all"],
                    changed_files=["src/validation.cpp"],
                )
            self.assertTrue(res_full["all_passed"])
            self.assertEqual(res_full["suites"]["functional_all"]["scope"], "full")
            full_cmd = next(c for c in seen_cmds if any("test_runner.py" in str(x) for x in c))
            self.assertIn("--extended", full_cmd)

    def test_valgrind_new_seeds_only_wiring_and_lean_warmup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                valgrind_build_dir=root / "build-valgrind",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                fuzz_discovered_dir=root / "fuzz_discovered",
                tmp_dir=root / "tmp",
                fuzz_enabled=True,
                valgrind_fuzz_enabled=True,
                valgrind_new_seeds_only=True,
                fuzz_coverage_enabled=True,
                idle_fuzz_enabled=False,
                tsan_enabled=False,
                compile_matrix_enabled=False,
                clang_tidy_enabled=False,
                mutation_enabled=False,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            # 1. valgrind_new_seeds_only=True wiring: 0 new seeds from fuzz_smoke -> skip
            vg_calls: list[dict[str, Any]] = []

            def fake_vg(wt, targets, dcfg, *, job_id, deadline, corpora_lock, new_seeds_by_target=None):
                vg_calls.append({"targets": list(targets), "new_seeds_by_target": new_seeds_by_target})
                if new_seeds_by_target is not None and not any(new_seeds_by_target.values()):
                    return (
                        {
                            "ran": False,
                            "ok": True,
                            "timed_out": False,
                            "elapsed_s": 0.0,
                            "new_seeds_only": True,
                            "skip_reason": "0 new seeds discovered in fuzz_smoke; static qa-assets covered by CI MSan, fuzz",
                            "results": [],
                        },
                        False,
                    )
                return (
                    {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.2,
                        "new_seeds_only": bool(new_seeds_by_target is not None),
                        "results": [{"target": "tx_pool", "ok": True, "seeds_checked": 1, "elapsed_s": 0.2}],
                    },
                    False,
                )

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 180,
                            "elapsed_s": 0.5,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [{"target": "tx_pool", "ok": True, "new_seeds_merged": 0, "new_seed_files": []}],
                        },
                        False,
                        ["tx_pool"],
                    ),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz", side_effect=fake_vg),
            ):
                res_0 = runner.run_job(
                    job_id="vg_wire_0",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "valgrind_fuzz"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["tx_pool"]},
                )
            self.assertTrue(res_0["all_passed"])
            self.assertEqual(vg_calls[-1]["new_seeds_by_target"], {"tx_pool": []})
            self.assertFalse(res_0["suites"]["valgrind_fuzz"]["ran"])
            self.assertTrue(res_0["suites"]["valgrind_fuzz"]["new_seeds_only"])

            # 2. valgrind_new_seeds_only=True wiring: >0 new seeds from fuzz_smoke -> replay
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 180,
                            "elapsed_s": 0.5,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [{"target": "tx_pool", "ok": True, "new_seeds_merged": 1, "new_seed_files": ["seed_new_1"]}],
                        },
                        False,
                        ["tx_pool"],
                    ),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz", side_effect=fake_vg),
            ):
                res_1 = runner.run_job(
                    job_id="vg_wire_1",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "valgrind_fuzz"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["tx_pool"]},
                )
            self.assertTrue(res_1["all_passed"])
            self.assertEqual(vg_calls[-1]["new_seeds_by_target"], {"tx_pool": ["seed_new_1"]})
            self.assertTrue(res_1["suites"]["valgrind_fuzz"]["ran"])
            self.assertTrue(res_1["suites"]["valgrind_fuzz"]["new_seeds_only"])

            # 3. Lean startup warm-up: idle_fuzz_enabled=False skips Fuzz-nosan,
            #    fuzz_coverage_enabled=True warms Cov & tracks cov_warmed_sha,
            #    tsan_enabled=False & compile_matrix_enabled=False skip TSan/No-wallet/GCC
            warmed_stages: list[str] = []

            class LeanWarmupRunner(DynamicRunner):
                def warm_stage_primary(self, repo_url: str, sha: str) -> None:
                    warmed_stages.append("primary")

                def warm_stage_fuzz(self) -> None:
                    warmed_stages.append("Fuzz")

                def warm_stage_fuzz_nosan(self) -> None:
                    warmed_stages.append("Fuzz-nosan")

                def warm_stage_cov(self) -> None:
                    warmed_stages.append("Cov")

                def warm_stage_valgrind(self) -> None:
                    warmed_stages.append("Valgrind")

                def warm_stage_tsan(self) -> None:
                    warmed_stages.append("TSan")

                def warm_stage_nowallet(self) -> None:
                    warmed_stages.append("No-wallet")

                def warm_stage_gcc(self) -> None:
                    warmed_stages.append("GCC")

            dm = DynamicJobManager(cfg, gm, runner=LeanWarmupRunner(cfg, gm))
            try:
                with (
                    mock.patch.object(gm, "resolve_remote_head", return_value=head_sha),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                ):
                    dm.start_warmup(async_=False)
                self.assertEqual(warmed_stages, ["primary", "Fuzz", "Cov", "Valgrind"])
                st = dm.status()
                self.assertEqual(st["state"], "ready")
                self.assertEqual(st["warmed_sha"], head_sha)
                self.assertEqual(st["fuzz_warmed_sha"], head_sha)
                self.assertEqual(st["cov_warmed_sha"], head_sha)
                self.assertEqual(dm._valgrind_warmed_sha, head_sha)
                self.assertEqual(st["fuzz_nosan_warmed_sha"], "")
                self.assertEqual(st["tsan_warmed_sha"], "")
                self.assertEqual(st["nowallet_warmed_sha"], "")
                self.assertEqual(st["gcc_warmed_sha"], "")

                dm.clear_cache(
                    clear_build=False,
                    clear_fuzz_build=False,
                    clear_ccache=False,
                    clear_cov_build=True,
                )
                self.assertEqual(dm.status()["cov_warmed_sha"], "")
            finally:
                dm.shutdown()

    def test_format_fuzz_cov_detail_and_all_log_suite_done_call_sites(self) -> None:
        # 1. Direct unit tests for _format_fuzz_cov_detail
        self.assertEqual(_format_fuzz_cov_detail({"ran": False}), "skipped")
        self.assertEqual(_format_fuzz_cov_detail({"ran": False, "error": "boom"}), "boom")
        self.assertEqual(
            _format_fuzz_cov_detail(
                {
                    "ran": True,
                    "targets_reaching_changed_files": ["tx_pool", "script"],
                    "targets_checked": ["tx_pool", "script", "net"],
                    "changed_lines_covered": 18,
                    "changed_lines_total": 22,
                    "coverage_pct": 81.8,
                }
            ),
            "2/3 reachable, diff=18/22 (81.8%)",
        )
        self.assertEqual(
            _format_fuzz_cov_detail(
                {
                    "ran": True,
                    "targets_reaching_changed_files": ["tx_pool"],
                    "targets_checked": [],
                    "changed_lines_covered": 5,
                    "changed_lines_total": 10,
                    "coverage_pct": 50.0,
                },
                selected_count=2,
            ),
            "1/2 reachable, diff=5/10 (50.0%)",
        )
        self.assertEqual(
            _format_fuzz_cov_detail(
                {
                    "ran": True,
                    "targets_reaching_changed_files": [],
                    "targets_checked": [],
                    "changed_lines_covered": 3,
                    "changed_lines_total": 4,
                    "coverage_pct": 75.0,
                }
            ),
            "diff=3/4 (75.0%)",
        )
        self.assertEqual(
            _format_fuzz_cov_detail({"ran": True, "changed_lines_total": 0}),
            "",
        )

        # 2. Verify all 3 _log_suite_done("fuzz_coverage", ...) call sites in DynamicRunner.run_job
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_enabled=True,
                fuzz_coverage_enabled=True,
                valgrind_fuzz_enabled=False,
                tsan_enabled=False,
                compile_matrix_enabled=False,
                clang_tidy_enabled=False,
                mutation_enabled=False,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            def _run_with_fc(
                *,
                prefilter_complete: bool,
                merged_new_seeds: int,
                suites: list[str],
                changed_files: list[str],
            ) -> list[str]:
                cov_details: list[str] = []

                def on_prog(ev: str, sname: str, detail: str, _meta: dict | None) -> None:
                    if ev == "suite_done" and sname == "fuzz_coverage":
                        cov_details.append(detail)

                def fake_fc(wt, targets, cl_map, dcfg, *, job_id, deadline, corpora_lock=None, reachability_files=None, skip_build=False):
                    if skip_build:
                        return (
                            {
                                "ran": True,
                                "ok": True,
                                "timed_out": False,
                                "elapsed_s": 0.2,
                                "changed_lines_total": 10,
                                "changed_lines_covered": 9,
                                "coverage_pct": 90.0,
                                "uncovered_hunks": [],
                                "targets_checked": list(targets),
                                "targets_reaching_changed_files": list(targets),
                                "targets_filtered_out": [],
                                "target_hits": {"tx_pool": 9},
                                "target_replay_s": {"tx_pool": 0.1},
                                "prefilter_complete": True,
                                "error": "",
                            },
                            {"src/validation.cpp": {1, 2}},
                            False,
                        )
                    return (
                        {
                            "ran": True,
                            "ok": True,
                            "timed_out": False,
                            "elapsed_s": 0.1,
                            "changed_lines_total": 10,
                            "changed_lines_covered": 6,
                            "coverage_pct": 60.0,
                            "uncovered_hunks": [],
                            "targets_checked": ["tx_pool", "other_t"] if prefilter_complete else [],
                            "targets_reaching_changed_files": ["tx_pool"] if prefilter_complete else [],
                            "targets_filtered_out": ["other_t"] if prefilter_complete else [],
                            "target_hits": {"tx_pool": 6},
                            "target_replay_s": {"tx_pool": 0.1},
                            "prefilter_complete": prefilter_complete,
                            "error": "",
                        },
                        {"src/validation.cpp": {1}},
                        False,
                    )

                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                    mock.patch.object(
                        runner,
                        "_run_fuzz_smoke",
                        return_value=(
                            {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                            {
                                "ran": True,
                                "ok": True,
                                "seconds_per_target": 180,
                                "elapsed_s": 0.3,
                                "timed_out": False,
                                "nondeterminism_ok": True,
                                "results": [
                                    {
                                        "target": "tx_pool",
                                        "ok": True,
                                        "new_seeds_merged": merged_new_seeds,
                                        "new_seed_files": ["s1"] if merged_new_seeds else [],
                                    }
                                ],
                            },
                            False,
                            ["tx_pool"],
                        ),
                    ),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                    mock.patch("bitcoin_audit_worker.mutation_runner.extract_diff_changed_lines", return_value={"src/validation.cpp": {1, 2}}),
                    mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=fake_fc),
                ):
                    runner.run_job(
                        job_id=f"fc_{prefilter_complete}_{merged_new_seeds}",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        has_prod_cpp_changes=True,
                        suites=suites,
                        changed_files=changed_files,
                        candidate_tests={"fuzz": ["tx_pool", "other_t"]},
                        progress_cb=on_prog,
                    )
                return cov_details

            # Site 1 (prefilter complete) + Site 3 (post-smoke refresh when merged_new_seeds > 0)
            details_pf_and_refresh = _run_with_fc(
                prefilter_complete=True,
                merged_new_seeds=2,
                suites=["fuzz_smoke", "fuzz_coverage"],
                changed_files=["src/validation.cpp"],
            )
            self.assertEqual(
                details_pf_and_refresh,
                [
                    "1/2 reachable, diff=6/10 (60.0%)",
                    "1/2 reachable, diff=9/10 (90.0%)",
                ],
            )

            # Site 2 (prefilter_complete=False branch)
            details_incomplete = _run_with_fc(
                prefilter_complete=False,
                merged_new_seeds=0,
                suites=["fuzz_smoke", "fuzz_coverage"],
                changed_files=["src/validation.cpp"],
            )
            self.assertEqual(details_incomplete, ["0/2 reachable, diff=6/10 (60.0%)"])

    def test_pure_iwyu_cpp_fast_path_skips_heavy_suites_and_preserves_rigor(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _is_pure_iwyu_cpp_pr
        from bitcoin_audit_worker.git_sync import run_git

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            upstream.mkdir()
            run_git(["init", "-b", "main"], cwd=upstream)
            run_git(["config", "user.name", "Test"], cwd=upstream)
            run_git(["config", "user.email", "test@example.com"], cwd=upstream)

            (upstream / "src" / "policy").mkdir(parents=True)
            (upstream / "ci" / "test").mkdir(parents=True)
            (upstream / "test" / "functional").mkdir(parents=True)
            (upstream / "test" / "sanitizer_suppressions").mkdir(parents=True)
            (upstream / "src" / "policy" / "policy.h").write_text(
                "#include <vector>\n#include <unused.h>\nint CheckPolicy(int x);\n",
                encoding="utf-8",
            )
            (upstream / "src" / "bitcoin-tx.cpp").write_text(
                "#include <policy/policy.h>\nint main() { return 0; }\n",
                encoding="utf-8",
            )
            (upstream / "ci" / "test" / "03_test_script.sh").write_text("echo ok\n", encoding="utf-8")
            (upstream / "test" / "functional" / "feature_policy.py").write_text("def run(): pass\n", encoding="utf-8")
            (upstream / "CMakeLists.txt").write_text("project(bitcoin)\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "base"], cwd=upstream)
            base_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            # 1. Pure IWYU + scoped enum forward-decl + comment + ci/ script -> True
            (upstream / "src" / "policy" / "policy.h").write_text(
                "#include <vector>\n#include <cstdint>\nenum class TxoutType : uint8_t;\n// clean include\nint CheckPolicy(int x);\n",
                encoding="utf-8",
            )
            (upstream / "src" / "bitcoin-tx.cpp").write_text(
                "#include <policy/policy.h>\n#include <string>\nint main() { return 0; }\n",
                encoding="utf-8",
            )
            (upstream / "ci" / "test" / "03_test_script.sh").write_text("echo iwyu\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "pure iwyu"], cwd=upstream)
            iwyu_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            self.assertTrue(
                _is_pure_iwyu_cpp_pr(
                    upstream,
                    base_sha,
                    iwyu_sha,
                    ["src/policy/policy.h", "src/bitcoin-tx.cpp", "ci/test/03_test_script.sh"],
                )
            )
            # Docs-only (0 C++ files) -> False
            self.assertFalse(
                _is_pure_iwyu_cpp_pr(upstream, base_sha, iwyu_sha, ["ci/test/03_test_script.sh"])
            )

            # 2. Pure IWYU C++ + edited functional test -> True (helper allows test/functional/*.py)
            (upstream / "test" / "functional" / "feature_policy.py").write_text("def run(): return 1\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "iwyu plus func py"], cwd=upstream)
            iwyu_plus_func_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            self.assertTrue(
                _is_pure_iwyu_cpp_pr(
                    upstream,
                    base_sha,
                    iwyu_plus_func_sha,
                    [
                        "src/policy/policy.h",
                        "src/bitcoin-tx.cpp",
                        "test/functional/feature_policy.py",
                    ],
                )
            )

            # 3. CMakeLists.txt or sanitizer suppression edit fails safe -> False
            self.assertFalse(
                _is_pure_iwyu_cpp_pr(
                    upstream,
                    base_sha,
                    iwyu_sha,
                    ["src/policy/policy.h", "CMakeLists.txt"],
                )
            )
            self.assertFalse(
                _is_pure_iwyu_cpp_pr(
                    upstream,
                    base_sha,
                    iwyu_sha,
                    ["src/policy/policy.h", "test/sanitizer_suppressions/tsan"],
                )
            )

            # 4. Single executable C++ line change fails safe -> False
            (upstream / "src" / "bitcoin-tx.cpp").write_text(
                "#include <policy/policy.h>\n#include <string>\nint main() { return 1; }\n",
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "real logic change"], cwd=upstream)
            logic_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            run_git(["update-ref", "refs/pull/42/head", logic_sha], cwd=upstream)
            self.assertFalse(
                _is_pure_iwyu_cpp_pr(
                    upstream,
                    base_sha,
                    logic_sha,
                    ["src/policy/policy.h", "src/bitcoin-tx.cpp"],
                )
            )

            # 5. DynamicRunner.run_job integration: pure IWYU skips fuzz/valgrind/mutation/tsan/unedited-flake
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_enabled=True,
                fuzz_coverage_enabled=True,
                valgrind_fuzz_enabled=True,
                tsan_enabled=True,
                compile_matrix_enabled=False,
                clang_tidy_enabled=True,
                mutation_enabled=True,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            all_suites = [
                "ctest_all",
                "unit_stress",
                "functional_all",
                "flake_stress",
                "fuzz_smoke",
                "fuzz_coverage",
                "valgrind_fuzz",
                "mutation_test",
                "tsan_verify",
                "clang_tidy",
                "lint_check",
            ]

            def _run_case(case_id: str, head: str, changed: list[str]) -> tuple[dict, dict[str, int]]:
                calls = {
                    "build": 0,
                    "tidy": 0,
                    "ctest": 0,
                    "unit": 0,
                    "func": 0,
                    "flake": 0,
                    "tsan": 0,
                    "fuzz_cov": 0,
                    "fuzz_smoke": 0,
                    "valgrind": 0,
                    "mutation": 0,
                }

                def _b(*a, **kw):
                    calls["build"] += 1
                    return {"ran": True, "ok": True, "targets": list(kw.get("targets") or ["all"]), "elapsed_s": 0.1, "error_tail": ""}, False

                def _tidy(*a, **kw):
                    calls["tidy"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "warning_count": 0, "warnings": []}, False

                def _ctest(*a, **kw):
                    calls["ctest"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "total": 10, "passed": 10, "failed": 0, "failed_tests": []}, False

                def _unit(*a, **kw):
                    calls["unit"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "runs_per_suite": 5, "results": [{"suite": "policy_tests", "ok": True}]}, False

                def _func(*a, **kw):
                    calls["func"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "total": 1, "passed": 1, "skipped": 0, "failed": 0, "failed_tests": []}, False

                def _flake(*a, **kw):
                    calls["flake"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "runs_per_file": 5, "results": [{"test": "feature_policy.py", "ok": True}]}, False

                def _tsan(*a, **kw):
                    calls["tsan"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1}, False

                def _fc(*a, **kw):
                    calls["fuzz_cov"] += 1
                    return (
                        {
                            "ran": True,
                            "ok": True,
                            "timed_out": False,
                            "elapsed_s": 0.1,
                            "changed_lines_total": 1,
                            "changed_lines_covered": 1,
                            "coverage_pct": 100.0,
                            "targets_checked": ["tx_pool"],
                            "targets_reaching_changed_files": ["tx_pool"],
                            "targets_filtered_out": [],
                            "prefilter_complete": True,
                            "error": "",
                        },
                        {"src/bitcoin-tx.cpp": {3}},
                        False,
                    )

                def _fs(*a, **kw):
                    calls["fuzz_smoke"] += 1
                    return (
                        {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                        {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "seconds_per_target": 180, "results": [{"target": "tx_pool", "ok": True, "new_seeds_merged": 0, "new_seed_files": []}]},
                        False,
                        ["tx_pool"],
                    )

                def _vg(*a, **kw):
                    calls["valgrind"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "results": [{"target": "tx_pool", "ok": True}]}, False

                def _mut(*a, **kw):
                    calls["mutation"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "total_mutants": 1, "killed": 1, "survived": 0, "timeout": 0, "unviable": 0}, False

                with (
                    _sandbox_safe_file_transport(upstream, head),
                    mock.patch.object(runner, "_run_primary_build", side_effect=_b),
                    mock.patch.object(runner, "_run_ctest_all", side_effect=_ctest),
                    mock.patch.object(runner, "_run_unit_stress", side_effect=_unit),
                    mock.patch.object(runner, "_run_functional_all", side_effect=_func),
                    mock.patch.object(runner, "_run_flake_stress", side_effect=_flake),
                    mock.patch.object(runner, "_run_fuzz_smoke", side_effect=_fs),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy", side_effect=_tidy),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_tsan_verify", side_effect=_tsan),
                    mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=_fc),
                    mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz", side_effect=_vg),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test", side_effect=_mut),
                    mock.patch("bitcoin_audit_worker.mutation_runner.extract_diff_changed_lines", return_value={"src/bitcoin-tx.cpp": {3}}),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                ):
                    res = runner.run_job(
                        job_id=case_id,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head,
                        has_prod_cpp_changes=True,
                        suites=all_suites,
                        changed_files=changed,
                        candidate_tests={
                            "unit": ["policy_tests"],
                            "functional": ["feature_policy.py"],
                            "fuzz": ["tx_pool"],
                        },
                    )
                return res, calls

            # Case A: pure IWYU PR -> keeps build/tidy/ctest/unit/func, skips flake/tsan/fuzz/valgrind/mutation
            res_iwyu, calls_iwyu = _run_case(
                "iwyu_only",
                iwyu_sha,
                ["src/policy/policy.h", "src/bitcoin-tx.cpp", "ci/test/03_test_script.sh"],
            )
            self.assertTrue(res_iwyu["all_passed"])
            self.assertTrue(res_iwyu["iwyu_fast_path"])
            self.assertEqual(calls_iwyu["build"], 1)
            self.assertEqual(calls_iwyu["tidy"], 1)
            self.assertEqual(calls_iwyu["ctest"], 1)
            self.assertEqual(calls_iwyu["unit"], 1)
            self.assertEqual(calls_iwyu["func"], 1)
            self.assertEqual(calls_iwyu["flake"], 0)
            self.assertEqual(calls_iwyu["tsan"], 0)
            self.assertEqual(calls_iwyu["fuzz_cov"], 0)
            self.assertEqual(calls_iwyu["fuzz_smoke"], 0)
            self.assertEqual(calls_iwyu["valgrind"], 0)
            self.assertEqual(calls_iwyu["mutation"], 0)

            # Case B: pure IWYU C++ + edited test/functional/*.py -> still runs flake_stress
            res_iwyu_func, calls_iwyu_func = _run_case(
                "iwyu_plus_func",
                iwyu_plus_func_sha,
                ["src/policy/policy.h", "src/bitcoin-tx.cpp", "test/functional/feature_policy.py"],
            )
            self.assertTrue(res_iwyu_func["all_passed"])
            self.assertTrue(res_iwyu_func["iwyu_fast_path"])
            self.assertEqual(calls_iwyu_func["flake"], 1)
            self.assertEqual(calls_iwyu_func["fuzz_smoke"], 0)
            self.assertEqual(calls_iwyu_func["mutation"], 0)

            # Case C: real logic edit -> full suite runs normally
            res_logic, calls_logic = _run_case(
                "real_logic",
                logic_sha,
                ["src/policy/policy.h", "src/bitcoin-tx.cpp"],
            )
            self.assertTrue(res_logic["all_passed"])
            self.assertFalse(res_logic["iwyu_fast_path"])
            self.assertEqual(calls_logic["flake"], 1)
            self.assertEqual(calls_logic["tsan"], 1)
            self.assertEqual(calls_logic["fuzz_cov"], 1)
            self.assertEqual(calls_logic["fuzz_smoke"], 1)
            self.assertEqual(calls_logic["valgrind"], 1)
            self.assertEqual(calls_logic["mutation"], 1)

    def test_flake_jobs_config_defaults_and_override(self) -> None:
        # Unset WORKER_FLAKE_JOBS -> defaults to min(2, functional_jobs)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WORKER_FLAKE_JOBS", None)
            cfg_normal = parse_args(["--functional-jobs", "6"])
            self.assertIsNone(cfg_normal.flake_jobs)
            self.assertEqual(cfg_normal.to_dynamic_config().flake_jobs, 2)

            cfg_low = parse_args(["--functional-jobs", "1"])
            self.assertIsNone(cfg_low.flake_jobs)
            self.assertEqual(cfg_low.to_dynamic_config().flake_jobs, 1)

            cfg_explicit = parse_args(["--functional-jobs", "3", "--flake-jobs", "4"])
            self.assertEqual(cfg_explicit.flake_jobs, 4)
            self.assertEqual(cfg_explicit.to_dynamic_config().flake_jobs, 4)

        with mock.patch.dict(os.environ, {"WORKER_FLAKE_JOBS": "3"}, clear=False):
            cfg_env = parse_args(["--functional-jobs", "6"])
            self.assertEqual(cfg_env.flake_jobs, 3)
            self.assertEqual(cfg_env.to_dynamic_config().flake_jobs, 3)

        with mock.patch.dict(os.environ, {"WORKER_FLAKE_JOBS": ""}, clear=False):
            cfg_blank = parse_args(["--functional-jobs", "3"])
            self.assertIsNone(cfg_blank.flake_jobs)
            self.assertEqual(cfg_blank.to_dynamic_config().flake_jobs, 2)

    def test_flake_stress_round_robin_timeout_scaling_and_oom_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            func_dir = wt / "test" / "functional"
            func_dir.mkdir(parents=True)
            script_names = [f"feature_s{i}.py" for i in range(6)]
            for s in script_names:
                (func_dir / s).write_text("print('ok')\n", encoding="utf-8")
            build = root / "build"
            (build / "test" / "functional").mkdir(parents=True)
            (build / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                flake_runs=2,
                flake_jobs=2,
                flake_timeout_s=600.0,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))
            changed = [f"test/functional/{s}" for s in script_names]

            # 1. Round-robin ordering + proportional timeout scaling (6 scripts -> 1080s) + OOM retry at jobs=1
            seen_cmds: list[list[str]] = []
            seen_timeouts: list[float] = []

            def _oom_then_pass(cmd, **kwargs):
                seen_cmds.append(list(cmd))
                seen_timeouts.append(float(kwargs["timeout_s"]))
                if len(seen_cmds) == 1:
                    out = (
                        "1/12 - feature_s0.py passed, Duration: 2 s\n"
                        "[OOM-GUARD] Terminated subprocess group (pgid=42): host_avail=1900MB\n"
                    )
                    return OOM_GUARD_RETURN_CODE, out, False, 12.0
                for arg in cmd:
                    if isinstance(arg, str) and arg.startswith("--resultsfile="):
                        csv_p = Path(arg.split("=", 1)[1])
                        rows = ["TEST,STATUS,DURATION\n"]
                        for s in script_names:
                            rows.append(f"{s},Passed,2\n")
                            rows.append(f"{s},Passed,2\n")
                        csv_p.write_text("".join(rows), encoding="utf-8")
                return 0, "ALL PASSED", False, 20.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=_oom_then_pass),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.wait_for_host_memory",
                    return_value=(True, ""),
                ) as mock_wait,
            ):
                res, timed_out = runner._run_flake_stress(wt, changed, "joboom1", time.monotonic() + 3000.0)

            self.assertFalse(timed_out)
            self.assertTrue(res["ok"])
            self.assertFalse(res["oom_guarded"])
            self.assertEqual(res["failure_tail"], "")
            self.assertEqual(len(seen_cmds), 2)
            self.assertIn("--jobs=2", seen_cmds[0])
            self.assertIn("--jobs=1", seen_cmds[1])
            self.assertEqual(mock_wait.call_count, 1)
            # Round-robin order: [s0, s1, ..., s5, s0, s1, ..., s5]
            self.assertEqual(seen_cmds[0][-12:], script_names + script_names)
            # 6 scripts * 180s = 1080s (> flat 600s)
            self.assertGreaterEqual(seen_timeouts[0], 1080.0)
            self.assertEqual(res["elapsed_s"], 32.0)

            # 2. If a real test failure occurred before OOM-GUARD, do NOT retry (never swallow a flake)
            calls_with_fail = 0

            def _fail_before_oom(cmd, **kwargs):
                nonlocal calls_with_fail
                calls_with_fail += 1
                out = (
                    "1/12 - feature_s0.py passed, Duration: 2 s\n"
                    "2/12 - feature_s1.py failed, Duration: 5 s\n"
                    "[OOM-GUARD] Terminated subprocess group (pgid=99): host_avail=1900MB\n"
                )
                return OOM_GUARD_RETURN_CODE, out, False, 10.0

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=_fail_before_oom):
                res_fail, _ = runner._run_flake_stress(wt, changed, "joboom2", time.monotonic() + 3000.0)

            self.assertEqual(calls_with_fail, 1)
            self.assertFalse(res_fail["ok"])
            self.assertTrue(res_fail["oom_guarded"])
            self.assertIn("[OOM-GUARD]", res_fail["failure_tail"])
            by_test = {r["test"]: r for r in res_fail["results"]}
            self.assertEqual(by_test["feature_s0.py"]["passed"], 1)
            self.assertEqual(by_test["feature_s1.py"]["failed"], 1)

            # 3. Persistent OOM-GUARD preserves passed-script innocence & concise Discord detail
            def _persistent_oom(cmd, **kwargs):
                lines = [
                    "1/12 - feature_s0.py passed, Duration: 2 s",
                    "2/12 - feature_s0.py passed, Duration: 2 s",
                    *(f"filler line {i} " + ("x" * 60) for i in range(25)),
                    "3/12 - feature_s1.py passed, Duration: 15 s",
                    "[OOM-GUARD] Terminated subprocess group (pgid=777): host_avail=1952MB < reserve=2048MB",
                ]
                return OOM_GUARD_RETURN_CODE, "\n".join(lines) + "\n", False, 15.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=_persistent_oom),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.wait_for_host_memory",
                    return_value=(True, ""),
                ),
            ):
                res_oom, _ = runner._run_flake_stress(wt, changed, "joboom3", time.monotonic() + 3000.0)

            self.assertFalse(res_oom["ok"])
            self.assertTrue(res_oom["oom_guarded"])
            by_test_oom = {r["test"]: r for r in res_oom["results"]}
            # feature_s0.py completed 2/2 passes -> must NOT carry failure_tail
            self.assertEqual(by_test_oom["feature_s0.py"]["passed"], 2)
            self.assertEqual(by_test_oom["feature_s0.py"]["failure_tail"], "")
            # feature_s1.py only completed 1/2 -> marked incomplete with tail
            self.assertEqual(by_test_oom["feature_s1.py"]["passed"], 1)
            self.assertIn("[OOM-GUARD]", by_test_oom["feature_s1.py"]["failure_tail"])

            # _build_failure_summary tags [OOM-GUARD] and _extract_oom_guard_detail keeps [OOM-GUARD] up front
            summary = _build_failure_summary(
                status="failed",
                error="",
                build={"ok": True},
                fuzz_build={"ran": False, "ok": True},
                suites={"flake_stress": res_oom},
            )
            self.assertEqual(summary, "flake_stress aborted by [OOM-GUARD]")

            detail = DynamicJobManager._extract_oom_guard_detail(
                {
                    "failure_summary": summary,
                    "suites": {"flake_stress": res_oom},
                }
            )
            self.assertLessEqual(len(detail), 850)
            self.assertTrue(detail.startswith("flake_stress: [OOM-GUARD] Terminated subprocess group (pgid=777)"))
            self.assertIn("feature_s1.py passed", detail)

    def test_fuzz_coverage_post_merge_refresh_unions_prefilter_and_preserves_deferred_cap(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _merge_fuzz_coverage_refresh

        changed_lines = {
            "src/bitcoind.cpp": {10, 20, 30, 40},
            "src/init.cpp": {5},
        }
        prefilter_res = {
            "ran": True,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 12.5,
            "changed_lines_total": 5,
            "changed_lines_covered": 2,
            "coverage_pct": 40.0,
            "uncovered_hunks": [
                {"file": "src/bitcoind.cpp", "lines": [30, 40]},
                {"file": "src/init.cpp", "lines": [5]},
            ],
            "targets_checked": ["t1", "t2", "t3"],
            "targets_reaching_changed_files": ["t1", "t2"],
            "targets_filtered_out": ["t3"],
            "targets_pinned": ["t1"],
            "targets_deferred_by_cap": ["t2"],
            "target_hits": {"t1": 1, "t2": 1, "t3": 0},
            "prefilter_complete": True,
            "error": "",
        }
        # Pre-filter covered line 10 (from t1) and line 20 (from deferred target t2).
        prefilter_lines = {"src/bitcoind.cpp": {10, 20}}

        # Post-merge refresh ran only capped target t1 (discovered new line 30, missed t2's line 20).
        post_res = {
            "ran": True,
            "ok": True,
            "timed_out": False,
            "elapsed_s": 4.25,
            "changed_lines_total": 5,
            "changed_lines_covered": 2,
            "coverage_pct": 40.0,
            "uncovered_hunks": [
                {"file": "src/bitcoind.cpp", "lines": [20, 40]},
                {"file": "src/init.cpp", "lines": [5]},
            ],
            "error": "",
        }
        post_lines = {"src/bitcoind.cpp": {10, 30}}

        merged_res, merged_lines = _merge_fuzz_coverage_refresh(
            prefilter_res,
            prefilter_lines,
            post_res,
            post_lines,
            changed_lines,
        )
        # Union preserves deferred target t2's hit (20) AND adds post-merge hit (30) -> 3/5 (60.0%)
        self.assertEqual(merged_lines, {"src/bitcoind.cpp": {10, 20, 30}})
        self.assertEqual(merged_res["changed_lines_total"], 5)
        self.assertEqual(merged_res["changed_lines_covered"], 3)
        self.assertEqual(merged_res["coverage_pct"], 60.0)
        self.assertEqual(
            merged_res["uncovered_hunks"],
            [
                {"file": "src/bitcoind.cpp", "lines": [40]},
                {"file": "src/init.cpp", "lines": [5]},
            ],
        )
        self.assertEqual(merged_res["targets_deferred_by_cap"], ["t2"])
        self.assertEqual(merged_res["targets_checked"], ["t1", "t2", "t3"])
        self.assertEqual(merged_res["targets_filtered_out"], ["t3"])
        self.assertAlmostEqual(merged_res["elapsed_s"], 16.75, places=3)

        # Even if post-merge only hit 1 line (simulating PR #56 dip from 2 -> 1), union stays >= 2
        post_dip_res = dict(post_res, changed_lines_covered=1, coverage_pct=20.0)
        merged_dip, _ = _merge_fuzz_coverage_refresh(
            prefilter_res,
            prefilter_lines,
            post_dip_res,
            {"src/bitcoind.cpp": {10}},
            changed_lines,
        )
        self.assertEqual(merged_dip["changed_lines_covered"], 2)
        self.assertEqual(merged_dip["coverage_pct"], 40.0)
        self.assertEqual(merged_dip["targets_deferred_by_cap"], ["t2"])

        # Empty prefilter_lines (e.g. prefilter export aborted) preserves post_res metrics as-is
        merged_no_pre, merged_no_pre_lines = _merge_fuzz_coverage_refresh(
            prefilter_res,
            {},
            post_res,
            post_lines,
            changed_lines,
        )
        self.assertEqual(merged_no_pre["changed_lines_covered"], 2)
        self.assertEqual(merged_no_pre["targets_deferred_by_cap"], ["t2"])
        self.assertEqual(merged_no_pre_lines, {"src/bitcoind.cpp": {10, 30}})

    def test_fuzz_coverage_refresh_includes_uncovered_prefilter_target_and_skips_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                idle_fuzz_enabled=False,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            # Case 1: coinselection (new seeds) + timed_out_t (not in target_hits -> uncovered in prefilter)
            # are refreshed, while unchanged already-covered sqlite_direct is skipped.
            pre_partial = {
                "ran": True,
                "ok": True,
                "timed_out": True,
                "elapsed_s": 5.0,
                "changed_lines_total": 4,
                "changed_lines_covered": 2,
                "coverage_pct": 50.0,
                "uncovered_hunks": [{"file": "src/validation.cpp", "lines": [3, 4]}],
                "targets_checked": ["coinselection", "sqlite_direct", "timed_out_t"],
                "targets_reaching_changed_files": ["coinselection", "sqlite_direct", "timed_out_t"],
                "targets_filtered_out": [],
                "target_hits": {"coinselection": 2, "sqlite_direct": 1},
                "prefilter_complete": True,
                "error": "",
            }
            post_subset = {
                "ran": True,
                "ok": True,
                "timed_out": False,
                "elapsed_s": 2.0,
                "changed_lines_total": 4,
                "changed_lines_covered": 2,
                "coverage_pct": 50.0,
                "uncovered_hunks": [{"file": "src/validation.cpp", "lines": [2, 4]}],
                "error": "",
            }
            cov_calls: list[list[str]] = []

            def fake_cov(wt, targets, changed_lines_by_file, config, **kwargs):
                cov_calls.append(list(targets))
                if len(cov_calls) == 1:
                    # Pre-filter covered line 1 (coinselection) and line 2 (sqlite_direct).
                    return dict(pre_partial), {"src/validation.cpp": {1, 2}}, True
                # Refresh runs coinselection + timed_out_t, covering lines 1 and 3 (not line 2).
                return dict(post_subset), {"src/validation.cpp": {1, 3}}, False

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch(
                    "bitcoin_audit_worker.mutation_runner.extract_diff_changed_lines",
                    return_value={"src/validation.cpp": {1, 2, 3, 4}},
                ),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 1.0, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 10,
                            "elapsed_s": 2.0,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [
                                {"target": "coinselection", "ok": True, "new_seeds_merged": 2},
                                {"target": "sqlite_direct", "ok": True, "new_seeds_merged": 0},
                                {"target": "timed_out_t", "ok": True, "new_seeds_merged": 0},
                            ],
                        },
                        False,
                        ["coinselection", "sqlite_direct", "timed_out_t"],
                    ),
                ),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=fake_cov),
            ):
                res = runner.run_job(
                    job_id="pf_subset",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "fuzz_coverage"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["coinselection", "sqlite_direct", "timed_out_t"]},
                )

            self.assertEqual(res["status"], "completed")
            self.assertEqual(len(cov_calls), 2)
            self.assertEqual(cov_calls[1], ["coinselection", "timed_out_t"])
            # Union keeps sqlite_direct's pre-filter hit (line 2) AND adds post-merge hit (line 3) -> 3/4
            self.assertEqual(res["suites"]["fuzz_coverage"]["changed_lines_covered"], 3)
            self.assertEqual(res["suites"]["fuzz_coverage"]["coverage_pct"], 75.0)

            # Case 2: if pre-filter merged export failed (empty prefilter_cov_lines + error),
            # post-merge refresh re-runs ALL surviving targets so no coverage is lost.
            cov_calls.clear()
            pre_export_err = {
                **pre_partial,
                "changed_lines_total": 0,
                "changed_lines_covered": 0,
                "coverage_pct": 0.0,
                "target_hits": {"coinselection": 2, "sqlite_direct": 1},
                "error": "llvm-cov export failed (rc=1)",
            }

            def fake_cov_err(wt, targets, changed_lines_by_file, config, **kwargs):
                cov_calls.append(list(targets))
                if len(cov_calls) == 1:
                    return dict(pre_export_err), {}, False
                return dict(post_subset), {"src/validation.cpp": {1, 2, 3}}, False

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch(
                    "bitcoin_audit_worker.mutation_runner.extract_diff_changed_lines",
                    return_value={"src/validation.cpp": {1, 2, 3, 4}},
                ),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 1.0, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 10,
                            "elapsed_s": 2.0,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [
                                {"target": "coinselection", "ok": True, "new_seeds_merged": 1},
                                {"target": "sqlite_direct", "ok": True, "new_seeds_merged": 0},
                            ],
                        },
                        False,
                        ["coinselection", "sqlite_direct"],
                    ),
                ),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=fake_cov_err),
            ):
                runner.run_job(
                    job_id="pf_err_refresh",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "fuzz_coverage"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["coinselection", "sqlite_direct"]},
                )
            self.assertEqual(len(cov_calls), 2)
            self.assertEqual(cov_calls[1], ["coinselection", "sqlite_direct"])

            # Case 3: prefilter_complete=True with empty target_hits={} (all per-target reachability
            # checks timed out/uncertain while merged export produced lines) refreshes ALL surviving targets.
            cov_calls.clear()
            pre_empty_hits = {
                **pre_partial,
                "target_hits": {},
                "prefilter_complete": True,
                "error": "",
            }

            def fake_cov_empty_hits(wt, targets, changed_lines_by_file, config, **kwargs):
                cov_calls.append(list(targets))
                if len(cov_calls) == 1:
                    return dict(pre_empty_hits), {"src/validation.cpp": {1}}, False
                return dict(post_subset), {"src/validation.cpp": {1, 2}}, False

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch(
                    "bitcoin_audit_worker.mutation_runner.extract_diff_changed_lines",
                    return_value={"src/validation.cpp": {1, 2, 3, 4}},
                ),
                mock.patch.object(
                    runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 1.0, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 10,
                            "elapsed_s": 2.0,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [
                                {"target": "coinselection", "ok": True, "new_seeds_merged": 1},
                                {"target": "sqlite_direct", "ok": True, "new_seeds_merged": 0},
                            ],
                        },
                        False,
                        ["coinselection", "sqlite_direct"],
                    ),
                ),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=fake_cov_empty_hits),
            ):
                runner.run_job(
                    job_id="pf_empty_hits_refresh",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "fuzz_coverage"],
                    changed_files=["src/validation.cpp"],
                    candidate_tests={"fuzz": ["coinselection", "sqlite_direct"]},
                )
            self.assertEqual(len(cov_calls), 2)
            self.assertEqual(cov_calls[1], ["coinselection", "sqlite_direct"])

    def test_cmake_primary_and_fuzz_builds_oom_guard_retry_and_warning_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir(parents=True)
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=6,
                min_host_free_ram_gb=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            # 1. Primary build hits OOM-GUARD at -j 6 -> retries at -j 2 and merges diff_warnings
            seen_build_cmds: list[list[str]] = []

            def fake_primary_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    seen_build_cmds.append(cmd_list)
                    if len(seen_build_cmds) == 1:
                        return (
                            OOM_GUARD_RETURN_CODE,
                            "src/validation.cpp:10:5: warning: unused local [-Wunused]\n"
                            "[OOM-GUARD] Terminated subprocess group (pgid=111): child_rss=29000MB\n",
                            False,
                            3.0,
                        )
                    return (
                        0,
                        "src/validation.cpp:10:5: warning: unused local [-Wunused]\n"
                        "src/validation.cpp:25:9: warning: sign compare [-Wsign-compare]\n",
                        False,
                        2.0,
                    )
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_primary_oom_then_ok),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value="80.0%"),
            ):
                b_res, b_to = runner._run_primary_build(
                    wt,
                    ["src/validation.cpp"],
                    targets=["all"],
                    deadline=time.monotonic() + 300.0,
                )

            self.assertFalse(b_to)
            self.assertTrue(b_res["ok"])
            self.assertFalse(b_res["oom_guarded"])
            self.assertEqual(b_res["error_tail"], "")
            self.assertEqual(len(seen_build_cmds), 2)
            self.assertEqual(seen_build_cmds[0][-2:], ["-j", "6"])
            self.assertEqual(seen_build_cmds[1][-2:], ["-j", "2"])
            m_wait.assert_called_once()
            self.assertEqual(
                b_res["diff_warnings"],
                [
                    "src/validation.cpp:10:5: warning: unused local [-Wunused]",
                    "src/validation.cpp:25:9: warning: sign compare [-Wsign-compare]",
                ],
            )

            # 2. Primary build persistent OOM surfaces oom_guarded=True and failure summary
            seen_build_cmds.clear()

            def fake_primary_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    seen_build_cmds.append(cmd_list)
                    return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated subprocess group\n", False, 1.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_primary_always_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
            ):
                b_oom, _ = runner._run_primary_build(
                    wt,
                    ["src/validation.cpp"],
                    targets=["all"],
                    deadline=time.monotonic() + 300.0,
                )
            self.assertFalse(b_oom["ok"])
            self.assertTrue(b_oom["oom_guarded"])
            self.assertEqual(len(seen_build_cmds), 2)
            self.assertEqual(
                _build_failure_summary(
                    status="failed",
                    error="",
                    build=b_oom,
                    fuzz_build={"ran": False, "ok": True},
                    suites={},
                ),
                "primary build aborted by [OOM-GUARD]",
            )

            # 3. Normal compile error (rc=1) or build_jobs=1 or wait_for_host_memory=False must NOT retry
            seen_build_cmds.clear()

            def fake_compile_err(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    seen_build_cmds.append(cmd_list)
                    return 1, "src/validation.cpp:1:1: error: bad syntax\n", False, 0.5
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_compile_err),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_wait_no,
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
            ):
                b_err, _ = runner._run_primary_build(wt, ["src/validation.cpp"], targets=["all"], deadline=time.monotonic() + 300.0)
            self.assertFalse(b_err["ok"])
            self.assertFalse(b_err["oom_guarded"])
            self.assertEqual(len(seen_build_cmds), 1)
            m_wait_no.assert_not_called()

            seen_build_cmds.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_primary_always_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(False, "[OOM-GUARD] low")),
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
            ):
                b_nowait, _ = runner._run_primary_build(wt, [], targets=["all"], deadline=time.monotonic() + 300.0)
            self.assertFalse(b_nowait["ok"])
            self.assertTrue(b_nowait["oom_guarded"])
            self.assertEqual(len(seen_build_cmds), 1)

            cfg_j1 = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=1,
            )
            runner_j1 = DynamicRunner(cfg_j1, GitCloneManager(root / "clone"))
            seen_build_cmds.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_primary_always_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_wait_j1,
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
            ):
                b_j1, _ = runner_j1._run_primary_build(wt, [], targets=["all"], deadline=time.monotonic() + 300.0)
            self.assertFalse(b_j1["ok"])
            self.assertTrue(b_j1["oom_guarded"])
            self.assertEqual(len(seen_build_cmds), 1)
            m_wait_j1.assert_not_called()

            # 4. Fuzz build steps down -j 2 -> -j 1 on OOM-GUARD and recovers
            cfg_j2 = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=2,
            )
            runner_j2 = DynamicRunner(cfg_j2, GitCloneManager(root / "clone"))
            fuzz_cmds: list[list[str]] = []

            def fake_fuzz_build(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    fuzz_cmds.append(cmd_list)
                    if len(fuzz_cmds) == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated subprocess group\n", False, 1.0
                    return 0, "[100/100] Linking bin/fuzz\n", False, 1.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fuzz_build),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_fwait,
            ):
                fb_res, fb_to = runner_j2._run_fuzz_build(wt, deadline=time.monotonic() + 300.0)
            self.assertFalse(fb_to)
            self.assertTrue(fb_res["ok"])
            self.assertFalse(fb_res["oom_guarded"])
            self.assertEqual(len(fuzz_cmds), 2)
            self.assertEqual(fuzz_cmds[0][-2:], ["-j", "2"])
            self.assertEqual(fuzz_cmds[1][-2:], ["-j", "1"])
            m_fwait.assert_called_once()

            # 5. Optional warm-up tree build (_build_optional_tree) steps down -j 6 -> -j 2 on OOM-GUARD
            opt_cmds: list[list[str]] = []

            def fake_opt_build(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"]:
                    opt_cmds.append(cmd_list)
                    if len(opt_cmds) == 1:
                        return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated warmup build\n", False, 1.0
                    return 0, "", False, 1.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_opt_build),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_owait,
            ):
                runner._build_optional_tree(
                    root / "build-cov",
                    ["cmake", "-S", str(wt), "-B", str(root / "build-cov")],
                    label="cov",
                    deadline=time.monotonic() + 300.0,
                )
            self.assertEqual(len(opt_cmds), 2)
            self.assertEqual(opt_cmds[0][-2:], ["-j", "6"])
            self.assertEqual(opt_cmds[1][-2:], ["-j", "2"])
            m_owait.assert_called_once()

    def test_ctest_all_oom_guard_retry_and_no_retry_on_real_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir(parents=True)
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                ctest_jobs=8,
                min_host_free_ram_gb=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            # 1. OOM-GUARD at -j8 with 0 failures -> waits and retries at -j2 and passes
            seen_cmds: list[list[str]] = []

            def fake_ctest_oom_then_pass(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                seen_cmds.append(list(cmd))
                if len(seen_cmds) == 1:
                    lines = [
                        "1/4 Test #1: a_tests ..........................   Passed    0.20 sec\n",
                        "[OOM-GUARD] Terminated subprocess group (pgid=55): host_avail=1800MB\n",
                    ]
                    if on_line is not None:
                        for ln in lines:
                            on_line(ln)
                    return OOM_GUARD_RETURN_CODE, "".join(lines), False, 2.0
                out = "100% tests passed, 0 tests failed out of 4\n"
                return 0, out, False, 1.5

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ctest_oom_then_pass),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
            ):
                res_ok, to_ok = runner._run_ctest_all(wt, time.monotonic() + 300.0, job_tag="ct_ok")

            self.assertFalse(to_ok)
            self.assertTrue(res_ok["ok"])
            self.assertFalse(res_ok["oom_guarded"])
            self.assertEqual(res_ok["passed"], 4)
            self.assertEqual(res_ok["total"], 4)
            self.assertEqual(res_ok["elapsed_s"], 3.5)
            self.assertEqual(len(seen_cmds), 2)
            self.assertIn("-j8", seen_cmds[0])
            self.assertIn("-j2", seen_cmds[1])
            m_wait.assert_called_once()

            # 2. Real test failure BEFORE OOM-GUARD must NOT retry (even when mock ignores on_line)
            fail_calls = 0

            def fake_ctest_fail_then_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal fail_calls
                fail_calls += 1
                out = (
                    "1/4 Test #1: a_tests ..........................   Passed    0.20 sec\n"
                    "2/4 Test #2: bad_tests ........................***Failed    0.30 sec\n"
                    "[OOM-GUARD] Terminated subprocess group (pgid=56)\n"
                )
                return OOM_GUARD_RETURN_CODE, out, False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ctest_fail_then_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_wait_fail,
            ):
                res_fail, _ = runner._run_ctest_all(wt, time.monotonic() + 300.0, job_tag="ct_fail")

            self.assertEqual(fail_calls, 1)
            m_wait_fail.assert_not_called()
            self.assertFalse(res_fail["ok"])
            self.assertTrue(res_fail["oom_guarded"])
            self.assertEqual(res_fail["failed"], 1)
            self.assertIn("bad_tests", res_fail["failed_tests"])

            # 2b. CTest ***Not Run failure before OOM-GUARD must also NOT retry
            not_run_calls = 0

            def fake_ctest_not_run_then_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                nonlocal not_run_calls
                not_run_calls += 1
                lines = [
                    "1/4 Test #1: a_tests ..........................   Passed    0.20 sec\n",
                    "2/4 Test #2: missing_bin ......................***Not Run    0.00 sec\n",
                    "[OOM-GUARD] Terminated subprocess group (pgid=58)\n",
                ]
                if on_line is not None:
                    for ln in lines:
                        on_line(ln)
                return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ctest_not_run_then_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_wait_nr,
            ):
                res_nr, _ = runner._run_ctest_all(wt, time.monotonic() + 300.0, job_tag="ct_nr")

            self.assertEqual(not_run_calls, 1)
            m_wait_nr.assert_not_called()
            self.assertFalse(res_nr["ok"])
            self.assertEqual(res_nr["failed"], 1)
            self.assertIn("missing_bin", res_nr["failed_tests"])

            # 3. Persistent OOM-GUARD surfaces oom_guarded=True and failure summary
            persist_cmds: list[list[str]] = []

            def fake_ctest_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                persist_cmds.append(list(cmd))
                out = "[OOM-GUARD] Terminated subprocess group (pgid=57): child_rss=29500MB\n"
                return OOM_GUARD_RETURN_CODE, out, False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ctest_always_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_oom, _ = runner._run_ctest_all(wt, time.monotonic() + 300.0, job_tag="ct_oom")

            self.assertEqual(len(persist_cmds), 2)
            self.assertFalse(res_oom["ok"])
            self.assertTrue(res_oom["oom_guarded"])
            self.assertEqual(
                _build_failure_summary(
                    status="failed",
                    error="",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={"ctest_all": res_oom},
                ),
                "ctest_all aborted by [OOM-GUARD]",
            )

    def test_functional_all_oom_guard_retry_candidate_skip_multi_variant_and_single_dbcrash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            build = root / "build"
            gcc_build = root / "build-gcc"
            (build / "test" / "functional").mkdir(parents=True)
            (gcc_build / "test" / "functional").mkdir(parents=True)
            (gcc_build / "bin").mkdir(parents=True)
            (gcc_build / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")
            (gcc_build / "bin" / "bitcoind").write_text("", encoding="utf-8")
            (build / "test" / "functional" / "test_runner.py").write_text(
                "BASE_SCRIPTS = [\n"
                "    'feature_a.py',\n"
                "    'feature_skip.py',\n"
                "    'feature_b.py',\n"
                "    'feature_multi.py',\n"
                "    'feature_multi.py --v2transport',\n"
                "    'wallet_desc.py --descriptors',\n"
                "]\n"
                "EXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            wt.mkdir(parents=True)

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                gcc_build_dir=gcc_build,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                functional_jobs=5,
                min_host_free_ram_gb=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            # 1. Candidate scope with GCC dbcrash offload:
            #    asan_func_jobs = 5 - 1 = 4 -> retry_jobs = 2; skips exact single-variant feature_a & feature_skip,
            #    re-runs multi-variant feature_multi, flag-variant wallet_desc, and unfinished feature_b,
            #    uses fresh retry tmpdirprefix/resultsfile, and never re-launches GCC dbcrash thread.
            asan_cmds: list[list[str]] = []
            gcc_calls = 0

            def fake_func_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                nonlocal gcc_calls
                cmd_list = list(cmd)
                if "build-gcc" in str(cmd_list[1]):
                    gcc_calls += 1
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text(
                        "TEST,STATUS,DURATION\nfeature_dbcrash.py,Passed,2.0\nALL,Passed,2.0\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 2.0

                asan_cmds.append(cmd_list)
                if len(asan_cmds) == 1:
                    lines = [
                        "1/6 - feature_a.py passed, 1 s\n",
                        "2/6 - feature_skip.py skipped, 0 s\n",
                        "3/6 - feature_multi.py passed, 1 s\n",
                        "4/6 - wallet_desc.py --descriptors passed, 1 s\n",
                        "[OOM-GUARD] Terminated subprocess group (pgid=81): host_avail=1900MB\n",
                    ]
                    if on_line is not None:
                        for ln in lines:
                            on_line(ln)
                    return OOM_GUARD_RETURN_CODE, "".join(lines), False, 5.0

                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                Path(res_arg.split("=", 1)[1]).write_text(
                    "TEST,STATUS,DURATION\n"
                    "feature_multi.py,Passed,1.0\n"
                    "feature_multi.py --v2transport,Passed,1.0\n"
                    "wallet_desc.py --descriptors,Passed,1.0\n"
                    "feature_b.py,Passed,1.0\n"
                    "ALL,Passed,4.0\n",
                    encoding="utf-8",
                )
                return 0, "ALL Passed\n", False, 4.0

            cand_scripts = [
                "feature_a.py",
                "feature_skip.py",
                "feature_multi.py",
                "wallet_desc.py",
                "feature_b.py",
            ]
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_func_subproc),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_wait,
            ):
                res_ok, to_ok = runner._run_functional_all(
                    wt,
                    "func_oom_1",
                    time.monotonic() + 300.0,
                    changed_files=["src/txdb.cpp"],
                    gcc_build_ready=True,
                    candidate_scripts=cand_scripts,
                    scope="candidate",
                )

            self.assertFalse(to_ok)
            self.assertTrue(res_ok["ok"])
            self.assertFalse(res_ok["oom_guarded"])
            self.assertEqual(gcc_calls, 1)
            m_wait.assert_called_once()
            self.assertEqual(len(asan_cmds), 2)
            self.assertIn("--jobs=4", asan_cmds[0])
            self.assertIn("--jobs=2", asan_cmds[1])
            tmp1 = next(a for a in asan_cmds[0] if a.startswith("--tmpdirprefix="))
            tmp2 = next(a for a in asan_cmds[1] if a.startswith("--tmpdirprefix="))
            csv1 = next(a for a in asan_cmds[0] if a.startswith("--resultsfile="))
            csv2 = next(a for a in asan_cmds[1] if a.startswith("--resultsfile="))
            self.assertNotEqual(tmp1, tmp2)
            self.assertNotEqual(csv1, csv2)
            # Only exact single-variant feature_a.py and feature_skip.py were skipped on retry
            self.assertEqual(asan_cmds[1][-3:], ["feature_multi.py", "wallet_desc.py", "feature_b.py"])
            self.assertNotIn("feature_a.py", asan_cmds[1])
            self.assertNotIn("feature_skip.py", asan_cmds[1])
            # Merged totals: 1 (feature_a) + 4 (attempt 2) + 1 (gcc dbcrash) = 6 passed, 1 skipped, 0 failed
            self.assertEqual(res_ok["passed"], 6)
            self.assertEqual(res_ok["skipped"], 1)
            self.assertEqual(res_ok["skipped_tests"], ["feature_skip.py"])
            self.assertEqual(res_ok["failed"], 0)
            self.assertEqual(res_ok["total"], 7)

            # 2. Teardown OOM after all candidate scripts already printed passed:
            #    must NOT pass empty script list to test_runner.py (would trigger full suite!) and no double-count.
            td_cmds: list[list[str]] = []

            def fake_teardown_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                td_cmds.append(cmd_list)
                if len(td_cmds) == 1:
                    out = (
                        "1/2 - feature_a.py passed, 1 s\n"
                        "2/2 - feature_b.py passed, 1 s\n"
                        "[OOM-GUARD] Terminated subprocess group during teardown\n"
                    )
                    return OOM_GUARD_RETURN_CODE, out, False, 2.0
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                Path(res_arg.split("=", 1)[1]).write_text(
                    "TEST,STATUS,DURATION\nfeature_a.py,Passed,1.0\nfeature_b.py,Passed,1.0\nALL,Passed,2.0\n",
                    encoding="utf-8",
                )
                return 0, "ALL Passed\n", False, 2.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_teardown_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_td, _ = runner._run_functional_all(
                    wt,
                    "func_oom_td",
                    time.monotonic() + 300.0,
                    changed_files=["src/wallet/spend.cpp"],
                    candidate_scripts=["feature_a.py", "feature_b.py"],
                    scope="candidate",
                )
            self.assertTrue(res_td["ok"])
            self.assertEqual(td_cmds[1][-2:], ["feature_a.py", "feature_b.py"])
            self.assertEqual(res_td["passed"], 2)
            self.assertEqual(res_td["total"], 2)

            # 3. Real failure before OOM-GUARD must NOT retry
            fail_calls = 0

            def fake_func_fail_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                nonlocal fail_calls
                fail_calls += 1
                lines = [
                    "1/2 - feature_a.py failed, 1 s\n",
                    "[OOM-GUARD] Terminated subprocess group\n",
                ]
                if on_line is not None:
                    for ln in lines:
                        on_line(ln)
                return OOM_GUARD_RETURN_CODE, "".join(lines), False, 2.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_func_fail_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_wait_no,
            ):
                res_fail, _ = runner._run_functional_all(
                    wt,
                    "func_oom_fail",
                    time.monotonic() + 300.0,
                    changed_files=["src/wallet/spend.cpp"],
                    candidate_scripts=["feature_a.py", "feature_b.py"],
                    scope="candidate",
                )
            self.assertEqual(fail_calls, 1)
            m_wait_no.assert_not_called()
            self.assertFalse(res_fail["ok"])
            self.assertTrue(res_fail["oom_guarded"])
            self.assertEqual(res_fail["failed"], 1)

            # 4. Persistent OOM-GUARD in full scope surfaces oom_guarded=True and failure summary
            full_cmds: list[list[str]] = []

            def fake_full_always_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                full_cmds.append(list(cmd))
                return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated subprocess group (pgid=99)\n", False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_full_always_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_poom, _ = runner._run_functional_all(
                    wt,
                    "func_oom_full",
                    time.monotonic() + 300.0,
                    changed_files=["src/wallet/spend.cpp"],
                    scope="full",
                )
            self.assertEqual(len(full_cmds), 2)
            self.assertIn("--extended", full_cmds[0])
            self.assertIn("--extended", full_cmds[1])
            self.assertIn("--jobs=5", full_cmds[0])
            self.assertIn("--jobs=2", full_cmds[1])
            self.assertFalse(res_poom["ok"])
            self.assertTrue(res_poom["oom_guarded"])
            self.assertEqual(
                _build_failure_summary(
                    status="failed",
                    error="",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={"functional_all": res_poom},
                ),
                "functional_all aborted by [OOM-GUARD]",
            )

            # 5. Candidate-scope retry that hits OOM immediately before printing any progress preserves
            #    attempt 1's total (does not shrink total from 2 to 1), and a pathological rc=0 / r_total=0
            #    retry must NOT falsely report ok=True from carried attempt-1 passes.
            shrink_calls = 0

            def fake_cand_oom_then_immediate_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                nonlocal shrink_calls
                shrink_calls += 1
                if shrink_calls == 1:
                    lines = [
                        "1/2 - feature_a.py passed, 1 s\n",
                        "[OOM-GUARD] Terminated subprocess group (pgid=101)\n",
                    ]
                    if on_line is not None:
                        for ln in lines:
                            on_line(ln)
                    return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0
                return OOM_GUARD_RETURN_CODE, "[OOM-GUARD] Terminated subprocess group (pgid=102)\n", False, 0.5

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cand_oom_then_immediate_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_shrink, _ = runner._run_functional_all(
                    wt,
                    "func_oom_shrink",
                    time.monotonic() + 300.0,
                    changed_files=["src/wallet/spend.cpp"],
                    candidate_scripts=["feature_a.py", "feature_b.py"],
                    scope="candidate",
                )
            self.assertFalse(res_shrink["ok"])
            self.assertTrue(res_shrink["oom_guarded"])
            self.assertEqual(res_shrink["passed"], 1)
            self.assertEqual(res_shrink["total"], 2)

            zero_retry_calls = 0

            def fake_cand_oom_then_zero_tests_rc0(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                nonlocal zero_retry_calls
                zero_retry_calls += 1
                if zero_retry_calls == 1:
                    lines = [
                        "1/2 - feature_a.py passed, 1 s\n",
                        "[OOM-GUARD] Terminated subprocess group (pgid=103)\n",
                    ]
                    if on_line is not None:
                        for ln in lines:
                            on_line(ln)
                    return OOM_GUARD_RETURN_CODE, "".join(lines), False, 1.0
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_cand_oom_then_zero_tests_rc0),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_zero_retry, _ = runner._run_functional_all(
                    wt,
                    "func_oom_zero_retry",
                    time.monotonic() + 300.0,
                    changed_files=["src/wallet/spend.cpp"],
                    candidate_scripts=["feature_a.py", "feature_b.py"],
                    scope="candidate",
                )
            self.assertFalse(res_zero_retry["ok"])
            self.assertEqual(res_zero_retry["total"], 2)

            # 6. Unparseable test_runner.py (SyntaxError) fails SAFE: does not prune any candidate script
            (build / "test" / "functional" / "test_runner.py").write_text("def broken(:\n", encoding="utf-8")
            corrupt_cmds: list[list[str]] = []

            def fake_corrupt_ast_retry(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                corrupt_cmds.append(cmd_list)
                if len(corrupt_cmds) == 1:
                    return (
                        OOM_GUARD_RETURN_CODE,
                        "1/2 - feature_a.py passed, 1 s\n[OOM-GUARD] Terminated\n",
                        False,
                        1.0,
                    )
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                Path(res_arg.split("=", 1)[1]).write_text(
                    "TEST,STATUS,DURATION\nfeature_a.py,Passed,1.0\nfeature_b.py,Passed,1.0\nALL,Passed,2.0\n",
                    encoding="utf-8",
                )
                return 0, "ALL Passed\n", False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_corrupt_ast_retry),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                res_corrupt, _ = runner._run_functional_all(
                    wt,
                    "func_oom_corrupt_ast",
                    time.monotonic() + 300.0,
                    changed_files=["src/wallet/spend.cpp"],
                    candidate_scripts=["feature_a.py", "feature_b.py"],
                    scope="candidate",
                )
            self.assertTrue(res_corrupt["ok"])
            self.assertEqual(corrupt_cmds[1][-2:], ["feature_a.py", "feature_b.py"])
            self.assertEqual(res_corrupt["passed"], 2)
            self.assertEqual(res_corrupt["total"], 2)

    def test_real_oom_guard_watchdog_kill_and_suite_retries(self) -> None:
        """End-to-end test exercising REAL subprocesses + REAL RAM watchdog force-kill + suite retries."""
        from bitcoin_audit_worker import dynamic_runner as dr
        from bitcoin_audit_worker import proc_utils

        prev_max_gb, prev_min_free_gb = proc_utils.get_ram_guard_config()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                wt = root / "wt"
                wt.mkdir(parents=True)
                build = root / "build"
                (build / "test" / "functional").mkdir(parents=True)

                # 1. Real functional_all test_runner.py script killed by real _ram_watchdog, then retried
                runner_log = root / "func_invocations.jsonl"
                attempt1_survived = root / "attempt1_survived.flag"
                real_test_runner = build / "test" / "functional" / "test_runner.py"
                real_test_runner.write_text(
                    "import json, pathlib, sys, time\n"
                    f"log_p = pathlib.Path({str(runner_log)!r})\n"
                    f"surv_p = pathlib.Path({str(attempt1_survived)!r})\n"
                    "args = sys.argv[1:]\n"
                    "with log_p.open('a', encoding='utf-8') as fh:\n"
                    "    fh.write(json.dumps(args) + '\\n')\n"
                    "if '--jobs=4' in args:\n"
                    "    print('1/2 - feature_a.py passed, 1 s', flush=True)\n"
                    "    time.sleep(30)\n"
                    "    surv_p.write_text('should_have_been_killed', encoding='utf-8')\n"
                    "    sys.exit(0)\n"
                    "res_arg = next(a for a in args if a.startswith('--resultsfile='))\n"
                    "scripts = [a for a in args if a.endswith('.py')]\n"
                    "rows = ['TEST,STATUS,DURATION\\n'] + [f'{s},Passed,0.1\\n' for s in scripts] + ['ALL,Passed,0.1\\n']\n"
                    "pathlib.Path(res_arg.split('=', 1)[1]).write_text(''.join(rows), encoding='utf-8')\n"
                    "print('ALL Passed', flush=True)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )

                cfg = DynamicConfig(
                    worktree_dir=wt,
                    build_dir=build,
                    ccache_dir=root / "ccache",
                    tmp_dir=root / "tmp",
                    build_jobs=4,
                    ctest_jobs=4,
                    functional_jobs=4,
                    max_worker_ram_gb=28,
                    min_host_free_ram_gb=2,
                )
                runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))
                func_progress_seen = threading.Event()
                func_killed_once = threading.Event()

                def rss_for_func(pid: int) -> float:
                    if func_progress_seen.is_set() and not func_killed_once.is_set():
                        func_killed_once.set()
                        return 32_000.0
                    return 500.0

                with (
                    mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05),
                    mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 40000.0)),
                    mock.patch.object(dr, "read_process_group_rss_mb", side_effect=rss_for_func),
                    mock.patch.object(dr, "wait_for_host_memory", wraps=dr.wait_for_host_memory) as spy_fwait,
                ):
                    func_res, func_to = runner._run_functional_all(
                        wt,
                        "real_oom_func",
                        time.monotonic() + 60.0,
                        changed_files=["src/wallet/spend.cpp"],
                        candidate_scripts=["feature_a.py", "feature_b.py"],
                        scope="candidate",
                        progress_cb=lambda _d: func_progress_seen.set(),
                    )

                self.assertFalse(func_to)
                self.assertTrue(func_res["ok"])
                self.assertFalse(func_res["oom_guarded"])
                self.assertEqual(func_res["passed"], 2)
                self.assertEqual(func_res["total"], 2)
                self.assertEqual(spy_fwait.call_count, 1)
                self.assertFalse(attempt1_survived.exists(), "Attempt 1 child should have been force-killed by watchdog")
                invocations = [
                    json.loads(ln)
                    for ln in runner_log.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(len(invocations), 2)
                self.assertIn("--jobs=4", invocations[0])
                self.assertIn("--jobs=2", invocations[1])
                self.assertEqual([a for a in invocations[1] if a.endswith(".py")], ["feature_b.py"])
                self.assertEqual(proc_utils.get_active_child_pids(), frozenset())

                # 2. Real primary build & ctest_all shims killed by real proc_utils._run_subprocess watchdog
                cmake_ready = root / "cmake_ready.flag"
                cmake_shim = root / "cmake_shim.py"
                cmake_shim.write_text(
                    "import pathlib, sys, time\n"
                    f"ready_p = pathlib.Path({str(cmake_ready)!r})\n"
                    "args = sys.argv[1:]\n"
                    "if '--build' not in args:\n"
                    "    sys.exit(0)\n"
                    "if '-j' in args and args[args.index('-j') + 1] == '4':\n"
                    "    print('src/validation.cpp:10:5: warning: real_attempt1_warn [-Wunused]', flush=True)\n"
                    "    time.sleep(0.15)\n"
                    "    ready_p.write_text('1', encoding='utf-8')\n"
                    "    time.sleep(30)\n"
                    "    sys.exit(0)\n"
                    "print('src/validation.cpp:20:5: warning: real_attempt2_warn [-Wunused]', flush=True)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )
                ctest_shim = root / "ctest_shim.py"
                ctest_shim.write_text(
                    "import sys, time\n"
                    "args = sys.argv[1:]\n"
                    "if '-j4' in args:\n"
                    "    print('1/2 Test #1: unit_a .........................   Passed    0.05 sec', flush=True)\n"
                    "    time.sleep(30)\n"
                    "    sys.exit(0)\n"
                    "print('100% tests passed, 0 tests failed out of 2', flush=True)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )

                real_subproc = dr._run_subprocess

                def _dispatch_real_shim(cmd, **kwargs):
                    cmd_list = list(cmd)
                    if cmd_list and cmd_list[0] == "cmake":
                        cmd_list = [sys.executable, str(cmake_shim), *cmd_list[1:]]
                    elif cmd_list and cmd_list[0] == "ctest":
                        cmd_list = [sys.executable, str(ctest_shim), *cmd_list[1:]]
                    return real_subproc(cmd_list, **kwargs)

                cmake_killed_once = threading.Event()

                def rss_for_cmake(pid: int) -> float:
                    if cmake_ready.exists() and not cmake_killed_once.is_set():
                        cmake_killed_once.set()
                        return 32_000.0
                    return 500.0

                with (
                    mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05),
                    mock.patch.object(dr, "read_host_memory_mb", return_value=(61440.0, 40000.0)),
                    mock.patch.object(dr, "read_process_group_rss_mb", side_effect=rss_for_cmake),
                    mock.patch.object(dr, "_run_subprocess", side_effect=_dispatch_real_shim),
                    mock.patch.object(dr, "wait_for_host_memory", wraps=dr.wait_for_host_memory) as spy_bwait,
                    mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
                ):
                    pb_res, pb_to = runner._run_primary_build(
                        wt,
                        ["src/validation.cpp"],
                        targets=["all"],
                        deadline=time.monotonic() + 60.0,
                    )

                self.assertFalse(pb_to)
                self.assertTrue(pb_res["ok"])
                self.assertFalse(pb_res["oom_guarded"])
                self.assertEqual(spy_bwait.call_count, 1)
                self.assertEqual(
                    pb_res["diff_warnings"],
                    [
                        "src/validation.cpp:10:5: warning: real_attempt1_warn [-Wunused]",
                        "src/validation.cpp:20:5: warning: real_attempt2_warn [-Wunused]",
                    ],
                )
                self.assertEqual(proc_utils.get_active_child_pids(), frozenset())

                # 3. Real ctest_all killed by host_avail < reserve breach, followed by real wait_for_host_memory
                #    waiting one settle step until host memory recovers, then succeeding at -j2!
                ctest_progress_seen = threading.Event()
                host_drop_calls = 0

                def host_mem_for_ctest() -> tuple[float, float]:
                    nonlocal host_drop_calls
                    if ctest_progress_seen.is_set():
                        host_drop_calls += 1
                        if host_drop_calls <= 2:
                            # Call 1 triggers watchdog breach (< 2048 MB); call 2 enters wait_for_host_memory loop
                            return (61440.0, 1024.0)
                    return (61440.0, 40000.0)

                with (
                    mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05),
                    mock.patch.object(dr, "read_host_memory_mb", side_effect=host_mem_for_ctest),
                    mock.patch.object(dr, "read_process_group_rss_mb", return_value=500.0),
                    mock.patch.object(dr, "_run_subprocess", side_effect=_dispatch_real_shim),
                    mock.patch.object(dr, "wait_for_host_memory", wraps=dr.wait_for_host_memory) as spy_cwait,
                    mock.patch("bitcoin_audit_worker.proc_utils.time.sleep", return_value=None) as spy_sleep,
                ):
                    ct_res, ct_to = runner._run_ctest_all(
                        wt,
                        time.monotonic() + 60.0,
                        job_tag="real_ct",
                        progress_cb=lambda _d: ctest_progress_seen.set(),
                    )

                self.assertFalse(ct_to)
                self.assertTrue(ct_res["ok"])
                self.assertFalse(ct_res["oom_guarded"])
                self.assertEqual(ct_res["passed"], 2)
                self.assertEqual(ct_res["total"], 2)
                self.assertEqual(spy_cwait.call_count, 1)
                self.assertGreaterEqual(spy_sleep.call_count, 1)
                self.assertEqual(proc_utils.get_active_child_pids(), frozenset())
        finally:
            proc_utils.configure_ram_guard(prev_max_gb, prev_min_free_gb)

    @unittest.skipUnless(
        os.name == "posix" and Path("/proc/meminfo").exists(),
        "Requires Linux /proc VmRSS and POSIX SIGKILL",
    )
    def test_real_linux_proc_vmrss_sigkill_and_functional_retry(self) -> None:
        """Zero-mock Linux test: real physical RAM allocation triggers real /proc VmRSS SIGKILL + retry."""
        from bitcoin_audit_worker import dynamic_runner as dr
        from bitcoin_audit_worker import fuzz_deep_runner as fdr
        from bitcoin_audit_worker import proc_utils

        prev_max_gb, prev_min_free_gb = proc_utils.get_ram_guard_config()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                gc_pid_file = root / "grandchild.pid"
                child_script = root / "alloc_and_spawn.py"
                child_script.write_text(
                    "import pathlib, subprocess, sys, time\n"
                    f"gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)\n"
                    f"pid_p = pathlib.Path({str(gc_pid_file)!r})\n"
                    "tmp_p = pid_p.with_suffix('.tmp')\n"
                    "tmp_p.write_text(str(gc.pid), encoding='utf-8')\n"
                    "tmp_p.replace(pid_p)\n"
                    "buf = bytearray(192 * 1024 * 1024)\n"
                    "buf[::4096] = b'\\x01' * (len(buf) // 4096)\n"
                    "print(f'allocated {len(buf)} bytes', flush=True)\n"
                    "time.sleep(30)\n",
                    encoding="utf-8",
                )

                # 1. Raw _run_subprocess with ZERO mocks of memory readers or killers:
                #    ~92 MiB cap kills the 192 MiB child AND its separate-session grandchild via real SIGKILL.
                rc, out, timed_out, _ = proc_utils._run_subprocess(
                    [sys.executable, str(child_script)],
                    cwd=root,
                    timeout_s=20.0,
                    low_priority=False,
                    max_ram_gb=0.09,
                    min_host_free_ram_gb=0.0,
                    oom_score_adj=None,
                    poll_interval_s=0.05,
                )
                self.assertEqual(rc, OOM_GUARD_RETURN_CODE)
                self.assertFalse(timed_out)
                self.assertIn("[OOM-GUARD]", out)
                self.assertIn("child_rss=", out)
                self.assertEqual(proc_utils.get_active_child_pids(), frozenset())

                # Verify the separate-session grandchild was also SIGKILLed via /proc BFS descendant kill
                self.assertTrue(gc_pid_file.is_file())
                gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
                gc_dead = False
                deadline_gc = time.monotonic() + 3.0
                while time.monotonic() < deadline_gc:
                    try:
                        os.kill(gc_pid, 0)
                    except (ProcessLookupError, PermissionError):
                        gc_dead = True
                        break
                    stat_p = Path(f"/proc/{gc_pid}/stat")
                    try:
                        st_txt = stat_p.read_text(encoding="ascii", errors="replace")
                        rp = st_txt.rfind(")")
                        if rp != -1 and st_txt[rp + 2 : rp + 3] == "Z":
                            gc_dead = True
                            break
                    except OSError:
                        gc_dead = True
                        break
                    time.sleep(0.05)
                self.assertTrue(gc_dead, f"Grandchild PID {gc_pid} survived real SIGKILL")

                # 2. Real _run_functional_all with ZERO memory-reader mocks:
                #    --jobs=4 allocates 192 MiB -> killed by real /proc VmRSS SIGKILL (> 92 MiB cap);
                #    --jobs=2 stays lean (~20 MiB < 92 MiB) -> passes and merges attempt 1 + attempt 2!
                wt = root / "wt"
                wt.mkdir()
                build = root / "build"
                (build / "test" / "functional").mkdir(parents=True)
                inv_log = root / "linux_func_log.jsonl"
                ack_file = root / "progress_ack.flag"
                (build / "test" / "functional" / "test_runner.py").write_text(
                    "import json, pathlib, sys, time\n"
                    f"log_p = pathlib.Path({str(inv_log)!r})\n"
                    f"ack_p = pathlib.Path({str(ack_file)!r})\n"
                    "args = sys.argv[1:]\n"
                    "with log_p.open('a', encoding='utf-8') as fh:\n"
                    "    fh.write(json.dumps(args) + '\\n')\n"
                    "if '--jobs=4' in args:\n"
                    "    print('1/2 - feature_a.py passed, 1 s', flush=True)\n"
                    "    t0 = time.monotonic()\n"
                    "    while not ack_p.exists() and time.monotonic() - t0 < 3.0:\n"
                    "        time.sleep(0.02)\n"
                    "    buf = bytearray(192 * 1024 * 1024)\n"
                    "    buf[::4096] = b'\\x01' * (len(buf) // 4096)\n"
                    "    time.sleep(30)\n"
                    "    sys.exit(0)\n"
                    "res_arg = next(a for a in args if a.startswith('--resultsfile='))\n"
                    "scripts = [a for a in args if a.endswith('.py')]\n"
                    "rows = ['TEST,STATUS,DURATION\\n'] + [f'{s},Passed,0.1\\n' for s in scripts] + ['ALL,Passed,0.1\\n']\n"
                    "pathlib.Path(res_arg.split('=', 1)[1]).write_text(''.join(rows), encoding='utf-8')\n"
                    "print('ALL Passed', flush=True)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )
                cfg = DynamicConfig(
                    worktree_dir=wt,
                    build_dir=build,
                    ccache_dir=root / "ccache",
                    tmp_dir=root / "tmp",
                    functional_jobs=4,
                    max_worker_ram_gb=28,
                    min_host_free_ram_gb=0,
                )
                runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))
                proc_utils.configure_ram_guard(0.09, 0.0)
                with mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05):
                    res_linux, to_linux = runner._run_functional_all(
                        wt,
                        "real_linux_oom",
                        time.monotonic() + 60.0,
                        changed_files=["src/wallet/spend.cpp"],
                        candidate_scripts=["feature_a.py", "feature_b.py"],
                        scope="candidate",
                        progress_cb=lambda _d: ack_file.write_text("1", encoding="utf-8"),
                    )

                self.assertFalse(to_linux)
                self.assertTrue(res_linux["ok"])
                self.assertFalse(res_linux["oom_guarded"])
                self.assertEqual(res_linux["passed"], 2)
                self.assertEqual(res_linux["total"], 2)
                invs = [
                    json.loads(ln)
                    for ln in inv_log.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(len(invs), 2)
                self.assertIn("--jobs=4", invs[0])
                self.assertIn("--jobs=2", invs[1])
                self.assertEqual([a for a in invs[1] if a.endswith(".py")], ["feature_b.py"])

                # 3. Zero-mock Linux multi-PID /proc aggregation on fuzz_smoke (workers=2 -> workers=1):
                #    Each worker allocates 96 MiB (~116 MiB VmRSS): 2 concurrent = ~232 MiB > 164 MiB cap
                #    (real read_process_groups_rss_mb triggers real SIGKILL); sequential retry = ~116 MiB < 164 MiB!
                fz_cfg = DynamicConfig(
                    worktree_dir=wt,
                    build_dir=build,
                    fuzz_build_dir=root / "build-fuzz",
                    ccache_dir=root / "ccache",
                    fuzz_corpora_dir=root / "fuzz_corpora",
                    fuzz_discovered_dir=root / "fuzz_discovered",
                    fuzz_crashes_dir=root / "fuzz_crashes",
                    tmp_dir=root / "tmp",
                    fuzz_jobs=2,
                    max_worker_ram_gb=28,
                    min_host_free_ram_gb=0,
                )
                (fz_cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
                for pre_tgt in ("linux_a", "linux_b"):
                    sdir = fz_cfg.fuzz_corpora_dir / "fuzz_corpora" / pre_tgt
                    sdir.mkdir(parents=True, exist_ok=True)
                    (sdir / "seed0").write_bytes(b"seed")
                (fz_cfg.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
                fz_bin = fz_cfg.fuzz_build_dir / "bin" / "fuzz"
                fz_bin.write_text("", encoding="utf-8")

                fz_barrier = root / "linux_fz_barrier"
                fz_barrier.mkdir()
                fz_shim = root / "linux_fuzz_shim.py"
                fz_shim.write_text(
                    "import os, pathlib, sys, time\n"
                    "if '--help' in sys.argv[1:]:\n"
                    "    sys.exit(0)\n"
                    f"bdir = pathlib.Path({str(fz_barrier)!r})\n"
                    "tgt = os.environ.get('FUZZ', 'unknown')\n"
                    "attempt = int(os.environ.get('TEST_FUZZ_ATTEMPT', '1'))\n"
                    "buf = bytearray(96 * 1024 * 1024)\n"
                    "buf[::4096] = b'\\x01' * (len(buf) // 4096)\n"
                    "if attempt == 1:\n"
                    "    (bdir / f'ready_{tgt}').write_text('1', encoding='utf-8')\n"
                    "    t0 = time.monotonic()\n"
                    "    while time.monotonic() - t0 < 5.0:\n"
                    "        if (bdir / 'ready_linux_a').exists() and (bdir / 'ready_linux_b').exists():\n"
                    "            break\n"
                    "        time.sleep(0.02)\n"
                    "    time.sleep(1.5)\n"
                    "else:\n"
                    "    # Hold briefly on sequential retry so real /proc watchdog polls & confirms < 164 MiB\n"
                    "    time.sleep(0.2)\n"
                    "print('Done 400 runs in 1 second(s)', flush=True)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )
                real_subproc = dr._run_subprocess
                fz_lock = threading.Lock()
                fz_counts: dict[str, int] = {}

                def _run_linux_fz_shim(cmd, **kwargs):
                    cmd_list = [sys.executable, str(fz_shim), *list(cmd)[1:]]
                    env_in = dict(kwargs.get("env") or {})
                    if "--help" not in cmd_list:
                        tgt = env_in.get("FUZZ", "unknown")
                        with fz_lock:
                            fz_counts[tgt] = fz_counts.get(tgt, 0) + 1
                            env_in["TEST_FUZZ_ATTEMPT"] = str(fz_counts[tgt])
                    kwargs = dict(kwargs)
                    kwargs["env"] = env_in
                    return real_subproc(cmd_list, **kwargs)

                proc_utils.configure_ram_guard(0.16, 0.0)
                with (
                    mock.patch.object(dr, "RAM_WATCHDOG_POLL_S", 0.05),
                    mock.patch.object(dr, "_run_subprocess", side_effect=_run_linux_fz_shim),
                    mock.patch.object(fdr, "wait_for_host_memory", wraps=dr.wait_for_host_memory) as spy_fz_wait,
                ):
                    fz_res, fz_to = fdr.run_deep_fuzz(
                        wt,
                        ["linux_a", "linux_b"],
                        seconds_per_target=30,
                        head_sha="a" * 40,
                        fuzz_bin=fz_bin,
                        config=fz_cfg,
                        job_id="linux_fz_oom",
                        deadline=time.monotonic() + 60.0,
                        corpora_lock=threading.Lock(),
                    )
                self.assertFalse(fz_to)
                self.assertTrue(fz_res["ok"])
                self.assertFalse(fz_res["oom_guarded"])
                self.assertEqual(spy_fz_wait.call_count, 1)
                self.assertEqual(len(fz_res["results"]), 2)
                for item in fz_res["results"]:
                    self.assertTrue(item["ok"])
                    self.assertEqual(item["runs"], 400)
                self.assertEqual(proc_utils.get_active_child_pids(), frozenset())
        finally:
            proc_utils.configure_ram_guard(prev_max_gb, prev_min_free_gb)

    def test_build_failure_summary_mixed_crash_timeout_and_oom_guard(self) -> None:
        # 1. Pure standalone replay timeout -> timed out only
        self.assertEqual(
            _build_failure_summary(
                status="timed_out",
                error="",
                build={"ok": True},
                fuzz_build={"ran": True, "ok": True},
                suites={
                    "fuzz_smoke": {
                        "ran": True,
                        "ok": False,
                        "timed_out": True,
                        "oom_guarded": False,
                        "nondeterminism_ok": True,
                        "nondeterminism_timed_out": True,
                        "results": [{"target": "utxo_snapshot", "ok": True, "timed_out": False, "oom_guarded": False}],
                    }
                },
            ),
            "fuzz_smoke timed out",
        )
        # 2. Pure persistent OOM-GUARD -> aborted by [OOM-GUARD] only
        self.assertEqual(
            _build_failure_summary(
                status="failed",
                error="",
                build={"ok": True},
                fuzz_build={"ran": True, "ok": True},
                suites={
                    "fuzz_smoke": {
                        "ran": True,
                        "ok": False,
                        "timed_out": False,
                        "oom_guarded": True,
                        "nondeterminism_ok": True,
                        "results": [{"target": "tx_pool", "ok": False, "timed_out": False, "oom_guarded": True}],
                    }
                },
            ),
            "fuzz_smoke aborted by [OOM-GUARD]",
        )
        # 3. Mixed real crash + OOM-GUARD -> NEVER masks real crash behind OOM-GUARD
        self.assertEqual(
            _build_failure_summary(
                status="failed",
                error="",
                build={"ok": True},
                fuzz_build={"ran": True, "ok": True},
                suites={
                    "fuzz_smoke": {
                        "ran": True,
                        "ok": False,
                        "timed_out": False,
                        "oom_guarded": True,
                        "nondeterminism_ok": True,
                        "results": [
                            {"target": "t_crash", "ok": False, "timed_out": False, "oom_guarded": False},
                            {"target": "t_oom", "ok": False, "timed_out": False, "oom_guarded": True},
                        ],
                    }
                },
            ),
            "fuzz_smoke failed; fuzz_smoke aborted by [OOM-GUARD]",
        )
        # 4. Mixed real standalone failure + standalone timeout -> emits both failed and timed out
        self.assertEqual(
            _build_failure_summary(
                status="timed_out",
                error="",
                build={"ok": True},
                fuzz_build={"ran": True, "ok": True},
                suites={
                    "fuzz_smoke": {
                        "ran": True,
                        "ok": False,
                        "timed_out": True,
                        "oom_guarded": False,
                        "nondeterminism_ok": False,
                        "nondeterminism_timed_out": True,
                        "results": [{"target": "t1", "ok": True, "timed_out": False, "oom_guarded": False}],
                    }
                },
            ),
            "fuzz_smoke failed; fuzz_smoke timed out",
        )

    def test_whitespace_bounded_backslash_continuation_and_flake_stress_fee_estimation(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            _is_iwyu_or_comment_only_diff,
            _is_pure_comment_only_cpp_pr,
            _is_pure_iwyu_cpp_pr,
            _tokenize_cpp_without_comments,
        )
        from bitcoin_audit_worker.git_sync import run_git

        # 1. Default flake_timeout_s bumped to 1200s
        self.assertEqual(DynamicConfig().flake_timeout_s, 1200.0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            upstream.mkdir()
            run_git(["init"], cwd=upstream)
            run_git(["config", "user.name", "Test"], cwd=upstream)
            run_git(["config", "user.email", "t@example.com"], cwd=upstream)

            # File modeled directly on src/bitcoin-tx.cpp:387 (whitespace-bounded `\` continuation)
            btctx = upstream / "src" / "bitcoin-tx.cpp"
            btctx.parent.mkdir(parents=True)
            base_src = (
                "#include <script/sign.h>\n"
                "#include <stdexcept>\n"
                "#include <string>\n\n"
                "void check_multisig(int required, int numkeys) {\n"
                '    if (required < 1)\n'
                '        throw std::runtime_error("multisig parameter mismatch. Required " \\\n'
                '                            + std::to_string(required));\n'
                "}\n"
            )
            btctx.write_text(base_src, encoding="utf-8", newline="\n")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "base"], cwd=upstream)
            sha_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            self.assertIsNotNone(_tokenize_cpp_without_comments(base_src))

            # Pure IWYU change on file with whitespace-bounded `\` -> MUST classify as pure-IWYU
            btctx.write_text("#include <script/solver.h>\n" + base_src, encoding="utf-8", newline="\n")
            run_git(["add", "src/bitcoin-tx.cpp"], cwd=upstream)
            run_git(["commit", "-m", "iwyu include"], cwd=upstream)
            sha_iwyu = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            self.assertTrue(_is_pure_iwyu_cpp_pr(upstream, sha_base, sha_iwyu, ["src/bitcoin-tx.cpp"]))
            self.assertFalse(_is_pure_comment_only_cpp_pr(upstream, sha_base, sha_iwyu, ["src/bitcoin-tx.cpp"]))

            # Pure comment change on same file -> MUST classify as pure comment-only
            btctx.write_text("// doc comment\n" + base_src, encoding="utf-8", newline="\n")
            run_git(["add", "src/bitcoin-tx.cpp"], cwd=upstream)
            run_git(["commit", "-m", "comment only"], cwd=upstream)
            sha_comment = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            self.assertTrue(_is_pure_comment_only_cpp_pr(upstream, sha_base, sha_comment, ["src/bitcoin-tx.cpp"]))

            # Adversarial splice + benign #include MUST still fail closed (False)
            adv_file = upstream / "src" / "splice.cpp"
            adv_file.write_text("int foo\\\n/* comment */bar = 1;\n", encoding="utf-8", newline="\n")
            run_git(["add", "src/splice.cpp"], cwd=upstream)
            run_git(["commit", "-m", "adv base"], cwd=upstream)
            sha_adv_base = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            adv_file.write_text("#include <set>\nint foo\\\nbar = 1;\n", encoding="utf-8", newline="\n")
            run_git(["add", "src/splice.cpp"], cwd=upstream)
            run_git(["commit", "-m", "adv splice with include"], cwd=upstream)
            sha_adv_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            self.assertFalse(_is_iwyu_or_comment_only_diff(upstream, sha_adv_base, sha_adv_head, ["src/splice.cpp"]))
            self.assertFalse(_is_pure_iwyu_cpp_pr(upstream, sha_adv_base, sha_adv_head, ["src/splice.cpp"]))

            # 2. Candidate-selected flake_stress skips feature_fee_estimation.py, but direct PR edits still run it
            wt = root / "wt"
            func_dir = wt / "test" / "functional"
            func_dir.mkdir(parents=True)
            for script in ("mempool_accept.py", "feature_fee_estimation.py", "mempool_truc.py"):
                (func_dir / script).write_text("print('ok')\n", encoding="utf-8")
            build = root / "build"
            (build / "test" / "functional").mkdir(parents=True)
            (build / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                flake_runs=2,
                flake_jobs=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))
            seen_cmds: list[list[str]] = []
            seen_timeouts: list[float] = []

            def _fake_flake_ok(cmd, **kwargs):
                seen_cmds.append(list(cmd))
                seen_timeouts.append(float(kwargs["timeout_s"]))
                return 0, "ALL PASSED", False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=_fake_flake_ok),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                # Candidate selection skips feature_fee_estimation.py and picks mempool_truc.py instead
                runner._run_flake_stress(
                    wt,
                    ["src/policy/feerate.h"],
                    "cand_fee",
                    time.monotonic() + 3000.0,
                    candidate_functional_tests=[
                        "test/functional/mempool_accept.py",
                        "test/functional/feature_fee_estimation.py",
                        "test/functional/mempool_truc.py",
                    ],
                )
                self.assertIn("mempool_accept.py", seen_cmds[0])
                self.assertIn("mempool_truc.py", seen_cmds[0])
                self.assertNotIn("feature_fee_estimation.py", seen_cmds[0])
                self.assertEqual(seen_timeouts[0], 1200.0)

                # Direct PR modification of feature_fee_estimation.py STILL stress-tests it
                # with 2x base flake_timeout_s (2400s) so 10x ASan runs do not self-abort.
                runner._run_flake_stress(
                    wt,
                    ["test/functional/feature_fee_estimation.py"],
                    "direct_fee",
                    time.monotonic() + 3000.0,
                )
                self.assertIn("feature_fee_estimation.py", seen_cmds[1])
                self.assertEqual(seen_timeouts[1], 2400.0)

    def test_host_memory_oom_classifier_dbcrash_solo_retry_unit_stress_and_300s_wait(self) -> None:
        from bitcoin_audit_worker import proc_utils
        from bitcoin_audit_worker.proc_utils import (
            DEFAULT_ACTIVE_OOM_WAIT_S,
            is_host_memory_oom_guarded,
        )

        # 1. is_host_memory_oom_guarded distinguishes host-reserve kills from child_rss cap kills
        host_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=10): "
            "host_avail=1800MB dropped below reserve=2048MB (child_rss=5000MB, total=32768MB)\n"
        )
        rss_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=11): "
            "child_rss=29000MB exceeded limit=28672MB (host_avail=12000MB / total=32768MB)\n"
        )
        self.assertTrue(is_host_memory_oom_guarded(OOM_GUARD_RETURN_CODE, host_msg))
        self.assertFalse(is_host_memory_oom_guarded(OOM_GUARD_RETURN_CODE, rss_msg))
        self.assertFalse(is_host_memory_oom_guarded(0, host_msg))
        self.assertFalse(is_host_memory_oom_guarded(OOM_GUARD_RETURN_CODE, host_msg, timed_out=True))

        # 1b. wait_for_host_memory emits periodic 30s progress logs while waiting and recovers cleanly
        fake_now = [100.0]
        mem_reads = [(32768.0, 1500.0), (32768.0, 1600.0), (32768.0, 1700.0), (32768.0, 4096.0)]
        read_idx = [0]

        def _fake_mem():
            idx = min(read_idx[0], len(mem_reads) - 1)
            read_idx[0] += 1
            return mem_reads[idx]

        def _fake_sleep(sec: float) -> None:
            fake_now[0] += 35.0

        with (
            mock.patch("bitcoin_audit_worker.proc_utils.time.monotonic", side_effect=lambda: fake_now[0]),
            mock.patch("bitcoin_audit_worker.proc_utils.time.sleep", side_effect=_fake_sleep),
            self.assertLogs("bitcoin_audit_worker.proc_utils", level="INFO") as cm_wait,
        ):
            ok_w, reason_w = proc_utils.wait_for_host_memory(
                2.0,
                max_wait_s=DEFAULT_ACTIVE_OOM_WAIT_S,
                suite_name="test_suite_300s",
                read_host_memory_fn=_fake_mem,
            )
        self.assertTrue(ok_w)
        self.assertEqual(reason_w, "")
        self.assertTrue(any("Still waiting for host memory before test_suite_300s" in ln for ln in cm_wait.output))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            build = root / "build"
            gcc_build = root / "build-gcc"
            (wt / "src" / "test").mkdir(parents=True)
            (wt / "src" / "test" / "mempool_tests.cpp").write_text(
                "BOOST_FIXTURE_TEST_SUITE(mempool_tests, BasicTestingSetup)\nBOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            (build / "bin").mkdir(parents=True)
            (build / "bin" / "test_bitcoin").write_text("", encoding="utf-8")
            (build / "test" / "functional").mkdir(parents=True)
            (build / "test" / "functional" / "test_runner.py").write_text(
                "BASE_SCRIPTS = ['feature_a.py']\nEXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            (gcc_build / "bin").mkdir(parents=True)
            (gcc_build / "bin" / "bitcoind").write_text("", encoding="utf-8")
            (gcc_build / "test" / "functional").mkdir(parents=True)
            (gcc_build / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                gcc_build_dir=gcc_build,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=6,
                functional_jobs=4,
                unit_runs=3,
                min_host_free_ram_gb=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            # 2. Offloaded feature_dbcrash.py (GCC) killed by OOM-GUARD during parallel ASan batch
            #    retries once solo after ASan exits and passes; uses 300s active wait cap.
            db_cmds: list[list[str]] = []

            def fake_dbcrash_oom_then_pass(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                cmd_list = list(cmd)
                if "build-gcc" in str(cmd_list[1]):
                    db_cmds.append(cmd_list)
                    if len(db_cmds) == 1:
                        return OOM_GUARD_RETURN_CODE, rss_msg, False, 3.0
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text(
                        "TEST,STATUS,DURATION\nfeature_dbcrash.py,Passed,2.0\nALL,Passed,2.0\n",
                        encoding="utf-8",
                    )
                    return 0, "ALL Passed\n", False, 2.0
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                Path(res_arg.split("=", 1)[1]).write_text(
                    "TEST,STATUS,DURATION\nfeature_a.py,Passed,1.0\nALL,Passed,1.0\n",
                    encoding="utf-8",
                )
                return 0, "ALL Passed\n", False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_dbcrash_oom_then_pass),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_db_wait,
            ):
                res_db_ok, to_db_ok = runner._run_functional_all(
                    wt,
                    "db_oom_retry",
                    time.monotonic() + 600.0,
                    changed_files=["src/txdb.cpp"],
                    gcc_build_ready=True,
                    candidate_scripts=["feature_a.py"],
                    scope="candidate",
                )

            self.assertFalse(to_db_ok)
            self.assertTrue(res_db_ok["ok"])
            self.assertFalse(res_db_ok["oom_guarded"])
            self.assertTrue(res_db_ok["dbcrash_gcc"]["ok"])
            self.assertEqual(len(db_cmds), 2)
            db_tmp1 = next(a for a in db_cmds[0] if a.startswith("--tmpdirprefix="))
            db_tmp2 = next(a for a in db_cmds[1] if a.startswith("--tmpdirprefix="))
            self.assertNotEqual(db_tmp1, db_tmp2)
            m_db_wait.assert_called_once()
            self.assertEqual(m_db_wait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            # 2b. Offloaded feature_dbcrash.py (GCC) with a real failure recorded in CSV must NOT retry
            db_fail_calls = 0

            def fake_dbcrash_real_fail_then_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None):
                nonlocal db_fail_calls
                cmd_list = list(cmd)
                if "build-gcc" in str(cmd_list[1]):
                    db_fail_calls += 1
                    res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                    Path(res_arg.split("=", 1)[1]).write_text(
                        "TEST,STATUS,DURATION\nfeature_dbcrash.py,Failed,2.0\nALL,Failed,2.0\n",
                        encoding="utf-8",
                    )
                    return OOM_GUARD_RETURN_CODE, host_msg, False, 2.0
                res_arg = next(a for a in cmd_list if a.startswith("--resultsfile="))
                Path(res_arg.split("=", 1)[1]).write_text(
                    "TEST,STATUS,DURATION\nfeature_a.py,Passed,1.0\nALL,Passed,1.0\n",
                    encoding="utf-8",
                )
                return 0, "ALL Passed\n", False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_dbcrash_real_fail_then_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_db_no_wait,
            ):
                res_db_fail, _ = runner._run_functional_all(
                    wt,
                    "db_fail_noretry",
                    time.monotonic() + 600.0,
                    changed_files=["src/txdb.cpp"],
                    gcc_build_ready=True,
                    candidate_scripts=["feature_a.py"],
                    scope="candidate",
                )
            self.assertEqual(db_fail_calls, 1)
            m_db_no_wait.assert_not_called()
            self.assertFalse(res_db_fail["ok"])
            self.assertFalse(res_db_fail["dbcrash_gcc"]["ok"])

            # 3. unit_stress: host-reserve OOM retries once and passes; solo child_rss OOM fails fast
            unit_calls = 0

            def fake_unit_host_oom_once(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal unit_calls
                unit_calls += 1
                if unit_calls == 1:
                    return OOM_GUARD_RETURN_CODE, host_msg, False, 1.0
                return 0, "*** No errors detected\n", False, 0.2

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_unit_host_oom_once),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_u_wait,
            ):
                u_ok, u_to = runner._run_unit_stress(wt, ["src/test/mempool_tests.cpp"], time.monotonic() + 600.0)

            self.assertFalse(u_to)
            self.assertTrue(u_ok["ok"])
            self.assertFalse(u_ok["oom_guarded"])
            self.assertEqual(unit_calls, 4)  # 1 host-OOM + 3 successful stress runs
            self.assertEqual(u_ok["results"][0]["passed"], 3)
            self.assertEqual(u_ok["results"][0]["failed"], 0)
            self.assertTrue(u_ok["results"][0]["ok"])
            self.assertFalse(u_ok["results"][0]["oom_guarded"])
            m_u_wait.assert_called_once()
            self.assertEqual(m_u_wait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            # Solo child_rss breach fails fast without calling wait_for_host_memory
            rss_unit_calls = 0

            def fake_unit_rss_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal rss_unit_calls
                rss_unit_calls += 1
                return OOM_GUARD_RETURN_CODE, rss_msg, False, 1.0

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_unit_rss_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_u_no_wait,
            ):
                u_rss, _ = runner._run_unit_stress(wt, ["src/test/mempool_tests.cpp"], time.monotonic() + 600.0)

            self.assertEqual(rss_unit_calls, 1)
            m_u_no_wait.assert_not_called()
            self.assertFalse(u_rss["ok"])
            self.assertTrue(u_rss["oom_guarded"])
            self.assertFalse(u_rss["results"][0]["ok"])
            self.assertTrue(u_rss["results"][0]["oom_guarded"])
            self.assertEqual(
                _build_failure_summary(
                    status="failed",
                    error="",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={"unit_stress": u_rss},
                ),
                "unit_stress aborted by [OOM-GUARD]",
            )

            # 4. Active primary build uses 300s wait cap, while _build_optional_tree warm-up stays at 30s
            def fake_single_oom_then_ok_factory():
                count = [0]

                def _fn(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                    if list(cmd)[:2] == ["cmake", "--build"]:
                        count[0] += 1
                        if count[0] == 1:
                            return OOM_GUARD_RETURN_CODE, rss_msg, False, 1.0
                    return 0, "", False, 0.1

                return _fn

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_single_oom_then_ok_factory()),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_act_wait,
                mock.patch("bitcoin_audit_worker.dynamic_runner._query_ccache_hit_rate", return_value=""),
            ):
                runner._run_primary_build(wt, [], targets=["all"], deadline=time.monotonic() + 600.0)
            self.assertEqual(m_act_wait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_single_oom_then_ok_factory()),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_warm_wait,
            ):
                runner._build_optional_tree(
                    root / "build-warm",
                    ["cmake", "-S", str(wt), "-B", str(root / "build-warm")],
                    label="warm",
                    deadline=time.monotonic() + 600.0,
                )
            self.assertEqual(m_warm_wait.call_args.kwargs["max_wait_s"], 30.0)

            # 5. Draft compile matrix propagates oom_guarded=True from nowallet_compile onto build
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root / "draft_oom_repo")
            (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() { return 77; }\n", encoding="utf-8")
            patch_text = run_git(["diff"], cwd=upstream).stdout
            run_git(["checkout", "--", "src/validation.cpp"], cwd=upstream)
            cfg_draft = DynamicConfig(
                worktree_dir=root / "draft_wt",
                build_dir=root / "draft_build",
                nowallet_build_dir=root / "draft_nowallet",
                gcc_build_dir=root / "draft_gcc",
                ccache_dir=root / "draft_ccache",
                tmp_dir=root / "draft_tmp",
                compile_matrix_enabled=True,
                build_jobs=6,
            )
            gm_draft = GitCloneManager(root / "draft_clone", allow_local_repos=True)
            runner_draft = DynamicRunner(cfg_draft, gm_draft)

            def fake_draft_nowallet_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                if cmd_list[:2] == ["cmake", "--build"] and str(cfg_draft.nowallet_build_dir) in cmd_list:
                    return OOM_GUARD_RETURN_CODE, rss_msg, False, 0.5
                return 0, "", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_draft_nowallet_oom),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.wait_for_host_memory", return_value=(True, "")),
                ):
                    res_draft_oom = runner_draft.run_job(
                        job_id="draft_nw_oom",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=head_sha,
                        suites=["draft_compile_check", "nowallet_compile", "gcc_compile"],
                        patch_text=patch_text,
                    )
            self.assertFalse(res_draft_oom["all_passed"])
            self.assertFalse(res_draft_oom["build"]["ok"])
            self.assertTrue(res_draft_oom["build"]["oom_guarded"])
            self.assertTrue(res_draft_oom["suites"]["nowallet_compile"]["oom_guarded"])

    def test_unit_stress_mixed_real_failure_then_oom_and_qt_host_oom_retry(self) -> None:
        from bitcoin_audit_worker.proc_utils import DEFAULT_ACTIVE_OOM_WAIT_S

        host_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=71): "
            "host_avail=1400MB dropped below reserve=2048MB (child_rss=3000MB, total=32768MB)\n"
        )
        rss_msg = (
            "[OOM-GUARD] Terminated subprocess group (pgid=72): "
            "child_rss=29500MB exceeded limit=28672MB (host_avail=12000MB / total=32768MB)\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            build = root / "build"
            (wt / "src" / "test").mkdir(parents=True)
            (wt / "src" / "test" / "mempool_tests.cpp").write_text(
                "BOOST_FIXTURE_TEST_SUITE(mempool_tests, BasicTestingSetup)\nBOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            (wt / "src" / "qt" / "test").mkdir(parents=True)
            (wt / "src" / "qt" / "test" / "wallet_tests.cpp").write_text("void test(){}\n", encoding="utf-8")
            (build / "bin").mkdir(parents=True)
            (build / "bin" / "test_bitcoin").write_text("", encoding="utf-8")
            (build / "bin" / "test_bitcoin-qt").write_text("", encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                unit_runs=3,
                min_host_free_ram_gb=2,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            # 1. Mixed failure: iteration 1 real Boost assertion failure, iteration 2 host-reserve OOM ->
            #    NO retry, real failure tail preserved (not overwritten by [OOM-GUARD]), and summary reports BOTH.
            mixed_calls = 0

            def fake_mixed_fail_then_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal mixed_calls
                mixed_calls += 1
                if mixed_calls == 1:
                    return 201, "error: check x == 1 has failed [0 != 1]\n", False, 0.2
                return OOM_GUARD_RETURN_CODE, host_msg, False, 0.2

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_mixed_fail_then_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_mix_wait,
            ):
                u_mix, u_mix_to = runner._run_unit_stress(
                    wt,
                    ["src/test/mempool_tests.cpp"],
                    time.monotonic() + 600.0,
                )
            self.assertFalse(u_mix_to)
            self.assertFalse(u_mix["ok"])
            self.assertTrue(u_mix["oom_guarded"])
            self.assertEqual(mixed_calls, 2)
            m_mix_wait.assert_not_called()
            self.assertFalse(u_mix["results"][0]["oom_guarded"])
            self.assertIn("check x == 1 has failed", u_mix["results"][0]["failure_tail"])
            self.assertNotIn("[OOM-GUARD]", u_mix["results"][0]["failure_tail"])
            self.assertEqual(
                _build_failure_summary(
                    status="failed",
                    error="",
                    build={"ok": True},
                    fuzz_build={"ran": False, "ok": True},
                    suites={"unit_stress": u_mix},
                ),
                "unit_stress failed; unit_stress aborted by [OOM-GUARD]",
            )

            # 2. test_bitcoin-qt retries once on host-reserve OOM (with 300s cap) and recovers
            qt_calls = 0

            def fake_qt_host_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal qt_calls
                qt_calls += 1
                if qt_calls == 2:
                    return OOM_GUARD_RETURN_CODE, host_msg, False, 0.2
                return 0, "PASS: UriTests\n", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_host_oom_then_ok),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")) as m_qt_wait,
            ):
                u_qt, _ = runner._run_unit_stress(
                    wt,
                    ["src/qt/test/wallet_tests.cpp"],
                    time.monotonic() + 600.0,
                )
            self.assertTrue(u_qt["ok"])
            self.assertFalse(u_qt["oom_guarded"])
            self.assertEqual(qt_calls, 11)
            m_qt_wait.assert_called_once()
            self.assertEqual(m_qt_wait.call_args.kwargs["max_wait_s"], DEFAULT_ACTIVE_OOM_WAIT_S)

            # 3. test_bitcoin-qt fails fast on solo child_rss breach
            qt_rss_calls = 0

            def fake_qt_rss_oom(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal qt_rss_calls
                qt_rss_calls += 1
                return OOM_GUARD_RETURN_CODE, rss_msg, False, 0.2

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_rss_oom),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory") as m_qt_rss_wait,
            ):
                u_qt_rss, _ = runner._run_unit_stress(
                    wt,
                    ["src/qt/test/wallet_tests.cpp"],
                    time.monotonic() + 600.0,
                )
            self.assertFalse(u_qt_rss["ok"])
            self.assertTrue(u_qt_rss["oom_guarded"])
            self.assertEqual(qt_rss_calls, 1)
            m_qt_rss_wait.assert_not_called()

    def test_qt_unit_stress_counts_and_qt_only_run_job_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            build = root / "build"
            (wt / "src" / "test").mkdir(parents=True)
            (wt / "src" / "test" / "mempool_tests.cpp").write_text(
                "BOOST_FIXTURE_TEST_SUITE(mempool_tests, BasicTestingSetup)\nBOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            (wt / "src" / "qt" / "test").mkdir(parents=True)
            (wt / "src" / "qt" / "sendcoinsdialog.cpp").write_text("void f(){}\n", encoding="utf-8")
            (wt / "src" / "qt" / "test" / "wallettests.cpp").write_text("void t(){}\n", encoding="utf-8")
            (wt / "src" / "qt" / "test" / "apptests.h").write_text("struct A{};\n", encoding="utf-8")
            (wt / "src" / "qt" / "test" / "test_main.cpp").write_text("int main(){}\n", encoding="utf-8")
            (build / "bin").mkdir(parents=True)
            (build / "bin" / "test_bitcoin").write_text("", encoding="utf-8")
            (build / "bin" / "test_bitcoin-qt").write_text("", encoding="utf-8")

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                unit_runs=5,
                qt_direct_unit_runs=10,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            # 1. Production src/qt/ edit -> test_bitcoin-qt 5x with detect_leaks=0, QT_QPA_PLATFORM=minimal
            seen_envs: list[dict[str, str]] = []
            seen_cmds: list[list[str]] = []

            def fake_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                seen_cmds.append(list(cmd))
                seen_envs.append(dict(env) if env else {})
                return 0, "PASS\n", False, 0.05

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=True),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ok),
            ):
                u_prod, u_prod_to = runner._run_unit_stress(
                    wt,
                    ["src/qt/sendcoinsdialog.cpp"],
                    time.monotonic() + 600.0,
                )
            self.assertFalse(u_prod_to)
            self.assertTrue(u_prod["ran"])
            self.assertTrue(u_prod["ok"])
            self.assertEqual(u_prod["runs_per_suite"], 5)
            self.assertEqual(len(u_prod["results"]), 1)
            self.assertEqual(u_prod["results"][0]["suite"], "test_bitcoin-qt")
            self.assertEqual(u_prod["results"][0]["runs"], 5)
            self.assertEqual(u_prod["results"][0]["target_runs"], 5)
            self.assertEqual(len(seen_cmds), 5)
            self.assertEqual(seen_envs[0]["QT_QPA_PLATFORM"], "minimal")
            self.assertIn("detect_leaks=0", seen_envs[0]["ASAN_OPTIONS"])

            # 2. Direct src/qt/test/ edit (real filenames, CMakeLists.txt, and deleted test path) -> 10x
            for qt_test_path in (
                "src/qt/test/wallettests.cpp",
                "src/qt/test/apptests.h",
                "src/qt/test/test_main.cpp",
                "src/qt/test/CMakeLists.txt",
                "src/qt/test/deleted_removedtests.cpp",
            ):
                seen_cmds.clear()
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=True),
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ok),
                ):
                    u_dir, _ = runner._run_unit_stress(
                        wt,
                        [qt_test_path],
                        time.monotonic() + 600.0,
                    )
                self.assertTrue(u_dir["ok"], msg=qt_test_path)
                self.assertEqual(u_dir["runs_per_suite"], 10, msg=qt_test_path)
                self.assertEqual(u_dir["results"][0]["runs"], 10, msg=qt_test_path)
                self.assertEqual(u_dir["results"][0]["target_runs"], 10, msg=qt_test_path)
                self.assertEqual(len(seen_cmds), 10, msg=qt_test_path)

            # 2b. Unmocked missing test_bitcoin-qt binary fails cleanly (no uncaught FileNotFoundError)
            (build / "bin" / "test_bitcoin-qt").unlink()
            u_missing, u_missing_to = runner._run_unit_stress(
                wt,
                ["src/qt/sendcoinsdialog.cpp"],
                time.monotonic() + 600.0,
            )
            self.assertFalse(u_missing_to)
            self.assertTrue(u_missing["ran"])
            self.assertFalse(u_missing["ok"])
            self.assertEqual(u_missing["results"][0]["suite"], "test_bitcoin-qt")
            self.assertEqual(u_missing["results"][0]["runs"], 1)
            self.assertIn("failed to launch test_bitcoin-qt", u_missing["results"][0]["failure_tail"])
            (build / "bin" / "test_bitcoin-qt").write_text("", encoding="utf-8")

            # 3. Mixed Boost (5x) + direct Qt test (10x) -> ok=True with distinct target_runs
            seen_cmds.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ok),
            ):
                u_mixed, _ = runner._run_unit_stress(
                    wt,
                    ["src/test/mempool_tests.cpp", "src/qt/test/wallettests.cpp"],
                    time.monotonic() + 600.0,
                )
            self.assertTrue(u_mixed["ok"])
            self.assertEqual(u_mixed["runs_per_suite"], 5)
            by_suite = {r["suite"]: r for r in u_mixed["results"]}
            self.assertEqual(by_suite["mempool_tests"]["runs"], 5)
            self.assertEqual(by_suite["mempool_tests"]["target_runs"], 5)
            self.assertEqual(by_suite["test_bitcoin-qt"]["runs"], 10)
            self.assertEqual(by_suite["test_bitcoin-qt"]["target_runs"], 10)
            self.assertEqual(len(seen_cmds), 15)

            # 4. Mixed src/qt/ + non-Qt prod file still runs candidate_unit_tests alongside test_bitcoin-qt
            seen_cmds.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_ok),
            ):
                u_cand, _ = runner._run_unit_stress(
                    wt,
                    ["src/qt/sendcoinsdialog.cpp", "src/wallet/wallet.cpp"],
                    time.monotonic() + 600.0,
                    candidate_unit_tests=["wallet_tests"],
                )
            self.assertTrue(u_cand["ok"])
            cand_by_suite = {r["suite"]: r for r in u_cand["results"]}
            self.assertEqual(set(cand_by_suite), {"wallet_tests", "test_bitcoin-qt"})
            self.assertEqual(cand_by_suite["wallet_tests"]["runs"], 5)
            self.assertEqual(cand_by_suite["test_bitcoin-qt"]["runs"], 5)

            # 5. Pure locale .ts does not run test_bitcoin-qt
            u_loc, _ = runner._run_unit_stress(
                wt,
                ["src/qt/locale/bitcoin_en.ts"],
                time.monotonic() + 600.0,
            )
            self.assertFalse(u_loc["ran"])

        # 6. End-to-end run_job() for qt_only PR, draft GUI PR, and mixed Boost+Qt unit PR
        with tempfile.TemporaryDirectory() as tmp:
            root2 = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root2)
            gm2 = GitCloneManager(root2 / "clone", allow_local_repos=True)
            (upstream / "src" / "qt").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "qt" / "sendcoinsdialog.cpp").write_text("int qt_fn() { return 1; }\n", encoding="utf-8")
            run_git(["add", "src/qt/sendcoinsdialog.cpp"], cwd=upstream)
            run_git(["commit", "-m", "qt prod edit"], cwd=upstream)
            qt_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg_qt = DynamicConfig(
                worktree_dir=root2 / "wt",
                build_dir=root2 / "build",
                fuzz_build_dir=root2 / "build-fuzz",
                ccache_dir=root2 / "ccache",
                fuzz_corpora_dir=root2 / "fuzz_corpora",
                tmp_dir=root2 / "tmp",
                unit_runs=5,
                qt_direct_unit_runs=10,
                compile_matrix_enabled=True,
                tsan_enabled=True,
                clang_tidy_enabled=True,
                mutation_enabled=True,
                fuzz_enabled=True,
                valgrind_fuzz_enabled=True,
                fuzz_coverage_enabled=True,
                bench_sanity_enabled=True,
                overall_timeout_s=300.0,
            )
            runner_qt = DynamicRunner(cfg_qt, gm2)

            def fake_qt_job_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=False):
                cmd_list = list(cmd)
                exe = Path(cmd_list[0]).name
                if exe == "ctest":
                    return 0, "100% tests passed, 0 tests failed out of 12\n", False, 0.2
                if exe.startswith("test_bitcoin-qt"):
                    return 0, "All tests passed.\n", False, 0.05
                if exe.startswith("test_bitcoin"):
                    return 0, "OK\n", False, 0.05
                return 0, "", False, 0.05

            non_draft_suites = [s for s in DYNAMIC_SUITES if s != "draft_compile_check"]
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_job_subproc),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile",
                        return_value=(
                            {
                                "ran": True,
                                "ok": True,
                                "timed_out": False,
                                "elapsed_s": 0.2,
                                "ccache_hit_rate": "95.0%",
                                "qt_test_ran": True,
                                "qt_test_ok": True,
                                "qt_test_elapsed_s": 0.1,
                                "error_tail": "",
                            },
                            False,
                        ),
                    ) as m_nw,
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.2, "error_tail": ""}, False),
                    ) as m_gcc,
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "files_checked": 1, "warning_count": 0, "diagnostics": [], "error": ""}, False),
                    ) as m_tidy,
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_tsan_verify") as m_tsan,
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test") as m_mut,
                ):
                    res_qt = runner_qt.run_job(
                        job_id="job_qt_only",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=qt_head,
                        suites=non_draft_suites,
                        changed_files=["src/qt/sendcoinsdialog.cpp"],
                        has_prod_cpp_changes=True,
                    )

            self.assertTrue(res_qt["all_passed"])
            self.assertTrue(res_qt["build"]["ran"])
            self.assertTrue(res_qt["suites"]["nowallet_compile"]["ran"])
            self.assertTrue(res_qt["suites"]["gcc_compile"]["ran"])
            self.assertTrue(res_qt["suites"]["clang_tidy"]["ran"])
            self.assertTrue(res_qt["suites"]["ctest_all"]["ran"])
            self.assertTrue(res_qt["suites"]["unit_stress"]["ran"])
            self.assertEqual(res_qt["suites"]["unit_stress"]["results"][0]["suite"], "test_bitcoin-qt")
            self.assertEqual(res_qt["suites"]["unit_stress"]["results"][0]["runs"], 5)
            m_nw.assert_called_once()
            self.assertTrue(m_nw.call_args.kwargs["run_qt_tests"])
            m_gcc.assert_called_once()
            m_tidy.assert_called_once()
            # Non-GUI suites strictly skipped on qt_only
            m_tsan.assert_not_called()
            m_mut.assert_not_called()
            for skipped_name in ("tsan_verify", "bench_sanity", "functional_all", "flake_stress", "fuzz_smoke", "valgrind_fuzz", "fuzz_coverage", "mutation_test"):
                self.assertFalse(res_qt["suites"][skipped_name]["ran"], msg=skipped_name)

            # Draft GUI PR must compile nowallet_compile with run_qt_tests=False
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_job_subproc),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "error_tail": ""}, False),
                    ) as m_nw_draft,
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "error_tail": ""}, False),
                    ),
                ):
                    res_draft = runner_qt.run_job(
                        job_id="job_qt_draft",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=qt_head,
                        suites=["draft_compile_check"],
                        changed_files=["src/qt/sendcoinsdialog.cpp"],
                        has_prod_cpp_changes=True,
                    )
            self.assertTrue(res_draft["all_passed"])
            m_nw_draft.assert_called_once()
            self.assertFalse(m_nw_draft.call_args.kwargs["run_qt_tests"])

            # Mixed Boost + Qt unit-test-only PR (unit_only + has_qt_code) runs nowallet (with qt test) + gcc + unit_stress 5x/10x
            (upstream / "src" / "test").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "test" / "mempool_tests.cpp").write_text(
                "BOOST_FIXTURE_TEST_SUITE(mempool_tests, BasicTestingSetup)\nBOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            (upstream / "src" / "qt" / "test").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "qt" / "test" / "wallettests.cpp").write_text("void qt_w(){}\n", encoding="utf-8")
            run_git(["add", "src/test/mempool_tests.cpp", "src/qt/test/wallettests.cpp"], cwd=upstream)
            run_git(["commit", "-m", "mixed boost + qt unit tests"], cwd=upstream)
            mixed_unit_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_job_subproc),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "qt_test_ran": True, "qt_test_ok": True, "qt_test_elapsed_s": 0.05, "error_tail": ""}, False),
                    ) as m_nw_mix,
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "error_tail": ""}, False),
                    ) as m_gcc_mix,
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "files_checked": 2, "warning_count": 0, "diagnostics": [], "error": ""}, False),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_tsan_verify",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "build_ok": True, "ctest_total": 1, "ctest_passed": 1, "ctest_failed": 0, "functional_total": 0, "functional_passed": 0, "functional_failed": 0, "failed_tests": [], "failure_tail": ""}, False),
                    ),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test") as m_mut_mix,
                ):
                    progress_events: list[tuple[str, str, str]] = []
                    res_mix = runner_qt.run_job(
                        job_id="job_mixed_unit_qt",
                        repo_url=upstream.as_uri(),
                        base_sha=qt_head,
                        head_sha=mixed_unit_head,
                        suites=non_draft_suites,
                        changed_files=["src/test/mempool_tests.cpp", "src/qt/test/wallettests.cpp"],
                        has_prod_cpp_changes=False,
                        progress_cb=lambda ev, suite, detail, _extra=None: progress_events.append((ev, suite, detail)),
                    )
            self.assertTrue(res_mix["all_passed"])
            m_nw_mix.assert_called_once()
            self.assertTrue(m_nw_mix.call_args.kwargs["run_qt_tests"])
            m_gcc_mix.assert_called_once()
            m_mut_mix.assert_not_called()
            self.assertFalse(res_mix["suites"]["functional_all"]["ran"])
            mix_unit = {r["suite"]: r for r in res_mix["suites"]["unit_stress"]["results"]}
            self.assertEqual(mix_unit["mempool_tests"]["runs"], 5)
            self.assertEqual(mix_unit["test_bitcoin-qt"]["runs"], 10)
            self.assertIn(("suite_start", "unit_stress", "runs=5-10"), progress_events)

            # Pure-comment-only edit in src/qt/sendcoinsdialog.cpp skips nowallet/gcc/ctest/unit_stress
            (upstream / "src" / "qt" / "sendcoinsdialog.cpp").write_text(
                "// updated comment only\nint qt_fn() { return 1; }\n",
                encoding="utf-8",
            )
            run_git(["add", "src/qt/sendcoinsdialog.cpp"], cwd=upstream)
            run_git(["commit", "-m", "qt comment only"], cwd=upstream)
            qt_comment_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_job_subproc),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile") as m_nw_cmt,
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile") as m_gcc_cmt,
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "files_checked": 1, "warning_count": 0, "diagnostics": [], "error": ""}, False),
                    ) as m_tidy_cmt,
                ):
                    res_cmt = runner_qt.run_job(
                        job_id="job_qt_comment_only",
                        repo_url=upstream.as_uri(),
                        base_sha=mixed_unit_head,
                        head_sha=qt_comment_head,
                        suites=non_draft_suites,
                        changed_files=["src/qt/sendcoinsdialog.cpp"],
                        has_prod_cpp_changes=True,
                    )
            self.assertTrue(res_cmt["all_passed"])
            self.assertTrue(res_cmt["build"]["ran"])
            m_tidy_cmt.assert_called_once()
            m_nw_cmt.assert_not_called()
            m_gcc_cmt.assert_not_called()
            self.assertFalse(res_cmt["suites"]["ctest_all"]["ran"])
            self.assertFalse(res_cmt["suites"]["unit_stress"]["ran"])

            # Pure direct src/qt/test/ PR reports suite_start runs=10 for unit_stress
            (upstream / "src" / "qt" / "test" / "wallettests.cpp").write_text("void qt_w(){ int x = 1; (void)x; }\n", encoding="utf-8")
            run_git(["add", "src/qt/test/wallettests.cpp"], cwd=upstream)
            run_git(["commit", "-m", "qt direct test edit"], cwd=upstream)
            qt_direct_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            direct_events: list[tuple[str, str, str]] = []
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_qt_job_subproc),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "qt_test_ran": True, "qt_test_ok": True, "qt_test_elapsed_s": 0.05, "error_tail": ""}, False),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "error_tail": ""}, False),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy",
                        return_value=({"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "files_checked": 1, "warning_count": 0, "diagnostics": [], "error": ""}, False),
                    ),
                ):
                    res_direct = runner_qt.run_job(
                        job_id="job_qt_direct_test",
                        repo_url=upstream.as_uri(),
                        base_sha=qt_comment_head,
                        head_sha=qt_direct_head,
                        suites=non_draft_suites,
                        changed_files=["src/qt/test/wallettests.cpp"],
                        has_prod_cpp_changes=False,
                        progress_cb=lambda ev, suite, detail, _extra=None: direct_events.append((ev, suite, detail)),
                    )
            self.assertTrue(res_direct["all_passed"])
            self.assertIn(("suite_start", "unit_stress", "runs=10"), direct_events)

    def test_fsize_caps_short_tmpdir_cli_mapping_and_b1_prioritization(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            _SLOW_CANDIDATE_FUNC_SUBSTRINGS,
            _collect_candidate_functional_scripts,
        )

        # B1: narrowed feature_txindex_compatibility (not broad "compatibility")
        self.assertIn("feature_txindex_compatibility", _SLOW_CANDIDATE_FUNC_SUBSTRINGS)
        self.assertNotIn("compatibility", _SLOW_CANDIDATE_FUNC_SUBSTRINGS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _base_sha, head_sha, pr_sha = _create_local_repo(root)
            func_dir = upstream / "test" / "functional"
            func_dir.mkdir(parents=True, exist_ok=True)
            for fname in (
                "tool_utils.py",
                "tool_wallet.py",
                "interface_bitcoin_cli.py",
                "feature_txindex_compatibility.py",
                "feature_other_compatibility.py",
                "rpc_net.py",
                "wallet_spend.py",
                "wallet_basic.py",
                "mempool_limit.py",
            ):
                (func_dir / fname).write_text("print('ok')\n", encoding="utf-8")
            (func_dir / "test_runner.py").write_text(
                "BASE_SCRIPTS = [\n"
                '    "feature_txindex_compatibility.py",\n'
                '    "feature_other_compatibility.py",\n'
                '    "rpc_net.py",\n'
                '    "wallet_spend.py",\n'
                '    "wallet_basic.py",\n'
                '    "mempool_limit.py",\n'
                '    "tool_utils.py",\n'
                "]\n"
                "EXTENDED_SCRIPTS = []\n",
                encoding="utf-8",
            )
            (upstream / "src" / "test").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "test" / "validation_tests.cpp").write_text(
                "BOOST_AUTO_TEST_SUITE(validation_tests)\nBOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            (upstream / "src" / "wallet").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "wallet" / "spend.cpp").write_text("int spend() { return 1; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add scripts and wallet src"], cwd=upstream)
            new_head = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            # B2: deterministic CLI utility / data-test mappings (only when script exists on disk)
            self.assertEqual(
                _collect_candidate_functional_scripts(
                    upstream,
                    ["test/functional/data/util/txcreatedata_seq0.json"],
                    None,
                ),
                ["tool_utils.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/bitcoin-tx.cpp"], None),
                ["tool_utils.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/bitcoin-util.cpp"], None),
                ["tool_utils.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/bitcoin-wallet.cpp"], None),
                ["tool_wallet.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/wallet/wallettool.cpp"], None),
                ["tool_wallet.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/wallet/wallettool.h"], None),
                ["tool_wallet.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/bitcoin-cli.cpp"], None),
                ["interface_bitcoin_cli.py"],
            )
            self.assertEqual(
                _collect_candidate_functional_scripts(upstream, ["src/bitcoin-cli-stdin.cpp"], None),
                ["interface_bitcoin_cli.py"],
            )
            # Deduplicates when candidate_tests also suggests tool_utils.py
            self.assertEqual(
                _collect_candidate_functional_scripts(
                    upstream,
                    ["src/bitcoin-tx.cpp", "src/bitcoin-util.cpp"],
                    {"functional": ["tool_utils.py", "rpc_net.py"]},
                ),
                ["tool_utils.py", "rpc_net.py"],
            )
            # Does not add script when absent on disk
            empty_wt = root / "empty_wt"
            (empty_wt / "test" / "functional").mkdir(parents=True, exist_ok=True)
            self.assertEqual(
                _collect_candidate_functional_scripts(
                    empty_wt,
                    ["src/bitcoin-tx.cpp", "src/bitcoin-wallet.cpp", "src/bitcoin-cli.cpp"],
                    None,
                ),
                [],
            )

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                unit_runs=1,
                flake_runs=2,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = gm.prepare_worktree(upstream.as_uri(), head_sha, new_head, cfg.worktree_dir)

                # A2 + A3: ctest_all, unit_stress, functional_all, flake_stress pass 512MB + cleaned short TMPDIR; primary build uncapped
                seen_calls: list[tuple[list[str], dict[str, str], int | None]] = []

                def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, on_line=None, max_file_size_mb=None):
                    cmd_list = list(cmd)
                    env_dict = dict(env or {})
                    seen_calls.append((cmd_list, env_dict, max_file_size_mb))
                    if cmd_list[0] == "ctest":
                        return 0, "100% tests passed, 0 tests failed out of 5\n", False, 0.1
                    if any("test_runner.py" in a for a in cmd_list):
                        res_arg = next((a for a in cmd_list if a.startswith("--resultsfile=")), "")
                        if res_arg:
                            Path(res_arg.split("=", 1)[1]).write_text(
                                "Test,Status,Duration\nwallet_spend.py,Passed,1\n",
                                encoding="utf-8",
                            )
                        return 0, "1/1 - wallet_spend.py passed, 1 s\n", False, 0.1
                    return 0, "", False, 0.1

                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                ):
                    # Primary build stays uncapped
                    b_res, _ = runner._run_primary_build(
                        wt,
                        ["src/wallet/spend.cpp"],
                        targets=("test_bitcoin",),
                        deadline=time.monotonic() + 120.0,
                    )
                    self.assertTrue(b_res["ok"])
                    for _c, _e, fsize in seen_calls:
                        self.assertIsNone(fsize)

                    # ctest_all gets 512MB + short cleaned TMPDIR
                    seen_calls.clear()
                    ct_res, _ = runner._run_ctest_all(wt, time.monotonic() + 120.0, job_tag="job1234567890")
                    self.assertTrue(ct_res["ok"])
                    self.assertEqual(seen_calls[0][2], 512)
                    ct_tmp = Path(seen_calls[0][1]["TMPDIR"])
                    self.assertEqual(ct_tmp.parent, cfg.tmp_dir)
                    self.assertEqual(ct_tmp.name, "job123456789_ct")
                    self.assertFalse(ct_tmp.exists())

                    # unit_stress gets 512MB + short cleaned TMPDIR
                    seen_calls.clear()
                    u_res, _ = runner._run_unit_stress(
                        wt,
                        ["src/test/validation_tests.cpp"],
                        time.monotonic() + 120.0,
                        job_tag="unit1234567890",
                    )
                    self.assertTrue(u_res["ok"])
                    self.assertEqual(seen_calls[0][2], 512)
                    u_tmp = Path(seen_calls[0][1]["TMPDIR"])
                    self.assertEqual(u_tmp.parent, cfg.tmp_dir)
                    self.assertEqual(u_tmp.name, "unit12345678_u")
                    self.assertFalse(u_tmp.exists())

                    # functional_all gets 512MB + short cleaned TMPDIR
                    seen_calls.clear()
                    f_res, _ = runner._run_functional_all(
                        wt,
                        "func1234567890_long",
                        time.monotonic() + 120.0,
                        changed_files=["src/wallet/spend.cpp"],
                        candidate_scripts=["wallet_spend.py"],
                        scope="candidate",
                    )
                    self.assertTrue(f_res["ok"])
                    self.assertEqual(seen_calls[0][2], 512)
                    f_tmp = Path(seen_calls[0][1]["TMPDIR"])
                    self.assertEqual(f_tmp.parent, cfg.tmp_dir)
                    self.assertEqual(f_tmp.name, "func12345678_f")
                    self.assertFalse(f_tmp.exists())

                    # flake_stress gets 512MB + short cleaned TMPDIR + B1 txindex exclusion & wallet_* priority over rpc_net.py
                    seen_calls.clear()
                    fl_res, _ = runner._run_flake_stress(
                        wt,
                        ["src/wallet/spend.cpp"],
                        "flake1234567890_long",
                        time.monotonic() + 120.0,
                        candidate_functional_tests=[
                            "feature_txindex_compatibility.py",
                            "rpc_net.py",
                            "wallet_spend.py",
                            "wallet_basic.py",
                        ],
                    )
                    self.assertTrue(fl_res["ok"])
                    self.assertEqual(seen_calls[0][2], 512)
                    fl_tmp = Path(seen_calls[0][1]["TMPDIR"])
                    self.assertEqual(fl_tmp.parent, cfg.tmp_dir)
                    self.assertEqual(fl_tmp.name, "flake1234567_fl")
                    self.assertFalse(fl_tmp.exists())
                    self.assertIn("wallet_spend.py", seen_calls[0][0])
                    self.assertIn("wallet_basic.py", seen_calls[0][0])
                    self.assertNotIn("rpc_net.py", seen_calls[0][0])
                    self.assertNotIn("feature_txindex_compatibility.py", seen_calls[0][0])

                # B1 end-to-end: run_job forwards functional_all skipped_tests (stripping ' (gcc)') to mutation_runner
                captured_mut_kwargs: list[dict[str, Any]] = []

                def fake_mut_runner(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], bool]:
                    captured_mut_kwargs.append(dict(kwargs))
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1, "total_mutants": 0, "killed": 0, "survived": 0, "timeout": 0, "unviable": 0, "survivors": []}, False

                with (
                    mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                    mock.patch.object(
                        runner,
                        "_run_functional_all",
                        return_value=(
                            {
                                "ran": True,
                                "ok": True,
                                "timed_out": False,
                                "elapsed_s": 0.1,
                                "total": 2,
                                "passed": 0,
                                "skipped": 2,
                                "failed": 0,
                                "skipped_tests": ["wallet_bdb.py", "feature_dbcrash.py (gcc)"],
                                "failed_results": [],
                                "failure_tail": "",
                            },
                            False,
                        ),
                    ),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test", side_effect=fake_mut_runner),
                ):
                    runner.run_job(
                        job_id="job_b1_skip_fwd",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        suites=("functional_all", "mutation_test"),
                        changed_files=["src/wallet/spend.cpp"],
                        candidate_tests={"functional": ["wallet_bdb.py", "wallet_spend.py"]},
                        has_prod_cpp_changes=True,
                    )
                self.assertEqual(len(captured_mut_kwargs), 1)
                self.assertEqual(
                    captured_mut_kwargs[0].get("skipped_functional_tests"),
                    ["wallet_bdb.py", "feature_dbcrash.py"],
                )

                # B2 + B1 end-to-end: src/wallet/wallettool.cpp feeds tool_wallet.py to flake_stress AND mutation_test
                captured_mut_kwargs.clear()
                captured_flake_cands: list[list[str]] = []

                def fake_flake_stress(
                    _wt: Path,
                    _cf: Any,
                    _jid: str,
                    _dl: float,
                    *,
                    candidate_functional_tests: Any = (),
                ) -> tuple[dict[str, Any], bool]:
                    captured_flake_cands.append(list(candidate_functional_tests))
                    return {"ran": True, "ok": True, "oom_guarded": False, "runs_per_file": 2, "elapsed_s": 0.1, "timed_out": False, "failure_tail": "", "results": []}, False

                with (
                    mock.patch.object(runner, "_run_primary_build", return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False)),
                    mock.patch.object(runner, "_run_flake_stress", side_effect=fake_flake_stress),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test", side_effect=fake_mut_runner),
                ):
                    runner.run_job(
                        job_id="job_b2_cli_flow",
                        repo_url=upstream.as_uri(),
                        base_sha=head_sha,
                        head_sha=new_head,
                        suites=("flake_stress", "mutation_test"),
                        changed_files=["src/wallet/wallettool.cpp"],
                        candidate_tests={"functional": ["rpc_net.py"]},
                        has_prod_cpp_changes=True,
                    )
                self.assertEqual(captured_flake_cands, [["tool_wallet.py", "rpc_net.py"]])
                self.assertEqual(len(captured_mut_kwargs), 1)
                self.assertEqual(
                    captured_mut_kwargs[0].get("candidate_functional_tests"),
                    ["tool_wallet.py", "rpc_net.py"],
                )

                # A3: if probe_lsan_supported raises before unit_stress runs, no unit temp dir is leaked
                before_tmp = set(cfg.tmp_dir.iterdir()) if cfg.tmp_dir.exists() else set()
                with mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", side_effect=RuntimeError("probe boom")):
                    with self.assertRaises(RuntimeError):
                        runner._run_unit_stress(
                            wt,
                            ["src/test/validation_tests.cpp"],
                            time.monotonic() + 120.0,
                            job_tag="unit_leak_chk",
                        )
                after_tmp = set(cfg.tmp_dir.iterdir()) if cfg.tmp_dir.exists() else set()
                self.assertEqual(before_tmp, after_tmp)

    def test_collect_fuzz_targets_bounded_one_hop_test_helper_expansion(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            MAX_TEST_HELPER_FUZZ_FANOUT,
            _expand_test_helper_fuzz_targets,
        )
        from bitcoin_audit_worker.fuzz_deep_runner import find_directly_relevant_fuzz_targets

        self.assertEqual(MAX_TEST_HELPER_FUZZ_FANOUT, 15)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"

            # Production files
            (wt / "src" / "wallet").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "wallet" / "sqlite.h").write_text("// sqlite header\n", encoding="utf-8")
            (wt / "src" / "wallet" / "sqlite.cpp").write_text("#include <wallet/sqlite.h>\n", encoding="utf-8")
            (wt / "src" / "core").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "core" / "boundary.h").write_text("// boundary\n", encoding="utf-8")
            (wt / "src" / "core" / "boiler.h").write_text("// boiler\n", encoding="utf-8")
            (wt / "src" / "core" / "twohop.h").write_text("// twohop\n", encoding="utf-8")
            (wt / "src" / "core" / "cfile.c").write_text("// cfile\n", encoding="utf-8")
            (wt / "src" / "core" / "cfile.h").write_text("// cfile header\n", encoding="utf-8")

            # Valid 1-hop test-helper header (fanout=4 <= 15)
            (wt / "src" / "wallet" / "test").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "wallet" / "test" / "util.h").write_text(
                "#include <wallet/sqlite.h>\n",
                encoding="utf-8",
            )
            # Excluded *_test.h and *_tests.h headers
            (wt / "src" / "wallet" / "test" / "sqlite_test.h").write_text(
                "#include <wallet/sqlite.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "wallet" / "test" / "sqlite_tests.h").write_text(
                "#include <wallet/sqlite.h>\n",
                encoding="utf-8",
            )
            # Test helpers for fanout boundary (15 kept vs 16 dropped), 2-hop exclusion, and .c pairing
            (wt / "src" / "test" / "util").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "util" / "exact15.h").write_text(
                "#include <core/boundary.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "util" / "boiler16.h").write_text(
                "#include <core/boiler.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "util" / "hop1.h").write_text(
                "#include <core/twohop.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "util" / "hop2.h").write_text(
                "#include <test/util/hop1.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "util" / "cfile_helper.h").write_text(
                '#include "core/cfile.h"\n',
                encoding="utf-8",
            )

            # Wallet fuzz targets using src/wallet/test/util.h (mirrors real Bitcoin Core)
            wallet_fuzz_dir = wt / "src" / "wallet" / "test" / "fuzz"
            wallet_fuzz_dir.mkdir(parents=True, exist_ok=True)
            (wallet_fuzz_dir / "coincontrol.cpp").write_text(
                "#include <wallet/test/util.h>\nFUZZ_TARGET(coincontrol) {}\n",
                encoding="utf-8",
            )
            (wallet_fuzz_dir / "fees.cpp").write_text(
                "#include <wallet/test/util.h>\nFUZZ_TARGET(wallet_fees) {}\n",
                encoding="utf-8",
            )
            (wallet_fuzz_dir / "scriptpubkeyman.cpp").write_text(
                "#include <wallet/test/util.h>\n"
                "FUZZ_TARGET(scriptpubkeyman) {}\n"
                "FUZZ_TARGET_INIT(spkm_migration, init) {}\n",
                encoding="utf-8",
            )
            (wallet_fuzz_dir / "spend.cpp").write_text(
                "#include <wallet/test/util.h>\nFUZZ_TARGET(wallet_create_transaction) {}\n",
                encoding="utf-8",
            )
            # Fuzz files including excluded *_test.h / *_tests.h / path traversal
            (wallet_fuzz_dir / "excluded_helpers.cpp").write_text(
                "#include <wallet/test/sqlite_test.h>\n"
                "#include <wallet/test/sqlite_tests.h>\n"
                "#include <../../outside.h>\n"
                "FUZZ_TARGET(should_not_expand) {}\n",
                encoding="utf-8",
            )

            # Fanout=15 (kept, including duplicate include line in first file AND a non-target util .cpp
            # with zero FUZZ_TARGETs that must NOT inflate fan-out to 16), Fanout=16 (dropped), 2-hop (dropped)
            fuzz_dir = wt / "src" / "test" / "fuzz"
            fuzz_dir.mkdir(parents=True, exist_ok=True)
            (fuzz_dir / "util").mkdir(parents=True, exist_ok=True)
            (fuzz_dir / "util" / "exact15.cpp").write_text(
                "#include <test/util/exact15.h>\nint exact15_helper_impl() { return 1; }\n",
                encoding="utf-8",
            )
            for idx in range(15):
                dup = "#include <test/util/exact15.h>\n" if idx == 0 else ""
                (fuzz_dir / f"exact15_{idx:02d}.cpp").write_text(
                    f"#include <test/util/exact15.h>\n{dup}FUZZ_TARGET(exact15_t{idx:02d}) {{}}\n",
                    encoding="utf-8",
                )
            for idx in range(16):
                (fuzz_dir / f"boiler16_{idx:02d}.cpp").write_text(
                    f"#include <test/util/boiler16.h>\nFUZZ_TARGET(boiler16_t{idx:02d}) {{}}\n",
                    encoding="utf-8",
                )
            (fuzz_dir / "twohop_fuzz.cpp").write_text(
                "#include <test/util/hop2.h>\nFUZZ_TARGET(twohop_target) {}\n",
                encoding="utf-8",
            )
            (fuzz_dir / "cfile_fuzz.cpp").write_text(
                "#include <test/util/cfile_helper.h>\n#include <test/util/bad\x00name.h>\nFUZZ_TARGET(cfile_target) {}\n",
                encoding="utf-8",
            )

            cfg = DynamicConfig(tmp_dir=root / "tmp", build_dir=root / "build", fuzz_coverage_enabled=True)
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone", allow_local_repos=True))

            # 1. Changing paired .cpp expands to all 5 wallet targets, deduping candidates and ignoring *_test(s).h
            collected = runner._collect_fuzz_targets(
                wt,
                ["src/wallet/sqlite.cpp"],
                {"fuzz": ["fuzz:wallet_fees"]},
            )
            self.assertEqual(
                collected,
                [
                    "wallet_fees",
                    "coincontrol",
                    "scriptpubkeyman",
                    "spkm_migration",
                    "wallet_create_transaction",
                ],
            )

            # 2. Changing production .h directly and paired .c also expand
            self.assertEqual(
                set(_expand_test_helper_fuzz_targets(wt, ["src/wallet/sqlite.h"])),
                {"coincontrol", "wallet_fees", "scriptpubkeyman", "spkm_migration", "wallet_create_transaction"},
            )
            self.assertEqual(_expand_test_helper_fuzz_targets(wt, ["src/core/cfile.c"]), ["cfile_target"])

            # 3. Exact fanout boundary: 15 included (non-target util .cpp does NOT inflate count to 16),
            #    16 ignored; 2-hop ignored; non-prod & malformed NUL/traversal paths safely ignored
            self.assertEqual(len(_expand_test_helper_fuzz_targets(wt, ["src/core/boundary.h"])), 15)
            self.assertEqual(_expand_test_helper_fuzz_targets(wt, ["src/core/boiler.h"]), [])
            self.assertEqual(_expand_test_helper_fuzz_targets(wt, ["src/core/twohop.h"]), [])
            self.assertEqual(_expand_test_helper_fuzz_targets(wt, ["src/wallet/test/util.h"]), [])
            self.assertEqual(_expand_test_helper_fuzz_targets(wt, ["src/wallet/test/sqlite_tests.cpp"]), [])
            self.assertEqual(
                _expand_test_helper_fuzz_targets(wt, ["src/core/bad\x00.cpp", "src/core/../core/cfile.c"]),
                [],
            )

            # 3b. Symlinked fuzz directory or helper header escaping worktree is rejected (when OS permits symlinks)
            sym_wt = root / "sym_wt"
            outside_dir = root / "outside_escape"
            (sym_wt / "src" / "core").mkdir(parents=True, exist_ok=True)
            (sym_wt / "src" / "core" / "escaped.h").write_text("// escaped\n", encoding="utf-8")
            (sym_wt / "src" / "test" / "util").mkdir(parents=True, exist_ok=True)
            outside_dir.mkdir(parents=True, exist_ok=True)
            (outside_dir / "escape.cpp").write_text(
                "#include <test/util/escape_helper.h>\nFUZZ_TARGET(escape_target) {}\n",
                encoding="utf-8",
            )
            (outside_dir / "outside_helper.h").write_text("#include <core/escaped.h>\n", encoding="utf-8")
            try:
                (sym_wt / "src" / "test" / "fuzz").symlink_to(outside_dir, target_is_directory=True)
                (sym_wt / "src" / "test" / "util" / "escape_helper.h").symlink_to(outside_dir / "outside_helper.h")
            except OSError:
                pass
            else:
                self.assertEqual(_expand_test_helper_fuzz_targets(sym_wt, ["src/core/escaped.h"]), [])

            # 4. 1-hop helper targets are NOT pinned by find_directly_relevant_fuzz_targets()
            pinned = find_directly_relevant_fuzz_targets(
                wt,
                ["src/wallet/sqlite.cpp", "src/wallet/sqlite.h"],
                collected,
            )
            self.assertEqual(pinned, set())

            # 5. End-to-end pre-filter in run_job drops 0-hit 1-hop target (coincontrol) and keeps hitting 4
            upstream, _base, head, pr_sha = _create_local_repo(root)
            (upstream / "src" / "wallet" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "wallet" / "sqlite.h").write_text("// h\n", encoding="utf-8")
            (upstream / "src" / "wallet" / "sqlite.cpp").write_text("int sql() { return 1; }\n", encoding="utf-8")
            (upstream / "src" / "wallet" / "test" / "util.h").write_text(
                "#include <wallet/sqlite.h>\n", encoding="utf-8"
            )
            for fname, body in (
                ("coincontrol.cpp", "#include <wallet/test/util.h>\nFUZZ_TARGET(coincontrol) {}\n"),
                ("fees.cpp", "#include <wallet/test/util.h>\nFUZZ_TARGET(wallet_fees) {}\n"),
                (
                    "scriptpubkeyman.cpp",
                    "#include <wallet/test/util.h>\nFUZZ_TARGET(scriptpubkeyman) {}\nFUZZ_TARGET(spkm_migration) {}\n",
                ),
                ("spend.cpp", "#include <wallet/test/util.h>\nFUZZ_TARGET(wallet_create_transaction) {}\n"),
            ):
                (upstream / "src" / "wallet" / "test" / "fuzz" / fname).write_text(body, encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "add wallet sqlite + 1-hop fuzz helpers"], cwd=upstream)
            b_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            (upstream / "src" / "wallet" / "sqlite.cpp").write_text("int sql() { return 2; }\n", encoding="utf-8")
            run_git(["add", "."], cwd=upstream)
            run_git(["commit", "-m", "modify sqlite.cpp"], cwd=upstream)
            h_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            cfg_job = DynamicConfig(
                worktree_dir=root / "wt_job",
                build_dir=root / "build_job",
                fuzz_build_dir=root / "build_fuzz_job",
                ccache_dir=root / "ccache_job",
                fuzz_corpora_dir=root / "corpora_job",
                tmp_dir=root / "tmp_job",
                fuzz_enabled=True,
                fuzz_coverage_enabled=True,
                valgrind_fuzz_enabled=False,
                mutation_enabled=False,
                clang_tidy_enabled=False,
                tsan_enabled=False,
                compile_matrix_enabled=False,
                idle_fuzz_enabled=False,
            )
            job_runner = DynamicRunner(cfg_job, GitCloneManager(root / "clone_job", allow_local_repos=True))
            cov_seen_targets: list[list[str]] = []

            def fake_cov(_wt, targets, _chg, _cfg, **_kwargs):
                cov_seen_targets.append(list(targets))
                reaching = [t for t in targets if t != "coincontrol"]
                filtered = [t for t in targets if t == "coincontrol"]
                return (
                    {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 1.0,
                        "changed_lines_total": 1,
                        "changed_lines_covered": 1,
                        "coverage_pct": 100.0,
                        "uncovered_hunks": [],
                        "targets_checked": list(targets),
                        "targets_reaching_changed_files": reaching,
                        "targets_filtered_out": filtered,
                        "target_hits": {t: (0 if t == "coincontrol" else 10) for t in targets},
                        "target_replay_s": {t: 0.1 for t in targets},
                        "prefilter_complete": True,
                        "error": "",
                    },
                    {"src/wallet/sqlite.cpp": {1}},
                    False,
                )

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch.object(
                    job_runner,
                    "_run_primary_build",
                    return_value=({"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""}, False),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=fake_cov),
                mock.patch.object(
                    job_runner,
                    "_run_fuzz_smoke",
                    return_value=(
                        {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "seconds_per_target": 10,
                            "elapsed_s": 0.2,
                            "timed_out": False,
                            "nondeterminism_ok": True,
                            "results": [],
                        },
                        False,
                        [],
                    ),
                ) as m_smoke,
            ):
                job_res = job_runner.run_job(
                    job_id="one_hop_pf",
                    repo_url=upstream.as_uri(),
                    base_sha=b_sha,
                    head_sha=h_sha,
                    has_prod_cpp_changes=True,
                    suites=["fuzz_smoke", "fuzz_coverage"],
                    changed_files=["src/wallet/sqlite.cpp"],
                    candidate_tests={"fuzz": []},
                )

            self.assertEqual(job_res["status"], "completed")
            self.assertEqual(
                set(cov_seen_targets[0]),
                {"coincontrol", "wallet_fees", "scriptpubkeyman", "spkm_migration", "wallet_create_transaction"},
            )
            self.assertEqual(
                set(m_smoke.call_args.args[1]),
                {"wallet_fees", "scriptpubkeyman", "spkm_migration", "wallet_create_transaction"},
            )
            self.assertEqual(job_res["suites"]["fuzz_smoke"]["filtered_out_targets"], ["coincontrol"])
            self.assertEqual(job_res["suites"]["fuzz_coverage"]["targets_pinned"], [])

    def test_expand_test_helper_fuzz_targets_prunes_symlinked_subdirectories(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _expand_test_helper_fuzz_targets

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            outside_dir = root / "outside_fuzz_escape"

            (wt / "src" / "core").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "core" / "target.h").write_text("// target\n", encoding="utf-8")
            (wt / "src" / "core" / "decoy.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(in_tree_symlink_target) {}\n",
                encoding="utf-8",
            )
            (wt / "src" / "core" / "in_tree_helper.h").write_text(
                "#include <core/target.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "util").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "util" / "helper.h").write_text(
                "#include <core/target.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "real_sub").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "fuzz" / "real_sub" / "nested.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(real_nested_target) {}\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "via_sym_helper.cpp").write_text(
                "#include <test/util_sym/in_tree_helper.h>\nFUZZ_TARGET(via_sym_helper_target) {}\n",
                encoding="utf-8",
            )
            (wt / "src" / "wallet" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "wallet" / "test" / "fuzz" / "wallet_real.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(wallet_real_target) {}\n",
                encoding="utf-8",
            )
            (outside_dir / "deep").mkdir(parents=True, exist_ok=True)
            (outside_dir / "escape.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(outside_escape_target) {}\n",
                encoding="utf-8",
            )
            (outside_dir / "deep" / "deep_escape.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(outside_deep_target) {}\n",
                encoding="utf-8",
            )

            try:
                (wt / "src" / "test" / "fuzz" / "symlink_outside").symlink_to(
                    outside_dir, target_is_directory=True
                )
                (wt / "src" / "test" / "fuzz" / "real_sub" / "nested_symlink_outside").symlink_to(
                    outside_dir, target_is_directory=True
                )
                (wt / "src" / "wallet" / "test" / "fuzz" / "symlink_outside_wallet").symlink_to(
                    outside_dir, target_is_directory=True
                )
                (wt / "src" / "test" / "fuzz" / "symlink_in_tree").symlink_to(
                    wt / "src" / "core", target_is_directory=True
                )
                (wt / "src" / "test" / "fuzz" / "symlink_loop").symlink_to(
                    wt / "src" / "test" / "fuzz", target_is_directory=True
                )
                (wt / "src" / "test" / "fuzz" / "symlink_dir.cpp").symlink_to(
                    outside_dir, target_is_directory=True
                )
                (wt / "src" / "test" / "fuzz" / "broken_symlink.cpp").symlink_to(
                    outside_dir / "missing.cpp"
                )
                (wt / "src" / "test" / "fuzz" / "symlink_file.cpp").symlink_to(
                    outside_dir / "escape.cpp"
                )
                (wt / "src" / "test" / "util_sym").symlink_to(
                    wt / "src" / "core", target_is_directory=True
                )
            except NotImplementedError as exc:
                self.skipTest(f"Symlink creation unavailable on this host: {exc}")
            except OSError as exc:
                if os.name == "nt":
                    self.skipTest(f"Symlink creation unavailable on unprivileged Windows: {exc}")
                raise

            scanned_dirs: list[Path] = []
            orig_scandir = os.scandir

            def spy_scandir(path: Any = "."):
                scanned_dirs.append(Path(os.fspath(path)))
                return orig_scandir(path)

            with (
                mock.patch("os.scandir", side_effect=spy_scandir),
                mock.patch.object(Path, "rglob", side_effect=AssertionError("must not call rglob")),
            ):
                expanded = _expand_test_helper_fuzz_targets(wt, ["src/core/target.h"])

            self.assertEqual(expanded, ["real_nested_target", "wallet_real_target"])
            self.assertIn(wt / "src" / "test" / "fuzz" / "real_sub", scanned_dirs)
            self.assertIn(wt / "src" / "wallet" / "test" / "fuzz", scanned_dirs)
            forbidden_names = {
                "symlink_outside",
                "nested_symlink_outside",
                "symlink_outside_wallet",
                "symlink_in_tree",
                "symlink_loop",
                "symlink_dir.cpp",
            }
            outside_resolved = outside_dir.resolve()
            core_resolved = (wt / "src" / "core").resolve()
            for scanned in scanned_dirs:
                self.assertNotIn(scanned.name, forbidden_names)
                scanned_resolved = scanned.resolve()
                self.assertFalse(scanned_resolved.is_relative_to(outside_resolved))
                self.assertFalse(scanned_resolved.is_relative_to(core_resolved))

    def test_expand_test_helper_fuzz_targets_prunes_symlinked_subdir_without_symlink_privs(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import _expand_test_helper_fuzz_targets

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            (wt / "src" / "core").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "core" / "target.h").write_text("// target\n", encoding="utf-8")
            (wt / "src" / "test" / "util").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "util" / "helper.h").write_text(
                "#include <core/target.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "wallet" / "test").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "wallet" / "test" / "util.h").write_text(
                "#include <core/target.h>\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "real_sub").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "fuzz" / "real_sub" / "kept.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(kept_target) {}\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "pruned_sym_sub").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "test" / "fuzz" / "pruned_sym_sub" / "escaped.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(pruned_target) {}\n",
                encoding="utf-8",
            )
            (wt / "src" / "wallet" / "test" / "fuzz" / "pruned_wallet_sub").mkdir(
                parents=True, exist_ok=True
            )
            (wt / "src" / "wallet" / "test" / "fuzz" / "pruned_wallet_sub" / "escaped_w.cpp").write_text(
                "#include <test/util/helper.h>\nFUZZ_TARGET(pruned_wallet_target) {}\n",
                encoding="utf-8",
            )
            (wt / "src" / "wallet" / "test" / "fuzz" / "wallet_kept.cpp").write_text(
                "#include <wallet/test/util.h>\nFUZZ_TARGET(wallet_kept_target) {}\n",
                encoding="utf-8",
            )

            orig_is_symlink = Path.is_symlink
            orig_lstat = Path.lstat
            orig_walk = os.walk
            orig_scandir = os.scandir
            walk_followlinks: list[bool] = []
            scanned_dirs: list[Path] = []

            def fake_is_symlink(self_path: Path) -> bool:
                if self_path.name in {"pruned_sym_sub", "pruned_wallet_sub"}:
                    return True
                return orig_is_symlink(self_path)

            def spy_walk(top: Any, topdown: bool = True, onerror: Any = None, followlinks: bool = False):
                walk_followlinks.append(followlinks)
                return orig_walk(top, topdown=topdown, onerror=onerror, followlinks=followlinks)

            def spy_scandir(path: Any = "."):
                scanned_dirs.append(Path(os.fspath(path)))
                return orig_scandir(path)

            with (
                mock.patch.object(Path, "is_symlink", fake_is_symlink),
                mock.patch.object(Path, "rglob", side_effect=AssertionError("must not call rglob")),
                mock.patch("os.walk", side_effect=spy_walk),
                mock.patch("os.scandir", side_effect=spy_scandir),
            ):
                expanded = _expand_test_helper_fuzz_targets(wt, ["src/core/target.h"])

            self.assertEqual(expanded, ["kept_target", "wallet_kept_target"])
            self.assertEqual(walk_followlinks, [False, False])
            self.assertIn(wt / "src" / "test" / "fuzz" / "real_sub", scanned_dirs)
            self.assertNotIn("pruned_sym_sub", {p.name for p in scanned_dirs})
            self.assertNotIn("pruned_wallet_sub", {p.name for p in scanned_dirs})

            # Intermediate ancestor symlink (src/test) must block BOTH walking src/test/fuzz
            # AND reading src/test/util/helper.h, while non-symlinked wallet helpers still expand
            def fake_ancestor_symlink(self_path: Path) -> bool:
                if self_path == wt / "src" / "test":
                    return True
                return orig_is_symlink(self_path)

            ancestor_scanned: list[Path] = []

            def spy_ancestor_scandir(path: Any = "."):
                ancestor_scanned.append(Path(os.fspath(path)))
                return orig_scandir(path)

            with (
                mock.patch.object(Path, "is_symlink", fake_ancestor_symlink),
                mock.patch("os.scandir", side_effect=spy_ancestor_scandir),
            ):
                expanded_ancestor = _expand_test_helper_fuzz_targets(wt, ["src/core/target.h"])

            self.assertEqual(expanded_ancestor, ["wallet_kept_target"])
            self.assertFalse(
                any((wt / "src" / "test" / "fuzz") == p for p in ancestor_scanned)
            )

            # Windows NTFS junction / reparse-point fallback (covers Python 3.11 where Path.is_junction is absent)
            reparse_bit = 0x400
            reparse_scanned: list[Path] = []

            def spy_reparse_scandir(path: Any = "."):
                reparse_scanned.append(Path(os.fspath(path)))
                return orig_scandir(path)

            def fake_reparse_lstat(self_path: Path) -> Any:
                real_st = orig_lstat(self_path)
                if self_path.name == "pruned_sym_sub":
                    return types.SimpleNamespace(st_mode=real_st.st_mode, st_file_attributes=reparse_bit)
                return real_st

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(Path, "is_symlink", lambda _self: False))
                if hasattr(Path, "is_junction"):
                    stack.enter_context(mock.patch.object(Path, "is_junction", lambda _self: False))
                stack.enter_context(mock.patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_bit, create=True))
                stack.enter_context(mock.patch.object(Path, "lstat", fake_reparse_lstat))
                stack.enter_context(mock.patch("os.scandir", side_effect=spy_reparse_scandir))
                expanded_reparse = _expand_test_helper_fuzz_targets(wt, ["src/core/target.h"])

            self.assertEqual(
                expanded_reparse,
                ["kept_target", "pruned_wallet_target", "wallet_kept_target"],
            )
            self.assertIn(wt / "src" / "test" / "fuzz" / "real_sub", reparse_scanned)
            self.assertNotIn("pruned_sym_sub", {p.name for p in reparse_scanned})

    def test_flake_stress_slow_script_budget_high_scale_and_timeout_factor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            func_dir = wt / "test" / "functional"
            func_dir.mkdir(parents=True)
            all_names = [
                "feature_fee_estimation.py",
                "feature_pruning.py",
                *(f"feature_fast_{i}.py" for i in range(8)),
            ]
            for name in all_names:
                (func_dir / name).write_text("print('ok')\n", encoding="utf-8")
            build = root / "build"
            (build / "test" / "functional").mkdir(parents=True)
            (build / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")

            seen_cmds: list[list[str]] = []
            seen_timeouts: list[float] = []

            def fake_pass(cmd, **kwargs):
                seen_cmds.append(list(cmd))
                seen_timeouts.append(float(kwargs["timeout_s"]))
                for arg in cmd:
                    if isinstance(arg, str) and arg.startswith("--resultsfile="):
                        csv_p = Path(arg.split("=", 1)[1])
                        script_args = [a for a in cmd if isinstance(a, str) and a.endswith(".py") and "test_runner.py" not in a]
                        rows = ["TEST,STATUS,DURATION\n"]
                        for sc in script_args:
                            rows.append(f"{sc},Passed,1\n")
                        csv_p.write_text("".join(rows), encoding="utf-8")
                return 0, "ALL PASSED", False, 1.0

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                flake_runs=10,
                flake_jobs=3,
                flake_timeout_s=1800.0,
                functional_timeout_factor=3,
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))

            with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_pass):
                # 1. Single directly-edited slow script gets 2x base flake_timeout_s (3600s) + --timeout-factor=3
                res_slow1, to1 = runner._run_flake_stress(
                    wt,
                    ["test/functional/feature_fee_estimation.py"],
                    "jobslow1",
                    time.monotonic() + 10000.0,
                )
                # 2. Two directly-edited slow scripts cap at 3x base flake_timeout_s (5400s)
                res_slow2, to2 = runner._run_flake_stress(
                    wt,
                    ["test/functional/feature_fee_estimation.py", "test/functional/feature_pruning.py"],
                    "jobslow2",
                    time.monotonic() + 10000.0,
                )
                # 3. 8 normal scripts with flake_timeout_s=1800.0 scale UP to 2700s (not shrunk to 1800s)
                res_many, to3 = runner._run_flake_stress(
                    wt,
                    [f"test/functional/feature_fast_{i}.py" for i in range(8)],
                    "jobmany",
                    time.monotonic() + 10000.0,
                )

            self.assertFalse(to1)
            self.assertTrue(res_slow1["ok"])
            self.assertEqual(res_slow1["runs_per_file"], 10)
            self.assertEqual(seen_timeouts[0], 3600.0)
            self.assertIn("--timeout-factor=3", seen_cmds[0])
            self.assertNotIn("--timeout-factor=2", seen_cmds[0])

            self.assertFalse(to2)
            self.assertTrue(res_slow2["ok"])
            self.assertEqual(seen_timeouts[1], 5400.0)

            self.assertFalse(to3)
            self.assertTrue(res_many["ok"])
            self.assertEqual(seen_timeouts[2], 2700.0)

    def test_extract_diff_warnings_cmake_all_files_werror_and_fuzz_build_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            (wt / "src" / "test" / "fuzz").mkdir(parents=True)
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                build_jobs=4,
            )

            # 1. build_fuzz enables -DCMAKE_COMPILE_WARNING_AS_ERROR=ON
            fuzz_cmd = build_fuzz_cmake_configure_cmd(wt, cfg.fuzz_build_dir, cfg)
            self.assertIn("-DCMAKE_COMPILE_WARNING_AS_ERROR=ON", fuzz_cmd)

            # 2. CMake PR captures warnings & -Werror errors across ALL in-tree files,
            #    normalizes away worktree prefix, and rejects system/build/traversal paths
            out = "\n".join(
                [
                    "/usr/include/stdio.h:10:5: warning: system header warn [-Wunused]",
                    f"{cfg.build_dir}/src/bitcoin-build-config.h:3:1: warning: generated warn [-Wunused-macros]",
                    f"{wt}/../escape.cpp:1:1: warning: outside worktree [-Wunused]",
                    "../escape_rel.cpp:2:1: warning: relative traversal [-Wunused]",
                    f"{wt}/src/test/fuzz/fuzz.cpp:44:18: error: extra ';' outside of a function [-Werror,-Wc++98-compat-extra-semi]",
                    f"{wt}/src/net.cpp:120:5: warning: unused variable 'x' [-Wunused-variable]",
                    f"{wt}/src/bad.cpp:10:1: error: use of undeclared identifier 'nope'",
                ]
            )
            diags = extract_diff_warnings(out, ["CMakeLists.txt"], worktree_dir=wt)
            self.assertEqual(
                diags,
                [
                    "src/test/fuzz/fuzz.cpp:44:18: error: extra ';' outside of a function [-Werror,-Wc++98-compat-extra-semi]",
                    "src/net.cpp:120:5: warning: unused variable 'x' [-Wunused-variable]",
                ],
            )

            # Non-CMake PR captures only changed files (including -Werror errors)
            diags_non_cmake = extract_diff_warnings(out, ["src/test/fuzz/fuzz.cpp"], worktree_dir=wt)
            self.assertEqual(
                diags_non_cmake,
                [
                    "src/test/fuzz/fuzz.cpp:44:18: error: extra ';' outside of a function [-Werror,-Wc++98-compat-extra-semi]",
                ],
            )

            # Relative paths emitted from build_dir: ../wt/src/net.cpp resolves in-tree while
            # relative generated build-dir headers (existing only in build_dir) are rejected.
            (wt / "src" / "net.cpp").write_text("int x = 0;\n", encoding="utf-8")
            (cfg.build_dir / "src").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "src" / "bitcoin-build-config.h").write_text("#define X 1\n", encoding="utf-8")
            rel_out = (
                "../wt/src/net.cpp:10:5: warning: real rel warn [-Wunused]\n"
                "src/bitcoin-build-config.h:1:1: warning: gen header warn [-Wunused-macros]\n"
            )
            diags_rel = extract_diff_warnings(
                rel_out,
                ["CMakeLists.txt"],
                worktree_dir=wt,
                build_dir=cfg.build_dir,
            )
            self.assertEqual(diags_rel, ["src/net.cpp:10:5: warning: real rel warn [-Wunused]"])

            # 3. _run_fuzz_build collects & merges diff_warnings across configure + build + OOM retry
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone"))
            build_calls = 0

            def fake_fuzz_build_oom_then_ok(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                nonlocal build_calls
                if list(cmd)[:2] == ["cmake", "--build"]:
                    build_calls += 1
                    if build_calls == 1:
                        return (
                            OOM_GUARD_RETURN_CODE,
                            f"{wt}/src/validation.cpp:10:5: warning: fuzz warn 1 [-Wunused]\n"
                            "[OOM-GUARD] Terminated subprocess group\n",
                            False,
                            0.2,
                        )
                    return (
                        0,
                        f"{wt}/src/validation.cpp:20:5: warning: fuzz warn 2 [-Wsign-compare]\n",
                        False,
                        0.2,
                    )
                return 0, "", False, 0.1

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_fuzz_build_oom_then_ok),
                mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
            ):
                fb_res, fb_to = runner._run_fuzz_build(
                    wt,
                    deadline=time.monotonic() + 300.0,
                    changed_files=["src/validation.cpp"],
                )
            self.assertFalse(fb_to)
            self.assertTrue(fb_res["ok"])
            self.assertEqual(
                fb_res["diff_warnings"],
                [
                    "src/validation.cpp:10:5: warning: fuzz warn 1 [-Wunused]",
                    "src/validation.cpp:20:5: warning: fuzz warn 2 [-Wsign-compare]",
                ],
            )

    def test_non_test_cpp_comment_only_predicate_allow_and_fail_closed(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            _all_cpp_files_comment_only,
            _is_non_fuzz_test_or_doc_path,
            _is_non_test_cpp_comment_only_pr,
        )
        from bitcoin_audit_worker.git_sync import run_git

        # 1. Direct path-partition boundary checks (_is_non_fuzz_test_or_doc_path)
        for allowed in (
            "src/test/script_tests.cpp",
            "./src/test/script_tests.cpp",
            "src/wallet/test/coinselector_tests.cpp",
            "src/qt/test/wallettests.cpp",
            "src/qt/test/util.h",
            "test/functional/mempool_accept.py",
            "test/functional/test_runner.py",
            "test/functional/test_framework/test_node.py",
            "test/functional/data/tx_valid.json",
            "test/functional/mocks/signer.py",
            "doc/notes.md",
            "doc/man/bitcoind.1",
            "README.md",
            "src/policy/NOTES.md",
            "COPYING",
            "README.txt",
            "src/qt/locale/bitcoin_en.ts",
        ):
            self.assertTrue(
                _is_non_fuzz_test_or_doc_path(allowed),
                msg=f"Expected allowed non-fuzz test/doc path: {allowed}",
            )

        for rejected in (
            "",
            "src/policy/policy.cpp",
            "src/policy/policy.h",
            "src/test/fuzz/script_ops.cpp",
            "src/fuzz/test/foo_tests.cpp",
            "src/qt/test/fuzz/foo.cpp",
            "src/qt/test/README.json",
            "SRC/QT/TEST/foo.cpp",
            "src/test/util/txmempool.cpp",
            "src/wallet/test/util.h",
            "src/test/setup_common.cpp",
            "CMakeLists.txt",
            "src/qt/test/CMakeLists.txt",
            "test/functional/data/CMakeLists.txt",
            "doc/CMakeLists.txt",
            "cmake/foo.cmake",
            "test/functional/data/foo.cmake",
            "doc/foo.cmake",
            "test/sanitizer_suppressions/ubsan",
            "test/functional/data/foo.supp",
            "ci/README.md",
            "depends/README.md",
            "cmake/README.md",
            "test/lint/README.md",
            "test/util/bitcoin-util-test.py",
            "src/ipc/capnp/init.capnp",
            "src/SECURITY.cpp",
            "src/README_helper.h",
            "src/SECURITY.S",
            "src/SECURITY.asm",
            "src/SECURITY.capnp",
            "src/README.in",
            "src/README.cmake.in",
            "src/COPYING.qrc",
            "src/SECURITY.json",
            "src/SECURITY.rc",
            "src/NOTES.txt",
            "doc/foo.S",
            "doc/foo.asm",
            "doc/foo.capnp",
            "doc/foo.py",
            "doc/foo.cpp",
            "doc/Doxyfile.in",
            "test/functional/data/foo.cpp",
            "test/functional/test_framework/foo.h",
            "test/functional/mocks/foo.c",
            "test/functional/data/foo.S",
            "test/functional/data/foo.capnp",
            "doc/../src/policy/policy.cpp",
            "doc/..\\src\\policy\\policy.cpp",
            "test/functional/data/../../src/policy/policy.cpp",
            "test/functional/data/..\\..\\src\\policy\\policy.cpp",
        ):
            self.assertFalse(
                _is_non_fuzz_test_or_doc_path(rejected),
                msg=f"Expected fail-closed rejection for path: {rejected}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            upstream = Path(tmp) / "upstream"
            upstream.mkdir()
            run_git(["init", "-b", "main"], cwd=upstream)
            run_git(["config", "user.name", "Test"], cwd=upstream)
            run_git(["config", "user.email", "test@example.com"], cwd=upstream)

            def _write_rel(rel: str, content: str) -> None:
                target = upstream / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

            def _commit(msg: str) -> str:
                run_git(["add", "-A"], cwd=upstream)
                run_git(["commit", "--allow-empty", "-m", msg], cwd=upstream)
                return run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            _write_rel("src/policy/policy.cpp", "// old comment\nint PolicyCheck(int x) { return x > 0; }\n")
            _write_rel("src/policy/deleted_file.cpp", "// to delete\nint OldHelper() { return 1; }\n")
            _write_rel(
                "src/consensus/tx_verify.cpp",
                "int VerifyTx(int x) {\n    int a = x + 1;\n    int b = a * 2;\n    int c = b - 3;\n    return c;\n}\n",
            )
            _write_rel("src/test/script_tests.cpp", "void TestScript() { /* v1 */ }\n")
            _write_rel("src/test/transaction_tests.cpp", "void TestTx() { /* v1 */ }\n")
            _write_rel("src/qt/test/wallettests.cpp", "void TestQtWallet() { /* v1 */ }\n")
            _write_rel("src/qt/locale/bitcoin_en.ts", "<TS></TS>\n")
            _write_rel("src/test/fuzz/script_ops.cpp", "void FuzzScript(int x) { (void)x; }\n")
            _write_rel("src/test/util/txmempool.cpp", "int MakeTxMempool() { return 1; }\n")
            _write_rel("src/wallet/test/util.h", "inline int WalletTestUtil() { return 1; }\n")
            _write_rel("src/SECURITY.cpp", "int SecurityCheck() { return 1; }\n")
            _write_rel("src/SECURITY.S", ".globl sec_fn\nsec_fn:\n    ret\n")
            _write_rel("depends/helper.h", "// old depends comment\ninline int DepHelper() { return 1; }\n")
            _write_rel("test/functional/mempool_accept.py", "def run(): return 1\n")
            _write_rel("test/functional/test_runner.py", "BASE_SCRIPTS = []\n")
            _write_rel("test/functional/test_framework/test_node.py", "class TestNode: pass\n")
            _write_rel("test/functional/data/sample.json", "{}\n")
            _write_rel("test/functional/mocks/mock.py", "def mock(): return 1\n")
            _write_rel("doc/notes.md", "# Notes\n")
            _write_rel("CMakeLists.txt", "project(bitcoin)\n")
            _write_rel("cmake/foo.cmake", "# cmake\n")
            _write_rel("test/sanitizer_suppressions/ubsan", "vptr:foo\n")
            _write_rel("test/util/bitcoin-util-test.py", "def main(): pass\n")
            _write_rel("src/ipc/capnp/init.capnp", "@0x1234;\n")
            base_sha = _commit("base")

            # Empty commit (no file content change) -> _all_cpp_files_comment_only returns False
            empty_sha = _commit("empty commit")
            self.assertFalse(_all_cpp_files_comment_only(upstream, base_sha, empty_sha, ["src/policy/policy.cpp"]))
            self.assertFalse(_all_cpp_files_comment_only(upstream, "", empty_sha, ["src/policy/policy.cpp"]))
            self.assertFalse(_all_cpp_files_comment_only(upstream, base_sha, "", ["src/policy/policy.cpp"]))
            self.assertFalse(_all_cpp_files_comment_only(upstream, base_sha, base_sha, ["src/policy/policy.cpp"]))
            self.assertFalse(_all_cpp_files_comment_only(upstream, base_sha, empty_sha, []))

            # 2. Exact PR #153 pattern + allowed companion variants -> True
            _write_rel(
                "src/policy/policy.cpp",
                "/* updated multi-line\n * policy comment\n */\nint PolicyCheck(int x) { return x > 0; }\n",
            )
            _write_rel("src/test/script_tests.cpp", "void TestScript() { int a = 42; (void)a; }\n")
            _write_rel("src/test/transaction_tests.cpp", "void TestTx() { int b = 7; (void)b; }\n")
            _write_rel("src/qt/test/wallettests.cpp", "void TestQtWallet() { int q = 3; (void)q; }\n")
            _write_rel("test/functional/mempool_accept.py", "def run(): return 2\n")
            _write_rel("test/functional/test_runner.py", "BASE_SCRIPTS = ['mempool_accept.py']\n")
            _write_rel("test/functional/test_framework/test_node.py", "class TestNode:\n    ok = True\n")
            _write_rel("test/functional/data/sample.json", '{"k": 1}\n')
            _write_rel("test/functional/mocks/mock.py", "def mock(): return 2\n")
            _write_rel("doc/notes.md", "# Updated Notes\n")
            allowed_sha = _commit("comment-only prod + real test edits")

            self.assertTrue(
                _all_cpp_files_comment_only(
                    upstream,
                    base_sha,
                    allowed_sha,
                    ["src/policy/policy.cpp", "src/policy/policy.cpp"],
                )
            )
            # Missing head_sha blob while worktree file exists -> False
            self.assertFalse(
                _all_cpp_files_comment_only(
                    upstream,
                    base_sha,
                    "deadbeef" * 5,
                    ["src/policy/policy.cpp"],
                )
            )

            for changed in (
                ["", "src/policy/policy.cpp", "src/test/script_tests.cpp", "src/test/transaction_tests.cpp"],
                ["src/policy/policy.cpp", "src/qt/test/wallettests.cpp"],
                ["src/policy/policy.cpp", "test/functional/mempool_accept.py"],
                ["src/policy/policy.cpp", "test/functional/test_framework/test_node.py"],
                [
                    "src/policy/policy.cpp",
                    "test/functional/test_runner.py",
                    "test/functional/data/sample.json",
                    "test/functional/mocks/mock.py",
                    "doc/notes.md",
                ],
            ):
                self.assertTrue(
                    _is_non_test_cpp_comment_only_pr(upstream, base_sha, allowed_sha, changed),
                    msg=f"Expected True for allowed mixed PR files: {changed}",
                )

            # Empty / identical / invalid SHAs -> False
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    empty_sha,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    "",
                    allowed_sha,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    "",
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    base_sha,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    "deadbeef" * 5,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )
            # Even if HEAD is checked out at base_sha (where git diff ..allowed_sha == base_sha..allowed_sha),
            # empty base_sha must still return False.
            run_git(["checkout", "-q", base_sha], cwd=upstream)
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    "",
                    allowed_sha,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)

            # Pure unit-test PR (empty non_test_cpp_files) -> False
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    allowed_sha,
                    ["src/test/script_tests.cpp", "src/test/transaction_tests.cpp"],
                )
            )

            # Disallowed non-C++ / build / suppression / traversal companion files -> False
            for bad_file in (
                "CMakeLists.txt",
                "cmake/foo.cmake",
                "test/sanitizer_suppressions/ubsan",
                "test/util/bitcoin-util-test.py",
                "src/ipc/capnp/init.capnp",
                "src/policy/../test/script_tests.cpp",
                "src/policy/../policy/policy.cpp",
                "src/SECURITY.S",
            ):
                self.assertFalse(
                    _is_non_test_cpp_comment_only_pr(
                        upstream,
                        base_sha,
                        allowed_sha,
                        ["src/policy/policy.cpp", bad_file],
                    ),
                    msg=f"Expected fail-closed False for companion file: {bad_file}",
                )

            # Comment-only C++ inside rejected prefix (depends/) -> False
            _write_rel("depends/helper.h", "// new depends comment\ninline int DepHelper() { return 1; }\n")
            dep_sha = _commit("comment-only depends header")
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    dep_sha,
                    ["src/policy/policy.cpp", "depends/helper.h"],
                )
            )

            # 3. Fail-closed on real code edits to fuzz harness, shared test utils, SECURITY.cpp
            for label, rel, content in (
                ("fuzz_harness", "src/test/fuzz/script_ops.cpp", "void FuzzScript(int x) { if (x) return; }\n"),
                ("test_util_cpp", "src/test/util/txmempool.cpp", "int MakeTxMempool() { return 2; }\n"),
                ("wallet_test_util_h", "src/wallet/test/util.h", "inline int WalletTestUtil() { return 2; }\n"),
                ("security_cpp", "src/SECURITY.cpp", "int SecurityCheck() { return 2; }\n"),
            ):
                run_git(["checkout", "-q", allowed_sha], cwd=upstream)
                _write_rel(rel, content)
                sha_bad = _commit(f"edit {label}")
                self.assertFalse(
                    _is_non_test_cpp_comment_only_pr(
                        upstream,
                        base_sha,
                        sha_bad,
                        ["src/policy/policy.cpp", "src/test/script_tests.cpp", rel],
                    ),
                    msg=f"Expected fail-closed False for real edit in {label} ({rel})",
                )

            # 4. Fail-closed on real code OR IWYU #include edit in production C++
            for label, content in (
                ("real_code", "int PolicyCheck(int x) { return x >= 0; }\n"),
                ("iwyu_include", "#include <cstdint>\nint PolicyCheck(int x) { return x > 0; }\n"),
                ("unlexable_bs", "int Policy\\\nCheck(int x) { return x > 0; }\n"),
            ):
                run_git(["checkout", "-q", allowed_sha], cwd=upstream)
                _write_rel("src/policy/policy.cpp", content)
                sha_prod = _commit(f"prod {label}")
                self.assertFalse(
                    _is_non_test_cpp_comment_only_pr(
                        upstream,
                        base_sha,
                        sha_prod,
                        ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                    ),
                    msg=f"Expected fail-closed False for prod change: {label}",
                )

            # 5. Fail-closed on newly added or deleted production C++ file
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            _write_rel("src/policy/new_file.cpp", "// brand new comment-only file\n")
            sha_new = _commit("add new prod cpp")
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_new,
                    ["src/policy/policy.cpp", "src/policy/new_file.cpp", "src/test/script_tests.cpp"],
                )
            )

            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            (upstream / "src" / "policy" / "deleted_file.cpp").unlink()
            sha_del = _commit("delete prod cpp")
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_del,
                    ["src/policy/policy.cpp", "src/policy/deleted_file.cpp", "src/test/script_tests.cpp"],
                )
            )

            # 6. Fail-closed on assembly edit matching SECURITY* (src/SECURITY.S)
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            _write_rel("src/SECURITY.S", ".globl sec_fn\nsec_fn:\n    xor %eax, %eax\n    ret\n")
            sha_asm = _commit("edit assembly src/SECURITY.S")
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_asm,
                    ["src/policy/policy.cpp", "src/SECURITY.S"],
                )
            )
            # Even if caller omits src/SECURITY.S from changed_files, git diff cross-check catches it
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_asm,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )

            # 7. Fail-closed on git mv hiding a removed production C++ file from `git diff --name-only`
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            run_git(["mv", "src/consensus/tx_verify.cpp", "src/test/tx_verify_tests.cpp"], cwd=upstream)
            sha_rename = _commit("rename prod cpp into unit test")
            rename_name_only = [
                ln
                for ln in run_git(
                    ["diff", "--name-only", f"{base_sha}..{sha_rename}"],
                    cwd=upstream,
                ).stdout.splitlines()
                if ln
            ]
            self.assertNotIn("src/consensus/tx_verify.cpp", rename_name_only)
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_rename,
                    rename_name_only,
                )
            )

            # 8. Fail-closed on truncated/incomplete changed_files hiding real consensus edit
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            _write_rel("src/consensus/tx_verify.cpp", "int VerifyTx(int x) { return 0; }\n")
            sha_trunc = _commit("real consensus edit omitted by caller")
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_trunc,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )

            # 9. Fail-closed when actual git diff only modifies unit tests while caller lists unmodified prod C++
            run_git(["checkout", "-q", base_sha], cwd=upstream)
            _write_rel("src/test/script_tests.cpp", "void TestScript() { int only_test = 9; (void)only_test; }\n")
            sha_unit_only = _commit("unit test only diff")
            self.assertFalse(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_unit_only,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )

            # 10. Omitted allowed translation file (default diff_exclude_paths :!src/qt/locale/*.ts) still allows True
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            _write_rel("src/qt/locale/bitcoin_en.ts", "<TS><context/></TS>\n")
            sha_ts = _commit("comment-only prod + tests + omitted locale ts")
            self.assertTrue(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_ts,
                    ["src/policy/policy.cpp", "src/test/script_tests.cpp"],
                )
            )

            # 11. Comment-only edit to fuzz harness + real unit test -> token-identical to base_sha -> True
            run_git(["checkout", "-q", allowed_sha], cwd=upstream)
            _write_rel("src/test/fuzz/script_ops.cpp", "// clarified fuzz doc\nvoid FuzzScript(int x) { (void)x; }\n")
            sha_fuzz_comment = _commit("comment-only fuzz harness + unit test")
            self.assertTrue(
                _is_non_test_cpp_comment_only_pr(
                    upstream,
                    base_sha,
                    sha_fuzz_comment,
                    ["src/policy/policy.cpp", "src/test/fuzz/script_ops.cpp", "src/test/script_tests.cpp"],
                )
            )

    def test_non_test_cpp_comment_only_run_job_skips_only_fuzz_valgrind_mutation(self) -> None:
        from bitcoin_audit_worker.git_sync import run_git

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            upstream.mkdir()
            run_git(["init", "-b", "main"], cwd=upstream)
            run_git(["config", "user.name", "Test"], cwd=upstream)
            run_git(["config", "user.email", "test@example.com"], cwd=upstream)

            def _write_rel(rel: str, content: str) -> None:
                target = upstream / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

            def _commit(msg: str) -> str:
                run_git(["add", "-A"], cwd=upstream)
                run_git(["commit", "-m", msg], cwd=upstream)
                return run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            _write_rel("src/validation.cpp", "// original doc\nint ValidateTx(int x) { return x > 0; }\n")
            _write_rel(
                "src/consensus/extra.cpp",
                "int ExtraCheck(int x) {\n    int a = x + 1;\n    int b = a * 2;\n    int c = b - 3;\n    return c;\n}\n",
            )
            _write_rel("src/SECURITY.S", ".globl sec_fn\nsec_fn:\n    ret\n")
            _write_rel("src/test/validation_tests.cpp", "void TestValidate() { /* v1 */ }\n")
            _write_rel("src/test/util/txmempool.cpp", "int MakeTxMempool() { return 1; }\n")
            _write_rel("test/functional/feature_validation.py", "def run(): return 1\n")
            base_sha = _commit("base")

            # Commit A: PR #153 pattern — comment-only src/validation.cpp + real code in unit + functional tests
            _write_rel(
                "src/validation.cpp",
                "// clarified comment about transaction validation\nint ValidateTx(int x) { return x > 0; }\n",
            )
            _write_rel("src/test/validation_tests.cpp", "void TestValidate() { int v = 1; (void)v; }\n")
            _write_rel("test/functional/feature_validation.py", "def run(): return 2\n")
            mixed_comment_sha = _commit("comment-only prod + test edits")

            # Commit B: negative control — comment-only src/validation.cpp + real code in shared src/test/util/txmempool.cpp
            run_git(["checkout", "-q", mixed_comment_sha], cwd=upstream)
            _write_rel("src/test/util/txmempool.cpp", "int MakeTxMempool() { return 2; }\n")
            test_util_sha = _commit("shared test util edit")

            # Commit C: negative control — IWYU #include in src/validation.cpp + real code in unit test
            run_git(["checkout", "-q", mixed_comment_sha], cwd=upstream)
            _write_rel(
                "src/validation.cpp",
                "#include <cstdint>\n// clarified comment\nint ValidateTx(int x) { return x > 0; }\n",
            )
            iwyu_mixed_sha = _commit("iwyu prod + unit test")

            # Commit D: negative control — git mv removes production C++ file into a unit test
            run_git(["checkout", "-q", mixed_comment_sha], cwd=upstream)
            run_git(["mv", "src/consensus/extra.cpp", "src/test/extra_tests.cpp"], cwd=upstream)
            rename_prod_sha = _commit("rename prod cpp into unit test")

            # Commit E: negative control — comment-only src/validation.cpp + assembly edit in src/SECURITY.S
            run_git(["checkout", "-q", mixed_comment_sha], cwd=upstream)
            _write_rel("src/SECURITY.S", ".globl sec_fn\nsec_fn:\n    xor %eax, %eax\n    ret\n")
            asm_security_sha = _commit("assembly edit in src/SECURITY.S")

            # Commit F: negative control — real consensus edit omitted from caller-supplied changed_files
            run_git(["checkout", "-q", mixed_comment_sha], cwd=upstream)
            _write_rel("src/consensus/extra.cpp", "int ExtraCheck(int x) { return 0; }\n")
            truncated_prod_sha = _commit("real consensus edit omitted from changed_files")

            cfg = DynamicConfig(
                enabled=True,
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                cov_build_dir=root / "build-cov",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_enabled=True,
                fuzz_coverage_enabled=True,
                valgrind_fuzz_enabled=True,
                tsan_enabled=True,
                compile_matrix_enabled=True,
                clang_tidy_enabled=True,
                alt_macro_probes_enabled=True,
                bench_sanity_enabled=True,
                mutation_enabled=True,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            all_suites = [s for s in DYNAMIC_SUITES if s != "draft_compile_check"]

            def _run_case(
                case_id: str,
                head: str,
                changed: list[str],
                *,
                suites: list[str] | None = None,
            ) -> tuple[dict, dict[str, int]]:
                calls = {
                    "build": 0,
                    "nowallet": 0,
                    "gcc": 0,
                    "alt_macro": 0,
                    "tidy": 0,
                    "lint": 0,
                    "ctest": 0,
                    "bench": 0,
                    "unit": 0,
                    "func": 0,
                    "flake": 0,
                    "tsan": 0,
                    "fuzz_cov": 0,
                    "fuzz_smoke": 0,
                    "valgrind": 0,
                    "mutation": 0,
                }

                def _b(*a, **kw):
                    calls["build"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "targets": list(kw.get("targets") or ["all"]),
                        "elapsed_s": 0.1,
                        "error_tail": "",
                    }, False

                def _nw(*a, **kw):
                    calls["nowallet"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1}, False

                def _gcc(*a, **kw):
                    calls["gcc"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1}, False

                def _amp(*a, **kw):
                    calls["alt_macro"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "oom_guarded": False,
                        "elapsed_s": 0.1,
                        "probed_count": 1,
                        "new_diagnostics": [],
                        "preexisting_count": 0,
                    }

                def _tidy(*a, **kw):
                    calls["tidy"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "warning_count": 0,
                        "warnings": [],
                    }, False

                def _lint(*a, **kw):
                    calls["lint"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "files_checked": 1,
                        "ruff_warnings": [],
                    }, False

                def _ctest(*a, **kw):
                    calls["ctest"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "total": 10,
                        "passed": 10,
                        "failed": 0,
                        "failed_tests": [],
                    }, False

                def _bench(*a, **kw):
                    calls["bench"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1}, False

                def _unit(*a, **kw):
                    calls["unit"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "runs_per_suite": 5,
                        "results": [{"suite": "validation_tests", "ok": True}],
                    }, False

                def _func(*a, **kw):
                    calls["func"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "total": 1,
                        "passed": 1,
                        "skipped": 0,
                        "failed": 0,
                        "failed_tests": [],
                    }, False

                def _flake(*a, **kw):
                    calls["flake"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "runs_per_file": 5,
                        "results": [{"test": "feature_validation.py", "ok": True}],
                    }, False

                def _tsan(*a, **kw):
                    calls["tsan"] += 1
                    return {"ran": True, "ok": True, "timed_out": False, "elapsed_s": 0.1}, False

                def _fc(*a, **kw):
                    calls["fuzz_cov"] += 1
                    return (
                        {
                            "ran": True,
                            "ok": True,
                            "timed_out": False,
                            "elapsed_s": 0.1,
                            "changed_lines_total": 1,
                            "changed_lines_covered": 1,
                            "coverage_pct": 100.0,
                            "targets_checked": ["validation_fuzz"],
                            "targets_reaching_changed_files": ["validation_fuzz"],
                            "targets_filtered_out": [],
                            "prefilter_complete": True,
                            "error": "",
                        },
                        {"src/validation.cpp": {2}},
                        False,
                    )

                def _fs(*a, **kw):
                    calls["fuzz_smoke"] += 1
                    return (
                        {"ran": True, "ok": True, "elapsed_s": 0.1, "error_tail": ""},
                        {
                            "ran": True,
                            "ok": True,
                            "timed_out": False,
                            "elapsed_s": 0.1,
                            "seconds_per_target": 180,
                            "results": [
                                {
                                    "target": "validation_fuzz",
                                    "ok": True,
                                    "new_seeds_merged": 0,
                                    "new_seed_files": [],
                                }
                            ],
                        },
                        False,
                        ["validation_fuzz"],
                    )

                def _vg(*a, **kw):
                    calls["valgrind"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "results": [{"target": "validation_fuzz", "ok": True}],
                    }, False

                def _mut(*a, **kw):
                    calls["mutation"] += 1
                    return {
                        "ran": True,
                        "ok": True,
                        "timed_out": False,
                        "elapsed_s": 0.1,
                        "total_mutants": 1,
                        "killed": 1,
                        "survived": 0,
                        "timeout": 0,
                        "unviable": 0,
                    }, False

                run_git(["update-ref", "refs/heads/main", head], cwd=upstream)
                run_git(["update-ref", "refs/pull/42/head", head], cwd=upstream)
                with (
                    _sandbox_safe_file_transport(upstream, head),
                    mock.patch.object(runner, "_run_primary_build", side_effect=_b),
                    mock.patch.object(runner, "_run_lint_check", side_effect=_lint),
                    mock.patch.object(runner, "_run_ctest_all", side_effect=_ctest),
                    mock.patch.object(runner, "_run_bench_sanity", side_effect=_bench),
                    mock.patch.object(runner, "_run_unit_stress", side_effect=_unit),
                    mock.patch.object(runner, "_run_functional_all", side_effect=_func),
                    mock.patch.object(runner, "_run_flake_stress", side_effect=_flake),
                    mock.patch.object(runner, "_run_fuzz_smoke", side_effect=_fs),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_nowallet_compile", side_effect=_nw),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_gcc_compile", side_effect=_gcc),
                    mock.patch("bitcoin_audit_worker.alt_macro_probe.run_alt_macro_probes", side_effect=_amp),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_clang_tidy", side_effect=_tidy),
                    mock.patch("bitcoin_audit_worker.tsan_matrix_runner.run_tsan_verify", side_effect=_tsan),
                    mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_fuzz_coverage", side_effect=_fc),
                    mock.patch("bitcoin_audit_worker.fuzz_deep_runner.run_valgrind_fuzz", side_effect=_vg),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test", side_effect=_mut),
                    mock.patch(
                        "bitcoin_audit_worker.mutation_runner.extract_diff_changed_lines",
                        return_value={"src/validation.cpp": {2}},
                    ),
                    mock.patch("bitcoin_audit_worker.dynamic_runner.wait_for_host_memory", return_value=(True, "")),
                ):
                    res = runner.run_job(
                        job_id=case_id,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head,
                        pr_number=42,
                        has_prod_cpp_changes=True,
                        suites=all_suites if suites is None else suites,
                        changed_files=changed,
                        candidate_tests={
                            "unit": ["validation_tests"],
                            "functional": ["feature_validation.py"],
                            "fuzz": ["validation_fuzz"],
                        },
                    )
                return res, calls

            # 1. Positive case: comment-only prod C++ + real unit/functional tests
            with self.assertLogs("bitcoin_audit_worker.dynamic", level="INFO") as logs:
                res_skip, calls_skip = _run_case(
                    "mixed_comment_only_prod",
                    mixed_comment_sha,
                    [
                        "src/validation.cpp",
                        "src/test/validation_tests.cpp",
                        "test/functional/feature_validation.py",
                    ],
                )
            self.assertTrue(
                any("non-test C++ changes are strictly comment-only" in line for line in logs.output)
            )
            self.assertTrue(res_skip["all_passed"])
            self.assertFalse(res_skip["comment_only_fast_path"])
            self.assertFalse(res_skip["iwyu_fast_path"])
            for kept_key in (
                "build",
                "nowallet",
                "gcc",
                "alt_macro",
                "tidy",
                "lint",
                "ctest",
                "bench",
                "unit",
                "func",
                "flake",
                "tsan",
            ):
                self.assertEqual(calls_skip[kept_key], 1, msg=f"Expected kept suite to run: {kept_key}")
            for kept_suite in (
                "nowallet_compile",
                "gcc_compile",
                "clang_tidy",
                "lint_check",
                "ctest_all",
                "bench_sanity",
                "unit_stress",
                "functional_all",
                "flake_stress",
                "tsan_verify",
            ):
                self.assertTrue(
                    res_skip["suites"][kept_suite]["ran"],
                    msg=f"Expected suite payload ran=True: {kept_suite}",
                )
            self.assertTrue(res_skip["build"]["ran"])
            self.assertTrue(res_skip["build"]["alt_macro_probes"]["ran"])

            # Strictly skipped: fuzz_build, fuzz_coverage, fuzz_smoke (with no skip_reason), valgrind_fuzz, mutation_test
            self.assertFalse(res_skip["fuzz_build"]["ran"])
            self.assertEqual(calls_skip["fuzz_cov"], 0)
            self.assertEqual(calls_skip["fuzz_smoke"], 0)
            self.assertEqual(calls_skip["valgrind"], 0)
            self.assertEqual(calls_skip["mutation"], 0)
            for skipped_suite in ("fuzz_coverage", "fuzz_smoke", "valgrind_fuzz", "mutation_test"):
                self.assertFalse(
                    res_skip["suites"][skipped_suite]["ran"],
                    msg=f"Expected skipped suite ran=False: {skipped_suite}",
                )
            self.assertEqual(str(res_skip["suites"]["fuzz_smoke"].get("skip_reason") or ""), "")

            # 2. Negative control: comment-only prod C++ + real edit to shared src/test/util/txmempool.cpp
            res_util, calls_util = _run_case(
                "mixed_shared_test_util",
                test_util_sha,
                ["src/validation.cpp", "src/test/util/txmempool.cpp"],
            )
            self.assertTrue(res_util["all_passed"])
            self.assertEqual(calls_util["fuzz_cov"], 1)
            self.assertEqual(calls_util["fuzz_smoke"], 1)
            self.assertEqual(calls_util["valgrind"], 1)
            self.assertEqual(calls_util["mutation"], 1)

            # 3. Negative control: IWYU #include in prod C++ + real unit test -> must NOT skip fuzz/valgrind/mutation
            res_iwyu_mix, calls_iwyu_mix = _run_case(
                "mixed_iwyu_prod_plus_unit",
                iwyu_mixed_sha,
                ["src/validation.cpp", "src/test/validation_tests.cpp"],
            )
            self.assertTrue(res_iwyu_mix["all_passed"])
            self.assertFalse(res_iwyu_mix["iwyu_fast_path"])
            self.assertFalse(res_iwyu_mix["comment_only_fast_path"])
            self.assertEqual(calls_iwyu_mix["fuzz_cov"], 1)
            self.assertEqual(calls_iwyu_mix["fuzz_smoke"], 1)
            self.assertEqual(calls_iwyu_mix["valgrind"], 1)
            self.assertEqual(calls_iwyu_mix["mutation"], 1)

            # 4. Negative control: draft_compile_check must NOT trigger non-test comment-only skip
            res_draft, calls_draft = _run_case(
                "draft_mixed_comment_only",
                mixed_comment_sha,
                ["src/validation.cpp", "src/test/validation_tests.cpp"],
                suites=["draft_compile_check"],
            )
            self.assertTrue(res_draft["all_passed"])
            self.assertEqual(calls_draft["fuzz_smoke"], 1)

            # 5. Negative control: git mv removing production C++ into a unit test must NOT skip
            rename_changed = [
                ln
                for ln in run_git(
                    ["diff", "--name-only", f"{base_sha}..{rename_prod_sha}"],
                    cwd=upstream,
                ).stdout.splitlines()
                if ln
            ]
            self.assertNotIn("src/consensus/extra.cpp", rename_changed)
            res_rename, calls_rename = _run_case(
                "mixed_rename_prod_to_test",
                rename_prod_sha,
                rename_changed,
            )
            self.assertTrue(res_rename["all_passed"])
            self.assertEqual(calls_rename["fuzz_cov"], 1)
            self.assertEqual(calls_rename["fuzz_smoke"], 1)
            self.assertEqual(calls_rename["valgrind"], 1)
            self.assertEqual(calls_rename["mutation"], 1)

            # 6. Negative control: assembly edit in src/SECURITY.S must NOT skip
            res_asm, calls_asm = _run_case(
                "mixed_security_asm",
                asm_security_sha,
                ["src/validation.cpp", "src/test/validation_tests.cpp", "src/SECURITY.S"],
            )
            self.assertTrue(res_asm["all_passed"])
            self.assertEqual(calls_asm["fuzz_cov"], 1)
            self.assertEqual(calls_asm["fuzz_smoke"], 1)
            self.assertEqual(calls_asm["valgrind"], 1)
            self.assertEqual(calls_asm["mutation"], 1)

            # 7. Negative control: truncated changed_files hiding real consensus edit must NOT skip
            res_trunc, calls_trunc = _run_case(
                "mixed_truncated_changed_files",
                truncated_prod_sha,
                ["src/validation.cpp", "src/test/validation_tests.cpp"],
            )
            self.assertTrue(res_trunc["all_passed"])
            self.assertEqual(calls_trunc["fuzz_cov"], 1)
            self.assertEqual(calls_trunc["fuzz_smoke"], 1)
            self.assertEqual(calls_trunc["valgrind"], 1)
            self.assertEqual(calls_trunc["mutation"], 1)

    def test_run_job_oom_guard_telemetry_hook_restore_and_partial_mutation_logging(self) -> None:
        from bitcoin_audit_worker import alt_macro_probe, dynamic_runner, proc_utils
        from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer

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
                mutation_enabled=True,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            log_buf = WorkerLogRingBuffer()
            runner = DynamicRunner(cfg, gm, log_buffer=log_buf)

            # 1. Verify dynamic_runner._run_subprocess forwards max_vmem_mb to proc_utils._run_subprocess
            with mock.patch.object(
                proc_utils,
                "_run_subprocess",
                return_value=(0, "ok", False, 0.01),
            ) as m_pu_run:
                dynamic_runner._run_subprocess(
                    ["echo", "hi"],
                    cwd=root,
                    max_vmem_mb=3072,
                )
            self.assertEqual(m_pu_run.call_args.kwargs["max_vmem_mb"], 3072)

            # 2. Verify run_job registers OOM-GUARD telemetry hook, records low-water sample,
            #    logs untested=6/7 + OOM-GUARD on partial mutation_test without failing all_passed,
            #    and restores prior hook in finally.
            sentinel_calls: list[str] = []

            def prior_hook(reason: str) -> None:
                sentinel_calls.append(reason)

            low_water_snap = {
                "cpu_temp_c": 70.0,
                "cpu_sensor": "coretemp",
                "nvme_temp_c": 40.0,
                "sys_max_temp_c": 70.0,
                "sensors": {"coretemp": 70.0},
                "load_1m": 3.5,
                "load_5m": 2.0,
                "mem_total_mb": 12288.0,
                "mem_avail_mb": 1479.0,
            }
            normal_snap = dict(low_water_snap, mem_avail_mb=8192.0)
            use_low_water = {"active": False}

            def fake_snapshot():
                return dict(low_water_snap if use_low_water["active"] else normal_snap)

            def fake_mut_oom(*_args, **_kwargs):
                # Simulate _ram_watchdog invoking the registered OOM-GUARD hook right before SIGKILL
                use_low_water["active"] = True
                try:
                    with proc_utils._OOM_GUARD_HOOK_LOCK:
                        active_hook = proc_utils._OOM_GUARD_HOOK
                    self.assertIsNotNone(active_hook)
                    assert active_hook is not None
                    active_hook(
                        "[OOM-GUARD] Terminated subprocess group (pgid=12345): "
                        "host_avail=1479MB dropped below reserve=2048MB (child_rss=8512MB, total=12288MB)"
                    )
                finally:
                    use_low_water["active"] = False
                return (
                    {
                        "ran": True,
                        "ok": False,
                        "timed_out": False,
                        "oom_guarded": True,
                        "elapsed_s": 12.3,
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
                        "functional_only_kills": [],
                        "stage2_tested": 0,
                        "stage2_untested": 0,
                        "stage2_timed_out": False,
                        "error": "bcore-mutation analyze exited -9 (run_id=1): [OOM-GUARD] host_avail=1479MB dropped below reserve=2048MB",
                    },
                    False,
                )

            prev = proc_utils.set_oom_guard_hook(prior_hook)
            try:
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch("bitcoin_audit_worker.telemetry.read_system_snapshot", side_effect=fake_snapshot),
                    mock.patch.object(
                        runner,
                        "_run_primary_build",
                        return_value=(
                            {
                                "ran": True,
                                "ok": True,
                                "oom_guarded": False,
                                "skipped_no_cpp_changes": False,
                                "sanitizers": cfg.sanitizers,
                                "targets": ["all"],
                                "elapsed_s": 1.0,
                                "ccache_hit_rate": "95%",
                                "diff_warnings": [],
                                "alt_macro_probes": alt_macro_probe.default_alt_macro_probes_result(),
                                "error_tail": "",
                            },
                            False,
                        ),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.alt_macro_probe.run_alt_macro_probes",
                        return_value=alt_macro_probe.default_alt_macro_probes_result(),
                    ),
                    mock.patch("bitcoin_audit_worker.mutation_runner.run_mutation_test", side_effect=fake_mut_oom),
                    self.assertLogs("bitcoin_audit_worker.dynamic", level="INFO") as cm,
                ):
                    res = runner.run_job(
                        job_id="oomhook01",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        has_prod_cpp_changes=True,
                        suites=("mutation_test",),
                        changed_files=["src/validation.cpp"],
                    )

                # Hook restored to prior_hook after run_job returns
                with proc_utils._OOM_GUARD_HOOK_LOCK:
                    self.assertIs(proc_utils._OOM_GUARD_HOOK, prior_hook)
                self.assertEqual(sentinel_calls, [])

                # Telemetry captured the 1479 MB low-water mark and preserved diagnostic target
                self.assertEqual(res["telemetry"]["min_mem_avail_mb"], 1479.0)
                self.assertIn("oom_guard", res["telemetry"].get("by_phase", {}))
                tel_lines = [
                    json.loads(ln)
                    for ln in runner.telemetry.jsonl_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                oom_events = [rec for rec in tel_lines if rec.get("event") == "oom_guard"]
                self.assertEqual(len(oom_events), 1)
                self.assertIn("host_avail=1479MB dropped below reserve=2048MB", oom_events[0]["target"])
                self.assertIn("child_rss=8512MB", oom_events[0]["target"])

                # Advisory suite: all_passed stays True, while log & suite payload report OOM-GUARD + untested=6/7
                self.assertTrue(res["all_passed"])
                self.assertFalse(res["suites"]["mutation_test"]["ok"])
                self.assertTrue(res["suites"]["mutation_test"]["oom_guarded"])
                self.assertEqual(res["suites"]["mutation_test"]["untested"], 6)
                joined_logs = "\n".join(cm.output)
                self.assertIn(
                    "mutation_test -> OOM-GUARD (killed=1/1 survived=0 untested=6/7 timeout=0 unviable=0",
                    joined_logs,
                )

                # DynamicJobManager extracts [OOM-GUARD] detail & includes untested in summary
                oom_detail = DynamicJobManager._extract_oom_guard_detail(res)
                self.assertIn("mutation_test:", oom_detail)
                self.assertIn("[OOM-GUARD]", oom_detail)
                dm = DynamicJobManager(cfg, gm, runner=runner)
                try:
                    j_sum = dm._summarize_completed_job(res)
                finally:
                    dm.shutdown()
                self.assertEqual(j_sum["suite_timings"]["mutation_test"]["untested"], 6)
                self.assertEqual(j_sum["suite_timings"]["mutation_test"]["status"], "fail")

                # 3. Hook is ALSO restored if _run_job_impl raises an unhandled exception
                with mock.patch.object(runner, "_run_job_impl", side_effect=RuntimeError("boom")):
                    with self.assertRaises(RuntimeError):
                        runner.run_job(
                            job_id="oomhook_exc",
                            repo_url=upstream.as_uri(),
                            base_sha=base_sha,
                            head_sha=head_sha,
                        )
                with proc_utils._OOM_GUARD_HOOK_LOCK:
                    self.assertIs(proc_utils._OOM_GUARD_HOOK, prior_hook)
            finally:
                proc_utils.set_oom_guard_hook(prev)

    def test_extract_lint_py_excludes_parsing_hardening_and_fallback(self) -> None:
        from bitcoin_audit_worker.dynamic_runner import (
            _DEFAULT_LINT_PY_EXCLUDES,
            _MAX_UTIL_RS_BYTES,
            _extract_lint_py_excludes,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Missing util.rs falls back to static 7-entry default
            wt_missing = root / "wt_missing"
            wt_missing.mkdir()
            self.assertEqual(_extract_lint_py_excludes(wt_missing), _DEFAULT_LINT_PY_EXCLUDES)

            # 2. Real Bitcoin Core util.rs shape (with comments, brackets in comments, and extra subtree)
            wt_real = root / "wt_real"
            util_path = wt_real / "test" / "lint" / "test_runner" / "src" / "util.rs"
            util_path.parent.mkdir(parents=True)
            util_path.write_text(
                """
// Copyright (c) The Bitcoin Core developers
/// Return all subtree paths
pub fn get_subtrees() -> Vec<&'static str> {
    // Keep in sync with [test/lint/README.md#git-subtree-checksh]
    /* block comment with "fake/ignored" entry */
    vec![
        "src/crc32c",
        "src/crypto/ctaes",
        "src/ipc/libmultiprocess",
        "src/leveldb",
        "src/minisketch",
        "src/secp256k1",
        "src/new_subtree",
    ]
}

/// Return the pathspecs to exclude by default
pub fn get_pathspecs_default_excludes() -> Vec<String> {
    get_subtrees()
        .iter()
        .chain(&[
            "doc/release-notes/release-notes-*", // archived notes
            "doc/archive/*",
        ])
        .map(|s| format!(":(exclude){s}"))
        .collect()
}
""",
                encoding="utf-8",
            )
            parsed = _extract_lint_py_excludes(wt_real)
            self.assertEqual(
                parsed,
                (
                    "src/crc32c",
                    "src/crypto/ctaes",
                    "src/ipc/libmultiprocess",
                    "src/leveldb",
                    "src/minisketch",
                    "src/secp256k1",
                    "src/new_subtree",
                    "doc/release-notes/release-notes-*",
                    "doc/archive/*",
                ),
            )

            # 3. Rejects unsafe/injected pathspecs from untrusted PR edits while keeping safe entries
            wt_inject = root / "wt_inject"
            inj_path = wt_inject / "test" / "lint" / "test_runner" / "src" / "util.rs"
            inj_path.parent.mkdir(parents=True)
            inj_path.write_text(
                """
pub fn get_subtrees() -> Vec<&'static str> {
    vec![
        "src/secp256k1",
        "--exec=x",
        "../escape",
        "src/../escape",
        "src//double",
        ":foo",
        ":(attr:evil)",
        "*",
    ]
}
pub fn get_pathspecs_default_excludes() -> Vec<String> {
    get_subtrees().iter().chain(&[":(glob)**", "doc/release-notes/release-notes-*"]).collect()
}
""",
                encoding="utf-8",
            )
            self.assertEqual(
                _extract_lint_py_excludes(wt_inject),
                ("src/secp256k1", "doc/release-notes/release-notes-*"),
            )

            # 4. Unparseable / all-unsafe / oversized util.rs falls back cleanly
            inj_path.write_text('pub fn get_subtrees() -> Vec<&str> { vec!["--exec=x", "../escape"] }\n', encoding="utf-8")
            self.assertEqual(_extract_lint_py_excludes(wt_inject), _DEFAULT_LINT_PY_EXCLUDES)

            inj_path.write_text("not rust at all\n", encoding="utf-8")
            self.assertEqual(_extract_lint_py_excludes(wt_inject), _DEFAULT_LINT_PY_EXCLUDES)

            inj_path.write_bytes(b" " * (_MAX_UTIL_RS_BYTES + 10))
            self.assertEqual(_extract_lint_py_excludes(wt_inject), _DEFAULT_LINT_PY_EXCLUDES)

            # 5. Symlinked util.rs (leaf OR intermediate parent dir) is rejected and falls back cleanly
            wt_sym = root / "wt_sym"
            sym_path = wt_sym / "test" / "lint" / "test_runner" / "src" / "util.rs"
            sym_path.parent.mkdir(parents=True)
            outside = root / "outside_util.rs"
            outside.write_text(
                'pub fn get_subtrees() -> Vec<&str> { vec!["src/outside_only"] }\n',
                encoding="utf-8",
            )
            try:
                sym_path.symlink_to(outside)
            except (OSError, NotImplementedError):
                pass
            else:
                self.assertEqual(_extract_lint_py_excludes(wt_sym), _DEFAULT_LINT_PY_EXCLUDES)

            wt_mid_sym = root / "wt_mid_sym"
            (wt_mid_sym / "evil").mkdir(parents=True)
            (wt_mid_sym / "evil" / "util.rs").write_text(
                'pub fn get_subtrees() -> Vec<&str> { vec!["src/evil_mid_symlink"] }\n',
                encoding="utf-8",
            )
            (wt_mid_sym / "test" / "lint" / "test_runner").mkdir(parents=True)
            try:
                (wt_mid_sym / "test" / "lint" / "test_runner" / "src").symlink_to(wt_mid_sym / "evil")
            except (OSError, NotImplementedError):
                pass
            else:
                self.assertEqual(_extract_lint_py_excludes(wt_mid_sym), _DEFAULT_LINT_PY_EXCLUDES)

            # 6. Complex Rust syntax: nested /* /* */ */ block comments, char literals '"', raw strings r#"..."#,
            #    and string literals containing `&[` must not confuse extraction
            wt_rust_edge = root / "wt_rust_edge"
            edge_path = wt_rust_edge / "test" / "lint" / "test_runner" / "src" / "util.rs"
            edge_path.parent.mkdir(parents=True)
            edge_path.write_text(
                r'''
/* outer comment /* nested comment */
pub fn get_subtrees() -> Vec<&'static str> { vec!["src/commented_out"] }
*/
pub fn helper(s: &str) -> &str {
    let _q = '"';
    let _raw = r#"Missing closing " and trailing \"#;
    s.trim_matches('"')
}
pub fn get_subtrees() -> Vec<&'static str> {
    let _ch = '"';
    let _brace = '}';
    vec![
        "src/crc32c",
        "src/secp256k1",
    ]
}
pub fn get_pathspecs_default_excludes() -> Vec<String> {
    let _hint = "see &[unclosed";
    get_subtrees()
        .iter()
        .chain(&[
            "doc/release-notes/release-notes-*",
        ])
        .map(|s| format!(":(exclude){s}"))
        .collect()
}
''',
                encoding="utf-8",
            )
            self.assertEqual(
                _extract_lint_py_excludes(wt_rust_edge),
                ("src/crc32c", "src/secp256k1", "doc/release-notes/release-notes-*"),
            )

    def test_run_lint_check_repo_wide_ruff_on_ruff_toml_changes(self) -> None:
        from bitcoin_audit_worker import dynamic_runner as dr

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            (wt / "test" / "functional").mkdir(parents=True)
            (wt / "test" / "lint" / "test_runner" / "src").mkdir(parents=True)
            (wt / "ruff.toml").write_text("[lint]\nselect = ['COM818']\n", encoding="utf-8")
            (wt / ".ruff.toml").write_text("[lint]\nselect = ['COM818']\n", encoding="utf-8")
            (wt / "test" / "functional" / "touched.py").write_text("x = 1\n", encoding="utf-8")
            (wt / "test" / "functional" / "untouched.py").write_text("y = 2\n", encoding="utf-8")
            (wt / "test" / "lint" / "test_runner" / "src" / "util.rs").write_text(
                'pub fn get_subtrees() -> Vec<&str> { vec!["src/secp256k1"] }\n'
                'pub fn get_pathspecs_default_excludes() -> Vec<String> {\n'
                '    get_subtrees().iter().chain(&["doc/release-notes/release-notes-*"]).collect()\n'
                '}\n',
                encoding="utf-8",
            )

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone", allow_local_repos=True))

            # 1. ruff.toml-only PR (zero modified .py files): skips py_compile, runs git diff --check on ruff.toml,
            #    lists tracked non-excluded .py files, runs repo-wide ruff advisories without failing ok.
            git_calls: list[list[str]] = []
            sub_calls: list[list[str]] = []

            def fake_git(args, **kwargs):
                git_calls.append(list(args))
                if "ls-files" in args:
                    return subprocess.CompletedProcess(
                        ["git", *args],
                        0,
                        "test/functional/touched.py\x00test/functional/untouched.py\x00../escape.py\x00",
                        "",
                    )
                return subprocess.CompletedProcess(["git", *args], 0, "", "")

            def fake_sub(cmd, **kwargs):
                sub_calls.append(list(cmd))
                if "py_compile" in cmd:
                    return (0, "", False, 0.01)
                return (
                    1,
                    "test/functional/untouched.py:1:1: COM818 error tuple\nFound 1 error.\n[*] 1 fixable\n",
                    False,
                    0.05,
                )

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub),
            ):
                res, to = runner._run_lint_check(wt, ["ruff.toml"], "a" * 40, "b" * 40, time.monotonic() + 30.0)

            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["files_checked"], 0)
            self.assertEqual(res["ruff_scope"], "repo")
            self.assertEqual(res["ruff_files_checked"], 2)
            self.assertEqual(res["ruff_warnings"], ["test/functional/untouched.py:1:1: COM818 error tuple"])
            # py_compile NOT called; only ruff check called
            self.assertEqual(len(sub_calls), 1)
            self.assertEqual(
                sub_calls[0],
                [
                    "/usr/bin/ruff",
                    "check",
                    "--no-cache",
                    "--output-format=concise",
                    "--",
                    "test/functional/touched.py",
                    "test/functional/untouched.py",
                ],
            )
            diff_calls = [c for c in git_calls if c and c[0] == "diff"]
            self.assertEqual(len(diff_calls), 1)
            self.assertIn("ruff.toml", diff_calls[0])
            ls_calls = [c for c in git_calls if "ls-files" in c]
            self.assertEqual(len(ls_calls), 1)
            self.assertIn(":(exclude)src/secp256k1", ls_calls[0])
            self.assertIn(":(exclude)doc/release-notes/release-notes-*", ls_calls[0])

            # 2. ruff.toml + modified .py: runs py_compile on modified .py AND repo-wide ruff on both
            sub_calls.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub),
            ):
                res_mix, _ = runner._run_lint_check(
                    wt, [".ruff.toml", "test/functional/touched.py"], "a" * 40, "b" * 40, time.monotonic() + 30.0
                )
            self.assertTrue(res_mix["ok"])
            self.assertEqual(res_mix["files_checked"], 1)
            self.assertEqual(res_mix["ruff_scope"], "repo")
            self.assertEqual(res_mix["ruff_files_checked"], 2)
            self.assertEqual(len(sub_calls), 2)
            self.assertIn("py_compile", sub_calls[0])
            self.assertEqual(sub_calls[1][0], "/usr/bin/ruff")

            # 3. ruff exit code 2 (config/version error): advisory notice, ok stays True, ruff_files_checked=0
            def fake_sub_exit2(cmd, **kwargs):
                return (
                    2,
                    "ruff failed\n  Cause: Unknown rule selector `FUTURE999` in `select` from `ruff.toml`\n",
                    False,
                    0.02,
                )

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub_exit2),
            ):
                res_e2, to_e2 = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertFalse(to_e2)
            self.assertTrue(res_e2["ok"])
            self.assertEqual(res_e2["ruff_scope"], "repo")
            self.assertEqual(res_e2["ruff_files_checked"], 0)
            self.assertEqual(len(res_e2["ruff_warnings"]), 1)
            self.assertIn("ruff config/version error (exit 2):", res_e2["ruff_warnings"][0])
            self.assertIn("FUTURE999", res_e2["ruff_warnings"][0])

            # 4. Graceful fallback when ruff binary is missing
            with mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value=None):
                res_noruff, _ = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(res_noruff["ran"])
            self.assertTrue(res_noruff["ok"])
            self.assertEqual(res_noruff["ruff_scope"], "diff")
            self.assertEqual(res_noruff["ruff_files_checked"], 0)

            # 5. Graceful fallback when git ls-files fails: falls back to diff-scoped py_files
            sub_calls.clear()

            def fake_git_fail(args, **kwargs):
                if "ls-files" in args:
                    return subprocess.CompletedProcess(["git", *args], 128, "", "fatal")
                return subprocess.CompletedProcess(["git", *args], 0, "", "")

            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git_fail),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub),
            ):
                res_fb, _ = runner._run_lint_check(
                    wt, ["ruff.toml", "test/functional/touched.py"], "", "", time.monotonic() + 30.0
                )
            self.assertTrue(res_fb["ok"])
            self.assertEqual(res_fb["ruff_scope"], "diff")
            self.assertEqual(res_fb["ruff_files_checked"], 1)
            self.assertEqual(sub_calls[-1][-1], "test/functional/touched.py")

            # 5b. When git ls-files fails AND zero .py files changed, never invoke ruff with empty args
            sub_calls.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git_fail),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub),
            ):
                res_fb_empty, _ = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(res_fb_empty["ok"])
            self.assertEqual(res_fb_empty["ruff_scope"], "diff")
            self.assertEqual(res_fb_empty["ruff_files_checked"], 0)
            self.assertEqual(sub_calls, [])

            # 6. Batching across _RUFF_BATCH_SIZE splits calls cleanly
            sub_calls.clear()
            for idx in range(3):
                (wt / "test" / "functional" / f"extra_{idx}.py").write_text("z = 1\n", encoding="utf-8")
            five_files = "\x00".join(
                [
                    "test/functional/touched.py",
                    "test/functional/untouched.py",
                    "test/functional/extra_0.py",
                    "test/functional/extra_1.py",
                    "test/functional/extra_2.py",
                ]
            )
            with (
                mock.patch.object(dr, "_RUFF_BATCH_SIZE", 2),
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, five_files, ""),
                ),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    side_effect=lambda cmd, **kw: (sub_calls.append(list(cmd)) or (0, "", False, 0.01)),
                ),
            ):
                res_batch, _ = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(res_batch["ok"])
            self.assertEqual(res_batch["ruff_scope"], "repo")
            self.assertEqual(res_batch["ruff_files_checked"], 5)
            self.assertEqual(len(sub_calls), 3)

            # 6b. Exit code 2 on batch 1 aborts remaining batches immediately with ruff_files_checked=0
            sub_calls.clear()
            with (
                mock.patch.object(dr, "_RUFF_BATCH_SIZE", 2),
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, five_files, ""),
                ),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    side_effect=lambda cmd, **kw: (
                        sub_calls.append(list(cmd)) or (2, "ruff failed\n  Cause: bad toml\n", False, 0.01)
                    ),
                ),
            ):
                res_b2, _ = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(res_b2["ok"])
            self.assertEqual(res_b2["ruff_scope"], "repo")
            self.assertEqual(res_b2["ruff_files_checked"], 0)
            self.assertEqual(len(sub_calls), 1)
            self.assertIn("ruff config/version error (exit 2):", res_b2["ruff_warnings"][0])

            # 6c. Exit code 2 on batch 2 after batch 1 fills MAX_DIFF_WARNINGS still surfaces exit-2 at index 0
            sub_calls.clear()
            full_batch1_out = (
                "\n".join(f"test/functional/touched.py:{i + 1}:1: F401 warn{i}" for i in range(dr.MAX_DIFF_WARNINGS))
                + "\nFound 50 errors.\n"
            )
            batch_counter = [0]

            def fake_sub_batch2_exit2(cmd, **kw):
                sub_calls.append(list(cmd))
                batch_counter[0] += 1
                if batch_counter[0] == 1:
                    return (1, full_batch1_out, False, 0.01)
                return (2, f"ruff failed\n  Cause: bad config in `{wt / 'ruff.toml'}`\n", False, 0.01)

            with (
                mock.patch.object(dr, "_RUFF_BATCH_SIZE", 2),
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, five_files, ""),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub_batch2_exit2),
            ):
                res_b2_full, _ = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(res_b2_full["ok"])
            self.assertEqual(res_b2_full["ruff_files_checked"], 2)
            self.assertEqual(len(sub_calls), 2)
            self.assertEqual(len(res_b2_full["ruff_warnings"]), dr.MAX_DIFF_WARNINGS)
            self.assertIn("ruff config/version error (exit 2):", res_b2_full["ruff_warnings"][0])
            self.assertNotIn(str(wt), res_b2_full["ruff_warnings"][0])

            # 6d. Unexpected non-0/1/2 exit code (e.g. -9 SIGKILL) does not increment ruff_files_checked and stops batching
            sub_calls.clear()
            with (
                mock.patch.object(dr, "_RUFF_BATCH_SIZE", 2),
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, five_files, ""),
                ),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    side_effect=lambda cmd, **kw: (sub_calls.append(list(cmd)) or (-9, "", False, 0.01)),
                ),
            ):
                res_sig, _ = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(res_sig["ok"])
            self.assertEqual(res_sig["ruff_files_checked"], 0)
            self.assertEqual(len(sub_calls), 1)
            self.assertEqual(res_sig["ruff_warnings"], ["ruff check failed (exit -9)"])

            # 6e. Mid-batch timeout (batch 2 of 3) records partial ruff_files_checked and marks timed_out
            sub_calls.clear()
            to_counter = [0]

            def fake_sub_mid_timeout(cmd, **kw):
                sub_calls.append(list(cmd))
                to_counter[0] += 1
                if to_counter[0] == 1:
                    return (0, "", False, 0.01)
                return (0, "", True, 1.0)

            with (
                mock.patch.object(dr, "_RUFF_BATCH_SIZE", 2),
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, five_files, ""),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub_mid_timeout),
            ):
                res_mid_to, mid_to = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertTrue(mid_to)
            self.assertTrue(res_mid_to["timed_out"])
            self.assertFalse(res_mid_to["ok"])
            self.assertEqual(res_mid_to["ruff_files_checked"], 2)
            self.assertEqual(len(sub_calls), 2)

            # 6f. Exit code 2 on non-ruff.toml diff (pre-existing broken ruff.toml) stays advisory with ruff_scope="diff"
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    side_effect=lambda cmd, **kw: (
                        (0, "", False, 0.01)
                        if "py_compile" in cmd
                        else (2, "ruff failed\n  Cause: unknown rule\n", False, 0.01)
                    ),
                ),
            ):
                res_diff_e2, diff_to = runner._run_lint_check(
                    wt, ["test/functional/touched.py"], "", "", time.monotonic() + 30.0
                )
            self.assertFalse(diff_to)
            self.assertTrue(res_diff_e2["ok"])
            self.assertEqual(res_diff_e2["ruff_scope"], "diff")
            self.assertEqual(res_diff_e2["ruff_files_checked"], 0)
            self.assertIn("ruff config/version error (exit 2):", res_diff_e2["ruff_warnings"][0])

            # 7. Deleted ruff.toml (absent on disk): skips git diff --check on missing file, still lints repo-wide
            (wt / "ruff.toml").unlink()
            git_calls.clear()
            sub_calls.clear()
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner.run_git", side_effect=fake_git),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub),
            ):
                res_del, _ = runner._run_lint_check(wt, ["ruff.toml"], "a" * 40, "b" * 40, time.monotonic() + 30.0)
            self.assertTrue(res_del["ran"])
            self.assertTrue(res_del["ok"])
            self.assertEqual(res_del["ruff_scope"], "repo")
            self.assertEqual(res_del["ruff_files_checked"], 2)
            self.assertEqual([c for c in git_calls if c and c[0] == "diff"], [])

    def test_run_lint_check_real_ruff_end_to_end_when_installed(self) -> None:
        import shutil

        if not shutil.which("ruff"):
            self.skipTest("ruff binary not installed on PATH")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            run_git(["init"], cwd=wt)
            run_git(["config", "user.email", "test@example.invalid"], cwd=wt)
            run_git(["config", "user.name", "Test"], cwd=wt)
            (wt / "test" / "functional").mkdir(parents=True)
            (wt / "src" / "secp256k1").mkdir(parents=True)
            (wt / "test" / "lint" / "test_runner" / "src").mkdir(parents=True)
            (wt / "ruff.toml").write_text("[lint]\nselect = ['F401']\n", encoding="utf-8")
            (wt / "test" / "functional" / "untouched.py").write_text("import os\n", encoding="utf-8")
            (wt / "src" / "secp256k1" / "vendored.py").write_text("import sys\n", encoding="utf-8")
            (wt / "test" / "lint" / "test_runner" / "src" / "util.rs").write_text(
                'pub fn get_subtrees() -> Vec<&\'static str> {\n'
                '    vec!["src/secp256k1"]\n'
                '}\n'
                'pub fn get_pathspecs_default_excludes() -> Vec<String> {\n'
                '    get_subtrees().iter().chain(&["doc/release-notes/release-notes-*"]).collect()\n'
                '}\n',
                encoding="utf-8",
            )
            run_git(["add", "."], cwd=wt)
            run_git(["commit", "-m", "init"], cwd=wt)

            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            runner = DynamicRunner(cfg, GitCloneManager(root / "clone", allow_local_repos=True))

            # 1. Real ruff flags untouched.py (F401) while util.rs excludes src/secp256k1/vendored.py
            res, to = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertFalse(to)
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["ruff_scope"], "repo")
            self.assertEqual(res["ruff_files_checked"], 1)
            self.assertTrue(any("untouched.py" in w and "F401" in w for w in res["ruff_warnings"]))
            self.assertFalse(any("vendored.py" in w for w in res["ruff_warnings"]))

            # 2. Real ruff unsafe-fix rule (B006) filters footer line ("1 unsafe fix available...") cleanly
            (wt / "ruff.toml").write_text("[lint]\nselect = ['B006']\n", encoding="utf-8")
            (wt / "test" / "functional" / "untouched.py").write_text(
                "def f(x=[]):\n    return x\n", encoding="utf-8"
            )
            res_b006, to_b006 = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertFalse(to_b006)
            self.assertTrue(res_b006["ok"])
            self.assertEqual(res_b006["ruff_scope"], "repo")
            self.assertEqual(res_b006["ruff_files_checked"], 1)
            self.assertEqual(len(res_b006["ruff_warnings"]), 1, msg=res_b006["ruff_warnings"])
            self.assertIn("B006", res_b006["ruff_warnings"][0])

            # 3. Invalid ruff.toml triggers real ruff exit code 2 -> clear advisory notice (no worktree path leak), ok stays True
            (wt / "ruff.toml").write_text("[lint]\nselect = ['NOT_A_REAL_RULE_999']\n", encoding="utf-8")
            res_e2, to_e2 = runner._run_lint_check(wt, ["ruff.toml"], "", "", time.monotonic() + 30.0)
            self.assertFalse(to_e2)
            self.assertTrue(res_e2["ran"])
            self.assertTrue(res_e2["ok"])
            self.assertEqual(res_e2["ruff_scope"], "repo")
            self.assertEqual(res_e2["ruff_files_checked"], 0)
            self.assertTrue(
                any(
                    "ruff config/version error (exit 2):" in w and "NOT_A_REAL_RULE_999" in w
                    for w in res_e2["ruff_warnings"]
                ),
                msg=res_e2["ruff_warnings"],
            )
            self.assertFalse(
                any(str(wt) in w or str(wt.resolve()) in w for w in res_e2["ruff_warnings"]),
                msg=res_e2["ruff_warnings"],
            )

    def test_docs_fast_path_runs_lint_check_for_ruff_toml_only_without_cpp_build(self) -> None:
        self.assertEqual(classify_changed_files(["ruff.toml"]), "docs")
        self.assertEqual(classify_changed_files([".ruff.toml"]), "docs")
        self.assertEqual(classify_changed_files(["test/functional/ruff.toml"]), "docs")
        self.assertEqual(
            classify_changed_files(["test/functional/ruff.toml", "test/functional/wallet_basic.py"]),
            "functional_only",
        )
        self.assertEqual(classify_changed_files(["../ruff.toml"]), "full")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, _, _, _ = _create_local_repo(root)
            (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)
            (upstream / "src" / "secp256k1").mkdir(parents=True, exist_ok=True)
            (upstream / "test" / "lint" / "test_runner" / "src").mkdir(parents=True, exist_ok=True)
            (upstream / "ruff.toml").write_text("[lint]\nselect = ['F401']\n", encoding="utf-8")
            (upstream / "test" / "functional" / "untouched.py").write_text("x = 1\n", encoding="utf-8")
            (upstream / "src" / "secp256k1" / "vendored.py").write_text(
                "import unused_should_be_excluded\n", encoding="utf-8"
            )
            (upstream / "test" / "lint" / "test_runner" / "src" / "util.rs").write_text(
                'pub fn get_subtrees() -> Vec<&\'static str> {\n'
                '    vec!["src/secp256k1"]\n'
                '}\n'
                'pub fn get_pathspecs_default_excludes() -> Vec<String> {\n'
                '    get_subtrees().iter().chain(&["doc/release-notes/release-notes-*"]).collect()\n'
                '}\n',
                encoding="utf-8",
            )
            run_git(
                [
                    "add",
                    "ruff.toml",
                    "test/functional/untouched.py",
                    "src/secp256k1/vendored.py",
                    "test/lint/test_runner/src/util.rs",
                ],
                cwd=upstream,
            )
            run_git(["commit", "-m", "add ruff config, py files, and util.rs"], cwd=upstream)
            base_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()

            (upstream / "ruff.toml").write_text("[lint]\nselect = ['F401', 'COM818']\n", encoding="utf-8")
            run_git(["add", "ruff.toml"], cwd=upstream)
            run_git(["commit", "-m", "enable COM818 in ruff.toml"], cwd=upstream)
            head_sha = run_git(["rev-parse", "HEAD"], cwd=upstream).stdout.strip()
            run_git(["update-ref", "refs/heads/main", head_sha], cwd=upstream)
            run_git(["update-ref", "refs/pull/163/head", head_sha], cwd=upstream)

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            ruff_cmds: list[list[str]] = []

            def fake_sub(cmd, **kwargs):
                ruff_cmds.append(list(cmd))
                return (
                    1,
                    "test/functional/untouched.py:1:1: COM818 tuple\nFound 1 error.\n",
                    False,
                    0.02,
                )

            with (
                _sandbox_safe_file_transport(upstream, head_sha),
                mock.patch.object(
                    runner,
                    "_run_primary_build",
                    side_effect=AssertionError("C++ build must not run for pure ruff.toml PR"),
                ),
                mock.patch("bitcoin_audit_worker.dynamic_runner.shutil.which", return_value="/usr/bin/ruff"),
                mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_sub),
                self.assertLogs("bitcoin_audit_worker.dynamic", level="INFO") as logs,
            ):
                res = runner.run_job(
                    job_id="ruffonly163",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    pr_number=163,
                    has_prod_cpp_changes=False,
                    suites=("lint_check",),
                    changed_files=["ruff.toml"],
                )

            self.assertEqual(res["status"], "completed")
            self.assertTrue(res["all_passed"])
            self.assertFalse(res["build"]["ran"])
            self.assertTrue(res["build"]["skipped_no_cpp_changes"])
            lint = res["suites"]["lint_check"]
            self.assertTrue(lint["ran"])
            self.assertTrue(lint["ok"])
            self.assertEqual(lint["files_checked"], 0)
            self.assertEqual(lint["ruff_scope"], "repo")
            # Real git ls-files + parsed util.rs excluded src/secp256k1/vendored.py and kept untouched.py
            self.assertEqual(len(ruff_cmds), 1)
            passed_py = ruff_cmds[0][ruff_cmds[0].index("--") + 1 :]
            self.assertEqual(lint["ruff_files_checked"], len(passed_py))
            self.assertGreaterEqual(len(passed_py), 1)
            self.assertIn("test/functional/untouched.py", passed_py)
            self.assertNotIn("src/secp256k1/vendored.py", passed_py)
            self.assertTrue(any(f"repo-wide ruff {len(passed_py)} py" in line for line in logs.output))


if __name__ == "__main__":
    unittest.main()
