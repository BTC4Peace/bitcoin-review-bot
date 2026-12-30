"""Black-box acceptance and unit tests for repro_runner, sanitizer env scrubbing, and /v1/dynamic/verify-repro."""

from __future__ import annotations

import base64
import http.client
import json
import math
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker.dynamic_runner import (
    DynamicConfig,
    DynamicDisabledError,
    DynamicJobManager,
    build_sanitizer_env,
)
from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.repro_runner import (
    FUNCTIONAL_MISMATCH_ERROR_PREFIX,
    FUNCTIONAL_TMP_REL,
    MAX_FUZZ_BUILDER_BYTES,
    MAX_FUZZ_INPUT_BYTES,
    MAX_REPRO_CODE_BYTES,
    MAX_REPRO_INCLUDES,
    MAX_REPRO_TIMEOUT_S,
    FuzzedDataProviderBuilder,
    _derive_functional_random_seed,
    _extract_functional_failure_signature,
    _format_functional_failure_site,
    _inject_boost_test_case,
    classify_repro_security_floor,
    materialize_fuzz_input_bytes,
    run_repro_verification,
    validate_fuzz_input_builder_ast,
    validate_repro_spec,
)
from bitcoin_audit_worker.server import (
    WorkerConfig,
    build_server,
    parse_args,
    serve_until_stopped,
)

try:
    from test_git_sync import _sandbox_safe_file_transport
    from test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
except ImportError:
    try:
        from tests.test_git_sync import _sandbox_safe_file_transport
        from tests.test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
    except ImportError:
        from companion.tests.test_git_sync import _sandbox_safe_file_transport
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


def _git(cwd: Path, *args: str) -> str:
    return run_git(list(args), cwd=cwd, check=True).stdout.strip()


def _create_repro_repo(root: Path) -> tuple[Path, str, str, str]:
    """Create a local upstream Bitcoin-like repo with unit & functional test skeletons."""
    upstream = root / "upstream"
    upstream.mkdir(parents=True, exist_ok=True)
    _git(upstream, "init", "-b", "main")
    _git(upstream, "config", "user.email", "test@example.com")
    _git(upstream, "config", "user.name", "Test User")

    (upstream / "src" / "test").mkdir(parents=True, exist_ok=True)
    (upstream / "src" / "wallet" / "test").mkdir(parents=True, exist_ok=True)
    (upstream / "test" / "functional").mkdir(parents=True, exist_ok=True)

    (upstream / "src" / "validation.cpp").write_text(
        "int ConnectBlock() { return 1; }\n",
        encoding="utf-8",
    )
    (upstream / "src" / "test" / "validation_tests.cpp").write_text(
        "\n".join(
            [
                "#include <boost/test/unit_test.hpp>",
                "",
                "BOOST_FIXTURE_TEST_SUITE(validation_tests, TestingSetup)",
                "",
                "BOOST_AUTO_TEST_CASE(existing_test)",
                "{",
                "    BOOST_CHECK(true);",
                "}",
                "",
                "BOOST_AUTO_TEST_SUITE_END()",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (upstream / "src" / "wallet" / "test" / "spend_tests.cpp").write_text(
        "\n".join(
            [
                "#include <boost/test/unit_test.hpp>",
                "",
                "BOOST_AUTO_TEST_SUITE(spend_tests)",
                "",
                "BOOST_AUTO_TEST_CASE(existing_wallet_test)",
                "{",
                "    BOOST_CHECK(true);",
                "}",
                "",
                "BOOST_AUTO_TEST_SUITE_END()",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (upstream / "test" / "functional" / "mempool_limit.py").write_text(
        "print('base')\n",
        encoding="utf-8",
    )

    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "base")
    base_sha = _git(upstream, "rev-parse", "HEAD")

    (upstream / "src" / "validation.cpp").write_text(
        "int ConnectBlock() { return 2; }\n",
        encoding="utf-8",
    )
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "head")
    head_sha = _git(upstream, "rev-parse", "HEAD")

    # Detached PR commit only advertised under refs/pull/42/head (matches _sandbox_safe_file_transport)
    _git(upstream, "checkout", "--detach", base_sha)
    (upstream / "src" / "validation.cpp").write_text(
        "int ConnectBlock() { return 42; }\n",
        encoding="utf-8",
    )
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "pr 42")
    pr_sha = _git(upstream, "rev-parse", "HEAD")
    _git(upstream, "update-ref", "refs/pull/42/head", pr_sha)
    _git(upstream, "checkout", "main")

    return upstream, base_sha, head_sha, pr_sha


def _make_config(root: Path, **overrides: object) -> DynamicConfig:
    defaults: dict[str, object] = {
        "enabled": True,
        "repro_verify_enabled": True,
        "worktree_dir": root / "worktree",
        "build_dir": root / "build",
        "ccache_dir": root / "ccache",
        "tmp_dir": root / "tmp",
        "build_jobs": 2,
        "overall_timeout_s": 600.0,
    }
    defaults.update(overrides)
    return DynamicConfig(**defaults)  # type: ignore[arg-type]


class TestValidateReproSpec(unittest.TestCase):
    def test_accepts_valid_boost_unit_and_functional_py(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp)
            target = wt / "src" / "wallet" / "test" / "spend_tests.cpp"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "#include <boost/test/unit_test.hpp>\n"
                "BOOST_AUTO_TEST_SUITE(spend_tests)\n"
                "BOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )

            norm_boost = validate_repro_spec(
                {
                    "mode": "boost_unit",
                    "target_file": "./src/wallet/test/spend_tests.cpp",
                    "test_case_name": "audit_repro_overflow_1",
                    "includes": ['#include "wallet/spend.h"', "#include <cstdint>"],
                    "test_code": "BOOST_CHECK_EQUAL(1, 1);",
                    "timeout_s": 500.0,
                },
                worktree_dir=wt,
            )
            self.assertEqual(norm_boost["mode"], "boost_unit")
            self.assertEqual(norm_boost["target_file"], "src/wallet/test/spend_tests.cpp")
            self.assertEqual(norm_boost["test_case_name"], "audit_repro_overflow_1")
            self.assertEqual(MAX_REPRO_TIMEOUT_S, 300.0)
            self.assertEqual(norm_boost["timeout_s"], MAX_REPRO_TIMEOUT_S)
            self.assertEqual(
                norm_boost["includes"],
                ['#include "wallet/spend.h"', "#include <cstdint>"],
            )

            norm_boost_270 = validate_repro_spec(
                {
                    "mode": "boost_unit",
                    "target_file": "src/wallet/test/spend_tests.cpp",
                    "test_case_name": "audit_repro_overflow_2",
                    "test_code": "BOOST_CHECK_EQUAL(1, 1);",
                    "timeout_s": 270.0,
                },
                worktree_dir=wt,
            )
            self.assertEqual(norm_boost_270["timeout_s"], 270.0)

        norm_func = validate_repro_spec(
            {
                "mode": "functional_py",
                "target_file": "ignored/custom_path.py",
                "test_code": "from test_framework.test_framework import BitcoinTestFramework\n",
                "timeout_s": 0.25,
            }
        )
        self.assertEqual(norm_func["mode"], "functional_py")
        self.assertEqual(norm_func["target_file"], FUNCTIONAL_TMP_REL)
        self.assertEqual(norm_func["timeout_s"], 1.0)

    def test_rejects_disallowed_paths_traversal_symlinks_and_missing_suite_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp)
            (wt / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.22)\n", encoding="utf-8")
            (wt / "src" / "test").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "validation.cpp").write_text("int f() { return 0; }\n", encoding="utf-8")
            (wt / "src" / "test" / "no_end_tests.cpp").write_text(
                "BOOST_AUTO_TEST_SUITE(no_end_tests)\n",
                encoding="utf-8",
            )
            (wt / "src" / "test" / "good_tests.cpp").write_text(
                "BOOST_AUTO_TEST_SUITE(good_tests)\nBOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )

            bad_targets = [
                "CMakeLists.txt",
                "src/validation.cpp",
                "src/test/../validation.cpp",
                "src/../src/test/good_tests.cpp",
                "/src/test/good_tests.cpp",
                "src\\test\\good_tests.cpp",
                "src/test/not_a_boost_test.cpp",
                "src/test/missing_tests.cpp",
                "src/test/no_end_tests.cpp",
            ]
            for bad_target in bad_targets:
                with self.subTest(target=bad_target):
                    with self.assertRaises(ValueError):
                        validate_repro_spec(
                            {
                                "mode": "boost_unit",
                                "target_file": bad_target,
                                "test_case_name": "audit_repro_case",
                                "test_code": "BOOST_CHECK(true);",
                            },
                            worktree_dir=wt,
                        )

            # Symlink target (real symlink when permitted by OS, else mock Path.is_symlink)
            sym_path = wt / "src" / "test" / "sym_tests.cpp"
            real_target = wt / "src" / "test" / "good_tests.cpp"
            try:
                sym_path.symlink_to(real_target)
                created_real_symlink = True
            except (OSError, NotImplementedError):
                created_real_symlink = False

            if created_real_symlink:
                with self.assertRaisesRegex(ValueError, "symlink"):
                    validate_repro_spec(
                        {
                            "mode": "boost_unit",
                            "target_file": "src/test/sym_tests.cpp",
                            "test_case_name": "audit_repro_sym",
                            "test_code": "BOOST_CHECK(true);",
                        },
                        worktree_dir=wt,
                    )
            else:
                orig_is_symlink = Path.is_symlink

                def fake_is_symlink(self_path: Path) -> bool:
                    if self_path.name == "good_tests.cpp":
                        return True
                    return orig_is_symlink(self_path)

                with mock.patch.object(Path, "is_symlink", fake_is_symlink):
                    with self.assertRaisesRegex(ValueError, "symlink"):
                        validate_repro_spec(
                            {
                                "mode": "boost_unit",
                                "target_file": "src/test/good_tests.cpp",
                                "test_case_name": "audit_repro_sym",
                                "test_code": "BOOST_CHECK(true);",
                            },
                            worktree_dir=wt,
                        )

    def test_rejects_nul_oversize_bad_timeout_bad_includes_and_bad_mode_or_name(self) -> None:
        base_boost = {
            "mode": "boost_unit",
            "target_file": "src/test/foo_tests.cpp",
            "test_case_name": "audit_repro_ok",
            "test_code": "BOOST_CHECK(true);",
        }

        with self.assertRaises(ValueError):
            validate_repro_spec({**base_boost, "mode": "fuzz"})

        with self.assertRaises(ValueError):
            validate_repro_spec({**base_boost, "test_case_name": "not_audit_repro"})

        with self.assertRaises(ValueError):
            validate_repro_spec({**base_boost, "test_code": "BOOST_CHECK(true);\x00"})

        with self.assertRaises(ValueError):
            validate_repro_spec({**base_boost, "target_file": "src/test/foo_tests.cpp\x00"})

        with self.assertRaises(ValueError):
            validate_repro_spec({**base_boost, "test_code": "a" * (MAX_REPRO_CODE_BYTES + 1)})

        for bad_timeout in (True, False, 0, -5, math.nan, math.inf, -math.inf, "10"):
            with self.subTest(timeout_s=bad_timeout):
                with self.assertRaises(ValueError):
                    validate_repro_spec({**base_boost, "timeout_s": bad_timeout})

        for bad_inc in (
            ['#include "/etc/passwd"'],
            ['#include "../secret.h"'],
            ['#include <sys/socket.h>'],
            ["#include <a.h>\x00"],
            [f"#include <h{i}.h>" for i in range(MAX_REPRO_INCLUDES + 1)],
        ):
            with self.subTest(includes=bad_inc):
                with self.assertRaises(ValueError):
                    validate_repro_spec({**base_boost, "includes": bad_inc})

    def test_rejects_blocked_cpp_and_python_constructs(self) -> None:
        blocked_cpp = [
            'std::system("id");',
            'system("id");',
            'FILE* f = popen("ls", "r");',
            'execve("/bin/sh", nullptr, nullptr);',
            "fork();",
            "#include <sys/socket.h>\nint x = 0;",
            "#include <netdb.h>\nint x = 0;",
            "#include <curl/curl.h>\nint x = 0;",
        ]
        for snippet in blocked_cpp:
            with self.subTest(cpp=snippet):
                with self.assertRaises(ValueError):
                    validate_repro_spec(
                        {
                            "mode": "boost_unit",
                            "target_file": "src/test/foo_tests.cpp",
                            "test_case_name": "audit_repro_blocked",
                            "test_code": snippet,
                        }
                    )

        blocked_py = [
            "import urllib.request\n",
            "import subprocess\n",
            "import requests\n",
            "import socket\n",
            "from socket import socket\n",
            "import os\nos.system('id')\n",
            "import http.client\n",
            "import shutil\nshutil.rmtree('/tmp/x')\n",
        ]
        for snippet in blocked_py:
            with self.subTest(py=snippet):
                with self.assertRaises(ValueError):
                    validate_repro_spec(
                        {
                            "mode": "functional_py",
                            "test_code": snippet,
                        }
                    )


class TestBoostTestInjectionAndWorktreeCleanup(unittest.TestCase):
    def test_inject_auto_and_fixture_and_multi_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. BOOST_AUTO_TEST_SUITE
            f_auto = root / "auto_tests.cpp"
            f_auto.write_text(
                "#include <boost/test/unit_test.hpp>\n\n"
                "BOOST_AUTO_TEST_SUITE(alpha_tests)\n"
                "BOOST_AUTO_TEST_CASE(base_case) {}\n"
                "BOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            suite = _inject_boost_test_case(
                f_auto,
                test_case_name="audit_repro_alpha",
                test_code="BOOST_CHECK_EQUAL(2 + 2, 4);",
                includes=['#include <boost/test/unit_test.hpp>', '#include "uint256.h"'],
            )
            self.assertEqual(suite, "alpha_tests")
            text_auto = f_auto.read_text(encoding="utf-8")
            self.assertEqual(text_auto.count("#include <boost/test/unit_test.hpp>"), 1)
            self.assertIn('#include "uint256.h"', text_auto)
            self.assertLess(
                text_auto.index("BOOST_AUTO_TEST_CASE(audit_repro_alpha)"),
                text_auto.index("BOOST_AUTO_TEST_SUITE_END()"),
            )

            # 2. BOOST_FIXTURE_TEST_SUITE
            f_fix = root / "fixture_tests.cpp"
            f_fix.write_text(
                "#include <test/util/setup_common.h>\n"
                "BOOST_FIXTURE_TEST_SUITE(wallet_fix_tests, TestingSetup)\n"
                "BOOST_AUTO_TEST_CASE(existing) {}\n"
                "BOOST_AUTO_TEST_SUITE_END()\n",
                encoding="utf-8",
            )
            suite_fix = _inject_boost_test_case(
                f_fix,
                test_case_name="audit_repro_fix",
                test_code="BOOST_CHECK(true);",
            )
            self.assertEqual(suite_fix, "wallet_fix_tests")

            # 3. Multi-suite file resolves last suite before final BOOST_AUTO_TEST_SUITE_END()
            f_multi = root / "multi_tests.cpp"
            f_multi.write_text(
                "\n".join(
                    [
                        "#include <boost/test/unit_test.hpp>",
                        "BOOST_FIXTURE_TEST_SUITE(first_suite, BasicTestingSetup)",
                        "BOOST_AUTO_TEST_CASE(c1) {}",
                        "BOOST_AUTO_TEST_SUITE_END()",
                        "",
                        "BOOST_AUTO_TEST_SUITE(second_final_suite)",
                        "BOOST_AUTO_TEST_CASE(c2) {}",
                        "BOOST_AUTO_TEST_SUITE_END()",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            suite_multi = _inject_boost_test_case(
                f_multi,
                test_case_name="audit_repro_multi",
                test_code="BOOST_CHECK(false);",
            )
            self.assertEqual(suite_multi, "second_final_suite")
            multi_text = f_multi.read_text(encoding="utf-8")
            self.assertGreater(
                multi_text.index("BOOST_AUTO_TEST_CASE(audit_repro_multi)"),
                multi_text.index("BOOST_AUTO_TEST_SUITE(second_final_suite)"),
            )
            self.assertLess(
                multi_text.index("BOOST_AUTO_TEST_CASE(audit_repro_multi)"),
                multi_text.rindex("BOOST_AUTO_TEST_SUITE_END()"),
            )

    def test_run_repro_verification_restores_worktree_in_finally_on_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        return_value=(True, False, False, "", 0.1),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=[
                            # Head fails -> triggers Step 2 base checkout & injection
                            (1, "head failed", False, 0.1),
                            # Base run raises unexpected runtime exception
                            RuntimeError("boom during base execution"),
                        ],
                    ),
                ):
                    with self.assertRaisesRegex(RuntimeError, "boom during base execution"):
                        run_repro_verification(
                            job_id="jobcleanup1",
                            repo_url=upstream.as_uri(),
                            base_sha=base_sha,
                            head_sha=head_sha,
                            mode="boost_unit",
                            target_file="src/test/validation_tests.cpp",
                            test_case_name="audit_repro_cleanup",
                            test_code="BOOST_CHECK(false);",
                            config=cfg,
                            git_manager=gm,
                        )

            # Worktree must be restored to head_sha and completely clean; job tmp dir removed.
            self.assertEqual(_git(cfg.worktree_dir, "rev-parse", "HEAD").lower(), head_sha.lower())
            self.assertEqual(_git(cfg.worktree_dir, "status", "--porcelain"), "")
            self.assertNotIn(
                "audit_repro_cleanup",
                (cfg.worktree_dir / "src" / "test" / "validation_tests.cpp").read_text(encoding="utf-8"),
            )
            self.assertFalse((cfg.tmp_dir / "jobcleanup1_repro").exists())


class TestReproCalibrationMatrix(unittest.TestCase):
    def _run_matrix_case(
        self,
        *,
        mode: str = "boost_unit",
        target_file: str = "src/test/validation_tests.cpp",
        test_case_name: str = "audit_repro_matrix",
        test_code: str = "BOOST_CHECK(false);",
        changed_files: list[str] | tuple[str, ...] = ("src/validation.cpp",),
        pr_number: int | None = None,
        use_pr_head: bool = False,
        patch_text: str = "",
        build_side_effect: list[tuple[bool, bool, bool, str, float]] | None = None,
        exec_side_effect: list[tuple[int, str, bool, float]] | None = None,
    ) -> tuple[dict, mock.MagicMock, mock.MagicMock]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            eff_head = pr_sha if use_pr_head else (base_sha if patch_text else head_sha)

            if build_side_effect is None:
                build_side_effect = [(True, False, False, "", 0.1), (True, False, False, "", 0.1)]
            if exec_side_effect is None:
                exec_side_effect = [(1, "failure", False, 0.1), (0, "ok", False, 0.1)]

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch.object(gm, "prepare_worktree", wraps=gm.prepare_worktree) as spy_prep,
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        side_effect=build_side_effect,
                    ) as mock_build,
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=exec_side_effect,
                    ) as mock_exec,
                ):
                    result = run_repro_verification(
                        job_id="jobmatrix1",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=eff_head,
                        pr_number=pr_number,
                        patch_text=patch_text,
                        mode=mode,
                        target_file=target_file,
                        test_case_name=test_case_name,
                        test_code=test_code,
                        changed_files=changed_files,
                        config=cfg,
                        git_manager=gm,
                    )
                self.assertEqual(_git(cfg.worktree_dir, "status", "--porcelain"), "")
                self.assertFalse((cfg.worktree_dir / FUNCTIONAL_TMP_REL).exists())
                return result, mock_build, mock_exec, spy_prep

    def test_reproduced_regression_head_fail_base_pass(self) -> None:
        res, mock_build, mock_exec, _ = self._run_matrix_case(
            exec_side_effect=[
                (1, "AddressSanitizer: heap-buffer-overflow on address 0x123", False, 0.2),
                (0, "*** No errors detected", False, 0.2),
            ],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        self.assertEqual(res["job_type"], "verify_repro")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "REPRODUCED_REGRESSION")
        self.assertTrue(rr["head_result"]["ran"])
        self.assertFalse(rr["head_result"]["passed"])
        self.assertTrue(rr["base_result"]["ran"])
        self.assertTrue(rr["base_result"]["passed"])
        self.assertTrue(rr["deterministic_security_sensitive"])
        self.assertIn("heap-buffer-overflow", rr["crash_signature"])
        self.assertEqual(
            rr["repro_command"],
            "bin/test_bitcoin --run_test=validation_tests/audit_repro_matrix --log_level=message",
        )
        self.assertEqual(mock_build.call_count, 2)
        self.assertEqual(mock_exec.call_count, 2)

    def test_boost_exit_201_normal_failure_strips_disabled_spam_and_uses_log_level_message(self) -> None:
        disabled_spam = "".join(
            f'test/streams_tests.cpp({20 + i}): Test suite "disabled_suite_{i}" is skipped because disabled\n'
            f'wallet/test/db_tests.cpp({61 + i}): Test case "disabled_suite_{i}/case_{i}" is skipped because disabled\n'
            f'unknown location(0): Test suite "unknown_disabled_{i}" is skipped because disabled\n'
            f'Test suite "bare_disabled_{i}" is skipped because disabled\n'
            for i in range(200)
        )
        head_out = (
            "Running 1 test case...\n"
            + disabled_spam
            + 'src/test/validation_tests.cpp(99): error: in "validation_tests/audit_repro_matrix": '
            "check expected == actual has failed [1 != 2]\n"
            + disabled_spam
            + '*** 1 failure is detected in the test module "Bitcoin Core Test Suite"\n'
        )
        base_out = disabled_spam + "*** No errors detected\n"
        res, _mock_build, mock_exec, _ = self._run_matrix_case(
            exec_side_effect=[
                (201, head_out, False, 0.2),
                (0, base_out, False, 0.2),
            ],
        )
        self.assertEqual(res["status"], "completed")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "REPRODUCED_REGRESSION")
        self.assertFalse(rr["deterministic_security_sensitive"])
        self.assertEqual(rr["crash_signature"], "")
        self.assertEqual(
            rr["repro_command"],
            "bin/test_bitcoin --run_test=validation_tests/audit_repro_matrix --log_level=message",
        )
        self.assertIn("--log_level=message", mock_exec.call_args_list[0].args[0])
        self.assertIn("--log_level=message", mock_exec.call_args_list[1].args[0])
        self.assertNotIn("is skipped because disabled", rr["head_result"]["output_tail"])
        self.assertIn("check expected == actual has failed", rr["head_result"]["output_tail"])
        self.assertNotIn("is skipped because disabled", rr["base_result"]["output_tail"])
        self.assertIn("*** No errors detected", rr["base_result"]["output_tail"])

    def test_boost_exit_201_memory_access_violation_remains_fail_closed(self) -> None:
        segv_out = (
            "Running 1 test case...\n"
            'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
            "memory access violation at address: 0x00000000: no mapping at fault address\n"
            '*** 1 failure is detected in the test module "Bitcoin Core Test Suite"\n'
        )
        res, _mock_build, _mock_exec, _ = self._run_matrix_case(
            exec_side_effect=[
                (201, segv_out, False, 0.2),
                (0, "*** No errors detected\n", False, 0.2),
            ],
        )
        self.assertEqual(res["status"], "completed")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "REPRODUCED_REGRESSION")
        self.assertTrue(rr["deterministic_security_sensitive"])
        self.assertIn("memory access violation", rr["crash_signature"].lower())

    def test_boost_exit_201_hardware_signal_fatal_errors_remain_fail_closed(self) -> None:
        hardware_fault_cases = (
            (
                "signal_intdiv",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "signal: integer divide by zero\n",
                "integer divide by zero",
            ),
            (
                "signal_illopc",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "signal: illegal opcode\n",
                "illegal opcode",
            ),
            (
                "signal_fltdiv",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "signal: floating point divide by zero\n",
                "signal: floating point divide by zero",
            ),
            (
                "seh_intdiv_without_signal_prefix",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "integer divide by zero\n",
                "integer divide by zero",
            ),
            (
                "seh_illopc_without_signal_prefix",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "illegal opcode\n",
                "illegal opcode",
            ),
            (
                "seh_illegal_instruction",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "illegal instruction\n",
                "illegal instruction",
            ),
            (
                "seh_stack_overflow",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "stack overflow\n",
                "stack overflow",
            ),
        )
        for label, fault_line, expected_substr in hardware_fault_cases:
            with self.subTest(fault=label):
                fault_out = (
                    "Running 1 test case...\n"
                    + fault_line
                    + '*** 1 failure is detected in the test module "Bitcoin Core Test Suite"\n'
                )
                res, _mock_build, _mock_exec, _ = self._run_matrix_case(
                    exec_side_effect=[
                        (201, fault_out, False, 0.2),
                        (0, "*** No errors detected\n", False, 0.2),
                    ],
                )
                self.assertEqual(res["status"], "completed")
                rr = res["repro_result"]
                self.assertEqual(rr["outcome"], "REPRODUCED_REGRESSION")
                self.assertTrue(rr["deterministic_security_sensitive"])
                self.assertIn(expected_substr, rr["crash_signature"].lower())

        # Normal BOOST_REQUIRE / BOOST_FAIL / BOOST_CHECK failures (even if their message mentions
        # "signal:", "integer divide by zero", or "illegal opcode") must NOT trigger crash signatures,
        # and a passing rc=0 base run mentioning those phrases in log output must remain passed.
        non_crash_201_cases = (
            (
                "boost_require_critical_check",
                'src/test/validation_tests.cpp(120): fatal error: in "validation_tests/audit_repro_matrix": '
                "critical check actual == expected has failed [0 != 1]\n",
            ),
            (
                "boost_require_message_with_signal_prefix",
                'src/test/validation_tests.cpp(121): fatal error: in "validation_tests/audit_repro_matrix": '
                "signal: expected validation notification was not emitted\n",
            ),
            (
                "boost_check_mentions_intdiv_and_illegal_opcode",
                'src/test/validation_tests.cpp(122): error: in "validation_tests/audit_repro_matrix": '
                "check integer divide by zero and illegal opcode guard has failed\n",
            ),
            (
                "boost_non_crash_sigxcpu",
                'unknown location(0): fatal error: in "validation_tests/audit_repro_matrix": '
                "signal: SIGXCPU (CPU time limit exceeded)\n",
            ),
        )
        for label, fail_line in non_crash_201_cases:
            with self.subTest(non_crash_201=label):
                fail_out = (
                    "Running 1 test case...\n"
                    + fail_line
                    + '*** 1 failure is detected in the test module "Bitcoin Core Test Suite"\n'
                )
                res_req, _mock_build, _mock_exec, _ = self._run_matrix_case(
                    exec_side_effect=[
                        (201, fail_out, False, 0.2),
                        (0, "verified illegal opcode and integer divide by zero guards\n*** No errors detected\n", False, 0.2),
                    ],
                )
                self.assertEqual(res_req["status"], "completed")
                rr_req = res_req["repro_result"]
                self.assertEqual(rr_req["outcome"], "REPRODUCED_REGRESSION")
                self.assertTrue(rr_req["base_result"]["passed"])
                self.assertFalse(rr_req["deterministic_security_sensitive"])
                self.assertEqual(rr_req["crash_signature"], "")

    def test_reproduced_new_api_boost_base_compile_error(self) -> None:
        res, mock_build, mock_exec, _ = self._run_matrix_case(
            build_side_effect=[
                (True, False, False, "", 0.1),
                (False, False, False, "error: 'NewFunc' was not declared in this scope", 0.1),
            ],
            exec_side_effect=[(1, "error: check failed", False, 0.1)],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "REPRODUCED_NEW_API")
        self.assertFalse(rr["base_result"]["compile_ok"])
        self.assertFalse(rr["base_result"]["ran"])
        self.assertIn("NewFunc", rr["base_result"]["error_tail"])
        self.assertEqual(mock_build.call_count, 2)
        self.assertEqual(mock_exec.call_count, 1)

    def test_reproduced_new_api_functional_py_method_not_found_and_attribute_error(self) -> None:
        for base_err_output in (
            "test_framework.authproxy.JSONRPCException: Method not found (-32601)",
            "AttributeError: 'TestNode' object has no attribute 'new_rpc_helper'",
        ):
            with self.subTest(base_out=base_err_output):
                res, mock_build, mock_exec, spy_prep = self._run_matrix_case(
                    mode="functional_py",
                    target_file="",
                    test_case_name="",
                    test_code="print('run repro')\n",
                    changed_files=("src/rpc/misc.cpp",),
                    pr_number=42,
                    use_pr_head=True,
                    build_side_effect=[
                        (True, False, False, "", 0.1),
                        (True, False, False, "", 0.1),
                    ],
                    exec_side_effect=[
                        (1, "AssertionError: buggy new RPC output", False, 0.2),
                        (1, base_err_output, False, 0.2),
                    ],
                )
                self.assertEqual(res["status"], "completed")
                self.assertEqual(res["error"], "")
                rr = res["repro_result"]
                self.assertEqual(rr["outcome"], "REPRODUCED_NEW_API")
                self.assertEqual(rr["mode"], "functional_py")
                # Step 1 MUST incrementally build bitcoind & bitcoin-cli at head
                self.assertEqual(mock_build.call_args_list[0].kwargs["targets"], ("bitcoind", "bitcoin-cli"))
                self.assertEqual(mock_build.call_args_list[1].kwargs["targets"], ("bitcoind", "bitcoin-cli"))
                # pr_number forwarded to git_manager.prepare_worktree
                self.assertEqual(spy_prep.call_args.kwargs["pr_number"], 42)
                self.assertEqual(mock_exec.call_count, 2)

    def test_functional_py_nonexistent_tmpdir_and_setup_crash_guards(self) -> None:
        # 1. functional_py must NOT pre-create --tmpdir (BitcoinTestFramework uses exist_ok=False)
        tmpdir_exists_at_launch: list[bool] = []

        def _capture_tmpdir_exec(cmd, **kwargs):
            for arg in cmd:
                if isinstance(arg, str) and arg.startswith("--tmpdir="):
                    tmpdir_exists_at_launch.append(Path(arg.split("=", 1)[1]).exists())
            if len(tmpdir_exists_at_launch) == 1:
                return 1, "AssertionError: regression reproduced on head", False, 0.2
            return 0, "ALL PASSED on base", False, 0.2

        res_ok, _, mock_exec_ok, _ = self._run_matrix_case(
            mode="functional_py",
            target_file="",
            test_case_name="",
            test_code="print('run repro')\n",
            changed_files=("src/rpc/misc.cpp",),
            build_side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
            exec_side_effect=_capture_tmpdir_exec,
        )
        self.assertEqual(res_ok["repro_result"]["outcome"], "REPRODUCED_REGRESSION")
        self.assertEqual(mock_exec_ok.call_count, 2)
        self.assertEqual(tmpdir_exists_at_launch, [False, False])

        # 2. BitcoinTestFramework setup() crash (FileExistsError / missing self.log) -> INCONCLUSIVE immediately
        setup_crash_tb = (
            'Traceback (most recent call last):\n'
            '  File "/wt/test/functional/test_framework/test_framework.py", line 248, in setup\n'
            '    os.makedirs(self.options.tmpdir, exist_ok=False)\n'
            "FileExistsError: [Errno 17] File exists: '/tmp/head'\n"
            "AttributeError: 'AuditReproTest' object has no attribute 'log'\n"
        )
        res_setup, mock_build_s, mock_exec_s, _ = self._run_matrix_case(
            mode="functional_py",
            target_file="",
            test_case_name="",
            test_code="print('run repro')\n",
            changed_files=("src/rpc/misc.cpp",),
            build_side_effect=[(True, False, False, "", 0.1)],
            exec_side_effect=[(1, setup_crash_tb, False, 0.1)],
        )
        self.assertEqual(res_setup["repro_result"]["outcome"], "INCONCLUSIVE")
        self.assertEqual(mock_exec_s.call_count, 1)
        self.assertEqual(mock_build_s.call_count, 1)

        # 3. Same AttributeError on BOTH head and base is NOT REPRODUCED_NEW_API
        same_attr_err = "AttributeError: 'AuditReproTest' object has no attribute 'typo_helper'\n"
        res_both, _, _, _ = self._run_matrix_case(
            mode="functional_py",
            target_file="",
            test_case_name="",
            test_code="print('run repro')\n",
            changed_files=("src/rpc/misc.cpp",),
            build_side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
            exec_side_effect=[(1, same_attr_err, False, 0.1), (1, same_attr_err, False, 0.1)],
        )
        self.assertEqual(res_both["repro_result"]["outcome"], "PRE_EXISTING")

        # 4. functional_py strips BitcoinTestFramework boilerplate footer from output_tail while keeping traceback + node stderr
        footer_heavy_out = (
            "2026-12-24T07:42:45.200000Z TestFramework (ERROR): Assertion failed\n"
            "Traceback (most recent call last):\n"
            '  File "audit_repro_tmp.py", line 62, in run_test\n'
            "    raise AssertionError('IPC stop(wait=3000) disconnected before sending reply')\n"
            "AssertionError: IPC stop(wait=3000) disconnected before sending reply\n"
            "2026-12-24T07:42:45.255000Z TestFramework (INFO): Not stopping nodes as test failed. The dangling processes will be cleaned up later.\n"
            "2026-12-24T07:42:45.255131Z TestFramework (WARNING): Not cleaning up dir /data/tmp/job/head\n"
            "2026-12-24T07:42:45.255162Z TestFramework (ERROR): Test failed. Test logging available at /data/tmp/job/head/test_framework.log\n"
            "2026-12-24T07:42:45.255231Z TestFramework (ERROR): \n"
            "2026-12-24T07:42:45.255311Z TestFramework (ERROR): Hint: Call /wt/test/functional/combine_logs.py '/data/tmp/job/head' to consolidate all logs\n"
            "2026-12-24T07:42:45.255355Z TestFramework (ERROR): \n"
            "2026-12-24T07:42:45.255389Z TestFramework (ERROR): If this failure happened unexpectedly or intermittently, please file a bug and provide a link or upload of the combined log.\n"
            "2026-12-24T07:42:45.255437Z TestFramework (ERROR): https://github.com/bitcoin/bitcoin/issues\n"
            "2026-12-24T07:42:45.255493Z TestFramework (ERROR): \n"
        )
        res_footer, _, _, _ = self._run_matrix_case(
            mode="functional_py",
            target_file="",
            test_case_name="",
            test_code="print('run repro')\n",
            changed_files=("src/validation.cpp",),
            build_side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
            exec_side_effect=[(1, footer_heavy_out, False, 0.1), (1, footer_heavy_out, False, 0.1)],
        )
        rr = res_footer["repro_result"]
        self.assertEqual(rr["outcome"], "PRE_EXISTING")
        self.assertIn("IPC stop(wait=3000) disconnected before sending reply", rr["head_result"]["output_tail"])
        self.assertNotIn("combine_logs.py", rr["head_result"]["output_tail"])
        self.assertNotIn("Not cleaning up dir", rr["head_result"]["output_tail"])
        self.assertIn("IPC stop(wait=3000) disconnected before sending reply", rr["base_result"]["output_tail"])
        self.assertNotIn("combine_logs.py", rr["base_result"]["output_tail"])
        self.assertEqual(
            rr["deterministic_security_reason"],
            "Pre-existing failure reproduced in production source src/validation.cpp",
        )

    def test_functional_py_skips_base_rebuild_for_python_only_pr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, _head_sha, pr_sha = _create_repro_repo(root)
            # Create a genuine Python-only commit on main derived from base_sha
            _git(upstream, "checkout", "-B", "main", base_sha)
            (upstream / "test" / "functional" / "mempool_limit.py").write_text(
                "# python-only change\nprint('ok')\n",
                encoding="utf-8",
            )
            _git(upstream, "add", "test/functional/mempool_limit.py")
            _git(upstream, "commit", "-m", "python-only functional test change")
            py_head_sha = _git(upstream, "rev-parse", "HEAD")

            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        side_effect=[(True, False, False, "", 0.1)],
                    ) as mock_build,
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=[
                            (1, "AssertionError: head failed", False, 0.1),
                            (0, "ok", False, 0.1),
                        ],
                    ) as mock_exec,
                ):
                    res = run_repro_verification(
                        job_id="jobpyonly1",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=py_head_sha,
                        mode="functional_py",
                        target_file="",
                        test_case_name="",
                        test_code="print('py only')\n",
                        changed_files=("test/functional/mempool_limit.py",),
                        config=cfg,
                        git_manager=gm,
                    )
        self.assertEqual(res["repro_result"]["outcome"], "REPRODUCED_REGRESSION")
        # Step 1 still builds bitcoind/bitcoin-cli at head; Step 2 skips rebuild for Python-only PR
        self.assertEqual(mock_build.call_count, 1)
        self.assertEqual(mock_build.call_args.kwargs["targets"], ("bitcoind", "bitcoin-cli"))
        self.assertEqual(mock_exec.call_count, 2)

    def test_pre_existing_head_fail_base_fail(self) -> None:
        res, _, mock_exec, _ = self._run_matrix_case(
            exec_side_effect=[
                (1, "error: check failed at head", False, 0.1),
                (1, "error: check failed at base", False, 0.1),
            ],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "PRE_EXISTING")
        self.assertTrue(rr["deterministic_security_sensitive"])
        self.assertEqual(mock_exec.call_count, 2)

    def test_not_reproduced_head_pass_skips_base_run(self) -> None:
        res, mock_build, mock_exec, _ = self._run_matrix_case(
            build_side_effect=[(True, False, False, "", 0.1)],
            exec_side_effect=[(0, "*** No errors detected", False, 0.1)],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "NOT_REPRODUCED")
        self.assertTrue(rr["head_result"]["passed"])
        self.assertFalse(rr["base_result"]["ran"])
        self.assertEqual(mock_build.call_count, 1)
        self.assertEqual(mock_exec.call_count, 1)

    def test_compile_error_head_skips_base_and_reports_completed_no_error(self) -> None:
        res, mock_build, mock_exec, _ = self._run_matrix_case(
            build_side_effect=[(False, False, False, "fatal error: bad.h: No such file", 0.1)],
            exec_side_effect=[],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "COMPILE_ERROR")
        self.assertFalse(rr["head_result"]["compile_ok"])
        self.assertIn("bad.h", rr["head_result"]["error_tail"])
        self.assertFalse(rr["base_result"]["ran"])
        self.assertEqual(mock_build.call_count, 1)
        self.assertEqual(mock_exec.call_count, 0)

    def test_timeout_head_skips_base_and_reports_completed_no_error(self) -> None:
        res, mock_build, mock_exec, _ = self._run_matrix_case(
            build_side_effect=[(True, False, False, "", 0.1)],
            exec_side_effect=[(124, "hung forever", True, 180.0)],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "TIMEOUT")
        self.assertTrue(rr["head_result"]["timed_out"])
        self.assertFalse(rr["base_result"]["ran"])
        self.assertEqual(mock_build.call_count, 1)
        self.assertEqual(mock_exec.call_count, 1)

    def test_inconclusive_head_fail_base_timeout(self) -> None:
        res, mock_build, mock_exec, _ = self._run_matrix_case(
            exec_side_effect=[
                (1, "head crash", False, 0.2),
                (124, "base hung", True, 180.0),
            ],
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["error"], "")
        rr = res["repro_result"]
        self.assertEqual(rr["outcome"], "INCONCLUSIVE")
        self.assertTrue(rr["base_result"]["timed_out"])
        self.assertEqual(mock_build.call_count, 2)
        self.assertEqual(mock_exec.call_count, 2)

    def test_patch_text_applied_and_oom_guard_alerts_infra(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            patch_text = subprocess.run(
                ["git", "diff", f"{base_sha}..{head_sha}"],
                cwd=str(upstream),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        return_value=(True, False, False, "", 0.1),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        return_value=(-9, "[OOM-GUARD] Terminated subprocess group", False, 1.0),
                    ),
                ):
                    res = run_repro_verification(
                        job_id="joboom1",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=base_sha,
                        patch_text=patch_text,
                        mode="boost_unit",
                        target_file="src/test/validation_tests.cpp",
                        test_case_name="audit_repro_oom",
                        test_code="BOOST_CHECK(false);",
                        config=cfg,
                        git_manager=gm,
                    )
            self.assertTrue(res["patch_applied"])
            self.assertEqual(res["status"], "failed")
            self.assertIn("[OOM-GUARD]", res["error"])
            self.assertEqual(res["repro_result"]["outcome"], "INCONCLUSIVE")
            detail = DynamicJobManager._extract_oom_guard_detail(res)
            self.assertIn("[OOM-GUARD]", detail)


class TestSecurityFloorAndSanitizerEnv(unittest.TestCase):
    def test_classify_repro_security_floor_rules(self) -> None:
        # 1. PRE_EXISTING in src/ -> True (single file keeps exact phrasing; multi-file lists touched prod sources)
        sec, reason, _sig = classify_repro_security_floor(
            "PRE_EXISTING",
            head_output="error: check false failed",
            changed_files=["src/wallet/spend.cpp"],
        )
        self.assertTrue(sec)
        self.assertEqual(reason, "Pre-existing failure reproduced in production source src/wallet/spend.cpp")

        sec_multi, reason_multi, _ = classify_repro_security_floor(
            "PRE_EXISTING",
            head_output="AssertionError: ipc stop disconnected",
            changed_files=["src/httprpc.cpp", "src/httprpc.h", "src/init.cpp", "test/functional/interface_ipc_cli.py"],
            target_file=FUNCTIONAL_TMP_REL,
        )
        self.assertTrue(sec_multi)
        self.assertEqual(
            reason_multi,
            "Pre-existing failure reproduced on PR touching production sources: src/httprpc.cpp, src/httprpc.h, src/init.cpp",
        )

        sec_many, reason_many, _ = classify_repro_security_floor(
            "PRE_EXISTING",
            head_output="AssertionError: failed",
            changed_files=["src/a.cpp", "src/b.cpp", "src/c.cpp", "src/d.cpp", "src/e.cpp"],
        )
        self.assertTrue(sec_many)
        self.assertEqual(
            reason_many,
            "Pre-existing failure reproduced on PR touching production sources: src/a.cpp, src/b.cpp, src/c.cpp (+2 more)",
        )

        # Direct prod target_file takes precedence over multi-file changed_files
        sec_tgt, reason_tgt, _ = classify_repro_security_floor(
            "PRE_EXISTING",
            head_output="error: failed",
            changed_files=["src/httprpc.cpp", "src/init.cpp"],
            target_file="src/init.cpp",
        )
        self.assertTrue(sec_tgt)
        self.assertEqual(reason_tgt, "Pre-existing failure reproduced in production source src/init.cpp")

        # Multi-file high-risk crash: target-matched file takes precedence; unmatched lists all high-risk subsystems
        sec_hr_match, reason_hr_match, _ = classify_repro_security_floor(
            "REPRODUCED_REGRESSION",
            head_output="AddressSanitizer: heap-use-after-free on address 0x01",
            changed_files=["src/net.cpp", "src/validation.cpp"],
            target_file="src/test/validation_tests.cpp",
        )
        self.assertTrue(sec_hr_match)
        self.assertIn("high-risk subsystem src/validation.cpp:", reason_hr_match)

        sec_hr_multi, reason_hr_multi, _ = classify_repro_security_floor(
            "REPRODUCED_REGRESSION",
            head_output="AddressSanitizer: heap-use-after-free on address 0x01",
            changed_files=["src/net.cpp", "src/validation.cpp"],
            target_file=FUNCTIONAL_TMP_REL,
        )
        self.assertTrue(sec_hr_multi)
        self.assertIn("high-risk subsystems (src/net.cpp, src/validation.cpp):", reason_hr_multi)

        from bitcoin_audit_worker.repro_runner import strip_functional_test_boilerplate

        self.assertEqual(strip_functional_test_boilerplate(""), "")
        mixed_out = (
            "AssertionError: boom\n"
            "2026-12-24T07:42:45Z TestFramework (ERROR): If this failure happened unexpectedly or intermittently, please file a bug and provide a link or upload of the combined log.\n"
            "2026-12-24T07:42:45Z TestFramework (ERROR): https://example.org/custom-bug-url\n"
            "[node0/stderr]\n"
            "AddressSanitizer: heap-use-after-free\n"
        )
        cleaned = strip_functional_test_boilerplate(mixed_out)
        self.assertIn("AssertionError: boom", cleaned)
        self.assertIn("AddressSanitizer: heap-use-after-free", cleaned)
        self.assertNotIn("custom-bug-url", cleaned)
        only_footer = "2026-12-24T07:42:45Z TestFramework (WARNING): Not cleaning up dir /tmp/x\n"
        self.assertIn("Not cleaning up dir", strip_functional_test_boilerplate(only_footer))

        # 2. ASan/UBSan crash in high-risk files -> True
        for high_risk_file, crash_line in (
            ("src/cluster_linearize.h", "AddressSanitizer: heap-buffer-overflow on address 0x01"),
            ("src/txgraph.cpp", "runtime error: signed integer overflow: 2147483647 + 1"),
            ("src/net_processing.cpp", "UndefinedBehaviorSanitizer:DEADLYSIGNAL SIGSEGV"),
        ):
            with self.subTest(file=high_risk_file):
                sec_hr, reason_hr, sig_hr = classify_repro_security_floor(
                    "REPRODUCED_REGRESSION",
                    head_output=crash_line,
                    changed_files=[high_risk_file],
                )
                self.assertTrue(sec_hr)
                self.assertIn(high_risk_file, reason_hr)
                self.assertTrue(bool(sig_hr))

        # 3. Non-crash assertion in src/rpc/misc.cpp or test/functional/ -> False
        sec_rpc, reason_rpc, sig_rpc = classify_repro_security_floor(
            "REPRODUCED_REGRESSION",
            head_output="error: in \"rpc_tests/audit_repro_x\": check false has failed",
            changed_files=["src/rpc/misc.cpp"],
            target_file="src/test/rpc_tests.cpp",
        )
        self.assertFalse(sec_rpc)
        self.assertEqual(reason_rpc, "")
        self.assertEqual(sig_rpc, "")

        sec_func, reason_func, _ = classify_repro_security_floor(
            "REPRODUCED_REGRESSION",
            head_output="AssertionError: expected 1 got 2",
            changed_files=["test/functional/rpc_misc.py"],
            target_file=FUNCTIONAL_TMP_REL,
        )
        self.assertFalse(sec_func)
        self.assertEqual(reason_func, "")

        # Even if C++ Assertion failed appears, non-high-risk src/rpc/misc.cpp is False
        sec_rpc_assert, _, _ = classify_repro_security_floor(
            "REPRODUCED_REGRESSION",
            head_output="Assertion `val > 0' failed.",
            changed_files=["src/rpc/misc.cpp"],
        )
        self.assertFalse(sec_rpc_assert)

        # 4. Boost-caught hardware-signal fatal errors on high-risk file -> fail-closed True
        for boost_crash_line, expected_tok in (
            (
                'unknown location(0): fatal error: in "suite/case": Memory Access Violation at address: 0x0',
                "memory access violation",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": signal: integer divide by zero',
                "integer divide by zero",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": signal: illegal opcode',
                "illegal opcode",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": signal: illegal operand',
                "signal: illegal operand",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": integer divide by zero',
                "integer divide by zero",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": illegal opcode',
                "illegal opcode",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": illegal instruction',
                "illegal instruction",
            ),
            (
                'unknown location(0): fatal error: in "suite/case": stack overflow',
                "stack overflow",
            ),
            (
                'unknown location:0: fatal error: in "suite/case": signal: floating point divide by zero',
                "floating point divide by zero",
            ),
            (
                'fatal error: in "suite/case": signal: privileged opcode',
                "privileged opcode",
            ),
        ):
            with self.subTest(boost_crash=expected_tok):
                sec_b, reason_b, sig_b = classify_repro_security_floor(
                    "REPRODUCED_REGRESSION",
                    head_output=boost_crash_line,
                    changed_files=["src/validation.cpp"],
                )
                self.assertTrue(sec_b)
                self.assertIn("src/validation.cpp", reason_b)
                self.assertIn(expected_tok, sig_b.lower())

        # 5. Normal BOOST_CHECK / BOOST_REQUIRE / BOOST_FAIL / C++ exceptions / non-crash Boost signals stay False
        for non_crash_line in (
            'src/test/validation_tests.cpp(42): error: in "validation_tests/case": check a == b has failed',
            'src/test/validation_tests.cpp(43): fatal error: in "validation_tests/case": critical check a == b has failed',
            'src/test/validation_tests.cpp(44): fatal error: in "validation_tests/case": critical check signal_ok has failed',
            'src/test/validation_tests.cpp(45): fatal error: in "validation_tests/case": unexpected signal mismatch',
            'src/test/validation_tests.cpp(46): fatal error: in "validation_tests/case": signal: expected block connected notification',
            'src/test/validation_tests.cpp(47): error: in "validation_tests/case": check integer divide by zero guard failed',
            'src/test/validation_tests.cpp(48): fatal error: in "validation_tests/case": critical check integer divide by zero guard has failed',
            'src/test/script_tests.cpp(49): error: in "script_tests/case": expected illegal opcode error',
            'src/test/script_tests.cpp(50): fatal error: in "script_tests/case": illegal opcode',
            'unknown location(0): fatal error: in "validation_tests/case": std::runtime_error: invalid block',
            'unknown location(0): fatal error: in "validation_tests/case": std::runtime_error: integer divide by zero',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGPIPE (broken pipe)',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGALRM (timeout while executing function)',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGXCPU (CPU time limit exceeded)',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGXFSZ (file size limit exceeded)',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGCLD, si_code: 1',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGUSR1',
            'unknown location(0): fatal error: in "validation_tests/case": signal: SIGQUIT',
        ):
            with self.subTest(non_crash=non_crash_line):
                sec_nc, reason_nc, sig_nc = classify_repro_security_floor(
                    "REPRODUCED_REGRESSION",
                    head_output=non_crash_line,
                    changed_files=["src/validation.cpp"],
                )
                self.assertFalse(sec_nc)
                self.assertEqual(reason_nc, "")
                self.assertEqual(sig_nc, "")

    def test_extract_crash_signature_bitcoin_core_aborts_and_fallbacks(self) -> None:
        from bitcoin_audit_worker.repro_runner import _extract_crash_signature

        # 1. Full PR #162 libFuzzer Assert() transcript: captures real file:line check failed line,
        #    never libFuzzer's AddressSanitizer prose advisory, and keeps fail-closed high-risk hold.
        pr162_abort_line = (
            "/data/worktrees/dynamic/src/test/fuzz/txdownloadman.cpp:455 "
            "void txdownloadman_impl_fuzz_target(FuzzBufferType): "
            "`txdownload_impl.m_orphanage->HaveTx(tx->GetWitnessHash())` check failed."
        )
        pr162_transcript = (
            "INFO: Running with entropic power schedule (0xFF, 100).\n"
            f"{pr162_abort_line}\n"
            "==12345== ERROR: libFuzzer: deadly signal\n"
            "    #0 0x55555555 in __sanitizer_print_stack_trace\n"
            "NOTE: libFuzzer has rudimentary signal handlers.\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"
            "SUMMARY: libFuzzer: deadly signal\n"
        )
        self.assertEqual(_extract_crash_signature(pr162_transcript), pr162_abort_line)
        sec_162, reason_162, sig_162 = classify_repro_security_floor(
            "REPRODUCED_REGRESSION",
            head_output=pr162_transcript,
            changed_files=["src/node/txdownloadman_impl.cpp"],
            target_file="src/test/fuzz/txdownloadman.cpp",
        )
        self.assertTrue(sec_162)
        self.assertEqual(sig_162, pr162_abort_line)
        self.assertIn("txdownloadman.cpp:455", reason_162)
        self.assertNotIn("Combine libFuzzer", reason_162)

        # Interleaved trailing output after check failed. still extracts the abort line.
        interleaved_abort = (
            "/data/worktrees/dynamic/src/test/fuzz/txdownloadman.cpp:455 fn(): "
            "`have_tx` check failed.==12345== ERROR: libFuzzer: deadly signal"
        )
        self.assertEqual(_extract_crash_signature(interleaved_abort), interleaved_abort)

        # Bare / indented check failed line also matches.
        self.assertEqual(
            _extract_crash_signature("  `x != nullptr` check failed.\n"),
            "`x != nullptr` check failed.",
        )

        # 2. AssertUnreachable() beats generic libFuzzer header and Process terminated by signal SIGABRT
        #    even when generic fallback lines appear above it.
        unreachable_line = (
            "/data/worktrees/dynamic/src/net_processing.cpp:3465 void Foo(): unreachable."
        )
        unreachable_out = (
            "==12345== ERROR: libFuzzer: deadly signal\n"
            "Process terminated by signal SIGABRT (6, exit -6)\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"
            f"{unreachable_line}\n"
            "SUMMARY: libFuzzer: deadly signal\n"
        )
        self.assertEqual(_extract_crash_signature(unreachable_out), unreachable_line)

        # 3. 2-pass priority: specific crash line below generic libFuzzer header still wins.
        asan_below_libfuzzer = (
            "==123== ERROR: libFuzzer: deadly signal\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow src/txmempool.cpp:42\n"
        )
        self.assertEqual(
            _extract_crash_signature(asan_below_libfuzzer),
            "SUMMARY: AddressSanitizer: heap-buffer-overflow src/txmempool.cpp:42",
        )
        check_failed_below_libfuzzer = (
            "==123== ERROR: libFuzzer: deadly signal\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"
            f"{pr162_abort_line}\n"
        )
        self.assertEqual(_extract_crash_signature(check_failed_below_libfuzzer), pr162_abort_line)

        # 4. Pure libFuzzer crash without abort header (full + tail-truncated): falls back to libFuzzer
        #    header/summary, never the AddressSanitizer prose advisory.
        pure_libfuzzer = (
            "==123== ERROR: libFuzzer: deadly signal\n"
            "NOTE: libFuzzer has rudimentary signal handlers.\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"
            "SUMMARY: libFuzzer: deadly signal\n"
        )
        self.assertEqual(
            _extract_crash_signature(pure_libfuzzer),
            "==123== ERROR: libFuzzer: deadly signal",
        )
        truncated_libfuzzer = (
            "NOTE: libFuzzer has rudimentary signal handlers.\n"
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"
            "SUMMARY: libFuzzer: deadly signal\n"
        )
        self.assertEqual(
            _extract_crash_signature(truncated_libfuzzer),
            "SUMMARY: libFuzzer: deadly signal",
        )
        self.assertEqual(
            _extract_crash_signature("Process terminated by signal SIGABRT (6, exit -6)\n"),
            "Process terminated by signal SIGABRT (6, exit -6)",
        )
        # Fallback tiering: libFuzzer ERROR beats SUMMARY, Process terminated by signal, and bare SIG*;
        # SUMMARY beats Process terminated by signal and bare SIG*; Process terminated beats bare SIG*;
        # PID-stripped ERROR: libFuzzer: also matches.
        self.assertEqual(
            _extract_crash_signature(
                "Process terminated by signal SIGABRT (6, exit -6)\n"
                "==123== ERROR: libFuzzer: out-of-memory (used: 2049Mb; limit: 2048Mb)\n"
            ),
            "==123== ERROR: libFuzzer: out-of-memory (used: 2049Mb; limit: 2048Mb)",
        )
        self.assertEqual(
            _extract_crash_signature(
                "INFO: installed handler for SIGABRT\n"
                "==123== ERROR: libFuzzer: deadly signal\n"
                "SUMMARY: libFuzzer: deadly signal\n"
            ),
            "==123== ERROR: libFuzzer: deadly signal",
        )
        self.assertEqual(
            _extract_crash_signature(
                "INFO: installed handler for SIGSEGV\n"
                "SUMMARY: libFuzzer: deadly signal\n"
            ),
            "SUMMARY: libFuzzer: deadly signal",
        )
        self.assertEqual(
            _extract_crash_signature(
                "SUMMARY: libFuzzer: out-of-memory\n"
                "==123== ERROR: libFuzzer: out-of-memory (used: 2049Mb; limit: 2048Mb)\n"
            ),
            "==123== ERROR: libFuzzer: out-of-memory (used: 2049Mb; limit: 2048Mb)",
        )
        self.assertEqual(
            _extract_crash_signature(
                "INFO: installed handler for SIGABRT\n"
                "Process terminated by signal SIGABRT (6, exit -6)\n"
            ),
            "Process terminated by signal SIGABRT (6, exit -6)",
        )
        self.assertEqual(
            _extract_crash_signature("ERROR: libFuzzer: deadly signal\n"),
            "ERROR: libFuzzer: deadly signal",
        )

        # 5. Sanitizer colon and CHECK failed variants all match in Pass 1.
        for san_line in (
            "==1==AddressSanitizer CHECK failed: /src/asan_allocator.cpp:123 (\"(0)\")",
            "SUMMARY: AddressSanitizer: heap-use-after-free src/coins.cpp:10",
            "UndefinedBehaviorSanitizer:DEADLYSIGNAL",
            "==1==ERROR: LeakSanitizer: detected memory leaks",
            "==1==ERROR: HWAddressSanitizer: tag-mismatch on address 0x0",
            "==1==ThreadSanitizer CHECK failed: /src/tsan_rtl.cpp:99",
        ):
            with self.subTest(san_line=san_line):
                self.assertEqual(_extract_crash_signature(san_line), san_line)

        # 6. Non-crash negative cases return empty string (including timeout/whitespace edge cases).
        for non_crash in (
            "",
            "      Combine libFuzzer with AddressSanitizer or similar for better crash reports.",
            "==12345==LeakSanitizer has encountered a fatal error.",
            "==123== ERROR: libFuzzer: timeout after 1200 seconds",
            "==123== ERROR: libFuzzer:   timeout after 60 seconds",
            "==123== ERROR: libFuzzer: TIMEOUT after 60 seconds",
            "==123== ERROR: libFuzzer: ",
            "SUMMARY: libFuzzer: timeout",
            "SUMMARY: libFuzzer:   timeout",
            "SUMMARY: libFuzzer: TIMEOUT",
            "SUMMARY: libFuzzer: ",
            "2026-12-30T00:00:00Z TestFramework (ERROR): Assertion failed",
            'src/test/rpc_tests.cpp(12): error: in "suite/case": check false has failed',
            "the `foo` check failed earlier",
            "src/net_processing.cpp:42 fn(): `   ` check failed.",
            "src/net_processing.cpp:42     : unreachable.",
            "Compiling src/net_processing.cpp:3465\nwarning: something: unreachable.",
        ):
            with self.subTest(non_crash=non_crash):
                self.assertEqual(_extract_crash_signature(non_crash), "")

    def test_signal_crash_note_strict_fatal_signals_and_boost_disabled_strip(self) -> None:
        from bitcoin_audit_worker.proc_utils import strip_boost_disabled_lines
        from bitcoin_audit_worker.repro_runner import _POSIX_SIGNAL_NAMES, _signal_crash_note

        # All 7 fatal POSIX crash signals (direct negative rc and shell-encoded 128 + sig)
        for sig, name in _POSIX_SIGNAL_NAMES.items():
            note_neg = _signal_crash_note(-sig)
            self.assertEqual(note_neg, f"Process terminated by signal {name} ({sig}, exit {-sig})")
            note_shell = _signal_crash_note(128 + sig)
            self.assertEqual(
                note_shell,
                f"Process terminated by signal {name} ({sig}, exit {128 + sig})",
            )

        # Boost.Test exit codes (200/201), 255, boundary values, and non-crash signals must NOT classify as crash
        for non_crash_rc in (
            0,
            1,
            2,
            128,
            129,  # SIGHUP
            130,  # SIGINT
            137,  # SIGKILL
            141,  # SIGPIPE
            143,  # SIGTERM
            192,  # upper boundary (signal 64)
            193,
            200,  # Boost.Test exit_exception_failure
            201,  # Boost.Test exit_test_failure (was misclassified as signal 73)
            255,
            -1,
            -2,   # SIGINT
            -9,   # SIGKILL / OOM guard
            -13,  # SIGPIPE
            -15,  # SIGTERM
            -73,
        ):
            with self.subTest(rc=non_crash_rc):
                self.assertEqual(_signal_crash_note(non_crash_rc), "")

        # strip_boost_disabled_lines removes bare & compiler-prefixed disabled spam while preserving real lines
        self.assertEqual(strip_boost_disabled_lines(""), "")
        clean_sample = "Running 1 test case...\nAssertion failed\n"
        self.assertEqual(strip_boost_disabled_lines(clean_sample), clean_sample)

        should_strip = (
            'Test suite "addrman_tests" is skipped because disabled',
            '  Test case "addrman_tests/simple" is skipped because disabled.  ',
            'test/streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            'wallet/test/db_tests.cpp(61): Test suite "db_tests" is skipped because disabled',
            '  src/test/net_tests.cpp(15): Test case "net_tests/c1" is skipped because disabled.  ',
            './test/streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            '../src/test/streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            'streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            '/data/worktrees/dynamic/src/test/streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            '/Users/Jane Doe/bitcoin/src/test/streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            r'C:\work\bitcoin\src\test\streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            'C:/Program Files (x86)/bitcoin/src/test/db_tests.cpp(61): Test case "db_tests/c2" is skipped because disabled',
            r'\\buildsrv\share\bitcoin\src\test\streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled',
            'unknown location(0): Test suite "Master Test Suite" is skipped because disabled',
            'unknown location(0): Test case "foo_tests/bar" is skipped because disabled.',
        )
        for line in should_strip:
            with self.subTest(strip_line=line):
                self.assertEqual(strip_boost_disabled_lines(line + "\n"), "")
                self.assertEqual(strip_boost_disabled_lines(line + "\r\n"), "")
                self.assertEqual(strip_boost_disabled_lines(line), "")

        should_keep = (
            "Running 1 test case...",
            'Test case "other_tests/keep" is skipped because precondition failed',
            'test/streams_tests.cpp(20): Test case "other_tests/keep" is skipped because precondition failed',
            'src/test/foo_tests.cpp(12): error: in "foo_tests/c": check x == y failed',
            'src/test/foo_tests.cpp(13): fatal error: in "foo_tests/c": critical check failed',
            'test/streams_tests.cpp(20): error: in "s/c": Test suite "x" is skipped because disabled',
            'unknown location(0): fatal error: in "s/c": Test suite "x" is skipped because disabled',
            'error: test/streams_tests.cpp(20): Test suite "x" is skipped because disabled',
            'error in test/streams_tests.cpp(20): Test suite "x" is skipped because disabled',
            'fatal error in test/streams_tests.cpp(20): Test suite "x" is skipped because disabled',
            '[ERROR] test/streams_tests.cpp(20): Test suite "x" is skipped because disabled',
            'Assertion failed at test/streams_tests.cpp(20): Test suite "x" is skipped because disabled',
            'error(20): Test suite "x" is skipped because disabled',
            'fatal error: Test suite "x" is skipped because disabled',
            '(20): Test suite "missing_path" is skipped because disabled',
            r'C:\(20): Test suite "empty_drive_path" is skipped because disabled',
            'C:foo.cpp(20): Test suite "missing_drive_slash" is skipped because disabled',
            '/(20): Test suite "slash_only" is skipped because disabled',
            'test/streams_tests.cpp/(20): Test suite "trailing_slash" is skipped because disabled',
            'test/streams_tests.cpp (20): Test suite "space_before_paren" is skipped because disabled',
            'test/streams_tests.cpp(abc): Test suite "non_numeric_line" is skipped because disabled',
            'test/streams_tests.cpp(20): Test suite "extra" is skipped because disabled (note)',
        )
        for line in should_keep:
            with self.subTest(keep_line=line):
                self.assertEqual(strip_boost_disabled_lines(line + "\n"), line + "\n")

        mixed = (
            "Running 1 test case...\r\n"
            'test/streams_tests.cpp(20): Test suite "streams_tests" is skipped because disabled\r\n'
            'wallet/test/db_tests.cpp(61): Test suite "db_tests" is skipped because disabled\n'
            'unknown location(0): Test suite "unknown_suite" is skipped because disabled\n'
            'Test suite "addrman_tests" is skipped because disabled\r\n'
            '  Test case "addrman_tests/simple" is skipped because disabled.  \n'
            'Test case "other_tests/keep" is skipped because precondition failed\n'
            'src/test/foo_tests.cpp(12): error: check x == y failed\n'
            'unknown location(0): fatal error: in "foo_tests/bar": Test suite "x" is skipped because disabled\n'
            'Test suite "wallet_tests" is skipped because disabled'
        )
        stripped = strip_boost_disabled_lines(mixed)
        self.assertEqual(
            stripped,
            "Running 1 test case...\r\n"
            'Test case "other_tests/keep" is skipped because precondition failed\n'
            'src/test/foo_tests.cpp(12): error: check x == y failed\n'
            'unknown location(0): fatal error: in "foo_tests/bar": Test suite "x" is skipped because disabled\n',
        )

    def test_build_sanitizer_env_scrubs_secrets_and_preserves_sanitizer_and_ccache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir(parents=True, exist_ok=True)
            cfg = _make_config(root)
            secret_vars = {
                "WORKER_API_KEY": "super-secret-api-key",
                "WORKER_WEBHOOK_URL": "https://discord.com/api/webhooks/123/abc",
                "MY_SECRET": "top-secret",
                "GH_TOKEN": "ghp_1234567890",
                "DB_PASSWORD": "db-password-val",
                "SSH_PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----",
                "SAFE_BUILD_FLAG": "keep-me",
            }
            with mock.patch.dict(os.environ, secret_vars, clear=False):
                env = build_sanitizer_env(wt, cfg)

            for scrubbed in (
                "WORKER_API_KEY",
                "WORKER_WEBHOOK_URL",
                "MY_SECRET",
                "GH_TOKEN",
                "DB_PASSWORD",
                "SSH_PRIVATE_KEY",
            ):
                self.assertNotIn(scrubbed, env)

            self.assertEqual(env.get("SAFE_BUILD_FLAG"), "keep-me")
            self.assertIn("abort_on_error=1", env.get("ASAN_OPTIONS", ""))
            self.assertIn("halt_on_error=1", env.get("UBSAN_OPTIONS", ""))
            self.assertEqual(env.get("CCACHE_DIR"), str(cfg.ccache_dir))


class TestReproHTTPServer(unittest.TestCase):
    def test_verify_repro_http_auth_validation_503_health_and_polling(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)

            secret_token = "repro-http-secret-token-999"
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=secret_token,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                allow_local_repos=True,
                dynamic_enabled=True,
                repro_verify_enabled=True,
                worktree_dir=root / "worktree",
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            server = build_server(
                cfg,
                git_manager=gm,
                rag_engine=rag,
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
            auth_hdr = {"Authorization": f"Bearer {secret_token}"}
            valid_payload = {
                "repo_url": upstream.as_uri(),
                "base_sha": base_sha,
                "head_sha": head_sha,
                "pr_number": 42,
                "mode": "boost_unit",
                "target_file": "src/test/validation_tests.cpp",
                "test_case_name": "audit_repro_http",
                "test_code": "BOOST_CHECK(false);",
                "changed_files": ["src/validation.cpp"],
            }
            try:
                # 1. Health advertises repro_verify_enabled + verify_repro capability
                code, health = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                self.assertEqual(code, 200)
                self.assertTrue(health["repro_verify_enabled"])
                self.assertTrue(health["dynamic"]["repro_verify_enabled"])
                self.assertIn("verify_repro", health["capabilities"])

                # 2. Missing / wrong Bearer auth -> 401
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/verify-repro",
                    body=json.dumps(valid_payload).encode("utf-8"),
                )
                self.assertEqual(code, 401)
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/verify-repro",
                    headers={"Authorization": "Bearer wrong-token"},
                    body=json.dumps(valid_payload).encode("utf-8"),
                )
                self.assertEqual(code, 401)

                # 3. 400 on invalid path, blocked primitive, invalid pr_number, mismatched patch_text
                bad_requests = [
                    {**valid_payload, "target_file": "CMakeLists.txt"},
                    {**valid_payload, "target_file": "src/validation.cpp"},
                    {**valid_payload, "test_code": 'system("whoami");'},
                    {**valid_payload, "mode": "functional_py", "test_code": "import subprocess\n"},
                    {**valid_payload, "pr_number": 0},
                    {**valid_payload, "pr_number": -3},
                    {**valid_payload, "pr_number": True},
                    {**valid_payload, "pr_number": "42"},
                    {**valid_payload, "patch_text": "diff --git a/x b/x\n"},
                ]
                for bad_body in bad_requests:
                    code, err = _http_call(
                        port,
                        "POST",
                        "/v1/dynamic/verify-repro",
                        headers=auth_hdr,
                        body=json.dumps(bad_body).encode("utf-8"),
                    )
                    self.assertEqual(code, 400, msg=f"Expected 400 for {bad_body!r}, got {code}: {err}")

                # 4. 202 Accepted + polling GET /v1/dynamic/jobs/<id>
                with _sandbox_safe_file_transport(upstream, pr_sha):
                    with (
                        mock.patch(
                            "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                            side_effect=[
                                (True, False, False, "", 0.05),
                                (True, False, False, "", 0.05),
                            ],
                        ),
                        mock.patch(
                            "bitcoin_audit_worker.repro_runner._exec_subproc",
                            side_effect=[
                                (1, "check false failed", False, 0.05),
                                (0, "ok", False, 0.05),
                            ],
                        ),
                    ):
                        code, submitted = _http_call(
                            port,
                            "POST",
                            "/v1/dynamic/verify-repro",
                            headers=auth_hdr,
                            body=json.dumps(valid_payload).encode("utf-8"),
                        )
                        self.assertEqual(code, 202)
                        self.assertEqual(submitted["status"], "queued")
                        self.assertEqual(submitted["priority"], "high")
                        self.assertEqual(submitted["job_type"], "verify_repro")
                        job_id = submitted["job_id"]

                        job_data = {}
                        deadline = time.monotonic() + 10.0
                        while time.monotonic() < deadline:
                            p_code, job_data = _http_call(
                                port,
                                "GET",
                                f"/v1/dynamic/jobs/{job_id}",
                                headers=auth_hdr,
                            )
                            self.assertEqual(p_code, 200)
                            if job_data.get("status") in ("completed", "failed", "timed_out"):
                                break
                            time.sleep(0.05)

                        self.assertEqual(job_data.get("status"), "completed")
                        self.assertEqual(job_data.get("job_type"), "verify_repro")
                        self.assertEqual(job_data["repro_result"]["outcome"], "REPRODUCED_REGRESSION")
                        self.assertEqual(
                            server.dynamic_manager.status()["last_completed_job"]["suite_timings"]["verify_repro"]["status"],
                            "REPRODUCED_REGRESSION",
                        )
            finally:
                stop.set()
                thread.join(timeout=5.0)

    def test_503_when_repro_verify_disabled_and_parse_args(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)

            token = "disabled-repro-token"
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=token,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                dynamic_enabled=True,
                repro_verify_enabled=False,
                worktree_dir=root / "worktree",
                build_dir=root / "build",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
            )
            server = build_server(
                cfg,
                rag_engine=rag,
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
            auth_hdr = {"Authorization": f"Bearer {token}"}
            try:
                code, health = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                self.assertEqual(code, 200)
                self.assertFalse(health["repro_verify_enabled"])
                self.assertFalse(health["dynamic"]["repro_verify_enabled"])
                self.assertNotIn("verify_repro", health["capabilities"])

                code, err = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/verify-repro",
                    headers=auth_hdr,
                    body=json.dumps({"head_sha": "a" * 40}).encode("utf-8"),
                )
                self.assertEqual(code, 503)
                self.assertIn("disabled", err["error"].lower())

                with self.assertRaises(DynamicDisabledError):
                    server.dynamic_manager.submit_repro_job(
                        {
                            "repo_url": "https://github.com/bitcoin/bitcoin.git",
                            "base_sha": "a" * 40,
                            "head_sha": "b" * 40,
                            "mode": "functional_py",
                            "test_code": "print(1)",
                        }
                    )
            finally:
                stop.set()
                thread.join(timeout=5.0)

        with mock.patch.dict(os.environ, {"WORKER_REPRO_VERIFY_ENABLED": "false"}, clear=False):
            self.assertFalse(parse_args([]).repro_verify_enabled)
            self.assertTrue(parse_args(["--repro-verify-enabled"]).repro_verify_enabled)
        self.assertFalse(parse_args(["--no-repro-verify-enabled"]).repro_verify_enabled)

    def test_rejects_mixed_case_blocked_includes_and_boost_macro_spoofing(self) -> None:
        for bad_inc in (
            "#include <SYS/SOCKET.H>",
            "#include <NetDB.h>",
            "#include <CURL/CURL.H>",
        ):
            with self.subTest(test_code_include=bad_inc):
                with self.assertRaises(ValueError):
                    validate_repro_spec(
                        {
                            "mode": "boost_unit",
                            "target_file": "src/test/foo_tests.cpp",
                            "test_case_name": "audit_repro_case_inc",
                            "test_code": f"{bad_inc}\nBOOST_CHECK(true);",
                        }
                    )
            with self.subTest(includes_entry=bad_inc):
                with self.assertRaises(ValueError):
                    validate_repro_spec(
                        {
                            "mode": "boost_unit",
                            "target_file": "src/test/foo_tests.cpp",
                            "test_case_name": "audit_repro_case_inc2",
                            "includes": [bad_inc],
                            "test_code": "BOOST_CHECK(true);",
                        }
                    )

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "foo_tests.cpp"
            skeleton = (
                "#include <boost/test/unit_test.hpp>\n"
                "BOOST_AUTO_TEST_SUITE(foo_tests)\n"
                "BOOST_AUTO_TEST_CASE(existing) { BOOST_CHECK(true); }\n"
                "BOOST_AUTO_TEST_SUITE_END()\n"
            )

            # 1. Comment-spoofed BOOST_AUTO_TEST_CASE must not bypass wrapping or leave raw code at suite scope
            target.write_text(skeleton, encoding="utf-8")
            spoof = "// BOOST_AUTO_TEST_CASE(audit_repro_spoof)\nBOOST_CHECK(false);"
            _inject_boost_test_case(
                target, test_case_name="audit_repro_spoof", test_code=spoof
            )
            injected = target.read_text(encoding="utf-8")
            self.assertRegex(
                injected,
                r"(?m)^\s*BOOST_AUTO_TEST_CASE\(audit_repro_spoof\)",
            )

            # 2. Multiple BOOST_AUTO_TEST_CASE definitions or BOOST_AUTO_TEST_SUITE_END() inside test_code must be rejected
            for bad_code in (
                "BOOST_AUTO_TEST_CASE(audit_repro_multi) { BOOST_CHECK(false); }\n"
                "BOOST_AUTO_TEST_CASE(extra_evil_case) { BOOST_CHECK(false); }\n",
                "BOOST_CHECK(false);\n}\nBOOST_AUTO_TEST_SUITE_END()\nBOOST_AUTO_TEST_SUITE(evil)\n",
            ):
                with self.subTest(bad_code=bad_code):
                    target.write_text(skeleton, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        _inject_boost_test_case(
                            target, test_case_name="audit_repro_multi", test_code=bad_code
                        )

    def test_raw_cpp_string_literals_and_python_semicolon_or_from_imports(self) -> None:
        # 1. Valid C++ raw string containing inner '"' and suite macro text must be accepted
        valid_raw = validate_repro_spec(
            {
                "mode": "boost_unit",
                "target_file": "src/test/foo_tests.cpp",
                "test_case_name": "audit_repro_raw_valid",
                "test_code": 'std::string s = R"(foo " BOOST_AUTO_TEST_SUITE_END() )";\nBOOST_CHECK(true);',
            }
        )
        self.assertEqual(valid_raw["test_case_name"], "audit_repro_raw_valid")

        # 2. Odd '"' inside C++ raw string must not desynchronize literal scanning to hide suite/case macros
        with self.assertRaises(ValueError):
            validate_repro_spec(
                {
                    "mode": "boost_unit",
                    "target_file": "src/test/foo_tests.cpp",
                    "test_case_name": "audit_repro_raw_bypass",
                    "test_code": (
                        'const char* a = R"( " )";\n'
                        "BOOST_AUTO_TEST_SUITE_END()\n"
                        "BOOST_AUTO_TEST_CASE(evil_case) { }\n"
                        'const char* b = " ";\n'
                    ),
                }
            )

        # 3. Semicolon / line-continuation socket imports and 'from os import system' must be blocked
        for bad_py in (
            "x = 1; import socket\n",
            "x = 1; from socket import getaddrinfo\n",
            "import \\\nsocket\n",
            "from os import system\nsystem('id')\n",
        ):
            with self.subTest(py=bad_py):
                with self.assertRaises(ValueError):
                    validate_repro_spec({"mode": "functional_py", "test_code": bad_py})


class TestFuzzInputReproMode(unittest.TestCase):
    def test_validate_fuzz_input_builder_ast_rules(self) -> None:
        # Valid builder with struct.pack and FuzzedDataProviderBuilder calls
        valid_code = (
            "from struct import pack\n"
            "import struct\n"
            "def build_input(fdp):\n"
            "    fdp.add_bool(True)\n"
            "    fdp.add_integral(42, 0, 100)\n"
            "    fdp.add_bytes(pack('<I', 7))\n"
            "    fdp.add_bytes(struct.pack('>H', 9))\n"
            "    return fdp.finish()\n"
        )
        self.assertIsNone(validate_fuzz_input_builder_ast(valid_code))

        bad_snippets = [
            "",
            "def other_fn(fdp):\n    return b'a'\n",
            "def build_input():\n    return b'a'\n",
            "def build_input(fdp, extra):\n    return b'a'\n",
            "def build_input(*args):\n    return b'a'\n",
            "async def build_input(fdp):\n    return b'a'\n",
            "class Evil:\n    pass\ndef build_input(fdp):\n    return b'a'\n",
            "def build_input(fdp):\n    global x\n    return b'a'\n",
            "import os\ndef build_input(fdp):\n    return b'a'\n",
            "import sys\ndef build_input(fdp):\n    return b'a'\n",
            "import subprocess\ndef build_input(fdp):\n    return b'a'\n",
            "from struct import unpack\ndef build_input(fdp):\n    return b'a'\n",
            "def build_input(fdp):\n    return eval('b\"a\"')\n",
            "def build_input(fdp):\n    return open('/etc/passwd', 'rb').read()\n",
            "def build_input(fdp):\n    return getattr(fdp, '_front')\n",
            "def build_input(fdp):\n    return ().__class__\n",
            "def build_input(fdp):\n    return fdp._front\n",
            "def build_input(fdp):\n    return __builtins__\n",
            "def build_input(fdp):\n    return b'a'\n" + ("# x\n" * (MAX_FUZZ_BUILDER_BYTES // 4 + 50)),
        ]
        for snippet in bad_snippets:
            with self.subTest(snippet=snippet[:60]):
                with self.assertRaises(ValueError):
                    validate_fuzz_input_builder_ast(snippet)

    def test_fuzzed_data_provider_builder_reverse_packing_matches_cpp(self) -> None:
        # 1. Single integral: ConsumeIntegralInRange<uint16_t>(0, 0x1234) reads MSB from end
        #    Value 0x0509 -> little-endian bytes b"\x09\x05" -> C++ reads data[1]=0x05, data[0]=0x09 => 0x0509.
        fdp1 = FuzzedDataProviderBuilder()
        fdp1.add_integral(0x0509, 0, 0x1234)
        self.assertEqual(fdp1.finish(), b"\x09\x05")

        # 2. lo == hi consumes 0 bytes
        fdp2 = FuzzedDataProviderBuilder()
        fdp2.add_integral(7, 7, 7)
        self.assertEqual(fdp2.finish(), b"")

        # 3. Multiple integrals/bools + front bytes + remaining bytes:
        #    Consume order: bool(True), integral(0x0509, 0, 0x1234), bytes_with_length(b"ABCD", 100), remaining(b"REST")
        #    Back chunks in consume order: [b"\x01", b"\x09\x05", b"\x04"] -> reversed: b"\x04\x09\x05\x01"
        fdp3 = FuzzedDataProviderBuilder()
        fdp3.add_bool(True)
        fdp3.add_integral(0x0509, 0, 0x1234)
        fdp3.add_bytes_with_length(b"ABCD", 100)
        fdp3.add_remaining_bytes(b"REST")
        self.assertEqual(fdp3.finish(), b"ABCDREST\x04\x09\x05\x01")

        # 4. Out-of-range check
        with self.assertRaises(ValueError):
            fdp3.add_integral(101, 0, 100)

    def test_materialize_fuzz_input_bytes_b64_and_sandboxed_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            raw = b"\x00\x01\x02hello"
            b64 = base64.b64encode(raw).decode("ascii")
            self.assertEqual(materialize_fuzz_input_bytes(input_b64=b64, tmp_dir=tmp_dir), raw)

            with self.assertRaises(ValueError):
                materialize_fuzz_input_bytes(input_b64="!!!bad!!!", tmp_dir=tmp_dir)
            with self.assertRaises(ValueError):
                materialize_fuzz_input_bytes(
                    input_b64=base64.b64encode(b"x" * (MAX_FUZZ_INPUT_BYTES + 1)).decode("ascii"),
                    tmp_dir=tmp_dir,
                )

            # Valid builder executed in isolated python -I -S subprocess (returns None -> fdp.finish())
            builder_implicit = (
                "from struct import pack\n"
                "def build_input(fdp):\n"
                "    fdp.add_bytes(pack('<I', 0xdeadbeef))\n"
                "    fdp.add_bool(True)\n"
            )
            out_implicit = materialize_fuzz_input_bytes(
                input_builder=builder_implicit,
                tmp_dir=tmp_dir,
            )
            self.assertEqual(out_implicit, b"\xef\xbe\xad\xde\x01")

            # Builder returning bytes exceeding 65,536 bytes fails closed
            with self.assertRaises(ValueError):
                materialize_fuzz_input_bytes(
                    input_builder="def build_input(fdp):\n    return b'A' * 65537\n",
                    tmp_dir=tmp_dir,
                )

            # Builder infinite loop is terminated by FUZZ_BUILDER_TIMEOUT_S
            with mock.patch("bitcoin_audit_worker.repro_runner.FUZZ_BUILDER_TIMEOUT_S", 0.25):
                with self.assertRaisesRegex(ValueError, "timed out"):
                    materialize_fuzz_input_bytes(
                        input_builder="def build_input(fdp):\n    while True:\n        pass\n",
                        tmp_dir=tmp_dir,
                    )

    def test_validate_repro_spec_fuzz_input_mode(self) -> None:
        b64_ok = base64.b64encode(b"abc").decode("ascii")
        spec_b64 = validate_repro_spec(
            {
                "mode": "fuzz_input",
                "fuzz_target": "tx_pool",
                "input_b64": b64_ok,
            }
        )
        self.assertEqual(
            spec_b64,
            {
                "mode": "fuzz_input",
                "target_file": "",
                "test_case_name": "tx_pool",
                "includes": [],
                "test_code": "",
                "timeout_s": 180.0,
                "fuzz_target": "tx_pool",
                "input_b64": b64_ok,
                "input_builder": "",
                "differential": False,
                "harvest_fuzz_seed": False,
            },
        )
        # differential=True rejected on fuzz_input
        with self.assertRaises(ValueError):
            validate_repro_spec(
                {
                    "mode": "fuzz_input",
                    "fuzz_target": "tx_pool",
                    "input_b64": b64_ok,
                    "differential": True,
                }
            )

        # test_code fallback alias for input_builder
        builder_code = "def build_input(fdp):\n    return b'z'\n"
        spec_alias = validate_repro_spec(
            {
                "mode": "fuzz_input",
                "fuzz_target": "process_message",
                "test_code": builder_code,
            }
        )
        self.assertEqual(spec_alias["input_builder"], builder_code)
        self.assertEqual(spec_alias["input_b64"], "")

        # Reject invalid target, missing payload, both payloads, bad base64
        for bad in (
            {"mode": "fuzz_input", "fuzz_target": "../bad", "input_b64": b64_ok},
            {"mode": "fuzz_input", "fuzz_target": "tx_pool"},
            {
                "mode": "fuzz_input",
                "fuzz_target": "tx_pool",
                "input_b64": b64_ok,
                "input_builder": builder_code,
            },
            {"mode": "fuzz_input", "fuzz_target": "tx_pool", "input_b64": "not-b64!"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_repro_spec(bad)

    def test_run_repro_verification_fuzz_input_calibration_and_http_warmup_invalidation(self) -> None:
        b64_ok = base64.b64encode(b"\x01\x02\x03").decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(
                root,
                fuzz_build_dir=root / "build-fuzz",
                fuzz_rss_limit_mb=2048,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            # 1. NOT_REPRODUCED (warmed head binary via .repro_head_sha skips rebuild)
            (cfg.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            fuzz_bin = cfg.fuzz_build_dir / "bin" / ("fuzz.exe" if os.name == "nt" else "fuzz")
            fuzz_bin.write_text("", encoding="utf-8")
            (cfg.fuzz_build_dir / ".repro_head_sha").write_text(head_sha + "\n", encoding="utf-8")

            seen_cmds: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_not_repro(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True):
                seen_cmds.append((list(cmd), dict(env) if env else None))
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "tx_pool\nprocess_message\n", False, 0.02
                return 0, "Executed repro_input.bin in 5 ms\n", False, 0.05

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch("bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built") as mock_fbuild,
                mock.patch("bitcoin_audit_worker.repro_runner._exec_subproc", side_effect=fake_not_repro),
            ):
                res_nr = run_repro_verification(
                    job_id="fz_nr",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="tx_pool",
                    input_b64=b64_ok,
                    changed_files=("src/validation.cpp",),
                    config=cfg,
                    git_manager=gm,
                )
            mock_fbuild.assert_not_called()
            self.assertEqual(res_nr["repro_result"]["outcome"], "NOT_REPRODUCED")
            self.assertEqual(res_nr["repro_result"]["fuzz_target"], "tx_pool")
            self.assertFalse(res_nr["rebuilt_fuzz_at_base"])
            self.assertIn("-rss_limit_mb=2048", seen_cmds[-1][0])
            self.assertIn("-runs=1", seen_cmds[-1][0])
            self.assertEqual((seen_cmds[-1][1] or {}).get("FUZZ"), "tx_pool")

            # 2. REPRODUCED_REGRESSION: head crashes (ASan on high-risk src/validation.cpp), base passes
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ) as mock_fbuild2,
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "tx_pool\n", False, 0.01),
                        (77, "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n", False, 0.1),
                        (0, "tx_pool\n", False, 0.01),
                        (0, "Executed repro_input.bin in 2 ms\n", False, 0.05),
                    ],
                ),
            ):
                res_reg = run_repro_verification(
                    job_id="fz_reg",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="tx_pool",
                    input_builder="def build_input(fdp):\n    fdp.add_bool(True)\n",
                    changed_files=("src/validation.cpp",),
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(mock_fbuild2.call_count, 1)  # head reused stamp, base rebuilt
            self.assertTrue(res_reg["rebuilt_fuzz_at_base"])
            self.assertFalse((cfg.fuzz_build_dir / ".repro_head_sha").exists())
            rr_reg = res_reg["repro_result"]
            self.assertEqual(rr_reg["outcome"], "REPRODUCED_REGRESSION")
            self.assertTrue(rr_reg["deterministic_security_sensitive"])
            self.assertEqual(rr_reg["repro_command"], "FUZZ=tx_pool build_fuzz/bin/fuzz -runs=1 repro_input.bin")

            # 3. REPRODUCED_NEW_API: target absent in base binary
            (cfg.fuzz_build_dir / ".repro_head_sha").write_text(head_sha + "\n", encoding="utf-8")
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "new_fuzz_target\n", False, 0.01),
                        (1, "Assertion `x` failed", False, 0.1),
                        (0, "tx_pool\n", False, 0.01),  # new_fuzz_target absent at base
                    ],
                ),
            ):
                res_new = run_repro_verification(
                    job_id="fz_new",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="new_fuzz_target",
                    input_b64=b64_ok,
                    changed_files=("src/validation.cpp",),
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_new["repro_result"]["outcome"], "REPRODUCED_NEW_API")

            # 4. PRE_EXISTING: both head and base crash
            (cfg.fuzz_build_dir / ".repro_head_sha").write_text(head_sha + "\n", encoding="utf-8")
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "tx_pool\n", False, 0.01),
                        (77, "SEGV on unknown address", False, 0.1),
                        (0, "tx_pool\n", False, 0.01),
                        (77, "SEGV on unknown address", False, 0.1),
                    ],
                ),
            ):
                res_pre = run_repro_verification(
                    job_id="fz_pre",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="tx_pool",
                    input_b64=b64_ok,
                    changed_files=("src/validation.cpp",),
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_pre["repro_result"]["outcome"], "PRE_EXISTING")
            self.assertTrue(res_pre["repro_result"]["deterministic_security_sensitive"])

            # 5. COMPILE_ERROR when fuzz_target missing at head
            (cfg.fuzz_build_dir / ".repro_head_sha").write_text(head_sha + "\n", encoding="utf-8")
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    return_value=(0, "other_target\n", False, 0.01),
                ),
            ):
                res_ce = run_repro_verification(
                    job_id="fz_ce",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="missing_target",
                    input_b64=b64_ok,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_ce["repro_result"]["outcome"], "COMPILE_ERROR")
            self.assertFalse(res_ce["repro_result"]["head_result"]["compile_ok"])

            # 6. DynamicJobManager._worker_loop forwards fuzz_target/input_b64/input_builder
            #    and clears _fuzz_warmed_sha when rebuilt_fuzz_at_base=True
            dm = DynamicJobManager(cfg, gm)
            try:
                dm._fuzz_warmed_sha = head_sha
                with mock.patch(
                    "bitcoin_audit_worker.repro_runner.run_repro_verification",
                    return_value={
                        "job_id": "mocked",
                        "job_type": "verify_repro",
                        "priority": "high",
                        "status": "completed",
                        "all_passed": False,
                        "failure_summary": "",
                        "repo_url": upstream.as_uri(),
                        "base_sha": base_sha,
                        "head_sha": head_sha,
                        "suites_requested": [],
                        "patch_applied": False,
                        "rebuilt_fuzz_at_base": True,
                        "elapsed_s": 0.1,
                        "error": "",
                        "repro_result": {
                            "mode": "fuzz_input",
                            "fuzz_target": "tx_pool",
                            "outcome": "REPRODUCED_REGRESSION",
                            "elapsed_s": 0.1,
                        },
                    },
                ) as spy_repro:
                    queued = dm.submit_repro_job(
                        {
                            "repo_url": upstream.as_uri(),
                            "base_sha": base_sha,
                            "head_sha": head_sha,
                            "mode": "fuzz_input",
                            "fuzz_target": "tx_pool",
                            "input_b64": b64_ok,
                            "input_builder": "",
                        }
                    )
                    wait_dl = time.monotonic() + 5.0
                    done_job = None
                    while time.monotonic() < wait_dl:
                        done_job = dm.get_job(queued["job_id"])
                        if done_job and done_job.get("status") == "completed":
                            break
                        time.sleep(0.02)
                self.assertIsNotNone(done_job)
                self.assertEqual(done_job["status"], "completed")
                self.assertEqual(spy_repro.call_args.kwargs["fuzz_target"], "tx_pool")
                self.assertEqual(spy_repro.call_args.kwargs["input_b64"], b64_ok)
                self.assertEqual(spy_repro.call_args.kwargs["input_builder"], "")
                self.assertEqual(dm.status()["fuzz_warmed_sha"], "")
            finally:
                dm.shutdown()

    def test_http_verify_repro_forwards_fuzz_input_payload(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            token = "fuzz-repro-http-tok"
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=token,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                allow_local_repos=True,
                dynamic_enabled=True,
                repro_verify_enabled=True,
                worktree_dir=root / "worktree",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            server = build_server(
                cfg,
                git_manager=gm,
                rag_engine=rag,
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
            auth_hdr = {"Authorization": f"Bearer {token}"}
            builder = "def build_input(fdp):\n    return b'\\xaa\\xbb'\n"
            try:
                # 400 on unsafe input_builder via HTTP
                code_bad, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/verify-repro",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "repo_url": upstream.as_uri(),
                            "base_sha": base_sha,
                            "head_sha": head_sha,
                            "mode": "fuzz_input",
                            "fuzz_target": "tx_pool",
                            "input_builder": "import os\ndef build_input(fdp):\n    return b'x'\n",
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code_bad, 400)

                # 202 + completion forwarding fuzz_target and input_builder
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built",
                        return_value=(True, False, False, "", 0.05),
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=[
                            (0, "tx_pool\n", False, 0.01),
                            (0, "Executed in 1 ms\n", False, 0.02),
                        ],
                    ),
                ):
                    code_ok, sub = _http_call(
                        port,
                        "POST",
                        "/v1/dynamic/verify-repro",
                        headers=auth_hdr,
                        body=json.dumps(
                            {
                                "repo_url": upstream.as_uri(),
                                "base_sha": base_sha,
                                "head_sha": head_sha,
                                "mode": "fuzz_input",
                                "fuzz_target": "tx_pool",
                                "input_builder": builder,
                            }
                        ).encode("utf-8"),
                    )
                    self.assertEqual(code_ok, 202)
                    job_id = sub["job_id"]
                    job_data = {}
                    dl = time.monotonic() + 10.0
                    while time.monotonic() < dl:
                        _, job_data = _http_call(
                            port,
                            "GET",
                            f"/v1/dynamic/jobs/{job_id}",
                            headers=auth_hdr,
                        )
                        if job_data.get("status") in ("completed", "failed", "timed_out"):
                            break
                        time.sleep(0.05)
                    self.assertEqual(job_data.get("status"), "completed")
                    self.assertEqual(job_data["repro_result"]["mode"], "fuzz_input")
                    self.assertEqual(job_data["repro_result"]["fuzz_target"], "tx_pool")
                    self.assertEqual(job_data["repro_result"]["outcome"], "NOT_REPRODUCED")
            finally:
                stop.set()
                thread.join(timeout=5.0)

    def test_has_symlink_component_and_match_raw_string_end_boundaries(self) -> None:
        from bitcoin_audit_worker.repro_runner import (
            _has_symlink_component,
            _match_raw_string_end,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            nested = root / "src" / "test" / "unit_tests.cpp"
            nested.parent.mkdir(parents=True, exist_ok=True)
            nested.write_text("// ok\n", encoding="utf-8")

            # Clean path below root -> False (kills cur==root and return False mutations)
            self.assertFalse(_has_symlink_component(nested, root))
            # Path outside root reaches filesystem root (parent == cur) -> False
            other_root = root / "unrelated_subtree"
            other_root.mkdir()
            self.assertFalse(_has_symlink_component(nested, other_root))

            # Symlink intermediate directory or file -> True (deterministic via mock + real link if permitted)
            real_link_checked = False
            link_path = root / "src" / "sym_link.cpp"
            try:
                os.symlink(str(nested), str(link_path))
                real_link_checked = True
            except OSError:
                pass
            if real_link_checked:
                self.assertTrue(_has_symlink_component(link_path, root))

            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(p: Path) -> bool:
                if p == nested.parent:
                    return True
                return orig_is_symlink(p)

            with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=_fake_is_symlink):
                self.assertTrue(_has_symlink_component(nested, root))

        # _match_raw_string_end rejects identifier-prefixed R"(...)" (alnum or '_')
        self.assertIsNone(_match_raw_string_end('fooR"(hi)"', 3))
        self.assertIsNone(_match_raw_string_end('_R"(hi)"', 1))
        self.assertEqual(_match_raw_string_end(' R"(hi)"', 1), 8)

    def test_repro_passes_fsize_cap_and_cleaned_short_tmpdir_to_head_and_base_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            seen: list[tuple[list[str], dict[str, str], int | None]] = []

            def fake_subproc(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                cmd_list = list(cmd)
                env_dict = dict(env or {})
                seen.append((cmd_list, env_dict, max_file_size_mb))
                if cmd_list[0] == "cmake":
                    return 0, "", False, 0.05
                # Head fails (1), base passes (0) -> VERIFIED_NEW_BUG
                test_calls = [c for c in seen if c[0][0] != "cmake"]
                if len(test_calls) == 1:
                    return 1, "Assertion failed on head", False, 0.05
                return 0, "ok on base", False, 0.05

            with _sandbox_safe_file_transport(upstream, pr_sha):
                with mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc):
                    res = run_repro_verification(
                        job_id="repro_abcdef1234567890",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        mode="boost_unit",
                        target_file="src/test/validation_tests.cpp",
                        test_case_name="audit_repro_fsize",
                        test_code="BOOST_CHECK(false);",
                        changed_files=["src/validation.cpp"],
                        config=cfg,
                        git_manager=gm,
                    )

            self.assertEqual(res["repro_result"]["outcome"], "REPRODUCED_REGRESSION")
            cmake_calls = [c for c in seen if c[0][0] == "cmake"]
            test_calls = [c for c in seen if c[0][0] != "cmake"]
            self.assertTrue(cmake_calls)
            for _cmd, _env, fsize in cmake_calls:
                self.assertIsNone(fsize)
            self.assertEqual(len(test_calls), 2)
            for _cmd, env_dict, fsize in test_calls:
                self.assertEqual(fsize, 512)
                tdir = Path(env_dict["TMPDIR"])
                self.assertEqual(tdir.parent, cfg.tmp_dir)
                self.assertEqual(tdir.name, "repro_abcdef_r")
                self.assertFalse(tdir.exists())


class TestDifferentialAndSeedHarvesting(unittest.TestCase):
    def test_differential_boost_equivalent_divergence_and_security_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            # 1. Identical DIFF_OUT on Head & Base -> DIFFERENTIAL_EQUIVALENT
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "DIFF_OUT:val=42\n*** No errors detected\n", False, 0.1),
                        (0, "DIFF_OUT:val=42\n*** No errors detected\n", False, 0.1),
                    ],
                ),
            ):
                res_eq = run_repro_verification(
                    job_id="repro_diff_eq_01",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="boost_unit",
                    target_file="src/test/validation_tests.cpp",
                    test_case_name="audit_repro_diff_eq",
                    test_code='std::cout << "DIFF_OUT:val=42\\n";',
                    changed_files=["src/util/strencodings.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_eq["status"], "completed")
            self.assertTrue(res_eq["all_passed"])
            rr_eq = res_eq["repro_result"]
            self.assertEqual(rr_eq["outcome"], "DIFFERENTIAL_EQUIVALENT")
            self.assertTrue(rr_eq["differential"])
            self.assertFalse(rr_eq["deterministic_security_sensitive"])

            # 2. Differing DIFF_OUT on src/util/ -> DIFFERENTIAL_DIVERGENCE, security floor False
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "DIFF_OUT:val=99\n*** No errors detected\n", False, 0.1),
                        (0, "DIFF_OUT:val=42\n*** No errors detected\n", False, 0.1),
                    ],
                ),
            ):
                res_div_util = run_repro_verification(
                    job_id="repro_diff_div_util",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="boost_unit",
                    target_file="src/test/validation_tests.cpp",
                    test_case_name="audit_repro_diff_div",
                    test_code='std::cout << "DIFF_OUT:val=99\\n";',
                    changed_files=["src/util/strencodings.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_div_util["status"], "completed")
            self.assertFalse(res_div_util["all_passed"])
            rr_util = res_div_util["repro_result"]
            self.assertEqual(rr_util["outcome"], "DIFFERENTIAL_DIVERGENCE")
            self.assertFalse(rr_util["deterministic_security_sensitive"])
            self.assertIn("DIFF_OUT mismatch", rr_util["head_result"]["output_tail"])

            # 3. Differing DIFF_OUT on consensus/script/crypto/secp256k1 -> security floor True
            for crit_path in (
                "src/consensus/tx_check.cpp",
                "src/script/interpreter.cpp",
                "src/crypto/sha256.cpp",
                "src/secp256k1/src/secp256k1.c",
            ):
                sec_flag, sec_reason, _crash_sig = classify_repro_security_floor(
                    outcome="DIFFERENTIAL_DIVERGENCE",
                    head_output="DIFF_OUT:ok=1\n",
                    base_output="DIFF_OUT:ok=0\n",
                    changed_files=[crit_path],
                    target_file="src/test/script_tests.cpp",
                )
                self.assertTrue(sec_flag, msg=f"Expected security floor True for {crit_path}")
                self.assertIn("consensus/script/crypto", sec_reason.lower())

            # 4. Head passes + Base crashes (SIGABRT/ASan) -> DIFFERENTIAL_DIVERGENCE + security floor True
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "DIFF_OUT:val=1\n*** No errors detected\n", False, 0.1),
                        (-6, "AddressSanitizer: heap-buffer-overflow\n", False, 0.1),
                    ],
                ),
            ):
                res_base_crash = run_repro_verification(
                    job_id="repro_diff_base_crash",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="boost_unit",
                    target_file="src/test/validation_tests.cpp",
                    test_case_name="audit_repro_base_crash",
                    test_code='std::cout << "DIFF_OUT:val=1\\n";',
                    changed_files=["src/util/strencodings.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            rr_bc = res_base_crash["repro_result"]
            self.assertEqual(rr_bc["outcome"], "DIFFERENTIAL_DIVERGENCE")
            self.assertTrue(rr_bc["deterministic_security_sensitive"])
            self.assertIn("crashed base", rr_bc["deterministic_security_reason"].lower())

            # 5. Head passes with 0 DIFF_OUT lines -> INCONCLUSIVE without building Base
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[(True, False, False, "", 0.1)],
                ) as mock_b5,
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[(0, "*** No errors detected\n", False, 0.1)],
                ),
            ):
                res_no_diff = run_repro_verification(
                    job_id="repro_diff_missing_lines",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="boost_unit",
                    target_file="src/test/validation_tests.cpp",
                    test_case_name="audit_repro_no_diff_out",
                    test_code="BOOST_CHECK(true);",
                    changed_files=["src/util/strencodings.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(mock_b5.call_count, 1)
            rr_nd = res_no_diff["repro_result"]
            self.assertEqual(rr_nd["outcome"], "INCONCLUSIVE")
            self.assertIn("DIFF_OUT:", rr_nd["head_result"]["error_tail"])

            # 6. Head passes + Base compile error (PR-added API) -> INCONCLUSIVE (NOT REPRODUCED_NEW_API)
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[
                        (True, False, False, "", 0.1),
                        (False, False, False, "error: 'NewHelper' was not declared", 0.1),
                    ],
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[(0, "DIFF_OUT:val=1\n", False, 0.1)],
                ),
            ):
                res_base_ce = run_repro_verification(
                    job_id="repro_diff_base_ce",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="boost_unit",
                    target_file="src/test/validation_tests.cpp",
                    test_case_name="audit_repro_base_ce",
                    test_code='std::cout << "DIFF_OUT:val=1\\n";',
                    changed_files=["src/util/strencodings.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_base_ce["repro_result"]["outcome"], "INCONCLUSIVE")

            # 7. functional_py differential: Head passes + Base Method not found -> INCONCLUSIVE
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "DIFF_OUT:rpc=ok\n", False, 0.1),
                        (1, "JSONRPCException: Method not found (-32601)\n", False, 0.1),
                    ],
                ),
            ):
                res_py_new = run_repro_verification(
                    job_id="repro_diff_py_newapi",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="functional_py",
                    target_file="",
                    test_case_name="",
                    test_code="print('DIFF_OUT:rpc=ok')\n",
                    changed_files=["src/rpc/misc.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_py_new["repro_result"]["outcome"], "INCONCLUSIVE")

    def test_clean_fuzz_input_seed_harvest_and_fail_open(self) -> None:
        b64_ok = base64.b64encode(b"\x11\x22\x33\x44").decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            fuzz_disc = root / "fuzz_discovered"
            cfg = _make_config(
                root,
                fuzz_build_dir=root / "build-fuzz",
                fuzz_discovered_dir=fuzz_disc,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            fuzz_bin = cfg.fuzz_build_dir / "bin" / ("fuzz.exe" if os.name == "nt" else "fuzz")
            fuzz_bin.parent.mkdir(parents=True, exist_ok=True)
            fuzz_bin.write_text("", encoding="utf-8")

            # 1. Clean fuzz_input with harvest_fuzz_seed=True merges new seed into fuzz_discovered/<target>
            merge_cmds: list[list[str]] = []

            def fake_merge_exec(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                cmd_list = list(cmd)
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "strprintf\n", False, 0.01
                if "-merge=1" in cmd_list:
                    merge_cmds.append(cmd_list)
                    # Simulate libFuzzer writing 1 new seed into destination corpus dir
                    dest_dir = Path(cmd_list[-2])
                    (dest_dir / "deadbeef01").write_bytes(b"\x11\x22\x33\x44")
                    return 0, "MERGE-OUTER: 1 new files with 4 new features added\n", False, 0.1
                return 0, "Executed repro_input.bin in 1 ms\n", False, 0.1

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=fake_merge_exec,
                ),
            ):
                res_harvest = run_repro_verification(
                    job_id="repro_fuzz_harvest_01",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="strprintf",
                    input_b64=b64_ok,
                    changed_files=["src/util/strencodings.cpp"],
                    harvest_fuzz_seed=True,
                    config=cfg,
                    git_manager=gm,
                )
            rr_h = res_harvest["repro_result"]
            self.assertEqual(rr_h["outcome"], "NOT_REPRODUCED")
            self.assertTrue(rr_h["seed_harvested"])
            self.assertEqual(len(merge_cmds), 1)
            self.assertIn("-set_cover_merge=1", merge_cmds[0])
            self.assertTrue((fuzz_disc / "strprintf" / "deadbeef01").is_file())

            # 2. Merge failure is strictly fail-open (outcome stays NOT_REPRODUCED, seed_harvested=False)
            def fake_merge_fail(cmd, *, cwd, env=None, timeout_s=600.0, low_priority=True, max_file_size_mb=None):
                if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                    return 0, "strprintf\n", False, 0.01
                if "-merge=1" in list(cmd):
                    return 1, "libFuzzer merge failed\n", False, 0.1
                return 0, "Executed repro_input.bin in 1 ms\n", False, 0.1

            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_fuzz_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=fake_merge_fail,
                ),
            ):
                res_failopen = run_repro_verification(
                    job_id="repro_fuzz_harvest_02",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="fuzz_input",
                    fuzz_target="strprintf",
                    input_b64=b64_ok,
                    changed_files=["src/util/strencodings.cpp"],
                    harvest_fuzz_seed=True,
                    config=cfg,
                    git_manager=gm,
                )
            rr_fo = res_failopen["repro_result"]
            self.assertEqual(rr_fo["outcome"], "NOT_REPRODUCED")
            self.assertFalse(rr_fo["seed_harvested"])

    def test_differential_functional_skiptest_and_missing_diff_out_top_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            # 1. functional_py Base SkipTest (exit 77 without crash) -> INCONCLUSIVE (not DIFFERENTIAL_DIVERGENCE)
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    side_effect=[
                        (0, "DIFF_OUT:rpc=ok\n", False, 0.1),
                        (77, "Test Skipped: wallet not compiled\n", False, 0.1),
                    ],
                ),
            ):
                res_base_skip = run_repro_verification(
                    job_id="repro_diff_py_baseskip",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="functional_py",
                    target_file="",
                    test_case_name="",
                    test_code="print('DIFF_OUT:rpc=ok')\n",
                    changed_files=["src/script/interpreter.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_base_skip["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertFalse(res_base_skip["repro_result"]["deterministic_security_sensitive"])
            self.assertIn("SkipTest exit 77", res_base_skip["error"])

            # 2. functional_py Head SkipTest (exit 77 without crash) -> INCONCLUSIVE (not reproduced)
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    return_value=(77, "Test Skipped: feature disabled\n", False, 0.1),
                ),
            ):
                res_head_skip = run_repro_verification(
                    job_id="repro_py_headskip",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="functional_py",
                    target_file="",
                    test_case_name="",
                    test_code="print('DIFF_OUT:rpc=ok')\n",
                    changed_files=["src/rpc/misc.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_head_skip["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertIn("SkipTest exit 77", res_head_skip["error"])

            # 3. Differential Head exit 0 with 0 DIFF_OUT: lines -> sets both error_tail and top-level error
            with (
                _sandbox_safe_file_transport(upstream, pr_sha),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                    return_value=(True, False, False, "", 0.1),
                ),
                mock.patch(
                    "bitcoin_audit_worker.repro_runner._exec_subproc",
                    return_value=(0, "*** No errors detected\n", False, 0.1),
                ),
            ):
                res_no_diff = run_repro_verification(
                    job_id="repro_diff_nodiff_err",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    mode="boost_unit",
                    target_file="src/test/validation_tests.cpp",
                    test_case_name="audit_repro_nodiff",
                    test_code="BOOST_CHECK(true);",
                    changed_files=["src/util/strencodings.cpp"],
                    differential=True,
                    config=cfg,
                    git_manager=gm,
                )
            self.assertEqual(res_no_diff["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertIn("DIFF_OUT:", res_no_diff["repro_result"]["head_result"]["error_tail"])
            self.assertIn("DIFF_OUT:", res_no_diff["error"])

            # 4. Empty fuzz_discovered_dir fails open without touching CWD
            from bitcoin_audit_worker.repro_runner import _harvest_clean_fuzz_seed

            seed_file = root / "in.bin"
            seed_file.write_bytes(b"\x01\x02")
            empty_cfg = _make_config(root, fuzz_discovered_dir="")
            self.assertFalse(
                _harvest_clean_fuzz_seed(
                    ftarget="strprintf",
                    fuzz_bin=root / "fuzz",
                    input_file=seed_file,
                    wt=root,
                    head_env={},
                    job_tmp_dir=root / "tmp",
                    config=empty_cfg,
                    deadline=time.monotonic() + 60.0,
                    rss_limit_mb=512,
                )
            )

    def test_functional_py_shared_deterministic_randomseed_normal_and_differential(self) -> None:
        s1 = _derive_functional_random_seed("a" * 40, "b" * 40, "print('one')\n")
        s2 = _derive_functional_random_seed("a" * 40, "b" * 40, "print('one')\n")
        s3 = _derive_functional_random_seed("a" * 40, "b" * 40, "print('two')\n")
        self.assertEqual(s1, s2)
        self.assertNotEqual(s1, s3)
        self.assertGreaterEqual(s1, 1)
        self.assertLessEqual(s1, (1 << 63) - 1)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            test_code = "print('DIFF_OUT:v=1')\n"
            expected_seed = _derive_functional_random_seed(head_sha, base_sha, test_code)

            for differential, exec_results, expected_outcome in (
                (
                    False,
                    [
                        (1, "AssertionError: head failed", False, 0.1),
                        (0, "ok", False, 0.1),
                    ],
                    "REPRODUCED_REGRESSION",
                ),
                (
                    True,
                    [
                        (0, "DIFF_OUT:v=1\n", False, 0.1),
                        (0, "DIFF_OUT:v=1\n", False, 0.1),
                    ],
                    "DIFFERENTIAL_EQUIVALENT",
                ),
            ):
                captured_cmds: list[list[str]] = []
                results_iter = iter(exec_results)

                def _capture_exec(cmd, _results=results_iter, _cmds=captured_cmds, **kwargs):
                    _cmds.append([str(c) for c in cmd])
                    return next(_results)

                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=_capture_exec,
                    ),
                ):
                    res = run_repro_verification(
                        job_id=f"repro_seed_{int(differential)}",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        mode="functional_py",
                        test_code=test_code,
                        changed_files=["src/txmempool.cpp"],
                        differential=differential,
                        config=cfg,
                        git_manager=gm,
                    )
                self.assertEqual(res["repro_result"]["outcome"], expected_outcome)
                self.assertEqual(len(captured_cmds), 2)
                seed_arg = f"--randomseed={expected_seed}"
                self.assertIn(seed_arg, captured_cmds[0])
                self.assertIn(seed_arg, captured_cmds[1])
                self.assertEqual(
                    res["repro_result"]["repro_command"],
                    f"python3 {FUNCTIONAL_TMP_REL} {seed_arg}",
                )

    def test_extract_functional_failure_signature_edge_cases(self) -> None:
        # 1. Relative path, Windows path, caret lines, nested helper calls
        rel_tb = (
            "Traceback (most recent call last):\n"
            '  File "audit_repro_tmp.py", line 62, in run_test\n'
            "    assert False\n"
            "AssertionError: boom\n"
        )
        self.assertEqual(_extract_functional_failure_signature(rel_tb), ((62,), "AssertionError"))

        win_tb = (
            "Traceback (most recent call last):\r\n"
            '  File "C:\\wt\\test\\functional\\audit_repro_tmp.py", line 99, in run_test\r\n'
            "    self.helper()\r\n"
            "    ~~~~~~~~~~~~~^^\r\n"
            '  File "C:\\wt\\test\\functional\\audit_repro_tmp.py", line 40, in helper\r\n'
            "    raise ValueError\r\n"
            "ValueError\r\n"
        )
        self.assertEqual(_extract_functional_failure_signature(win_tb), ((99, 40), "ValueError"))

        # 2. Lookalike filename must NOT match
        lookalike_tb = (
            "Traceback (most recent call last):\n"
            '  File "/wt/test/functional/not_audit_repro_tmp.py", line 12, in run_test\n'
            "    assert False\n"
            "AssertionError\n"
        )
        self.assertEqual(_extract_functional_failure_signature(lookalike_tb), ((), ""))

        # 3. Dotted exception class normalized + teardown secondary traceback in test_framework.py ignored
        teardown_tb = (
            "2026-12-29T23:44:24.200000Z TestFramework (ERROR): JSONRPC error\n"
            "Traceback (most recent call last):\n"
            '  File "/wt/test/functional/test_framework/test_framework.py", line 142, in main\n'
            "    self.run_test()\n"
            '  File "/wt/test/functional/audit_repro_tmp.py", line 180, in run_test\n'
            "    self.nodes[0].sendrawtransaction(hextx)\n"
            '  File "/wt/test/functional/test_framework/authproxy.py", line 150, in __call__\n'
            "    raise JSONRPCException(response['error'])\n"
            "test_framework.authproxy.JSONRPCException: bad-txns-inputs-missingorspent (-25)\n"
            "\n"
            "During handling of the above exception, another exception occurred:\n"
            "\n"
            "Traceback (most recent call last):\n"
            '  File "/wt/test/functional/test_framework/test_framework.py", line 190, in main\n'
            "    self.stop_nodes()\n"
            "RuntimeError: node already stopped\n"
            "[node0/stderr]\n"
            "Traceback (most recent call last):\n"
            '  File "/wt/test/functional/audit_repro_tmp.py", line 999, in fake_stderr\n'
            "    raise KeyError('from node stderr')\n"
            "KeyError: 'from node stderr'\n"
        )
        self.assertEqual(
            _extract_functional_failure_signature(teardown_tb),
            ((180,), "JSONRPCException"),
        )

        # 4. Chained exception inside audit_repro_tmp.py selects the last audit_repro_tmp.py block
        chained_tb = (
            "Traceback (most recent call last):\n"
            '  File "/wt/test/functional/audit_repro_tmp.py", line 100, in run_test\n'
            "    bad()\n"
            "test_framework.authproxy.JSONRPCException: inner\n"
            "\n"
            "During handling of the above exception, another exception occurred:\n"
            "\n"
            "Traceback (most recent call last):\n"
            '  File "/wt/test/functional/audit_repro_tmp.py", line 105, in run_test\n'
            "    raise AssertionError('outer')\n"
            "AssertionError: outer\n"
        )
        self.assertEqual(
            _extract_functional_failure_signature(chained_tb),
            ((105,), "AssertionError"),
        )

        # 5. Standalone builtins, stdlib RPC/subprocess exceptions, dotted Error/error, and non-exception rejection
        for exc_line, expected_exc in (
            ("Exception: head failed", "Exception"),
            ("StopIteration", "StopIteration"),
            ("StopAsyncIteration", "StopAsyncIteration"),
            ("ExceptionGroup: eg (1 sub-exception)", "ExceptionGroup"),
            ("Warning: deprecated", "Warning"),
            ("http.client.RemoteDisconnected: Remote end closed", "RemoteDisconnected"),
            ("subprocess.TimeoutExpired: Command timed out", "TimeoutExpired"),
            ("binascii.Error: Odd-length string", "binascii.Error"),
            ("struct.error: unpack requires a buffer of 4 bytes", "struct.error"),
            ("Error: generic non-python log prefix", ""),
            ("WARNING: uppercase log line", ""),
            ("Note: informational line", ""),
        ):
            tb_sample = (
                "Traceback (most recent call last):\n"
                '  File "/wt/test/functional/audit_repro_tmp.py", line 120, in run_test\n'
                "    step()\n"
                f"{exc_line}\n"
            )
            self.assertEqual(
                _extract_functional_failure_signature(tb_sample),
                ((120,), expected_exc),
                f"Unexpected extraction for {exc_line!r}",
            )

        # 6. Formatting helper concise for short and deep frame stacks
        self.assertEqual(
            _format_functional_failure_site((180,), "AssertionError"),
            "audit_repro_tmp.py:180 (AssertionError)",
        )
        self.assertEqual(
            _format_functional_failure_site((180, 40), "AssertionError"),
            "audit_repro_tmp.py:180->40 (AssertionError)",
        )
        self.assertEqual(
            _format_functional_failure_site((1, 2, 3, 4, 5, 6, 7, 8, 9, 10), "RecursionError"),
            "audit_repro_tmp.py:1->2->3->...->7->8->9->10 (RecursionError)",
        )

    def test_functional_py_head_base_mismatch_classification_and_fail_closed_invariants(self) -> None:
        def _mk_tb(lines: tuple[int, ...], exc_line: str, extra: str = "") -> str:
            parts = [
                "2026-12-29T23:44:24.200000Z TestFramework (ERROR): Assertion failed",
                "Traceback (most recent call last):",
                '  File "/wt/test/functional/test_framework/test_framework.py", line 142, in main',
                "    self.run_test()",
            ]
            for ln in lines:
                parts.append(f'  File "/wt/test/functional/audit_repro_tmp.py", line {ln}, in run_test')
                parts.append("    check()")
            parts.append(exc_line)
            if extra:
                parts.append(extra)
            return "\n".join(parts) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_repro_repo(root)
            cfg = _make_config(root)
            gm = GitCloneManager(root / "clone", allow_local_repos=True)

            def _run_pair(
                job_id: str,
                head_out: str,
                base_out: str,
                *,
                differential: bool = False,
            ) -> dict:
                with (
                    _sandbox_safe_file_transport(upstream, pr_sha),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                    ),
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=[(1, head_out, False, 0.1), (1, base_out, False, 0.1)],
                    ),
                ):
                    return run_repro_verification(
                        job_id=job_id,
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        mode="functional_py",
                        test_code="print('probe')\n",
                        changed_files=["src/txmempool.cpp"],
                        differential=differential,
                        config=cfg,
                        git_manager=gm,
                    )

            # 1. PR #120-style mismatched line (180 vs 99, AssertionError, zero crash) -> INCONCLUSIVE
            res_line = _run_pair(
                "repro_mm_line",
                _mk_tb((180,), "AssertionError: head invariant failed"),
                _mk_tb((99,), "AssertionError: base setup fill_mempool failed"),
            )
            self.assertEqual(res_line["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertFalse(res_line["repro_result"]["deterministic_security_sensitive"])
            self.assertIn(FUNCTIONAL_MISMATCH_ERROR_PREFIX, res_line["error"])
            self.assertIn("head=audit_repro_tmp.py:180 (AssertionError)", res_line["error"])
            self.assertIn("base=audit_repro_tmp.py:99 (AssertionError)", res_line["error"])
            self.assertIn(
                f"[{FUNCTIONAL_MISMATCH_ERROR_PREFIX}:",
                res_line["repro_result"]["head_result"]["output_tail"],
            )

            # 2. Helper-call frame-tuple mismatch ((180, 40) vs (99, 40)) -> INCONCLUSIVE
            res_helper = _run_pair(
                "repro_mm_helper",
                _mk_tb((180, 40), "AssertionError: failed in helper"),
                _mk_tb((99, 40), "AssertionError: failed in helper"),
            )
            self.assertEqual(res_helper["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertFalse(res_helper["repro_result"]["deterministic_security_sensitive"])
            self.assertIn("audit_repro_tmp.py:180->40 (AssertionError)", res_helper["error"])
            self.assertIn("audit_repro_tmp.py:99->40 (AssertionError)", res_helper["error"])

            # 3. Same-line different-exception mismatch (AssertionError vs JSONRPCException) -> INCONCLUSIVE
            res_exc = _run_pair(
                "repro_mm_exc",
                _mk_tb((120,), "AssertionError: unexpected response"),
                _mk_tb((120,), "test_framework.authproxy.JSONRPCException: mempool full (-25)"),
            )
            self.assertEqual(res_exc["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertFalse(res_exc["repro_result"]["deterministic_security_sensitive"])
            self.assertIn("head=audit_repro_tmp.py:120 (AssertionError)", res_exc["error"])
            self.assertIn("base=audit_repro_tmp.py:120 (JSONRPCException)", res_exc["error"])

            # 4. Identical (180,) + AssertionError on Head & Base -> still PRE_EXISTING (fail-closed)
            res_same = _run_pair(
                "repro_mm_same",
                _mk_tb((180,), "AssertionError: same failure"),
                _mk_tb((180,), "AssertionError: same failure"),
            )
            self.assertEqual(res_same["repro_result"]["outcome"], "PRE_EXISTING")
            self.assertTrue(res_same["repro_result"]["deterministic_security_sensitive"])

            # 5. Mismatched lines with crash/sanitizer on Head OR Base -> still PRE_EXISTING (fail-closed)
            res_head_asan = _run_pair(
                "repro_mm_hasan",
                _mk_tb((180,), "AssertionError: node died", extra="==123==ERROR: AddressSanitizer: heap-use-after-free"),
                _mk_tb((99,), "AssertionError: base setup failed"),
            )
            self.assertEqual(res_head_asan["repro_result"]["outcome"], "PRE_EXISTING")
            self.assertTrue(res_head_asan["repro_result"]["deterministic_security_sensitive"])

            res_base_check = _run_pair(
                "repro_mm_bchk",
                _mk_tb((180,), "AssertionError: head failed"),
                _mk_tb((99,), "AssertionError: node died", extra="src/txmempool.cpp:400 void Trim(): `m_size > 0` check failed."),
            )
            self.assertEqual(res_base_check["repro_result"]["outcome"], "PRE_EXISTING")
            self.assertTrue(res_base_check["repro_result"]["deterministic_security_sensitive"])

            # 6. Missing audit_repro_tmp.py traceback on either side -> still PRE_EXISTING (fail-closed)
            res_missing_base_tb = _run_pair(
                "repro_mm_notb",
                _mk_tb((180,), "AssertionError: head failed"),
                "Test failed without python traceback\n",
            )
            self.assertEqual(res_missing_base_tb["repro_result"]["outcome"], "PRE_EXISTING")
            self.assertTrue(res_missing_base_tb["repro_result"]["deterministic_security_sensitive"])

            # 7. New RPC method on Base (-32601 Method not found) stays REPRODUCED_NEW_API (precedes mismatch check)
            res_new_api = _run_pair(
                "repro_mm_newapi",
                _mk_tb((180,), "AssertionError: head regression"),
                _mk_tb((90,), "test_framework.authproxy.JSONRPCException: Method not found (-32601)"),
            )
            self.assertEqual(res_new_api["repro_result"]["outcome"], "REPRODUCED_NEW_API")

            # 8. Same-line mismatch between standalone Exception and AssertionError -> INCONCLUSIVE
            res_builtin_exc = _run_pair(
                "repro_mm_builtin_exc",
                _mk_tb((120,), "Exception: head custom raise"),
                _mk_tb((120,), "AssertionError: base assert"),
            )
            self.assertEqual(res_builtin_exc["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertIn("head=audit_repro_tmp.py:120 (Exception)", res_builtin_exc["error"])
            self.assertIn("base=audit_repro_tmp.py:120 (AssertionError)", res_builtin_exc["error"])

            # 9. Early [node0/stderr] printed by test script itself before traceback must NOT wipe out traceback
            res_early_stderr = _run_pair(
                "repro_mm_early_stderr",
                "[node0/stderr]\n" + _mk_tb((180,), "AssertionError: head after log"),
                _mk_tb((99,), "AssertionError: base setup failed"),
            )
            self.assertEqual(res_early_stderr["repro_result"]["outcome"], "INCONCLUSIVE")
            self.assertIn("head=audit_repro_tmp.py:180 (AssertionError)", res_early_stderr["error"])

            # 10. differential=True failing on both Head & Base at different lines stays PRE_EXISTING (fail-closed)
            res_diff_both_fail = _run_pair(
                "repro_mm_diff_pre",
                _mk_tb((180,), "AssertionError: head setup failed"),
                _mk_tb((99,), "AssertionError: base setup failed"),
                differential=True,
            )
            self.assertEqual(res_diff_both_fail["repro_result"]["outcome"], "PRE_EXISTING")
            self.assertTrue(res_diff_both_fail["repro_result"]["deterministic_security_sensitive"])


if __name__ == "__main__":
    unittest.main()
