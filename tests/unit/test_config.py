"""Unit tests for bitcoin_review_bot.config and bitcoin_review_bot.models."""

from __future__ import annotations

import json
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.config import (
    _ALLOWED_DYNAMIC_SUITES,
    _DEFAULT_DYNAMIC_SUITES,
    AuditWorkerConfig,
    BotConfig,
    ConfigError,
    WebhookConfig,
    apply_pipeline_overrides,
    load_config,
    resolve_post_review_webhook_url,
    resolve_secret,
)
from bitcoin_review_bot.models import (
    DiffPayload,
    DynamicVerificationResult,
    PipelineResult,
    PostReviewReport,
    PullRequestInfo,
    ReproFindingResult,
    ReproVerificationSummary,
    StageRequest,
    StageResult,
    TokenUsage,
    WorkerAnalysisResult,
    WorkerReproResult,
)


def _write_toml(directory: Path, content: str, name: str = "config.toml") -> Path:
    path = directory / name
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    return path


_BASE_VALID_TOML = """
[repository]
owner_repo = "example-owner/bitcoin-fork"
clone_dir = "./clones/bitcoin"
work_dir = "./work"

[pipeline]
audit_a = "deepseek_api"
audit_b = "agy_cli"
judge = "agy_cli"

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-chat"
api_url = "https://api.deepseek.com/v1/chat/completions"
api_key_env = "DEEPSEEK_API_KEY"

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-neon"
cli_path = "agy"
extra_args = ["--model", "gemini-neon"]
sandbox = true
"""


class ConfigTests(unittest.TestCase):
    def test_load_valid_config_defaults_and_path_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "etc"
            cfg_dir.mkdir()
            cfg_path = _write_toml(cfg_dir, _BASE_VALID_TOML)

            cfg = load_config(cfg_path)
            self.assertIsInstance(cfg, BotConfig)
            self.assertEqual(cfg.repository.owner_repo, "example-owner/bitcoin-fork")
            self.assertEqual(cfg.repository.clone_dir, (cfg_dir / "clones" / "bitcoin").resolve())
            self.assertEqual(cfg.repository.work_dir, (cfg_dir / "work").resolve())
            self.assertEqual(
                cfg.repository.clone_url,
                "https://github.com/example-owner/bitcoin-fork.git",
            )
            self.assertEqual(cfg.repository.queue_label, "needs-audit")
            self.assertEqual(cfg.repository.reviewed_label, "audited")
            self.assertEqual(cfg.repository.help_wanted_label, "help wanted")
            self.assertEqual(cfg.repository.diff_exclude_paths, (":!src/qt/locale/*.ts",))
            self.assertEqual(cfg.repository.max_diff_bytes, 200_000)
            self.assertEqual(cfg.repository.max_draft_bytes, 60_000)
            self.assertEqual(cfg.repository.github_token_env, "GH_TOKEN")

            self.assertEqual(cfg.pipeline.max_rounds_src, 16)
            self.assertEqual(cfg.pipeline.max_rounds_other, 10)
            self.assertEqual(cfg.pipeline.synth_max_rounds_src, 10)
            self.assertEqual(cfg.pipeline.synth_max_rounds_other, 8)
            self.assertEqual(cfg.pipeline.max_comment_chars, 65_000)
            self.assertTrue(cfg.pipeline.fallback_on_failure)
            self.assertEqual(cfg.pipeline.test_auditor, "")
            self.assertEqual(cfg.pipeline.test_max_rounds, 8)
            self.assertIsNone(cfg.audit_worker)

            self.assertIsInstance(cfg.backends["agy_cli"].cli_path, str)
            self.assertEqual(cfg.backends["agy_cli"].cli_path, "agy")
            self.assertEqual(cfg.backends["agy_cli"].extra_args, ("--model", "gemini-neon"))
            self.assertTrue(cfg.backends["agy_cli"].sandbox)

    def test_tilde_expansion_and_explicit_clone_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            toml_text = _BASE_VALID_TOML.replace(
                'owner_repo = "example-owner/bitcoin-fork"',
                'owner_repo = "user.name/repo.js"',
            ).replace(
                'clone_dir = "./clones/bitcoin"',
                'clone_dir = "~/btc-clones/bitcoin"\nclone_url = "file:///tmp/upstream.git"',
            )
            cfg_path = _write_toml(root, toml_text)
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.repository.owner_repo, "user.name/repo.js")
            self.assertEqual(cfg.repository.clone_dir, Path("~/btc-clones/bitcoin").expanduser().resolve())
            self.assertEqual(cfg.repository.clone_url, "file:///tmp/upstream.git")

            for valid_clone_url in (
                "git@github.com:org/repo.git",
                "ssh://git@github.com/org/repo.git",
                "git://github.com/org/repo.git",
                r"C:\repos\bitcoin",
            ):
                with self.subTest(valid_clone_url=valid_clone_url):
                    toml_u = _BASE_VALID_TOML.replace(
                        'work_dir = "./work"',
                        f'work_dir = "./work"\nclone_url = {json.dumps(valid_clone_url)}',
                    )
                    cfg_u = load_config(_write_toml(root, toml_u, "valid_url.toml"))
                    self.assertEqual(cfg_u.repository.clone_url, valid_clone_url)

    def test_missing_and_invalid_toml_raise_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ConfigError) as ctx:
                load_config(root / "does-not-exist.toml")
            self.assertIsInstance(ctx.exception, ValueError)

            bad = _write_toml(root, "[repository\nowner_repo = 'a/b'")
            with self.assertRaises(ConfigError):
                load_config(bad)

    def test_rejects_limits_section_and_unknown_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with_limits = _BASE_VALID_TOML + "\n[limits]\nmax_rounds_src = 12\n"
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, with_limits, "limits.toml"))

            with_ntfy = _BASE_VALID_TOML + '\n[ntfy]\nurl = "https://ntfy.sh"\n'
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, with_ntfy, "ntfy.toml"))

            # Add typo inside [pipeline]
            with_typo = _BASE_VALID_TOML.replace(
                'judge = "agy_cli"',
                'judge = "agy_cli"\nmax_round_src = 12',
            )
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, with_typo, "typo.toml"))

    def test_rejects_work_dir_inside_or_equal_to_clone_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            same = _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./clones/bitcoin"')
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, same, "same.toml"))

            nested = _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./clones/bitcoin/sub"')
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, nested, "nested.toml"))

            clone_inside_work = _BASE_VALID_TOML.replace(
                'clone_dir = "./clones/bitcoin"',
                'clone_dir = "./work/clones/bitcoin"',
            )
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, clone_inside_work, "clone_inside_work.toml"))

    def test_rejects_bool_on_numeric_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for injection in (
                "max_diff_bytes = true",
                "max_draft_bytes = false",
            ):
                bad = _BASE_VALID_TOML.replace(
                    'work_dir = "./work"',
                    f'work_dir = "./work"\n{injection}',
                )
                with self.assertRaises(ConfigError):
                    load_config(_write_toml(root, bad, "bool_repo.toml"))

            for injection in (
                "max_rounds_src = true",
                "audit_soft_timeout_s = false",
            ):
                bad = _BASE_VALID_TOML.replace(
                    'judge = "agy_cli"',
                    f'judge = "agy_cli"\n{injection}',
                )
                with self.assertRaises(ConfigError):
                    load_config(_write_toml(root, bad, "bool_pipe.toml"))

    def test_rejects_invalid_urls_env_names_and_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = [
                ("owner_repo", _BASE_VALID_TOML.replace("example-owner/bitcoin-fork", "not_a_repo")),
                ("owner_repo_dotdot_owner", _BASE_VALID_TOML.replace("example-owner/bitcoin-fork", "../evil")),
                ("owner_repo_dots", _BASE_VALID_TOML.replace("example-owner/bitcoin-fork", "./.")),
                ("owner_repo_dotdot_repo", _BASE_VALID_TOML.replace("example-owner/bitcoin-fork", "foo/..")),
                ("owner_repo_dot_repo", _BASE_VALID_TOML.replace("example-owner/bitcoin-fork", "foo/.")),
                ("clone_url_flag", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "--upload-pack=evil"')),
                ("clone_url_ext", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "ext::sh -c evil"')),
                ("clone_url_fd_double", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "fd::17,18"')),
                ("clone_url_fd", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "fd:17"')),
                ("clone_url_remote_ext", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "remote-ext::sh -c evil"')),
                ("clone_url_ssh_dash_host", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "ssh://-oProxyCommand=evil/repo.git"')),
                ("clone_url_ssh_user_dash_host", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "ssh://git@-oProxyCommand=evil/repo.git"')),
                ("clone_url_scp_space", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "git@github.com:org/repo with space.git"')),
                ("clone_url_scp_dash_host", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "git@-evil.com:org/repo.git"')),
                ("api_http", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "http://api.deepseek.com/v1/chat/completions")),
                ("api_invalid_ipv6", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "https://[invalid")),
                ("api_hostless_at", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "https://@")),
                ("api_ctrl_nul", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "https://api.deepseek.com/\\u0000")),
                ("inline_secret", _BASE_VALID_TOML.replace("DEEPSEEK_API_KEY", "sk-1234567890")),
                ("unknown_backend", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "missing_backend"')),
                ("bad_timeout_order", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "agy_cli"\naudit_soft_timeout_s = 500.0\naudit_hard_timeout_s = 400.0')),
                ("nan_timeout", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "agy_cli"\naudit_soft_timeout_s = nan')),
            ]
            for idx, (label, content) in enumerate(cases):
                with self.subTest(label=label):
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(_write_toml(root, content, f"case_{idx}.toml"))
                    self.assertIs(type(ctx.exception), ConfigError)

    def test_resolve_secret(self) -> None:
        env = {"MY_KEY": "  secret-val \n", "EMPTY_KEY": "   "}
        self.assertEqual(resolve_secret("MY_KEY", environ=env, required=True), "secret-val")
        self.assertEqual(resolve_secret("MISSING", environ=env, required=False), "")
        self.assertEqual(resolve_secret("", environ=env, required=False), "")
        with self.assertRaises(ConfigError):
            resolve_secret("MISSING", environ=env, required=True)
        with self.assertRaises(ConfigError):
            resolve_secret("EMPTY_KEY", environ=env, required=True)
        with self.assertRaises(ConfigError):
            resolve_secret("sk-inline-secret", environ=env, required=False)

    def test_models_contracts(self) -> None:
        u1 = TokenUsage(prompt=100, cache_hit=40, completion=20, reasoning=5, total=120, api_calls=1, tool_calls=2)
        u2 = TokenUsage(prompt=50, cache_hit=10, completion=10, reasoning=0, total=60)
        u1.add(u2)
        self.assertEqual(u1.prompt, 150)
        self.assertEqual(u1.cache_hit, 50)
        self.assertEqual(u1.completion, 30)
        self.assertEqual(u1.total, 180)
        self.assertEqual(u1.api_calls, 1)
        self.assertEqual(u1.tool_calls, 2)

        payload_src = DiffPayload(
            base_sha="aaaaaaa",
            merge_sha="bbbbbbb",
            title="t",
            body="b",
            diff_stat="s",
            diff="d",
            diff_mode="full",
            changed_files=("doc/foo.md", "src/validation.cpp"),
        )
        self.assertTrue(payload_src.touches_src)
        payload_doc = DiffPayload(
            base_sha="aaaaaaa",
            merge_sha="bbbbbbb",
            title="t",
            body="b",
            diff_stat="s",
            diff="d",
            diff_mode="full",
            changed_files=("doc/foo.md", "test/functional/test.py"),
        )
        self.assertFalse(payload_doc.touches_src)

        req = StageRequest(
            stage_name="Audit A",
            mode="audit",
            system_prompt="sys",
            user_content="user",
            repo_root=Path("/repo"),
            work_dir=Path("/work"),
            max_rounds=10,
            soft_timeout_s=300.0,
            hard_timeout_s=400.0,
        )
        res = StageResult(
            stage_name="Audit A",
            backend_name="deepseek_api",
            model="deepseek-chat",
            body="body",
            usage=u1,
            elapsed_s=1.5,
            rounds_used=2,
            help_wanted=False,
            ok=True,
        )
        pr = PullRequestInfo(
            number=42,
            title="[Review] Merge #1",
            url="https://github.com/o/r/pull/42",
            base_ref="review/base-123",
            head_ref="review/merge-123",
            base_sha="a" * 40,
            head_sha="b" * 40,
            is_cross_repository=False,
            labels=("needs-audit",),
        )
        pipe_res = PipelineResult(pr_number=pr.number, audit_a=res)
        self.assertEqual(req.mode, "audit")
        self.assertEqual(pipe_res.pr_number, 42)
        self.assertTrue(pipe_res.ok)
        self.assertIsNone(pipe_res.test_auditor)

        # touches_tests & new DiffPayload / WorkerAnalysisResult contracts
        self.assertFalse(payload_src.touches_tests)
        self.assertTrue(payload_doc.touches_tests)
        for test_path in (
            "test/functional/p2p.py",
            "src/test/validation_tests.cpp",
            "src/wallet/test/coinselector_tests.cpp",
            "src/foo_test.cpp",
            "src/foo_tests.cpp",
            "contrib/check_tests.py",
        ):
            p = DiffPayload(
                base_sha="a" * 40,
                merge_sha="b" * 40,
                title="t",
                body="b",
                diff_stat="s",
                diff="d",
                diff_mode="full",
                changed_files=(test_path,),
            )
            self.assertTrue(p.touches_tests, msg=f"Expected touches_tests=True for {test_path}")
        self.assertEqual(payload_src.static_analysis, "")
        self.assertEqual(payload_src.historical_bugs, "")
        self.assertEqual(payload_src.ci_status, "")

        worker_res = WorkerAnalysisResult(
            ok=True,
            static_markdown="static",
            historical_bugs_markdown="rag",
            has_prod_cpp_changes=True,
            changed_prod_functions_count=2,
            analysis_complete=True,
            elapsed_s=1.25,
        )
        self.assertTrue(worker_res.ok)
        self.assertEqual(worker_res.changed_prod_functions_count, 2)
        self.assertEqual(worker_res.error, "")
        self.assertEqual(worker_res.candidate_functional_tests, ())
        self.assertEqual(worker_res.candidate_unit_tests, ())
        self.assertEqual(worker_res.candidate_fuzz_targets, ())
        self.assertEqual(payload_src.dynamic_verification, "")
        self.assertEqual(payload_src.mutation_testing, "")
        self.assertEqual(payload_src.fuzz_coverage, "")

        dyn_res = DynamicVerificationResult(ok=True)
        self.assertTrue(dyn_res.ok)
        self.assertFalse(dyn_res.ran)
        self.assertTrue(dyn_res.all_passed)
        self.assertTrue(dyn_res.build_ok)
        self.assertEqual(dyn_res.compile_error, "")
        self.assertEqual(dyn_res.mutation_markdown, "")
        self.assertEqual(dyn_res.coverage_markdown, "")
        self.assertEqual(dyn_res.survivors_count, 0)
        self.assertEqual(dyn_res.uncovered_lines_count, 0)
        self.assertEqual(dyn_res.worker_log_summary, "")
        self.assertEqual(dyn_res.telemetry_summary, "")

        self.assertIsNone(pipe_res.payload)
        self.assertIsNone(pipe_res.worker_result)
        self.assertIsNone(pipe_res.dynamic_result)
        self.assertEqual(pipe_res.bot_cycle_events, ())

        report = PostReviewReport(
            ok=True,
            verdict="good",
            summary_markdown="Looks clean.",
        )
        self.assertTrue(report.ok)
        self.assertEqual(report.verdict, "good")
        self.assertEqual(report.hygiene_findings, ())
        self.assertEqual(report.model, "")
        self.assertEqual(report.backend_name, "")
        self.assertEqual(report.usage, TokenUsage())
        self.assertEqual(report.elapsed_s, 0.0)
        self.assertEqual(report.rounds_used, 0)
        self.assertIsNone(report.report_path)
        self.assertEqual(report.error, "")
        with self.assertRaises(AttributeError):
            report.verdict = "flaw"  # type: ignore[misc]

        worker_repro = WorkerReproResult(
            ok=True,
            ran=True,
            outcome="REPRODUCED_REGRESSION",
            mode="boost_unit",
            target_file="src/test/foo_tests.cpp",
            test_case_name="audit_repro_overflow",
            repro_command="bin/test_bitcoin --run_test=foo_tests/audit_repro_overflow",
            crash_signature="AddressSanitizer: heap-buffer-overflow",
            deterministic_security_sensitive=True,
            deterministic_security_reason="ASan crash in high-risk subsystem",
            head_compile_ok=True,
            head_passed=False,
            base_ran=True,
            base_compile_ok=True,
            base_passed=True,
            elapsed_s=12.5,
        )
        self.assertTrue(worker_repro.ok)
        self.assertEqual(worker_repro.outcome, "REPRODUCED_REGRESSION")
        with self.assertRaises(AttributeError):
            worker_repro.outcome = "NOT_REPRODUCED"  # type: ignore[misc]

        finding_res = ReproFindingResult(
            finding_title="Buffer overflow",
            severity="Bug",
            mode="boost_unit",
            outcome="REPRODUCED_REGRESSION",
            attempts=1,
            security_sensitive=True,
            security_reason="ASan crash",
        )
        summary = ReproVerificationSummary(
            ran=True,
            results=(finding_res,),
            verified_count=1,
            security_hold=True,
            security_hold_reasons=("ASan crash",),
        )
        self.assertTrue(summary.ran)
        self.assertEqual(summary.verified_count, 1)
        self.assertIsNone(pipe_res.repro_result)
        self.assertFalse(pipe_res.security_hold)
        self.assertEqual(pipe_res.security_hold_reason, "")
        self.assertIsNone(pipe_res.private_repro_path)

        held_pipe = PipelineResult(
            pr_number=42,
            repro_result=summary,
            security_hold=True,
            security_hold_reason="ASan crash",
            private_repro_path=Path("/work/private_repros/hold.md"),
        )
        self.assertTrue(held_pipe.security_hold)
        self.assertEqual(held_pipe.repro_result, summary)
        self.assertEqual(held_pipe.private_repro_path, Path("/work/private_repros/hold.md"))

    def test_audit_worker_and_test_auditor_config_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Valid [audit_worker] with empty url (disabled)
            disabled_toml = _BASE_VALID_TOML + '\n[audit_worker]\nurl = ""\n'
            cfg_dis = load_config(_write_toml(root, disabled_toml, "aw_disabled.toml"))
            self.assertIsInstance(cfg_dis.audit_worker, AuditWorkerConfig)
            assert cfg_dis.audit_worker is not None
            self.assertEqual(cfg_dis.audit_worker.url, "")
            self.assertEqual(cfg_dis.audit_worker.suites, ("static", "rag"))
            self.assertEqual(cfg_dis.audit_worker.rag_top_k, 5)
            self.assertFalse(cfg_dis.audit_worker.fail_open)
            self.assertFalse(cfg_dis.audit_worker.dynamic_enabled)
            self.assertEqual(cfg_dis.audit_worker.dynamic_timeout_s, 3600.0)
            self.assertEqual(cfg_dis.audit_worker.dynamic_queue_wait_timeout_s, 14400.0)
            self.assertEqual(cfg_dis.audit_worker.dynamic_poll_interval_s, 5.0)
            self.assertEqual(cfg_dis.audit_worker.max_dynamic_bytes, 20_000)
            self.assertEqual(cfg_dis.audit_worker.max_mutation_bytes, 12_000)
            self.assertEqual(cfg_dis.audit_worker.max_coverage_bytes, 8_000)
            self.assertEqual(
                cfg_dis.audit_worker.dynamic_suites,
                (
                    "ctest_all",
                    "unit_stress",
                    "functional_all",
                    "flake_stress",
                    "fuzz_smoke",
                    "draft_compile_check",
                    "mutation_test",
                    "clang_tidy",
                    "valgrind_fuzz",
                    "fuzz_coverage",
                    "lint_check",
                ),
            )
            self.assertEqual(cfg_dis.audit_worker.dynamic_suites, _DEFAULT_DYNAMIC_SUITES)
            for ci_delegated in ("bench_sanity", "tsan_verify", "nowallet_compile", "gcc_compile"):
                self.assertNotIn(ci_delegated, cfg_dis.audit_worker.dynamic_suites)
                self.assertIn(ci_delegated, _ALLOWED_DYNAMIC_SUITES)
            self.assertEqual(len(_ALLOWED_DYNAMIC_SUITES), 15)

            # All 15 suites remain toggleable when explicitly configured
            all_15_toml = _BASE_VALID_TOML + (
                '\n[audit_worker]\nurl = ""\n'
                f'dynamic_suites = {json.dumps(sorted(_ALLOWED_DYNAMIC_SUITES))}\n'
            )
            cfg_all_15 = load_config(_write_toml(root, all_15_toml, "aw_all_15.toml"))
            assert cfg_all_15.audit_worker is not None
            self.assertEqual(set(cfg_all_15.audit_worker.dynamic_suites), _ALLOWED_DYNAMIC_SUITES)

            # Valid [audit_worker] with local/StartOS bridge URLs & test_auditor
            for valid_url in (
                "http://127.0.0.1:8787/",
                "http://localhost:8787",
                "http://[::1]:8787",
                "http://startos.internal:8787",
                "http://10.0.3.1:8787",
                "https://worker.example.com:8443",
            ):
                with self.subTest(valid_url=valid_url):
                    toml_ok = (
                        _BASE_VALID_TOML.replace(
                            'judge = "agy_cli"',
                            'judge = "agy_cli"\ntest_auditor = "agy_cli"\ntest_max_rounds = 6',
                        )
                        + f"""
[audit_worker]
url = "{valid_url}"
token_file = "./worker_creds.json"
token_env = "WORKER_API_KEY"
timeout_s = 90.0
health_timeout_s = 5.0
fail_open = true
max_static_bytes = 20000
max_rag_bytes = 12000
rag_top_k = 12
suites = ["static"]
dynamic_enabled = true
dynamic_timeout_s = 1800.0
dynamic_queue_wait_timeout_s = 7200.0
dynamic_poll_interval_s = 2.5
max_dynamic_bytes = 12000
max_mutation_bytes = 10000
max_coverage_bytes = 6000
dynamic_suites = ["CTEST_ALL", "fuzz_smoke", "mutation_test", "ctest_all"]
"""
                    )
                    cfg_ok = load_config(_write_toml(root, toml_ok, "aw_ok.toml"))
                    self.assertEqual(cfg_ok.pipeline.test_auditor, "agy_cli")
                    self.assertEqual(cfg_ok.pipeline.test_max_rounds, 6)
                    assert cfg_ok.audit_worker is not None
                    self.assertEqual(cfg_ok.audit_worker.url, valid_url.rstrip("/"))
                    self.assertEqual(cfg_ok.audit_worker.token_file, (root / "worker_creds.json").resolve())
                    self.assertEqual(cfg_ok.audit_worker.token_env, "WORKER_API_KEY")
                    self.assertEqual(cfg_ok.audit_worker.timeout_s, 90.0)
                    self.assertEqual(cfg_ok.audit_worker.health_timeout_s, 5.0)
                    self.assertTrue(cfg_ok.audit_worker.fail_open)
                    self.assertEqual(cfg_ok.audit_worker.max_static_bytes, 20_000)
                    self.assertEqual(cfg_ok.audit_worker.max_rag_bytes, 12_000)
                    self.assertEqual(cfg_ok.audit_worker.rag_top_k, 12)
                    self.assertEqual(cfg_ok.audit_worker.suites, ("static",))
                    self.assertTrue(cfg_ok.audit_worker.dynamic_enabled)
                    self.assertEqual(cfg_ok.audit_worker.dynamic_timeout_s, 1800.0)
                    self.assertEqual(cfg_ok.audit_worker.dynamic_queue_wait_timeout_s, 7200.0)
                    self.assertEqual(cfg_ok.audit_worker.dynamic_poll_interval_s, 2.5)
                    self.assertEqual(cfg_ok.audit_worker.max_dynamic_bytes, 12_000)
                    self.assertEqual(cfg_ok.audit_worker.max_mutation_bytes, 10_000)
                    self.assertEqual(cfg_ok.audit_worker.max_coverage_bytes, 6_000)
                    self.assertEqual(cfg_ok.audit_worker.dynamic_suites, ("ctest_all", "fuzz_smoke", "mutation_test"))

            # Invalid cases
            bad_cases = [
                ("unknown_test_auditor", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "agy_cli"\ntest_auditor = "missing"')),
                ("zero_test_max_rounds", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "agy_cli"\ntest_max_rounds = 0')),
                ("bool_test_max_rounds", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "agy_cli"\ntest_max_rounds = true')),
                ("remote_http_worker", _BASE_VALID_TOML + '\n[audit_worker]\nurl = "http://worker.example.com:8787"\n'),
                ("wrong_subnet_http_worker", _BASE_VALID_TOML + '\n[audit_worker]\nurl = "http://10.0.4.1:8787"\n'),
                ("worker_url_query", _BASE_VALID_TOML + '\n[audit_worker]\nurl = "https://worker.example.com?a=1"\n'),
                ("worker_url_userinfo", _BASE_VALID_TOML + '\n[audit_worker]\nurl = "http://u:p@127.0.0.1:8787"\n'),
                ("worker_unknown_key", _BASE_VALID_TOML + '\n[audit_worker]\nurl = ""\nextra = 1\n'),
                ("token_file_in_clone_dir", _BASE_VALID_TOML + '\n[audit_worker]\nurl = ""\ntoken_file = "./clones/bitcoin/creds.json"\n'),
                ("rag_top_k_zero", _BASE_VALID_TOML + '\n[audit_worker]\nrag_top_k = 0\n'),
                ("rag_top_k_over_20", _BASE_VALID_TOML + '\n[audit_worker]\nrag_top_k = 21\n'),
                ("suites_empty", _BASE_VALID_TOML + '\n[audit_worker]\nsuites = []\n'),
                ("suites_unknown", _BASE_VALID_TOML + '\n[audit_worker]\nsuites = ["static", "fuzz"]\n'),
                ("invalid_token_env", _BASE_VALID_TOML + '\n[audit_worker]\ntoken_env = "sk-bad-secret"\n'),
                ("dyn_enabled_str", _BASE_VALID_TOML + '\n[audit_worker]\ndynamic_enabled = "yes"\n'),
                ("dyn_timeout_bool", _BASE_VALID_TOML + '\n[audit_worker]\ndynamic_timeout_s = true\n'),
                ("dyn_queue_wait_zero", _BASE_VALID_TOML + '\n[audit_worker]\ndynamic_queue_wait_timeout_s = 0\n'),
                ("dyn_poll_zero", _BASE_VALID_TOML + '\n[audit_worker]\ndynamic_poll_interval_s = 0\n'),
                ("dyn_bytes_bool", _BASE_VALID_TOML + '\n[audit_worker]\nmax_dynamic_bytes = false\n'),
                ("mut_bytes_zero", _BASE_VALID_TOML + '\n[audit_worker]\nmax_mutation_bytes = 0\n'),
                ("cov_bytes_bool", _BASE_VALID_TOML + '\n[audit_worker]\nmax_coverage_bytes = true\n'),
                ("dyn_suites_empty", _BASE_VALID_TOML + '\n[audit_worker]\ndynamic_suites = []\n'),
                ("dyn_suites_unknown", _BASE_VALID_TOML + '\n[audit_worker]\ndynamic_suites = ["ctest_all", "bogus"]\n'),
            ]
            for idx, (label, content) in enumerate(bad_cases):
                with self.subTest(label=label):
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, content, f"aw_bad_{idx}.toml"))

    def test_apply_pipeline_overrides_and_multiple_named_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            toml_text = (
                _BASE_VALID_TOML
                + """
[backends.deepseek_judge]
kind = "deepseek_api"
model = "deepseek-reasoner"
api_url = "https://api.deepseek.com/chat/completions"
api_key_env = "DEEPSEEK_API_KEY"

[backends.gemini_medium]
kind = "agy_cli"
model = "gemini-4-neon-medium"
cli_path = "agy"
sandbox = true
"""
            )
            cfg = load_config(_write_toml(root, toml_text))
            self.assertIs(apply_pipeline_overrides(cfg), cfg)

            swapped = apply_pipeline_overrides(
                cfg,
                audit_a="deepseek_api",
                audit_b="gemini_medium",
                judge="deepseek_judge",
            )
            self.assertEqual(swapped.pipeline.audit_a, "deepseek_api")
            self.assertEqual(swapped.pipeline.audit_b, "gemini_medium")
            self.assertEqual(swapped.pipeline.judge, "deepseek_judge")
            # Original config remains untouched (frozen)
            self.assertEqual(cfg.pipeline.judge, "agy_cli")

            with self.assertRaises(ConfigError):
                apply_pipeline_overrides(cfg, judge="nonexistent")
            with self.assertRaises(ConfigError):
                apply_pipeline_overrides(cfg, audit_a="   ")

    def test_help_wanted_label_allows_blank_to_disable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            toml_text = _BASE_VALID_TOML.replace(
                'clone_dir = "./clones/bitcoin"',
                'clone_dir = "./clones/bitcoin"\nreviewed_label = ""\nhelp_wanted_label = ""',
            )
            cfg = load_config(_write_toml(root, toml_text, "blank_labels.toml"))
            self.assertEqual(cfg.repository.reviewed_label, "")
            self.assertEqual(cfg.repository.help_wanted_label, "")

    def test_conflict_resolver_and_direct_sync_conflict_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pem = root / "secrets" / "app.pem"
            pem.parent.mkdir(parents=True)
            pem.write_text("dummy", encoding="utf-8")

            # Defaults (backwards-compatible)
            cfg_default = load_config(_write_toml(root, _BASE_VALID_TOML, "def.toml"))
            self.assertEqual(cfg_default.pipeline.conflict_resolver, "")

            # Valid conflict_resolver + direct_sync conflict fields
            valid_toml = (
                _BASE_VALID_TOML.replace(
                    'judge = "agy_cli"',
                    'judge = "agy_cli"\nconflict_resolver = "agy_cli"',
                )
                + f"""
[direct_sync]
target_repo = "example-org/example-repo"
app_client_id = "Iv23liTest"
app_private_key_path = "{pem.as_posix()}"
auto_resolve_conflicts = true
conflict_max_files = 4
conflict_max_hunks = 10
conflict_protected_paths = ["src/consensus/", "src/validation.cpp"]
"""
            )
            cfg = load_config(_write_toml(root, valid_toml, "cr_ok.toml"))
            self.assertEqual(cfg.pipeline.conflict_resolver, "agy_cli")
            assert cfg.direct_sync is not None
            self.assertTrue(cfg.direct_sync.auto_resolve_conflicts)
            self.assertEqual(cfg.direct_sync.conflict_max_files, 4)
            self.assertEqual(cfg.direct_sync.conflict_max_hunks, 10)
            self.assertEqual(
                cfg.direct_sync.conflict_protected_paths,
                ("src/consensus/", "src/validation.cpp"),
            )

            # Invalid conflict_resolver / direct_sync conflict fields
            for label, bad in (
                (
                    "unknown_backend",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\nconflict_resolver = "missing_backend"',
                    ),
                ),
                (
                    "zero_max_files",
                    valid_toml.replace("conflict_max_files = 4", "conflict_max_files = 0"),
                ),
                (
                    "bool_max_hunks",
                    valid_toml.replace("conflict_max_hunks = 10", "conflict_max_hunks = true"),
                ),
                (
                    "empty_protected_item",
                    valid_toml.replace(
                        'conflict_protected_paths = ["src/consensus/", "src/validation.cpp"]',
                        'conflict_protected_paths = [""]',
                    ),
                ),
            ):
                with self.subTest(label=label):
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, bad, f"cr_bad_{label}.toml"))

    def test_post_review_config_validation_and_webhook_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Backward-compatible defaults
            cfg_def = load_config(_write_toml(root, _BASE_VALID_TOML, "pr_def.toml"))
            self.assertEqual(cfg_def.pipeline.post_review_auditor, "")
            self.assertEqual(cfg_def.pipeline.post_review_max_rounds, 6)
            self.assertEqual(cfg_def.pipeline.post_review_soft_timeout_s, 150.0)
            self.assertEqual(cfg_def.pipeline.post_review_hard_timeout_s, 210.0)
            self.assertEqual(cfg_def.pipeline.post_review_retain_reports, 100)
            self.assertIsNone(cfg_def.webhook)

            # Valid explicit [pipeline] post-review and [webhook] post-review settings
            valid_toml = (
                _BASE_VALID_TOML.replace(
                    'judge = "agy_cli"',
                    'judge = "agy_cli"\n'
                    'post_review_auditor = "agy_cli"\n'
                    "post_review_max_rounds = 5\n"
                    "post_review_soft_timeout_s = 120.0\n"
                    "post_review_hard_timeout_s = 180.0\n"
                    "post_review_retain_reports = 50",
                )
                + """
[webhook]
url = "https://discord.com/api/webhooks/1/primary"
url_env = "PRIMARY_WEBHOOK_URL"
post_review_url = "https://discord.com/api/webhooks/2/post-review/"
post_review_url_env = "POST_REVIEW_WEBHOOK_URL"
"""
            )
            cfg_ok = load_config(_write_toml(root, valid_toml, "pr_ok.toml"))
            self.assertEqual(cfg_ok.pipeline.post_review_auditor, "agy_cli")
            self.assertEqual(cfg_ok.pipeline.post_review_max_rounds, 5)
            self.assertEqual(cfg_ok.pipeline.post_review_soft_timeout_s, 120.0)
            self.assertEqual(cfg_ok.pipeline.post_review_hard_timeout_s, 180.0)
            self.assertEqual(cfg_ok.pipeline.post_review_retain_reports, 50)
            assert cfg_ok.webhook is not None
            self.assertEqual(
                cfg_ok.webhook.post_review_url,
                "https://discord.com/api/webhooks/2/post-review",
            )
            self.assertEqual(cfg_ok.webhook.post_review_url_env, "POST_REVIEW_WEBHOOK_URL")

            # Invalid post-review config cases
            bad_cases = [
                (
                    "unknown_post_review_auditor",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_auditor = "missing_backend"',
                    ),
                ),
                (
                    "zero_max_rounds",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_max_rounds = 0',
                    ),
                ),
                (
                    "bool_max_rounds",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_max_rounds = true',
                    ),
                ),
                (
                    "hard_lt_soft_timeout",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_soft_timeout_s = 200.0\npost_review_hard_timeout_s = 150.0',
                    ),
                ),
                (
                    "zero_soft_timeout",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_soft_timeout_s = 0.0',
                    ),
                ),
                (
                    "zero_retain_reports",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_retain_reports = 0',
                    ),
                ),
                (
                    "bool_retain_reports",
                    _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        'judge = "agy_cli"\npost_review_retain_reports = false',
                    ),
                ),
                (
                    "post_review_url_http",
                    _BASE_VALID_TOML + '\n[webhook]\npost_review_url = "http://discord.com/api/webhooks/1/a"\n',
                ),
                (
                    "post_review_url_userinfo",
                    _BASE_VALID_TOML + '\n[webhook]\npost_review_url = "https://u:p@discord.com/api/webhooks/1/a"\n',
                ),
                (
                    "post_review_url_env_inline",
                    _BASE_VALID_TOML + '\n[webhook]\npost_review_url_env = "https://discord.com/api/webhooks/1/a"\n',
                ),
            ]
            for label, content in bad_cases:
                with self.subTest(label=label):
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, content, f"pr_bad_{label}.toml"))

        # resolve_post_review_webhook_url precedence
        env = {
            "WEBHOOK_URL": "https://discord.com/api/webhooks/default",
            "PRIMARY_WEBHOOK_URL": "https://discord.com/api/webhooks/primary-env",
            "POST_REVIEW_WEBHOOK_URL": "https://discord.com/api/webhooks/post-env",
        }
        self.assertEqual(resolve_post_review_webhook_url(None, environ={}), "")
        self.assertEqual(
            resolve_post_review_webhook_url(None, environ=env),
            "https://discord.com/api/webhooks/default",
        )
        self.assertEqual(
            resolve_post_review_webhook_url(
                WebhookConfig(
                    url="https://discord.com/api/webhooks/primary-url",
                    url_env="PRIMARY_WEBHOOK_URL",
                    post_review_url="https://discord.com/api/webhooks/post-url",
                    post_review_url_env="POST_REVIEW_WEBHOOK_URL",
                ),
                environ=env,
            ),
            "https://discord.com/api/webhooks/post-url",
        )
        self.assertEqual(
            resolve_post_review_webhook_url(
                WebhookConfig(
                    url="https://discord.com/api/webhooks/primary-url",
                    url_env="PRIMARY_WEBHOOK_URL",
                    post_review_url="",
                    post_review_url_env="POST_REVIEW_WEBHOOK_URL",
                ),
                environ=env,
            ),
            "https://discord.com/api/webhooks/post-env",
        )
        self.assertEqual(
            resolve_post_review_webhook_url(
                WebhookConfig(
                    url="https://discord.com/api/webhooks/primary-url",
                    url_env="PRIMARY_WEBHOOK_URL",
                    post_review_url="",
                    post_review_url_env="UNSET_POST_ENV",
                ),
                environ=env,
            ),
            "https://discord.com/api/webhooks/primary-url",
        )
        self.assertEqual(
            resolve_post_review_webhook_url(
                WebhookConfig(
                    url="",
                    url_env="PRIMARY_WEBHOOK_URL",
                    post_review_url="",
                    post_review_url_env="UNSET_POST_ENV",
                ),
                environ=env,
            ),
            "https://discord.com/api/webhooks/primary-env",
        )

    def test_repro_verifier_config_defaults_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            cfg_def = load_config(_write_toml(root, _BASE_VALID_TOML, "repro_def.toml"))
            self.assertEqual(cfg_def.pipeline.audit_soft_timeout_s, 600.0)
            self.assertEqual(cfg_def.pipeline.audit_hard_timeout_s, 780.0)
            self.assertEqual(cfg_def.pipeline.judge_soft_timeout_s, 480.0)
            self.assertEqual(cfg_def.pipeline.judge_hard_timeout_s, 660.0)
            self.assertEqual(cfg_def.pipeline.test_soft_timeout_s, 540.0)
            self.assertEqual(cfg_def.pipeline.test_hard_timeout_s, 720.0)
            self.assertEqual(cfg_def.pipeline.repro_verifier, "")
            self.assertEqual(cfg_def.pipeline.repro_max_findings, 4)
            self.assertEqual(cfg_def.pipeline.repro_max_retries, 2)
            self.assertEqual(cfg_def.pipeline.repro_max_rounds, 6)
            self.assertEqual(cfg_def.pipeline.repro_soft_timeout_s, 450.0)
            self.assertEqual(cfg_def.pipeline.repro_hard_timeout_s, 630.0)
            self.assertEqual(cfg_def.pipeline.repro_total_budget_s, 2400.0)
            self.assertEqual(cfg_def.pipeline.repro_single_run_timeout_s, 180.0)
            self.assertEqual(cfg_def.pipeline.repro_reconcile_max_rounds, 4)

            valid_toml = _BASE_VALID_TOML.replace(
                'judge = "agy_cli"',
                'judge = "agy_cli"\n'
                'repro_verifier = "agy_cli"\n'
                "repro_max_findings = 3\n"
                "repro_max_retries = 0\n"
                "repro_max_rounds = 5\n"
                "repro_soft_timeout_s = 120.0\n"
                "repro_hard_timeout_s = 120.0\n"
                "repro_total_budget_s = 450.0\n"
                "repro_single_run_timeout_s = 150.0\n"
                "repro_reconcile_max_rounds = 3",
            )
            cfg_ok = load_config(_write_toml(root, valid_toml, "repro_ok.toml"))
            self.assertEqual(cfg_ok.pipeline.repro_verifier, "agy_cli")
            self.assertEqual(cfg_ok.pipeline.repro_max_findings, 3)
            self.assertEqual(cfg_ok.pipeline.repro_max_retries, 0)
            self.assertEqual(cfg_ok.pipeline.repro_max_rounds, 5)
            self.assertEqual(cfg_ok.pipeline.repro_soft_timeout_s, 120.0)
            self.assertEqual(cfg_ok.pipeline.repro_hard_timeout_s, 120.0)
            self.assertEqual(cfg_ok.pipeline.repro_total_budget_s, 450.0)
            self.assertEqual(cfg_ok.pipeline.repro_single_run_timeout_s, 150.0)
            self.assertEqual(cfg_ok.pipeline.repro_reconcile_max_rounds, 3)

            bad_cases = [
                ("unknown_repro_verifier", 'repro_verifier = "missing_backend"'),
                ("zero_max_findings", "repro_max_findings = 0"),
                ("bool_max_findings", "repro_max_findings = true"),
                ("neg_max_retries", "repro_max_retries = -1"),
                ("bool_max_retries", "repro_max_retries = false"),
                ("zero_max_rounds", "repro_max_rounds = 0"),
                ("hard_lt_soft", "repro_soft_timeout_s = 200.0\nrepro_hard_timeout_s = 150.0"),
                ("zero_total_budget", "repro_total_budget_s = 0.0"),
                ("zero_single_run", "repro_single_run_timeout_s = 0.0"),
                ("zero_reconcile_rounds", "repro_reconcile_max_rounds = 0"),
            ]
            for label, injection in bad_cases:
                with self.subTest(label=label):
                    bad_toml = _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        f'judge = "agy_cli"\n{injection}',
                    )
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, bad_toml, f"repro_bad_{label}.toml"))

    def test_conflict_auditor_config_defaults_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Defaults
            cfg_def = load_config(_write_toml(root, _BASE_VALID_TOML, "ca_def.toml"))
            self.assertEqual(cfg_def.pipeline.conflict_auditor, "")
            self.assertEqual(cfg_def.pipeline.conflict_audit_max_rounds, 4)
            self.assertEqual(cfg_def.pipeline.conflict_audit_soft_timeout_s, 90.0)
            self.assertEqual(cfg_def.pipeline.conflict_audit_hard_timeout_s, 150.0)
            self.assertEqual(cfg_def.pipeline.conflict_audit_max_per_cycle, 3)

            # Valid explicit values (including hard == soft boundary)
            valid_toml = _BASE_VALID_TOML.replace(
                'judge = "agy_cli"',
                'judge = "agy_cli"\n'
                'conflict_auditor = "agy_cli"\n'
                "conflict_audit_max_rounds = 6\n"
                "conflict_audit_soft_timeout_s = 120.0\n"
                "conflict_audit_hard_timeout_s = 120.0\n"
                "conflict_audit_max_per_cycle = 5",
            )
            cfg_ok = load_config(_write_toml(root, valid_toml, "ca_ok.toml"))
            self.assertEqual(cfg_ok.pipeline.conflict_auditor, "agy_cli")
            self.assertEqual(cfg_ok.pipeline.conflict_audit_max_rounds, 6)
            self.assertEqual(cfg_ok.pipeline.conflict_audit_soft_timeout_s, 120.0)
            self.assertEqual(cfg_ok.pipeline.conflict_audit_hard_timeout_s, 120.0)
            self.assertEqual(cfg_ok.pipeline.conflict_audit_max_per_cycle, 5)

            bad_cases = [
                ("unknown_conflict_auditor", 'conflict_auditor = "missing_backend"'),
                ("zero_max_rounds", "conflict_audit_max_rounds = 0"),
                ("bool_max_rounds", "conflict_audit_max_rounds = true"),
                ("zero_soft_timeout", "conflict_audit_soft_timeout_s = 0.0"),
                ("bool_soft_timeout", "conflict_audit_soft_timeout_s = false"),
                ("nan_soft_timeout", "conflict_audit_soft_timeout_s = nan"),
                ("zero_hard_timeout", "conflict_audit_hard_timeout_s = 0.0"),
                (
                    "hard_lt_soft",
                    "conflict_audit_soft_timeout_s = 160.0\nconflict_audit_hard_timeout_s = 150.0",
                ),
                ("zero_max_per_cycle", "conflict_audit_max_per_cycle = 0"),
                ("bool_max_per_cycle", "conflict_audit_max_per_cycle = true"),
            ]
            for label, injection in bad_cases:
                with self.subTest(label=label):
                    bad_toml = _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        f'judge = "agy_cli"\n{injection}',
                    )
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, bad_toml, f"ca_bad_{label}.toml"))

    def test_checklist_auditor_challenger_and_checklists_dir_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Defaults
            cfg_def = load_config(_write_toml(root, _BASE_VALID_TOML, "mr_def.toml"))
            self.assertEqual(cfg_def.pipeline.checklist_auditor, "")
            self.assertEqual(cfg_def.pipeline.checklist_max_rounds, 12)
            self.assertEqual(cfg_def.pipeline.checklist_soft_timeout_s, 480.0)
            self.assertEqual(cfg_def.pipeline.checklist_hard_timeout_s, 660.0)
            self.assertIsNone(cfg_def.pipeline.checklists_dir)
            self.assertEqual(cfg_def.pipeline.challenger, "")
            self.assertEqual(cfg_def.pipeline.challenger_max_rounds, 10)
            self.assertEqual(cfg_def.pipeline.challenger_soft_timeout_s, 480.0)
            self.assertEqual(cfg_def.pipeline.challenger_hard_timeout_s, 660.0)
            self.assertEqual(cfg_def.pipeline.challenger_reconcile_max_rounds, 6)

            # 2. Valid explicit values + valid checklists_dir with recognized <domain>.md
            cl_dir = root / "my_checklists"
            cl_dir.mkdir()
            (cl_dir / "README.example.md").write_text("# ignored\n", encoding="utf-8")
            (cl_dir / "consensus_script.md").write_text("# Private Consensus\n- Check SigOps.\n", encoding="utf-8")
            valid_toml = _BASE_VALID_TOML.replace(
                'judge = "agy_cli"',
                'judge = "agy_cli"\n'
                'checklist_auditor = "agy_cli"\n'
                "checklist_max_rounds = 14\n"
                "checklist_soft_timeout_s = 300.0\n"
                "checklist_hard_timeout_s = 300.0\n"
                f'checklists_dir = "{cl_dir.as_posix()}"\n'
                'challenger = "deepseek_api"\n'
                "challenger_max_rounds = 9\n"
                "challenger_soft_timeout_s = 250.0\n"
                "challenger_hard_timeout_s = 250.0\n"
                "challenger_reconcile_max_rounds = 5",
            )
            cfg_ok = load_config(_write_toml(root, valid_toml, "mr_ok.toml"))
            self.assertEqual(cfg_ok.pipeline.checklist_auditor, "agy_cli")
            self.assertEqual(cfg_ok.pipeline.checklist_max_rounds, 14)
            self.assertEqual(cfg_ok.pipeline.checklist_soft_timeout_s, 300.0)
            self.assertEqual(cfg_ok.pipeline.checklist_hard_timeout_s, 300.0)
            self.assertEqual(cfg_ok.pipeline.checklists_dir, cl_dir.resolve())
            self.assertEqual(cfg_ok.pipeline.challenger, "deepseek_api")
            self.assertEqual(cfg_ok.pipeline.challenger_max_rounds, 9)
            self.assertEqual(cfg_ok.pipeline.challenger_soft_timeout_s, 250.0)
            self.assertEqual(cfg_ok.pipeline.challenger_hard_timeout_s, 250.0)
            self.assertEqual(cfg_ok.pipeline.challenger_reconcile_max_rounds, 5)

            # 3. apply_pipeline_overrides supports setting and disabling checklist_auditor / challenger
            overridden = apply_pipeline_overrides(
                cfg_ok,
                checklist_auditor="deepseek_api",
                challenger="",
            )
            self.assertEqual(overridden.pipeline.checklist_auditor, "deepseek_api")
            self.assertEqual(overridden.pipeline.challenger, "")
            with self.assertRaises(ConfigError):
                apply_pipeline_overrides(cfg_ok, checklist_auditor="unknown_backend")
            with self.assertRaises(ConfigError):
                apply_pipeline_overrides(cfg_ok, challenger="unknown_backend")

            # 4. Fail-closed validation cases
            readme_only = root / "readme_only_cl"
            readme_only.mkdir()
            (readme_only / "README.example.md").write_text("# Example only\n", encoding="utf-8")

            empty_file_dir = root / "empty_file_cl"
            empty_file_dir.mkdir()
            (empty_file_dir / "general.md").write_bytes(b"")

            inside_clone = (root / "clone" / "sub_cl")
            inside_clone.mkdir(parents=True)
            (inside_clone / "general.md").write_text("# Inside clone\n- Bad\n", encoding="utf-8")

            base_with_local_clone = _BASE_VALID_TOML.replace(
                'clone_dir = "./clones/bitcoin"',
                f'clone_dir = "{(root / "clone").as_posix()}"',
            )

            bad_cases = [
                ("unknown_checklist_auditor", 'checklist_auditor = "nope"'),
                ("zero_checklist_rounds", "checklist_max_rounds = 0"),
                ("bool_checklist_rounds", "checklist_max_rounds = true"),
                ("checklist_hard_lt_soft", "checklist_soft_timeout_s = 500.0\nchecklist_hard_timeout_s = 400.0"),
                ("checklist_zero_soft", "checklist_soft_timeout_s = 0.0"),
                ("unknown_challenger", 'challenger = "nope"'),
                ("zero_challenger_rounds", "challenger_max_rounds = 0"),
                ("bool_challenger_rounds", "challenger_max_rounds = false"),
                ("challenger_hard_lt_soft", "challenger_soft_timeout_s = 500.0\nchallenger_hard_timeout_s = 400.0"),
                ("zero_challenger_reconcile", "challenger_reconcile_max_rounds = 0"),
                ("missing_checklists_dir", f'checklists_dir = "{(root / "missing_cl").as_posix()}"'),
                ("readme_only_checklists_dir", f'checklists_dir = "{readme_only.as_posix()}"'),
                ("empty_file_checklists_dir", f'checklists_dir = "{empty_file_dir.as_posix()}"'),
                ("inside_clone_checklists_dir", f'checklists_dir = "{inside_clone.as_posix()}"'),
                ("non_string_checklists_dir", "checklists_dir = 123"),
            ]
            for label, injection in bad_cases:
                with self.subTest(label=label):
                    bad_toml = base_with_local_clone.replace(
                        'judge = "agy_cli"',
                        f'judge = "agy_cli"\n{injection}',
                    )
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, bad_toml, f"mr_bad_{label}.toml"))

            # Symlinked checklists_dir rejected BEFORE resolve()
            with mock.patch("bitcoin_review_bot.config.is_symlink_or_reparse", return_value=True):
                with self.assertRaises(ConfigError):
                    load_config(_write_toml(root, valid_toml, "mr_bad_symlink.toml"))

            # Empty directory inside clone_dir must reject containment BEFORE calling validate_checklists_dir
            empty_inside_clone = root / "clone" / "empty_untrusted_sub"
            empty_inside_clone.mkdir(parents=True)
            inside_empty_toml = base_with_local_clone.replace(
                'judge = "agy_cli"',
                f'judge = "agy_cli"\nchecklists_dir = "{empty_inside_clone.as_posix()}"',
            )
            with mock.patch(
                "bitcoin_review_bot.config.validate_checklists_dir",
                side_effect=AssertionError("validate_checklists_dir must not read inside clone_dir"),
            ):
                with self.assertRaisesRegex(ConfigError, "strictly outside repository.clone_dir"):
                    load_config(_write_toml(root, inside_empty_toml, "mr_bad_inside_empty.toml"))

    def test_active_breaker_config_defaults_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Defaults
            cfg_def = load_config(_write_toml(root, _BASE_VALID_TOML, "ab_def.toml"))
            self.assertTrue(cfg_def.pipeline.active_breaker_enabled)
            self.assertEqual(cfg_def.pipeline.active_breaker, "")
            self.assertEqual(cfg_def.pipeline.active_breaker_max_probes, 2)
            self.assertEqual(cfg_def.pipeline.active_breaker_high_risk_max_probes, 3)
            self.assertEqual(cfg_def.pipeline.active_breaker_max_retries, 1)
            self.assertEqual(cfg_def.pipeline.active_breaker_max_rounds, 12)
            self.assertEqual(cfg_def.pipeline.active_breaker_soft_timeout_s, 480.0)
            self.assertEqual(cfg_def.pipeline.active_breaker_hard_timeout_s, 660.0)
            self.assertEqual(cfg_def.pipeline.active_breaker_total_budget_s, 1800.0)

            # 2. Explicit valid values + apply_pipeline_overrides
            valid_toml = _BASE_VALID_TOML.replace(
                'judge = "agy_cli"',
                'judge = "agy_cli"\n'
                "active_breaker_enabled = true\n"
                'active_breaker = "deepseek_api"\n'
                "active_breaker_max_probes = 3\n"
                "active_breaker_high_risk_max_probes = 4\n"
                "active_breaker_max_retries = 0\n"
                "active_breaker_max_rounds = 10\n"
                "active_breaker_soft_timeout_s = 300.0\n"
                "active_breaker_hard_timeout_s = 300.0\n"
                "active_breaker_total_budget_s = 900.0",
            )
            cfg_ok = load_config(_write_toml(root, valid_toml, "ab_ok.toml"))
            self.assertEqual(cfg_ok.pipeline.active_breaker, "deepseek_api")
            self.assertEqual(cfg_ok.pipeline.active_breaker_max_probes, 3)
            self.assertEqual(cfg_ok.pipeline.active_breaker_high_risk_max_probes, 4)
            self.assertEqual(cfg_ok.pipeline.active_breaker_max_retries, 0)
            self.assertEqual(cfg_ok.pipeline.active_breaker_max_rounds, 10)
            self.assertEqual(cfg_ok.pipeline.active_breaker_soft_timeout_s, 300.0)
            self.assertEqual(cfg_ok.pipeline.active_breaker_hard_timeout_s, 300.0)
            self.assertEqual(cfg_ok.pipeline.active_breaker_total_budget_s, 900.0)

            overridden = apply_pipeline_overrides(cfg_ok, active_breaker="agy_cli")
            self.assertEqual(overridden.pipeline.active_breaker, "agy_cli")
            fallback_reset = apply_pipeline_overrides(cfg_ok, active_breaker="")
            self.assertEqual(fallback_reset.pipeline.active_breaker, "")
            with self.assertRaises(ConfigError):
                apply_pipeline_overrides(cfg_ok, active_breaker="missing_backend")

            # 3. Validation failures
            bad_cases = [
                ("non_bool_enabled", 'active_breaker_enabled = "yes"'),
                ("unknown_backend", 'active_breaker = "missing_backend"'),
                ("zero_max_probes", "active_breaker_max_probes = 0"),
                ("bool_max_probes", "active_breaker_max_probes = true"),
                (
                    "high_risk_lt_max_probes",
                    "active_breaker_max_probes = 4\nactive_breaker_high_risk_max_probes = 3",
                ),
                ("neg_max_retries", "active_breaker_max_retries = -1"),
                ("bool_max_retries", "active_breaker_max_retries = false"),
                ("zero_max_rounds", "active_breaker_max_rounds = 0"),
                (
                    "hard_lt_soft",
                    "active_breaker_soft_timeout_s = 500.0\nactive_breaker_hard_timeout_s = 400.0",
                ),
                ("zero_total_budget", "active_breaker_total_budget_s = 0.0"),
            ]
            for label, injection in bad_cases:
                with self.subTest(label=label):
                    bad_toml = _BASE_VALID_TOML.replace(
                        'judge = "agy_cli"',
                        f'judge = "agy_cli"\n{injection}',
                    )
                    with self.assertRaises(ConfigError):
                        load_config(_write_toml(root, bad_toml, f"ab_bad_{label}.toml"))


if __name__ == "__main__":
    unittest.main()
