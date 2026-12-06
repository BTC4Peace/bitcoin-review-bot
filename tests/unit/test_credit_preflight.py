"""Unit tests for zero-token pre-audit credit/quota checks and `check-credits` CLI."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from bitcoin_review_bot import cli
from bitcoin_review_bot.backends.agy_cli import AgyCliBackend
from bitcoin_review_bot.backends.base import ReviewerBackend
from bitcoin_review_bot.backends.deepseek_api import DeepSeekApiBackend
from bitcoin_review_bot.config import (
    AuditWorkerConfig,
    BackendConfig,
    BotConfig,
    ConfigError,
    PipelineConfig,
    RepositoryConfig,
    load_config,
)
from bitcoin_review_bot.models import (
    PreflightResult,
    PullRequestInfo,
    StageRequest,
    StageResult,
    TokenUsage,
)
from bitcoin_review_bot.pipeline import (
    format_credit_report,
    run_preflight_checks,
    run_review_pipeline,
)

_SAMPLE_AGY_USAGE_JSON = json.dumps(
    {
        "conversation_id": "",
        "status": "SUCCESS",
        "response": "Gemini Models\tWeekly Limit Remaining\t89%\t2026-12-12T21:51:36Z\n",
        "duration_seconds": 0,
        "num_turns": 0,
        "usage": {"total_tokens": 0},
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "name": "Gemini Models",
                        "description": "Models within this group: Gemini 4 Neon, Gemini 4 Carbon",
                        "buckets": [
                            {
                                "id": "gemini-weekly",
                                "name": "Weekly Limit Remaining",
                                "window": "weekly",
                                "remaining_fraction": 0.89,
                                "reset_time": "2026-12-12T21:51:36Z",
                            },
                            {
                                "id": "gemini-5h",
                                "name": "Five Hour Limit Remaining",
                                "window": "5h",
                                "remaining_fraction": 0.64,
                                "reset_time": "2026-12-06T02:51:36Z",
                            },
                        ],
                    },
                    {
                        "name": "Claude and GPT models",
                        "description": "Models within this group: Claude Opus 5.5, Claude Sonnet 5.5",
                        "buckets": [
                            {
                                "id": "3p-weekly",
                                "name": "Weekly Limit Remaining",
                                "window": "weekly",
                                "remaining_fraction": 0.05,
                                "reset_time": "2026-12-11T00:00:00Z",
                            },
                            {
                                "id": "3p-5h",
                                "name": "Five Hour Limit Remaining",
                                "window": "5h",
                                "remaining_fraction": 0.20,
                                "reset_time": "2026-12-06T04:00:00Z",
                            },
                        ],
                    },
                ]
            },
        },
    }
)


class _DummyBackend(ReviewerBackend):
    def __init__(self, name: str, preflight: PreflightResult) -> None:
        super().__init__(name)
        self._preflight = preflight
        self.stage_calls = 0
        self.preflight_calls = 0

    def check_credits(self, *, force: bool = False) -> PreflightResult:
        self.preflight_calls += 1
        return self._preflight

    def run_stage(self, request: StageRequest) -> StageResult:
        self.stage_calls += 1
        return StageResult(
            stage_name=request.stage_name,
            backend_name=self.name,
            model="dummy-model",
            body="## 1. Summary\nOK\n\nTriage: routine",
            usage=TokenUsage(),
            elapsed_s=0.1,
            rounds_used=1,
            help_wanted=False,
            ok=True,
        )


def _make_fake_proc(stdout: str, stderr: str = "", returncode: int = 0) -> mock.MagicMock:
    proc = mock.MagicMock()
    proc.returncode = returncode
    proc.communicate.return_value = (stdout, stderr)
    proc.pid = 12345
    return proc


class TestCreditConfigValidation(unittest.TestCase):
    def _write_cfg(self, tmp: Path, backend_extra: str) -> Path:
        p = tmp / "config.toml"
        p.write_text(
            f"""
[repository]
owner_repo = "example/repo"
clone_dir = "./clone"
work_dir = "./work"

[pipeline]
audit_a = "deepseek_api"
audit_b = "agy_cli"
judge = "agy_cli"
fallback_on_failure = false

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-v4-pro"
api_key_env = "DEEPSEEK_API_KEY"
{backend_extra}

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-4-neon-high"
min_quota_5h = 0.30
min_quota_weekly = 0.10
use_g1_credits = false
""",
            encoding="utf-8",
        )
        return p

    def test_auto_enables_check_credits_when_floor_set(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = load_config(self._write_cfg(Path(td), "min_balance = 0.50"))
            ds = cfg.backends["deepseek_api"]
            agy = cfg.backends["agy_cli"]
            self.assertTrue(ds.check_credits)
            self.assertAlmostEqual(ds.min_balance, 0.50)
            self.assertTrue(agy.check_credits)
            self.assertAlmostEqual(agy.min_quota_5h, 0.30)
            self.assertAlmostEqual(agy.min_quota_weekly, 0.10)
            self.assertFalse(agy.use_g1_credits)

    def test_rejects_out_of_range_quota_fraction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(Path(td), "min_quota_5h = 1.5")
            with self.assertRaises(ConfigError):
                load_config(p)

    def test_rejects_negative_min_balance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_cfg(Path(td), "min_balance = -0.1")
            with self.assertRaises(ConfigError):
                load_config(p)


class TestDeepSeekCreditCheck(unittest.TestCase):
    def _backend(self, **kwargs: object) -> DeepSeekApiBackend:
        cfg = BackendConfig(
            name="deepseek_api",
            kind=str(kwargs.get("kind", "deepseek_api")),
            model="deepseek-v4-pro",
            api_url=str(kwargs.get("api_url", "https://api.deepseek.com/chat/completions")),
            api_key_env="DEEPSEEK_API_KEY",
            check_credits=bool(kwargs.get("check_credits", True)),
            min_balance=float(kwargs.get("min_balance", 0.50)),
        )
        return DeepSeekApiBackend("deepseek_api", cfg)

    def test_passes_above_floor(self) -> None:
        backend = self._backend(min_balance=0.50)
        payload = {
            "is_available": True,
            "balance_infos": [
                {
                    "currency": "USD",
                    "total_balance": "5.09",
                    "granted_balance": "0.00",
                    "topped_up_balance": "5.09",
                }
            ],
        }
        with (
            mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-test-secret-1234"}, clear=False),
            mock.patch("bitcoin_review_bot.backends.deepseek_api.get_json", return_value=payload) as m_get,
        ):
            res = backend.check_credits()
        self.assertTrue(res.ok)
        self.assertIn("5.09 USD", res.summary)
        self.assertEqual(m_get.call_args[0][0], "https://api.deepseek.com/user/balance")

    def test_fails_below_floor(self) -> None:
        backend = self._backend(min_balance=0.50)
        payload = {
            "is_available": True,
            "balance_infos": [{"currency": "USD", "total_balance": "0.49"}],
        }
        with (
            mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-test-secret-1234"}, clear=False),
            mock.patch("bitcoin_review_bot.backends.deepseek_api.get_json", return_value=payload),
        ):
            res = backend.check_credits()
        self.assertFalse(res.ok)
        self.assertIn("below configured floor", res.reason)

    def test_fails_when_is_available_false(self) -> None:
        backend = self._backend(min_balance=0.0)
        payload = {"is_available": False, "balance_infos": [{"currency": "USD", "total_balance": "0.00"}]}
        with (
            mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-test-secret-1234"}, clear=False),
            mock.patch("bitcoin_review_bot.backends.deepseek_api.get_json", return_value=payload),
        ):
            res = backend.check_credits()
        self.assertFalse(res.ok)
        self.assertIn("is_available=false", res.reason)

    def test_redacts_secret_on_http_error(self) -> None:
        backend = self._backend(min_balance=0.50)
        secret = "sk-super-secret-value-9999"
        with (
            mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": secret}, clear=False),
            mock.patch(
                "bitcoin_review_bot.backends.deepseek_api.get_json",
                side_effect=RuntimeError(f"HTTP 401 unauthorized key={secret}"),
            ),
        ):
            res = backend.check_credits()
        self.assertFalse(res.ok)
        self.assertNotIn(secret, res.reason)
        self.assertIn("[REDACTED]", res.reason)

    def test_skips_openai_compat(self) -> None:
        backend = self._backend(kind="openai_compat", api_url="https://example.invalid/v1/chat/completions")
        res = backend.check_credits(force=True)
        self.assertTrue(res.ok)
        self.assertIn("N/A", res.summary)


class TestAgyCreditCheck(unittest.TestCase):
    def _backend(
        self,
        *,
        model: str = "gemini-4-neon-high",
        min_5h: float = 0.30,
        min_weekly: float = 0.10,
        check_credits: bool = True,
        use_g1_credits: bool = False,
    ) -> AgyCliBackend:
        cfg = BackendConfig(
            name="agy_cli",
            kind="agy_cli",
            model=model,
            cli_path="agy",
            check_credits=check_credits,
            min_quota_5h=min_5h,
            min_quota_weekly=min_weekly,
            use_g1_credits=use_g1_credits,
        )
        return AgyCliBackend("agy_cli", cfg)

    def test_gemini_group_passes_above_floors(self) -> None:
        backend = self._backend(model="gemini-4-neon-high", min_5h=0.30, min_weekly=0.10)
        with mock.patch(
            "bitcoin_review_bot.backends.agy_cli.subprocess.Popen",
            return_value=_make_fake_proc(_SAMPLE_AGY_USAGE_JSON),
        ):
            res = backend.check_credits()
        self.assertTrue(res.ok)
        self.assertIn("Gemini Models", res.summary)
        self.assertIn("Claude and GPT models", res.details)
        self.assertIn("useG1Credits: false", res.details)

    def test_gemini_group_fails_when_5h_below_floor(self) -> None:
        backend = self._backend(model="gemini-4-neon-high", min_5h=0.70, min_weekly=0.10)
        with mock.patch(
            "bitcoin_review_bot.backends.agy_cli.subprocess.Popen",
            return_value=_make_fake_proc(_SAMPLE_AGY_USAGE_JSON),
        ):
            res = backend.check_credits()
        self.assertFalse(res.ok)
        self.assertIn("5h", res.reason)
        self.assertEqual(res.retry_after_utc, "2026-12-06T02:51:36Z")

    def test_claude_model_maps_to_3p_group(self) -> None:
        backend = self._backend(model="claude-opus-5.5", min_5h=0.30, min_weekly=0.10)
        with mock.patch(
            "bitcoin_review_bot.backends.agy_cli.subprocess.Popen",
            return_value=_make_fake_proc(_SAMPLE_AGY_USAGE_JSON),
        ):
            res = backend.check_credits()
        self.assertFalse(res.ok)
        self.assertIn("Claude and GPT models", res.reason)
        self.assertIn("weekly", res.reason)
        self.assertIn("5h", res.reason)

    def test_empty_groups_with_success_passes_gracefully(self) -> None:
        backend = self._backend()
        empty_resp = json.dumps({"status": "SUCCESS", "command": {"name": "usage", "data": {"groups": []}}})
        with mock.patch(
            "bitcoin_review_bot.backends.agy_cli.subprocess.Popen",
            return_value=_make_fake_proc(empty_resp),
        ):
            res = backend.check_credits()
        self.assertTrue(res.ok)

    def test_run_stage_writes_use_g1_credits_false_in_settings(self) -> None:
        backend = self._backend(use_g1_credits=False)
        captured_settings: dict[str, object] = {}

        def _fake_popen(cmd, **kwargs):  # type: ignore[no-untyped-def]
            idx = cmd.index("--settings")
            settings_file = Path(cmd[idx + 1])
            captured_settings.update(json.loads(settings_file.read_text(encoding="utf-8")))
            return _make_fake_proc("", stderr="stop", returncode=1)

        with tempfile.TemporaryDirectory() as td:
            req = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="sys",
                user_content="usr",
                repo_root=Path(td),
                work_dir=Path(td) / "work",
                max_rounds=2,
                soft_timeout_s=10.0,
                hard_timeout_s=20.0,
            )
            with mock.patch("bitcoin_review_bot.backends.agy_cli.subprocess.Popen", side_effect=_fake_popen):
                backend.run_stage(req)
        self.assertIn("useG1Credits", captured_settings)
        self.assertFalse(captured_settings["useG1Credits"])


class TestPipelinePreflightAndCli(unittest.TestCase):
    def _bot_config(self, tmp: Path, *, fallback: bool = False) -> BotConfig:
        return BotConfig(
            repository=RepositoryConfig(
                owner_repo="example/repo",
                clone_dir=tmp / "clone",
                work_dir=tmp / "work",
            ),
            pipeline=PipelineConfig(
                audit_a="deepseek_api",
                audit_b="agy_cli",
                judge="agy_cli",
                fallback_on_failure=fallback,
            ),
            backends={
                "deepseek_api": BackendConfig(
                    name="deepseek_api",
                    kind="deepseek_api",
                    model="deepseek-v4-pro",
                    check_credits=True,
                    min_balance=0.50,
                ),
                "agy_cli": BackendConfig(
                    name="agy_cli",
                    kind="agy_cli",
                    model="gemini-4-neon-high",
                    check_credits=True,
                    min_quota_5h=0.30,
                    min_quota_weekly=0.10,
                ),
            },
        )

    def test_pipeline_aborts_before_spending_tokens_when_one_backend_fails_strict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = self._bot_config(Path(td), fallback=False)
            ds = _DummyBackend("deepseek_api", PreflightResult("deepseek_api", True, summary="5.00 USD"))
            agy = _DummyBackend("agy_cli", PreflightResult("agy_cli", False, reason="5h quota 12% < 30%"))
            pr = PullRequestInfo(
                number=42,
                title="Test PR",
                url="https://example.invalid/42",
                base_ref="master",
                head_ref="feat",
                base_sha="a" * 40,
                head_sha="b" * 40,
                is_cross_repository=False,
            )
            res = run_review_pipeline(
                cfg,
                pr,
                backend_overrides={"deepseek_api": ds, "agy_cli": agy},
                sync_clone=False,
            )
            self.assertFalse(res.ok)
            self.assertTrue(res.preflight_failed)
            self.assertEqual(ds.stage_calls, 0)
            self.assertEqual(agy.stage_calls, 0)
            self.assertEqual(ds.preflight_calls, 1)
            self.assertEqual(agy.preflight_calls, 1)

    def test_format_credit_report_and_cli_no_gh_token_needed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.toml"
            cfg_path.write_text(
                """
[repository]
owner_repo = "example/repo"
clone_dir = "./clone"
work_dir = "./work"

[pipeline]
audit_a = "deepseek_api"
audit_b = "agy_cli"
judge = "agy_cli"
fallback_on_failure = false

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-v4-pro"
min_balance = 0.50

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-4-neon-high"
min_quota_5h = 0.30
min_quota_weekly = 0.10
""",
                encoding="utf-8",
            )
            fake_results = [
                PreflightResult("deepseek_api", True, summary="5.09 USD (min 0.50)"),
                PreflightResult("agy_cli", False, summary="Gemini Models: 5h 22%", reason="5h below 30%"),
            ]
            buf = io.StringIO()
            env_without_gh = {k: v for k, v in os.environ.items() if k != "GH_TOKEN"}
            env_without_gh["BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER"] = "1"
            with (
                mock.patch.dict(os.environ, env_without_gh, clear=True),
                mock.patch("bitcoin_review_bot.cli.run_preflight_checks", return_value=(False, fake_results)),
                redirect_stdout(buf),
            ):
                rc = cli.main(["--config", str(cfg_path), "check-credits"])
            self.assertEqual(rc, 1)
            out = buf.getvalue()
            self.assertIn("PAUSED", out)
            self.assertIn("5.09 USD", out)
            self.assertIn("5h below 30%", out)

            cfg = load_config(cfg_path)
            report_ok = format_credit_report(cfg, [fake_results[0]], True)
            self.assertIn("Overall Status: READY", report_ok)

    def test_preflight_checks_test_auditor_and_audit_worker_and_formats_report(self) -> None:
        class _FakeWorkerClient:
            def __init__(self, res: PreflightResult) -> None:
                self._res = res

            def check_health(self) -> PreflightResult:
                return self._res

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_closed = BotConfig(
                repository=RepositoryConfig(
                    owner_repo="example/repo",
                    clone_dir=root / "clone",
                    work_dir=root / "work",
                ),
                pipeline=PipelineConfig(
                    audit_a="deepseek_api",
                    audit_b="agy_cli",
                    judge="agy_cli",
                    test_auditor="test_agy",
                    fallback_on_failure=False,
                ),
                backends={
                    "deepseek_api": BackendConfig(name="deepseek_api", kind="deepseek_api", model="ds"),
                    "agy_cli": BackendConfig(name="agy_cli", kind="agy_cli", model="gem"),
                    "test_agy": BackendConfig(name="test_agy", kind="agy_cli", model="gem-test"),
                },
                audit_worker=AuditWorkerConfig(url="http://127.0.0.1:8787", fail_open=False),
            )
            overrides = {
                "deepseek_api": _DummyBackend("deepseek_api", PreflightResult("deepseek_api", True, summary="5.00 USD")),
                "agy_cli": _DummyBackend("agy_cli", PreflightResult("agy_cli", True, summary="OK")),
                "test_agy": _DummyBackend("test_agy", PreflightResult("test_agy", True, summary="OK")),
            }

            # 1. Fail-closed worker indexing -> overall_ok=False
            ok_closed, res_closed = run_preflight_checks(
                cfg_closed,
                backend_overrides=overrides,
                worker_client=_FakeWorkerClient(  # type: ignore[arg-type]
                    PreflightResult("audit_worker", False, summary="indexing", reason="building index")
                ),
            )
            self.assertFalse(ok_closed)
            self.assertEqual([r.backend_name for r in res_closed], ["deepseek_api", "agy_cli", "test_agy", "audit_worker"])

            # Report includes Test Auditor role and renders audit_worker cleanly without custom/model=default
            report = format_credit_report(cfg_closed, res_closed, ok_closed)
            self.assertIn("roles: Test Auditor", report)
            self.assertIn("worker (static+rag)", report)
            self.assertNotIn("custom, model=default", report)

            # 2. Fail-open worker unavailable -> overall_ok=True
            cfg_open = BotConfig(
                repository=cfg_closed.repository,
                pipeline=cfg_closed.pipeline,
                backends=cfg_closed.backends,
                audit_worker=AuditWorkerConfig(url="http://127.0.0.1:8787", fail_open=True),
            )
            ok_open, _ = run_preflight_checks(
                cfg_open,
                backend_overrides=overrides,
                worker_client=_FakeWorkerClient(  # type: ignore[arg-type]
                    PreflightResult("audit_worker", False, summary="unavailable", reason="conn refused")
                ),
            )
            self.assertTrue(ok_open)

            # 3. Failing test_auditor backend when fallback_on_failure=False -> overall_ok=False
            overrides_test_fail = dict(overrides)
            overrides_test_fail["test_agy"] = _DummyBackend(
                "test_agy",
                PreflightResult("test_agy", False, reason="quota exhausted"),
            )
            ok_test_fail, _ = run_preflight_checks(
                cfg_open,
                backend_overrides=overrides_test_fail,
                worker_client=_FakeWorkerClient(  # type: ignore[arg-type]
                    PreflightResult("audit_worker", True, summary="ready (100 bugs)")
                ),
            )
            self.assertFalse(ok_test_fail)


if __name__ == "__main__":
    unittest.main()
