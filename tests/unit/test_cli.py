"""Unit tests for bitcoin_review_bot.cli and bitcoin_review_bot.__main__."""

from __future__ import annotations

import io
import json
import os
import runpy
import signal
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.cli import _cmd_poll_loop, _collect_known_secrets, build_parser, main
from bitcoin_review_bot.config import load_config
from bitcoin_review_bot.lock import LockBusyError
from bitcoin_review_bot.models import PipelineResult, PostReviewReport, PullRequestInfo, TokenUsage


def _write_test_config(root: Path) -> Path:
    cfg_path = root / "config.toml"
    cfg_path.write_text(
        f"""
[repository]
owner_repo = "example-owner/bitcoin-fork"
clone_dir = "{(root / 'clone').as_posix()}"
work_dir = "{(root / 'work').as_posix()}"
github_token_env = "GH_TOKEN"

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-reasoner"
api_url = "https://api.deepseek.com/chat/completions"
api_key_env = "DEEPSEEK_API_KEY"

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-neon"
cli_path = "agy"
sandbox = true
""",
        encoding="utf-8",
    )
    return cfg_path


def _make_pr(
    number: int,
    *,
    is_cross_repository: bool = False,
    labels: tuple[str, ...] = ("needs-audit",),
    base_sha: str = "1111111",
    head_sha: str = "2222222",
) -> PullRequestInfo:
    return PullRequestInfo(
        number=number,
        title=f"PR #{number}",
        url=f"https://github.com/example-owner/bitcoin-fork/pull/{number}",
        base_ref="review/base-1",
        head_ref="review/merge-1",
        base_sha=base_sha,
        head_sha=head_sha,
        is_cross_repository=is_cross_repository,
        labels=labels,
    )


class CliTests(unittest.TestCase):
    def test_help_and_parser_validation(self) -> None:
        parser = build_parser()
        help_text = parser.format_help()
        for sub in ("poll-once", "review-pr"):
            self.assertIn(sub, help_text)
        self.assertNotIn("watch", help_text)

        stdout_buf = io.StringIO()
        with mock.patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        for sub in ("poll-once", "review-pr"):
            self.assertIn(sub, stdout_buf.getvalue())

        stdout_poll = io.StringIO()
        with mock.patch("sys.stdout", stdout_poll):
            with self.assertRaises(SystemExit) as cm_poll:
                main(["--config", "cfg.toml", "poll-once", "--help"])
        self.assertEqual(cm_poll.exception.code, 0)
        self.assertIn("--interval", stdout_poll.getvalue())

        stderr_buf = io.StringIO()
        with mock.patch("sys.stderr", stderr_buf):
            with self.assertRaises(SystemExit) as cm2:
                main(["poll-once"])
        self.assertNotEqual(cm2.exception.code, 0)

        with mock.patch("sys.stderr", stderr_buf):
            with self.assertRaises(SystemExit) as cm3:
                main(["--config", "cfg.toml", "unknown-cmd"])
        self.assertNotEqual(cm3.exception.code, 0)

    def test_missing_config_and_missing_github_token_fail_upfront(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stderr_buf = io.StringIO()
            with mock.patch("sys.stderr", stderr_buf):
                rc = main(["--config", str(root / "missing.toml"), "poll-once"])
            self.assertNotEqual(rc, 0)
            self.assertIn("Configuration error", stderr_buf.getvalue())

            cfg_path = _write_test_config(root)
            stderr_buf2 = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("sys.stderr", stderr_buf2),
            ):
                rc2 = main(["--config", str(cfg_path), "poll-once"])
            self.assertNotEqual(rc2, 0)
            self.assertIn("GH_TOKEN", stderr_buf2.getvalue())

    def test_poll_once_happy_path_skips_malformed_and_orders_comment_before_labels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            prs = [
                _make_pr(10, is_cross_repository=True),
                _make_pr(11, base_sha="not-a-sha!", head_sha="also-bad!"),
                _make_pr(12, labels=("needs-audit",)),
            ]
            call_order: list[tuple[str, object]] = []

            def _fake_pipeline(cfg, pr, **_kwargs):  # noqa: ANN001
                call_order.append(("pipeline", pr.number))
                return PipelineResult(pr_number=pr.number, final_markdown="Clean review", help_wanted=True, ok=True)

            def _fake_comment(repo, num, body, *, token_env="GH_TOKEN"):  # noqa: ANN001
                call_order.append(("comment", num, body))

            def _fake_labels(repo, num, *, add=(), remove=(), token_env="GH_TOKEN"):  # noqa: ANN001
                call_order.append(("labels", num, list(add), list(remove)))

            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=prs),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", side_effect=_fake_pipeline),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment", side_effect=_fake_comment),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels", side_effect=_fake_labels),
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(cfg_path), "poll-once"])

            self.assertEqual(rc, 0)
            self.assertEqual(
                call_order,
                [
                    ("pipeline", 12),
                    ("comment", 12, "Clean review"),
                    ("labels", 12, ["audited", "help wanted"], ["needs-audit"]),
                ],
            )
            self.assertIn("skipping malformed PR #11", stderr_buf.getvalue())

    def test_poll_once_comment_failure_preserves_queue_label_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            pr = _make_pr(21)
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GH_TOKEN": "ghp_cli_secret_9876",
                        "DEEPSEEK_API_KEY": "sk-cli-secret-5432",
                        "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
                    },
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[pr]),
                mock.patch(
                    "bitcoin_review_bot.cli.run_review_pipeline",
                    return_value=PipelineResult(pr_number=21, final_markdown="Review", ok=True),
                ),
                mock.patch(
                    "bitcoin_review_bot.cli.post_pr_comment",
                    side_effect=RuntimeError("HTTP 500 token=ghp_cli_secret_9876 key=sk-cli-secret-5432"),
                ),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as mock_labels,
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(cfg_path), "poll-once"])

            self.assertNotEqual(rc, 0)
            mock_labels.assert_not_called()
            self.assertNotIn("ghp_cli_secret_9876", stderr_buf.getvalue())
            self.assertNotIn("sk-cli-secret-5432", stderr_buf.getvalue())
            self.assertIn("[REDACTED]", stderr_buf.getvalue())

    def test_poll_once_pipeline_failure_and_lock_busy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            pr = _make_pr(31)

            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[pr]),
                mock.patch(
                    "bitcoin_review_bot.cli.run_review_pipeline",
                    return_value=PipelineResult(pr_number=31, ok=False, error="all stages failed"),
                ),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as mock_comment,
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as mock_labels,
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(cfg_path), "poll-once"])
            self.assertNotEqual(rc, 0)
            mock_comment.assert_not_called()
            mock_labels.assert_not_called()

            # Busy lock exits 0 without hitting GitHub
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.FileLock.acquire", side_effect=LockBusyError("busy")),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs") as mock_list,
                mock.patch("sys.stderr", io.StringIO()),
            ):
                rc_busy = main(["--config", str(cfg_path), "poll-once"])
            self.assertEqual(rc_busy, 0)
            mock_list.assert_not_called()

    def test_poll_once_interval_validation_loop_sigint_and_worker_thread_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))

            # Non-positive / non-finite --interval rejected with exit code 2
            for bad_interval in ("0", "-5", "nan", "inf"):
                stderr_buf = io.StringIO()
                with (
                    mock.patch.dict(
                        os.environ,
                        {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                        clear=False,
                    ),
                    mock.patch("sys.stderr", stderr_buf),
                ):
                    rc_bad = main(["--config", str(cfg_path), "poll-once", "--interval", bad_interval])
                self.assertEqual(rc_bad, 2)
                self.assertIn("--interval", stderr_buf.getvalue())

            # Main-thread SIGINT stops continuous loop cleanly in < 1s and restores handler
            poll_calls = 0
            second_poll = threading.Event()

            def _fake_list(*args, **kwargs):  # noqa: ANN001
                nonlocal poll_calls
                poll_calls += 1
                if poll_calls >= 2:
                    second_poll.set()
                return []

            def _trigger_sigint() -> None:
                if second_poll.wait(3.0):
                    time.sleep(0.05)
                    signal.raise_signal(signal.SIGINT)

            orig_sigint = signal.getsignal(signal.SIGINT)
            sig_thread = threading.Thread(target=_trigger_sigint, daemon=True)
            sig_thread.start()
            t0 = time.monotonic()
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", side_effect=_fake_list),
            ):
                rc = main(["--config", str(cfg_path), "poll-once", "--interval", "0.05"])
            elapsed = time.monotonic() - t0
            sig_thread.join(2.0)

            self.assertEqual(rc, 0)
            self.assertGreaterEqual(poll_calls, 2)
            self.assertLess(elapsed, 2.0)
            self.assertIs(signal.getsignal(signal.SIGINT), orig_sigint)

            # Safe on a worker thread (no signal.signal ValueError) with explicit stop_event
            cfg = load_config(cfg_path)
            worker_stop = threading.Event()
            worker_polls = 0

            def _worker_list(*args, **kwargs):  # noqa: ANN001
                nonlocal worker_polls
                worker_polls += 1
                if worker_polls >= 2:
                    worker_stop.set()
                return []

            worker_rc: list[int] = []
            with mock.patch("bitcoin_review_bot.cli.list_pending_prs", side_effect=_worker_list):
                t = threading.Thread(
                    target=lambda: worker_rc.append(
                        _cmd_poll_loop(cfg, 0.02, secrets=(), stop_event=worker_stop)
                    )
                )
                t.start()
                t.join(timeout=5.0)
            self.assertEqual(worker_rc, [0])
            self.assertGreaterEqual(worker_polls, 2)

    def test_review_pr_refuses_cross_repo_and_accepts_same_repo_without_queue_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))

            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=_make_pr(40, is_cross_repository=True)),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline") as mock_pipe,
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(cfg_path), "review-pr", "40"])
            self.assertNotEqual(rc, 0)
            self.assertRegex(stderr_buf.getvalue(), r"(?i)cross|fork|isCrossRepository")
            mock_pipe.assert_not_called()

            # Same-repo PR without queue_label still reviews and omits queue_label from remove
            same_pr = _make_pr(41, is_cross_repository=False, labels=())
            with (
                mock.patch.dict(
                    os.environ,
                    {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=same_pr),
                mock.patch(
                    "bitcoin_review_bot.cli.run_review_pipeline",
                    return_value=PipelineResult(pr_number=41, final_markdown="OK", help_wanted=False, ok=True),
                ),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as mock_comment,
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as mock_labels,
            ):
                rc_ok = main(["--config", str(cfg_path), "review-pr", "41"])
            self.assertEqual(rc_ok, 0)
            mock_comment.assert_called_once()
            mock_labels.assert_called_once_with(
                "example-owner/bitcoin-fork",
                41,
                add=["audited"],
                remove=[],
                token_env="GH_TOKEN",
            )

    def test_cli_stage_role_overrides_before_and_after_subcommand_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            pr = _make_pr(55, labels=("needs-audit",))
            seen_pipelines: list[tuple[str, str, str, str, str]] = []

            def _capture_pipeline(cfg, pr_obj, **_kwargs):  # noqa: ANN001
                seen_pipelines.append(
                    (
                        cfg.pipeline.audit_a,
                        cfg.pipeline.audit_b,
                        cfg.pipeline.judge,
                        cfg.pipeline.checklist_auditor,
                        cfg.pipeline.challenger,
                    )
                )
                return PipelineResult(pr_number=pr_obj.number, final_markdown="OK", ok=True)

            env = {"GH_TOKEN": "ghp_cli_test_12345", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", side_effect=_capture_pipeline),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment"),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels"),
            ):
                # Override after subcommand: DeepSeek Audit A, Gemini Audit B, DeepSeek Judge, Checklist + Challenger enabled
                rc1 = main(
                    [
                        "--config",
                        str(cfg_path),
                        "review-pr",
                        "55",
                        "--judge",
                        "deepseek_api",
                        "--checklist-auditor",
                        "agy_cli",
                        "--challenger",
                        "deepseek_api",
                    ]
                )
                # Override before subcommand: swap A and B, DeepSeek Judge, explicit empty disable
                rc2 = main(
                    [
                        "--config",
                        str(cfg_path),
                        "--audit-a",
                        "agy_cli",
                        "--audit-b",
                        "deepseek_api",
                        "--judge",
                        "deepseek_api",
                        "--checklist-auditor",
                        "",
                        "--challenger",
                        "agy_cli",
                        "review-pr",
                        "55",
                    ]
                )
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(
                seen_pipelines,
                [
                    ("deepseek_api", "agy_cli", "deepseek_api", "agy_cli", "deepseek_api"),
                    ("agy_cli", "deepseek_api", "deepseek_api", "", "agy_cli"),
                ],
            )

            # Unknown backend override fails fast with exit code 2
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr") as mock_get_pr,
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc_bad = main(["--config", str(cfg_path), "review-pr", "55", "--judge", "no_such_ai"])
            self.assertEqual(rc_bad, 2)
            self.assertIn("--judge", stderr_buf.getvalue())
            mock_get_pr.assert_not_called()

            # Unsupported backend kind on active role fails fast with exit code 2
            bad_kind_cfg = root / "bad_kind.toml"
            bad_kind_cfg.write_text(
                cfg_path.read_text(encoding="utf-8")
                + '\n[backends.future_ai]\nkind = "grok_cli"\nmodel = "grok-3"\n',
                encoding="utf-8",
            )
            stderr_buf2 = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr") as mock_get_pr2,
                mock.patch("sys.stderr", stderr_buf2),
            ):
                rc_kind = main(["--config", str(bad_kind_cfg), "review-pr", "55", "--judge", "future_ai"])
            self.assertEqual(rc_kind, 2)
            self.assertIn("unsupported kind", stderr_buf2.getvalue().lower())
            mock_get_pr2.assert_not_called()

    def test_poll_once_logs_timestamped_progress_for_empty_and_audited_runs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            env = {
                "GH_TOKEN": "ghp_cli_log_secret_9999",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stdout_empty = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[]),
                mock.patch("sys.stdout", stdout_empty),
            ):
                rc0 = main(["--config", str(cfg_path), "poll-once"])
            self.assertEqual(rc0, 0)
            self.assertRegex(stdout_empty.getvalue(), r"\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] Poll complete: no pending")

            stdout_pr = io.StringIO()
            pr = _make_pr(77, labels=("needs-audit",))
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[pr]),
                mock.patch(
                    "bitcoin_review_bot.cli.run_review_pipeline",
                    return_value=PipelineResult(pr_number=77, final_markdown="OK", help_wanted=True, ok=True),
                ),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment"),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels"),
                mock.patch("sys.stdout", stdout_pr),
            ):
                rc1 = main(["--config", str(cfg_path), "poll-once"])
            self.assertEqual(rc1, 0)
            out = stdout_pr.getvalue()
            self.assertIn("Found 1 pending", out)
            self.assertIn("Reviewing PR #77", out)
            self.assertIn("PR #77: posted review comment and updated labels (+audited, +help wanted, -needs-audit).", out)
            self.assertNotIn("ghp_cli_log_secret_9999", out)

    def test_sync_upstream_cli_flags_interval_since_max_prs_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8")
                + f"""
[direct_sync]
target_repo = "example-org/example-repo"
app_client_id = "Iv23liCliTest"
app_private_key_path = "{pem.as_posix()}"
""",
                encoding="utf-8",
            )
            env = {
                "GH_TOKEN": "ghp_cli_sync_test_1234",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }

            # Reject invalid --interval values with exit code 2
            for bad_interval in ("0", "-2", "nan", "inf"):
                stderr_buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, env, clear=False),
                    mock.patch("sys.stderr", stderr_buf),
                ):
                    rc_bad = main(["--config", str(cfg_path), "sync-upstream", "--interval", bad_interval])
                self.assertEqual(rc_bad, 2)
                self.assertIn("--interval", stderr_buf.getvalue())

            # Forward --since, --max-prs, and --dry-run to run_direct_sync_cycle
            captured: list[dict[str, object]] = []

            def _fake_sync(cfg, *, since_sha="", max_prs=None, dry_run=False, secrets=()):  # noqa: ANN001
                captured.append({"since_sha": since_sha, "max_prs": max_prs, "dry_run": dry_run})
                return True

            since40 = "a" * 40
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.run_direct_sync_cycle", side_effect=_fake_sync),
            ):
                rc_ok = main(
                    [
                        "--config",
                        str(cfg_path),
                        "sync-upstream",
                        "--since",
                        since40,
                        "--max-prs",
                        "2",
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(captured, [{"since_sha": since40, "max_prs": 2, "dry_run": True}])

            # Reject bad --since SHA (via ConfigError -> exit code 2)
            stderr_since = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=("a" * 40, "b" * 40)),
                mock.patch("sys.stderr", stderr_since),
            ):
                rc_since = main(["--config", str(cfg_path), "sync-upstream", "--since", "not-a-sha"])
            self.assertEqual(rc_since, 2)
            self.assertIn("--since", stderr_since.getvalue())

    def test_dunder_main_executes_cli(self) -> None:
        stdout_buf = io.StringIO()
        with (
            mock.patch("sys.argv", ["bitcoin_review_bot", "--help"]),
            mock.patch("sys.stdout", stdout_buf),
        ):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_module("bitcoin_review_bot", run_name="__main__")
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("poll-once", stdout_buf.getvalue())

    def test_validates_test_auditor_backend_kind_and_collects_worker_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            token_file = root / "worker_creds.json"
            token_file.write_text(json.dumps({"apiKey": "worker-file-secret-1234"}), encoding="utf-8")

            bad_test_cfg = root / "bad_test_auditor.toml"
            bad_test_cfg.write_text(
                cfg_path.read_text(encoding="utf-8").replace(
                    'github_token_env = "GH_TOKEN"',
                    'github_token_env = "GH_TOKEN"\n\n[pipeline]\ntest_auditor = "future_test_ai"',
                )
                + '\n[backends.future_test_ai]\nkind = "grok_cli"\nmodel = "grok-3"\n',
                encoding="utf-8",
            )
            env = {
                "GH_TOKEN": "ghp_cli_test_12345",
                "AUDIT_WORKER_TOKEN": "worker-env-secret-5678",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(bad_test_cfg), "check-credits"])
            self.assertEqual(rc, 2)
            self.assertIn("pipeline.test_auditor", stderr_buf.getvalue())
            self.assertIn("unsupported kind", stderr_buf.getvalue().lower())

            worker_cfg_path = root / "worker_secrets.toml"
            worker_cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8")
                + f'\n[audit_worker]\nurl = "http://127.0.0.1:8787"\ntoken_file = "{token_file.as_posix()}"\ntoken_env = "AUDIT_WORKER_TOKEN"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, env, clear=False):
                loaded = load_config(worker_cfg_path)
                collected = _collect_known_secrets(loaded, "ghp_cli_test_12345")
            self.assertIn("worker-file-secret-1234", collected)
            self.assertIn("worker-env-secret-5678", collected)

            # Missing token_file must not raise
            token_file.unlink()
            with mock.patch.dict(os.environ, env, clear=False):
                collected_after_unlink = _collect_known_secrets(loaded, "ghp_cli_test_12345")
            self.assertIn("worker-env-secret-5678", collected_after_unlink)

    def test_review_pr_skips_help_wanted_label_when_blank(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8").replace(
                    'owner_repo = "example-owner/bitcoin-fork"',
                    'owner_repo = "example-owner/bitcoin-fork"\nreviewed_label = ""\nhelp_wanted_label = ""',
                ),
                encoding="utf-8",
            )
            env = {
                "GH_TOKEN": "ghp_cli_blank_hw_1234",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            pr = PullRequestInfo(
                number=77,
                title="Test blank help wanted label",
                url="https://github.com/example-owner/bitcoin-fork/pull/77",
                base_ref="master",
                head_ref="pr-77",
                base_sha="a" * 40,
                head_sha="b" * 40,
                is_cross_repository=False,
                labels=(),
            )
            pipe_res = PipelineResult(
                pr_number=77,
                final_markdown="Audit body\n\nTriage: help-wanted\n",
                help_wanted=True,
                ok=True,
            )
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=pipe_res),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as mock_post,
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as mock_labels,
            ):
                rc = main(["--config", str(cfg_path), "review-pr", "77"])
            self.assertEqual(rc, 0)
            mock_post.assert_called_once()
            mock_labels.assert_not_called()

    def test_post_review_backend_validation_secret_redaction_and_fail_open_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)

            # 1. Unsupported backend kind on pipeline.post_review_auditor fails fast with exit code 2
            bad_pr_cfg = root / "bad_post_review.toml"
            bad_pr_cfg.write_text(
                cfg_path.read_text(encoding="utf-8").replace(
                    'github_token_env = "GH_TOKEN"',
                    'github_token_env = "GH_TOKEN"\n\n[pipeline]\npost_review_auditor = "future_post_ai"',
                )
                + '\n[backends.future_post_ai]\nkind = "grok_cli"\nmodel = "grok-3"\n',
                encoding="utf-8",
            )
            env = {
                "GH_TOKEN": "ghp_cli_test_12345",
                "WEBHOOK_URL": "https://discord.com/api/webhooks/111/primary-secret-tok",
                "POST_REVIEW_WEBHOOK_URL": "https://discord.com/api/webhooks/222/post-review-secret-tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stderr_bad = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("sys.stderr", stderr_bad),
            ):
                rc_bad = main(["--config", str(bad_pr_cfg), "check-credits"])
            self.assertEqual(rc_bad, 2)
            self.assertIn("pipeline.post_review_auditor", stderr_bad.getvalue())
            self.assertIn("unsupported kind", stderr_bad.getvalue().lower())

            # 2. _collect_known_secrets includes primary and post-review webhook URLs
            wh_cfg = root / "wh_cfg.toml"
            wh_cfg.write_text(
                cfg_path.read_text(encoding="utf-8")
                + '\n[pipeline]\npost_review_auditor = "agy_cli"\n'
                + '\n[webhook]\nurl_env = "WEBHOOK_URL"\npost_review_url_env = "POST_REVIEW_WEBHOOK_URL"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, env, clear=False):
                loaded_wh = load_config(wh_cfg)
                collected = _collect_known_secrets(loaded_wh, "ghp_cli_test_12345")
            self.assertIn("https://discord.com/api/webhooks/111/primary-secret-tok", collected)
            self.assertIn("https://discord.com/api/webhooks/222/post-review-secret-tok", collected)

            # 3. _process_pr runs post-review strictly after comment + labels, even when primary WEBHOOK_URL is unset
            pr = _make_pr(88, labels=("needs-audit",))
            pipe_res = PipelineResult(
                pr_number=88,
                final_markdown="> **Risk:** Low | **Triage:** `routine`\n\nTriage: routine",
                help_wanted=False,
                ok=True,
            )
            call_order: list[str] = []
            sent_embeds: list[dict[str, object]] = []

            def _fake_comment(*_a, **_kw):  # noqa: ANN001
                call_order.append("comment")

            def _fake_labels(*_a, **_kw):  # noqa: ANN001
                call_order.append("labels")

            def _fake_post_review(cfg_arg, **kwargs):  # noqa: ANN001
                call_order.append("post_review")
                self.assertIn("https://discord.com/api/webhooks/222/post-review-secret-tok", kwargs["extra_secrets"])
                return PostReviewReport(
                    ok=True,
                    verdict="good",
                    summary_markdown="Meta-Verdict: GOOD\nLooks solid.",
                    backend_name="agy_cli",
                    model="gemini-4-neon-high",
                    usage=TokenUsage(total=100),
                )

            def _fake_notify(self_notifier, report, **kwargs):  # noqa: ANN001
                call_order.append("embed")
                sent_embeds.append({"enabled": self_notifier.enabled, "override": kwargs.get("webhook_url_override")})
                return True

            env_only_post = {
                "GH_TOKEN": "ghp_cli_test_12345",
                "WEBHOOK_URL": "",
                "POST_REVIEW_WEBHOOK_URL": "https://discord.com/api/webhooks/222/post-review-secret-tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            with (
                mock.patch.dict(os.environ, env_only_post, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=pipe_res),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment", side_effect=_fake_comment),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels", side_effect=_fake_labels),
                mock.patch("bitcoin_review_bot.cli.run_post_review_audit", side_effect=_fake_post_review),
                mock.patch("bitcoin_review_bot.cli.DiscordWebhookNotifier.notify_post_review_report", autospec=True, side_effect=_fake_notify),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_ok = main(["--config", str(wh_cfg), "review-pr", "88"])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(call_order, ["comment", "labels", "post_review", "embed"])
            self.assertEqual(
                sent_embeds,
                [{"enabled": False, "override": "https://discord.com/api/webhooks/222/post-review-secret-tok"}],
            )

            # 4. Fail-open: exception in run_post_review_audit never fails review-pr, and redacts secrets in stderr
            stderr_failopen = io.StringIO()
            with (
                mock.patch.dict(os.environ, env_only_post, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=pipe_res),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment"),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels"),
                mock.patch(
                    "bitcoin_review_bot.cli.run_post_review_audit",
                    side_effect=RuntimeError("boom https://discord.com/api/webhooks/222/post-review-secret-tok"),
                ),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", stderr_failopen),
            ):
                rc_failopen = main(["--config", str(wh_cfg), "review-pr", "88"])
            self.assertEqual(rc_failopen, 0)
            self.assertNotIn("post-review-secret-tok", stderr_failopen.getvalue())
            self.assertIn("[REDACTED]", stderr_failopen.getvalue())

    def test_security_hold_cli_review_pr_poll_once_skip_and_override_subcommands(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            load_manual_rereview_queue,
            load_publish_held_queue,
        )
        from bitcoin_review_bot.models import ReproFindingResult, ReproVerificationSummary
        from bitcoin_review_bot.repro_verify import (
            generate_hold_id,
            load_private_repro_bundle,
            persist_private_repro_bundle,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            # 1. _validate_active_backend_kinds rejects unsupported repro_verifier kind
            bad_repro_cfg = root / "bad_repro.toml"
            bad_repro_cfg.write_text(
                cfg_path.read_text(encoding="utf-8").replace(
                    'github_token_env = "GH_TOKEN"',
                    'github_token_env = "GH_TOKEN"\n\n[pipeline]\nrepro_verifier = "future_repro_ai"',
                )
                + '\n[backends.future_repro_ai]\nkind = "grok_cli"\nmodel = "grok-3"\n',
                encoding="utf-8",
            )
            env = {
                "GH_TOKEN": "ghp_cli_sec_secret_1234",
                "WEBHOOK_URL": "",
                "POST_REVIEW_WEBHOOK_URL": "https://discord.com/api/webhooks/333/cli-sec-webhook-tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stderr_bad = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("sys.stderr", stderr_bad),
            ):
                rc_bad = main(["--config", str(bad_repro_cfg), "check-credits"])
            self.assertEqual(rc_bad, 2)
            self.assertIn("pipeline.repro_verifier", stderr_bad.getvalue())
            self.assertIn("unsupported kind", stderr_bad.getvalue().lower())

            # 2. review-pr under security_hold refuses public GitHub writes, persists private bundle + cli_held_reviews.json,
            #    dispatches notify_security_hold, and exits 0; subsequent poll-once skips matching head_sha.
            wh_cfg = root / "wh_sec_cfg.toml"
            wh_cfg.write_text(
                cfg_path.read_text(encoding="utf-8")
                + '\n[pipeline]\npost_review_auditor = "agy_cli"\nrepro_verifier = "agy_cli"\n'
                + '\n[webhook]\nurl_env = "WEBHOOK_URL"\npost_review_url_env = "POST_REVIEW_WEBHOOK_URL"\n'
                + f'\n[direct_sync]\ntarget_repo = "example-org/example-repo"\napp_client_id = "Iv23liCliTest"\napp_private_key_path = "{pem.as_posix()}"\n',
                encoding="utf-8",
            )
            loaded_cfg = load_config(wh_cfg)
            pr_held = _make_pr(91, labels=("needs-audit",), base_sha="1" * 40, head_sha="2" * 40)
            repro_sum = ReproVerificationSummary(
                ran=True,
                verified_count=1,
                security_hold=True,
                security_hold_reasons=("ASan crash in src/net_processing.cpp",),
                results=(
                    ReproFindingResult(
                        finding_title="P2P OOB read",
                        severity="Bug",
                        mode="boost_unit",
                        target_file="src/test/net_tests.cpp",
                        test_case_name="audit_repro_oob",
                        test_code="BOOST_CHECK(false);",
                        repro_command="bin/test_bitcoin --run_test=net_tests/audit_repro_oob",
                        outcome="REPRODUCED_REGRESSION",
                        attempts=1,
                        crash_signature="AddressSanitizer: heap-buffer-overflow",
                        security_sensitive=True,
                        security_reason="ASan crash in src/net_processing.cpp",
                    ),
                ),
            )
            held_res = PipelineResult(
                pr_number=91,
                final_markdown="## Summary\nSecret leak ghp_cli_sec_secret_1234\nTriage: help-wanted",
                help_wanted=True,
                ok=True,
                repro_result=repro_sum,
                security_hold=True,
                security_hold_reason="ASan crash in src/net_processing.cpp",
            )
            hold_alerts: list[dict[str, object]] = []

            def _capture_hold_alert(self_notifier, **kwargs):  # noqa: ANN001
                hold_alerts.append(kwargs)
                return True

            stdout_hold = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr_held),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=held_res) as m_pipe_hold,
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as m_comment,
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as m_labels,
                mock.patch("bitcoin_review_bot.cli.run_post_review_audit") as m_post_rev,
                mock.patch(
                    "bitcoin_review_bot.cli.DiscordWebhookNotifier.notify_security_hold",
                    autospec=True,
                    side_effect=_capture_hold_alert,
                ),
                mock.patch("sys.stdout", stdout_hold),
            ):
                rc_hold = main(["--config", str(wh_cfg), "review-pr", "91"])

            self.assertEqual(rc_hold, 0)
            m_pipe_hold.assert_called_once()
            self.assertEqual(m_pipe_hold.call_args.args[1], pr_held)
            self.assertFalse(m_pipe_hold.call_args.kwargs.get("allow_dynamic"))
            self.assertFalse(m_pipe_hold.call_args.kwargs.get("persist_private_repro"))
            self.assertIn("ghp_cli_sec_secret_1234", m_pipe_hold.call_args.kwargs.get("extra_secrets", ()))
            m_comment.assert_not_called()
            m_labels.assert_not_called()
            m_post_rev.assert_not_called()
            self.assertEqual(len(hold_alerts), 1)
            hold_id_cli = str(hold_alerts[0]["hold_id"])
            self.assertEqual(
                hold_alerts[0]["webhook_url_override"],
                "https://discord.com/api/webhooks/333/cli-sec-webhook-tok",
            )
            self.assertIn("ghp_cli_sec_secret_1234", hold_alerts[0]["extra_secrets"])  # type: ignore[operator]
            bundle_json = load_private_repro_bundle(loaded_cfg.repository.work_dir, hold_id_cli)
            self.assertNotIn("ghp_cli_sec_secret_1234", bundle_json["audit_markdown"])
            self.assertIn("[REDACTED]", bundle_json["audit_markdown"])
            cli_held_file = loaded_cfg.repository.work_dir / "cli_held_reviews.json"
            self.assertTrue(cli_held_file.is_file())

            # 3. poll-once skips held PR #91 at same head_sha (0 pipeline calls)
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[pr_held]),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline") as m_poll_pipe,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_poll_skip = main(["--config", str(wh_cfg), "poll-once"])
            self.assertEqual(rc_poll_skip, 0)
            m_poll_pipe.assert_not_called()

            # 3b. Sticky security hold: poll-once STILL skips PR #91 even when a new commit head_sha is pushed
            pr_new_head = _make_pr(91, labels=("needs-audit",), base_sha="1" * 40, head_sha="3" * 40)
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[pr_new_head]),
                mock.patch(
                    "bitcoin_review_bot.cli.run_review_pipeline",
                    return_value=PipelineResult(pr_number=91, final_markdown="Clean new head", ok=True),
                ) as m_poll_new,
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as m_poll_comment,
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as m_poll_labels,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_poll_new = main(["--config", str(wh_cfg), "poll-once"])
            self.assertEqual(rc_poll_new, 0)
            m_poll_new.assert_not_called()
            m_poll_comment.assert_not_called()
            m_poll_labels.assert_not_called()

            # 3c. review-pr 91 without --allow-security-publish refuses to re-run/publish an actively held PR
            stderr_held_block = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr_new_head),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline") as m_rev_blocked,
                mock.patch("sys.stderr", stderr_held_block),
            ):
                rc_blocked = main(["--config", str(wh_cfg), "review-pr", "91"])
            self.assertEqual(rc_blocked, 1)
            m_rev_blocked.assert_not_called()
            self.assertIn("active security hold", stderr_held_block.getvalue().lower())
            self.assertTrue(cli_held_file.is_file())

            # 4. review-pr --allow-security-publish publishes and clears cli_held_reviews.json
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr_held),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=held_res),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as m_pub_comment,
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as m_pub_labels,
                mock.patch(
                    "bitcoin_review_bot.cli.run_post_review_audit",
                    return_value=PostReviewReport(ok=True, verdict="good", summary_markdown="OK"),
                ),
                mock.patch("bitcoin_review_bot.cli.DiscordWebhookNotifier.notify_post_review_report", return_value=True),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_override = main(["--config", str(wh_cfg), "review-pr", "91", "--allow-security-publish"])
            self.assertEqual(rc_override, 0)
            m_pub_comment.assert_called_once()
            m_pub_labels.assert_called_once()
            self.assertFalse(cli_held_file.exists())

            # 5. queue-publish-held, queue-rereview --allow-security-publish, and sync-upstream --publish-held / --allow-security-publish
            stderr_inv = io.StringIO()
            with mock.patch("sys.stderr", stderr_inv):
                rc_bad_hid = main(["--config", str(wh_cfg), "queue-publish-held", "../escape"])
            self.assertEqual(rc_bad_hid, 2)

            missing_hid = generate_hold_id(pr_number=555, head_sha="a" * 40)
            with mock.patch("sys.stderr", io.StringIO()):
                rc_missing_hid = main(["--config", str(wh_cfg), "queue-publish-held", missing_hid])
            self.assertEqual(rc_missing_hid, 2)

            with mock.patch("sys.stdout", io.StringIO()):
                rc_qph = main(["--config", str(wh_cfg), "queue-publish-held", hold_id_cli, "--include-repro"])
            self.assertEqual(rc_qph, 0)
            ph_q = load_publish_held_queue(loaded_cfg.repository.work_dir)
            self.assertEqual([(q["hold_id"], q["include_repro"]) for q in ph_q], [(hold_id_cli, True)])

            with mock.patch("sys.stdout", io.StringIO()):
                rc_qrr = main(["--config", str(wh_cfg), "queue-rereview", "91", "--allow-security-publish"])
            self.assertEqual(rc_qrr, 0)
            rr_q = load_manual_rereview_queue(loaded_cfg.repository.work_dir)
            self.assertEqual([(q["pr_number"], q["allow_security_publish"]) for q in rr_q], [(91, True)])

            # sync-upstream --publish-held & --rereview-pr --allow-security-publish
            other_hid = generate_hold_id(pr_number=None, head_sha="b" * 40)
            persist_private_repro_bundle(
                loaded_cfg.repository.work_dir,
                hold_id=other_hid,
                target_repo="example-org/example-repo",
                source_kind="p1_upstream",
                pr_number=None,
                head_sha="b" * 40,
                base_sha="a" * 40,
                title="Held P1",
                url="https://github.com/bitcoin/bitcoin/commit/" + ("b" * 40),
                audit_markdown="Body",
                help_wanted=True,
                degraded=False,
                security_hold_reasons=("sec",),
                repro_summary=None,
                publish_metadata={},
            )
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.run_direct_sync_cycle", return_value=True) as m_sync_cycle,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_sync_flags = main(
                    [
                        "--config",
                        str(wh_cfg),
                        "sync-upstream",
                        "--publish-held",
                        other_hid,
                        "--rereview-pr",
                        "92",
                        "--allow-security-publish",
                    ]
                )
            self.assertEqual(rc_sync_flags, 0)
            m_sync_cycle.assert_called_once()
            self.assertIn(
                (other_hid, False),
                [(q["hold_id"], q["include_repro"]) for q in load_publish_held_queue(loaded_cfg.repository.work_dir)],
            )
            self.assertIn(
                (92, True),
                [(q["pr_number"], q["allow_security_publish"]) for q in load_manual_rereview_queue(loaded_cfg.repository.work_dir)],
            )

    def test_stats_subcommand_runs_offline_and_supports_json_and_work_dir_override(self) -> None:
        from datetime import datetime, timedelta, timezone

        parser = build_parser()
        self.assertIn("stats", parser.format_help())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            default_pr_dir = root / "work" / "post_reviews"
            default_pr_dir.mkdir(parents=True, exist_ok=True)
            now_utc = datetime.now(timezone.utc)
            recent_ts = (now_utc - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            old_ts = (now_utc - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

            (default_pr_dir / "20261218T000000Z_pr10_aaaaaaaa.json").write_text(
                json.dumps(
                    {
                        "created_at_utc": recent_ts,
                        "pr_number": 10,
                        "verdict": "good",
                        "metadata": {
                            "run_metrics": {
                                "triage": "routine",
                                "pipeline_elapsed_s": 12.5,
                                "total_tokens": 1500,
                                "total_prompt": 1000,
                                "total_cache_hit": 500,
                                "total_completion": 400,
                                "total_reasoning": 100,
                                "total_rounds": 4,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            (default_pr_dir / "20261118T000000Z_pr9_bbbbbbbb.json").write_text(
                json.dumps(
                    {
                        "created_at_utc": old_ts,
                        "pr_number": 9,
                        "verdict": "attention",
                        "elapsed_s": 5.0,
                        "usage": {"prompt": 200, "total": 250},
                    }
                ),
                encoding="utf-8",
            )

            alt_work = root / "alt_work"
            alt_pr_dir = alt_work / "post_reviews"
            alt_pr_dir.mkdir(parents=True, exist_ok=True)
            (alt_pr_dir / "20261218T000000Z_pr77_cccccccc.json").write_text(
                json.dumps(
                    {
                        "created_at_utc": recent_ts,
                        "pr_number": 77,
                        "verdict": "flaw",
                        "metadata": {
                            "run_metrics": {
                                "triage": "help-wanted",
                                "pipeline_elapsed_s": 25.0,
                                "total_tokens": 3000,
                                "total_prompt": 2000,
                                "total_cache_hit": 0,
                                "total_completion": 1000,
                                "total_reasoning": 0,
                                "total_rounds": 6,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Runs completely offline with GH_TOKEN unset and resolve_secret blocked
            env = {
                "GH_TOKEN": "",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stdout_text = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.resolve_secret", side_effect=AssertionError("must not resolve secrets")),
                mock.patch("sys.stdout", stdout_text),
            ):
                rc_text = main(["--config", str(cfg_path), "stats", "--days", "14"])
            self.assertEqual(rc_text, 0)
            self.assertIn("Reports: 1 total", stdout_text.getvalue())
            self.assertIn("GOOD=1", stdout_text.getvalue())

            stdout_json = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.resolve_secret", side_effect=AssertionError("must not resolve secrets")),
                mock.patch("sys.stdout", stdout_json),
            ):
                rc_json = main(["--config", str(cfg_path), "stats", "--days", "0", "--json"])
            self.assertEqual(rc_json, 0)
            parsed = json.loads(stdout_json.getvalue())
            self.assertEqual(parsed["reports_count"], 2)
            self.assertEqual(parsed["structured_reports_count"], 1)
            self.assertEqual(parsed["legacy_reports_count"], 1)

            # --work-dir overrides repository.work_dir
            stdout_alt = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("sys.stdout", stdout_alt),
            ):
                rc_alt = main(
                    ["--config", str(cfg_path), "stats", "--work-dir", str(alt_work), "--json"]
                )
            self.assertEqual(rc_alt, 0)
            parsed_alt = json.loads(stdout_alt.getvalue())
            self.assertEqual(parsed_alt["reports_count"], 1)
            self.assertEqual(parsed_alt["verdicts"]["flaw"], 1)

            # Negative --days rejected cleanly with exit code 2
            stderr_bad = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("sys.stderr", stderr_bad),
            ):
                rc_bad = main(["--config", str(cfg_path), "stats", "--days", "-1"])
            self.assertEqual(rc_bad, 2)
            self.assertIn("days must be >= 0", stderr_bad.getvalue())

    def test_cli_security_hold_preserves_semicolon_reasons_without_shattering(self) -> None:
        from bitcoin_review_bot.models import ReproVerificationSummary
        from bitcoin_review_bot.repro_verify import load_private_repro_bundle

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = _write_test_config(root)
            cfg = load_config(cfg_path)
            pr_held = _make_pr(121, labels=("needs-audit",), base_sha="1" * 40, head_sha="2" * 40)
            combined_reason = "Crash in src/net.cpp: SIGSEGV; Remote P2P DoS; affects mainnet"
            held_res = PipelineResult(
                pr_number=121,
                final_markdown="## Summary\nHold body\nTriage: help-wanted\n",
                help_wanted=True,
                ok=True,
                repro_result=ReproVerificationSummary(
                    ran=True,
                    verified_count=1,
                    security_hold=True,
                    security_hold_reasons=(combined_reason,),
                ),
                security_hold=True,
                security_hold_reason=combined_reason,
                security_hold_reasons=(combined_reason,),
            )
            hold_alerts: list[dict[str, object]] = []

            def _capture_hold_alert(self_notifier: object, **kwargs: object) -> bool:
                hold_alerts.append(kwargs)
                return True

            env = {"GH_TOKEN": "ghp_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr_held),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=held_res),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment") as m_comment,
                mock.patch(
                    "bitcoin_review_bot.cli.DiscordWebhookNotifier.notify_security_hold",
                    autospec=True,
                    side_effect=_capture_hold_alert,
                ),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = main(["--config", str(cfg_path), "review-pr", "121"])

            self.assertEqual(rc, 0)
            m_comment.assert_not_called()
            self.assertEqual(len(hold_alerts), 1)
            hold_id = str(hold_alerts[0]["hold_id"])
            bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id)
            self.assertEqual(bundle["security_hold_reasons"], [combined_reason])
            md_text = Path(str(hold_alerts[0]["private_repro_path"])).read_text(encoding="utf-8")
            sec_section = md_text.split("## Security Hold Reasons\n", 1)[1].split("\n\n## ", 1)[0]
            self.assertEqual(sec_section.splitlines(), [f"- {combined_reason}"])

    def test_cli_security_hold_persists_redacted_dynamic_summary(self) -> None:
        from bitcoin_review_bot.models import DynamicVerificationResult, ReproVerificationSummary
        from bitcoin_review_bot.repro_verify import load_private_repro_bundle

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = _write_test_config(root)
            cfg = load_config(cfg_path)
            pr_held = _make_pr(122, labels=("needs-audit",), base_sha="1" * 40, head_sha="3" * 40)
            held_dyn = DynamicVerificationResult(
                ok=True,
                ran=True,
                all_passed=True,
                elapsed_s=55.5,
                summary_line="ctest OK; token=ghp_tok",
                survivors_count=2,
                mutation_stage2_untested=1,
                mutation_stage2_timed_out=False,
                uncovered_lines_count=4,
                worker_log_summary="[WARNING] slow test ghp_tok",
                telemetry_summary="min_mem_avail_mb=3200, peak_cpu_temp_c=68.0",
            )
            held_res = PipelineResult(
                pr_number=122,
                final_markdown="## Summary\nHold body\nTriage: help-wanted\n",
                help_wanted=True,
                ok=True,
                dynamic_result=held_dyn,
                repro_result=ReproVerificationSummary(
                    ran=True,
                    verified_count=1,
                    security_hold=True,
                    security_hold_reasons=("Verified crash",),
                ),
                security_hold=True,
                security_hold_reason="Verified crash",
                security_hold_reasons=("Verified crash",),
            )
            hold_alerts: list[dict[str, object]] = []

            def _capture_hold_alert(self_notifier: object, **kwargs: object) -> bool:
                hold_alerts.append(kwargs)
                return True

            env = {"GH_TOKEN": "ghp_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=pr_held),
                mock.patch("bitcoin_review_bot.cli.run_review_pipeline", return_value=held_res),
                mock.patch("bitcoin_review_bot.cli.post_pr_comment"),
                mock.patch(
                    "bitcoin_review_bot.cli.DiscordWebhookNotifier.notify_security_hold",
                    autospec=True,
                    side_effect=_capture_hold_alert,
                ),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = main(["--config", str(cfg_path), "review-pr", "122"])

            self.assertEqual(rc, 0)
            hold_id = str(hold_alerts[0]["hold_id"])
            bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id)
            dyn_sum = bundle.get("dynamic_summary")
            self.assertIsInstance(dyn_sum, dict)
            self.assertEqual(dyn_sum["survivors_count"], 2)
            self.assertEqual(dyn_sum["mutation_stage2_untested"], 1)
            self.assertEqual(dyn_sum["uncovered_lines_count"], 4)
            self.assertNotIn("ghp_tok", dyn_sum["summary_line"])
            self.assertNotIn("ghp_tok", dyn_sum["worker_log_summary"])
            self.assertIn("[REDACTED]", dyn_sum["worker_log_summary"])

    def test_cli_active_breaker_override_and_validation(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            ["--config", "c.toml", "check-credits", "--active-breaker", "agy_cli"]
        )
        self.assertEqual(args.active_breaker, "agy_cli")

        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            with mock.patch("sys.stderr", io.StringIO()):
                rc_bad = main(
                    ["--config", str(cfg_path), "check-credits", "--active-breaker", "missing_backend"]
                )
            self.assertEqual(rc_bad, 2)

    def test_cli_queue_dismiss_held_cancel_rereview_and_list_held_offline(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            enqueue_manual_rereview,
            load_dismiss_held_queue,
            load_manual_rereview_queue,
        )
        from bitcoin_review_bot.repro_verify import generate_hold_id, persist_private_repro_bundle

        parser = build_parser()
        args_dh = parser.parse_args(
            [
                "--config",
                "c.toml",
                "queue-dismiss-held",
                "20261227T034907Z_pr122_qulwatog",
                "--delete-bundle",
                "--reason",
                "Synthetic UBSan",
            ]
        )
        self.assertEqual(args_dh.command, "queue-dismiss-held")
        self.assertEqual(args_dh.hold_id, "20261227T034907Z_pr122_qulwatog")
        self.assertTrue(args_dh.delete_bundle)
        self.assertEqual(args_dh.reason, "Synthetic UBSan")

        args_cr = parser.parse_args(["--config", "c.toml", "cancel-rereview", "122"])
        self.assertEqual(args_cr.command, "cancel-rereview")
        self.assertEqual(args_cr.pr_number, 122)
        self.assertFalse(args_cr.cancel_all)

        args_lh = parser.parse_args(["--config", "c.toml", "list-held", "--all", "--json"])
        self.assertEqual(args_lh.command, "list-held")
        self.assertTrue(args_lh.include_all)
        self.assertTrue(args_lh.json_output)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = _write_test_config(root)
            cfg = load_config(cfg_path)
            work_dir = cfg.repository.work_dir
            work_dir.mkdir(parents=True, exist_ok=True)

            sha = "a" * 40
            hid = generate_hold_id(pr_number=122, head_sha=sha)
            persist_private_repro_bundle(
                work_dir,
                hold_id=hid,
                target_repo="example-owner/bitcoin-fork",
                source_kind="p0_manual_rereview",
                pr_number=122,
                head_sha=sha,
                base_sha="b" * 40,
                title="PR #122",
                url="https://github.com/example-owner/bitcoin-fork/pull/122",
                audit_markdown="Held body\n",
                help_wanted=False,
                degraded=False,
                security_hold_reasons=("Synthetic NodeId UBSan",),
                repro_summary=None,
                publish_metadata={"pr_number": 122, "head_sha": sha},
            )
            enqueue_manual_rereview(work_dir, 122)
            enqueue_manual_rereview(work_dir, 123)

            # Run ALL three commands strictly offline with GH_TOKEN unset
            offline_env = {"BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with mock.patch.dict(os.environ, offline_env, clear=True):
                # 1. queue-dismiss-held error paths & happy path
                err_buf = io.StringIO()
                with mock.patch("sys.stderr", err_buf):
                    rc_bad_id = main(["--config", str(cfg_path), "queue-dismiss-held", "../escape"])
                self.assertEqual(rc_bad_id, 2)

                with mock.patch("sys.stderr", io.StringIO()):
                    rc_missing_id = main(
                        ["--config", str(cfg_path), "queue-dismiss-held", generate_hold_id(pr_number=999, head_sha=sha)]
                    )
                self.assertEqual(rc_missing_id, 2)

                out_dh = io.StringIO()
                with mock.patch("sys.stdout", out_dh):
                    rc_dh = main(
                        [
                            "--config",
                            str(cfg_path),
                            "queue-dismiss-held",
                            hid,
                            "--delete-bundle",
                            "--reason",
                            "Synthetic INT64_MIN NodeId",
                        ]
                    )
                self.assertEqual(rc_dh, 0)
                self.assertIn(hid, out_dh.getvalue())
                dq = load_dismiss_held_queue(work_dir)
                self.assertEqual(len(dq), 1)
                self.assertTrue(dq[0]["delete_bundle"])
                self.assertEqual(dq[0]["reason"], "Synthetic INT64_MIN NodeId")

                # 2. cancel-rereview: validation errors, single PR, missing PR, --all
                with mock.patch("sys.stderr", io.StringIO()):
                    self.assertEqual(main(["--config", str(cfg_path), "cancel-rereview"]), 2)
                    self.assertEqual(main(["--config", str(cfg_path), "cancel-rereview", "122", "--all"]), 2)
                    self.assertEqual(main(["--config", str(cfg_path), "cancel-rereview", "0"]), 2)

                out_cr1 = io.StringIO()
                with mock.patch("sys.stdout", out_cr1):
                    rc_cr1 = main(["--config", str(cfg_path), "cancel-rereview", "122"])
                self.assertEqual(rc_cr1, 0)
                self.assertIn("#122", out_cr1.getvalue())
                self.assertEqual([r["pr_number"] for r in load_manual_rereview_queue(work_dir)], [123])

                out_cr_miss = io.StringIO()
                with mock.patch("sys.stdout", out_cr_miss):
                    rc_cr_miss = main(["--config", str(cfg_path), "cancel-rereview", "122"])
                self.assertEqual(rc_cr_miss, 0)
                self.assertIn("not pending", out_cr_miss.getvalue())

                out_cr_all = io.StringIO()
                with mock.patch("sys.stdout", out_cr_all):
                    rc_cr_all = main(["--config", str(cfg_path), "cancel-rereview", "--all"])
                self.assertEqual(rc_cr_all, 0)
                self.assertEqual(load_manual_rereview_queue(work_dir), [])

                out_cr_empty = io.StringIO()
                with mock.patch("sys.stdout", out_cr_empty):
                    rc_cr_empty = main(["--config", str(cfg_path), "cancel-rereview", "--all"])
                self.assertEqual(rc_cr_empty, 0)
                self.assertIn("already empty", out_cr_empty.getvalue())

                # 3. list-held: text & --json
                out_lh_txt = io.StringIO()
                with mock.patch("sys.stdout", out_lh_txt):
                    rc_lh_txt = main(["--config", str(cfg_path), "list-held"])
                self.assertEqual(rc_lh_txt, 0)
                self.assertIn(hid, out_lh_txt.getvalue())
                self.assertIn("pending=dismiss", out_lh_txt.getvalue())

                out_lh_json = io.StringIO()
                with mock.patch("sys.stdout", out_lh_json):
                    rc_lh_json = main(["--config", str(cfg_path), "list-held", "--all", "--json"])
                self.assertEqual(rc_lh_json, 0)
                parsed_json = json.loads(out_lh_json.getvalue())
                self.assertEqual(parsed_json["active_holds_count"], 1)
                self.assertEqual(parsed_json["holds"][0]["hold_id"], hid)
                self.assertEqual(len(parsed_json["queues"]["dismiss_held"]), 1)
                self.assertEqual(parsed_json["queues"]["manual_rereview"], [])

    def test_version_flag_and_startup_log_banners(self) -> None:
        from bitcoin_review_bot import __version__
        from bitcoin_review_bot.version import BuildInfo

        fake_info = BuildInfo(
            version=__version__,
            git_sha="23763b9",
            src_sha="a1b2c3d4e5f6",
            built_at="2026-12-29T01:30:00Z",
        )
        expected_banner = (
            f"bitcoin-review-bot {__version__} "
            "(git=23763b9, src=a1b2c3d4e5f6, built=2026-12-29T01:30:00Z)"
        )

        # build_parser() must not eagerly compute build info when --version is not passed
        with mock.patch(
            "bitcoin_review_bot.version.get_build_info",
            side_effect=AssertionError("get_build_info should be lazy"),
        ):
            parser = build_parser()
            parsed_ns = parser.parse_args(["--config", "dummy.toml", "poll-once"])
        self.assertEqual(parsed_ns.command, "poll-once")

        # --version and -V exit 0 without --config or subcommand, unwrapped even at narrow COLUMNS
        for flag in ("--version", "-V"):
            out = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"COLUMNS": "40"}, clear=False),
                mock.patch("bitcoin_review_bot.version.get_build_info", return_value=fake_info),
                mock.patch("sys.stdout", out),
            ):
                with self.assertRaises(SystemExit) as cm:
                    main([flag])
            self.assertEqual(cm.exception.code, 0)
            self.assertEqual(out.getvalue().strip(), expected_banner)
            self.assertNotIn("\n", out.getvalue().strip())

        # Startup logs for continuous poll loop, one-shot poll-once, review-pr, and sync-upstream
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.toml"
            cfg_path.write_text(
                f"""
[repository]
owner_repo = "example-owner/bitcoin-fork"
clone_dir = "{(root / 'clone').as_posix()}"
work_dir = "{(root / 'work').as_posix()}"
github_token_env = "GH_TOKEN"

[direct_sync]
target_repo = "example-owner/bitcoin-fork"
fork_repo = "example-owner/bitcoin-fork"
app_client_id = "Iv1.test"
app_private_key_path = "{(root / 'key.pem').as_posix()}"
trusted_authors = ["example-owner"]

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-reasoner"
api_url = "https://api.deepseek.com/chat/completions"
api_key_env = "DEEPSEEK_API_KEY"

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-neon"
cli_path = "agy"
sandbox = true
""",
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            env = {
                "GH_TOKEN": "ghp_test_token",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }

            # 1. Continuous poll loop logs banner once at startup (not repeated per cycle)
            stop = threading.Event()
            cycles = 0

            def _fake_poll_cycle(_cfg, *, secrets):
                nonlocal cycles
                cycles += 1
                if cycles >= 2:
                    stop.set()
                return True

            poll_out = io.StringIO()
            with (
                mock.patch("bitcoin_review_bot.version.get_build_info", return_value=fake_info),
                mock.patch("bitcoin_review_bot.cli._run_poll_cycle", side_effect=_fake_poll_cycle),
                mock.patch("sys.stdout", poll_out),
            ):
                rc_loop = _cmd_poll_loop(cfg, 0.01, secrets=(), stop_event=stop)
            self.assertEqual(rc_loop, 0)
            self.assertEqual(poll_out.getvalue().count(expected_banner), 1)
            self.assertIn(f"Starting {expected_banner}: continuous polling on", poll_out.getvalue())

            # 2. One-shot sync-upstream logs Running <banner>
            sync_out = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.version.get_build_info", return_value=fake_info),
                mock.patch("bitcoin_review_bot.cli.run_direct_sync_cycle", return_value=True),
                mock.patch("sys.stdout", sync_out),
            ):
                rc_sync = main(["--config", str(cfg_path), "sync-upstream", "--dry-run"])
            self.assertEqual(rc_sync, 0)
            self.assertIn(f"Running {expected_banner}: direct upstream sync ->", sync_out.getvalue())
            self.assertIn("(dry-run)", sync_out.getvalue())

            # 3. Continuous sync-upstream loop logs banner once even across 2 cycles
            sync_loop_out = io.StringIO()
            stop_sync = threading.Event()
            sync_cycles = 0

            def _fake_sync_cycle(*_args, **_kwargs):
                nonlocal sync_cycles
                sync_cycles += 1
                if sync_cycles >= 2:
                    stop_sync.set()
                return True

            from bitcoin_review_bot.cli import _cmd_sync_upstream_loop

            with (
                mock.patch("bitcoin_review_bot.version.get_build_info", return_value=fake_info),
                mock.patch("bitcoin_review_bot.cli.run_direct_sync_cycle", side_effect=_fake_sync_cycle),
                mock.patch("sys.stdout", sync_loop_out),
            ):
                rc_sl = _cmd_sync_upstream_loop(cfg, 0.01, secrets=(), stop_event=stop_sync)
            self.assertEqual(rc_sl, 0)
            self.assertEqual(sync_loop_out.getvalue().count(expected_banner), 1)
            self.assertIn(
                f"Starting {expected_banner}: continuous direct upstream sync ->",
                sync_loop_out.getvalue(),
            )

            # 4. review-pr logs Running <banner>
            rev_out = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.version.get_build_info", return_value=fake_info),
                mock.patch("bitcoin_review_bot.cli.get_pr", return_value=_make_pr(77)),
                mock.patch("bitcoin_review_bot.cli._process_pr", return_value=True),
                mock.patch("sys.stdout", rev_out),
            ):
                rc_rev = main(["--config", str(cfg_path), "review-pr", "77"])
            self.assertEqual(rc_rev, 0)
            self.assertIn(f"Running {expected_banner}: review-pr #77", rev_out.getvalue())

            # 5. One-shot poll-once logs Running <banner>
            poll_once_out = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.version.get_build_info", return_value=fake_info),
                mock.patch("bitcoin_review_bot.cli._run_poll_cycle", return_value=True),
                mock.patch("sys.stdout", poll_once_out),
            ):
                rc_po = main(["--config", str(cfg_path), "poll-once"])
            self.assertEqual(rc_po, 0)
            self.assertIn(f"Running {expected_banner}: poll-once on", poll_once_out.getvalue())


if __name__ == "__main__":
    unittest.main()
