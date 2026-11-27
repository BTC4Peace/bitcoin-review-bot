"""Unit tests for bitcoin_review_bot.cli and bitcoin_review_bot.__main__."""

from __future__ import annotations

import io
import os
import runpy
import signal
import socketserver
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.cli import build_parser, main
from bitcoin_review_bot.lock import LockBusyError
from bitcoin_review_bot.models import PipelineResult, PullRequestInfo


def _write_test_config(root: Path) -> Path:
    cfg_path = root / "config.toml"
    cfg_path.write_text(
        f"""
[repository]
owner_repo = "BTC4Peace/bitcoin-agentic-workflow"
clone_dir = "{(root / 'clone').as_posix()}"
work_dir = "{(root / 'work').as_posix()}"
github_token_env = "GH_TOKEN"

[ntfy]
url = "https://ntfy.example.com"
topic = "btc-wake"
token_env = "NTFY_TOKEN"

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
        url=f"https://github.com/BTC4Peace/bitcoin-agentic-workflow/pull/{number}",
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
        for sub in ("watch", "poll-once", "review-pr"):
            self.assertIn(sub, help_text)

        stdout_buf = io.StringIO()
        with mock.patch("sys.stdout", stdout_buf):
            with self.assertRaises(SystemExit) as cm:
                main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        for sub in ("watch", "poll-once", "review-pr"):
            self.assertIn(sub, stdout_buf.getvalue())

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
                mock.patch.dict(os.environ, {"GH_TOKEN": ""}, clear=False),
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

            def _fake_pipeline(cfg, pr):  # noqa: ANN001
                call_order.append(("pipeline", pr.number))
                return PipelineResult(pr_number=pr.number, final_markdown="Clean review", help_wanted=True, ok=True)

            def _fake_comment(repo, num, body, *, token_env="GH_TOKEN"):  # noqa: ANN001
                call_order.append(("comment", num, body))

            def _fake_labels(repo, num, *, add=(), remove=(), token_env="GH_TOKEN"):  # noqa: ANN001
                call_order.append(("labels", num, list(add), list(remove)))

            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_cli_test_12345"}, clear=False),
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
                    {"GH_TOKEN": "ghp_cli_secret_9876", "NTFY_TOKEN": "tk_cli_secret_5432"},
                    clear=False,
                ),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[pr]),
                mock.patch(
                    "bitcoin_review_bot.cli.run_review_pipeline",
                    return_value=PipelineResult(pr_number=21, final_markdown="Review", ok=True),
                ),
                mock.patch(
                    "bitcoin_review_bot.cli.post_pr_comment",
                    side_effect=RuntimeError("HTTP 500 token=ghp_cli_secret_9876"),
                ),
                mock.patch("bitcoin_review_bot.cli.update_pr_labels") as mock_labels,
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(cfg_path), "poll-once"])

            self.assertNotEqual(rc, 0)
            mock_labels.assert_not_called()
            self.assertNotIn("ghp_cli_secret_9876", stderr_buf.getvalue())
            self.assertIn("[REDACTED]", stderr_buf.getvalue())

    def test_poll_once_pipeline_failure_and_lock_busy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            pr = _make_pr(31)

            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_cli_test_12345"}, clear=False),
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
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_cli_test_12345"}, clear=False),
                mock.patch("bitcoin_review_bot.cli.FileLock.acquire", side_effect=LockBusyError("busy")),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs") as mock_list,
                mock.patch("sys.stderr", io.StringIO()),
            ):
                rc_busy = main(["--config", str(cfg_path), "poll-once"])
            self.assertEqual(rc_busy, 0)
            mock_list.assert_not_called()

    def test_review_pr_refuses_cross_repo_and_accepts_same_repo_without_queue_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))

            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_cli_test_12345"}, clear=False),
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
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_cli_test_12345"}, clear=False),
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
                "BTC4Peace/bitcoin-agentic-workflow",
                41,
                add=["audited"],
                remove=[],
                token_env="GH_TOKEN",
            )

    def test_watch_startup_poll_wakeup_signal_restore_and_worker_thread_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = _write_test_config(Path(td))
            poll_calls = 0

            def _fake_list(*args, **kwargs):  # noqa: ANN001
                nonlocal poll_calls
                poll_calls += 1
                return []

            class _FakeSubscriber:
                def __init__(self, cfg, *, on_wakeup=None, stop_event=None, **kwargs):  # noqa: ANN001
                    self.on_wakeup = on_wakeup
                    self.stop_event = stop_event
                    self.stopped = False

                def run_forever(self) -> None:
                    if self.on_wakeup is not None:
                        self.on_wakeup()
                    self.stop()

                def stop(self) -> None:
                    self.stopped = True
                    if self.stop_event is not None:
                        self.stop_event.set()

            orig_sigint = signal.getsignal(signal.SIGINT)
            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_cli_test_12345"}, clear=False),
                mock.patch("bitcoin_review_bot.cli.list_pending_prs", side_effect=_fake_list),
                mock.patch("bitcoin_review_bot.cli.NtfySubscriber", _FakeSubscriber),
            ):
                rc = main(["--config", str(cfg_path), "watch"])
                self.assertEqual(rc, 0)
                self.assertEqual(poll_calls, 2)  # 1 startup poll + 1 wakeup poll
                self.assertIs(signal.getsignal(signal.SIGINT), orig_sigint)

                # Safe when invoked on a non-main thread (skips signal.signal ValueError)
                thread_rc: list[int] = []
                t = threading.Thread(
                    target=lambda: thread_rc.append(main(["--config", str(cfg_path), "watch"]))
                )
                t.start()
                t.join(timeout=5)
                self.assertEqual(thread_rc, [0])

    def test_dunder_main_executes_cli(self) -> None:
        stdout_buf = io.StringIO()
        with (
            mock.patch("sys.argv", ["bitcoin_review_bot", "--help"]),
            mock.patch("sys.stdout", stdout_buf),
        ):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_module("bitcoin_review_bot", run_name="__main__")
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("watch", stdout_buf.getvalue())

    def test_watch_live_idle_stream_stop_and_sigint_clean_exit(self) -> None:
        hold = threading.Event()
        conn = threading.Event()

        class _IdleSseHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"event: open\ndata: {}\n\n")
                self.wfile.flush()
                conn.set()
                hold.wait(timeout=5.0)

            def log_message(self, *args: object) -> None:
                return None

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _IdleSseHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg_path = root / "config.toml"
                cfg_path.write_text(
                    f"""
[repository]
owner_repo = "BTC4Peace/bitcoin-agentic-workflow"
clone_dir = "{(root / 'clone').as_posix()}"
work_dir = "{(root / 'work').as_posix()}"
github_token_env = "GH_TOKEN"

[ntfy]
url = "http://127.0.0.1:{srv.server_address[1]}"
topic = "btc-wake"
token_env = ""
socket_timeout_s = 10.0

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

                # 1) Non-main thread watch stopped via NtfySubscriber.stop() exits rc==0 in < 1s
                from bitcoin_review_bot.ntfy_client import NtfySubscriber

                captured_subs: list[NtfySubscriber] = []
                real_sub_cls = NtfySubscriber

                def _capture_sub(*args, **kwargs):  # noqa: ANN001
                    sub = real_sub_cls(*args, **kwargs)
                    captured_subs.append(sub)
                    return sub

                rcs: list[int] = []
                stderr_buf = io.StringIO()
                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "GH_TOKEN": "ghp_cli_test_12345",
                            "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
                        },
                        clear=False,
                    ),
                    mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[]),
                    mock.patch("bitcoin_review_bot.cli.NtfySubscriber", side_effect=_capture_sub),
                    mock.patch("sys.stderr", stderr_buf),
                ):
                    t = threading.Thread(
                        target=lambda: rcs.append(main(["--config", str(cfg_path), "watch"])),
                        daemon=True,
                    )
                    t.start()
                    self.assertTrue(conn.wait(3.0))
                    time.sleep(0.05)
                    t0 = time.monotonic()
                    captured_subs[0].stop()
                    t.join(2.0)
                    elapsed = time.monotonic() - t0
                self.assertFalse(t.is_alive())
                self.assertLess(elapsed, 1.0)
                self.assertEqual(rcs, [0])

                # 2) Main-thread SIGINT exits rc==0 in < 1s
                conn.clear()

                def _trigger_sigint() -> None:
                    if conn.wait(3.0):
                        time.sleep(0.05)
                        signal.raise_signal(signal.SIGINT)

                sig_thread = threading.Thread(target=_trigger_sigint, daemon=True)
                sig_thread.start()
                t0_sig = time.monotonic()
                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "GH_TOKEN": "ghp_cli_test_12345",
                            "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
                        },
                        clear=False,
                    ),
                    mock.patch("bitcoin_review_bot.cli.list_pending_prs", return_value=[]),
                ):
                    rc_sig = main(["--config", str(cfg_path), "watch"])
                elapsed_sig = time.monotonic() - t0_sig
                sig_thread.join(2.0)
                self.assertEqual(rc_sig, 0)
                self.assertLess(elapsed_sig, 1.2)
        finally:
            hold.set()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
