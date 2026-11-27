"""Tier 2 Boundary & Security E2E tests for ntfy SSE, GitHub Poller/Publisher & CLI/Deploy (F12–F14, 15 tests)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path

_E2E_DIR = Path(__file__).resolve().parent
if str(_E2E_DIR) not in sys.path:
    sys.path.insert(0, str(_E2E_DIR))

from harness import DeepSeekTurn, E2EWorkspace, PROJECT_ROOT, SseScriptStep, WatchProcess  # noqa: E402


def _setup_pr(
    ws: E2EWorkspace,
    *,
    merge_files: dict[str, str | bytes],
    pr_number: int,
    is_cross_repository: bool = False,
    labels: list[str] | None = None,
):
    pair = ws.seed_repo.create_pr_branches(merge_files=merge_files, title=f"Merge bitcoin/bitcoin#{31600 + pr_number}")
    pr = ws.mock_github.state.add_pr(
        owner_repo=ws.owner_repo,
        number=pr_number,
        title=f"[Review] {pair.title}",
        body="Body",
        base_ref=pair.base_ref,
        head_ref=pair.head_ref,
        base_sha=pair.base_sha,
        head_sha=pair.merge_sha,
        is_cross_repository=is_cross_repository,
        labels=labels if labels is not None else ["needs-audit"],
    )
    return pair, pr


def _wait_for_watch(wp: WatchProcess, predicate, *, timeout_s: float = 10.0, msg: str = "") -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return
        if wp.proc.poll() is not None:
            raise AssertionError(
                f"watch exited prematurely (rc={wp.proc.returncode}): {msg}\n"
                f"stdout={wp.stdout_text}\nstderr={wp.stderr_text}"
            )
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting ({timeout_s}s): {msg}\nstderr={wp.stderr_text}")


class TestTier2NtfyGithubCli(unittest.TestCase):
    # --- F12 (5 tests) ---
    def test_f12_watch_ignores_malicious_ntfy_payload_fields(self) -> None:
        with E2EWorkspace() as ws:
            # PR #250 is a cross-repo fork PR; PR #251 has NO queue label.
            # Malicious ntfy payload claims PR #250 / #251 and tries URL/repo injection.
            _setup_pr(ws, merge_files={"src/f.cpp": "int f = 1;\n"}, pr_number=250, is_cross_repository=True)
            _setup_pr(ws, merge_files={"src/g.cpp": "int g = 1;\n"}, pr_number=251, labels=["other"])
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(
                wp,
                lambda: ws.mock_ntfy.state.first_sse_connected.is_set()
                and len(ws.mock_github.state.requests) >= 1,
                msg="SSE connect and startup poll",
            )
            before_reqs = len(ws.mock_github.state.requests)
            ws.mock_ntfy.state.push_sse_message(
                "e2e-review-wake",
                message='{"pr_number": 250, "repo": "evil/repo", "cmd": "; rm -rf /"}',
                extra_fields={"click": "https://evil.invalid/steal", "pr_number": 251},
            )
            _wait_for_watch(
                wp,
                lambda: len(ws.mock_github.state.requests) > before_reqs,
                timeout_s=8.0,
                msg="watch queried GitHub after ntfy wakeup",
            )
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 250), [])
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 251), [])
            self.assertEqual(len(ws.mock_deepseek.state.requests), 0)

    def test_f12_watch_exponential_backoff_on_repeated_sse_errors(self) -> None:
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.get_faults.extend([500, 502, 503])
            ws.write_config(ntfy={"reconnect_initial_s": 0.25, "reconnect_max_s": 2.0})
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(
                wp,
                lambda: len(ws.mock_ntfy.state.sse_connect_timestamps) >= 4,
                timeout_s=10.0,
                msg="4 SSE attempts after 3 errors",
            )
            ts = ws.mock_ntfy.state.sse_connect_timestamps
            # Total elapsed across 3 retries with backoff should exceed minimal tight-loop (<0.1s)
            self.assertGreater(ts[3] - ts[0], 0.35)

    def test_f12_watch_recovers_after_socket_timeout_without_crashing(self) -> None:
        with E2EWorkspace() as ws:
            # First connection stays silent past socket_timeout_s=0.4s, causing client timeout & reconnect
            ws.mock_ntfy.state.queue_sse_script([SseScriptStep(raw_bytes=b'event: open\ndata: {"event":"open"}\n\n')])
            ws.write_config(ntfy={"socket_timeout_s": 0.4, "reconnect_initial_s": 0.1, "reconnect_max_s": 0.5})
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(
                wp,
                lambda: ws.mock_ntfy.state.sse_connect_count >= 2,
                timeout_s=8.0,
                msg="Reconnect after socket_timeout_s",
            )
            self.assertIsNone(wp.proc.poll())

    def test_f12_watch_handles_sse_comments_and_multiline_data(self) -> None:
        with E2EWorkspace() as ws:
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(wp, lambda: ws.mock_ntfy.state.first_sse_connected.is_set(), msg="SSE connect")
            _setup_pr(ws, merge_files={"src/multi.cpp": "int m = 1;\n"}, pr_number=252)
            ws.mock_ntfy.state.push_sse_raw(
                ": heartbeat comment\n\n"
                "event: message\n"
                'data: {"id":"m1","event":"message",\n'
                'data: "topic":"e2e-review-wake","message":"wake"}\n\n'
            )
            _wait_for_watch(
                wp,
                lambda: len(ws.mock_github.state.get_comments(ws.owner_repo, 252)) >= 1,
                timeout_s=15.0,
                msg="PR #252 reviewed after multiline SSE data",
            )

    def test_f12_watch_no_listening_port_opened_by_bot(self) -> None:
        with E2EWorkspace() as ws:
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(wp, lambda: ws.mock_ntfy.state.first_sse_connected.is_set(), msg="SSE connect")
            pid = str(wp.proc.pid)
            if os.name == "nt":
                net = subprocess.run(
                    ["netstat", "-ano", "-p", "tcp"],
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    check=False,
                )
                listening = [
                    line for line in net.stdout.splitlines()
                    if "LISTENING" in line and re.search(rf"\b{re.escape(pid)}\s*$", line)
                ]
                self.assertEqual(listening, [], msg=f"Bot opened listening port(s): {listening}")
            else:
                ss = subprocess.run(["ss", "-tlnp"], capture_output=True, encoding="utf-8", check=False)
                self.assertNotIn(f"pid={pid},", ss.stdout)

    # --- F13 (5 tests) ---
    def test_f13_review_pr_refuses_cross_repository_fork_pr(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/fork2.cpp": "int f = 1;\n"}, pr_number=253, is_cross_repository=True)
            ws.write_config()
            proc = ws.run_cli(["review-pr", "253"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertGreaterEqual(len(ws.mock_github.state.requests), 1)
            self.assertRegex(proc.stdout + proc.stderr, r"(?i)cross|fork|isCrossRepository")
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 253), [])
            self.assertEqual(len(ws.mock_deepseek.state.requests), 0)

    def test_f13_comment_post_retries_or_preserves_queue_label_on_github_failure(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/postfail.cpp": "int p = 1;\n"}, pr_number=254)
            # Fail all comment POST attempts
            for _ in range(6):
                ws.mock_github.state.queue_fault(f"POST /repos/{ws.owner_repo}/issues/254/comments", 500)
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertNotEqual(proc.returncode, 0)
            comment_posts = [
                r for r in ws.mock_github.state.requests
                if r.method == "POST" and r.path.endswith("/issues/254/comments")
            ]
            self.assertGreaterEqual(len(comment_posts), 1, "Comment POST must have been attempted")
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 254), [])
            # Queue label MUST still be intact so next run retries
            self.assertIn("needs-audit", ws.mock_github.state.get_pr_labels(ws.owner_repo, 254))

    def test_f13_unparseable_pr_branch_or_missing_shas_skipped_safely(self) -> None:
        with E2EWorkspace() as ws:
            ws.mock_github.state.add_pr(
                owner_repo=ws.owner_repo,
                number=255,
                title="Corrupt PR",
                base_ref="review/base-bad",
                head_ref="review/merge-bad",
                base_sha="not-a-valid-sha!",
                head_sha="also-invalid!",
                labels=["needs-audit"],
            )
            _setup_pr(ws, merge_files={"src/valid_after_corrupt.cpp": "int ok = 1;\n"}, pr_number=259)
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertGreaterEqual(len(ws.mock_github.state.requests), 1)
            # Corrupt PR must not be audited or commented on, while valid PR #259 proceeds cleanly
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 255), [])
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 259)), 1)
            self.assertEqual(len(ws.mock_deepseek.state.requests), 1)

    def test_f13_concurrency_lock_blocks_overlapping_poll_once(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/lock.cpp": "int lk = 1;\n"}, pr_number=256)
            ws.mock_deepseek.state.queue_turns(
                [DeepSeekTurn(sleep_s=2.5, content="Slow Audit A.\nTriage: routine")]
            )
            ws.write_config()
            p1 = subprocess.Popen(
                [sys.executable, "-m", "bitcoin_review_bot", "--config", str(ws.config_path), "poll-once"],
                cwd=str(ws.caller_cwd),
                env=ws.build_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
            )
            try:
                # Wait until p1 has entered DeepSeek request (so p1 holds the concurrency lock)
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if len(ws.mock_deepseek.state.requests) >= 1:
                        break
                    if p1.poll() is not None:
                        out1, err1 = p1.communicate(timeout=2)
                        self.fail(f"First poll-once exited prematurely (rc={p1.returncode}): {out1}\n{err1}")
                    time.sleep(0.05)
                self.assertGreaterEqual(len(ws.mock_deepseek.state.requests), 1, "First poll-once never acquired lock")

                p2 = ws.run_cli(["poll-once"], timeout_s=10.0)
                out1, err1 = p1.communicate(timeout=20.0)
                self.assertEqual(p1.returncode, 0, msg=f"First run failed: {out1}\n{err1}")
                # Only 1 review comment may be posted (p2 skipped or refused due to active lock)
                self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 256)), 1)
                self.assertEqual(len(ws.mock_deepseek.state.requests), 1)
                _ = p2
            finally:
                if p1.poll() is None:
                    p1.kill()
                    p1.wait(timeout=5)

    def test_f13_github_token_never_leaked_on_error_stderr(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/errleak.cpp": "int el = 1;\n"}, pr_number=257)
            ws.mock_github.state.queue_fault("POST /graphql", 401, '{"message": "Bad credentials"}')
            ws.mock_github.state.queue_fault(f"GET /repos/{ws.owner_repo}/pulls", 401, '{"message": "Bad credentials"}')
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertGreaterEqual(len(ws.mock_github.state.requests), 1)
            combined = proc.stdout + proc.stderr
            self.assertNotIn("ghp_e2e_secret_gh_token_12345", combined)

    # --- F14 (5 tests) ---
    def test_f14_invalid_cli_subcommand_or_missing_config_arg_exits_nonzero(self) -> None:
        with E2EWorkspace() as ws:
            p1 = ws.run_cli(["unknown-subcommand"])
            self.assertNotEqual(p1.returncode, 0)
            out1 = p1.stdout + p1.stderr
            self.assertNotIn("No module named", out1)
            self.assertRegex(out1, r"(?i)usage:|invalid choice|unrecognized|error:")
            p2 = ws.run_cli(["poll-once"], include_config_flag=False)
            self.assertNotEqual(p2.returncode, 0)
            out2 = p2.stdout + p2.stderr
            self.assertNotIn("No module named", out2)
            self.assertRegex(out2, r"(?i)usage:|--config|required|error:")

    def test_f14_windows_install_and_uninstall_scripts_reference_valid_commands(self) -> None:
        win_dir = PROJECT_ROOT / "deploy" / "windows"
        install_ps1 = win_dir / "install-tasks.ps1"
        uninstall_ps1 = win_dir / "uninstall-tasks.ps1"
        self.assertTrue(install_ps1.is_file(), f"Missing {install_ps1}")
        self.assertTrue(uninstall_ps1.is_file(), f"Missing {uninstall_ps1}")
        inst_text = install_ps1.read_text(encoding="utf-8")
        uninst_text = uninstall_ps1.read_text(encoding="utf-8")
        self.assertIn("Register-ScheduledTask", inst_text)
        self.assertIn("poll-once", inst_text)
        self.assertIn("Unregister-ScheduledTask", uninst_text)

    def test_f14_systemd_units_harden_and_configure_env_file(self) -> None:
        sys_dir = PROJECT_ROOT / "deploy" / "systemd"
        services = list(sys_dir.glob("*.service"))
        self.assertTrue(services)
        joined = "\n".join(p.read_text(encoding="utf-8") for p in services)
        self.assertIn("EnvironmentFile=", joined)
        self.assertTrue("NoNewPrivileges=yes" in joined or "NoNewPrivileges=true" in joined)
        self.assertIn("PrivateTmp=", joined)

    def test_f14_deploy_env_example_contains_no_real_secrets(self) -> None:
        env_example = PROJECT_ROOT / "deploy" / "systemd" / "env.example"
        self.assertTrue(env_example.is_file(), f"Missing {env_example}")
        text = env_example.read_text(encoding="utf-8")
        for key in ("GH_TOKEN", "DEEPSEEK_API_KEY", "NTFY_TOKEN"):
            self.assertIn(key, text)
        for real_pat in (r"ghp_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{20,}", r"sk-[A-Za-z0-9]{20,}", r"tk_[A-Za-z0-9]{20,}"):
            self.assertNotRegex(text, real_pat)

    def test_f14_lock_released_after_failed_review_allowing_next_run(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/lockrel1.cpp": "int l1 = 1;\n"}, pr_number=258)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(status=500)] * 6)
            ws.agy_shim.set_rules([{"exit_code": 1, "stderr": "fail"}])
            ws.write_config()
            p1 = ws.run_cli(["poll-once"])
            self.assertNotEqual(p1.returncode, 0)

            # Next run must acquire lock cleanly and succeed now that AI backends recover
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(content="Recovered.\nTriage: routine")])
            ws.agy_shim.set_rules(
                [
                    {"response": "Audit B ok.\nTriage: routine"},
                    {"response": "Judge ok.\nTriage: routine"},
                ]
            )
            p2 = ws.run_cli(["poll-once"])
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 258)), 1)
