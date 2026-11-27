"""Tier 1 Category-Partition E2E tests for ntfy SSE, GitHub Poller/Publisher & CLI/Deploy (F12–F14, 15 tests)."""

from __future__ import annotations

import subprocess
import sys
import time
import tomllib
import unittest
from pathlib import Path

_E2E_DIR = Path(__file__).resolve().parent
if str(_E2E_DIR) not in sys.path:
    sys.path.insert(0, str(_E2E_DIR))

from harness import E2EWorkspace, PROJECT_ROOT, SseScriptStep, WatchProcess  # noqa: E402


def _setup_pr(
    ws: E2EWorkspace,
    *,
    merge_files: dict[str, str | bytes],
    pr_number: int,
    is_cross_repository: bool = False,
    labels: list[str] | None = None,
):
    pair = ws.seed_repo.create_pr_branches(merge_files=merge_files, title=f"Merge bitcoin/bitcoin#{31500 + pr_number}")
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
    raise AssertionError(f"Timed out waiting for condition ({timeout_s}s): {msg}\nstderr={wp.stderr_text}")


class TestTier1NtfyGithubCli(unittest.TestCase):
    # --- F12: Outbound ntfy SSE receiver (5 tests) ---
    def test_f12_watch_subscribes_sse_with_since_none(self) -> None:
        with E2EWorkspace() as ws:
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(wp, lambda: len(ws.mock_ntfy.state.requests) >= 1, msg="SSE GET request")
            req = ws.mock_ntfy.state.requests[0]
            self.assertEqual(req.method, "GET")
            self.assertIn("e2e-review-wake", req.path)
            self.assertIn("since=none", req.query)

    def test_f12_watch_sends_bearer_token_when_token_env_set(self) -> None:
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.expected_bearer_token = "tk_e2e_secret_ntfy_token_12345"
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(wp, lambda: ws.mock_ntfy.state.sse_connect_count >= 1, msg="Authenticated SSE connect")
            req = ws.mock_ntfy.state.requests[0]
            self.assertEqual(req.headers.get("Authorization"), "Bearer tk_e2e_secret_ntfy_token_12345")

    def test_f12_watch_wakes_and_reviews_on_sse_message_event(self) -> None:
        with E2EWorkspace() as ws:
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(wp, lambda: ws.mock_ntfy.state.first_sse_connected.is_set(), msg="SSE connect")
            _setup_pr(ws, merge_files={"src/wake.cpp": "int w = 1;\n"}, pr_number=201)
            ws.mock_ntfy.state.push_sse_message("e2e-review-wake", message="")
            _wait_for_watch(
                wp,
                lambda: (
                    len(ws.mock_github.state.get_comments(ws.owner_repo, 201)) >= 1
                    and "needs-audit" not in ws.mock_github.state.get_pr_labels(ws.owner_repo, 201)
                ),
                timeout_s=15.0,
                msg="PR #201 reviewed and labeled after SSE wake-up",
            )
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 201)), 1)
            self.assertEqual(ws.mock_github.state.get_pr_labels(ws.owner_repo, 201), ["audited"])

    def test_f12_watch_ignores_open_and_keepalive_events(self) -> None:
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.queue_sse_script(
                [
                    SseScriptStep(raw_bytes=b'event: open\ndata: {"event":"open"}\n\n'),
                    SseScriptStep(raw_bytes=b'event: keepalive\ndata: {"event":"keepalive"}\n\n', delay_s=0.1),
                    SseScriptStep(raw_bytes=b'event: keepalive\ndata: {"event":"keepalive"}\n\n', delay_s=0.1),
                ]
            )
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(wp, lambda: ws.mock_ntfy.state.sse_connect_count >= 1, msg="SSE open")
            time.sleep(0.5)
            # Only the initial startup poll should have queried GitHub; keepalives must NOT trigger extra polls
            gql_or_pulls = [
                r for r in ws.mock_github.state.requests
                if r.path in ("/graphql", f"/repos/{ws.owner_repo}/pulls")
            ]
            self.assertLessEqual(len(gql_or_pulls), 1, msg=f"Keepalives triggered extra GitHub polls: {gql_or_pulls}")

    def test_f12_watch_reconnects_after_sse_stream_drop(self) -> None:
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.queue_sse_script(
                [
                    SseScriptStep(raw_bytes=b'event: open\ndata: {"event":"open"}\n\n'),
                    SseScriptStep(drop_connection=True, delay_s=0.1),
                ]
            )
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for_watch(
                wp,
                lambda: ws.mock_ntfy.state.sse_connect_count >= 2,
                timeout_s=8.0,
                msg="SSE reconnect after drop",
            )

    # --- F13: GitHub queue poller & publisher (5 tests) ---
    def test_f13_poll_once_reviews_same_repo_pr_with_queue_label(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/same.cpp": "int s = 1;\n"}, pr_number=202, is_cross_repository=False)
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 202)), 1)
            self.assertEqual(ws.mock_github.state.get_pr_labels(ws.owner_repo, 202), ["audited"])

    def test_f13_poll_once_skips_cross_repository_fork_pr(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/fork.cpp": "int f = 1;\n"}, pr_number=203, is_cross_repository=True)
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 203), [])
            self.assertEqual(ws.mock_github.state.get_pr_labels(ws.owner_repo, 203), ["needs-audit"])
            self.assertEqual(len(ws.mock_deepseek.state.requests), 0)
            self.assertEqual(len(ws.agy_shim.read_calls()), 0)

    def test_f13_poll_once_skips_pr_without_queue_label(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/nolbl.cpp": "int n = 1;\n"}, pr_number=204, labels=["P2P"])
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 204), [])
            self.assertEqual(len(ws.mock_deepseek.state.requests), 0)

    def test_f13_publisher_creates_and_attaches_help_wanted_label(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/hw.cpp": "int hw = 1;\n"}, pr_number=205)
            ws.agy_shim.set_rules(
                [
                    {"response": "Audit B.\nTriage: routine"},
                    {"response": "**[Bug]** Regression.\nTriage: help-wanted"},
                ]
            )
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            labels = ws.mock_github.state.get_pr_labels(ws.owner_repo, 205)
            self.assertIn("help wanted", labels)
            self.assertIn("audited", labels)
            self.assertNotIn("needs-audit", labels)

    def test_f13_gh_token_used_only_by_outer_github_client(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/tok.cpp": "int t = 1;\n"}, pr_number=206)
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            # Outer GitHub client sent GH_TOKEN, AI stages did NOT receive GH_TOKEN
            gh_reqs = [r for r in ws.mock_github.state.requests if r.path.startswith(("/graphql", "/repos/"))]
            self.assertTrue(gh_reqs)
            self.assertTrue(
                any("ghp_e2e_secret_gh_token_12345" in r.headers.get("Authorization", "") for r in gh_reqs)
            )
            for call in ws.agy_shim.read_calls():
                self.assertNotIn("GH_TOKEN", call["env"])
            for dreq in ws.mock_deepseek.state.requests:
                self.assertNotIn("ghp_e2e_secret_gh_token_12345", str(dreq.headers) + dreq.raw_body)

    # --- F14: CLI & OS scheduler templates (5 tests) ---
    def test_f14_cli_help_and_subcommands_exist(self) -> None:
        with E2EWorkspace() as ws:
            proc = ws.run_cli(["--help"], include_config_flag=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out = proc.stdout + proc.stderr
            for sub in ("watch", "poll-once", "review-pr"):
                self.assertIn(sub, out)

    def test_f14_review_pr_subcommand_reviews_specific_pr(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/one.cpp": "int one = 1;\n"}, pr_number=207)
            _setup_pr(ws, merge_files={"src/two.cpp": "int two = 2;\n"}, pr_number=208)
            ws.write_config()
            proc = ws.run_cli(["review-pr", "208"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 208)), 1)
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 207), [])

    def test_f14_deploy_windows_task_templates_present_and_valid(self) -> None:
        win_dir = PROJECT_ROOT / "deploy" / "windows"
        self.assertTrue(win_dir.is_dir(), f"Missing {win_dir}")
        ps1_files = list(win_dir.glob("*.ps1"))
        self.assertTrue(ps1_files, f"No .ps1 scripts found in {win_dir}")
        combined = "\n".join(p.read_text(encoding="utf-8") for p in win_dir.rglob("*") if p.is_file())
        self.assertIn("bitcoin_review_bot", combined.replace("-", "_"))
        self.assertIn("poll-once", combined)

    def test_f14_deploy_systemd_units_present_and_valid(self) -> None:
        sys_dir = PROJECT_ROOT / "deploy" / "systemd"
        self.assertTrue(sys_dir.is_dir(), f"Missing {sys_dir}")
        services = list(sys_dir.glob("*.service"))
        timers = list(sys_dir.glob("*.timer"))
        self.assertTrue(services, f"No .service files in {sys_dir}")
        self.assertTrue(timers, f"No .timer files in {sys_dir}")
        for unit in services + timers:
            text = unit.read_text(encoding="utf-8")
            self.assertIn("[Unit]", text)
            self.assertIn("[Install]", text)
            if unit.suffix == ".service":
                self.assertIn("[Service]", text)
                self.assertIn("ExecStart=", text)
            else:
                self.assertIn("[Timer]", text)

    def test_f14_readme_and_pyproject_zero_external_deps(self) -> None:
        pyproject_path = PROJECT_ROOT / "pyproject.toml"
        readme_path = PROJECT_ROOT / "README.md"
        cfg_ex_path = PROJECT_ROOT / "config.example.toml"
        self.assertTrue(pyproject_path.is_file())
        self.assertTrue(readme_path.is_file(), f"Missing {readme_path}")
        self.assertTrue(cfg_ex_path.is_file(), f"Missing {cfg_ex_path}")
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        deps = data.get("project", {}).get("dependencies", [])
        self.assertEqual(deps, [], msg=f"External runtime dependencies forbidden: {deps}")
        self.assertIn(">=3.11", data.get("project", {}).get("requires-python", ""))
