"""Tier 5 Opaque-Box Adversarial E2E tests (7 tests)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

_E2E_DIR = Path(__file__).resolve().parent
if str(_E2E_DIR) not in sys.path:
    sys.path.insert(0, str(_E2E_DIR))

from harness import (  # noqa: E402
    DeepSeekTurn,
    E2EWorkspace,
    WatchProcess,
)


def _setup_pr(
    ws: E2EWorkspace,
    *,
    merge_files: dict[str, str | bytes],
    base_files: dict[str, str | bytes] | None = None,
    pr_number: int,
    title: str = "Merge bitcoin/bitcoin#32500: Tier 5 adversarial",
    is_cross_repository: bool = False,
    labels: list[str] | None = None,
):
    pair = ws.seed_repo.create_pr_branches(
        base_files=base_files,
        merge_files=merge_files,
        title=title,
    )
    pr = ws.mock_github.state.add_pr(
        owner_repo=ws.owner_repo,
        number=pr_number,
        title=f"[Review] {title}",
        body="Body",
        base_ref=pair.base_ref,
        head_ref=pair.head_ref,
        base_sha=pair.base_sha,
        head_sha=pair.merge_sha,
        is_cross_repository=is_cross_repository,
        labels=labels if labels is not None else ["needs-audit"],
    )
    return pair, pr


def _wait_for(predicate, *, timeout_s: float = 12.0, msg: str = "", wp: WatchProcess | None = None) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return
        if wp is not None and wp.proc.poll() is not None:
            raise AssertionError(
                f"watch exited prematurely (rc={wp.proc.returncode}): {msg}\n"
                f"stdout={wp.stdout_text}\nstderr={wp.stderr_text}"
            )
        time.sleep(0.05)
    extra = f"\nstderr={wp.stderr_text}" if wp is not None else ""
    raise AssertionError(f"Timed out waiting ({timeout_s}s): {msg}{extra}")


def _build_path_without_gh(ws: E2EWorkspace) -> str:
    """Build a minimal PATH containing git and python, excluding ws.bin_dir and any directory with `gh`."""
    dirs: list[str] = []
    git_exe = shutil.which("git")
    if git_exe:
        dirs.append(str(Path(git_exe).resolve().parent))
    py_dir = str(Path(sys.executable).resolve().parent)
    if py_dir not in dirs:
        dirs.append(py_dir)
    if os.name == "nt":
        sysroot = os.environ.get("SYSTEMROOT", r"C:\Windows")
        sys32 = str(Path(sysroot) / "System32")
        if sys32 not in dirs:
            dirs.append(sys32)
    else:
        for posix_dir in ("/usr/bin", "/bin"):
            if posix_dir not in dirs and Path(posix_dir).is_dir():
                dirs.append(posix_dir)

    filtered: list[str] = []
    bin_resolved = ws.bin_dir.resolve()
    for d in dirs:
        dp = Path(d).resolve()
        if dp == bin_resolved:
            continue
        if (dp / "gh.exe").is_file() or (dp / "gh").is_file():
            continue
        filtered.append(str(dp))
    return os.pathsep.join(filtered)


class TestTier5Adversarial(unittest.TestCase):
    def test_t5_non_ascii_src_filename_uses_src_round_budget(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(
                ws,
                base_files={"src/café.cpp": "int cafe() { return 0; }\n"},
                merge_files={"src/café.cpp": "int cafe() { return 1; }\n"},
                pr_number=501,
                title="Merge bitcoin/bitcoin#32501: non-ASCII src path",
            )
            turns = [
                DeepSeekTurn(tool_calls=[{"name": "list_dir", "arguments": {"path": "src"}}])
                for _ in range(6)
            ] + [DeepSeekTurn(content="Reviewed non-ASCII src/café.cpp.\nTriage: routine")]
            ws.mock_deepseek.state.queue_turns(turns)
            ws.write_config(pipeline={"max_rounds_src": 14, "max_rounds_other": 4})

            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertGreaterEqual(len(ws.mock_deepseek.state.requests), 6)
            self.assertEqual(len(ws.mock_deepseek.state.requests), 7)
            req0_prompt = ws.mock_deepseek.state.requests[0].body_json["messages"][1]["content"]
            self.assertIn("src/café.cpp", req0_prompt)
            self.assertNotIn('"src/caf', req0_prompt)
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 501)), 1)

    def test_t5_review_pr_cli_happy_path_invalid_number_and_lock_contention(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(
                ws,
                merge_files={"src/manual.cpp": "int m = 1;\n"},
                pr_number=502,
                labels=["P2P"],  # Explicitly without queue_label
            )
            _setup_pr(
                ws,
                merge_files={"src/locked.cpp": "int lk = 1;\n"},
                pr_number=503,
                labels=["needs-audit"],
            )
            ws.write_config()

            # 1. Invalid PR number 0 -> exit 2
            bad_proc = ws.run_cli(["review-pr", "0"])
            self.assertEqual(bad_proc.returncode, 2, msg=bad_proc.stderr)

            # 2. Happy path on same-repo PR without queue_label
            ok_proc = ws.run_cli(["review-pr", "502"])
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 502)), 1)
            self.assertEqual(set(ws.mock_github.state.get_pr_labels(ws.owner_repo, 502)), {"P2P", "audited"})

            # 3. Active poll-once holding review.lock -> review-pr exits 1 with "review.lock"
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(sleep_s=2.0, content="Slow A.\nTriage: routine")])
            initial_ds_count = len(ws.mock_deepseek.state.requests)
            p_poll = subprocess.Popen(
                [sys.executable, "-m", "bitcoin_review_bot", "--config", str(ws.config_path), "poll-once"],
                cwd=str(ws.caller_cwd),
                env=ws.build_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
            )
            try:
                _wait_for(
                    lambda: len(ws.mock_deepseek.state.requests) > initial_ds_count,
                    timeout_s=10.0,
                    msg="poll-once entered DeepSeek while holding review.lock",
                )
                contend_proc = ws.run_cli(["review-pr", "503"], timeout_s=10.0)
                self.assertEqual(contend_proc.returncode, 1, msg=contend_proc.stderr)
                self.assertIn("review.lock", contend_proc.stderr)
                out, err = p_poll.communicate(timeout=15.0)
                self.assertEqual(p_poll.returncode, 0, msg=f"stdout={out}\nstderr={err}")
            finally:
                if p_poll.poll() is None:
                    p_poll.kill()
                    p_poll.communicate(timeout=5.0)
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 503)), 1)

    def test_t5_watch_wakeup_waits_for_active_poll_once_lock_then_completes_review(self) -> None:
        with E2EWorkspace() as ws:
            ws.write_config()
            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for(
                lambda: ws.mock_ntfy.state.first_sse_connected.is_set() and len(ws.mock_github.state.requests) >= 1,
                timeout_s=10.0,
                msg="watch connected SSE and completed initial empty startup poll",
                wp=wp,
            )

            # Start poll-once for PR #504 with a slow DeepSeek turn holding review.lock
            _setup_pr(ws, merge_files={"src/first.cpp": "int f = 1;\n"}, pr_number=504)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(sleep_s=1.8, content="First A.\nTriage: routine")])
            p_poll = subprocess.Popen(
                [sys.executable, "-m", "bitcoin_review_bot", "--config", str(ws.config_path), "poll-once"],
                cwd=str(ws.caller_cwd),
                env=ws.build_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
            )
            try:
                _wait_for(
                    lambda: len(ws.mock_deepseek.state.requests) >= 1,
                    timeout_s=10.0,
                    msg="poll-once started DeepSeek review for PR #504",
                    wp=wp,
                )
                # Add PR #505 AFTER poll-once already snapshotted GitHub, then push SSE wakeup to watch
                _setup_pr(ws, merge_files={"src/second.cpp": "int s = 2;\n"}, pr_number=505)
                ws.mock_ntfy.state.push_sse_message("e2e-review-wake", message="")

                out, err = p_poll.communicate(timeout=15.0)
                self.assertEqual(p_poll.returncode, 0, msg=f"stdout={out}\nstderr={err}")
            finally:
                if p_poll.poll() is None:
                    p_poll.kill()
                    p_poll.communicate(timeout=5.0)

            _wait_for(
                lambda: len(ws.mock_github.state.get_comments(ws.owner_repo, 505)) == 1,
                timeout_s=15.0,
                msg="watch waited for review.lock and completed PR #505",
                wp=wp,
            )
            self.assertEqual(len(ws.mock_github.state.get_comments(ws.owner_repo, 504)), 1)
            self.assertNotIn("skipping wakeup poll cycle", wp.stderr_text)

    def test_t5_github_rest_fallback_end_to_end_when_gh_absent(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/rest.cpp": "int r = 1;\n"}, pr_number=506, labels=["needs-audit"])
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(content="**[Bug]** Race.\nTriage: help-wanted")])
            ws.agy_shim.set_rules(
                [
                    {"response": "Audit B.\nTriage: help-wanted"},
                    {"response": "**[Bug]** Confirmed.\nTriage: help-wanted"},
                ]
            )
            # Trigger a 422 on first POST /issues/506/labels so REST ensure_label (/labels) is also exercised
            ws.mock_github.state.queue_fault(
                f"POST /repos/{ws.owner_repo}/issues/506/labels",
                422,
                '{"message": "Validation Failed"}',
            )
            ws.write_config()

            clean_path = _build_path_without_gh(ws)
            self.assertIsNone(shutil.which("gh", path=clean_path))

            proc = ws.run_cli(
                ["poll-once"],
                env_overrides={
                    "PATH": clean_path,
                    "ProgramFiles": "",
                    "ProgramFiles(x86)": "",
                    "LOCALAPPDATA": "",
                },
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(ws.gh_shim.read_calls(), [])

            seen_endpoints = {(r.method, r.path) for r in ws.mock_github.state.requests}
            self.assertIn(("GET", f"/repos/{ws.owner_repo}/pulls"), seen_endpoints)
            self.assertIn(("POST", f"/repos/{ws.owner_repo}/issues/506/comments"), seen_endpoints)
            self.assertIn(("POST", f"/repos/{ws.owner_repo}/issues/506/labels"), seen_endpoints)
            self.assertIn(("POST", f"/repos/{ws.owner_repo}/labels"), seen_endpoints)
            self.assertIn(("DELETE", f"/repos/{ws.owner_repo}/issues/506/labels/needs-audit"), seen_endpoints)
            self.assertEqual(set(ws.mock_github.state.get_pr_labels(ws.owner_repo, 506)), {"audited", "help wanted"})

    def test_t5_ntfy_sse_302_redirect_refused_without_token_leak_and_recovers(self) -> None:
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.expected_bearer_token = "tk_e2e_secret_ntfy_token_12345"
            ws.mock_ntfy.state.get_faults.append((302, {"Location": ws.mock_deepseek.trap_url}))
            ws.write_config()

            wp = ws.start_watch()
            self.addCleanup(wp.stop)
            _wait_for(
                lambda: ws.mock_ntfy.state.first_sse_connected.is_set() and ws.mock_ntfy.state.sse_connect_count >= 2,
                timeout_s=12.0,
                msg="watch recovered to 200 SSE after 302 redirect",
                wp=wp,
            )

            _setup_pr(ws, merge_files={"src/ntfy302.cpp": "int n = 1;\n"}, pr_number=507)
            ws.mock_ntfy.state.push_sse_message("e2e-review-wake", message="")
            _wait_for(
                lambda: len(ws.mock_github.state.get_comments(ws.owner_repo, 507)) == 1,
                timeout_s=15.0,
                msg="watch processed PR #507 after recovering from 302 SSE fault",
                wp=wp,
            )
            wp.stop()

            self.assertEqual(ws.mock_deepseek.state.redirect_trap_requests, [])
            self.assertIn("302", wp.stderr_text)
            self.assertNotIn("tk_e2e_secret_ntfy_token_12345", wp.stderr_text)
            self.assertNotIn("tk_e2e_secret_ntfy_token_12345", wp.stdout_text)

    def test_t5_custom_secret_env_names_redacted_on_failure_and_stripped_from_ai(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/custom_sec.cpp": "int cs = 1;\n"}, pr_number=508)
            ws.write_config(
                repository={"github_token_env": "MY_CUSTOM_GH"},
                ntfy={"token_env": "MY_CUSTOM_NTFY"},
                backends={"deepseek_api": {"api_key_env": "MY_CUSTOM_DS"}},
            )
            custom_gh = "ghp_custom_secret_value_xyz"
            custom_ntfy = "tk_custom_ntfy_value_xyz"
            custom_ds = "sk_custom_ds_value_xyz"

            ws.mock_github.state.queue_fault(
                f"POST /repos/{ws.owner_repo}/issues/508/comments",
                401,
                f'{{"message": "Bad credentials {custom_gh} {custom_ntfy} {custom_ds}"}}',
            )
            proc = ws.run_cli(
                ["poll-once"],
                env_removals=("GH_TOKEN", "NTFY_TOKEN", "DEEPSEEK_API_KEY"),
                env_overrides={
                    "MY_CUSTOM_GH": custom_gh,
                    "MY_CUSTOM_NTFY": custom_ntfy,
                    "MY_CUSTOM_DS": custom_ds,
                },
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stderr)
            combined_out = proc.stdout + "\n" + proc.stderr
            for secret_val in (custom_gh, custom_ntfy, custom_ds):
                self.assertNotIn(secret_val, combined_out)
            self.assertIn("[REDACTED]", proc.stderr)

            agy_calls = ws.agy_shim.read_calls()
            self.assertGreaterEqual(len(agy_calls), 2)
            for call in agy_calls:
                for env_name in ("MY_CUSTOM_GH", "MY_CUSTOM_NTFY", "MY_CUSTOM_DS", "GH_TOKEN", "NTFY_TOKEN", "DEEPSEEK_API_KEY"):
                    self.assertNotIn(env_name, call["env"])
                env_dump = str(call["env"])
                for secret_val in (custom_gh, custom_ntfy, custom_ds):
                    self.assertNotIn(secret_val, env_dump)

            ds_reqs = ws.mock_deepseek.state.requests
            self.assertGreaterEqual(len(ds_reqs), 1)
            for req in ds_reqs:
                self.assertNotIn(custom_gh, str(req.headers) + req.raw_body)
                self.assertNotIn(custom_ntfy, str(req.headers) + req.raw_body)

    def test_t5_deepseek_stubborn_tool_calls_on_nudge_falls_back_gracefully_to_audit_b(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"doc/guide.md": "Docs change\n"}, pr_number=509)
            # Queue stubborn tool_calls beyond max_rounds_other (2) + final nudge round (1) = 3 turns
            ws.mock_deepseek.state.queue_turns(
                [DeepSeekTurn(tool_calls=[{"name": "list_dir", "arguments": {"path": "."}}]) for _ in range(5)]
            )
            ws.agy_shim.set_rules([{"response": "SURVIVING_AUDIT_B_FALLBACK\nTriage: routine"}])
            ws.write_config(pipeline={"max_rounds_other": 2, "fallback_on_failure": True})

            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(len(ws.mock_deepseek.state.requests), 3)
            comments = ws.mock_github.state.get_comments(ws.owner_repo, 509)
            self.assertEqual(len(comments), 1)
            body = comments[0]["body"]
            self.assertIn("SURVIVING_AUDIT_B_FALLBACK", body)
            self.assertIn("Warning", body)
            self.assertEqual(ws.mock_github.state.get_pr_labels(ws.owner_repo, 509), ["audited"])


if __name__ == "__main__":
    unittest.main()
