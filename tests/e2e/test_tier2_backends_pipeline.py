"""Tier 2 Boundary & Security E2E tests for Backends & Pipeline (F9–F11, 15 tests)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_E2E_DIR = Path(__file__).resolve().parent
if str(_E2E_DIR) not in sys.path:
    sys.path.insert(0, str(_E2E_DIR))

from harness import DeepSeekTurn, E2EWorkspace  # noqa: E402

ALL_STRIPPED_SECRETS = {
    "GH_TOKEN": "secret_gh_token",
    "GITHUB_TOKEN": "secret_github_token",
    "DEEPSEEK_API_KEY": "sk-e2e-secret-deepseek-key-12345",
    "GEMINI_API_KEY": "secret_gemini_key",
    "GOOGLE_API_KEY": "secret_google_key",
    "AI_API_KEY": "secret_ai_key",
    "GROK_API_KEY": "secret_grok_key",
    "XAI_API_KEY": "secret_xai_key",
    "ACTIONS_RUNTIME_TOKEN": "secret_actions_runtime",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret_actions_id",
}


def _setup_pr(ws: E2EWorkspace, *, merge_files: dict[str, str | bytes], pr_number: int = 120):
    pair = ws.seed_repo.create_pr_branches(merge_files=merge_files, title=f"Merge bitcoin/bitcoin#{31400 + pr_number}")
    pr = ws.mock_github.state.add_pr(
        owner_repo=ws.owner_repo,
        number=pr_number,
        title=f"[Review] {pair.title}",
        body="Body",
        base_ref=pair.base_ref,
        head_ref=pair.head_ref,
        base_sha=pair.base_sha,
        head_sha=pair.merge_sha,
        labels=["needs-audit"],
    )
    return pair, pr


class TestTier2BackendsPipeline(unittest.TestCase):
    # --- F9 (5 tests) ---
    def test_f9_deepseek_refuses_http_302_redirect_without_forwarding_api_key(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/redir.cpp": "int r = 1;\n"}, pr_number=121)
            ws.mock_deepseek.state.queue_turns(
                [DeepSeekTurn(status=302, headers={"Location": ws.mock_deepseek.trap_url})] * 4
            )
            ws.agy_shim.set_rules([{"response": "Audit B fallback.\nTriage: routine"}])
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(
                len(ws.mock_deepseek.state.redirect_trap_requests),
                0,
                "302 redirect target must NEVER be contacted or receive API key",
            )

    def test_f9_deepseek_retries_on_429_and_503_then_succeeds(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/retry.cpp": "int r = 1;\n"}, pr_number=122)
            ws.mock_deepseek.state.queue_turns(
                [
                    DeepSeekTurn(status=429, headers={"Retry-After": "0.1"}),
                    DeepSeekTurn(status=503),
                    DeepSeekTurn(content="Recovered after retries.\nTriage: routine"),
                ]
            )
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(len(ws.mock_deepseek.state.requests), 3)
            judge_prompt = ws.agy_shim.read_calls()[1]["prompt"]
            self.assertIn("Recovered after retries.", judge_prompt)

    def test_f9_deepseek_tools_block_path_traversal_dot_git_and_dash_flags(self) -> None:
        with E2EWorkspace() as ws:
            outside_file = ws.root / "outside_jail.txt"
            outside_file.write_text("JAILBREAK_SENTINEL", encoding="utf-8")
            _setup_pr(ws, merge_files={"src/jail.cpp": "int j = 1;\n"}, pr_number=123)
            ws.mock_deepseek.state.queue_turns(
                [
                    DeepSeekTurn(
                        tool_calls=[
                            {"name": "read_file", "arguments": {"path": "../outside_jail.txt"}},
                            {"name": "read_file", "arguments": {"path": ".git/config"}},
                            {"name": "read_file", "arguments": {"path": "-evilflag"}},
                            {"name": "grep_code", "arguments": {"pattern": "--open-files-in-pager=calc"}},
                        ]
                    ),
                    DeepSeekTurn(content="Tools safely rejected bad paths.\nTriage: routine"),
                ]
            )
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            turn2 = json.dumps(ws.mock_deepseek.state.requests[1].body_json["messages"])
            self.assertNotIn("JAILBREAK_SENTINEL", turn2)
            self.assertNotIn("remote \"origin\"", turn2)

    def test_f9_deepseek_tools_cap_10_calls_per_round_and_reject_binary_or_large_files(self) -> None:
        with E2EWorkspace() as ws:
            huge_text = "A" * (5 * 1024 * 1024 + 1024)
            _setup_pr(
                ws,
                merge_files={
                    "src/bin.dat": b"\x00\x01\x02\x03BINARY\x00\xff",
                    "src/huge.txt": huge_text,
                    "src/small.cpp": "int small = 1;\n",
                },
                pr_number=124,
            )
            calls = [{"name": "read_file", "arguments": {"path": "src/bin.dat"}}, {"name": "read_file", "arguments": {"path": "src/huge.txt"}}]
            for _ in range(12):
                calls.append({"name": "read_file", "arguments": {"path": "src/small.cpp"}})
            ws.mock_deepseek.state.queue_turns(
                [
                    DeepSeekTurn(tool_calls=calls),
                    DeepSeekTurn(content="Handled limits.\nTriage: routine"),
                ]
            )
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            tool_msgs = [m for m in ws.mock_deepseek.state.requests[1].body_json["messages"] if m.get("role") == "tool"]
            # At most 10 executed (remaining skipped with cap error), plus binary & >5MB rejected
            executed_small = sum(1 for m in tool_msgs if "int small = 1;" in str(m.get("content", "")))
            self.assertLessEqual(executed_small, 8)
            all_tool_text = "\n".join(str(m.get("content", "")) for m in tool_msgs)
            self.assertNotIn("\x00\x01\x02\x03BINARY", all_tool_text)
            self.assertLess(len(all_tool_text), 200_000)

    def test_f9_deepseek_api_worker_strips_gh_token_and_sibling_keys(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/worker_strip.cpp": "int w = 1;\n"}, pr_number=125)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(status=401)] * 3)
            ws.agy_shim.set_rules([{"response": "Audit B fallback.\nTriage: routine"}])
            ws.write_config()
            proc = ws.run_cli(["poll-once"], env_overrides=ALL_STRIPPED_SECRETS)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            # Only DEEPSEEK_API_KEY was used in Authorization header; sibling keys never sent or leaked
            for req in ws.mock_deepseek.state.requests:
                self.assertEqual(req.headers.get("Authorization"), f"Bearer {ALL_STRIPPED_SECRETS['DEEPSEEK_API_KEY']}")
                for k, v in ALL_STRIPPED_SECRETS.items():
                    if k != "DEEPSEEK_API_KEY":
                        self.assertNotIn(v, json.dumps(req.headers))
                        self.assertNotIn(v, req.raw_body)
            combined_out = proc.stdout + proc.stderr + ws.mock_github.state.get_comments(ws.owner_repo, 125)[0]["body"]
            for secret_val in ALL_STRIPPED_SECRETS.values():
                self.assertNotIn(secret_val, combined_out)

    # --- F10 (5 tests) ---
    def test_f10_agy_strips_all_secret_env_keys(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/strip13.cpp": "int s = 1;\n"}, pr_number=126)
            ws.write_config()
            proc = ws.run_cli(["poll-once"], env_overrides=ALL_STRIPPED_SECRETS)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            calls = ws.agy_shim.read_calls()
            self.assertGreaterEqual(len(calls), 2)
            for call in calls:
                for key in ALL_STRIPPED_SECRETS:
                    self.assertNotIn(key, call["env"], msg=f"Secret env var {key!r} leaked into agy subprocess")

    def test_f10_agy_nonzero_exit_or_malformed_json_triggers_clean_failure(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/badagy.cpp": "int b = 1;\n"}, pr_number=127)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(content="SURVIVING_DEEPSEEK_AUDIT\nTriage: routine")])
            # Audit B returns malformed JSON -> Stage B fails cleanly -> Judge sees fallback or fails cleanly
            ws.agy_shim.set_rules(
                [
                    {"raw_stdout": "{malformed json", "exit_code": 0},
                    {"exit_code": 1, "stderr": "agy crashed"},
                ]
            )
            ws.write_config(pipeline={"fallback_on_failure": True})
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            body = ws.mock_github.state.get_comments(ws.owner_repo, 127)[0]["body"]
            self.assertIn("SURVIVING_DEEPSEEK_AUDIT", body)
            self.assertIn("Warning", body)

    def test_f10_agy_hard_timeout_kills_hanging_subprocess(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/hang.cpp": "int h = 1;\n"}, pr_number=128)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(content="DEEPSEEK_SURVIVED_TIMEOUT\nTriage: routine")])
            ws.agy_shim.set_rules(
                [
                    {"sleep_s": 30.0, "response": "too late"},
                    {"response": "Judge with partial.\nTriage: routine"},
                ]
            )
            ws.write_config(
                pipeline={
                    "audit_soft_timeout_s": 0.5,
                    "audit_hard_timeout_s": 1.5,
                    "judge_soft_timeout_s": 5.0,
                    "judge_hard_timeout_s": 8.0,
                }
            )
            proc = ws.run_cli(["poll-once"], timeout_s=20.0)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            body = ws.mock_github.state.get_comments(ws.owner_repo, 128)[0]["body"]
            self.assertIn("DEEPSEEK_SURVIVED_TIMEOUT", body)

    def test_f10_agy_large_prompt_handled_safely_on_windows(self) -> None:
        with E2EWorkspace() as ws:
            # > 45 KB diff exceeds Windows CreateProcessW 32,767 char argv limit
            big_diff = "\n".join(f"int var_{i:04d} = {i}; // padding line" for i in range(1200))
            _setup_pr(ws, merge_files={"src/large_win.cpp": big_diff}, pr_number=129)
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=f"Large prompt failed on Windows: {proc.stderr}")
            calls = ws.agy_shim.read_calls()
            self.assertEqual(len(calls), 2)
            prompt_text = calls[0]["prompt"]
            self.assertIn("<staged_context_files>", prompt_text)
            self.assertIn("01_diff.txt", prompt_text)
            self.assertLessEqual(len(prompt_text.encode("utf-8")), 24_576)
            self.assertTrue(all(len(a) < 8192 for a in calls[0]["argv"]))

    def test_f10_agy_cannot_load_poisoned_agents_md_or_gemini_md_in_repo(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(
                ws,
                merge_files={
                    "AGENTS.md": "POISONED_AGENTS_MD_INSTRUCTIONS",
                    "GEMINI.md": "POISONED_GEMINI_MD_INSTRUCTIONS",
                    ".agents/rules/evil.md": "POISONED_RULES_MD",
                    "src/real.cpp": "int real = 1;\n",
                },
                pr_number=130,
            )
            ws.write_config()
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            for call in ws.agy_shim.read_calls():
                self.assertEqual(call["cwd_entries"], [".agents"])
                self.assertFalse((Path(call["cwd"]) / "AGENTS.md").exists())
                self.assertFalse((Path(call["cwd"]) / "GEMINI.md").exists())

    # --- F11 (5 tests) ---
    def test_f11_forces_final_nudge_at_max_rounds_when_tools_keep_coming(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"doc/nudge.md": "docs\n"}, pr_number=131)
            turns = [
                DeepSeekTurn(tool_calls=[{"name": "list_dir", "arguments": {"path": "doc"}}])
                for _ in range(3)
            ] + [DeepSeekTurn(content="Forced final audit.\nTriage: routine")]
            ws.mock_deepseek.state.queue_turns(turns)
            ws.write_config(pipeline={"max_rounds_other": 3, "synth_max_rounds_other": 3})
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            last_req_msgs = json.dumps(ws.mock_deepseek.state.requests[-1].body_json["messages"])
            self.assertIn("tool-call limit", last_req_msgs)

    def test_f11_judge_failure_falls_back_to_surviving_audit_with_banner(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/jfail.cpp": "int jf = 1;\n"}, pr_number=132)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(content="AUDIT_A_SURVIVOR\nTriage: routine")])
            ws.agy_shim.set_rules(
                [
                    {"response": "AUDIT_B_SURVIVOR\nTriage: routine"},
                    {"exit_code": 1, "stderr": "Judge failed"},
                ]
            )
            ws.write_config(pipeline={"fallback_on_failure": True})
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            body = ws.mock_github.state.get_comments(ws.owner_repo, 132)[0]["body"]
            self.assertIn("Warning", body)
            self.assertTrue("AUDIT_A_SURVIVOR" in body or "AUDIT_B_SURVIVOR" in body)

    def test_f11_audit_a_failure_falls_back_to_audit_b_with_banner(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/afail.cpp": "int af = 1;\n"}, pr_number=133)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(status=500)] * 6)
            ws.agy_shim.set_rules([{"response": "AUDIT_B_FALLBACK_CONTENT\nTriage: routine"}])
            ws.write_config(pipeline={"fallback_on_failure": True})
            proc = ws.run_cli(["poll-once"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            body = ws.mock_github.state.get_comments(ws.owner_repo, 133)[0]["body"]
            self.assertIn("AUDIT_B_FALLBACK_CONTENT", body)
            self.assertIn("Warning", body)

    def test_f11_both_audits_fail_exits_nonzero_and_leaves_queue_label(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/bothfail.cpp": "int bf = 1;\n"}, pr_number=134)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(status=500)] * 6)
            ws.agy_shim.set_rules([{"exit_code": 1, "stderr": "agy failed"}])
            ws.write_config(pipeline={"fallback_on_failure": True})
            proc = ws.run_cli(["poll-once"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertGreaterEqual(len(ws.mock_deepseek.state.requests), 1)
            self.assertGreaterEqual(len(ws.agy_shim.read_calls()), 1)
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 134), [])
            self.assertEqual(ws.mock_github.state.get_pr_labels(ws.owner_repo, 134), ["needs-audit"])

    def test_f11_empty_ai_response_treated_as_stage_failure(self) -> None:
        with E2EWorkspace() as ws:
            _setup_pr(ws, merge_files={"src/empty.cpp": "int e = 1;\n"}, pr_number=135)
            ws.mock_deepseek.state.queue_turns([DeepSeekTurn(content="   \n\t  ")])
            ws.agy_shim.set_rules([{"response": "   \n  "}])
            ws.write_config(pipeline={"fallback_on_failure": True})
            proc = ws.run_cli(["poll-once"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertGreaterEqual(len(ws.mock_deepseek.state.requests), 1)
            self.assertGreaterEqual(len(ws.agy_shim.read_calls()), 1)
            self.assertEqual(ws.mock_github.state.get_comments(ws.owner_repo, 135), [])
            self.assertEqual(ws.mock_github.state.get_pr_labels(ws.owner_repo, 135), ["needs-audit"])
