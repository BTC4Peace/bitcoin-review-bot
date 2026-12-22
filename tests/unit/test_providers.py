"""Unit tests for bitcoin_review_bot.providers."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.config import BackendConfig
from bitcoin_review_bot.models import TokenUsage
from bitcoin_review_bot.prompt import FINAL_ROUND_NUDGE
from bitcoin_review_bot.providers import create_provider, create_provider_from_config
from bitcoin_review_bot.providers.base import (
    MAX_ALLOWED_TOOL_ROUNDS,
    MAX_TOOL_CALLS_PER_ROUND,
    BaseProvider,
    ToolCall,
    TurnResult,
    has_leaked_tool_markup,
    run_provider_stage,
    strip_leaked_tool_markup,
)
from bitcoin_review_bot.providers.openai_compat import OpenAICompatProvider
from bitcoin_review_bot.tools import TOOL_SPECS


class _FakeClock:
    def __init__(self, step: float = 0.0) -> None:
        self.now = 100.0
        self.step = step

    def __call__(self) -> float:
        val = self.now
        self.now += self.step
        return val


class _ScriptedProvider(BaseProvider):
    def __init__(self, turns: list[TurnResult]) -> None:
        self.turns = list(turns)
        self.allow_tools_history: list[bool] = []
        self.nudges: list[str] = []
        self.tool_results_history: list[list[tuple[ToolCall, str]]] = []

    def init_conversation(self, system_prompt: str, user_content: str) -> None:
        return None

    def call_turn(self, *, allow_tools: bool, timeout_s=None, deadline_monotonic=None) -> TurnResult:
        self.allow_tools_history.append(allow_tools)
        return self.turns.pop(0)

    def append_tool_results(self, turn: TurnResult, results: list[tuple[ToolCall, str]]) -> None:
        self.tool_results_history.append(results)

    def append_final_nudge(self, nudge_text: str) -> None:
        self.nudges.append(nudge_text)


class ProvidersTests(unittest.TestCase):
    def test_registry_creation_and_validation(self) -> None:
        ds = create_provider("deepseek_api", api_key="sk-ds")
        self.assertIsInstance(ds, OpenAICompatProvider)

        compat_cfg = BackendConfig(
            name="custom",
            kind="openai_compat",
            model="qwen-coder",
            api_url="https://llm.example.com/v1/chat/completions",
            api_key_env="CUSTOM_KEY",
        )
        compat = create_provider_from_config(compat_cfg, api_key="sk-custom")
        self.assertIsInstance(compat, OpenAICompatProvider)

        with self.assertRaises(ValueError):
            create_provider("gemini_api", api_key="gem-key")

        with self.assertRaises(ValueError):
            create_provider("unknown_provider", api_key="sk-x")
        with self.assertRaises(ValueError):
            create_provider("openai_compat", model="m", api_url="", api_key="sk-x")

    def test_openai_compat_headers_reasoning_content_and_usage(self) -> None:
        prov = OpenAICompatProvider(
            provider_name="deepseek_api",
            api_url="https://api.deepseek.com/chat/completions",
            model="deepseek-reasoner",
            api_key="sk-secret-abc",
            tool_specs=TOOL_SPECS,
        )
        prov.init_conversation("sys", "usr")

        turn1_resp = {
            "model": "deepseek-reasoner",
            "usage": {
                "prompt_tokens": 100,
                "prompt_cache_hit_tokens": 40,
                "completion_tokens": 25,
                "completion_tokens_details": {"reasoning_tokens": 10},
                "total_tokens": 125,
            },
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "reasoning_content": "COT_KEEP_ME",
                        "tool_calls": [
                            {"id": "tc1", "type": "function", "function": {"name": "list_dir", "arguments": "{}"}}
                        ],
                    },
                }
            ],
        }
        turn2_resp = {
            "model": "deepseek-reasoner",
            "usage": {"prompt_tokens": 200, "completion_tokens": 50, "total_tokens": 250},
            "choices": [
                {
                    "finish_reason": "length",
                    "message": {"role": "assistant", "content": "Final review"},
                }
            ],
        }

        captured_calls: list[tuple[str, dict[str, str], dict]] = []

        def fake_post(url, headers, payload, **kwargs):
            captured_calls.append((url, dict(headers), dict(payload)))
            return turn1_resp if len(captured_calls) == 1 else turn2_resp

        with mock.patch("bitcoin_review_bot.providers.openai_compat.post_json", side_effect=fake_post):
            t1 = prov.call_turn(allow_tools=True)
            self.assertEqual(t1.usage.cache_hit, 40)
            self.assertEqual(t1.usage.reasoning, 10)
            self.assertEqual(t1.usage.api_calls, 1)
            self.assertEqual(len(t1.tool_calls), 1)
            prov.append_tool_results(t1, [(t1.tool_calls[0], "file.cpp")])
            prov.append_final_nudge("Write now.")
            t2 = prov.call_turn(allow_tools=False)

        self.assertIn("Output truncated by model max-token limit.", t2.text)
        self.assertEqual(t1.finish_reason, "tool_calls")
        self.assertEqual(t2.finish_reason, "length")
        self.assertEqual(captured_calls[0][1]["Authorization"], "Bearer sk-secret-abc")
        self.assertNotIn("sk-secret-abc", str(captured_calls[0][2]))
        self.assertEqual(captured_calls[0][2]["tool_choice"], "auto")
        self.assertEqual(captured_calls[1][2]["tool_choice"], "none")
        msgs = captured_calls[1][2]["messages"]
        asst = [m for m in msgs if m["role"] == "assistant"][0]
        self.assertEqual(asst["reasoning_content"], "COT_KEEP_ME")

    def test_run_provider_stage_caps_rounds_tools_timeouts_and_sanitizes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "a.txt").write_text("hello\n", encoding="utf-8")

            # Test MAX_TOOL_CALLS_PER_ROUND = 10 cap and max_rounds nudge
            many_calls = [ToolCall(id=f"c{i}", name="list_dir", args={}) for i in range(13)]
            prov = _ScriptedProvider(
                [
                    TurnResult(text="", tool_calls=many_calls, usage=TokenUsage(prompt=10, api_calls=1)),
                    TurnResult(text="", tool_calls=[ToolCall(id="x", name="list_dir", args={})], usage=TokenUsage(prompt=20, api_calls=1)),
                    TurnResult(text="Audit ![img](https://evil/a.png)\nTriage: routine", usage=TokenUsage(prompt=30, api_calls=1)),
                ]
            )
            res = run_provider_stage(
                prov,
                repo_root=repo,
                system_prompt="sys",
                user_content="usr",
                max_rounds=2,
                soft_timeout_s=100.0,
                hard_timeout_s=200.0,
                default_model="m1",
            )
            self.assertEqual(res.rounds_used, 3)
            self.assertEqual(res.usage.api_calls, 3)
            self.assertEqual(res.usage.tool_calls, MAX_TOOL_CALLS_PER_ROUND + 1)
            self.assertIn("Skipped: max 10 tool calls", prov.tool_results_history[0][10][1])
            self.assertEqual(prov.allow_tools_history, [True, True, False])
            self.assertEqual(prov.nudges, [FINAL_ROUND_NUDGE])
            self.assertNotIn("![img]", res.text)

            # Test MAX_ALLOWED_TOOL_ROUNDS ceiling (20)
            twenty = [
                TurnResult(text="", tool_calls=[ToolCall(id=f"r{i}", name="list_dir", args={})])
                for i in range(MAX_ALLOWED_TOOL_ROUNDS)
            ] + [TurnResult(text="Done")]
            prov_ceil = _ScriptedProvider(twenty)
            res_ceil = run_provider_stage(
                prov_ceil,
                repo_root=repo,
                system_prompt="s",
                user_content="u",
                max_rounds=99,
            )
            self.assertEqual(res_ceil.rounds_used, MAX_ALLOWED_TOOL_ROUNDS + 1)
            self.assertEqual(res_ceil.text, "Done")

            # Test soft_timeout_s triggers FINAL_ROUND_NUDGE early
            prov_soft = _ScriptedProvider(
                [
                    TurnResult(text="", tool_calls=[ToolCall(id="t1", name="list_dir", args={})]),
                    TurnResult(text="Forced by soft timeout"),
                ]
            )
            res_soft = run_provider_stage(
                prov_soft,
                repo_root=repo,
                system_prompt="s",
                user_content="u",
                max_rounds=10,
                soft_timeout_s=1.5,
                hard_timeout_s=50.0,
                clock=_FakeClock(step=1.0),
            )
            self.assertEqual(res_soft.text, "Forced by soft timeout")
            self.assertEqual(prov_soft.allow_tools_history, [True, False])

            # Test hard_timeout_s raises TimeoutError
            prov_hard = _ScriptedProvider([TurnResult(text="never reached")])
            with self.assertRaises(TimeoutError):
                run_provider_stage(
                    prov_hard,
                    repo_root=repo,
                    system_prompt="s",
                    user_content="u",
                    hard_timeout_s=0.5,
                    clock=_FakeClock(step=1.0),
                )

            # Test empty final output raises RuntimeError
            prov_empty = _ScriptedProvider([TurnResult(text="   \n  ")])
            with self.assertRaises(RuntimeError):
                run_provider_stage(prov_empty, repo_root=repo, system_prompt="s", user_content="u")

    def test_dsml_and_leaked_tool_markup_guard(self) -> None:
        dsml_fullwidth = "<｜DSML｜function_calls>\n<｜DSML｜invoke name=\"read_file\">\n</｜DSML｜invoke>\n</｜DSML｜function_calls>"
        dsml_ascii = "<|DSML|function_calls><|DSML|invoke name=\"grep_code\">abc</|DSML|function_calls>"
        tool_call_xml = "<tool_call>{\"name\": \"read_file\"}</tool_call>"
        func_calls_unclosed = "<function_calls><invoke name=\"list_dir\">truncated"
        dsml_trunc_no_gt = "<｜DSML｜function_calls"
        tool_call_trunc_no_gt = "<tool_call name=\"x\""
        func_calls_trunc_no_gt = "<function_calls"
        closing_trunc_no_gt = "</tool_call"

        for raw in (
            dsml_fullwidth,
            dsml_ascii,
            tool_call_xml,
            func_calls_unclosed,
            dsml_trunc_no_gt,
            tool_call_trunc_no_gt,
            func_calls_trunc_no_gt,
            closing_trunc_no_gt,
        ):
            self.assertTrue(has_leaked_tool_markup(raw), msg=raw)
            self.assertEqual(strip_leaked_tool_markup(raw), "", msg=raw)

        self.assertFalse(has_leaked_tool_markup("## Summary\nClean review.\nTriage: routine"))
        mixed = "Keep this review.\n<｜DSML｜function_calls>leaked\nTriage: routine"
        self.assertTrue(has_leaked_tool_markup(mixed))
        self.assertEqual(strip_leaked_tool_markup(mixed), "Keep this review.")
        self.assertEqual(strip_leaked_tool_markup("Review body\n<tool_call"), "Review body")
        self.assertEqual(strip_leaked_tool_markup("Review body\n<｜DSML｜function_calls"), "Review body")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # 1. Leaked DSML triggers 1 bounded retry (allow_tools=False) and recovers cleanly
            prov_recover = _ScriptedProvider(
                [
                    TurnResult(
                        text=dsml_fullwidth,
                        usage=TokenUsage(prompt=10, completion=5, total=15, api_calls=1),
                        model="deepseek-chat",
                    ),
                    TurnResult(
                        text="## Summary\nRecovered audit.\nTriage: routine",
                        usage=TokenUsage(prompt=20, completion=10, total=30, api_calls=1),
                        model="deepseek-chat",
                    ),
                ]
            )
            res_rec = run_provider_stage(
                prov_recover,
                repo_root=repo,
                system_prompt="s",
                user_content="u",
                stage_label="Audit A",
            )
            self.assertEqual(res_rec.text, "## Summary\nRecovered audit.\nTriage: routine")
            self.assertEqual(res_rec.rounds_used, 2)
            self.assertEqual(res_rec.usage.api_calls, 2)
            self.assertEqual(prov_recover.allow_tools_history, [True, False])
            self.assertEqual(len(prov_recover.nudges), 1)
            self.assertIn("Tools are disabled", prov_recover.nudges[0])

            # 2. Persistent leaked DSML after bounded retry fails cleanly with RuntimeError
            prov_fail = _ScriptedProvider(
                [
                    TurnResult(text=dsml_fullwidth, usage=TokenUsage(api_calls=1)),
                    TurnResult(text=tool_call_xml, usage=TokenUsage(api_calls=1)),
                ]
            )
            with self.assertRaises(RuntimeError) as ctx_fail:
                run_provider_stage(
                    prov_fail,
                    repo_root=repo,
                    system_prompt="s",
                    user_content="u",
                    stage_label="Audit A",
                )
            self.assertIn("leaked tool-call XML", str(ctx_fail.exception))
            self.assertEqual(prov_fail.allow_tools_history, [True, False])

            # 3. Mixed Markdown + leaked DSML strips XML without wasting a retry
            prov_mixed = _ScriptedProvider(
                [
                    TurnResult(
                        text="## Summary\nActual findings.\n\nTriage: routine\n<｜DSML｜function_calls>junk",
                        usage=TokenUsage(api_calls=1),
                    )
                ]
            )
            res_mix = run_provider_stage(
                prov_mixed,
                repo_root=repo,
                system_prompt="s",
                user_content="u",
                stage_label="Audit A",
            )
            self.assertEqual(res_mix.rounds_used, 1)
            self.assertEqual(res_mix.text, "## Summary\nActual findings.\n\nTriage: routine")
            self.assertNotIn("DSML", res_mix.text)

        # 4. Broadened DeepSeek native tool tokens + bare <invoke name=...> + preamble stub retry
        ds_native = (
            "<\uff5ctool\u2581calls\u2581begin\uff5c><\uff5ctool\u2581call\u2581begin\uff5c>function"
            "<\uff5ctool\u2581sep\uff5c>read_file\n```json\n{}\n```<\uff5ctool\u2581call\u2581end\uff5c>"
            "<\uff5ctool\u2581calls\u2581end\uff5c>"
        )
        bare_invoke = '<invoke name="read_file"><parameter name="path">test/functional/wallet_send.py</parameter></invoke>'
        for extra_raw in (ds_native, bare_invoke, "<tool_calls>x</tool_calls>", "<function_call>y</function_call>"):
            self.assertTrue(has_leaked_tool_markup(extra_raw), msg=extra_raw)
            self.assertEqual(strip_leaked_tool_markup(extra_raw), "", msg=extra_raw)

        with tempfile.TemporaryDirectory() as tmp2:
            repo2 = Path(tmp2)
            # Short preamble before leaked markup triggers retry instead of passing stub to Judge
            prov_preamble = _ScriptedProvider(
                [
                    TurnResult(
                        text=f"Let me check test/functional/wallet_send.py next.\n{bare_invoke}",
                        usage=TokenUsage(api_calls=1),
                        model="deepseek-v4-pro",
                    ),
                    TurnResult(
                        text="## 1. Summary\nVerified wallet_send.py.\n\nTriage: routine",
                        usage=TokenUsage(api_calls=1),
                        model="deepseek-v4-pro",
                    ),
                ]
            )
            res_pre = run_provider_stage(
                prov_preamble,
                repo_root=repo2,
                system_prompt="s",
                user_content="u",
                stage_label="Audit A",
            )
            self.assertEqual(res_pre.rounds_used, 2)
            self.assertEqual(prov_preamble.allow_tools_history, [True, False])
            self.assertIn("Verified wallet_send.py", res_pre.text)

            # Persistent preamble + leaked markup on retry fails cleanly
            prov_pre_fail = _ScriptedProvider(
                [
                    TurnResult(
                        text=f"Checking wallet_send.py.\n{ds_native}",
                        usage=TokenUsage(api_calls=1),
                    ),
                    TurnResult(
                        text=f"Still checking.\n{bare_invoke}",
                        usage=TokenUsage(api_calls=1),
                    ),
                ]
            )
            with self.assertRaises(RuntimeError) as ctx_pre_fail:
                run_provider_stage(
                    prov_pre_fail,
                    repo_root=repo2,
                    system_prompt="s",
                    user_content="u",
                    stage_label="Audit A",
                )
            self.assertIn("leaked tool-call XML", str(ctx_pre_fail.exception))

        # 5. Bare DSML, <function=...>, <arg_key>, JSON/Python repo tool leaks, and audit stub retry
        for modern_leak in (
            '｜DSML｜invoke name="read_file">x',
            '<function=read_file><arg_key>path</arg_key><arg_value>src/init.cpp</arg_value></function>',
            '</invoke>\n</function_calls>',
            '{"name": "read_file", "arguments": {"path": "src/torcontrol.cpp"}}',
            '```json\n{"name": "grep_code", "arguments": {"pattern": "LogWarnThenDebug"}}\n```',
            '{"path": "src/torcontrol.cpp", "start_line": 90, "end_line": 140}',
            'read_file({"path": "src/torcontrol.cpp"})',
        ):
            self.assertTrue(has_leaked_tool_markup(modern_leak), msg=modern_leak)
            self.assertEqual(strip_leaked_tool_markup(modern_leak), "", msg=modern_leak)

        with tempfile.TemporaryDirectory() as tmp3:
            repo3 = Path(tmp3)
            # Audit prompt returning an unknown malformed fragment (no XML/heading/Triage) retries once and recovers
            prov_stub = _ScriptedProvider(
                [
                    TurnResult(text="Let me inspect src/torcontrol.cpp:100 next...", usage=TokenUsage(api_calls=1)),
                    TurnResult(
                        text="## 1. Summary\nRecovered full audit.\n\nTriage: routine",
                        usage=TokenUsage(api_calls=1),
                    ),
                ]
            )
            res_stub = run_provider_stage(
                prov_stub,
                repo_root=repo3,
                system_prompt="Audit prompt. End with Triage: routine or Triage: help-wanted.",
                user_content="u",
                stage_label="Audit A",
            )
            self.assertEqual(res_stub.rounds_used, 2)
            self.assertEqual(prov_stub.allow_tools_history, [True, False])
            self.assertIn("Recovered full audit", res_stub.text)

            # Persistent malformed fragment on audit prompt fails cleanly instead of returning stub as OK
            prov_stub_fail = _ScriptedProvider(
                [
                    TurnResult(text="Still checking src/torcontrol.cpp...", usage=TokenUsage(api_calls=1)),
                    TurnResult(text="Almost done checking...", usage=TokenUsage(api_calls=1)),
                ]
            )
            with self.assertRaises(RuntimeError) as ctx_stub_fail:
                run_provider_stage(
                    prov_stub_fail,
                    repo_root=repo3,
                    system_prompt="Audit prompt. End with Triage: routine or Triage: help-wanted.",
                    user_content="u",
                    stage_label="Audit A",
                )
            self.assertIn("malformed stub", str(ctx_stub_fail.exception))

            # Clean Test Auditor 'None.' output is NOT treated as a malformed stub
            prov_none = _ScriptedProvider([TurnResult(text="None.", usage=TokenUsage(api_calls=1))])
            res_none = run_provider_stage(
                prov_none,
                repo_root=repo3,
                system_prompt="Test Auditor. End with Triage: routine or Triage: help-wanted.",
                user_content="u",
                stage_label="Test Auditor",
            )
            self.assertEqual(res_none.rounds_used, 1)
            self.assertEqual(res_none.text, "None.")

            # OpenAICompatProvider merges consecutive append_final_nudge calls into one trailing user turn
            oai = OpenAICompatProvider(
                provider_name="deepseek_api",
                api_url="https://api.deepseek.com/chat/completions",
                model="deepseek-reasoner",
                api_key="sk-test",
                tool_specs=TOOL_SPECS,
            )
            oai.init_conversation("sys", "usr")
            oai.append_final_nudge("First nudge.")
            oai.append_final_nudge("Second nudge.")
            self.assertEqual(len(oai._messages), 2)
            self.assertEqual(oai._messages[-1]["role"], "user")
            self.assertIn("First nudge.", oai._messages[-1]["content"])
            self.assertIn("Second nudge.", oai._messages[-1]["content"])

    def test_run_provider_stage_length_truncation_guard_markdown_and_raw_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            # 1. Markdown mode: finish_reason=length retries once with allow_tools=False and recovers
            prov_md_ok = _ScriptedProvider(
                [
                    TurnResult(
                        text="## 1. Summary\nCut off mid-sentence...\n\n> ⚠️ Output truncated by model max-token limit.",
                        usage=TokenUsage(prompt=100, completion=8000, total=8100, api_calls=1),
                        model="deepseek-flash",
                        finish_reason="length",
                    ),
                    TurnResult(
                        text="## 1. Summary\nConcise complete review.\n\nTriage: routine",
                        usage=TokenUsage(prompt=120, completion=300, total=420, api_calls=1),
                        model="deepseek-flash",
                        finish_reason="stop",
                    ),
                ]
            )
            res_md = run_provider_stage(
                prov_md_ok,
                repo_root=repo,
                system_prompt="Audit prompt. End with Triage: routine or Triage: help-wanted.",
                user_content="u",
                stage_label="Audit A",
            )
            self.assertEqual(res_md.rounds_used, 2)
            self.assertEqual(prov_md_ok.allow_tools_history, [True, False])
            self.assertEqual(len(prov_md_ok.nudges), 1)
            self.assertIn("finish_reason=length", prov_md_ok.nudges[0])
            self.assertIn("Concise complete review.", res_md.text)

            # 2. Markdown mode: retry STILL truncated -> raises RuntimeError (fails stage)
            prov_md_fail = _ScriptedProvider(
                [
                    TurnResult(text="Truncated 1", usage=TokenUsage(api_calls=1), finish_reason="length"),
                    TurnResult(text="Truncated 2", usage=TokenUsage(api_calls=1), finish_reason="length"),
                ]
            )
            with self.assertRaises(RuntimeError) as ctx_md_fail:
                run_provider_stage(
                    prov_md_fail,
                    repo_root=repo,
                    system_prompt="Audit prompt. Triage: routine",
                    user_content="u",
                    stage_label="Audit A",
                )
            self.assertIn("finish_reason=length", str(ctx_md_fail.exception))
            self.assertEqual(prov_md_fail.allow_tools_history, [True, False])

            # 3. Markdown mode: out of hard time budget -> raises RuntimeError without extra turn
            prov_md_oob = _ScriptedProvider(
                [TurnResult(text="Truncated OOB", usage=TokenUsage(api_calls=1), finish_reason="length")]
            )
            with self.assertRaises(RuntimeError) as ctx_md_oob:
                run_provider_stage(
                    prov_md_oob,
                    repo_root=repo,
                    system_prompt="Audit prompt. Triage: routine",
                    user_content="u",
                    hard_timeout_s=1.5,
                    clock=_FakeClock(step=1.0),
                    stage_label="Audit A",
                )
            self.assertIn("finish_reason=length", str(ctx_md_oob.exception))
            self.assertEqual(prov_md_oob.allow_tools_history, [True])

            # 4. Raw JSON modes (resolve and repro_json): retry recovers, persistent length raises
            for raw_mode in ("resolve", "repro_json"):
                prov_json_ok = _ScriptedProvider(
                    [
                        TurnResult(text='{"action": "run", "test_code": "cut', finish_reason="length"),
                        TurnResult(text='{"action": "skip", "skip_reason": "n/a"}', finish_reason="stop"),
                    ]
                )
                res_json = run_provider_stage(
                    prov_json_ok,
                    repo_root=repo,
                    system_prompt="JSON only",
                    user_content="u",
                    mode=raw_mode,
                    stage_label="Repro Verifier",
                )
                self.assertEqual(res_json.rounds_used, 2)
                self.assertEqual(prov_json_ok.allow_tools_history, [True, False])
                self.assertEqual(res_json.text, '{"action": "skip", "skip_reason": "n/a"}')

                prov_json_fail = _ScriptedProvider(
                    [
                        TurnResult(text='{"action": "run"', finish_reason="length"),
                        TurnResult(text='{"action": "run"', finish_reason="length"),
                    ]
                )
                with self.assertRaises(RuntimeError) as ctx_jf:
                    run_provider_stage(
                        prov_json_fail,
                        repo_root=repo,
                        system_prompt="JSON only",
                        user_content="u",
                        mode=raw_mode,
                        stage_label="Repro Verifier",
                    )
                self.assertIn("finish_reason=length", str(ctx_jf.exception))


if __name__ == "__main__":
    unittest.main()
