"""Unit tests for bitcoin_review_bot.backends."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if os.name == "nt":
    import ctypes
    import ctypes.wintypes as _wintypes

from bitcoin_review_bot.backends import (
    STRIPPED_SECRET_ENV_KEYS,
    AgyCliBackend,
    DeepSeekApiBackend,
    StageRequest,
    create_backend,
)
from bitcoin_review_bot.backends.api_worker import main as api_worker_main
from bitcoin_review_bot.backends.base import build_clean_subprocess_env, redact_secrets
from bitcoin_review_bot.config import BackendConfig

_ALL_13_SECRETS = {
    "GH_TOKEN": "sec_gh",
    "GITHUB_TOKEN": "sec_github",
    "DEEPSEEK_API_KEY": "sec_ds",
    "GEMINI_API_KEY": "sec_gem",
    "GOOGLE_API_KEY": "sec_goog",
    "AI_API_KEY": "sec_ai",
    "GROK_API_KEY": "sec_grok",
    "XAI_API_KEY": "sec_xai",
    "ACTIONS_RUNTIME_TOKEN": "sec_act_rt",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "sec_act_id",
    "WEBHOOK_URL": "https://discord.com/api/webhooks/1/sec_hook",
    "WORKER_WEBHOOK_URL": "https://discord.com/api/webhooks/2/sec_whook",
}


def _make_executable_agy_shim(directory: Path, helper_py: Path) -> Path:
    if os.name == "nt":
        shim = directory / "agy.cmd"
        shim.write_text(f'@echo off\r\n"{sys.executable}" "{helper_py}" %*\r\n', encoding="utf-8")
        return shim
    shim = directory / "agy"
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper_py}" "$@"\n', encoding="utf-8")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return shim


class BackendsTests(unittest.TestCase):
    def test_registry_and_stripped_secret_keys_contract(self) -> None:
        self.assertEqual(set(STRIPPED_SECRET_ENV_KEYS), set(_ALL_13_SECRETS.keys()))

        ds = create_backend("ds", BackendConfig(name="ds", kind="deepseek_api"))
        self.assertIsInstance(ds, DeepSeekApiBackend)

        oc = create_backend(
            "oc",
            BackendConfig(
                name="oc",
                kind="openai_compat",
                model="custom",
                api_url="https://llm.example.com/v1/chat/completions",
                api_key_env="CUSTOM_KEY",
            ),
        )
        self.assertIsInstance(oc, DeepSeekApiBackend)

        ag = create_backend("ag", BackendConfig(name="ag", kind="agy_cli"))
        self.assertIsInstance(ag, AgyCliBackend)

        with self.assertRaises(ValueError):
            create_backend("bad", BackendConfig(name="bad", kind="unknown_kind"))

    def test_clean_env_and_redact_secrets(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "PYTHONPATH": "/evil/path",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "url.http://evil.insteadOf",
            "gh_token": "leak_case",
            **_ALL_13_SECRETS,
        }
        cleaned = build_clean_subprocess_env(
            base,
            allowlist_keys=("PATH", "GH_TOKEN"),
            strip_git_config=True,
            strip_python_env=True,
            extra_env={"AI_API_KEY": "only_this"},
        )
        self.assertEqual(cleaned, {"PATH": "/usr/bin", "AI_API_KEY": "only_this"})
        with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sec_ds"}, clear=False):
            self.assertEqual(
                redact_secrets("failed with sec_ds and sk-custom-9999", ["sk-custom-9999"]),
                "failed with [REDACTED] and [REDACTED]",
            )

    def test_deepseek_backend_missing_secret_and_isolated_python_i_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            repo.mkdir()
            work.mkdir()

            cfg = BackendConfig(
                name="ds",
                kind="deepseek_api",
                model="deepseek-reasoner",
                api_url="https://api.deepseek.com/chat/completions",
                api_key_env="CUSTOM_DS_KEY",
            )
            backend = DeepSeekApiBackend("ds", cfg)
            req = StageRequest(
                stage_name="Audit A",
                mode="audit",
                system_prompt="SYS",
                user_content="USR",
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=30.0,
                hard_timeout_s=60.0,
            )

            with mock.patch.dict(os.environ, {}, clear=True):
                missing_res = backend.run_stage(req)
            self.assertFalse(missing_res.ok)
            self.assertIn("CUSTOM_DS_KEY", missing_res.error)

            captured: dict[str, object] = {}

            class _FakeProc:
                returncode = 0

                def communicate(self, timeout=None):
                    out_idx = captured["cmd"].index("--output-json") + 1  # type: ignore[index]
                    Path(captured["cmd"][out_idx]).write_text(  # type: ignore[index]
                        json.dumps(
                            {
                                "ok": True,
                                "body": "Audit ![x](https://evil/p.png)\nTriage: help-wanted",
                                "model": "deepseek-reasoner",
                                "rounds_used": 2,
                                "elapsed_s": 1.2,
                                "usage": {"prompt": 100, "cache_hit": 20, "completion": 30, "reasoning": 5, "total": 130, "api_calls": 2, "tool_calls": 1},
                            }
                        ),
                        encoding="utf-8",
                    )
                    return "", ""

            def fake_popen(cmd, **kwargs):
                captured["cmd"] = cmd
                captured["env"] = kwargs["env"]
                captured["cwd"] = kwargs["cwd"]
                return _FakeProc()

            env_in = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows"),
                "PYTHONPATH": "/injected/evil",
                "GIT_CONFIG_COUNT": "1",
                "CUSTOM_DS_KEY": "sk-only-worker",
                **_ALL_13_SECRETS,
            }
            with (
                mock.patch.dict(os.environ, env_in, clear=True),
                mock.patch("bitcoin_review_bot.backends.deepseek_api.subprocess.Popen", side_effect=fake_popen),
            ):
                res = backend.run_stage(req)

            self.assertTrue(res.ok)
            self.assertTrue(res.help_wanted)
            self.assertNotIn("![x]", res.body)
            self.assertEqual(res.usage.api_calls, 2)
            self.assertEqual(captured["cmd"][1], "-I")  # type: ignore[index]
            child_env = captured["env"]
            assert isinstance(child_env, dict)
            self.assertEqual(child_env.get("AI_API_KEY"), "sk-only-worker")
            for k in (*_ALL_13_SECRETS.keys(), "CUSTOM_DS_KEY", "PYTHONPATH", "GIT_CONFIG_COUNT"):
                if k != "AI_API_KEY":
                    self.assertNotIn(k, child_env)

    def test_api_worker_main_real_python_i_and_tool_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "src").mkdir()
            (repo / "src" / "code.cpp").write_text("int CheckSym() { return 42; }\n", encoding="utf-8")

            sys_f = root / "sys.txt"
            usr_f = root / "usr.txt"
            out_f = root / "out.json"
            sys_f.write_text("SYS", encoding="utf-8")
            usr_f.write_text("USR", encoding="utf-8")

            # Verify real `python -I api_worker.py` can import package without PYTHONPATH
            worker_path = Path(__file__).resolve().parents[2] / "src" / "bitcoin_review_bot" / "backends" / "api_worker.py"
            no_key_proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(worker_path),
                    "--provider-kind",
                    "deepseek_api",
                    "--repo-root",
                    str(repo),
                    "--system-file",
                    str(sys_f),
                    "--user-file",
                    str(usr_f),
                    "--output-json",
                    str(out_f),
                ],
                cwd=str(root),
                env={"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")},
                capture_output=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(no_key_proc.returncode, 1)
            self.assertIn("AI_API_KEY", out_f.read_text(encoding="utf-8"))

            # Verify full multi-round execution inside api_worker.main()
            resp1 = {
                "model": "deepseek-reasoner",
                "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": '{"path": "src/code.cpp"}'}}
                            ],
                        },
                    }
                ],
            }
            resp2 = {
                "model": "deepseek-reasoner",
                "usage": {"prompt_tokens": 70, "completion_tokens": 20, "total_tokens": 90},
                "choices": [
                    {"finish_reason": "stop", "message": {"role": "assistant", "content": "Verified CheckSym.\nTriage: routine"}}
                ],
            }
            with (
                mock.patch.dict(os.environ, {"AI_API_KEY": "sk-worker-test"}, clear=False),
                mock.patch("bitcoin_review_bot.providers.openai_compat.post_json", side_effect=[resp1, resp2]),
            ):
                rc = api_worker_main(
                    [
                        "--provider-kind",
                        "deepseek_api",
                        "--provider-name",
                        "ds_test",
                        "--repo-root",
                        str(repo),
                        "--system-file",
                        str(sys_f),
                        "--user-file",
                        str(usr_f),
                        "--output-json",
                        str(out_f),
                    ]
                )
            self.assertEqual(rc, 0)
            out_data = json.loads(out_f.read_text(encoding="utf-8"))
            self.assertTrue(out_data["ok"])
            self.assertEqual(out_data["rounds_used"], 2)
            self.assertEqual(out_data["usage"]["tool_calls"], 1)
            self.assertIn("Verified CheckSym.", out_data["body"])

    def test_agy_cli_flags_clean_cwd_secret_strip_large_stdin_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            bin_dir = root / "bin"
            repo.mkdir()
            work.mkdir()
            bin_dir.mkdir()
            # Poisoned instruction files in repo_root must not exist in agy cwd
            (repo / "AGENTS.md").write_text("POISON", encoding="utf-8")
            (repo / "GEMINI.md").write_text("POISON", encoding="utf-8")

            helper_py = root / "fake_agy.py"
            log_jsonl = root / "agy_calls.jsonl"
            cfg_json = root / "agy_cfg.json"
            helper_py.write_text(
                f"""
import json, os, subprocess, sys, time
from pathlib import Path

log_path = Path({repr(str(log_jsonl))})
cfg_path = Path({repr(str(cfg_json))})
stdin_text = sys.stdin.read()
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{
        "argv": sys.argv[1:],
        "cwd": os.getcwd(),
        "cwd_entries": sorted(os.listdir(os.getcwd())),
        "env": dict(os.environ),
        "stdin_len": len(stdin_text),
    }}) + "\\n")
cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
if cfg.get("grandchild_marker"):
    child_code = (
        "import pathlib, time; "
        f"time.sleep({{float(cfg.get('sleep_s', 5.0))}}); "
        f"pathlib.Path({{repr(str(cfg['grandchild_marker']))}}).write_text('done', encoding='utf-8')"
    )
    child = subprocess.Popen([sys.executable, "-c", child_code])
    if cfg.get("grandchild_pid_file"):
        Path(cfg["grandchild_pid_file"]).write_text(str(child.pid), encoding="utf-8")
    child.wait()
elif cfg.get("sleep_s"):
    time.sleep(cfg["sleep_s"])
if "raw_stdout" in cfg:
    sys.stdout.write(cfg["raw_stdout"])
    sys.exit(cfg.get("exit_code", 0))
sys.stdout.write(json.dumps(cfg.get("envelope", {{}})))
sys.exit(cfg.get("exit_code", 0))
""",
                encoding="utf-8",
            )
            shim_path = _make_executable_agy_shim(bin_dir, helper_py)

            cfg_nosandbox = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-neon",
                cli_path=str(shim_path),
                extra_args=("--model", "gemini-neon"),
                sandbox=False,
            )
            req_small = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS",
                user_content="USR",
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=10.0,
                hard_timeout_s=15.0,
            )
            cmd_nosandbox = AgyCliBackend("agy_cli", cfg_nosandbox).build_command(req_small)
            self.assertNotIn("--sandbox", cmd_nosandbox)

            cfg = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-neon",
                cli_path="agy",
                extra_args=("--model", "gemini-neon"),
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli", cfg)

            # 1. Happy path with >45KB prompt, clean cwd, env stripping, stats.models parsing
            cfg_json.write_text(
                json.dumps(
                    {
                        "envelope": {
                            "status": "success",
                            "response": "**[Bug]** Found race.\nTriage: help-wanted",
                            "stats": {
                                "models": {
                                    "gemini-neon-pro": {
                                        "tokens": {
                                            "input": 2345,
                                            "cached": 345,
                                            "candidates": 456,
                                            "thoughts": 100,
                                            "total": 2801,
                                        }
                                    }
                                }
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            big_user = "X" * 46_000
            req_big = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS",
                user_content=big_user,
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=10.0,
                hard_timeout_s=15.0,
            )
            env_patch = {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "GIT_CONFIG_COUNT": "1",
                **_ALL_13_SECRETS,
            }
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch("bitcoin_review_bot.backends.agy_cli.AGY_MAX_INLINE_PROMPT_BYTES", 500_000),
            ):
                res = backend.run_stage(req_big)

            self.assertTrue(res.ok, msg=res.error)
            self.assertTrue(res.help_wanted)
            self.assertEqual(res.model, "gemini-neon-pro")
            self.assertEqual(res.usage.prompt, 2345)
            self.assertEqual(res.usage.reasoning, 100)

            call0 = json.loads(log_jsonl.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(call0["cwd_entries"], [".agents"])
            self.assertNotEqual(Path(call0["cwd"]).resolve(), repo.resolve())
            self.assertGreater(call0["stdin_len"], 46_000)
            self.assertIn("--input-format", call0["argv"])
            self.assertIn("--output-format", call0["argv"])
            self.assertIn("stream-json", call0["argv"])
            self.assertIn("--disable-slash-commands", call0["argv"])
            self.assertIn("--sandbox", call0["argv"])
            self.assertIn("--add-dir", call0["argv"])
            self.assertIn("--settings", call0["argv"])
            self.assertIn("PATH", call0["env"])
            for k in (*_ALL_13_SECRETS.keys(), "GIT_CONFIG_COUNT"):
                self.assertNotIn(k, call0["env"])

            # 2. Failure cases: non-zero exit, malformed JSON, error status, empty response, timeout
            failure_cases = [
                {"exit_code": 1, "raw_stdout": "boom"},
                {"exit_code": 0, "raw_stdout": "{not-json"},
                {"exit_code": 0, "envelope": {"status": "error", "error": "quota exceeded"}},
                {"exit_code": 0, "envelope": {"status": "success", "response": "   \n  "}},
            ]
            for case in failure_cases:
                cfg_json.write_text(json.dumps(case), encoding="utf-8")
                with mock.patch.dict(os.environ, env_patch, clear=False):
                    bad_res = backend.run_stage(req_small)
                self.assertFalse(bad_res.ok)

            marker_file = root / "grandchild_done.txt"
            pid_file = root / "grandchild.pid"
            cfg_json.write_text(
                json.dumps(
                    {
                        "sleep_s": 5.0,
                        "grandchild_marker": str(marker_file),
                        "grandchild_pid_file": str(pid_file),
                        "envelope": {"status": "success", "response": "late"},
                    }
                ),
                encoding="utf-8",
            )
            req_timeout = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS",
                user_content="USR",
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=0.1,
                hard_timeout_s=0.4,
            )
            with mock.patch.dict(os.environ, env_patch, clear=False):
                to_res = backend.run_stage(req_timeout)
            self.assertFalse(to_res.ok)
            self.assertIn("hard timeout", to_res.error)
            self.assertLess(to_res.elapsed_s, 2.0)
            self.assertTrue(pid_file.exists())
            self.assertFalse(marker_file.exists())
            grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if os.name == "nt":
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
                k32.OpenProcess.restype = _wintypes.HANDLE
                k32.GetExitCodeProcess.argtypes = [_wintypes.HANDLE, ctypes.POINTER(_wintypes.DWORD)]
                k32.GetExitCodeProcess.restype = _wintypes.BOOL
                k32.CloseHandle.argtypes = [_wintypes.HANDLE]
                k32.CloseHandle.restype = _wintypes.BOOL
                handle = k32.OpenProcess(0x1000, False, grandchild_pid)
                if handle:
                    try:
                        exit_code = _wintypes.DWORD()
                        if k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                            self.assertNotEqual(exit_code.value, 259)
                    finally:
                        k32.CloseHandle(handle)
            else:
                with self.assertRaises(ProcessLookupError):
                    os.kill(grandchild_pid, 0)

    def test_agy_cli_large_utf8_stdin_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            bin_dir = root / "bin"
            repo.mkdir()
            work.mkdir()
            bin_dir.mkdir()

            received_file = root / "received_prompt.txt"
            cwd_entries_file = root / "cwd_entries.json"
            helper_py = root / "utf8_agy.py"
            helper_py.write_text(
                f"""
import io, json, os, sys
from pathlib import Path

sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
prompt = sys.stdin.read()
Path({repr(str(received_file))}).write_text(prompt, encoding="utf-8", newline="")
Path({repr(str(cwd_entries_file))}).write_text(json.dumps(sorted(os.listdir(os.getcwd()))), encoding="utf-8")
sys.stdout.write(json.dumps({{"status": "success", "response": f"read {{len(prompt)}} chars"}}))
""",
                encoding="utf-8",
            )
            shim_path = _make_executable_agy_shim(bin_dir, helper_py)
            cfg = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-neon",
                cli_path=str(shim_path),
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli", cfg)
            large_utf8_user = ("café — naïve 🚀\n" * 8_000) + ("Z" * 10_000)
            req = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS_UTF8_✓",
                user_content=large_utf8_user,
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=10.0,
                hard_timeout_s=15.0,
            )
            with mock.patch("bitcoin_review_bot.backends.agy_cli.AGY_MAX_INLINE_PROMPT_BYTES", 500_000):
                res = backend.run_stage(req)
            self.assertTrue(res.ok, msg=res.error)
            expected_prompt = f"{req.system_prompt}\n\n{req.user_content}"
            received_msg = json.loads(received_file.read_text(encoding="utf-8").strip())
            self.assertEqual(received_msg["event"], "user")
            self.assertEqual(received_msg["message"]["content"], expected_prompt)
            self.assertEqual(json.loads(cwd_entries_file.read_text(encoding="utf-8")), [".agents"])

    def test_agy_cli_stages_oversized_prompt_sections_via_add_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            bin_dir = root / "bin"
            repo.mkdir()
            work.mkdir()
            bin_dir.mkdir()

            captured_file = root / "captured.json"
            helper_py = root / "stage_agy.py"
            helper_py.write_text(
                f"""
import io, json, os, sys
from pathlib import Path

sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
raw_stdin = sys.stdin.read()
argv = sys.argv[1:]
add_dirs = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "--add-dir"]
staged = {{}}
for d in add_dirs:
    p = Path(d)
    if p.name == "context" and p.is_dir():
        for f in sorted(p.iterdir()):
            if f.is_file():
                staged[f.name] = f.read_text(encoding="utf-8")
Path({repr(str(captured_file))}).write_text(
    json.dumps({{"stdin": raw_stdin, "add_dirs": add_dirs, "staged": staged, "cwd_files": sorted(os.listdir(os.getcwd()))}}),
    encoding="utf-8",
)
sys.stdout.write(json.dumps({{"status": "success", "response": "reconciled"}}))
""",
                encoding="utf-8",
            )
            shim_path = _make_executable_agy_shim(bin_dir, helper_py)
            cfg = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-neon",
                cli_path=str(shim_path),
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli", cfg)
            big_diff = "diff --git a/src/tx.h b/src/tx.h\n" + ("+line\n" * 4000)
            big_audit_a = "Audit A findings:\n" + ("details\n" * 1500)
            big_audit_b = "Audit B findings:\n" + ("details\n" * 1500)
            big_test = "Test Auditor findings:\n" + ("details\n" * 500)
            user_content = (
                "<commit_metadata>\nCommit: abc123\nTitle: Test PR\n</commit_metadata>\n\n"
                "<diff_stat>\n src/tx.h | 10 +++\n</diff_stat>\n\n"
                f'<diff mode="complete">\n{big_diff}\n</diff>\n\n'
                "<dynamic_verification>\nAll 15 suites passed.\n</dynamic_verification>\n\n"
                f'<audit_a provider="deepseek" model="deepseek-flash">\n{big_audit_a}\n</audit_a>\n\n'
                f'<audit_b provider="agy" model="gemini-4">\n{big_audit_b}\n</audit_b>\n\n'
                f'<test_audit provider="agy" model="gemini-4">\n{big_test}\n</test_audit>\n'
            )
            req = StageRequest(
                stage_name="Judge",
                mode="synthesize",
                system_prompt="JUDGE_SYS",
                user_content=user_content,
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=10.0,
                hard_timeout_s=15.0,
            )
            res = backend.run_stage(req)
            self.assertTrue(res.ok, msg=res.error)
            cap = json.loads(captured_file.read_text(encoding="utf-8"))
            msg_content = json.loads(cap["stdin"].strip())["message"]["content"]
            # Inline stdin stays compact (well under 24 KB) while retaining metadata + manifest
            self.assertLessEqual(len(msg_content.encode("utf-8")), 24_000)
            self.assertIn("<commit_metadata>", msg_content)
            self.assertIn("<diff_stat>", msg_content)
            self.assertIn("<staged_context_files>", msg_content)
            self.assertIn("NEVER cite `read_file` line numbers", msg_content)
            self.assertEqual(cap["cwd_files"], [".agents"])
            # Both repo_root and context dir were passed via repeatable --add-dir
            self.assertGreaterEqual(len(cap["add_dirs"]), 2)
            self.assertEqual(cap["add_dirs"][0], str(repo))
            self.assertTrue(any(Path(d).name == "context" for d in cap["add_dirs"]))
            # All large sections were staged verbatim and readable inside the context dir
            staged_names = sorted(cap["staged"].keys())
            self.assertIn("01_diff.txt", staged_names)
            self.assertIn("02_dynamic_verification.md", staged_names)
            self.assertIn("03_audit_a.md", staged_names)
            self.assertIn("04_audit_b.md", staged_names)
            self.assertIn("05_test_audit.md", staged_names)
            self.assertIn("Audit A findings:", cap["staged"]["03_audit_a.md"])
            self.assertIn("Audit B findings:", cap["staged"]["04_audit_b.md"])
            self.assertIn("Test Auditor findings:", cap["staged"]["05_test_audit.md"])

    def test_agy_cli_parses_stream_json_ndjson_events_and_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            bin_dir = root / "bin"
            repo.mkdir()
            work.mkdir()
            bin_dir.mkdir()

            helper_py = root / "stream_agy.py"
            helper_py.write_text(
                """
import json, sys

line = sys.stdin.readline()
msg = json.loads(line)
assert msg["event"] == "user"
assert "CHECK_MARKER" in msg["message"]["content"]
events = [
    {"event": "init", "init": {"model": "gemini-4-neon-high", "permission_mode": "request-review"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "agent_response"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "tool", "tool_name": "view_file"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "agent_response"}},
    {
        "event": "result",
        "result": {
            "status": "SUCCESS",
            "response": "Verified clean.\\nTriage: routine",
            "num_turns": 1,
            "usage": {
                "input_tokens": 14700,
                "output_tokens": 358,
                "thinking_tokens": 298,
                "cache_read_tokens": 10086,
                "total_tokens": 15058,
            },
        },
    },
]
for ev in events:
    sys.stdout.write(json.dumps(ev) + "\\n")
""",
                encoding="utf-8",
            )
            shim_path = _make_executable_agy_shim(bin_dir, helper_py)
            cfg = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-4-neon-high",
                cli_path=str(shim_path),
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli", cfg)
            req = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS",
                user_content="CHECK_MARKER",
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=10.0,
                hard_timeout_s=15.0,
            )
            res = backend.run_stage(req)
            self.assertTrue(res.ok, msg=res.error)
            self.assertEqual(res.model, "gemini-4-neon-high")
            # input_tokens (14700) + cache_read_tokens (10086) = 24786 total prompt tokens (41% cache hit)
            self.assertEqual(res.usage.prompt, 24786)
            self.assertEqual(res.usage.cache_hit, 10086)
            self.assertEqual(res.usage.completion, 358)
            self.assertEqual(res.usage.reasoning, 298)
            self.assertEqual(res.usage.total, 25144)
            self.assertEqual(res.usage.tool_calls, 1)
            self.assertEqual(res.rounds_used, 2)
            self.assertIn("Verified clean.", res.body)

    def test_agy_cli_large_stdin_timeout_without_draining_kills_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            bin_dir = root / "bin"
            repo.mkdir()
            work.mkdir()
            bin_dir.mkdir()

            marker_file = root / "grandchild_done.txt"
            pid_file = root / "grandchild.pid"
            helper_py = root / "hang_no_stdin_agy.py"
            helper_py.write_text(
                f"""
import subprocess, sys
from pathlib import Path

marker_path = {repr(str(marker_file))}
pid_path = {repr(str(pid_file))}
# Intentionally do NOT read sys.stdin so pipe-write blocking would bypass timeout.
child_code = (
    "import pathlib, time; "
    "time.sleep(5.0); "
    f"pathlib.Path({{marker_path!r}}).write_text('done', encoding='utf-8')"
)
child = subprocess.Popen([sys.executable, "-c", child_code])
Path(pid_path).write_text(str(child.pid), encoding="utf-8")
child.wait()
""",
                encoding="utf-8",
            )
            shim_path = _make_executable_agy_shim(bin_dir, helper_py)
            cfg = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-neon",
                cli_path=str(shim_path),
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli", cfg)
            req = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS",
                user_content="A" * 100_000,
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=0.1,
                hard_timeout_s=0.4,
            )
            res = backend.run_stage(req)
            self.assertFalse(res.ok)
            self.assertIn("hard timeout", res.error)
            self.assertLess(res.elapsed_s, 2.0)
            self.assertTrue(pid_file.exists())
            self.assertFalse(marker_file.exists())

            grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if os.name == "nt":
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.OpenProcess.argtypes = [_wintypes.DWORD, _wintypes.BOOL, _wintypes.DWORD]
                k32.OpenProcess.restype = _wintypes.HANDLE
                k32.GetExitCodeProcess.argtypes = [_wintypes.HANDLE, ctypes.POINTER(_wintypes.DWORD)]
                k32.GetExitCodeProcess.restype = _wintypes.BOOL
                k32.CloseHandle.argtypes = [_wintypes.HANDLE]
                k32.CloseHandle.restype = _wintypes.BOOL
                handle = k32.OpenProcess(0x1000, False, grandchild_pid)
                if handle:
                    try:
                        exit_code = _wintypes.DWORD()
                        if k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                            self.assertNotEqual(exit_code.value, 259)
                    finally:
                        k32.CloseHandle(handle)
            else:
                with self.assertRaises(ProcessLookupError):
                    os.kill(grandchild_pid, 0)

    def test_agy_cli_stages_post_review_offload_tags(self) -> None:
        from bitcoin_review_bot.backends.agy_cli import (
            _OFFLOAD_SECTION_TAGS,
            _stage_large_prompt_context,
        )

        for tag in ("posted_review", "post_review_hygiene", "worker_logs", "bot_stats"):
            self.assertIn(tag, _OFFLOAD_SECTION_TAGS)

        with tempfile.TemporaryDirectory() as tmp:
            prompt_dir = Path(tmp) / "prompt"
            prompt_dir.mkdir()
            user_content = (
                f"<posted_review>\n{'R' * 8000}\n</posted_review>\n\n"
                f"<post_review_hygiene>\n{'H' * 8000}\n</post_review_hygiene>\n\n"
                f"<worker_logs>\n{'W' * 8000}\n</worker_logs>\n\n"
                f"<bot_stats>\n{'S' * 8000}\n</bot_stats>\n"
            )
            compact, ctx_dir = _stage_large_prompt_context("SYS", user_content, prompt_dir)
            self.assertIsNotNone(ctx_dir)
            assert ctx_dir is not None
            staged_files = sorted(p.name for p in ctx_dir.iterdir() if p.is_file())
            self.assertEqual(
                staged_files,
                [
                    "01_posted_review.md",
                    "02_post_review_hygiene.md",
                    "03_worker_logs.md",
                    "04_bot_stats.md",
                ],
            )
            self.assertIn("<staged_context_files>", compact)
            self.assertLessEqual(len(compact.encode("utf-8")), 24_000)

    def test_agy_cli_stages_repro_offload_tags(self) -> None:
        from bitcoin_review_bot.backends.agy_cli import (
            _OFFLOAD_SECTION_TAGS,
            _stage_large_prompt_context,
        )

        for tag in ("judge_pass1", "repro_verification", "previous_review_delta"):
            self.assertIn(tag, _OFFLOAD_SECTION_TAGS)

        with tempfile.TemporaryDirectory() as tmp:
            prompt_dir = Path(tmp) / "prompt"
            prompt_dir.mkdir()
            user_content = (
                f"<judge_pass1>\n{'J' * 15000}\n</judge_pass1>\n\n"
                f"<repro_verification>\n{'V' * 15000}\n</repro_verification>\n\n"
                f"<previous_review_delta>\n{'D' * 10000}\n</previous_review_delta>\n"
            )
            compact, ctx_dir = _stage_large_prompt_context("SYS", user_content, prompt_dir)
            self.assertIsNotNone(ctx_dir)
            assert ctx_dir is not None
            staged_files = sorted(p.name for p in ctx_dir.iterdir() if p.is_file())
            self.assertEqual(
                staged_files,
                [
                    "01_judge_pass1.md",
                    "02_repro_verification.md",
                    "03_previous_review_delta.md",
                ],
            )
            self.assertIn("<staged_context_files>", compact)
            self.assertLessEqual(len(compact.encode("utf-8")), 24_000)

    def test_agy_cli_stages_readonly_repo_mcp_plugin_and_allow_rules(self) -> None:
        from bitcoin_review_bot.backends.agy_cli import (
            AGY_REPO_MCP_FULL_SERVER_NAME,
            _READONLY_AGY_SETTINGS,
            _stage_readonly_repo_mcp_plugin,
        )

        # Verify strict fail-closed permissions: allow ONLY bitcoin_repo_ro grep_code & list_dir
        self.assertEqual(_READONLY_AGY_SETTINGS["toolPermission"], "request-review")
        self.assertEqual(
            _READONLY_AGY_SETTINGS["permissions"]["allow"],
            [
                f"mcp({AGY_REPO_MCP_FULL_SERVER_NAME}/grep_code)",
                f"mcp({AGY_REPO_MCP_FULL_SERVER_NAME}/list_dir)",
            ],
        )
        for denied in ("command(*)", "write_file(*)", "read_url(*)", "execute_url(*)", "download_url(*)"):
            self.assertIn(denied, _READONLY_AGY_SETTINGS["permissions"]["deny"])
        self.assertNotIn("mcp(*)", _READONLY_AGY_SETTINGS["permissions"]["deny"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cwd_dir = root / "cwd"
            repo_dir = root / "repo"
            cwd_dir.mkdir()
            repo_dir.mkdir()

            pdir = _stage_readonly_repo_mcp_plugin(cwd_dir, repo_dir)
            self.assertEqual(pdir, cwd_dir / ".agents" / "plugins" / "bitcoin_repo")
            pjson = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
            self.assertEqual(pjson["name"], "bitcoin_repo")

            mjson = json.loads((pdir / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertEqual(list(mjson["mcpServers"].keys()), ["ro"])
            srv_cfg = mjson["mcpServers"]["ro"]
            self.assertIn("-m", srv_cfg["args"])
            self.assertIn("bitcoin_review_bot.repo_mcp_server", srv_cfg["args"])
            self.assertIn(str(repo_dir.resolve()), srv_cfg["args"])
            self.assertIn("PYTHONPATH", srv_cfg["env"])

            rules_md = (pdir / "rules" / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn(AGY_REPO_MCP_FULL_SERVER_NAME, rules_md)
            self.assertIn("grep_code", rules_md)
            self.assertIn("list_dir", rules_md)
            self.assertIn("/usr/include/", rules_md)
            self.assertIn("Never mention internal sandbox" if "Never" in rules_md else "Do not mention internal sandbox", rules_md)

    def test_agy_cli_stream_json_step_update_fallback_and_empty_retry_diagnostics(self) -> None:
        from bitcoin_review_bot.backends.agy_cli import _parse_agy_output

        # 1. NDJSON stream where result.response is empty falls back to last agent_response text.
        ndjson_fallback = "\n".join(
            [
                json.dumps({"event": "init", "init": {"model": "gemini-4-neon-high"}}),
                json.dumps(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "DONE",
                            "text": "Recovered markdown body.\nTriage: routine",
                        },
                    }
                ),
                json.dumps({"event": "result", "result": {"status": "SUCCESS", "response": ""}}),
            ]
        )
        env_data, init_model, tool_calls, rounds = _parse_agy_output(ndjson_fallback)
        self.assertEqual(init_model, "gemini-4-neon-high")
        self.assertEqual(tool_calls, 0)
        self.assertEqual(rounds, 1)
        self.assertEqual(env_data["response"], "Recovered markdown body.\nTriage: routine")

        # 2. Transient empty response retries once and succeeds; repeated empty fails with diagnostics.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            repo.mkdir()
            work.mkdir()
            cfg = BackendConfig(name="agy_cli", kind="agy_cli", model="gemini-4-neon-high", cli_path="agy")
            backend = AgyCliBackend("agy_cli", cfg)
            req = StageRequest(
                stage_name="Test Auditor",
                mode="audit",
                system_prompt="SYS",
                user_content="USR",
                repo_root=repo,
                work_dir=work,
                max_rounds=8,
                soft_timeout_s=20.0,
                hard_timeout_s=30.0,
            )

            def _make_proc(stdout: str, stderr: str = "", rc: int = 0) -> mock.MagicMock:
                p = mock.MagicMock()
                p.pid = 12345
                p.returncode = rc
                p.poll.return_value = rc
                p.communicate.return_value = (stdout, stderr)
                return p

            empty_env = json.dumps(
                {
                    "status": "SUCCESS",
                    "response": "",
                    "num_turns": 2,
                    "usage": {
                        "input_tokens": 100,
                        "output_tokens": 0,
                        "thinking_tokens": 42,
                        "total_tokens": 142,
                    },
                }
            )
            ok_env = json.dumps(
                {
                    "status": "SUCCESS",
                    "response": "## Test Adequacy\nLooks good.\nTriage: routine",
                    "num_turns": 1,
                    "usage": {
                        "input_tokens": 200,
                        "output_tokens": 50,
                        "thinking_tokens": 10,
                        "total_tokens": 260,
                    },
                }
            )

            with (
                mock.patch("bitcoin_review_bot.backends.agy_cli._AGY_EMPTY_RESPONSE_RETRY_DELAY_S", 0.0),
                mock.patch(
                    "bitcoin_review_bot.backends.agy_cli.subprocess.Popen",
                    side_effect=[_make_proc(empty_env, "transient glitch"), _make_proc(ok_env)],
                ) as popen_mock,
            ):
                res_ok = backend.run_stage(req)

            self.assertEqual(popen_mock.call_count, 2)
            self.assertTrue(res_ok.ok, msg=res_ok.error)
            self.assertIn("Looks good.", res_ok.body)
            self.assertEqual(res_ok.usage.total, 402)
            self.assertEqual(res_ok.rounds_used, 3)

            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret12345678901234567890"}, clear=False),
                mock.patch("bitcoin_review_bot.backends.agy_cli._AGY_EMPTY_RESPONSE_RETRY_DELAY_S", 0.0),
                mock.patch(
                    "bitcoin_review_bot.backends.agy_cli.subprocess.Popen",
                    side_effect=[
                        _make_proc(empty_env, "stderr note ghp_secret12345678901234567890"),
                        _make_proc(empty_env, "stderr note ghp_secret12345678901234567890"),
                    ],
                ) as popen_mock2,
            ):
                res_fail = backend.run_stage(req)

            self.assertEqual(popen_mock2.call_count, 2)
            self.assertFalse(res_fail.ok)
            self.assertIn("agy CLI returned an empty response", res_fail.error)
            self.assertIn("status=SUCCESS", res_fail.error)
            self.assertIn("rounds=2", res_fail.error)
            self.assertIn("think_tok=42", res_fail.error)
            self.assertIn("stderr=", res_fail.error)
            self.assertIn("[REDACTED]", res_fail.error)
            self.assertNotIn("ghp_secret12345678901234567890", res_fail.error)

    def test_agy_cli_resumes_conversation_on_denied_actions_and_validates_cid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            repo.mkdir()
            work.mkdir()
            cfg = BackendConfig(
                name="agy_cli_xhigh",
                kind="agy_cli",
                model="gemini-4-neon-xhigh",
                cli_path="agy",
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli_xhigh", cfg)
            req = StageRequest(
                stage_name="Audit B",
                mode="audit",
                system_prompt="SYS_PROMPT_ORIGINAL",
                user_content="USER_DIFF_ORIGINAL",
                repo_root=repo,
                work_dir=work,
                max_rounds=10,
                soft_timeout_s=20.0,
                hard_timeout_s=30.0,
            )

            seen_cmds: list[list[str]] = []
            seen_prompts: list[str] = []

            def _capture_popen(cmd, **kwargs):  # noqa: ANN001, ANN202
                seen_cmds.append(list(cmd))
                stdin_fh = kwargs.get("stdin")
                if stdin_fh is not None:
                    raw = stdin_fh.read()
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", errors="replace")
                    seen_prompts.append(raw)
                p = mock.MagicMock()
                p.pid = 22222
                p.returncode = 0
                p.poll.return_value = 0
                if len(seen_cmds) == 1:
                    p.communicate.return_value = (
                        json.dumps(
                            {
                                "conversation_id": "311bd6d3-d52c-411a-9ac8-1cb6bef68c8a",
                                "status": "SUCCESS",
                                "response": "",
                                "denied_actions": [{"tool": "read_file", "target": "/usr/include/boost"}],
                                "num_turns": 13,
                                "usage": {"input_tokens": 500, "output_tokens": 0, "thinking_tokens": 100, "total_tokens": 600},
                            }
                        ),
                        "auto-denied read_file",
                    )
                else:
                    p.communicate.return_value = (
                        json.dumps(
                            {
                                "conversation_id": "311bd6d3-d52c-411a-9ac8-1cb6bef68c8a",
                                "status": "SUCCESS",
                                "response": "## Audit B Final\nNo issues.\nTriage: routine",
                                "num_turns": 1,
                                "usage": {"input_tokens": 50, "output_tokens": 40, "thinking_tokens": 5, "total_tokens": 90},
                            }
                        ),
                        "",
                    )
                return p

            with (
                mock.patch("bitcoin_review_bot.backends.agy_cli._AGY_EMPTY_RESPONSE_RETRY_DELAY_S", 0.0),
                mock.patch("bitcoin_review_bot.backends.agy_cli.subprocess.Popen", side_effect=_capture_popen),
            ):
                res = backend.run_stage(req)

            self.assertTrue(res.ok, msg=res.error)
            self.assertEqual(len(seen_cmds), 2)
            self.assertNotIn("--resume", seen_cmds[0])
            self.assertIn("--resume", seen_cmds[1])
            resume_idx = seen_cmds[1].index("--resume")
            self.assertEqual(seen_cmds[1][resume_idx + 1], "311bd6d3-d52c-411a-9ac8-1cb6bef68c8a")
            self.assertIn("--sandbox", seen_cmds[1])
            self.assertIn("--settings", seen_cmds[1])
            self.assertIn("USER_DIFF_ORIGINAL", seen_prompts[0])
            self.assertNotIn("USER_DIFF_ORIGINAL", seen_prompts[1])
            self.assertIn("auto-denied", seen_prompts[1])
            self.assertEqual(res.rounds_used, 14)

            # Unsafe conversation_id starting with '-' must never be passed to --resume
            bad_cmd = backend.build_command(req, resume_conversation_id="--yolo")
            self.assertNotIn("--resume", bad_cmd)
            self.assertNotIn("--yolo", bad_cmd)

            # Denied-action diagnostic includes redacted target path and preserves both stderr head and tail
            from bitcoin_review_bot.backends.agy_cli import _format_empty_agy_diagnostic
            from bitcoin_review_bot.models import TokenUsage

            long_stderr = (
                "Permission required for read_file(/data/worktrees/dynamic/src/foo.cpp) "
                + ("x" * 260)
                + " Add an allow-rule under permissions.allow."
            )
            diag = _format_empty_agy_diagnostic(
                {
                    "status": "SUCCESS",
                    "denied_actions": [
                        {"tool": "read_file", "target": "/data/worktrees/dynamic/src/foo.cpp"}
                    ],
                },
                usage=TokenUsage(completion=10, reasoning=5, total=15),
                rounds_used=5,
                stderr_text=long_stderr,
            )
            self.assertIn("read_file(/data/worktrees/dynamic/src/foo.cpp)", diag)
            self.assertIn("Permission required for read_file(/data/worktrees/dynamic/src/foo.cpp)", diag)
            self.assertIn("permissions.allow.", diag)

    def test_agy_cli_timeout_captures_partial_ndjson_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            work = root / "work"
            bin_dir = root / "bin"
            repo.mkdir()
            work.mkdir()
            bin_dir.mkdir()

            helper_py = root / "partial_timeout_agy.py"
            helper_py.write_text(
                """
import json, sys, time

sys.stdin.read()
events = [
    {"event": "init", "init": {"model": "gemini-4-neon-xhigh"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "agent_response"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "tool", "tool_name": "read_file"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "tool", "tool_name": "grep_code"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "agent_response"}},
    {"event": "step_update", "step_update": {"state": "DONE", "step_type": "tool", "tool_name": "read_file"}},
    {"event": "step_update", "step_update": {"state": "RUNNING", "step_type": "tool", "tool_name": "list_dir"}},
]
for ev in events:
    sys.stdout.write(json.dumps(ev) + "\\n")
# Emit an incomplete truncated JSON line without trailing newline before hanging
sys.stdout.write('{"event": "step_update", "step_upd')
sys.stdout.flush()
time.sleep(10.0)
""",
                encoding="utf-8",
            )
            shim_path = _make_executable_agy_shim(bin_dir, helper_py)
            cfg = BackendConfig(
                name="agy_cli",
                kind="agy_cli",
                model="gemini-4-neon-high",
                cli_path=str(shim_path),
                sandbox=True,
            )
            backend = AgyCliBackend("agy_cli", cfg)
            req = StageRequest(
                stage_name="Test Auditor",
                mode="audit",
                system_prompt="SYS",
                user_content="USR",
                repo_root=repo,
                work_dir=work,
                max_rounds=8,
                soft_timeout_s=0.2,
                hard_timeout_s=0.6,
            )
            res = backend.run_stage(req)
            self.assertFalse(res.ok)
            self.assertEqual(res.model, "gemini-4-neon-xhigh")
            self.assertEqual(res.rounds_used, 2)
            self.assertEqual(res.usage.tool_calls, 3)
            self.assertIn("(reached 2 rounds, 3 tool calls before timeout)", res.error)
            self.assertIn("hard timeout", res.error)

            # Also verify TimeoutExpired.stdout bytes fallback when _terminate_process_tree drains less
            exc_ndjson = (
                json.dumps({"event": "init", "init": {"model": "gemini-4-posix"}}) + "\n"
                + json.dumps({"event": "step_update", "step_update": {"state": "DONE", "step_type": "agent_response"}}) + "\n"
                + json.dumps({"event": "step_update", "step_update": {"state": "DONE", "step_type": "tool"}}) + "\n"
            ).encode("utf-8")

            class _FakeTimedOutProc:
                pid = 999999

                def communicate(self, timeout: float | None = None) -> tuple[str, str]:
                    raise subprocess.TimeoutExpired(cmd=["agy"], timeout=timeout or 0.5, output=exc_ndjson)

                def poll(self) -> int:
                    return -9

            with (
                mock.patch("bitcoin_review_bot.backends.agy_cli.subprocess.Popen", return_value=_FakeTimedOutProc()),
                mock.patch("bitcoin_review_bot.backends.agy_cli._terminate_process_tree", return_value=("", "")),
            ):
                res_fb = backend.run_stage(req)
            self.assertFalse(res_fb.ok)
            self.assertEqual(res_fb.model, "gemini-4-posix")
            self.assertEqual(res_fb.rounds_used, 1)
            self.assertEqual(res_fb.usage.tool_calls, 1)
            self.assertIn("(reached 1 rounds, 1 tool calls before timeout)", res_fb.error)

    def test_agy_cli_offload_registry_includes_checklist_and_challenger_tags(self) -> None:
        from bitcoin_review_bot.backends.agy_cli import (
            _OFFLOAD_SECTION_TAGS,
            _stage_large_prompt_context,
        )

        for tag in ("subsystem_checklists", "checklist_audit", "challenger_audit"):
            self.assertIn(tag, _OFFLOAD_SECTION_TAGS)

        with tempfile.TemporaryDirectory() as tmp:
            prompt_dir = Path(tmp)
            huge_cl = "Checklist item\n" * 600
            huge_ca = "Checklist finding\n" * 600
            huge_ch = "Challenger gap\n" * 600
            user_content = (
                f"<subsystem_checklists>\n{huge_cl}\n</subsystem_checklists>\n\n"
                f'<checklist_audit provider="agy_cli_xhigh" model="m">\n{huge_ca}\n</checklist_audit>\n\n'
                f'<challenger_audit provider="agy_cli_xhigh" model="m">\n{huge_ch}\n</challenger_audit>\n'
            )
            rewritten, ctx_dir = _stage_large_prompt_context("SYS", user_content, prompt_dir, max_inline_bytes=4000)
            self.assertIsNotNone(ctx_dir)
            assert ctx_dir is not None
            staged_files = sorted(p.name for p in ctx_dir.iterdir())
            self.assertTrue(any("subsystem_checklists" in name for name in staged_files), staged_files)
            self.assertTrue(any("checklist_audit" in name for name in staged_files), staged_files)
            self.assertTrue(any("challenger_audit" in name for name in staged_files), staged_files)
            self.assertIn("checklist_audit", rewritten)
            self.assertIn("challenger_audit", rewritten)


if __name__ == "__main__":
    unittest.main()
