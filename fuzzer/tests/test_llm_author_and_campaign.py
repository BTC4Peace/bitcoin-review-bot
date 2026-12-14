"""Tests for Part 2 LLM author backends, StagedWorkspace, and CampaignManager."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_fuzz_lab.config import FuzzerConfig
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.llm_author.campaign import CampaignManager, StagedWorkspace
from bitcoin_fuzz_lab.llm_author.providers import (
    AGY_ENV_ALLOWLIST,
    AgyCliAuthorBackend,
    AuthorTurnResult,
    BaseAuthorBackend,
    CreditCheckResult,
    OpenAICompatAuthorBackend,
    estimate_usd_cost,
)
from bitcoin_fuzz_lab.process_guard import STRIPPED_SECRET_ENV_KEYS, SubprocessResult


class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.requests: list[tuple[str, str, dict[str, str], dict | None]] = []

    def open(self, req, timeout: float = 30.0):
        method = req.get_method()
        url = req.full_url
        headers = {k: v for k, v in req.header_items()}
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        self.requests.append((method, url, headers, body))
        return _FakeHTTPResponse(self._handler(method, url, headers, body))


class AuthorBackendsTests(unittest.TestCase):
    def test_openai_compat_balance_gate_prompt_cache_cost_and_https(self) -> None:
        with self.assertRaises(ValueError):
            OpenAICompatAuthorBackend(
                kind="deepseek_api",
                api_url="http://api.deepseek.com/chat/completions",
                api_key="sk-test-secret",
            )

        state = {"balance": "5.50"}

        def handler(method: str, url: str, headers: dict[str, str], body: dict | None):
            if method == "GET" and url.endswith("/user/balance"):
                return {
                    "is_available": float(state["balance"]) > 0.0,
                    "balance_infos": [
                        {
                            "currency": "USD",
                            "total_balance": state["balance"],
                            "topped_up_balance": state["balance"],
                            "granted_balance": "0.00",
                        }
                    ],
                }
            if method == "POST" and url.endswith("/chat/completions"):
                return {
                    "model": "deepseek-reasoner",
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "files": {
                                            "Cargo.toml": "[package]\nname='h'\n",
                                            "src/lib.rs": "#[test]\nfn t() { assert!(true); }\n",
                                        }
                                    }
                                )
                            }
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 1000,
                        "prompt_cache_hit_tokens": 600,
                        "completion_tokens": 250,
                        "completion_tokens_details": {"reasoning_tokens": 100},
                        "total_tokens": 1250,
                    },
                }
            raise AssertionError(f"Unexpected call {method} {url}")

        opener = _FakeOpener(handler)
        backend = OpenAICompatAuthorBackend(
            kind="deepseek_api",
            api_url="https://api.deepseek.com/chat/completions",
            model="deepseek-reasoner",
            min_balance=2.00,
            api_key="ds-test-key-xyz",
            opener=opener,  # type: ignore[arg-type]
        )

        # Balance check passes when >= min_balance
        ok_cred = backend.check_credits()
        self.assertTrue(ok_cred.ok)
        self.assertEqual(ok_cred.balance_usd, 5.50)

        # Balance check fails when below min_balance
        state["balance"] = "1.25"
        low_cred = backend.check_credits()
        self.assertFalse(low_cred.ok)
        self.assertEqual(low_cred.balance_usd, 1.25)

        # Author turn with prompt-cache token accounting & USD cost
        with tempfile.TemporaryDirectory() as tmp:
            turn = backend.generate_round(
                system_prompt="sys",
                user_prompt="usr",
                workspace_dir=Path(tmp),
            )
        self.assertTrue(turn.ok)
        self.assertEqual(turn.prompt_tokens, 1000)
        self.assertEqual(turn.cache_hit_tokens, 600)
        self.assertEqual(turn.completion_tokens, 250)
        self.assertEqual(turn.reasoning_tokens, 100)
        expected_usd = estimate_usd_cost(
            model="deepseek-reasoner",
            prompt_tokens=1000,
            cache_hit_tokens=600,
            completion_tokens=250,
        )
        self.assertEqual(turn.estimated_usd, expected_usd)
        self.assertIn("Cargo.toml", turn.proposed_files)
        self.assertIn("src/lib.rs", turn.proposed_files)

    def test_agy_cli_usage_quota_sandbox_flags_and_env_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_dump = root / "agy_env.json"
            argv_dump = root / "agy_argv.json"
            py_impl = root / "fake_agy.py"
            py_impl.write_text(
                f"""
import json, os, sys
from pathlib import Path
Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding="utf-8")
Path({str(argv_dump)!r}).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
if sys.argv[1:3] == ["usage", "--json"]:
    print(json.dumps({{
        "status": "success",
        "command": {{
            "data": {{
                "groups": [
                    {{
                        "name": "Gemini",
                        "buckets": [
                            {{"id": "gemini-5h", "window": "5h", "remaining_fraction": float(os.environ.get("FAKE_5H", "0.80"))}},
                            {{"id": "gemini-weekly", "window": "weekly", "remaining_fraction": float(os.environ.get("FAKE_WK", "0.50"))}}
                        ]
                    }}
                ]
            }}
        }}
    }}))
else:
    settings_idx = sys.argv.index("--settings") + 1
    settings = json.loads(Path(sys.argv[settings_idx]).read_text(encoding="utf-8"))
    assert settings["useG1Credits"] is False
    print(json.dumps({{"event": "init", "init": {{"model": "gemini-4-neon-high"}}}}))
    print(json.dumps({{
        "event": "result",
        "result": {{
            "status": "success",
            "response": json.dumps({{"files": {{"src/lib.rs": "#[test]\\nfn ok() {{}}"}}}}),
            "usage": {{"input_tokens": 500, "cache_read_tokens": 100, "output_tokens": 50}}
        }}
    }}))
""".strip()
                + "\n",
                encoding="utf-8",
            )

            if os.name == "nt":
                cli_wrapper = root / "agy.cmd"
                cli_wrapper.write_text(
                    f'@echo off\r\n"{sys.executable}" "{py_impl}" %*\r\n',
                    encoding="utf-8",
                )
            else:
                cli_wrapper = root / "agy"
                cli_wrapper.write_text(
                    f'#!/bin/sh\nexec "{sys.executable}" "{py_impl}" "$@"\n',
                    encoding="utf-8",
                )
                os.chmod(cli_wrapper, stat.S_IRWXU)

            base_env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "COMSPEC": os.environ.get("COMSPEC", ""),
                "XDG_CONFIG_HOME": str(root / "xdg_cfg"),
                "DEEPSEEK_API_KEY": "must-be-stripped",
                "GH_TOKEN": "must-be-stripped",
                "GIT_CONFIG_GLOBAL": "/tmp/bad",
                "FAKE_5H": "0.80",
                "FAKE_WK": "0.50",
            }

            # Disallow use_g1_credits=True
            g1_backend = AgyCliAuthorBackend(
                cli_path=str(cli_wrapper),
                use_g1_credits=True,
                environ=base_env,
            )
            self.assertFalse(g1_backend.check_credits().ok)

            backend = AgyCliAuthorBackend(
                cli_path=str(cli_wrapper),
                model="gemini-4-neon-high",
                min_quota_5h=0.60,
                min_quota_weekly=0.30,
                use_g1_credits=False,
                environ=base_env,
            )
            cmd_preview = backend.build_command(root / "ws")
            self.assertIn("--sandbox", cmd_preview)
            self.assertIn("--output-format", cmd_preview)
            self.assertIn("stream-json", cmd_preview)

            cred_ok = backend.check_credits()
            self.assertTrue(cred_ok.ok)
            self.assertEqual(cred_ok.quota_5h, 0.80)
            self.assertEqual(cred_ok.quota_weekly, 0.50)

            # Enforce min_quota_5h & min_quota_weekly
            low_5h = AgyCliAuthorBackend(
                cli_path=str(cli_wrapper),
                min_quota_5h=0.90,
                min_quota_weekly=0.30,
                use_g1_credits=False,
                environ=base_env,
            ).check_credits()
            self.assertFalse(low_5h.ok)

            low_wk = AgyCliAuthorBackend(
                cli_path=str(cli_wrapper),
                min_quota_5h=0.60,
                min_quota_weekly=0.70,
                use_g1_credits=False,
                environ=base_env,
            ).check_credits()
            self.assertFalse(low_wk.ok)

            # Full stream-json turn and AGY_ENV_ALLOWLIST check
            ws_dir = root / "ws"
            ws_dir.mkdir()
            with mock.patch(
                "bitcoin_fuzz_lab.llm_author.providers.subprocess.Popen",
                wraps=subprocess.Popen,
            ) as m_popen:
                turn = backend.generate_round(
                    system_prompt="sys",
                    user_prompt="usr",
                    workspace_dir=ws_dir,
                )
            self.assertTrue(turn.ok)
            self.assertIn("src/lib.rs", turn.proposed_files)
            self.assertEqual(turn.cache_hit_tokens, 100)

            passed_env = m_popen.call_args.kwargs["env"]
            captured_argv = json.loads(argv_dump.read_text(encoding="utf-8"))
            self.assertIn("--sandbox", captured_argv)
            self.assertIn("stream-json", captured_argv)
            self.assertNotIn("DEEPSEEK_API_KEY", passed_env)
            self.assertNotIn("GH_TOKEN", passed_env)
            self.assertNotIn("GIT_CONFIG_GLOBAL", passed_env)
            self.assertEqual(passed_env["XDG_CONFIG_HOME"], str(root / "xdg_cfg"))
            allow_upper = {k.upper() for k in AGY_ENV_ALLOWLIST}
            for k in passed_env:
                self.assertIn(k.upper(), allow_upper)


class StagedWorkspaceTests(unittest.TestCase):
    def test_strict_path_and_symlink_traversal_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            btc_src = root / "worktrees" / "master" / "src" / "validation.cpp"
            btc_src.parent.mkdir(parents=True)
            btc_src.write_text("original cpp", encoding="utf-8")

            ws = StagedWorkspace(root / "harnesses" / "staging", "cluster_mempool")
            ws.ensure_initialized()
            written = ws.write_file("src/lib.rs", "pub fn ok() {}\n")
            self.assertTrue(written.is_file())
            self.assertTrue(written.resolve().is_relative_to(ws.root.resolve()))

            for bad_path in (
                "",
                "../outside.rs",
                "src/../../worktrees/master/src/validation.cpp",
                "/etc/passwd",
                "C:\\Windows\\System32\\cmd.exe",
                "src\\lib.rs",
                "bad\x00.rs",
                "CON.rs",
                ".git/config",
                "src/",
            ):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(ValueError):
                        ws.write_file(bad_path, "evil")

            self.assertEqual(btc_src.read_text(encoding="utf-8"), "original cpp")

            # Symlink rejection (real symlink if OS permits, else mock fallback)
            symlink_target = root / "outside_target"
            symlink_target.mkdir()
            link_path = ws.root / "src" / "escape"
            created_real_symlink = False
            try:
                os.symlink(symlink_target, link_path, target_is_directory=True)
                created_real_symlink = True
            except OSError:
                created_real_symlink = False

            if created_real_symlink:
                with self.assertRaises(ValueError):
                    ws.write_file("src/escape/pwn.rs", "evil")
            else:
                with mock.patch("bitcoin_fuzz_lab.llm_author.campaign._is_reparse_or_symlink", return_value=True):
                    with self.assertRaises(ValueError):
                        ws.write_file("src/escape/pwn.rs", "evil")


class _StubBackend(BaseAuthorBackend):
    def __init__(
        self,
        *,
        credit_ok: bool = True,
        usd_per_turn: float = 0.25,
        files_per_turn: dict[str, str] | None = None,
    ) -> None:
        super().__init__("deepseek_api")
        self.credit_ok = credit_ok
        self.usd_per_turn = usd_per_turn
        self.files_per_turn = files_per_turn or {
            "Cargo.toml": "[package]\nname='cluster_mempool'\nversion='0.1.0'\n",
            "src/lib.rs": "#[test]\nfn prop_inv() { assert!(true); }\n",
        }
        self.turns = 0

    def check_credits(self, *, force: bool = False) -> CreditCheckResult:
        del force
        return CreditCheckResult(
            backend=self.name,
            ok=self.credit_ok,
            summary="ok" if self.credit_ok else "insufficient",
            reason="" if self.credit_ok else "balance below floor",
        )

    def generate_round(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        workspace_dir: Path,
        timeout_s: float = 300.0,
        preempt_event: threading.Event | None = None,
    ) -> AuthorTurnResult:
        del system_prompt, user_prompt, workspace_dir, timeout_s
        if preempt_event is not None and preempt_event.is_set():
            return AuthorTurnResult(ok=False, backend=self.name, model="m", preempted=True)
        self.turns += 1
        return AuthorTurnResult(
            ok=True,
            backend=self.name,
            model="deepseek-reasoner",
            raw_text="{}",
            proposed_files=dict(self.files_per_turn),
            estimated_usd=self.usd_per_turn,
        )


class CampaignManagerTests(unittest.TestCase):
    def test_refuses_when_worker_busy_or_credits_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = FuzzerConfig(data_dir=Path(tmp) / "data", llm_enabled=True)
            vault = CrashVault(cfg.crashes_dir)

            busy_ev = threading.Event()
            busy_ev.set()
            mgr_busy = CampaignManager(cfg, vault, pause_event=busy_ev, backend=_StubBackend())
            res_busy = mgr_busy.run_campaign(subsystem="txgraph")
            self.assertEqual(res_busy.status, "blocked")
            self.assertIn("audit-worker is busy", res_busy.stop_reason)

            mgr_poor = CampaignManager(cfg, vault, backend=_StubBackend(credit_ok=False))
            res_poor = mgr_poor.run_campaign(subsystem="txgraph")
            self.assertEqual(res_poor.status, "blocked")
            self.assertIn("Credit/quota check failed", res_poor.stop_reason)

    def test_spend_cap_flat_stop_preempt_checkpoint_and_promotion_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. USD spend cap stops campaign
            cfg_budget = FuzzerConfig(
                data_dir=root / "d1",
                llm_enabled=True,
                llm_max_rounds=8,
                llm_max_usd=0.50,
                llm_flat_rounds_stop=5,
            )
            vault1 = CrashVault(cfg_budget.crashes_dir)
            seen_envs: list[dict[str, str]] = []

            def pass_cmd(cmd, *, cwd, env, **kwargs):
                seen_envs.append(dict(env))
                if cmd[:2] == ["llvm-cov", "export"]:
                    return SubprocessResult(0, json.dumps({"coverage_pct": 12.5}), False, False, False, 0.05)
                return SubprocessResult(0, "ok", False, False, False, 0.05)

            with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "secret-ds", "GH_TOKEN": "secret-gh"}, clear=False):
                mgr1 = CampaignManager(
                    cfg_budget,
                    vault1,
                    backend=_StubBackend(usd_per_turn=0.30),
                    run_cmd_fn=pass_cmd,
                )
                res1 = mgr1.run_campaign(subsystem="txgraph")

            self.assertEqual(res1.status, "promoted")
            self.assertEqual(res1.rounds_run, 2)  # 0.30 + 0.30 >= 0.50
            self.assertIn("USD spend cap reached", res1.stop_reason)
            self.assertTrue((cfg_budget.harnesses_dir / "custom" / "txgraph" / "src" / "lib.rs").is_file())
            for env in seen_envs:
                for sec_key in STRIPPED_SECRET_ENV_KEYS:
                    self.assertNotIn(sec_key, env)

            # 2. Two flat rounds early stop
            cfg_flat = FuzzerConfig(
                data_dir=root / "d2",
                llm_enabled=True,
                llm_max_rounds=8,
                llm_max_usd=10.0,
                llm_flat_rounds_stop=2,
            )
            vault2 = CrashVault(cfg_flat.crashes_dir)

            def flat_cmd(cmd, *, cwd, env, **kwargs):
                if cmd[:2] == ["llvm-cov", "export"]:
                    return SubprocessResult(0, json.dumps({"coverage_pct": 20.0}), False, False, False, 0.05)
                return SubprocessResult(0, "ok", False, False, False, 0.05)

            mgr2 = CampaignManager(
                cfg_flat,
                vault2,
                backend=_StubBackend(usd_per_turn=0.10),
                run_cmd_fn=flat_cmd,
            )
            res2 = mgr2.run_campaign(subsystem="mempool")
            # Round 1: +20.0% (not flat); Round 2: +0.0% (flat=1); Round 3: +0.0% (flat=2 -> stop)
            self.assertEqual(res2.rounds_run, 3)
            self.assertIn("2 flat rounds", res2.stop_reason)

            # 3. Preemption checkpoints staging state without promoting
            cfg_pre = FuzzerConfig(
                data_dir=root / "d3",
                llm_enabled=True,
                llm_max_rounds=5,
                llm_max_usd=10.0,
            )
            vault3 = CrashVault(cfg_pre.crashes_dir)
            pre_ev = threading.Event()
            call_count = {"n": 0}

            def preempt_on_second_cmd(cmd, *, cwd, env, **kwargs):
                call_count["n"] += 1
                if call_count["n"] >= 3:
                    pre_ev.set()
                    return SubprocessResult(-15, "", False, True, False, 0.05)
                return SubprocessResult(0, "ok", False, False, False, 0.05)

            mgr3 = CampaignManager(
                cfg_pre,
                vault3,
                pause_event=pre_ev,
                backend=_StubBackend(usd_per_turn=0.10),
                run_cmd_fn=preempt_on_second_cmd,
            )
            res3 = mgr3.run_campaign(subsystem="script", preempt_event=pre_ev)
            self.assertEqual(res3.status, "preempted")
            self.assertFalse(res3.promoted)
            cp_file = cfg_pre.harnesses_dir / "staging" / "script" / ".campaign_checkpoint.json"
            self.assertTrue(cp_file.is_file())
            self.assertFalse((cfg_pre.harnesses_dir / "custom" / "script").exists())

            # 4. Promotion Gate blocks if ephyra check or check_shrinker or build_ephyra_san fails;
            #    counterexample is still recorded in CrashVault
            cfg_gate = FuzzerConfig(
                data_dir=root / "d4",
                llm_enabled=True,
                llm_max_rounds=1,
                llm_max_usd=10.0,
            )
            vault4 = CrashVault(cfg_gate.crashes_dir)

            def gate_fail_cmd(cmd, *, cwd, env, **kwargs):
                if len(cmd) >= 2 and cmd[1] == "check":
                    return SubprocessResult(1, "check failed", False, False, False, 0.05)
                if cmd[:2] == ["cargo", "test"] and "build_ephyra_san" in env.get("BITCOIN_BUILD_DIR", ""):
                    return SubprocessResult(
                        101,
                        "panicked at src/lib.rs:5: invariant broken\nEPHYRA_REPLAY=42:7\n",
                        False,
                        False,
                        False,
                        0.05,
                    )
                if cmd[:2] == ["llvm-cov", "export"]:
                    return SubprocessResult(0, json.dumps({"coverage_pct": 15.0}), False, False, False, 0.05)
                return SubprocessResult(0, "ok", False, False, False, 0.05)

            mgr4 = CampaignManager(
                cfg_gate,
                vault4,
                backend=_StubBackend(usd_per_turn=0.10),
                run_cmd_fn=gate_fail_cmd,
            )
            res4 = mgr4.run_campaign(subsystem="addrman", target_sha="e" * 40)
            self.assertEqual(res4.status, "failed")
            self.assertFalse(res4.promoted)
            self.assertEqual(res4.crashes_recorded, 1)
            self.assertEqual(len(vault4.list_crashes()), 1)
            self.assertFalse((cfg_gate.harnesses_dir / "custom" / "addrman").exists())

    def test_resumed_campaign_clears_checkpoint_on_non_preempted_completion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = FuzzerConfig(
                data_dir=root / "data",
                llm_enabled=True,
                llm_max_rounds=2,
                llm_max_usd=10.0,
                llm_flat_rounds_stop=5,
            )
            vault = CrashVault(cfg.crashes_dir)
            pre_ev = threading.Event()
            calls = {"n": 0}

            def cmd_fn(cmd, *, cwd, env, **kwargs):
                calls["n"] += 1
                if pre_ev.is_set():
                    return SubprocessResult(-15, "", False, True, False, 0.02)
                if calls["n"] == 3:
                    pre_ev.set()
                    return SubprocessResult(-15, "", False, True, False, 0.02)
                if cmd[:2] == ["llvm-cov", "export"]:
                    return SubprocessResult(0, json.dumps({"coverage_pct": 18.0}), False, False, False, 0.02)
                return SubprocessResult(0, "ok", False, False, False, 0.02)

            mgr = CampaignManager(
                cfg,
                vault,
                pause_event=pre_ev,
                backend=_StubBackend(usd_per_turn=0.20),
                run_cmd_fn=cmd_fn,
            )

            # 1. Preempted campaign writes checkpoint
            res_pre = mgr.run_campaign(subsystem="txgraph", preempt_event=pre_ev)
            self.assertEqual(res_pre.status, "preempted")
            cp_file = cfg.harnesses_dir / "staging" / "txgraph" / ".campaign_checkpoint.json"
            self.assertTrue(cp_file.is_file())

            # 2. Resume without preemption -> completes & clears checkpoint
            pre_ev.clear()
            calls["n"] = 100
            res_done = mgr.run_campaign(subsystem="txgraph")
            self.assertEqual(res_done.status, "promoted")
            self.assertFalse(cp_file.exists(), "Checkpoint must be cleared after non-preempted completion")

            # 3. Subsequent campaign on same subsystem starts fresh at round 1 with spent_usd reset
            res_fresh = mgr.run_campaign(subsystem="txgraph")
            self.assertEqual(res_fresh.status, "promoted")
            self.assertEqual(res_fresh.rounds_run, 2)
            self.assertEqual(res_fresh.rounds[0].round_index, 1)
            self.assertEqual(res_fresh.total_spent_usd, 0.40)

    def test_quota_blocked_webhook_notifies_once_per_outage(self) -> None:
        from bitcoin_fuzz_lab.webhook import DiscordWebhookNotifier

        sent: list[str] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append(json.loads(body.decode("utf-8"))["content"])
            return 204

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = FuzzerConfig(
                data_dir=root / "data",
                llm_enabled=True,
                llm_max_rounds=1,
                llm_max_usd=1.0,
                webhook_url="https://discord.com/api/webhooks/1/abc",
            )
            vault = CrashVault(cfg.crashes_dir)
            notifier = DiscordWebhookNotifier(cfg, http_post_fn=fake_post, sleep_fn=lambda _: None)
            backend = _StubBackend(credit_ok=False)

            def ok_cmd(cmd, *, cwd, env, **kwargs):
                if cmd[:2] == ["llvm-cov", "export"]:
                    return SubprocessResult(0, json.dumps({"coverage_pct": 12.0}), False, False, False, 0.02)
                return SubprocessResult(0, "ok", False, False, False, 0.02)

            mgr = CampaignManager(cfg, vault, webhook=notifier, backend=backend, run_cmd_fn=ok_cmd)

            # First blocked campaign fires once
            r1 = mgr.run_campaign(subsystem="txgraph")
            self.assertEqual(r1.status, "blocked")
            self.assertEqual(len(sent), 1)
            self.assertIn("below configured margin", sent[0])

            # Second consecutive blocked campaign is deduplicated
            r2 = mgr.run_campaign(subsystem="txgraph")
            self.assertEqual(r2.status, "blocked")
            self.assertEqual(len(sent), 1)

            # Recovery clears latch; next outage alerts again
            backend.credit_ok = True
            r3 = mgr.run_campaign(subsystem="txgraph")
            self.assertEqual(r3.status, "promoted")
            backend.credit_ok = False
            r4 = mgr.run_campaign(subsystem="txgraph")
            self.assertEqual(r4.status, "blocked")
            self.assertEqual(len(sent), 2)


if __name__ == "__main__":
    unittest.main()
