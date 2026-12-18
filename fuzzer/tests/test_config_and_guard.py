"""Tests for FuzzerConfig, URL/ref validators, auth token loading, and process_guard."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from bitcoin_fuzz_lab import __version__
from bitcoin_fuzz_lab.config import (
    ConfigError,
    FuzzerConfig,
    load_auth_token,
    load_config,
    validate_branch_name,
    validate_repo_url,
    validate_service_url,
    validate_sha,
    validate_target_name,
    validate_webhook_url,
)
from bitcoin_fuzz_lab.process_guard import (
    STRIPPED_SECRET_ENV_KEYS,
    clean_fuzz_env,
    redact_secrets,
    run_guarded_subprocess,
)


class ConfigTests(unittest.TestCase):
    def test_defaults_and_data_dir_rebasing(self) -> None:
        self.assertEqual(__version__, "0.1.0")
        default_cfg = FuzzerConfig()
        self.assertEqual(default_cfg.target_branch, "master")
        self.assertEqual(default_cfg.upstream_repo_url, "https://github.com/bitcoin/bitcoin.git")
        self.assertEqual(default_cfg.fork_tier_a_weight, 0.60)
        self.assertFalse(default_cfg.llm_enabled)
        self.assertFalse(default_cfg.llm_use_g1_credits)
        self.assertEqual(default_cfg.llm_max_rounds, 8)
        self.assertEqual(default_cfg.llm_max_usd, 3.00)
        self.assertEqual(default_cfg.llm_flat_rounds_stop, 2)
        self.assertEqual(default_cfg.http_port, 8790)
        self.assertEqual(default_cfg.data_dir, Path("/data"))
        self.assertEqual(default_cfg.crashes_dir, Path("/data/crashes"))

        with tempfile.TemporaryDirectory() as tmp:
            custom_root = Path(tmp) / "fuzzdata"
            rebased = FuzzerConfig(data_dir=custom_root, work_dir=Path(tmp) / "custom_work")
            self.assertEqual(rebased.data_dir, custom_root)
            self.assertEqual(rebased.clone_dir, custom_root / "clone")
            self.assertEqual(rebased.crashes_dir, custom_root / "crashes")
            self.assertEqual(rebased.harnesses_dir, custom_root / "harnesses")
            self.assertEqual(rebased.work_dir, Path(tmp) / "custom_work")
            self.assertEqual(rebased.ephyra_dir, Path("/opt/ephyra"))

    def test_toml_loading_and_env_overlays(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_file = tmp_path / "fuzzer.toml"
            cfg_file.write_text(
                """
[target]
target_repo_url = "https://github.com/example-org/bitcoin-fork.git"
target_branch = "develop"
poll_interval_s = 1800
fork_tier_a_weight = 0.75

[engines]
ephyra_enabled = true
afl_enabled = false
slot_duration_s = 300

[resources]
fuzz_cores = 4
max_ram_gb = 16

[server]
http_port = 8899
auth_mode = "proxy"
gateway_ip = "10.0.0.1"
api_token_file = "tokens/api.json"

[paths]
data_dir = "./local_data"
""".strip()
                + "\n",
                encoding="utf-8",
            )
            env = {
                "FUZZ_LAB_TARGET_BRANCH": "release-28",
                "FUZZ_LAB_LLM_ENABLED": "true",
                "FUZZ_LAB_LLM_BACKEND": "agy_cli",
                "FUZZ_LAB_LLM_MAX_ROUNDS": "6",
                "FUZZ_LAB_LLM_MAX_USD": "2.5",
                "FUZZ_LAB_PORT": "9090",
                "FUZZ_LAB_WEBHOOK_URL": "https://discord.example.test/api/webhooks/1/abc",
            }
            cfg = load_config(cfg_file, environ=env)
            self.assertEqual(cfg.target_repo_url, "https://github.com/example-org/bitcoin-fork.git")
            self.assertEqual(cfg.target_branch, "release-28")
            self.assertEqual(cfg.poll_interval_s, 1800)
            self.assertEqual(cfg.fork_tier_a_weight, 0.75)
            self.assertFalse(cfg.afl_enabled)
            self.assertEqual(cfg.slot_duration_s, 300)
            self.assertEqual(cfg.fuzz_cores, 4)
            self.assertEqual(cfg.max_ram_gb, 16)
            self.assertEqual(cfg.http_port, 9090)
            self.assertEqual(cfg.auth_mode, "proxy")
            self.assertEqual(cfg.gateway_ip, "10.0.0.1")
            self.assertEqual(cfg.api_token_file, cfg_file.resolve().parent / "tokens" / "api.json")
            self.assertEqual(cfg.data_dir, cfg_file.resolve().parent / "local_data")
            self.assertEqual(cfg.crashes_dir, cfg_file.resolve().parent / "local_data" / "crashes")
            self.assertTrue(cfg.llm_enabled)
            self.assertEqual(cfg.llm_backend, "agy_cli")
            self.assertEqual(cfg.llm_max_rounds, 6)
            self.assertEqual(cfg.llm_max_usd, 2.5)
            self.assertEqual(cfg.webhook_url, "https://discord.example.test/api/webhooks/1/abc")

    def test_empty_env_vars_do_not_clobber_toml_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "fuzzer.toml"
            cfg_file.write_text(
                """
[target]
target_repo_url = "https://github.com/example-org/bitcoin-fork.git"
target_branch = "develop"

[audit_worker]
audit_worker_url = "http://bitcoin-audit-worker:8787"
audit_worker_token_file = "worker.json"

[webhook]
webhook_url = "https://discord.example.test/api/webhooks/1/kept"
""".strip()
                + "\n",
                encoding="utf-8",
            )
            env = {
                "FUZZ_LAB_TARGET_BRANCH": "",
                "FUZZ_LAB_AUDIT_WORKER_URL": "   ",
                "FUZZ_LAB_AUDIT_WORKER_TOKEN_FILE": "",
                "FUZZ_LAB_WEBHOOK_URL": "",
                "FUZZ_LAB_AUTH_MODE": "",
            }
            cfg = load_config(cfg_file, environ=env)
            self.assertEqual(cfg.target_branch, "develop")
            self.assertEqual(cfg.audit_worker_url, "http://bitcoin-audit-worker:8787")
            self.assertEqual(cfg.audit_worker_token_file, cfg_file.resolve().parent / "worker.json")
            self.assertEqual(cfg.webhook_url, "https://discord.example.test/api/webhooks/1/kept")
            self.assertEqual(cfg.auth_mode, "bearer")

    def test_toml_rejects_unknown_section_unknown_key_and_bool_as_int(self) -> None:
        cases = [
            ("[unknown_sec]\nfoo = 1\n", "Unknown top-level section"),
            ("[target]\nunknown_key = 'abc'\n", "Unknown key"),
            ("[resources]\nfuzz_cores = true\n", "not bool"),
            ("[engines]\nslot_duration_s = false\n", "not bool"),
            ("[target]\nfork_tier_a_weight = true\n", "not bool"),
            ("[server]\nauth_mode = 'none'\n", "auth_mode"),
            ("[llm]\nllm_backend = 'unknown_ai'\n", "llm_backend"),
            ("[llm]\nllm_api_url = 'http://api.deepseek.com/chat/completions'\n", "disallowed non-local HTTP"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (toml_body, expected_substr) in enumerate(cases):
                with self.subTest(case=idx):
                    p = Path(tmp) / f"bad_{idx}.toml"
                    p.write_text(toml_body, encoding="utf-8")
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(p, environ={})
                    self.assertIn(expected_substr, str(ctx.exception))


class ValidatorAndTokenTests(unittest.TestCase):
    def test_validate_repo_url(self) -> None:
        self.assertEqual(
            validate_repo_url("https://github.com/bitcoin/bitcoin.git"),
            "https://github.com/bitcoin/bitcoin.git",
        )
        self.assertEqual(
            validate_repo_url("file:///tmp/repo.git", allow_local_repos=True),
            "file:///tmp/repo.git",
        )

        bad_urls = [
            "",
            "http://github.com/bitcoin/bitcoin.git",
            "file:///tmp/repo.git",
            "https://user:pass@github.com/bitcoin/bitcoin.git",
            "https://token@github.com/bitcoin/bitcoin.git",
            "-oProxyCommand=evil",
            "https://github.com/bitcoin/bitcoin.git\n",
            "https://github.com/bitcoin/bit coin.git",
            "ext::sh -c whoami",
            "ssh://git@github.com/bitcoin/bitcoin.git",
        ]
        for bad in bad_urls:
            with self.subTest(url=bad):
                with self.assertRaises(ConfigError):
                    validate_repo_url(bad, allow_local_repos=False)

        with self.assertRaises(ConfigError):
            validate_repo_url("file://-badhost/repo.git", allow_local_repos=True)

    def test_validate_sha_branch_and_target_name(self) -> None:
        sha = "A" * 40
        self.assertEqual(validate_sha(sha), "a" * 40)
        for bad_sha in ("", "a" * 39, "a" * 41, "g" * 40, "1234"):
            with self.assertRaises(ConfigError):
                validate_sha(bad_sha)

        self.assertEqual(validate_branch_name("feature/txgraph-v2"), "feature/txgraph-v2")
        for bad_branch in ("", "-flag", "a b", "main..other", "main@{0}", "a\\b", "/lead", "trail/", "a//b", "ref.lock"):
            with self.subTest(branch=bad_branch):
                with self.assertRaises(ConfigError):
                    validate_branch_name(bad_branch)

        self.assertEqual(validate_target_name("txgraph_model-1.2"), "txgraph_model-1.2")
        for bad_target in ("", ".", "..", "-opt", "a/b", "a\\b", "bad name", "x" * 129):
            with self.subTest(target=bad_target):
                with self.assertRaises(ConfigError):
                    validate_target_name(bad_target)

    def test_validate_webhook_and_service_url(self) -> None:
        self.assertEqual(
            validate_webhook_url("https://discord.example.test/api/webhooks/1/tok"),
            "https://discord.example.test/api/webhooks/1/tok",
        )
        for bad_wh in (
            "",
            "http://discord.example.test/api/webhooks/1/tok",
            "https://user@discord.example.test/hook",
            "https://discord.example.test/hook with space",
            "https://-badhost/hook",
        ):
            with self.subTest(webhook=bad_wh):
                with self.assertRaises(ConfigError):
                    validate_webhook_url(bad_wh)

        allowed_services = [
            "https://api.example.com/v1/",
            "http://127.0.0.1:8787/",
            "http://localhost:8787",
            "http://[::1]:8787",
            "http://10.20.30.40:8787",
            "http://172.18.0.5:8787",
            "http://192.168.1.50:8787",
            "http://169.254.1.10:8787",
            "http://bitcoin-audit-worker:8787",
            "http://bitcoin-audit-worker.startos:8787",
            "http://worker.internal:8787",
            "http://auditworker:8787",
        ]
        for svc in allowed_services:
            with self.subTest(service=svc):
                cleaned = validate_service_url(svc, allow_local_http=True)
                self.assertFalse(cleaned.endswith("/"))

        for bad_svc in (
            "http://8.8.8.8:8787",
            "http://public.example.com:8787",
            "http://0.0.0.0:8787",
            "http://user:pw@127.0.0.1:8787",
            "http://127.0.0.1:8787?x=1",
            "ftp://127.0.0.1:8787",
        ):
            with self.subTest(bad_service=bad_svc):
                with self.assertRaises(ConfigError):
                    validate_service_url(bad_svc, allow_local_http=True)

        with self.assertRaises(ConfigError):
            validate_service_url("http://127.0.0.1:8787", allow_local_http=False)

    def test_load_auth_token_plain_json_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_file = Path(tmp) / "token.txt"
            plain_file.write_text("  plain-secret-token \nsecond-line\n", encoding="utf-8")
            self.assertEqual(load_auth_token(token_file=plain_file), "plain-secret-token")

            json_file = Path(tmp) / "credentials.json"
            json_file.write_text(json.dumps({"apiKey": "startos-json-key"}), encoding="utf-8")
            self.assertEqual(load_auth_token(token_file=json_file), "startos-json-key")

            self.assertEqual(
                load_auth_token(env_var="MY_TOKEN", environ={"MY_TOKEN": "env-tok"}),
                "env-tok",
            )
            self.assertEqual(
                load_auth_token(api_key="direct-key", token_file=json_file),
                "direct-key",
            )


class ProcessGuardTests(unittest.TestCase):
    def test_clean_fuzz_env_and_redact_secrets(self) -> None:
        base = {k: f"secret-{k.lower()}" for k in STRIPPED_SECRET_ENV_KEYS}
        base.update(
            {
                "PATH": "/usr/bin",
                "HOME": "/root",
                "GIT_CONFIG_PARAMETERS": "'core.sshCommand=evil'",
                "GIT_CONFIG_COUNT": "1",
                "GIT_SSH_COMMAND": "ssh -i /tmp/key",
                "SAFE_VAR": "keep-me",
            }
        )
        cleaned = clean_fuzz_env(base)
        for key in STRIPPED_SECRET_ENV_KEYS:
            self.assertNotIn(key, cleaned)
        self.assertNotIn("GIT_CONFIG_PARAMETERS", cleaned)
        self.assertNotIn("GIT_CONFIG_COUNT", cleaned)
        self.assertNotIn("GIT_SSH_COMMAND", cleaned)
        self.assertEqual(cleaned["SAFE_VAR"], "keep-me")
        self.assertEqual(cleaned["HOME"], "/nonexistent")
        self.assertEqual(cleaned["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(cleaned["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertEqual(cleaned["GIT_TERMINAL_PROMPT"], "0")

        overridden = clean_fuzz_env(base, extra_env={"HOME": "/tmp/isolated_home"})
        self.assertEqual(overridden["HOME"], "/tmp/isolated_home")

        secret_a = "tok_1234567890"
        secret_b = "tok_1234"
        msg = f"Failed using {secret_a} and {secret_b} and env={os.getpid()}"
        redacted = redact_secrets(
            msg,
            secrets=[secret_b, secret_a, "x"],
            environ={"CUSTOM_API_KEY": "envsecret999"},
        )
        self.assertNotIn(secret_a, redacted)
        self.assertNotIn(secret_b, redacted)
        self.assertIn("[REDACTED]", redacted)

        env_msg = "Key is envsecret999"
        self.assertEqual(
            redact_secrets(env_msg, environ={"CUSTOM_API_KEY": "envsecret999"}),
            "Key is [REDACTED]",
        )

    def test_run_guarded_subprocess_normal_and_preempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_res = run_guarded_subprocess(
                [sys.executable, "-c", "import os; print(os.environ.get('GH_TOKEN', 'missing'))"],
                cwd=tmp,
                env=clean_fuzz_env({"PATH": os.environ.get("PATH", ""), "GH_TOKEN": "leaked-tok"}),
                timeout_s=10.0,
                max_ram_gb=0.0,
                min_host_free_ram_gb=0.0,
            )
            self.assertEqual(ok_res.returncode, 0)
            self.assertFalse(ok_res.preempted)
            self.assertIn("missing", ok_res.output)

            preempt = threading.Event()

            def _trigger() -> None:
                time.sleep(0.2)
                preempt.set()

            t = threading.Thread(target=_trigger, daemon=True)
            t.start()
            started = time.monotonic()
            pre_res = run_guarded_subprocess(
                [sys.executable, "-c", "import time; time.sleep(15)"],
                cwd=tmp,
                timeout_s=15.0,
                max_ram_gb=0.0,
                min_host_free_ram_gb=0.0,
                preempt_event=preempt,
            )
            elapsed = time.monotonic() - started
            t.join(timeout=2.0)

            self.assertTrue(pre_res.preempted)
            self.assertLess(elapsed, 4.0)

    def test_telemetry_snapshot_rolling_jsonl_status_and_dashboard(self) -> None:
        from unittest import mock

        from bitcoin_fuzz_lab import telemetry as tel
        from bitcoin_fuzz_lab.dashboard_html import render_dashboard
        from bitcoin_fuzz_lab.scheduler import FuzzLabScheduler

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hwmon = root / "hwmon"
            h0 = hwmon / "hwmon0"
            h0.mkdir(parents=True)
            (h0 / "name").write_text("k10temp\n", encoding="utf-8")
            (h0 / "temp1_input").write_text("89200\n", encoding="utf-8")
            (h0 / "temp1_label").write_text("Tctl\n", encoding="utf-8")
            h1 = hwmon / "hwmon1"
            h1.mkdir(parents=True)
            (h1 / "name").write_text("nvme\n", encoding="utf-8")
            (h1 / "temp1_input").write_text("45000\n", encoding="utf-8")

            snap = tel.read_system_snapshot(hwmon_root=hwmon, thermal_root=root / "none")
            self.assertEqual(snap["cpu_temp_c"], 89.2)
            self.assertEqual(snap["cpu_sensor"], "k10temp")
            self.assertEqual(snap["nvme_temp_c"], 45.0)
            inline = tel.format_snapshot_inline(snap)
            self.assertIn("cpu=89.2C(k10temp)", inline)
            self.assertIn("nvme=45.0C", inline)

            fake_snap = {
                "cpu_temp_c": 89.2,
                "cpu_sensor": "k10temp",
                "nvme_temp_c": 45.0,
                "sys_max_temp_c": 89.2,
                "sensors": {"k10temp:tctl": 89.2, "nvme": 45.0},
                "load_1m": 3.15,
                "load_5m": 2.9,
                "mem_total_mb": 32768.0,
                "mem_avail_mb": 19456.0,
            }
            sched = FuzzLabScheduler(FuzzerConfig(data_dir=root / "data"))
            try:
                with mock.patch.object(tel, "read_system_snapshot", return_value=fake_snap):
                    sched.telemetry.record_sample("slot:afl", target="tx_pool", event="end")
                    st = sched.status()
                self.assertIn("telemetry", st)
                self.assertEqual(st["telemetry"]["current"]["cpu_temp_c"], 89.2)
                self.assertEqual(st["telemetry"]["recent_summary"]["peak_cpu_temp_c"], 89.2)
                self.assertIn("slot:afl", st["telemetry"]["recent_summary"]["by_phase"])
                self.assertTrue((root / "data" / "telemetry.jsonl").is_file())

                html = render_dashboard(st, crashes=[], authorized=False)
                self.assertIn("System Telemetry", html)
                self.assertIn("89.2&deg;C", html)
                self.assertIn("k10temp", html)
                self.assertIn("45.0&deg;C", html)
            finally:
                sched.stop()


if __name__ == "__main__":
    unittest.main()
