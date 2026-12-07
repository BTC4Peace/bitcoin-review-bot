"""Unit tests for config.example.toml, pyproject.toml, README.md, and deploy templates."""

from __future__ import annotations

import tomllib
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from bitcoin_review_bot.config import load_config

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


class DeployAndConfigTests(unittest.TestCase):
    def test_config_example_loads_cleanly_with_expected_defaults(self) -> None:
        cfg_path = _PROJECT_ROOT / "config.example.toml"
        self.assertTrue(cfg_path.is_file(), f"Missing {cfg_path}")

        cfg = load_config(cfg_path)
        self.assertEqual(cfg.repository.owner_repo, "your-owner/your-repo")
        self.assertNotEqual(cfg.repository.clone_dir, cfg.repository.work_dir)
        self.assertFalse(cfg.repository.work_dir.is_relative_to(cfg.repository.clone_dir))
        self.assertFalse(cfg.repository.clone_dir.is_relative_to(cfg.repository.work_dir))
        self.assertEqual(cfg.repository.queue_label, "needs-audit")
        self.assertEqual(cfg.repository.reviewed_label, "audited")
        self.assertEqual(cfg.repository.help_wanted_label, "help wanted")
        self.assertEqual(cfg.pipeline.audit_a, "deepseek_api")
        self.assertEqual(cfg.pipeline.audit_b, "agy_cli")
        self.assertEqual(cfg.pipeline.judge, "agy_cli")
        self.assertEqual(cfg.pipeline.test_auditor, "agy_cli")
        self.assertEqual(cfg.pipeline.test_max_rounds, 8)
        self.assertEqual(cfg.pipeline.conflict_resolver, "agy_cli")
        self.assertIsNone(cfg.audit_worker)
        self.assertEqual(cfg.pipeline.max_comment_chars, 65_000)

    def test_startos_i18n_keys_cover_configure_bot_and_defaults(self) -> None:
        startos_dir = _PROJECT_ROOT / "deploy" / "startos" / "startos"
        cfg_bot = (startos_dir / "actions" / "configureBot.ts").read_text(encoding="utf-8")
        default_ts = (startos_dir / "i18n" / "dictionaries" / "default.ts").read_text(encoding="utf-8")
        builder_ts = (startos_dir / "configBuilder.ts").read_text(encoding="utf-8")
        store_ts = (startos_dir / "fileModels" / "store.json.ts").read_text(encoding="utf-8")

        for needle in (
            "conflictResolver",
            "autoResolveConflicts",
            "conflictMaxFiles",
            "conflictMaxHunks",
            "conflictProtectedPaths",
        ):
            self.assertIn(needle, store_ts)
            self.assertIn(needle, cfg_bot)
            self.assertIn(needle, builder_ts)

        for toml_key in (
            "conflict_resolver",
            "auto_resolve_conflicts",
            "conflict_max_files",
            "conflict_max_hunks",
            "conflict_protected_paths",
        ):
            self.assertIn(toml_key, builder_ts)

        # Verify every single-quoted i18n('...') call in configureBot.ts exists in default.ts
        import re

        for match in re.finditer(r"i18n\(\s*'([^']+)'", cfg_bot):
            key = match.group(1)
            self.assertIn(key, default_ts, f"Missing i18n key in default.ts: {key!r}")

    def test_pyproject_and_readme_requirements(self) -> None:
        pyproject_path = _PROJECT_ROOT / "pyproject.toml"
        readme_path = _PROJECT_ROOT / "README.md"
        self.assertTrue(pyproject_path.is_file())
        self.assertTrue(readme_path.is_file())

        py_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        self.assertEqual(py_data["project"]["dependencies"], [])
        self.assertIn(">=3.11", py_data["project"]["requires-python"])
        self.assertEqual(
            py_data["project"]["scripts"]["bitcoin-review-bot"],
            "bitcoin_review_bot.cli:main",
        )

        readme = readme_path.read_text(encoding="utf-8")
        for needle in (
            "GH_TOKEN",
            "DEEPSEEK_API_KEY",
            "agy",
            "poll-once",
            "--interval",
            "review-pr",
            "sync-upstream",
            "Task Scheduler",
            "systemd",
            "target_repo",
            "bitcoin-audit-worker",
            "Test & Harness Auditor",
            "check-runs",
            "Bruno Garcia (`brunoerg`)",
            "bcore-mutation-plan",
            "bcore-mutation-rag",
            "THIRD_PARTY_NOTICES.md",
            "LICENSE",
            "tree-sitter-cpp",
            "FAISS",
            "Sentence-Transformers",
            "BAAI/bge-base-en-v1.5",
            "@start9labs/start-sdk",
        ):
            self.assertIn(needle, readme)
        self.assertNotIn("ntfy", readme.lower())
        self.assertNotIn(".onion", readme.lower())

    def test_windows_deploy_scripts_and_xml_templates(self) -> None:
        win_dir = _PROJECT_ROOT / "deploy" / "windows"
        install_ps1 = win_dir / "install-tasks.ps1"
        uninstall_ps1 = win_dir / "uninstall-tasks.ps1"
        poll_xml = win_dir / "bitcoin-review-bot-poll.xml"

        for path in (install_ps1, uninstall_ps1, poll_xml):
            self.assertTrue(path.is_file(), f"Missing {path}")

        inst_text = install_ps1.read_text(encoding="utf-8")
        self.assertIn("Register-ScheduledTask", inst_text)
        self.assertIn("bitcoin_review_bot", inst_text)
        self.assertIn("--config", inst_text)
        self.assertIn("poll-once", inst_text)
        self.assertIn("sync-upstream", inst_text)
        self.assertIn("$ExecutionTimeLimitMinutes = 60", inst_text)

        uninst_text = uninstall_ps1.read_text(encoding="utf-8")
        self.assertIn("Unregister-ScheduledTask", uninst_text)

        poll_root = ET.fromstring(poll_xml.read_text(encoding="utf-8"))
        self.assertTrue(poll_root.tag.endswith("Task"))
        self.assertIn("poll-once", poll_xml.read_text(encoding="utf-8"))

    def test_systemd_units_and_env_example(self) -> None:
        sys_dir = _PROJECT_ROOT / "deploy" / "systemd"
        poll_svc = sys_dir / "bitcoin-review-bot-poll.service"
        poll_timer = sys_dir / "bitcoin-review-bot-poll.timer"
        env_example = sys_dir / "env.example"

        for path in (poll_svc, poll_timer, env_example):
            self.assertTrue(path.is_file(), f"Missing {path}")

        txt = poll_svc.read_text(encoding="utf-8")
        self.assertIn("[Unit]", txt)
        self.assertIn("[Service]", txt)
        self.assertIn("[Install]", txt)
        self.assertIn("ExecStart=", txt)
        self.assertIn("--config", txt)
        self.assertIn("poll-once", txt)
        self.assertIn("EnvironmentFile=", txt)
        self.assertIn("NoNewPrivileges=yes", txt)
        self.assertIn("PrivateTmp=yes", txt)

        timer_txt = poll_timer.read_text(encoding="utf-8")
        self.assertIn("[Unit]", timer_txt)
        self.assertIn("[Timer]", timer_txt)
        self.assertIn("[Install]", timer_txt)
        self.assertIn("Unit=bitcoin-review-bot-poll.service", timer_txt)

        env_txt = env_example.read_text(encoding="utf-8")
        for key in ("GH_TOKEN", "DEEPSEEK_API_KEY"):
            self.assertIn(key, env_txt)
        for prefix in ("ghp_", "github_pat_", "sk-", "tk_"):
            self.assertNotIn(prefix, env_txt)


if __name__ == "__main__":
    unittest.main()
