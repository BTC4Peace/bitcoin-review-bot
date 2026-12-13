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
            "workerDynamicEnabled",
            "workerDynamicTimeoutS",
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
            "dynamic_enabled",
            "dynamic_timeout_s",
            "dynamic_poll_interval_s",
            "max_dynamic_bytes",
            "max_mutation_bytes",
            "max_coverage_bytes",
            "dynamic_suites",
        ):
            self.assertIn(toml_key, builder_ts)

        # Verify Phase 3 bot defaults & all 15 dynamic suites in StartOS configBuilder / store / configureBot
        self.assertIn("z.number().catch(3600)", store_ts)
        self.assertIn("default: 3600", cfg_bot)
        self.assertIn("max_dynamic_bytes = 20000", builder_ts)
        self.assertIn("max_mutation_bytes = 12000", builder_ts)
        self.assertIn("max_coverage_bytes = 8000", builder_ts)
        self.assertIn("|| 3600", builder_ts)
        expected_15_suites = (
            "ctest_all",
            "unit_stress",
            "functional_all",
            "flake_stress",
            "fuzz_smoke",
            "draft_compile_check",
            "mutation_test",
            "tsan_verify",
            "clang_tidy",
            "nowallet_compile",
            "gcc_compile",
            "valgrind_fuzz",
            "fuzz_coverage",
            "bench_sanity",
            "lint_check",
        )
        for suite in expected_15_suites:
            self.assertIn(f'"{suite}"', builder_ts)

        config_example_txt = (_PROJECT_ROOT / "config.example.toml").read_text(encoding="utf-8")
        self.assertIn("dynamic_timeout_s = 3600.0", config_example_txt)
        self.assertIn("max_dynamic_bytes = 20000", config_example_txt)
        self.assertIn("max_mutation_bytes = 12000", config_example_txt)
        self.assertIn("max_coverage_bytes = 8000", config_example_txt)
        for suite in expected_15_suites:
            self.assertIn(f'"{suite}"', config_example_txt)

        # Verify every single-quoted i18n('...') call across deploy/startos/startos/**/*.ts exists in default.ts
        import re

        for ts_path in startos_dir.rglob("*.ts"):
            ts_text = ts_path.read_text(encoding="utf-8")
            for match in re.finditer(r"i18n\(\s*'((?:[^'\\]|\\.)+)'", ts_text):
                key = match.group(1).replace("\\'", "'")
                self.assertIn(
                    key,
                    default_ts,
                    f"Missing i18n key in default.ts from {ts_path.name}: {key!r}",
                )

        # Verify StartOS version bump, Re-Review action registration & backward-compatible worker dependency range
        current_ts = (startos_dir / "versions" / "current.ts").read_text(encoding="utf-8")
        self.assertIn("0.4.0:5", current_ts)
        actions_index_ts = (startos_dir / "actions" / "index.ts").read_text(encoding="utf-8")
        self.assertIn("reReviewPr", actions_index_ts)
        deps_ts = (startos_dir / "dependencies.ts").read_text(encoding="utf-8")
        self.assertIn(">=0.1.0:0", deps_ts)

    def test_startos_worker_i18n_parity_and_phase2_dynamic_keys(self) -> None:
        import re

        worker_dir = _PROJECT_ROOT / "deploy" / "startos-worker" / "startos"
        store_ts = (worker_dir / "fileModels" / "store.json.ts").read_text(encoding="utf-8")
        cfg_worker_ts = (worker_dir / "actions" / "configureWorker.ts").read_text(encoding="utf-8")
        clear_cache_ts = (worker_dir / "actions" / "clearBuildCache.ts").read_text(encoding="utf-8")
        fuzz_action_ts = (worker_dir / "actions" / "fuzzStatusAndCrashes.ts").read_text(encoding="utf-8")
        actions_index_ts = (worker_dir / "actions" / "index.ts").read_text(encoding="utf-8")
        main_ts = (worker_dir / "main.ts").read_text(encoding="utf-8")
        default_ts = (worker_dir / "i18n" / "dictionaries" / "default.ts").read_text(encoding="utf-8")
        current_ts = (worker_dir / "versions" / "current.ts").read_text(encoding="utf-8")

        for key in (
            "dynamicEnabled",
            "buildJobs",
            "ccacheMaxGb",
            "functionalJobs",
            "flakeRuns",
            "unitRuns",
            "fuzzEnabled",
            "fuzzSeconds",
            "fuzzDeepSeconds",
            "dynamicTimeoutS",
            "mutationEnabled",
            "tsanEnabled",
            "clangTidyEnabled",
            "compileMatrixEnabled",
            "valgrindFuzzEnabled",
            "fuzzCoverageEnabled",
            "idleFuzzEnabled",
        ):
            self.assertIn(key, store_ts)
            self.assertIn(key, cfg_worker_ts)
            self.assertIn(key, main_ts)

        # Verify Phase 3 worker defaults in store.json.ts and configureWorker.ts
        self.assertIn("ccacheMaxGb: z.number().catch(80)", store_ts)
        self.assertIn("fuzzSeconds: z.number().catch(60)", store_ts)
        self.assertIn("fuzzDeepSeconds: z.number().catch(180)", store_ts)
        self.assertIn("dynamicTimeoutS: z.number().catch(3600)", store_ts)
        self.assertIn("default: 80", cfg_worker_ts)
        self.assertIn("default: 60", cfg_worker_ts)
        self.assertIn("default: 180", cfg_worker_ts)
        self.assertIn("default: 3600", cfg_worker_ts)

        for env_var in (
            "WORKER_DYNAMIC_ENABLED",
            "WORKER_BUILD_JOBS",
            "WORKER_CCACHE_MAX_GB",
            "WORKER_CTEST_JOBS",
            "WORKER_FUNCTIONAL_JOBS",
            "WORKER_FLAKE_RUNS",
            "WORKER_UNIT_RUNS",
            "WORKER_FUZZ_ENABLED",
            "WORKER_FUZZ_SECONDS",
            "WORKER_FUZZ_DEEP_SECONDS",
            "WORKER_DYNAMIC_TIMEOUT_S",
            "WORKER_MUTATION_ENABLED",
            "WORKER_TSAN_ENABLED",
            "WORKER_CLANG_TIDY_ENABLED",
            "WORKER_COMPILE_MATRIX_ENABLED",
            "WORKER_VALGRIND_FUZZ_ENABLED",
            "WORKER_FUZZ_COVERAGE_ENABLED",
            "WORKER_IDLE_FUZZ_ENABLED",
            "WORKER_TSAN_BUILD_DIR",
            "WORKER_TSAN_LIBCXX_DIR",
            "WORKER_NOWALLET_BUILD_DIR",
            "WORKER_GCC_BUILD_DIR",
            "WORKER_FUZZ_NOSAN_BUILD_DIR",
            "WORKER_VALGRIND_BUILD_DIR",
            "WORKER_COV_BUILD_DIR",
            "WORKER_FUZZ_DISCOVERED_DIR",
            "WORKER_FUZZ_CRASHES_DIR",
            "WORKER_MUTATION_DIR",
            "WORKER_TSAN_CTEST_JOBS",
            "WORKER_TSAN_FUNCTIONAL_JOBS",
            "WORKER_FUZZ_RSS_LIMIT_MB",
            "WORKER_MAX_RAM_GB",
            "WORKER_MIN_HOST_FREE_RAM_GB",
            "WORKER_STARTUP_WARMUP_DELAY_S",
        ):
            self.assertIn(env_var, main_ts)

        for clear_key in (
            "clear_tsan_build",
            "clear_nowallet_build",
            "clear_gcc_build",
            "clear_fuzz_nosan_build",
            "clear_valgrind_build",
            "clear_cov_build",
            "clear_fuzz_discovered",
            "clear_mutation",
        ):
            self.assertIn(clear_key, clear_cache_ts)

        self.assertIn("/v1/dynamic/fuzz/idle", fuzz_action_ts)
        self.assertIn("/v1/dynamic/fuzz/crashes", fuzz_action_ts)
        self.assertIn("fuzzStatusAndCrashes", actions_index_ts)
        dry_run_action_ts = (worker_dir / "actions" / "runDynamicDryRun.ts").read_text(encoding="utf-8")
        self.assertIn("/v1/dynamic/dry-run", dry_run_action_ts)
        self.assertIn("runDynamicDryRun", actions_index_ts)

        self.assertIn("0.3.0:5", current_ts)

        dict_match = re.search(
            r"const\s+dict\s*=\s*\{(?P<body>.*?)\}\s*as\s+const",
            default_ts,
            re.DOTALL,
        )
        self.assertIsNotNone(dict_match, "Could not locate `const dict = { ... } as const` in default.ts")
        assert dict_match is not None

        dict_entries: dict[str, int] = {}
        ids_seen: list[int] = []
        for entry_match in re.finditer(
            r"'((?:[^'\\]|\\.)+)'\s*:\s*(\d+)\s*,?",
            dict_match.group("body"),
        ):
            label = entry_match.group(1).replace("\\'", "'")
            idx = int(entry_match.group(2))
            self.assertNotIn(label, dict_entries, f"Duplicate i18n key in worker default.ts: {label!r}")
            dict_entries[label] = idx
            ids_seen.append(idx)

        self.assertGreater(len(dict_entries), 0)
        self.assertEqual(
            len(set(ids_seen)),
            len(ids_seen),
            "Duplicate integer IDs found in worker default.ts",
        )
        self.assertEqual(
            sorted(ids_seen),
            list(range(len(ids_seen))),
            "Worker default.ts i18n IDs must be sequential 0..N-1",
        )

        for ts_path in worker_dir.rglob("*.ts"):
            ts_text = ts_path.read_text(encoding="utf-8")
            for match in re.finditer(r"i18n\(\s*'((?:[^'\\]|\\.)+)'", ts_text):
                key = match.group(1).replace("\\'", "'")
                self.assertIn(
                    key,
                    dict_entries,
                    f"Missing i18n key in worker default.ts from {ts_path.name}: {key!r}",
                )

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
