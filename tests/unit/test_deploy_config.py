"""Unit tests for config.example.toml, pyproject.toml, README.md, and deploy templates."""

from __future__ import annotations

import tomllib
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from bitcoin_review_bot.config import _DEFAULT_DYNAMIC_SUITES, load_config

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
        self.assertEqual(cfg.pipeline.audit_a, "agy_cli_xhigh")
        self.assertEqual(cfg.pipeline.audit_b, "agy_cli_xhigh")
        self.assertEqual(cfg.pipeline.judge, "agy_cli_xhigh")
        self.assertEqual(cfg.pipeline.checklist_auditor, "agy_cli_xhigh")
        self.assertEqual(cfg.pipeline.checklist_max_rounds, 12)
        self.assertEqual(cfg.pipeline.checklist_soft_timeout_s, 480.0)
        self.assertEqual(cfg.pipeline.checklist_hard_timeout_s, 660.0)
        self.assertIsNone(cfg.pipeline.checklists_dir)
        self.assertEqual(cfg.pipeline.test_auditor, "agy_cli_xhigh")
        self.assertEqual(cfg.pipeline.test_max_rounds, 8)
        self.assertEqual(cfg.pipeline.test_soft_timeout_s, 540.0)
        self.assertEqual(cfg.pipeline.test_hard_timeout_s, 720.0)
        self.assertEqual(cfg.pipeline.challenger, "agy_cli_xhigh")
        self.assertEqual(cfg.pipeline.challenger_max_rounds, 10)
        self.assertEqual(cfg.pipeline.challenger_soft_timeout_s, 480.0)
        self.assertEqual(cfg.pipeline.challenger_hard_timeout_s, 660.0)
        self.assertEqual(cfg.pipeline.challenger_reconcile_max_rounds, 6)
        self.assertEqual(cfg.pipeline.audit_soft_timeout_s, 600.0)
        self.assertEqual(cfg.pipeline.audit_hard_timeout_s, 780.0)
        self.assertEqual(cfg.pipeline.judge_soft_timeout_s, 480.0)
        self.assertEqual(cfg.pipeline.judge_hard_timeout_s, 660.0)
        self.assertFalse(cfg.pipeline.fallback_on_failure)
        self.assertEqual(cfg.pipeline.conflict_resolver, "agy_cli")
        self.assertEqual(cfg.pipeline.post_review_auditor, "agy_cli")
        self.assertEqual(cfg.pipeline.post_review_max_rounds, 6)
        self.assertEqual(cfg.pipeline.post_review_soft_timeout_s, 150.0)
        self.assertEqual(cfg.pipeline.post_review_hard_timeout_s, 210.0)
        self.assertEqual(cfg.pipeline.post_review_retain_reports, 100)
        self.assertEqual(cfg.pipeline.repro_verifier, "agy_cli")
        self.assertEqual(cfg.pipeline.repro_max_findings, 4)
        self.assertEqual(cfg.pipeline.repro_max_retries, 2)
        self.assertEqual(cfg.pipeline.repro_max_rounds, 6)
        self.assertEqual(cfg.pipeline.repro_soft_timeout_s, 450.0)
        self.assertEqual(cfg.pipeline.repro_hard_timeout_s, 630.0)
        self.assertEqual(cfg.pipeline.repro_total_budget_s, 2400.0)
        self.assertEqual(cfg.pipeline.repro_single_run_timeout_s, 180.0)
        self.assertEqual(cfg.pipeline.repro_reconcile_max_rounds, 4)
        self.assertIn("agy_cli_xhigh", cfg.backends)
        self.assertEqual(cfg.backends["agy_cli_xhigh"].model, "gemini-4-neon-xhigh")
        self.assertIsNone(cfg.audit_worker)
        self.assertEqual(cfg.pipeline.max_comment_chars, 65_000)

        docker_cfg_path = _PROJECT_ROOT / "deploy" / "docker" / "config.example.toml"
        self.assertTrue(docker_cfg_path.is_file(), f"Missing {docker_cfg_path}")
        docker_cfg = load_config(docker_cfg_path)
        self.assertEqual(docker_cfg.pipeline.audit_a, "agy_cli_xhigh")
        self.assertEqual(docker_cfg.pipeline.audit_b, "agy_cli_xhigh")
        self.assertEqual(docker_cfg.pipeline.judge, "agy_cli_xhigh")
        self.assertEqual(docker_cfg.pipeline.checklist_auditor, "agy_cli_xhigh")
        self.assertEqual(docker_cfg.pipeline.test_auditor, "agy_cli_xhigh")
        self.assertEqual(docker_cfg.pipeline.challenger, "agy_cli_xhigh")
        self.assertIsNone(docker_cfg.pipeline.checklists_dir)
        self.assertEqual(docker_cfg.pipeline.audit_soft_timeout_s, 600.0)
        self.assertEqual(docker_cfg.pipeline.audit_hard_timeout_s, 780.0)
        self.assertEqual(docker_cfg.pipeline.judge_soft_timeout_s, 480.0)
        self.assertEqual(docker_cfg.pipeline.judge_hard_timeout_s, 660.0)
        self.assertEqual(docker_cfg.pipeline.test_soft_timeout_s, 540.0)
        self.assertEqual(docker_cfg.pipeline.test_hard_timeout_s, 720.0)
        self.assertFalse(docker_cfg.pipeline.fallback_on_failure)
        self.assertEqual(docker_cfg.pipeline.post_review_auditor, "agy_cli")
        self.assertEqual(docker_cfg.pipeline.post_review_max_rounds, 6)
        self.assertEqual(docker_cfg.pipeline.post_review_soft_timeout_s, 150.0)
        self.assertEqual(docker_cfg.pipeline.post_review_hard_timeout_s, 210.0)
        self.assertEqual(docker_cfg.pipeline.post_review_retain_reports, 100)
        self.assertEqual(docker_cfg.pipeline.repro_verifier, "agy_cli")
        self.assertEqual(docker_cfg.pipeline.repro_max_findings, 4)
        self.assertEqual(docker_cfg.pipeline.repro_max_retries, 2)
        self.assertEqual(docker_cfg.pipeline.repro_soft_timeout_s, 450.0)
        self.assertEqual(docker_cfg.pipeline.repro_hard_timeout_s, 630.0)
        self.assertEqual(docker_cfg.pipeline.repro_total_budget_s, 2400.0)
        self.assertEqual(docker_cfg.pipeline.repro_single_run_timeout_s, 180.0)
        self.assertIn("agy_cli_xhigh", docker_cfg.backends)
        self.assertEqual(docker_cfg.backends["agy_cli_xhigh"].model, "gemini-4-neon-xhigh")
        self.assertIsNotNone(docker_cfg.webhook)
        assert docker_cfg.webhook is not None
        self.assertEqual(docker_cfg.webhook.post_review_url_env, "POST_REVIEW_WEBHOOK_URL")
        assert docker_cfg.audit_worker is not None
        self.assertEqual(docker_cfg.audit_worker.dynamic_suites, _DEFAULT_DYNAMIC_SUITES)
        docker_raw = tomllib.loads(docker_cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(docker_raw["audit_worker"]["dynamic_suites"], list(_DEFAULT_DYNAMIC_SUITES))
        for disabled_suite in ("bench_sanity", "tsan_verify", "nowallet_compile", "gcc_compile"):
            self.assertNotIn(disabled_suite, docker_raw["audit_worker"]["dynamic_suites"])

        # Verify docker-compose.yml & .env.example CI-complementing worker defaults
        docker_compose_txt = (_PROJECT_ROOT / "deploy" / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        docker_env_example_txt = (_PROJECT_ROOT / "deploy" / "docker" / ".env.example").read_text(encoding="utf-8")
        for compose_needle in (
            'DEEPSEEK_API_KEY: "${DEEPSEEK_API_KEY:-}"',
            "- ./checklists:/data/checklists:ro",
            'WORKER_BUILD_JOBS: "${WORKER_BUILD_JOBS:-6}"',
            'WORKER_CCACHE_MAX_GB: "${WORKER_CCACHE_MAX_GB:-50}"',
            '/v1/health?minimal=1',
            'WORKER_FUZZ_SECONDS: "${WORKER_FUZZ_SECONDS:-180}"',
            'WORKER_FUZZ_DEEP_SECONDS: "${WORKER_FUZZ_DEEP_SECONDS:-300}"',
            'WORKER_FUNCTIONAL_SCOPE: "${WORKER_FUNCTIONAL_SCOPE:-candidate}"',
            'WORKER_VALGRIND_NEW_SEEDS_ONLY: "${WORKER_VALGRIND_NEW_SEEDS_ONLY:-true}"',
            'WORKER_TSAN_ENABLED: "${WORKER_TSAN_ENABLED:-false}"',
            'WORKER_ALT_MACRO_PROBES_ENABLED: "${WORKER_ALT_MACRO_PROBES_ENABLED:-true}"',
            'WORKER_COMPILE_MATRIX_ENABLED: "${WORKER_COMPILE_MATRIX_ENABLED:-false}"',
            'WORKER_REPRO_VERIFY_ENABLED: "${WORKER_REPRO_VERIFY_ENABLED:-true}"',
            'WORKER_TIMEOUT_SCALE: "${WORKER_TIMEOUT_SCALE:-1.0}"',
        ):
            self.assertIn(compose_needle, docker_compose_txt)
        self.assertTrue((_PROJECT_ROOT / "deploy" / "docker" / "checklists" / "README.example.md").is_file())
        gitignore_txt = (_PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("deploy/docker/checklists/*.md", gitignore_txt)
        self.assertIn("!deploy/docker/checklists/README.example.md", gitignore_txt)
        for env_needle in (
            "WORKER_BUILD_JOBS=6",
            "WORKER_CCACHE_MAX_GB=50",
            "WORKER_FUZZ_SECONDS=180",
            "WORKER_FUZZ_DEEP_SECONDS=300",
            "WORKER_FUNCTIONAL_SCOPE=candidate",
            "WORKER_VALGRIND_NEW_SEEDS_ONLY=true",
            "WORKER_TSAN_ENABLED=false",
            "WORKER_ALT_MACRO_PROBES_ENABLED=true",
            "WORKER_COMPILE_MATRIX_ENABLED=false",
            "WORKER_REPRO_VERIFY_ENABLED=true",
            "WORKER_TIMEOUT_SCALE=1.0",
        ):
            self.assertIn(env_needle, docker_env_example_txt)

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
            "agyXhighModel",
            "checklistAuditor",
            "checklistMaxRounds",
            "checklistSoftTimeoutS",
            "checklistHardTimeoutS",
            "checklistsDir",
            "challenger",
            "challengerMaxRounds",
            "challengerSoftTimeoutS",
            "challengerHardTimeoutS",
            "challengerReconcileMaxRounds",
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
            "checklist_auditor",
            "checklist_max_rounds",
            "checklist_soft_timeout_s",
            "checklist_hard_timeout_s",
            "checklists_dir",
            "challenger",
            "challenger_max_rounds",
            "challenger_soft_timeout_s",
            "challenger_hard_timeout_s",
            "challenger_reconcile_max_rounds",
            "[backends.agy_cli_xhigh]",
            "dynamic_enabled",
            "dynamic_timeout_s",
            "dynamic_poll_interval_s",
            "max_dynamic_bytes",
            "max_mutation_bytes",
            "max_coverage_bytes",
            "dynamic_suites",
        ):
            self.assertIn(toml_key, builder_ts)

        creds_ts = (startos_dir / "actions" / "configureCredentials.ts").read_text(encoding="utf-8")
        self.assertIn("usesDeepseekBackend", builder_ts)
        self.assertIn("usesDeepseekBackend", creds_ts)

        # Verify Phase 3 + Max-Rigor bot defaults & 11-suite CI-complementing default in StartOS configBuilder / store / configureBot
        self.assertIn("z.number().catch(3600)", store_ts)
        self.assertIn("auditSoftTimeoutS: z.number().catch(600)", store_ts)
        self.assertIn("auditHardTimeoutS: z.number().catch(780)", store_ts)
        self.assertIn("judgeSoftTimeoutS: z.number().catch(480)", store_ts)
        self.assertIn("judgeHardTimeoutS: z.number().catch(660)", store_ts)
        self.assertIn("reproMaxFindings: z.number().catch(4)", store_ts)
        self.assertIn("reproSoftTimeoutS: z.number().catch(450)", store_ts)
        self.assertIn("reproHardTimeoutS: z.number().catch(630)", store_ts)
        self.assertIn("reproTotalBudgetS: z.number().catch(2400)", store_ts)
        self.assertIn("activeBreakerEnabled: z.boolean().catch(true)", store_ts)
        self.assertIn("activeBreakerMaxProbes: z.number().catch(2)", store_ts)
        self.assertIn("activeBreakerHighRiskMaxProbes: z.number().catch(3)", store_ts)
        self.assertIn("activeBreakerTotalBudgetS: z.number().catch(1800)", store_ts)
        for ab_toml_key in (
            "active_breaker_enabled",
            "active_breaker =",
            "active_breaker_max_probes",
            "active_breaker_high_risk_max_probes",
            "active_breaker_max_retries",
            "active_breaker_max_rounds",
            "active_breaker_soft_timeout_s",
            "active_breaker_hard_timeout_s",
            "active_breaker_total_budget_s",
        ):
            self.assertIn(ab_toml_key, builder_ts)
        self.assertIn("store.activeBreakerEnabled ? store.activeBreaker : 'disabled'", builder_ts)
        self.assertIn("default: 3600", cfg_bot)
        self.assertIn("default: 600", cfg_bot)
        self.assertIn("default: 780", cfg_bot)
        self.assertIn("default: 480", cfg_bot)
        self.assertIn("default: 660", cfg_bot)
        self.assertIn("default: 450", cfg_bot)
        self.assertIn("default: 630", cfg_bot)
        self.assertIn("default: 2400", cfg_bot)
        self.assertIn("'test_soft_timeout_s = 540.0'", builder_ts)
        self.assertIn("'test_hard_timeout_s = 720.0'", builder_ts)
        self.assertIn("|| 450", builder_ts)
        self.assertIn("|| 630", builder_ts)
        self.assertIn("|| 2400", builder_ts)
        self.assertIn("max_static_bytes = 28000", builder_ts)
        self.assertIn("max_dynamic_bytes = 20000", builder_ts)
        self.assertIn("max_mutation_bytes = 12000", builder_ts)
        self.assertIn("max_coverage_bytes = 8000", builder_ts)
        self.assertIn("|| 3600", builder_ts)
        import re

        disabled_suites = ("bench_sanity", "tsan_verify", "nowallet_compile", "gcc_compile")
        builder_suites_m = re.search(r"dynamic_suites\s*=\s*(\[[^\]]+\])", builder_ts)
        self.assertIsNotNone(builder_suites_m, "Missing dynamic_suites assignment in configBuilder.ts")
        assert builder_suites_m is not None
        builder_suites = tomllib.loads(f"dynamic_suites = {builder_suites_m.group(1)}")["dynamic_suites"]
        self.assertEqual(builder_suites, list(_DEFAULT_DYNAMIC_SUITES))
        for suite in disabled_suites:
            self.assertNotIn(suite, builder_suites)

        config_example_txt = (_PROJECT_ROOT / "config.example.toml").read_text(encoding="utf-8")
        self.assertIn("max_static_bytes = 28000", config_example_txt)
        self.assertIn("dynamic_timeout_s = 3600.0", config_example_txt)
        self.assertIn("max_dynamic_bytes = 20000", config_example_txt)
        self.assertIn("max_mutation_bytes = 12000", config_example_txt)
        self.assertIn("max_coverage_bytes = 8000", config_example_txt)
        cfg_ex_suites_m = re.search(r"^#\s*dynamic_suites\s*=\s*(\[[^\]]+\])", config_example_txt, re.MULTILINE)
        self.assertIsNotNone(cfg_ex_suites_m, "Missing commented dynamic_suites assignment in config.example.toml")
        assert cfg_ex_suites_m is not None
        cfg_ex_suites = tomllib.loads(f"dynamic_suites = {cfg_ex_suites_m.group(1)}")["dynamic_suites"]
        self.assertEqual(cfg_ex_suites, list(_DEFAULT_DYNAMIC_SUITES))
        for suite in disabled_suites:
            self.assertNotIn(suite, cfg_ex_suites)

        # Verify sequential 0..N-1 integer IDs and every single-quoted i18n('...') call exists in default.ts
        bot_dict_match = re.search(
            r"const\s+dict\s*=\s*\{(?P<body>.*?)\}\s*as\s+const",
            default_ts,
            re.DOTALL,
        )
        self.assertIsNotNone(bot_dict_match)
        assert bot_dict_match is not None
        bot_ids = [
            int(m.group(1))
            for m in re.finditer(
                r"(?:'(?:[^'\\]|\\.)+'|[A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\d+)\s*,?",
                bot_dict_match.group("body"),
            )
        ]
        self.assertEqual(sorted(bot_ids), list(range(len(bot_ids))), "Bot default.ts i18n IDs must be sequential 0..N-1")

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
        self.assertIn("0.4.0:8", current_ts)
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
            "functionalScope",
            "flakeRuns",
            "unitRuns",
            "fuzzEnabled",
            "fuzzSeconds",
            "fuzzDeepSeconds",
            "dynamicTimeoutS",
            "mutationEnabled",
            "tsanEnabled",
            "clangTidyEnabled",
            "altMacroProbesEnabled",
            "compileMatrixEnabled",
            "valgrindFuzzEnabled",
            "valgrindNewSeedsOnly",
            "fuzzCoverageEnabled",
            "idleFuzzEnabled",
        ):
            self.assertIn(key, store_ts)
            self.assertIn(key, cfg_worker_ts)
            self.assertIn(key, main_ts)

        # Verify CI-complementing worker defaults in store.json.ts and configureWorker.ts
        self.assertIn("ccacheMaxGb: z.number().catch(80)", store_ts)
        self.assertIn("fuzzSeconds: z.number().catch(180)", store_ts)
        self.assertIn("fuzzDeepSeconds: z.number().catch(300)", store_ts)
        self.assertIn("functionalScope: z.enum(['candidate', 'full']).catch('candidate')", store_ts)
        self.assertIn("valgrindNewSeedsOnly: z.boolean().catch(true)", store_ts)
        self.assertIn("tsanEnabled: z.boolean().catch(false)", store_ts)
        self.assertIn("compileMatrixEnabled: z.boolean().catch(false)", store_ts)
        self.assertIn("dynamicTimeoutS: z.number().catch(3600)", store_ts)
        self.assertIn("default: 80", cfg_worker_ts)
        self.assertIn("default: 180", cfg_worker_ts)
        self.assertIn("default: 300", cfg_worker_ts)
        self.assertIn("default: 'candidate'", cfg_worker_ts)
        self.assertIn("default: 3600", cfg_worker_ts)
        self.assertIsNotNone(re.search(r"tsanEnabled:\s*Value\.toggle\(\{[^}]*default:\s*false", cfg_worker_ts, re.DOTALL))
        self.assertIsNotNone(re.search(r"compileMatrixEnabled:\s*Value\.toggle\(\{[^}]*default:\s*false", cfg_worker_ts, re.DOTALL))
        self.assertIsNotNone(re.search(r"valgrindNewSeedsOnly:\s*Value\.toggle\(\{[^}]*default:\s*true", cfg_worker_ts, re.DOTALL))

        self.assertIn("/v1/health?minimal=1", main_ts)
        for env_var in (
            "WORKER_DYNAMIC_ENABLED",
            "WORKER_BUILD_JOBS",
            "WORKER_CCACHE_MAX_GB",
            "WORKER_CTEST_JOBS",
            "WORKER_FUNCTIONAL_JOBS",
            "WORKER_FUNCTIONAL_SCOPE",
            "WORKER_FLAKE_RUNS",
            "WORKER_UNIT_RUNS",
            "WORKER_FUZZ_ENABLED",
            "WORKER_FUZZ_SECONDS",
            "WORKER_FUZZ_DEEP_SECONDS",
            "WORKER_DYNAMIC_TIMEOUT_S",
            "WORKER_MUTATION_ENABLED",
            "WORKER_TSAN_ENABLED",
            "WORKER_CLANG_TIDY_ENABLED",
            "WORKER_ALT_MACRO_PROBES_ENABLED",
            "WORKER_COMPILE_MATRIX_ENABLED",
            "WORKER_VALGRIND_FUZZ_ENABLED",
            "WORKER_VALGRIND_NEW_SEEDS_ONLY",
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

        self.assertIn("0.3.0:16", current_ts)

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
            "Post-Review Auditor",
            "POST_REVIEW_WEBHOOK_URL",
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

        import re

        readme_low = readme.lower()
        for buzzword in (
            "secret-less",
            "zero-secret",
            "zero-dependency",
            "stdlib-only",
            "pure-stdlib",
        ):
            self.assertNotIn(buzzword, readme_low, f"Prohibited buzzword {buzzword!r} found in README.md")
        self.assertIsNone(
            re.search(r"\b0\.\d+\.\d+(?::\d+)?\b", readme),
            "Package version number found in README.md",
        )
        self.assertIsNone(
            re.search(r"\b(?:Clang|GCC|LLVM)\s+\d+\b", readme),
            "Compiler version number found in README.md",
        )
        self.assertIsNone(
            re.search(r"\bStartOS\s+0\.4\.\d+\b", readme),
            "Patch StartOS version number found in README.md",
        )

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

    def test_fuzzer_pyproject_and_docker_templates(self) -> None:
        pyproject_path = _PROJECT_ROOT / "fuzzer" / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file(), f"Missing {pyproject_path}")
        py_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        self.assertEqual(py_data["project"]["name"], "bitcoin-fuzz-lab")
        self.assertEqual(py_data["project"]["dependencies"], [])
        self.assertIn(">=3.12", py_data["project"]["requires-python"])
        self.assertEqual(
            py_data["project"]["scripts"]["bitcoin-fuzz-lab"],
            "bitcoin_fuzz_lab.cli:main",
        )

        docker_dir = _PROJECT_ROOT / "deploy" / "docker-fuzzer"
        for fname in ("Dockerfile", "docker-compose.yml", ".env.example", "config.example.toml", "README.md"):
            self.assertTrue((docker_dir / fname).is_file(), f"Missing {docker_dir / fname}")

        cfg_example_txt = (docker_dir / "config.example.toml").read_text(encoding="utf-8")
        cfg_parsed = tomllib.loads(cfg_example_txt)
        self.assertFalse(cfg_parsed["llm"]["llm_enabled"])
        self.assertEqual(cfg_parsed["target"]["upstream_repo_url"], "https://github.com/bitcoin/bitcoin.git")
        self.assertEqual(cfg_parsed["server"]["http_port"], 8790)

        compose_txt = (docker_dir / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("bitcoin-fuzz-lab", compose_txt)
        self.assertIn("8790}:8790", compose_txt)
        self.assertIn("fuzz_crashes:/data/crashes", compose_txt)

        env_txt = (docker_dir / ".env.example").read_text(encoding="utf-8")
        for key in ("FUZZ_LAB_API_KEY", "FUZZ_LAB_AUDIT_WORKER_URL", "DEEPSEEK_API_KEY"):
            self.assertIn(key, env_txt)
        for prefix in ("gh" + "p_", "github_" + "pat_", "sk" + "-", "tk" + "_"):
            self.assertNotIn(prefix, env_txt)
            self.assertNotIn(prefix, cfg_example_txt)

        # Verify entrypoint avoids slow recursive `chown -R fuzzer:fuzzer /data` and
        # Dockerfiles grant fuzzer ownership on offline CARGO_HOME `/opt/ephyra/.cargo`.
        import re

        entrypoint_sh = (_PROJECT_ROOT / "deploy" / "startos-fuzzer" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"chown\s+-R\s+fuzzer:fuzzer\s+/data(?:\s|$)", entrypoint_sh),
            "entrypoint.sh must not recursively chown /data on startup",
        )
        self.assertIn("chown fuzzer:fuzzer /data", entrypoint_sh)
        for sub in ("/data/clone", "/data/crashes", "/data/harnesses", "/data/home"):
            self.assertIn(sub, entrypoint_sh)

        for df_path in (
            _PROJECT_ROOT / "deploy" / "startos-fuzzer" / "Dockerfile",
            _PROJECT_ROOT / "deploy" / "docker-fuzzer" / "Dockerfile",
        ):
            df_txt = df_path.read_text(encoding="utf-8")
            self.assertIn("chown -R fuzzer:fuzzer /opt/ephyra/.cargo", df_txt)

    def test_startos_fuzzer_i18n_backups_dependencies_and_actions(self) -> None:
        import re

        fuzzer_dir = _PROJECT_ROOT / "deploy" / "startos-fuzzer" / "startos"
        default_ts = (fuzzer_dir / "i18n" / "dictionaries" / "default.ts").read_text(encoding="utf-8")
        backups_ts = (fuzzer_dir / "backups.ts").read_text(encoding="utf-8")
        deps_ts = (fuzzer_dir / "dependencies.ts").read_text(encoding="utf-8")
        init_index_ts = (fuzzer_dir / "init" / "index.ts").read_text(encoding="utf-8")
        watch_cfg_ts = (fuzzer_dir / "init" / "watchConfig.ts").read_text(encoding="utf-8")
        main_ts = (fuzzer_dir / "main.ts").read_text(encoding="utf-8")
        current_ts = (fuzzer_dir / "versions" / "current.ts").read_text(encoding="utf-8")
        interfaces_ts = (fuzzer_dir / "interfaces.ts").read_text(encoding="utf-8")
        actions_index_ts = (fuzzer_dir / "actions" / "index.ts").read_text(encoding="utf-8")

        dict_match = re.search(
            r"const\s+dict\s*=\s*\{(?P<body>.*?)\}\s*as\s+const",
            default_ts,
            re.DOTALL,
        )
        self.assertIsNotNone(dict_match, "Could not locate `const dict = { ... } as const` in fuzzer default.ts")
        assert dict_match is not None

        dict_entries: dict[str, int] = {}
        ids_seen: list[int] = []
        for entry_match in re.finditer(
            r"'((?:[^'\\]|\\.)+)'\s*:\s*(\d+)\s*,?",
            dict_match.group("body"),
        ):
            label = entry_match.group(1).replace("\\'", "'")
            idx = int(entry_match.group(2))
            self.assertNotIn(label, dict_entries, f"Duplicate i18n key in fuzzer default.ts: {label!r}")
            dict_entries[label] = idx
            ids_seen.append(idx)

        self.assertGreater(len(dict_entries), 0)
        self.assertEqual(len(set(ids_seen)), len(ids_seen), "Duplicate integer IDs in fuzzer default.ts")
        self.assertEqual(
            sorted(ids_seen),
            list(range(len(ids_seen))),
            "Fuzzer default.ts i18n IDs must be sequential 0..N-1",
        )

        for ts_path in fuzzer_dir.rglob("*.ts"):
            ts_text = ts_path.read_text(encoding="utf-8")
            for match in re.finditer(r"i18n\(\s*'((?:[^'\\]|\\.)+)'", ts_text):
                key = match.group(1).replace("\\'", "'")
                self.assertIn(
                    key,
                    dict_entries,
                    f"Missing i18n key in fuzzer default.ts from {ts_path.name}: {key!r}",
                )

        self.assertIn("ofVolumes('startos', 'crashes', 'harnesses')", backups_ts)
        self.assertNotIn("'main'", backups_ts)

        self.assertIn("Dependency.optional('bitcoin-audit-worker'", deps_ts)
        self.assertIn("kind: 'exists'", deps_ts)

        self.assertIn("sdk.action.createOwnTask(effects, configureFuzzer, 'critical'", watch_cfg_ts)
        self.assertIn("initCredentials", init_index_ts)
        self.assertIn("watchConfig", init_index_ts)

        self.assertIn("!store || !store.targetRepoUrl.trim()", main_ts)
        self.assertIn("FUZZ_LAB_AUTH_MODE: 'proxy'", main_ts)
        self.assertIn("STARTOS_GATEWAY_IP", main_ts)

        self.assertIn("0.1.0:4", current_ts)

        for df_path in (
            _PROJECT_ROOT / "deploy" / "startos-fuzzer" / "Dockerfile",
            _PROJECT_ROOT / "deploy" / "docker-fuzzer" / "Dockerfile",
        ):
            df_txt = df_path.read_text(encoding="utf-8")
            for pkg in ("capnproto", "libcapnp-dev", "libzmq3-dev"):
                self.assertIn(pkg, df_txt, f"Missing {pkg} in {df_path}")

        self.assertIn("bindPort(8790", interfaces_ts)
        self.assertIn("createInterface", interfaces_ts)
        self.assertIn("origin.export", interfaces_ts)

        for action_name in (
            "configureFuzzer",
            "configureLlmAuthor",
            "fuzzStatusAndCrashes",
            "fuzzSpecificRef",
            "runEphyraCampaign",
            "checkCredits",
            "clearCache",
        ):
            self.assertIn(action_name, actions_index_ts)

        # Verify optional dependency includes required StartOS SDK v4 `enabled:` callback
        deps_ts = (_PROJECT_ROOT / "deploy" / "startos-fuzzer" / "startos" / "dependencies.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn("Dependency.optional", deps_ts)
        self.assertIn("enabled:", deps_ts)

        # Verify container compile & toolchain smoke script exists and is wired into CI workflow
        smoke_sh = _PROJECT_ROOT / "fuzzer" / "scripts" / "smoke_check_container.sh"
        self.assertTrue(smoke_sh.is_file())
        smoke_txt = smoke_sh.read_text(encoding="utf-8")
        for tool_check in (
            "clang++-20",
            "afl-clang-lto++",
            "hfuzz-clang++",
            "capnp --version",
            "ephyra --help",
            "bitcoin-fuzz-lab --help",
        ):
            self.assertIn(tool_check, smoke_txt)
        wf_txt = (_PROJECT_ROOT / ".github" / "workflows" / "build-fuzzer-s9pk.yml").read_text(encoding="utf-8")
        self.assertIn("smoke_check_container.sh", wf_txt)
        self.assertIn("npx tsc --noEmit", wf_txt)

    def test_fuzzer_privacy_and_zero_forbidden_identifiers(self) -> None:
        import re

        scan_roots = (
            _PROJECT_ROOT / "fuzzer",
            _PROJECT_ROOT / "deploy" / "startos-fuzzer",
            _PROJECT_ROOT / "deploy" / "docker-fuzzer",
            _PROJECT_ROOT / ".github" / "workflows" / "build-fuzzer-s9pk.yml",
        )
        skip_dirs = {"node_modules", "__pycache__", ".git", ".pytest_cache"}
        files_to_scan: list[Path] = []
        for root in scan_roots:
            if root.is_file():
                files_to_scan.append(root)
            elif root.is_dir():
                for p in root.rglob("*"):
                    if any(part in skip_dirs for part in p.parts):
                        continue
                    if p.is_file() and p.suffix not in (".pyc", ".pyo"):
                        files_to_scan.append(p)

        self.assertGreater(len(files_to_scan), 10)
        token_re = re.compile(
            r"(?:" + "gh" + r"[pousr]_[A-Za-z0-9]{10,}|" + "github_" + r"pat_[A-Za-z0-9_]{10,}|"
            r"sk" + r"-[A-Za-z0-9]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
        )
        push_word = "nt" + "fy"
        onion_suffix = ".oni" + "on"
        forbidden_handles = ("btc" + "4peace", "bitcoin" + "-core-fork")

        for path in files_to_scan:
            text = path.read_text(encoding="utf-8", errors="replace")
            low = text.lower()
            self.assertNotIn(onion_suffix, low, f"Forbidden onion address in {path}")
            self.assertNotIn(push_word, low, f"Forbidden push notification ref in {path}")
            self.assertIsNone(token_re.search(text), f"Token or PEM material found in {path}")
            # Allow BTC4Peace only as repo owner in StartOS manifest/dependencies URLs if configured,
            # while disallowing personal fork URLs in fuzzer Python/Docker code.
            if path.is_relative_to(_PROJECT_ROOT / "fuzzer") or path.is_relative_to(
                _PROJECT_ROOT / "deploy" / "docker-fuzzer"
            ):
                for handle in forbidden_handles:
                    self.assertNotIn(handle, low, f"Forbidden handle {handle!r} in {path}")

    def test_entrypoints_git_clone_probe_uses_safe_directory_and_nonroot_owner(self) -> None:
        for rel, gosu_user in (
            ("deploy/startos-worker/entrypoint.sh", "worker"),
            ("deploy/startos-fuzzer/entrypoint.sh", "fuzzer"),
            ("deploy/startos/entrypoint.sh", None),
        ):
            path = _PROJECT_ROOT / rel
            text = path.read_text(encoding="utf-8")
            self.assertIn("-c safe.directory=/data/clone", text, msg=rel)
            if gosu_user is not None:
                self.assertIn(f"gosu {gosu_user} git -c safe.directory=/data/clone", text, msg=rel)
                chown_idx = text.index(f"chown -R {gosu_user}:{gosu_user}")
                probe_idx = text.index("rev-parse --git-dir")
                self.assertLess(chown_idx, probe_idx, msg=f"{rel} must chown before git rev-parse")

    def test_worker_entrypoint_lf_and_nonroot_tmp_sweep(self) -> None:
        ep_path = _PROJECT_ROOT / "deploy" / "startos-worker" / "entrypoint.sh"
        raw = ep_path.read_bytes()
        self.assertNotIn(b"\r\n", raw, "deploy/startos-worker/entrypoint.sh must use LF line endings")
        text = raw.decode("utf-8")
        # Sweep occurs in BOTH root->gosu worker branch (strictly inside gosu worker bash -c '...') and non-root branch
        sweep_pat = 'find /tmp -mindepth 1 -maxdepth 1 -user "$(id -u)" \\( -name "test_common*" -o -name "bitcoin_sock*" \\) -exec rm -rf {} +'
        self.assertEqual(text.count(sweep_pat), 2)
        gosu_block = text.split("gosu worker bash -euo pipefail -c '", 1)[1].split("' _ ", 1)[0]
        self.assertIn(sweep_pat, gosu_block)
        # Never runs /tmp sweep outside gosu while still root
        root_block = text.split('if [ "$(id -u)" = "0" ]; then', 1)[1].split("exec gosu worker bitcoin-audit-worker", 1)[0]
        root_outside_gosu = root_block.replace(gosu_block, "")
        self.assertNotIn("find /tmp", root_outside_gosu)

    def test_worker_dockerfiles_systemtap_sdt_and_smoke_check_parity(self) -> None:
        docker_df = (_PROJECT_ROOT / "deploy" / "docker" / "Dockerfile.worker").read_text(encoding="utf-8")
        startos_df = (_PROJECT_ROOT / "deploy" / "startos-worker" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("systemtap-sdt-dev", docker_df)
        self.assertIn("systemtap-sdt-dev", startos_df)
        notices = (_PROJECT_ROOT / "deploy" / "startos-worker" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("systemtap-sdt-dev", notices)

        smoke_raw = (_PROJECT_ROOT / "companion" / "scripts" / "smoke_check_container.sh").read_bytes()
        self.assertNotIn(b"\r\n", smoke_raw, "companion/scripts/smoke_check_container.sh must use LF line endings")
        smoke_txt = smoke_raw.decode("utf-8")
        self.assertIn("bitcoin_audit_worker.alt_macro_probe", smoke_txt)
        self.assertIn("STAP_PROBEV", smoke_txt)
        self.assertIn("<sys/sdt.h>", smoke_txt)

        docker_cfg_example = (_PROJECT_ROOT / "deploy" / "docker" / "config.example.toml").read_text(encoding="utf-8")
        self.assertIn("max_static_bytes = 28000", docker_cfg_example)
        self.assertEqual(load_config(_PROJECT_ROOT / "deploy" / "docker" / "config.example.toml").audit_worker.max_static_bytes, 28_000)

    def test_build_identity_docker_startos_scripts_and_smoke_parity(self) -> None:
        compose_txt = (_PROJECT_ROOT / "deploy" / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertEqual(compose_txt.count('GIT_SHA: "${GIT_SHA:-}"'), 2)
        self.assertEqual(compose_txt.count('BUILD_TIME: "${BUILD_TIME:-}"'), 2)

        for rel_df, pkg_name, is_startos in (
            ("deploy/docker/Dockerfile.bot", "bitcoin_review_bot", False),
            ("deploy/docker/Dockerfile.worker", "bitcoin_audit_worker", False),
            ("deploy/startos/Dockerfile", "bitcoin_review_bot", True),
            ("deploy/startos-worker/Dockerfile", "bitcoin_audit_worker", True),
        ):
            df_txt = (_PROJECT_ROOT / rel_df).read_text(encoding="utf-8")
            self.assertIn('ARG GIT_SHA=""', df_txt, msg=rel_df)
            self.assertIn('ARG BUILD_TIME=""', df_txt, msg=rel_df)
            self.assertIn(f"from {pkg_name}.version import write_build_info", df_txt, msg=rel_df)
            self.assertIn("python3 -I -c", df_txt, msg=rel_df)
            self.assertIn('org.opencontainers.image.revision="${GIT_SHA}"', df_txt, msg=rel_df)
            self.assertIn('org.opencontainers.image.created="${BUILD_TIME}"', df_txt, msg=rel_df)
            # Layer-cache placement: ARG GIT_SHA must appear AFTER pip install and BEFORE ENTRYPOINT
            pip_idx = df_txt.rindex("pip install")
            arg_idx = df_txt.index('ARG GIT_SHA=""')
            entry_idx = df_txt.index("ENTRYPOINT")
            self.assertLess(pip_idx, arg_idx, msg=f"{rel_df} must place ARG GIT_SHA after pip install")
            self.assertLess(arg_idx, entry_idx, msg=f"{rel_df} must place ARG GIT_SHA before ENTRYPOINT")
            if pkg_name == "bitcoin_audit_worker":
                # Worker images must switch WORKDIR out of /opt/audit-worker/app so ./bitcoin_audit_worker
                # does not shadow site-packages for python3 - / python3 -m invocations at runtime.
                wd_idx = df_txt.rindex("WORKDIR /opt/audit-worker\n")
                self.assertLess(pip_idx, wd_idx, msg=f"{rel_df} must switch WORKDIR after pip install")
                self.assertLess(wd_idx, entry_idx, msg=f"{rel_df} must switch WORKDIR before ENTRYPOINT")
            if is_startos:
                self.assertIn("COPY app/.git_sha /tmp/.git_sha", df_txt, msg=rel_df)
                self.assertIn("rm -f /tmp/.git_sha", df_txt, msg=rel_df)

        for rel_mk, pkg_lock_excl in (
            ("deploy/startos/Makefile", ":(exclude)deploy/startos/package-lock.json"),
            ("deploy/startos-worker/Makefile", ":(exclude)deploy/startos-worker/package-lock.json"),
        ):
            mk_raw = (_PROJECT_ROOT / rel_mk).read_bytes()
            self.assertNotIn(b"\r\n", mk_raw, f"{rel_mk} must use LF line endings")
            mk_txt = mk_raw.decode("utf-8")
            self.assertIn("app/.git_sha", mk_txt, msg=rel_mk)
            self.assertIn("rev-parse --short=7 HEAD", mk_txt, msg=rel_mk)
            self.assertIn(pkg_lock_excl, mk_txt, msg=rel_mk)

        # Rebuild helper scripts exist; bash helper & smoke scripts use LF line endings
        ps1_txt = (_PROJECT_ROOT / "scripts" / "docker-up.ps1").read_text(encoding="utf-8")
        self.assertIn("GIT_SHA", ps1_txt)
        self.assertIn("BUILD_TIME", ps1_txt)
        self.assertIn("docker-compose.yml", ps1_txt)
        self.assertNotIn("[CmdletBinding()]", ps1_txt)
        self.assertIn("deploy/startos/entrypoint.sh", ps1_txt)
        self.assertNotIn("deploy/startos ", ps1_txt)

        sh_helper_txt = (_PROJECT_ROOT / "scripts" / "docker-up.sh").read_text(encoding="utf-8")
        self.assertIn("deploy/startos/entrypoint.sh", sh_helper_txt)
        self.assertNotIn("deploy/startos ", sh_helper_txt)

        for rel_sh in (
            "scripts/docker-up.sh",
            "scripts/smoke_check_bot_container.sh",
            "companion/scripts/smoke_check_container.sh",
        ):
            sh_raw = (_PROJECT_ROOT / rel_sh).read_bytes()
            self.assertNotIn(b"\r\n", sh_raw, f"{rel_sh} must use LF line endings")

        bot_smoke = (_PROJECT_ROOT / "scripts" / "smoke_check_bot_container.sh").read_text(encoding="utf-8")
        self.assertIn("bitcoin-review-bot --version", bot_smoke)
        self.assertIn("bitcoin_review_bot.version", bot_smoke)

        worker_smoke = (_PROJECT_ROOT / "companion" / "scripts" / "smoke_check_container.sh").read_text(encoding="utf-8")
        self.assertIn("bitcoin-audit-worker --version", worker_smoke)
        self.assertIn("bitcoin_audit_worker.version", worker_smoke)

    def test_toolchain_container_and_stamp_upgrade_parity(self) -> None:
        # 1. All 6 Dockerfiles silence pip outdated banners via top ENV
        all_dockerfiles = (
            "deploy/docker/Dockerfile.bot",
            "deploy/startos/Dockerfile",
            "deploy/docker/Dockerfile.worker",
            "deploy/startos-worker/Dockerfile",
            "deploy/docker-fuzzer/Dockerfile",
            "deploy/startos-fuzzer/Dockerfile",
        )
        for rel_df in all_dockerfiles:
            df_txt = (_PROJECT_ROOT / rel_df).read_text(encoding="utf-8")
            self.assertIn("PIP_DISABLE_PIP_VERSION_CHECK=1", df_txt, msg=rel_df)

        # 2. Both bot Dockerfiles on Debian Trixie + AGY_CACHE_BUST placed before agy install
        for rel_bot in ("deploy/docker/Dockerfile.bot", "deploy/startos/Dockerfile"):
            df_txt = (_PROJECT_ROOT / rel_bot).read_text(encoding="utf-8")
            self.assertTrue(df_txt.startswith("FROM python:3.12-slim-trixie"), msg=rel_bot)
            self.assertIn('ARG AGY_CACHE_BUST=""', df_txt, msg=rel_bot)
            apt_idx = df_txt.index("rm -rf /var/lib/apt/lists/*")
            bust_idx = df_txt.index('ARG AGY_CACHE_BUST=""')
            agy_idx = df_txt.index("https://antigravity.google/cli/install.sh")
            self.assertLess(apt_idx, bust_idx, msg=f"{rel_bot} must place AGY_CACHE_BUST after apt-get")
            self.assertLess(bust_idx, agy_idx, msg=f"{rel_bot} must place AGY_CACHE_BUST before agy install")

        compose_txt = (_PROJECT_ROOT / "deploy" / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('AGY_CACHE_BUST: "${AGY_CACHE_BUST:-}"', compose_txt)

        ps1_txt = (_PROJECT_ROOT / "scripts" / "docker-up.ps1").read_text(encoding="utf-8")
        self.assertNotIn("[CmdletBinding()]", ps1_txt)
        self.assertIn("-RefreshAgy", ps1_txt)
        self.assertIn("--refresh-agy", ps1_txt)
        self.assertIn("AGY_CACHE_BUST", ps1_txt)

        sh_txt = (_PROJECT_ROOT / "scripts" / "docker-up.sh").read_text(encoding="utf-8")
        self.assertIn("--refresh-agy", sh_txt)
        self.assertIn("AGY_CACHE_BUST", sh_txt)

        # 3. Both worker Dockerfiles on Clang/LLVM 23 + hardened llvmorg-23.1.8 + bitcoin-tidy dev + ruff==0.17.8 + bcore-mutation-rag 19b31fa
        rag_sha = "19b31fa6bc6b3d79c945296d0f9b286f024bc769"
        llvm_sha256 = "3c29e3e3f31b01df916fabbbf3590bb1901e6e88f96daa1891f9722a33916433"
        for rel_wrk in ("deploy/docker/Dockerfile.worker", "deploy/startos-worker/Dockerfile"):
            df_txt = (_PROJECT_ROOT / rel_wrk).read_text(encoding="utf-8")
            for needle in (
                "llvm-toolchain-trixie-23 main",
                "llvmorg-23.1.8/llvm-project-23.1.8.src.tar.xz",
                "llvm-project-23.1.8.src/libc",
                llvm_sha256,
                "LIBCXX_ABI_DEFINES=",
                "_LIBCPP_ABI_BOUNDED_ITERATORS",
                "_LIBCPP_ABI_BOUNDED_UNIQUE_PTR",
                "/opt/tsan-libcxx/.build_id",
                "clang-23",
                "clang-tidy-23",
                "libclang-23-dev",
                "libclang-rt-23-dev",
                "libomp-23-dev",
                "lld-23",
                "llvm-23-dev",
                "llvm-config-23",
                "ruff==0.17.8",
                "/data/build-tidy",
                rag_sha,
                "data/bitcoin-core/bugs.jsonl",
            ):
                self.assertIn(needle, df_txt, msg=f"{rel_wrk} missing {needle!r}")
            self.assertNotIn("find /tmp/bcore-mutation-rag", df_txt, msg=rel_wrk)
            self.assertNotIn("clang-19", df_txt, msg=rel_wrk)
            self.assertNotIn("llvmorg-19.1.7", df_txt, msg=rel_wrk)

        comp_toml = (_PROJECT_ROOT / "companion" / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(rag_sha, comp_toml)
        self.assertNotIn("d6a6facfa2915adad115bd0cfa84814f9c8701ed", comp_toml)

        worker_notices = (_PROJECT_ROOT / "deploy" / "startos-worker" / "THIRD_PARTY_NOTICES.md").read_text(
            encoding="utf-8"
        )
        self.assertIn(rag_sha, worker_notices)
        self.assertIn("llvmorg-23.1.8", worker_notices)
        self.assertNotIn("d6a6facfa2915adad115bd0cfa84814f9c8701ed", worker_notices)
        self.assertNotIn("llvmorg-19.1.7", worker_notices)

        # 4. Both fuzzer Dockerfiles + notices pin AFLplusplus v5.05c (staying on Clang 20)
        for rel_fz in ("deploy/docker-fuzzer/Dockerfile", "deploy/startos-fuzzer/Dockerfile"):
            df_txt = (_PROJECT_ROOT / rel_fz).read_text(encoding="utf-8")
            self.assertIn("--branch v5.05c", df_txt, msg=rel_fz)
            self.assertIn("llvm-toolchain-trixie-20 main", df_txt, msg=rel_fz)
            self.assertNotIn("v5.03c", df_txt, msg=rel_fz)
        fuzzer_notices = (_PROJECT_ROOT / "deploy" / "startos-fuzzer" / "THIRD_PARTY_NOTICES.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("v5.05c", fuzzer_notices)
        self.assertNotIn("v5.03c", fuzzer_notices)

        # 5. Worker entrypoint performs non-root .clang_toolchain_stamp cleanup (both branches, never as root)
        ep_txt = (_PROJECT_ROOT / "deploy" / "startos-worker" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("/data/build-tidy", ep_txt)
        self.assertEqual(ep_txt.count('STAMP_FILE="/data/.clang_toolchain_stamp"'), 2)
        self.assertEqual(ep_txt.count("/data/mutation/build"), 6)
        self.assertEqual(ep_txt.count('if [ -d "$STAMP_FILE" ] && [ ! -L "$STAMP_FILE" ]; then'), 2)
        gosu_block = ep_txt.split("gosu worker bash -euo pipefail -c '", 1)[1].split("' _ ", 1)[0]
        self.assertIn('STAMP_FILE="/data/.clang_toolchain_stamp"', gosu_block)
        self.assertIn("/data/build-tidy", gosu_block)
        self.assertIn("/data/ccache", gosu_block)
        self.assertIn("/data/mutation/build", gosu_block)
        for preserved in (
            "/data/clone",
            "/data/fuzz_corpora",
            "/data/fuzz_discovered",
            "/data/fuzz_crashes",
            "/data/build-gcc",
            "/data/mutation/worktree",
        ):
            self.assertNotIn(preserved, gosu_block.split("for stale_dir in", 1)[1].split("TMP_STAMP=", 1)[0])
        root_block = ep_txt.split('if [ "$(id -u)" = "0" ]; then', 1)[1].split("exec gosu worker bitcoin-audit-worker", 1)[0]
        root_outside_gosu = root_block.replace(gosu_block, "")
        self.assertNotIn(".clang_toolchain_stamp", root_outside_gosu)

        # 5b. StartOS worker UI copy reflects Clang 23 (no stale Clang 19) with matching i18n key
        cfg_worker_ts = (
            _PROJECT_ROOT / "deploy" / "startos-worker" / "startos" / "actions" / "configureWorker.ts"
        ).read_text(encoding="utf-8")
        worker_i18n_ts = (
            _PROJECT_ROOT / "deploy" / "startos-worker" / "startos" / "i18n" / "dictionaries" / "default.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("Clang 23 + ASan/UBSan/IntegerSan", cfg_worker_ts)
        self.assertNotIn("Clang 19", cfg_worker_ts)
        self.assertIn("Clang 23 + ASan/UBSan/IntegerSan", worker_i18n_ts)
        self.assertNotIn("Clang 19", worker_i18n_ts)

        # 6. Worker smoke check verifies Clang 23, ruff 0.17.8, aligned TSan flags, Valgrind, clang-tidy plugin, bitcoin-core RAG
        worker_smoke = (_PROJECT_ROOT / "companion" / "scripts" / "smoke_check_container.sh").read_text(encoding="utf-8")
        for needle in (
            "^23\\.",
            "^ruff 0\\.17\\.8\\b",
            "_LIBCPP_ABI_BOUNDED_ITERATORS",
            "_LIBCPP_ABI_BOUNDED_UNIQUE_PTR",
            "_LIBCPP_HARDENING_MODE_DEFAULT",
            "-nostdlib++",
            "-lc++ -lc++abi -lpthread",
            "valgrind --error-exitcode=1",
            "ClangTidyModule.h",
            "smoke-tidy-check",
            "--list-checks",
            "bitcoin-core",
        ):
            self.assertIn(needle, worker_smoke, msg=f"smoke_check_container.sh missing {needle!r}")


if __name__ == "__main__":
    unittest.main()
