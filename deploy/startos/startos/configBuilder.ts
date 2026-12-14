import { BotStore } from './fileModels/store.json'

function tomlString(val: string): string {
  return JSON.stringify(val)
}

function parseCsvList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
}

export function hasRequiredCredentials(
  store: BotStore | null | undefined,
): boolean {
  return Boolean(
    store &&
      store.ghToken.trim() &&
      store.deepseekApiKey.trim() &&
      store.appClientId.trim() &&
      store.githubAppPem.trim(),
  )
}

export function hasRequiredRepoConfig(
  store: BotStore | null | undefined,
): boolean {
  return Boolean(store && store.targetRepo.trim() && store.forkRepo.trim())
}

export interface WorkerOptions {
  workerUrl?: string
  workerTokenFile?: string
}

export function renderBotConfigToml(
  store: BotStore,
  workerOpts?: WorkerOptions,
): string {
  const targetRepo = store.targetRepo.trim()
  const forkRepo = store.forkRepo.trim()
  if (!targetRepo || !forkRepo) {
    throw new Error(
      'targetRepo and forkRepo must be configured before starting.',
    )
  }

  const trustedAuthors = parseCsvList(store.trustedAuthors)
  const trustedAuthorsToml = `[${trustedAuthors.map(tomlString).join(', ')}]`
  const trustedAssociations = parseCsvList(store.trustedAuthorAssociations)
  const trustedAssociationsToml = `[${trustedAssociations.map(tomlString).join(', ')}]`
  const conflictProtectedPaths = parseCsvList(store.conflictProtectedPaths)
  const conflictProtectedPathsToml = `[${conflictProtectedPaths.map(tomlString).join(', ')}]`

  return [
    '[repository]',
    `owner_repo = ${tomlString(forkRepo)}`,
    'clone_dir = "/data/clone"',
    'work_dir = "/data/work"',
    'queue_label = "needs-audit"',
    `reviewed_label = ${tomlString(store.reviewedLabel.trim())}`,
    `help_wanted_label = ${tomlString(store.helpWantedLabel.trim())}`,
    'diff_exclude_paths = [":!src/qt/locale/*.ts"]',
    'max_diff_bytes = 200000',
    'max_draft_bytes = 60000',
    'github_token_env = "GH_TOKEN"',
    '',
    '[pipeline]',
    `audit_a = ${tomlString(store.auditA)}`,
    `audit_b = ${tomlString(store.auditB)}`,
    `judge = ${tomlString(store.judge)}`,
    `test_auditor = ${tomlString(store.testAuditor === 'disabled' ? '' : store.testAuditor)}`,
    `test_max_rounds = ${Math.max(1, Math.trunc(store.testMaxRounds))}`,
    `conflict_resolver = ${tomlString(store.conflictResolver === 'disabled' ? '' : store.conflictResolver)}`,
    `fallback_on_failure = ${store.fallbackOnFailure ? 'true' : 'false'}`,
    'max_rounds_src = 16',
    'max_rounds_other = 10',
    'synth_max_rounds_src = 10',
    'synth_max_rounds_other = 8',
    `audit_soft_timeout_s = ${Number(store.auditSoftTimeoutS).toFixed(1)}`,
    `audit_hard_timeout_s = ${Number(store.auditHardTimeoutS).toFixed(1)}`,
    `judge_soft_timeout_s = ${Number(store.judgeSoftTimeoutS).toFixed(1)}`,
    `judge_hard_timeout_s = ${Number(store.judgeHardTimeoutS).toFixed(1)}`,
    'test_soft_timeout_s = 180.0',
    'test_hard_timeout_s = 240.0',
    'max_comment_chars = 65000',
    '',
    '[backends.deepseek_api]',
    'kind = "deepseek_api"',
    `model = ${tomlString(store.deepseekModel.trim() || 'deepseek-v4-pro')}`,
    'api_url = "https://api.deepseek.com/chat/completions"',
    'api_key_env = "DEEPSEEK_API_KEY"',
    'check_credits = true',
    `min_balance = ${Math.max(0, Number(store.deepseekMinBalance)).toFixed(2)}`,
    '',
    '[backends.agy_cli]',
    'kind = "agy_cli"',
    `model = ${tomlString(store.agyModel.trim() || 'gemini-4-neon-high')}`,
    'cli_path = "/usr/local/bin/agy"',
    'extra_args = []',
    'sandbox = true',
    'check_credits = true',
    `min_quota_5h = ${(Math.max(0, Math.min(100, Number(store.agyMinQuota5hPct))) / 100).toFixed(2)}`,
    `min_quota_weekly = ${(Math.max(0, Math.min(100, Number(store.agyMinQuotaWeeklyPct))) / 100).toFixed(2)}`,
    `use_g1_credits = ${store.agyUseG1Credits ? 'true' : 'false'}`,
    '',
    '[direct_sync]',
    `upstream_url = ${tomlString(store.upstreamUrl.trim() || 'https://github.com/bitcoin/bitcoin.git')}`,
    `upstream_branch = ${tomlString(store.upstreamBranch.trim() || 'master')}`,
    `target_repo = ${tomlString(targetRepo)}`,
    `target_base = ${tomlString(store.targetBase.trim() || 'master')}`,
    `fork_repo = ${tomlString(forkRepo)}`,
    `branch_prefix = ${tomlString(store.branchPrefix.trim() || 'mirror/pr-')}`,
    `max_prs_per_run = ${Math.max(1, Math.trunc(store.maxPrsPerRun))}`,
    `app_client_id = ${tomlString(store.appClientId.trim())}`,
    'app_private_key_path = "/data/secrets/github-app.pem"',
    'openssl_path = "openssl"',
    `review_target_prs = ${store.reviewTargetPrs ? 'true' : 'false'}`,
    `trusted_authors = ${trustedAuthorsToml}`,
    `trusted_author_associations = ${trustedAssociationsToml}`,
    `max_reviews_per_day = ${Math.max(1, Math.trunc(store.maxReviewsPerDay))}`,
    `max_reviews_per_pr = ${Math.max(1, Math.trunc(store.maxReviewsPerPr))}`,
    `cleanup_fork_branches = ${store.cleanupForkBranches ? 'true' : 'false'}`,
    `branch_retention_days = ${Math.max(0, Math.trunc(store.branchRetentionDays))}`,
    `auto_resolve_conflicts = ${store.autoResolveConflicts && store.conflictResolver !== 'disabled' ? 'true' : 'false'}`,
    `conflict_max_files = ${Math.max(1, Math.trunc(store.conflictMaxFiles))}`,
    `conflict_max_hunks = ${Math.max(1, Math.trunc(store.conflictMaxHunks))}`,
    `conflict_protected_paths = ${conflictProtectedPathsToml}`,
    ...(workerOpts?.workerUrl?.trim()
      ? [
          '',
          '[audit_worker]',
          `url = ${tomlString(workerOpts.workerUrl.trim())}`,
          `token_file = ${tomlString(workerOpts.workerTokenFile?.trim() || '/run/audit-worker/credentials.json')}`,
          `timeout_s = ${Math.max(10, Number(store.workerTimeoutS) || 120).toFixed(1)}`,
          'health_timeout_s = 10.0',
          `fail_open = ${store.workerFailOpen ? 'true' : 'false'}`,
          'max_static_bytes = 24000',
          'max_rag_bytes = 16000',
          'rag_top_k = 5',
          'suites = ["static", "rag"]',
          `dynamic_enabled = ${store.workerDynamicEnabled ? 'true' : 'false'}`,
          `dynamic_timeout_s = ${Math.max(120, Number(store.workerDynamicTimeoutS) || 3600).toFixed(1)}`,
          'dynamic_poll_interval_s = 5.0',
          'max_dynamic_bytes = 20000',
          'max_mutation_bytes = 12000',
          'max_coverage_bytes = 8000',
          'dynamic_suites = ["ctest_all", "unit_stress", "functional_all", "flake_stress", "fuzz_smoke", "draft_compile_check", "mutation_test", "tsan_verify", "clang_tidy", "nowallet_compile", "gcc_compile", "valgrind_fuzz", "fuzz_coverage", "bench_sanity", "lint_check"]',
        ]
      : []),
    ...(store.webhookUrl.trim()
      ? [
          '',
          '[webhook]',
          'url_env = "WEBHOOK_URL"',
          `timeout_s = ${Math.max(1, Math.min(30, Number(store.webhookTimeoutS) || 10)).toFixed(1)}`,
        ]
      : []),
    '',
  ].join('\n')
}

export function buildDaemonEnv(
  store: BotStore,
  workerOpts?: WorkerOptions,
): Record<string, string> {
  const env: Record<string, string> = {
    HOME: '/data/home',
    GH_TOKEN: store.ghToken,
    DEEPSEEK_API_KEY: store.deepseekApiKey,
    GITHUB_APP_PEM: store.githubAppPem,
    BOT_CONFIG_TOML: renderBotConfigToml(store, workerOpts),
    POLL_INTERVAL: String(Math.max(30, Math.trunc(store.pollIntervalSeconds))),
  }
  if (store.geminiApiKey.trim()) {
    env.GEMINI_API_KEY = store.geminiApiKey.trim()
  }
  if (store.webhookUrl.trim()) {
    env.WEBHOOK_URL = store.webhookUrl.trim()
  }
  return env
}
