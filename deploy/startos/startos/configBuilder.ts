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

export function usesDeepseekBackend(
  store: BotStore | null | undefined,
): boolean {
  if (!store) return false
  const activeRoles = [
    store.auditA,
    store.auditB,
    store.judge,
    store.checklistAuditor,
    store.testAuditor,
    store.challenger,
    store.autoResolveConflicts ? store.conflictResolver : 'disabled',
    store.conflictAuditor,
    store.postReviewAuditor,
    store.reproVerifier,
    store.activeBreakerEnabled ? store.activeBreaker : 'disabled',
  ]
  return activeRoles.includes('deepseek_api')
}

export function hasRequiredCredentials(
  store: BotStore | null | undefined,
): boolean {
  return Boolean(
    store &&
      store.ghToken.trim() &&
      (!usesDeepseekBackend(store) || store.deepseekApiKey.trim()) &&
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
  const auditSoftS = Math.max(60, Number(store.auditSoftTimeoutS) || 600)
  const auditHardS = Math.max(auditSoftS, Number(store.auditHardTimeoutS) || 780)
  const judgeSoftS = Math.max(60, Number(store.judgeSoftTimeoutS) || 480)
  const judgeHardS = Math.max(judgeSoftS, Number(store.judgeHardTimeoutS) || 660)
  const checklistSoftS = Math.max(
    30,
    Number(store.checklistSoftTimeoutS) || 480,
  )
  const checklistHardS = Math.max(
    checklistSoftS,
    Number(store.checklistHardTimeoutS) || 660,
  )
  const challengerSoftS = Math.max(
    30,
    Number(store.challengerSoftTimeoutS) || 480,
  )
  const challengerHardS = Math.max(
    challengerSoftS,
    Number(store.challengerHardTimeoutS) || 660,
  )
  const conflictAuditSoftS = Math.max(
    15,
    Number(store.conflictAuditSoftTimeoutS) || 90,
  )
  const conflictAuditHardS = Math.max(
    conflictAuditSoftS,
    Number(store.conflictAuditHardTimeoutS) || 150,
  )
  const postReviewSoftS = Math.max(30, Number(store.postReviewSoftTimeoutS) || 150)
  const postReviewHardS = Math.max(
    postReviewSoftS,
    Number(store.postReviewHardTimeoutS) || 210,
  )
  const reproSoftS = Math.max(30, Number(store.reproSoftTimeoutS) || 450)
  const reproHardS = Math.max(reproSoftS, Number(store.reproHardTimeoutS) || 630)
  const activeBreakerMaxProbes = Math.max(
    1,
    Math.trunc(store.activeBreakerMaxProbes || 2),
  )
  const activeBreakerHighRiskMaxProbes = Math.max(
    activeBreakerMaxProbes,
    Math.trunc(store.activeBreakerHighRiskMaxProbes || 3),
  )
  const activeBreakerSoftS = Math.max(
    30,
    Number(store.activeBreakerSoftTimeoutS) || 480,
  )
  const activeBreakerHardS = Math.max(
    activeBreakerSoftS,
    Number(store.activeBreakerHardTimeoutS) || 660,
  )
  const hasWebhook = Boolean(
    store.webhookUrl.trim() || store.postReviewWebhookUrl.trim(),
  )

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
    `checklist_auditor = ${tomlString(store.checklistAuditor === 'disabled' ? '' : store.checklistAuditor)}`,
    `checklist_max_rounds = ${Math.max(1, Math.trunc(store.checklistMaxRounds || 12))}`,
    `checklist_soft_timeout_s = ${checklistSoftS.toFixed(1)}`,
    `checklist_hard_timeout_s = ${checklistHardS.toFixed(1)}`,
    `checklists_dir = ${tomlString((store.checklistsDir ?? '').trim())}`,
    `test_auditor = ${tomlString(store.testAuditor === 'disabled' ? '' : store.testAuditor)}`,
    `test_max_rounds = ${Math.max(1, Math.trunc(store.testMaxRounds))}`,
    `challenger = ${tomlString(store.challenger === 'disabled' ? '' : store.challenger)}`,
    `challenger_max_rounds = ${Math.max(1, Math.trunc(store.challengerMaxRounds || 10))}`,
    `challenger_soft_timeout_s = ${challengerSoftS.toFixed(1)}`,
    `challenger_hard_timeout_s = ${challengerHardS.toFixed(1)}`,
    `challenger_reconcile_max_rounds = ${Math.max(1, Math.trunc(store.challengerReconcileMaxRounds || 6))}`,
    `conflict_resolver = ${tomlString(store.conflictResolver === 'disabled' ? '' : store.conflictResolver)}`,
    `conflict_auditor = ${tomlString(store.conflictAuditor === 'disabled' ? '' : store.conflictAuditor)}`,
    `conflict_audit_max_rounds = ${Math.max(1, Math.trunc(store.conflictAuditMaxRounds || 4))}`,
    `conflict_audit_soft_timeout_s = ${conflictAuditSoftS.toFixed(1)}`,
    `conflict_audit_hard_timeout_s = ${conflictAuditHardS.toFixed(1)}`,
    `conflict_audit_max_per_cycle = ${Math.max(1, Math.trunc(store.conflictAuditMaxPerCycle || 3))}`,
    `fallback_on_failure = ${store.fallbackOnFailure ? 'true' : 'false'}`,
    'max_rounds_src = 16',
    'max_rounds_other = 10',
    'synth_max_rounds_src = 10',
    'synth_max_rounds_other = 8',
    `audit_soft_timeout_s = ${auditSoftS.toFixed(1)}`,
    `audit_hard_timeout_s = ${auditHardS.toFixed(1)}`,
    `judge_soft_timeout_s = ${judgeSoftS.toFixed(1)}`,
    `judge_hard_timeout_s = ${judgeHardS.toFixed(1)}`,
    'test_soft_timeout_s = 540.0',
    'test_hard_timeout_s = 720.0',
    'max_comment_chars = 65000',
    `post_review_auditor = ${tomlString(store.postReviewAuditor === 'disabled' ? '' : store.postReviewAuditor)}`,
    `post_review_max_rounds = ${Math.max(1, Math.trunc(store.postReviewMaxRounds || 6))}`,
    `post_review_soft_timeout_s = ${postReviewSoftS.toFixed(1)}`,
    `post_review_hard_timeout_s = ${postReviewHardS.toFixed(1)}`,
    `post_review_retain_reports = ${Math.max(1, Math.trunc(store.postReviewRetainReports || 100))}`,
    `repro_verifier = ${tomlString(store.reproVerifier === 'disabled' ? '' : store.reproVerifier)}`,
    `repro_max_findings = ${Math.max(1, Math.trunc(store.reproMaxFindings || 4))}`,
    `repro_max_retries = ${Math.max(0, Math.trunc(store.reproMaxRetries ?? 2))}`,
    `repro_max_rounds = ${Math.max(1, Math.trunc(store.reproMaxRounds || 6))}`,
    `repro_soft_timeout_s = ${reproSoftS.toFixed(1)}`,
    `repro_hard_timeout_s = ${reproHardS.toFixed(1)}`,
    `repro_total_budget_s = ${Math.max(60, Number(store.reproTotalBudgetS) || 2400).toFixed(1)}`,
    `repro_single_run_timeout_s = ${Math.max(30, Number(store.reproSingleRunTimeoutS) || 180).toFixed(1)}`,
    `repro_reconcile_max_rounds = ${Math.max(1, Math.trunc(store.reproReconcileMaxRounds || 4))}`,
    `active_breaker_enabled = ${store.activeBreakerEnabled ? 'true' : 'false'}`,
    `active_breaker = ${tomlString(store.activeBreaker === 'default' ? '' : store.activeBreaker)}`,
    `active_breaker_max_probes = ${activeBreakerMaxProbes}`,
    `active_breaker_high_risk_max_probes = ${activeBreakerHighRiskMaxProbes}`,
    `active_breaker_max_retries = ${Math.max(0, Math.trunc(store.activeBreakerMaxRetries ?? 1))}`,
    `active_breaker_max_rounds = ${Math.max(1, Math.trunc(store.activeBreakerMaxRounds || 12))}`,
    `active_breaker_soft_timeout_s = ${activeBreakerSoftS.toFixed(1)}`,
    `active_breaker_hard_timeout_s = ${activeBreakerHardS.toFixed(1)}`,
    `active_breaker_total_budget_s = ${Math.max(60, Number(store.activeBreakerTotalBudgetS) || 1800).toFixed(1)}`,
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
    '[backends.agy_cli_xhigh]',
    'kind = "agy_cli"',
    `model = ${tomlString((store.agyXhighModel ?? '').trim() || 'gemini-4-neon-xhigh')}`,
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
    'app_private_key_path = "/run/secrets/github-app.pem"',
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
          'max_static_bytes = 28000',
          'max_rag_bytes = 16000',
          'rag_top_k = 5',
          'suites = ["static", "rag"]',
          `dynamic_enabled = ${store.workerDynamicEnabled ? 'true' : 'false'}`,
          `dynamic_timeout_s = ${Math.max(120, Number(store.workerDynamicTimeoutS) || 3600).toFixed(1)}`,
          'dynamic_poll_interval_s = 5.0',
          'max_dynamic_bytes = 20000',
          'max_mutation_bytes = 12000',
          'max_coverage_bytes = 8000',
          'dynamic_suites = ["ctest_all", "unit_stress", "functional_all", "flake_stress", "fuzz_smoke", "draft_compile_check", "mutation_test", "clang_tidy", "valgrind_fuzz", "fuzz_coverage", "lint_check"]',
        ]
      : []),
    ...(hasWebhook
      ? [
          '',
          '[webhook]',
          'url_env = "WEBHOOK_URL"',
          'post_review_url_env = "POST_REVIEW_WEBHOOK_URL"',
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
  if (store.postReviewWebhookUrl.trim()) {
    env.POST_REVIEW_WEBHOOK_URL = store.postReviewWebhookUrl.trim()
  }
  return env
}
