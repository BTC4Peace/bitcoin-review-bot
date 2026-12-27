import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const BACKEND_CHOICES = {
  agy_cli_xhigh: i18n('Antigravity CLI xHigh (agy)'),
  agy_cli: i18n('Antigravity CLI (agy)'),
  deepseek_api: i18n('DeepSeek API'),
} as const

const TEST_AUDITOR_CHOICES = {
  agy_cli_xhigh: i18n('Antigravity CLI xHigh (agy)'),
  agy_cli: i18n('Antigravity CLI (agy)'),
  deepseek_api: i18n('DeepSeek API'),
  disabled: i18n('Disabled'),
} as const

const ACTIVE_BREAKER_CHOICES = {
  default: i18n('Same as Repro Verifier (default)'),
  agy_cli_xhigh: i18n('Antigravity CLI xHigh (agy)'),
  agy_cli: i18n('Antigravity CLI (agy)'),
  deepseek_api: i18n('DeepSeek API'),
} as const

const REPO_PATTERN = /^[^/\s]+\/[^/\s]+$/
const HTTPS_URL_PATTERN = /^https:\/\/[^\s/$.?#].[^\s]*$/i

const inputSpec = InputSpec.of({
  targetRepo: Value.text({
    name: i18n('Target Repository'),
    description: i18n(
      'GitHub repository where audited PRs and reviews are posted (owner/repo).',
    ),
    required: true,
    default: null,
    masked: false,
    placeholder: 'owner/repo',
  }),
  targetBase: Value.text({
    name: i18n('Target Base Branch'),
    required: true,
    default: 'master',
    masked: false,
  }),
  forkRepo: Value.text({
    name: i18n('Fork Repository'),
    description: i18n(
      'Your fork repository where mirror branches are pushed (owner/repo).',
    ),
    required: true,
    default: null,
    masked: false,
    placeholder: 'your-owner/your-fork',
  }),
  upstreamUrl: Value.text({
    name: i18n('Upstream Git URL'),
    required: true,
    default: 'https://github.com/bitcoin/bitcoin.git',
    masked: false,
  }),
  upstreamBranch: Value.text({
    name: i18n('Upstream Branch'),
    required: true,
    default: 'master',
    masked: false,
  }),
  branchPrefix: Value.text({
    name: i18n('Branch Prefix'),
    required: true,
    default: 'mirror/pr-',
    masked: false,
  }),
  reviewedLabel: Value.text({
    name: i18n('Reviewed Label (blank to disable)'),
    required: false,
    default: '',
    masked: false,
  }),
  helpWantedLabel: Value.text({
    name: i18n('Help Wanted Label (blank to disable)'),
    required: false,
    default: '',
    masked: false,
  }),
  reviewTargetPrs: Value.toggle({
    name: i18n('Review Open Target PRs'),
    default: true,
  }),
  trustedAuthors: Value.text({
    name: i18n('Trusted Authors (comma-separated)'),
    description: i18n(
      'Optional GitHub usernames whose open PRs are always audited.',
    ),
    required: false,
    default: '',
    masked: false,
    placeholder: 'alice, bob',
  }),
  trustedAuthorAssociations: Value.text({
    name: i18n('Trusted Author Associations (comma-separated)'),
    required: false,
    default: 'OWNER,MEMBER',
    masked: false,
    placeholder: 'OWNER,MEMBER',
  }),
  auditA: Value.select({
    name: i18n('Audit A Backend'),
    default: 'agy_cli_xhigh',
    values: BACKEND_CHOICES,
  }),
  auditB: Value.select({
    name: i18n('Audit B Backend'),
    default: 'agy_cli_xhigh',
    values: BACKEND_CHOICES,
  }),
  judge: Value.select({
    name: i18n('Judge Backend'),
    default: 'agy_cli_xhigh',
    values: BACKEND_CHOICES,
  }),
  checklistAuditor: Value.select({
    name: i18n('Checklist Auditor Backend (Audit C)'),
    description: i18n(
      'Optional specialist auditor that runs matched Bitcoin Core subsystem failure-mode checklists on every PR.',
    ),
    default: 'agy_cli_xhigh',
    values: TEST_AUDITOR_CHOICES,
  }),
  checklistMaxRounds: Value.number({
    name: i18n('Checklist Auditor Max Rounds'),
    description: i18n(
      'Maximum agentic rounds for the Checklist Auditor (1 to 32).',
    ),
    required: true,
    default: 12,
    integer: true,
    min: 1,
    max: 32,
  }),
  checklistSoftTimeoutS: Value.number({
    name: i18n('Checklist Auditor Soft Timeout (seconds)'),
    required: true,
    default: 480,
    integer: true,
    min: 30,
    max: 3600,
  }),
  checklistHardTimeoutS: Value.number({
    name: i18n('Checklist Auditor Hard Timeout (seconds)'),
    required: true,
    default: 660,
    integer: true,
    min: 30,
    max: 3600,
  }),
  checklistsDir: Value.text({
    name: i18n('Private Checklists Directory (optional)'),
    description: i18n(
      'Optional directory containing private <domain>.md checklist overrides (e.g. /data/checklists). Leave blank to use built-in open-source baselines.',
    ),
    required: false,
    default: '',
    masked: false,
    placeholder: '/data/checklists',
  }),
  testAuditor: Value.select({
    name: i18n('Test & Harness Auditor Backend'),
    default: 'agy_cli_xhigh',
    values: TEST_AUDITOR_CHOICES,
  }),
  testMaxRounds: Value.number({
    name: i18n('Test Auditor Max Rounds'),
    description: i18n(
      'Maximum agentic rounds for the Test & Harness Auditor (runs unconditionally on every PR).',
    ),
    required: true,
    default: 8,
    integer: true,
    min: 1,
    max: 32,
  }),
  challenger: Value.select({
    name: i18n('Adversarial Challenger Backend'),
    description: i18n(
      'Optional post-Judge adversarial Challenger that hunts for missed bugs, unverified assumptions, and drops before publishing.',
    ),
    default: 'agy_cli_xhigh',
    values: TEST_AUDITOR_CHOICES,
  }),
  challengerMaxRounds: Value.number({
    name: i18n('Challenger Max Rounds'),
    description: i18n(
      'Maximum agentic rounds for the Adversarial Challenger (1 to 32).',
    ),
    required: true,
    default: 10,
    integer: true,
    min: 1,
    max: 32,
  }),
  challengerSoftTimeoutS: Value.number({
    name: i18n('Challenger Soft Timeout (seconds)'),
    required: true,
    default: 480,
    integer: true,
    min: 30,
    max: 3600,
  }),
  challengerHardTimeoutS: Value.number({
    name: i18n('Challenger Hard Timeout (seconds)'),
    required: true,
    default: 660,
    integer: true,
    min: 30,
    max: 3600,
  }),
  challengerReconcileMaxRounds: Value.number({
    name: i18n('Judge Challenge Reconcile Max Rounds'),
    description: i18n(
      'Maximum agentic rounds for Judge Pass 1b when reconciling gaps reported by the Challenger (1 to 32).',
    ),
    required: true,
    default: 6,
    integer: true,
    min: 1,
    max: 32,
  }),
  autoResolveConflicts: Value.toggle({
    name: i18n('Auto-Resolve Cherry-Pick Conflicts'),
    description: i18n(
      'When an upstream merge cannot cherry-pick cleanly onto the target base, attempt hunk-only AI conflict resolution into a Draft PR and auto-drop the resolution once prerequisites merge.',
    ),
    default: true,
  }),
  conflictResolver: Value.select({
    name: i18n('Conflict Resolver Backend'),
    description: i18n(
      'AI backend used for hunk-only diff3 conflict resolution when Auto-Resolve Cherry-Pick Conflicts is enabled.',
    ),
    default: 'agy_cli',
    values: TEST_AUDITOR_CHOICES,
  }),
  conflictMaxFiles: Value.number({
    name: i18n('Conflict Resolver Max Files'),
    description: i18n(
      'Bail out (skip auto-resolution) if a conflicting commit touches more than this many files.',
    ),
    required: true,
    default: 3,
    integer: true,
    min: 1,
    max: 20,
  }),
  conflictMaxHunks: Value.number({
    name: i18n('Conflict Resolver Max Hunks'),
    description: i18n(
      'Bail out (skip auto-resolution) if a conflicting commit has more than this many diff3 conflict hunks.',
    ),
    required: true,
    default: 8,
    integer: true,
    min: 1,
    max: 50,
  }),
  conflictProtectedPaths: Value.text({
    name: i18n('Conflict Protected Paths (comma-separated)'),
    description: i18n(
      'Never auto-resolve conflicts in files matching these path prefixes or exact paths.',
    ),
    required: false,
    default: 'src/consensus/,src/script/,src/validation.cpp',
    masked: false,
    placeholder: 'src/consensus/,src/script/,src/validation.cpp',
  }),
  conflictAuditor: Value.select({
    name: i18n('Conflict Auditor Backend'),
    description: i18n(
      'Optional AI backend that identifies blocking open PRs or pending conflicts for parked upstream merges.',
    ),
    default: 'disabled',
    values: TEST_AUDITOR_CHOICES,
  }),
  conflictAuditMaxRounds: Value.number({
    name: i18n('Conflict Auditor Max Rounds'),
    required: true,
    default: 4,
    integer: true,
    min: 1,
    max: 16,
  }),
  conflictAuditSoftTimeoutS: Value.number({
    name: i18n('Conflict Audit Soft Timeout (seconds)'),
    required: true,
    default: 90,
    integer: true,
    min: 15,
    max: 1800,
  }),
  conflictAuditHardTimeoutS: Value.number({
    name: i18n('Conflict Audit Hard Timeout (seconds)'),
    required: true,
    default: 150,
    integer: true,
    min: 15,
    max: 1800,
  }),
  conflictAuditMaxPerCycle: Value.number({
    name: i18n('Conflict Audits Max Per Cycle'),
    description: i18n(
      'Maximum LLM conflict audits executed per sync cycle (1 to 20).',
    ),
    required: true,
    default: 3,
    integer: true,
    min: 1,
    max: 20,
  }),
  postReviewAuditor: Value.select({
    name: i18n('Post-Review Auditor Backend'),
    description: i18n(
      'Optional QA meta-auditor backend that evaluates posted reviews and sends Discord summary embeds.',
    ),
    default: 'disabled',
    values: TEST_AUDITOR_CHOICES,
  }),
  postReviewMaxRounds: Value.number({
    name: i18n('Post-Review Auditor Max Rounds'),
    description: i18n(
      'Maximum agentic rounds for the Post-Review Auditor (1 to 32).',
    ),
    required: true,
    default: 6,
    integer: true,
    min: 1,
    max: 32,
  }),
  postReviewSoftTimeoutS: Value.number({
    name: i18n('Post-Review Soft Timeout (seconds)'),
    required: true,
    default: 150,
    integer: true,
    min: 30,
    max: 3600,
  }),
  postReviewHardTimeoutS: Value.number({
    name: i18n('Post-Review Hard Timeout (seconds)'),
    required: true,
    default: 210,
    integer: true,
    min: 30,
    max: 3600,
  }),
  postReviewRetainReports: Value.number({
    name: i18n('Post-Review Retained Reports'),
    description: i18n(
      'Number of recent post-review audit reports retained on disk (1 to 10000).',
    ),
    required: true,
    default: 100,
    integer: true,
    min: 1,
    max: 10000,
  }),
  reproVerifier: Value.select({
    name: i18n('Phase 3b PoC Repro Verifier Backend'),
    description: i18n(
      'Optional AI backend that generates bounded base-vs-head PoC reproductions on the audit worker for high-severity findings.',
    ),
    default: 'disabled',
    values: TEST_AUDITOR_CHOICES,
  }),
  reproMaxFindings: Value.number({
    name: i18n('Repro Verifier Max Findings'),
    description: i18n(
      'Maximum high-severity findings to attempt PoC verification on per PR (1 to 10).',
    ),
    required: true,
    default: 4,
    integer: true,
    min: 1,
    max: 10,
  }),
  reproMaxRetries: Value.number({
    name: i18n('Repro Verifier Max Compile Retries'),
    description: i18n(
      'Maximum compile/test fix retries per finding (0 to 10).',
    ),
    required: true,
    default: 2,
    integer: true,
    min: 0,
    max: 10,
  }),
  reproMaxRounds: Value.number({
    name: i18n('Repro Verifier Max Rounds'),
    required: true,
    default: 6,
    integer: true,
    min: 1,
    max: 32,
  }),
  reproSoftTimeoutS: Value.number({
    name: i18n('Repro Verifier Soft Timeout (seconds)'),
    required: true,
    default: 450,
    integer: true,
    min: 30,
    max: 3600,
  }),
  reproHardTimeoutS: Value.number({
    name: i18n('Repro Verifier Hard Timeout (seconds)'),
    required: true,
    default: 630,
    integer: true,
    min: 30,
    max: 3600,
  }),
  reproTotalBudgetS: Value.number({
    name: i18n('Repro Verifier Total Budget (seconds)'),
    required: true,
    default: 2400,
    integer: true,
    min: 60,
    max: 7200,
  }),
  reproSingleRunTimeoutS: Value.number({
    name: i18n('Repro Single Run Timeout (seconds)'),
    required: true,
    default: 180,
    integer: true,
    min: 30,
    max: 1800,
  }),
  reproReconcileMaxRounds: Value.number({
    name: i18n('Repro Reconcile Max Rounds'),
    required: true,
    default: 4,
    integer: true,
    min: 1,
    max: 16,
  }),
  activeBreakerEnabled: Value.toggle({
    name: i18n('Phase 3b Active Breaker Enabled'),
    description: i18n(
      'Proactively write and execute adversarial C++/Python/fuzz probes on non-trivial production src/ C++ PRs even when static audits find zero bugs.',
    ),
    default: true,
  }),
  activeBreaker: Value.select({
    name: i18n('Phase 3b Active Breaker Backend'),
    description: i18n(
      'Optional dedicated backend for Phase 3b Active Breaker (defaults to Repro Verifier backend when left at default).',
    ),
    default: 'default',
    values: ACTIVE_BREAKER_CHOICES,
  }),
  activeBreakerMaxProbes: Value.number({
    name: i18n('Active Breaker Max Probes'),
    description: i18n(
      'Maximum proactive probes executed per standard production src/ C++ PR (1 to 10).',
    ),
    required: true,
    default: 2,
    integer: true,
    min: 1,
    max: 10,
  }),
  activeBreakerHighRiskMaxProbes: Value.number({
    name: i18n('Active Breaker High-Risk Max Probes'),
    description: i18n(
      'Maximum proactive probes executed per high-risk subsystem PR such as consensus, script, mempool, net, or wallet (1 to 10).',
    ),
    required: true,
    default: 3,
    integer: true,
    min: 1,
    max: 10,
  }),
  activeBreakerMaxRetries: Value.number({
    name: i18n('Active Breaker Max Compile Retries'),
    description: i18n(
      'Maximum compile/test fix retries per Active Breaker probe (0 to 5).',
    ),
    required: true,
    default: 1,
    integer: true,
    min: 0,
    max: 5,
  }),
  activeBreakerMaxRounds: Value.number({
    name: i18n('Active Breaker Max Rounds'),
    required: true,
    default: 12,
    integer: true,
    min: 1,
    max: 32,
  }),
  activeBreakerSoftTimeoutS: Value.number({
    name: i18n('Active Breaker Soft Timeout (seconds)'),
    required: true,
    default: 480,
    integer: true,
    min: 30,
    max: 3600,
  }),
  activeBreakerHardTimeoutS: Value.number({
    name: i18n('Active Breaker Hard Timeout (seconds)'),
    required: true,
    default: 660,
    integer: true,
    min: 30,
    max: 3600,
  }),
  activeBreakerTotalBudgetS: Value.number({
    name: i18n('Active Breaker Total Budget (seconds)'),
    required: true,
    default: 1800,
    integer: true,
    min: 60,
    max: 7200,
  }),
  fallbackOnFailure: Value.toggle({
    name: i18n('Fallback on Single-Model Failure'),
    description: i18n(
      'When OFF, abort and retry on the next poll cycle if either auditor or the judge fails instead of posting a degraded single-model review.',
    ),
    default: false,
  }),
  deepseekModel: Value.text({
    name: i18n('DeepSeek Model'),
    required: true,
    default: 'deepseek-v4-pro',
    masked: false,
  }),
  agyModel: Value.text({
    name: i18n('Antigravity (agy) Model'),
    required: true,
    default: 'gemini-4-neon-high',
    masked: false,
  }),
  agyXhighModel: Value.text({
    name: i18n('Antigravity (agy) xHigh Model'),
    required: true,
    default: 'gemini-4-neon-xhigh',
    masked: false,
  }),
  deepseekMinBalance: Value.number({
    name: i18n('DeepSeek Minimum Balance (USD)'),
    description: i18n(
      'Pause audits when DeepSeek balance falls below this USD floor (0 = check availability only).',
    ),
    required: true,
    default: 0.5,
    integer: false,
    min: 0,
    max: 10000,
  }),
  agyMinQuota5hPct: Value.number({
    name: i18n('Antigravity Min 5h Quota Remaining (%)'),
    description: i18n(
      'Pause audits when the 5-hour quota drops below this percentage (0 = check exhaustion only).',
    ),
    required: true,
    default: 30,
    integer: true,
    min: 0,
    max: 100,
  }),
  agyMinQuotaWeeklyPct: Value.number({
    name: i18n('Antigravity Min Weekly Quota Remaining (%)'),
    description: i18n(
      'Pause audits when the weekly quota drops below this percentage (0 = check exhaustion only).',
    ),
    required: true,
    default: 10,
    integer: true,
    min: 0,
    max: 100,
  }),
  agyUseG1Credits: Value.toggle({
    name: i18n('Allow Antigravity Paid AI Credits (useG1Credits)'),
    description: i18n(
      'Keep OFF to prevent the bot from spending paid personal AI credits if subscription quota runs out.',
    ),
    default: false,
  }),
  auditSoftTimeoutS: Value.number({
    name: i18n('Audit Soft Timeout (seconds)'),
    required: true,
    default: 600,
    integer: true,
    min: 60,
    max: 3600,
  }),
  auditHardTimeoutS: Value.number({
    name: i18n('Audit Hard Timeout (seconds)'),
    required: true,
    default: 780,
    integer: true,
    min: 60,
    max: 3600,
  }),
  judgeSoftTimeoutS: Value.number({
    name: i18n('Judge Soft Timeout (seconds)'),
    required: true,
    default: 480,
    integer: true,
    min: 60,
    max: 3600,
  }),
  judgeHardTimeoutS: Value.number({
    name: i18n('Judge Hard Timeout (seconds)'),
    required: true,
    default: 660,
    integer: true,
    min: 60,
    max: 3600,
  }),
  maxPrsPerRun: Value.number({
    name: i18n('Max New PRs Per Run'),
    required: true,
    default: 3,
    integer: true,
    min: 1,
    max: 50,
  }),
  maxReviewsPerDay: Value.number({
    name: i18n('Max Reviews Per Day'),
    required: true,
    default: 20,
    integer: true,
    min: 1,
    max: 200,
  }),
  maxReviewsPerPr: Value.number({
    name: i18n('Max Reviews Per PR'),
    required: true,
    default: 5,
    integer: true,
    min: 1,
    max: 50,
  }),
  cleanupForkBranches: Value.toggle({
    name: i18n('Cleanup Stale Fork Branches'),
    default: true,
  }),
  branchRetentionDays: Value.number({
    name: i18n('Fork Branch Retention Days'),
    required: true,
    default: 30,
    integer: true,
    min: 0,
    max: 3650,
  }),
  pollIntervalSeconds: Value.number({
    name: i18n('Poll Interval (seconds)'),
    required: true,
    default: 120,
    integer: true,
    min: 60,
    max: 86400,
  }),
  workerFailOpen: Value.toggle({
    name: i18n('Audit Worker Fail-Open'),
    description: i18n(
      'Keep OFF (fail-closed) to pause audits before spending AI tokens if Bitcoin Audit Worker is unavailable or still indexing.',
    ),
    default: false,
  }),
  workerTimeoutS: Value.number({
    name: i18n('Audit Worker Timeout (seconds)'),
    description: i18n(
      'HTTP timeout for Bitcoin Audit Worker static AST and RAG analysis requests.',
    ),
    required: true,
    default: 120,
    integer: true,
    min: 10,
    max: 600,
  }),
  workerDynamicEnabled: Value.toggle({
    name: i18n('Dynamic Sanitizer & Fuzz Verification'),
    description: i18n(
      'Run Phase 3 dynamic verification (ASan/UBSan, TSan, Valgrind, bcore-mutation, llvm-cov, clang-tidy, nowallet/gcc compile matrix, CTest, functional/flake suites, libFuzzer, and Draft PR compile gate) on trusted P1/P2 PRs.',
    ),
    default: true,
  }),
  workerDynamicTimeoutS: Value.number({
    name: i18n('Dynamic Verification Timeout (seconds)'),
    description: i18n(
      'Overall wall-clock polling deadline for companion worker dynamic verification jobs.',
    ),
    required: true,
    default: 3600,
    integer: true,
    min: 120,
    max: 7200,
  }),
  webhookUrl: Value.text({
    name: i18n('Notification Webhook URL (optional)'),
    description: i18n(
      'Optional HTTPS Discord-compatible webhook URL for new PR detection, PR/Draft PR/Rolling Issue posts, and LLM quota-margin alerts. Leave blank to keep saved URL.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'https://discord.com/api/webhooks/...',
  }),
  clearWebhook: Value.toggle({
    name: i18n('Clear Saved Webhook URL'),
    default: false,
  }),
  postReviewWebhookUrl: Value.text({
    name: i18n('Post-Review Webhook URL (optional)'),
    description: i18n(
      'Optional dedicated HTTPS Discord-compatible webhook URL for Post-Review Auditor embeds (falls back to Notification Webhook URL if blank). Leave blank to keep saved URL.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'https://discord.com/api/webhooks/...',
  }),
  clearPostReviewWebhook: Value.toggle({
    name: i18n('Clear Saved Post-Review Webhook URL'),
    default: false,
  }),
  webhookTimeoutS: Value.number({
    name: i18n('Webhook HTTP Timeout (seconds)'),
    description: i18n(
      'HTTP timeout for webhook alert delivery (1 to 30 seconds).',
    ),
    required: true,
    default: 10,
    integer: true,
    min: 1,
    max: 30,
  }),
})

export const configureBot = sdk.Action.withInput(
  'configure-bot',

  async () => ({
    name: i18n('Configure Pipeline & Sync'),
    description: i18n(
      'Set target and fork repositories, trusted authors, AI backend roles, model names, timeouts, and rate limits.',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => {
    const s = await storeJson.read().once()
    if (!s) return null
    return {
      ...(s.targetRepo ? { targetRepo: s.targetRepo } : {}),
      targetBase: s.targetBase,
      ...(s.forkRepo ? { forkRepo: s.forkRepo } : {}),
      upstreamUrl: s.upstreamUrl,
      upstreamBranch: s.upstreamBranch,
      branchPrefix: s.branchPrefix,
      reviewedLabel: s.reviewedLabel,
      helpWantedLabel: s.helpWantedLabel,
      reviewTargetPrs: s.reviewTargetPrs,
      trustedAuthors: s.trustedAuthors,
      trustedAuthorAssociations: s.trustedAuthorAssociations,
      auditA: s.auditA,
      auditB: s.auditB,
      judge: s.judge,
      checklistAuditor: s.checklistAuditor,
      checklistMaxRounds: s.checklistMaxRounds,
      checklistSoftTimeoutS: s.checklistSoftTimeoutS,
      checklistHardTimeoutS: s.checklistHardTimeoutS,
      checklistsDir: s.checklistsDir,
      testAuditor: s.testAuditor,
      testMaxRounds: s.testMaxRounds,
      challenger: s.challenger,
      challengerMaxRounds: s.challengerMaxRounds,
      challengerSoftTimeoutS: s.challengerSoftTimeoutS,
      challengerHardTimeoutS: s.challengerHardTimeoutS,
      challengerReconcileMaxRounds: s.challengerReconcileMaxRounds,
      autoResolveConflicts: s.autoResolveConflicts,
      conflictResolver: s.conflictResolver,
      conflictMaxFiles: s.conflictMaxFiles,
      conflictMaxHunks: s.conflictMaxHunks,
      conflictProtectedPaths: s.conflictProtectedPaths,
      conflictAuditor: s.conflictAuditor,
      conflictAuditMaxRounds: s.conflictAuditMaxRounds,
      conflictAuditSoftTimeoutS: s.conflictAuditSoftTimeoutS,
      conflictAuditHardTimeoutS: s.conflictAuditHardTimeoutS,
      conflictAuditMaxPerCycle: s.conflictAuditMaxPerCycle,
      postReviewAuditor: s.postReviewAuditor,
      postReviewMaxRounds: s.postReviewMaxRounds,
      postReviewSoftTimeoutS: s.postReviewSoftTimeoutS,
      postReviewHardTimeoutS: s.postReviewHardTimeoutS,
      postReviewRetainReports: s.postReviewRetainReports,
      reproVerifier: s.reproVerifier,
      reproMaxFindings: s.reproMaxFindings,
      reproMaxRetries: s.reproMaxRetries,
      reproMaxRounds: s.reproMaxRounds,
      reproSoftTimeoutS: s.reproSoftTimeoutS,
      reproHardTimeoutS: s.reproHardTimeoutS,
      reproTotalBudgetS: s.reproTotalBudgetS,
      reproSingleRunTimeoutS: s.reproSingleRunTimeoutS,
      reproReconcileMaxRounds: s.reproReconcileMaxRounds,
      activeBreakerEnabled: s.activeBreakerEnabled,
      activeBreaker: s.activeBreaker,
      activeBreakerMaxProbes: s.activeBreakerMaxProbes,
      activeBreakerHighRiskMaxProbes: s.activeBreakerHighRiskMaxProbes,
      activeBreakerMaxRetries: s.activeBreakerMaxRetries,
      activeBreakerMaxRounds: s.activeBreakerMaxRounds,
      activeBreakerSoftTimeoutS: s.activeBreakerSoftTimeoutS,
      activeBreakerHardTimeoutS: s.activeBreakerHardTimeoutS,
      activeBreakerTotalBudgetS: s.activeBreakerTotalBudgetS,
      fallbackOnFailure: s.fallbackOnFailure,
      deepseekModel: s.deepseekModel,
      agyModel: s.agyModel,
      agyXhighModel: s.agyXhighModel,
      deepseekMinBalance: s.deepseekMinBalance,
      agyMinQuota5hPct: s.agyMinQuota5hPct,
      agyMinQuotaWeeklyPct: s.agyMinQuotaWeeklyPct,
      agyUseG1Credits: s.agyUseG1Credits,
      auditSoftTimeoutS: s.auditSoftTimeoutS,
      auditHardTimeoutS: s.auditHardTimeoutS,
      judgeSoftTimeoutS: s.judgeSoftTimeoutS,
      judgeHardTimeoutS: s.judgeHardTimeoutS,
      maxPrsPerRun: s.maxPrsPerRun,
      maxReviewsPerDay: s.maxReviewsPerDay,
      maxReviewsPerPr: s.maxReviewsPerPr,
      cleanupForkBranches: s.cleanupForkBranches,
      branchRetentionDays: s.branchRetentionDays,
      pollIntervalSeconds: s.pollIntervalSeconds,
      workerFailOpen: s.workerFailOpen,
      workerTimeoutS: s.workerTimeoutS,
      workerDynamicEnabled: s.workerDynamicEnabled,
      workerDynamicTimeoutS: s.workerDynamicTimeoutS,
      clearWebhook: false,
      clearPostReviewWebhook: false,
      webhookTimeoutS: s.webhookTimeoutS,
    }
  },

  async ({ effects, input }) => {
    const targetRepo = input.targetRepo.trim()
    const forkRepo = input.forkRepo.trim()
    if (!REPO_PATTERN.test(targetRepo) || !REPO_PATTERN.test(forkRepo)) {
      throw new Error(
        i18n(
          'Target Repository and Fork Repository must be in owner/repo format.',
        ),
      )
    }
    const existing = await storeJson.read().once()
    const newWebhook = (input.webhookUrl ?? '').trim()
    let webhookUrl = input.clearWebhook ? '' : existing?.webhookUrl || ''
    if (newWebhook) {
      if (!HTTPS_URL_PATTERN.test(newWebhook)) {
        throw new Error(
          i18n('Notification Webhook URL must be a valid https:// URL.'),
        )
      }
      webhookUrl = newWebhook
    }
    const newPostReviewWebhook = (input.postReviewWebhookUrl ?? '').trim()
    let postReviewWebhookUrl = input.clearPostReviewWebhook
      ? ''
      : existing?.postReviewWebhookUrl || ''
    if (newPostReviewWebhook) {
      if (!HTTPS_URL_PATTERN.test(newPostReviewWebhook)) {
        throw new Error(
          i18n('Post-Review Webhook URL must be a valid https:// URL.'),
        )
      }
      postReviewWebhookUrl = newPostReviewWebhook
    }

    await storeJson.merge(effects, {
      targetRepo,
      targetBase: input.targetBase.trim(),
      forkRepo,
      upstreamUrl: input.upstreamUrl.trim(),
      upstreamBranch: input.upstreamBranch.trim(),
      branchPrefix: input.branchPrefix.trim(),
      reviewedLabel: (input.reviewedLabel ?? '').trim(),
      helpWantedLabel: (input.helpWantedLabel ?? '').trim(),
      reviewTargetPrs: input.reviewTargetPrs,
      trustedAuthors: (input.trustedAuthors ?? '').trim(),
      trustedAuthorAssociations: (
        input.trustedAuthorAssociations ?? ''
      ).trim(),
      auditA: input.auditA,
      auditB: input.auditB,
      judge: input.judge,
      checklistAuditor: input.checklistAuditor,
      checklistMaxRounds: input.checklistMaxRounds,
      checklistSoftTimeoutS: input.checklistSoftTimeoutS,
      checklistHardTimeoutS: Math.max(
        input.checklistSoftTimeoutS,
        input.checklistHardTimeoutS,
      ),
      checklistsDir: (input.checklistsDir ?? '').trim(),
      testAuditor: input.testAuditor,
      testMaxRounds: input.testMaxRounds,
      challenger: input.challenger,
      challengerMaxRounds: input.challengerMaxRounds,
      challengerSoftTimeoutS: input.challengerSoftTimeoutS,
      challengerHardTimeoutS: Math.max(
        input.challengerSoftTimeoutS,
        input.challengerHardTimeoutS,
      ),
      challengerReconcileMaxRounds: input.challengerReconcileMaxRounds,
      autoResolveConflicts: input.autoResolveConflicts,
      conflictResolver: input.conflictResolver,
      conflictMaxFiles: input.conflictMaxFiles,
      conflictMaxHunks: input.conflictMaxHunks,
      conflictProtectedPaths: (input.conflictProtectedPaths ?? '').trim(),
      conflictAuditor: input.conflictAuditor,
      conflictAuditMaxRounds: input.conflictAuditMaxRounds,
      conflictAuditSoftTimeoutS: input.conflictAuditSoftTimeoutS,
      conflictAuditHardTimeoutS: Math.max(
        input.conflictAuditSoftTimeoutS,
        input.conflictAuditHardTimeoutS,
      ),
      conflictAuditMaxPerCycle: input.conflictAuditMaxPerCycle,
      postReviewAuditor: input.postReviewAuditor,
      postReviewMaxRounds: input.postReviewMaxRounds,
      postReviewSoftTimeoutS: input.postReviewSoftTimeoutS,
      postReviewHardTimeoutS: Math.max(
        input.postReviewSoftTimeoutS,
        input.postReviewHardTimeoutS,
      ),
      postReviewRetainReports: input.postReviewRetainReports,
      reproVerifier: input.reproVerifier,
      reproMaxFindings: input.reproMaxFindings,
      reproMaxRetries: input.reproMaxRetries,
      reproMaxRounds: input.reproMaxRounds,
      reproSoftTimeoutS: input.reproSoftTimeoutS,
      reproHardTimeoutS: Math.max(
        input.reproSoftTimeoutS,
        input.reproHardTimeoutS,
      ),
      reproTotalBudgetS: input.reproTotalBudgetS,
      reproSingleRunTimeoutS: input.reproSingleRunTimeoutS,
      reproReconcileMaxRounds: input.reproReconcileMaxRounds,
      activeBreakerEnabled: input.activeBreakerEnabled,
      activeBreaker: input.activeBreaker,
      activeBreakerMaxProbes: input.activeBreakerMaxProbes,
      activeBreakerHighRiskMaxProbes: Math.max(
        input.activeBreakerMaxProbes,
        input.activeBreakerHighRiskMaxProbes,
      ),
      activeBreakerMaxRetries: input.activeBreakerMaxRetries,
      activeBreakerMaxRounds: input.activeBreakerMaxRounds,
      activeBreakerSoftTimeoutS: input.activeBreakerSoftTimeoutS,
      activeBreakerHardTimeoutS: Math.max(
        input.activeBreakerSoftTimeoutS,
        input.activeBreakerHardTimeoutS,
      ),
      activeBreakerTotalBudgetS: input.activeBreakerTotalBudgetS,
      fallbackOnFailure: input.fallbackOnFailure,
      deepseekModel: input.deepseekModel.trim(),
      agyModel: input.agyModel.trim(),
      agyXhighModel: input.agyXhighModel.trim(),
      deepseekMinBalance: input.deepseekMinBalance,
      agyMinQuota5hPct: input.agyMinQuota5hPct,
      agyMinQuotaWeeklyPct: input.agyMinQuotaWeeklyPct,
      agyUseG1Credits: input.agyUseG1Credits,
      auditSoftTimeoutS: input.auditSoftTimeoutS,
      auditHardTimeoutS: Math.max(
        input.auditSoftTimeoutS,
        input.auditHardTimeoutS,
      ),
      judgeSoftTimeoutS: input.judgeSoftTimeoutS,
      judgeHardTimeoutS: Math.max(
        input.judgeSoftTimeoutS,
        input.judgeHardTimeoutS,
      ),
      maxPrsPerRun: input.maxPrsPerRun,
      maxReviewsPerDay: input.maxReviewsPerDay,
      maxReviewsPerPr: input.maxReviewsPerPr,
      cleanupForkBranches: input.cleanupForkBranches,
      branchRetentionDays: input.branchRetentionDays,
      pollIntervalSeconds: input.pollIntervalSeconds,
      workerFailOpen: input.workerFailOpen,
      workerTimeoutS: input.workerTimeoutS,
      workerDynamicEnabled: input.workerDynamicEnabled,
      workerDynamicTimeoutS: input.workerDynamicTimeoutS,
      webhookUrl,
      postReviewWebhookUrl,
      webhookTimeoutS: Math.max(1, Math.min(30, Math.trunc(input.webhookTimeoutS))),
    })

    return {
      version: '1',
      title: i18n('Configuration Updated'),
      message: i18n('Pipeline and direct-sync configuration saved.'),
      result: null,
    }
  },
)
