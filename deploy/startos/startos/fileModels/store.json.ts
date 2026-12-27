import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'

export const storeSchema = z.looseObject({
  // Secrets (stored on unmounted 'startos' volume)
  ghToken: z.string().catch(''),
  deepseekApiKey: z.string().catch(''),
  geminiApiKey: z.string().catch(''),
  githubAppPem: z.string().catch(''),
  appClientId: z.string().catch(''),

  // Pipeline & model configuration
  auditA: z.enum(['deepseek_api', 'agy_cli', 'agy_cli_xhigh']).catch('agy_cli_xhigh'),
  auditB: z.enum(['deepseek_api', 'agy_cli', 'agy_cli_xhigh']).catch('agy_cli_xhigh'),
  judge: z.enum(['deepseek_api', 'agy_cli', 'agy_cli_xhigh']).catch('agy_cli_xhigh'),
  checklistAuditor: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('agy_cli_xhigh'),
  checklistMaxRounds: z.number().catch(12),
  checklistSoftTimeoutS: z.number().catch(480),
  checklistHardTimeoutS: z.number().catch(660),
  checklistsDir: z.string().catch(''),
  testAuditor: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('agy_cli_xhigh'),
  testMaxRounds: z.number().catch(8),
  challenger: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('agy_cli_xhigh'),
  challengerMaxRounds: z.number().catch(10),
  challengerSoftTimeoutS: z.number().catch(480),
  challengerHardTimeoutS: z.number().catch(660),
  challengerReconcileMaxRounds: z.number().catch(6),
  conflictResolver: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('agy_cli'),
  conflictAuditor: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('disabled'),
  conflictAuditMaxRounds: z.number().catch(4),
  conflictAuditSoftTimeoutS: z.number().catch(90),
  conflictAuditHardTimeoutS: z.number().catch(150),
  conflictAuditMaxPerCycle: z.number().catch(3),
  postReviewAuditor: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('disabled'),
  postReviewMaxRounds: z.number().catch(6),
  postReviewSoftTimeoutS: z.number().catch(150),
  postReviewHardTimeoutS: z.number().catch(210),
  postReviewRetainReports: z.number().catch(100),
  reproVerifier: z
    .enum(['agy_cli_xhigh', 'agy_cli', 'deepseek_api', 'disabled'])
    .catch('disabled'),
  reproMaxFindings: z.number().catch(4),
  reproMaxRetries: z.number().catch(2),
  reproMaxRounds: z.number().catch(6),
  reproSoftTimeoutS: z.number().catch(450),
  reproHardTimeoutS: z.number().catch(630),
  reproTotalBudgetS: z.number().catch(2400),
  reproSingleRunTimeoutS: z.number().catch(180),
  reproReconcileMaxRounds: z.number().catch(4),
  activeBreakerEnabled: z.boolean().catch(true),
  activeBreaker: z
    .enum(['default', 'agy_cli_xhigh', 'agy_cli', 'deepseek_api'])
    .catch('default'),
  activeBreakerMaxProbes: z.number().catch(2),
  activeBreakerHighRiskMaxProbes: z.number().catch(3),
  activeBreakerMaxRetries: z.number().catch(1),
  activeBreakerMaxRounds: z.number().catch(12),
  activeBreakerSoftTimeoutS: z.number().catch(480),
  activeBreakerHardTimeoutS: z.number().catch(660),
  activeBreakerTotalBudgetS: z.number().catch(1800),
  fallbackOnFailure: z.boolean().catch(false),
  deepseekModel: z.string().catch('deepseek-v4-pro'),
  agyModel: z.string().catch('gemini-4-neon-high'),
  agyXhighModel: z.string().catch('gemini-4-neon-xhigh'),
  deepseekMinBalance: z.number().catch(0.5),
  agyMinQuota5hPct: z.number().catch(30),
  agyMinQuotaWeeklyPct: z.number().catch(10),
  agyUseG1Credits: z.boolean().catch(false),
  auditSoftTimeoutS: z.number().catch(600),
  auditHardTimeoutS: z.number().catch(780),
  judgeSoftTimeoutS: z.number().catch(480),
  judgeHardTimeoutS: z.number().catch(660),

  // Companion audit worker configuration
  workerFailOpen: z.boolean().catch(false),
  workerTimeoutS: z.number().catch(120),
  workerDynamicEnabled: z.boolean().catch(true),
  workerDynamicTimeoutS: z.number().catch(3600),

  // Direct sync & repository configuration (must be configured in StartOS UI)
  upstreamUrl: z.string().catch('https://github.com/bitcoin/bitcoin.git'),
  upstreamBranch: z.string().catch('master'),
  targetRepo: z.string().catch(''),
  targetBase: z.string().catch('master'),
  forkRepo: z.string().catch(''),
  branchPrefix: z.string().catch('mirror/pr-'),
  reviewedLabel: z.string().catch(''),
  helpWantedLabel: z.string().catch(''),
  trustedAuthors: z.string().catch(''),
  trustedAuthorAssociations: z.string().catch('OWNER,MEMBER'),
  reviewTargetPrs: z.boolean().catch(true),
  maxPrsPerRun: z.number().catch(3),
  maxReviewsPerDay: z.number().catch(20),
  maxReviewsPerPr: z.number().catch(5),
  cleanupForkBranches: z.boolean().catch(true),
  branchRetentionDays: z.number().catch(30),
  autoResolveConflicts: z.boolean().catch(true),
  conflictMaxFiles: z.number().catch(3),
  conflictMaxHunks: z.number().catch(8),
  conflictProtectedPaths: z
    .string()
    .catch('src/consensus/,src/script/,src/validation.cpp'),
  pollIntervalSeconds: z.number().catch(120),

  // Optional Discord-compatible HTTPS webhook notifications
  webhookUrl: z.string().catch(''),
  postReviewWebhookUrl: z.string().catch(''),
  webhookTimeoutS: z.number().catch(10),
})

export type BotStore = z.infer<typeof storeSchema>

export const storeJson = FileHelper.json(
  { base: sdk.volumes.startos, subpath: 'store.json' },
  storeSchema,
)
