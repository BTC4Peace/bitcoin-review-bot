import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'

export const storeSchema = z.looseObject({
  apiKey: z.string().catch(''),
  targetRepoUrl: z.string().catch(''),
  targetBranch: z.string().catch('master'),
  upstreamRepoUrl: z.string().catch('https://github.com/bitcoin/bitcoin.git'),
  upstreamBranch: z.string().catch('master'),
  qaAssetsUrl: z.string().catch('https://github.com/bitcoin-core/qa-assets.git'),
  pollIntervalS: z.number().catch(3600),
  forkTierAWeight: z.number().catch(0.6),
  ephyraEnabled: z.boolean().catch(true),
  aflEnabled: z.boolean().catch(true),
  honggfuzzEnabled: z.boolean().catch(true),
  libfuzzerEnabled: z.boolean().catch(true),
  valgrindReplayEnabled: z.boolean().catch(true),
  slotDurationS: z.number().catch(900),
  replayIntervalSlots: z.number().catch(4),
  ephyraTestsPerSlot: z.number().catch(2000),
  ephyraFailuresCap: z.number().catch(5),
  fuzzCores: z.number().catch(2),
  buildJobs: z.number().catch(4),
  linkJobs: z.number().catch(2),
  ccacheMaxGb: z.number().catch(40),
  maxRamGb: z.number().catch(12),
  minHostFreeRamGb: z.number().catch(12),
  fuzzRssLimitMb: z.number().catch(4096),
  auditWorkerPollS: z.number().catch(5),
  webhookUrl: z.string().catch(''),
  webhookTimeoutS: z.number().catch(10),
  llmEnabled: z.boolean().catch(false),
  llmBackend: z
    .enum(['deepseek_api', 'openai_compat', 'agy_cli'])
    .catch('deepseek_api'),
  llmModel: z.string().catch('deepseek-reasoner'),
  llmApiUrl: z.string().catch('https://api.deepseek.com/chat/completions'),
  llmApiKey: z.string().catch(''),
  geminiApiKey: z.string().catch(''),
  llmMaxRounds: z.number().catch(8),
  llmMaxUsd: z.number().catch(3),
  llmFlatRoundsStop: z.number().catch(2),
  llmMinBalance: z.number().catch(1),
  llmMinQuota5h: z.number().catch(0.6),
  llmMinQuotaWeekly: z.number().catch(0.3),
  llmUseG1Credits: z.boolean().catch(false),
  llmDailyScheduleEnabled: z.boolean().catch(false),
  llmDailyHourUtc: z.number().catch(4),
})

export type FuzzLabStore = z.infer<typeof storeSchema>

export const storeJson = FileHelper.json(
  { base: sdk.volumes.startos, subpath: 'store.json' },
  storeSchema,
)
