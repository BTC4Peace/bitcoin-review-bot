import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'

export const storeSchema = z.looseObject({
  apiKey: z.string().catch(''),
  upstreamUrl: z.string().catch('https://github.com/bitcoin/bitcoin.git'),
  ragTopK: z.number().catch(5),
  triageMinConfidence: z.number().catch(0.8),
  dynamicEnabled: z.boolean().catch(true),
  buildJobs: z.number().catch(8),
  ccacheMaxGb: z.number().catch(80),
  functionalJobs: z.number().catch(6),
  functionalScope: z.enum(['candidate', 'full']).catch('candidate'),
  flakeRuns: z.number().catch(10),
  unitRuns: z.number().catch(5),
  fuzzEnabled: z.boolean().catch(true),
  fuzzJobs: z.number().catch(2),
  fuzzRssLimitMb: z.number().catch(4096),
  fuzzSeconds: z.number().catch(180),
  fuzzDeepSeconds: z.number().catch(300),
  dynamicTimeoutS: z.number().catch(3600),
  mutationEnabled: z.boolean().catch(true),
  tsanEnabled: z.boolean().catch(false),
  tsanCtestJobs: z.number().catch(2),
  tsanFunctionalJobs: z.number().catch(1),
  clangTidyEnabled: z.boolean().catch(true),
  altMacroProbesEnabled: z.boolean().catch(true),
  compileMatrixEnabled: z.boolean().catch(false),
  valgrindFuzzEnabled: z.boolean().catch(true),
  valgrindNewSeedsOnly: z.boolean().catch(true),
  fuzzCoverageEnabled: z.boolean().catch(true),
  idleFuzzEnabled: z.boolean().catch(true),
  reproVerifyEnabled: z.boolean().catch(true),
  maxWorkerRamGb: z.number().catch(28),
  minHostFreeRamGb: z.number().catch(12),
  webhookUrl: z.string().catch(''),
  webhookTimeoutS: z.number().catch(10),
})

export type WorkerStore = z.infer<typeof storeSchema>

export const storeJson = FileHelper.json(
  { base: sdk.volumes.startos, subpath: 'store.json' },
  storeSchema,
)
