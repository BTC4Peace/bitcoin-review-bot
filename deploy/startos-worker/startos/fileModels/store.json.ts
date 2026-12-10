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
  flakeRuns: z.number().catch(10),
  unitRuns: z.number().catch(5),
  fuzzEnabled: z.boolean().catch(true),
  fuzzSeconds: z.number().catch(60),
  fuzzDeepSeconds: z.number().catch(180),
  dynamicTimeoutS: z.number().catch(3600),
  mutationEnabled: z.boolean().catch(true),
  tsanEnabled: z.boolean().catch(true),
  clangTidyEnabled: z.boolean().catch(true),
  compileMatrixEnabled: z.boolean().catch(true),
  valgrindFuzzEnabled: z.boolean().catch(true),
  fuzzCoverageEnabled: z.boolean().catch(true),
  idleFuzzEnabled: z.boolean().catch(true),
})

export type WorkerStore = z.infer<typeof storeSchema>

export const storeJson = FileHelper.json(
  { base: sdk.volumes.startos, subpath: 'store.json' },
  storeSchema,
)
