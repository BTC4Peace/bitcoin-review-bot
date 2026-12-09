import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'

export const storeSchema = z.looseObject({
  apiKey: z.string().catch(''),
  upstreamUrl: z.string().catch('https://github.com/bitcoin/bitcoin.git'),
  ragTopK: z.number().catch(5),
  triageMinConfidence: z.number().catch(0.8),
  dynamicEnabled: z.boolean().catch(true),
  buildJobs: z.number().catch(8),
  ccacheMaxGb: z.number().catch(50),
  functionalJobs: z.number().catch(6),
  flakeRuns: z.number().catch(10),
  unitRuns: z.number().catch(5),
  fuzzEnabled: z.boolean().catch(true),
  fuzzSeconds: z.number().catch(30),
  dynamicTimeoutS: z.number().catch(2400),
})

export type WorkerStore = z.infer<typeof storeSchema>

export const storeJson = FileHelper.json(
  { base: sdk.volumes.startos, subpath: 'store.json' },
  storeSchema,
)
