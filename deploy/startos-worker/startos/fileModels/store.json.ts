import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'

export const storeSchema = z.looseObject({
  apiKey: z.string().catch(''),
  upstreamUrl: z.string().catch('https://github.com/bitcoin/bitcoin.git'),
  ragTopK: z.number().catch(5),
  triageMinConfidence: z.number().catch(0.8),
})

export type WorkerStore = z.infer<typeof storeSchema>

export const storeJson = FileHelper.json(
  { base: sdk.volumes.startos, subpath: 'store.json' },
  storeSchema,
)
