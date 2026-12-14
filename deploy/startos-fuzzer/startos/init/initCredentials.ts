import { randomBytes } from 'node:crypto'
import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'

export const initCredentials = sdk.setupOnInit(async (effects, kind) => {
  if (kind === 'install') {
    await storeJson.merge(effects, {})
  }

  const existing = await storeJson.read().once()
  const apiKey = existing?.apiKey?.trim() || ''

  if (!apiKey) {
    await storeJson.merge(effects, {
      apiKey: randomBytes(32).toString('hex'),
    })
  }
})
