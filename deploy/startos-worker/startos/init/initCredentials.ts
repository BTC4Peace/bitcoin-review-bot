import { randomBytes } from 'node:crypto'
import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import {
  publicCredentialsJson,
  writePublicCredentials,
} from '../fileModels/publicCredentials.json'

export const initCredentials = sdk.setupOnInit(async (effects, kind) => {
  if (kind === 'install') {
    await storeJson.merge(effects, {})
  }

  const existing = await storeJson.read().once()
  let apiKey = existing?.apiKey?.trim() || ''

  if (!apiKey) {
    apiKey = randomBytes(32).toString('hex')
    await storeJson.merge(effects, { apiKey })
  }

  const publicCreds = await publicCredentialsJson.read().once()
  if (
    !publicCreds ||
    publicCreds.apiKey !== apiKey ||
    kind === 'install' ||
    kind === 'restore'
  ) {
    await writePublicCredentials(effects, apiKey)
  }
})
