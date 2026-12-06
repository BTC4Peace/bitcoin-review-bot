import { sdk } from './sdk'
import { storeJson } from './fileModels/store.json'

export const setInterfaces = sdk.setupInterfaces(async ({ effects }) => {
  const apiKey = await storeJson.read((s) => s.apiKey).const(effects)
  if (!apiKey) {
    return []
  }

  const workerMulti = sdk.MultiHost.of(effects, 'worker-api')
  await workerMulti.bindPort(8787, {
    protocol: 'http',
    proxy: {
      auth: {
        type: 'bearer',
        tokens: [apiKey],
        realm: null,
      },
    },
  })

  return []
})
