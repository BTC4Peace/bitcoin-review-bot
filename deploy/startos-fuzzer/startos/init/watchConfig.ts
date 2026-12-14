import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { configureFuzzer } from '../actions/configureFuzzer'
import { i18n } from '../i18n'

export const watchConfig = sdk.setupOnInit(async (effects, kind) => {
  if (kind === 'install') {
    await storeJson.merge(effects, {})
  }

  const targetRepoUrl = await storeJson
    .read((s) => s.targetRepoUrl.trim())
    .const(effects)

  if (!targetRepoUrl) {
    await sdk.action.createOwnTask(effects, configureFuzzer, 'critical', {
      reason: i18n(
        'Configure Target Repository URL before starting Bitcoin Fuzz Lab',
      ),
    })
  }
})
