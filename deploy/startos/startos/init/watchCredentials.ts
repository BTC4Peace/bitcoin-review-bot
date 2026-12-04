import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { configureCredentials } from '../actions/configureCredentials'
import { configureBot } from '../actions/configureBot'
import {
  hasRequiredCredentials,
  hasRequiredRepoConfig,
} from '../configBuilder'
import { i18n } from '../i18n'

export const watchCredentials = sdk.setupOnInit(async (effects, kind) => {
  if (kind === 'install') {
    await storeJson.merge(effects, {})
  }

  const state = await storeJson
    .read((s) => ({
      hasCreds: hasRequiredCredentials(s),
      hasRepos: hasRequiredRepoConfig(s),
    }))
    .const(effects)

  if (!state || !state.hasCreds) {
    await sdk.action.createOwnTask(effects, configureCredentials, 'critical', {
      reason: i18n('Configure credentials before starting Bitcoin Review Bot'),
    })
  }

  if (!state || !state.hasRepos) {
    await sdk.action.createOwnTask(effects, configureBot, 'critical', {
      reason: i18n(
        'Configure target and fork repositories before starting Bitcoin Review Bot',
      ),
    })
  }
})
