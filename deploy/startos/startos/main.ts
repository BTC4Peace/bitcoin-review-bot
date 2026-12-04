import { i18n } from './i18n'
import { sdk } from './sdk'
import { storeJson } from './fileModels/store.json'
import {
  buildDaemonEnv,
  hasRequiredCredentials,
  hasRequiredRepoConfig,
} from './configBuilder'

export const main = sdk.setupMain(async ({ effects }) => {
  console.info(i18n('Starting Bitcoin Review Bot'))

  const store = await storeJson.read().const(effects)
  if (!store || !hasRequiredCredentials(store) || !hasRequiredRepoConfig(store)) {
    return sdk.Daemons.of(effects)
  }

  const botSub = sdk.SubContainer.of(
    effects,
    { imageId: 'bitcoin-review-bot' },
    sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    }),
    'bitcoin-review-bot-sub',
  )

  return sdk.Daemons.of(effects).addDaemon('primary', {
    subcontainer: botSub,
    exec: {
      command: sdk.useEntrypoint(),
      env: buildDaemonEnv(store),
    },
    ready: {
      display: i18n('Review Bot Daemon'),
      fn: async () => {
        const check = await botSub.exec([
          '/bin/bash',
          '-c',
          'test -f /data/config.toml && test -f /data/secrets/github-app.pem',
        ])
        if (check.exitCode === 0) {
          return {
            result: 'success',
            message: i18n('Bitcoin Review Bot is running'),
          }
        }
        return {
          result: 'loading',
          message: i18n('Waiting for Bitcoin Review Bot configuration'),
        }
      },
      gracePeriod: 15_000,
    },
    requires: [],
  })
})
