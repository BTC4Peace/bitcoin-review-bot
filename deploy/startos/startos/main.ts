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

  const hasWorkerPublic = await sdk
    .getServiceManifest(effects, 'bitcoin-audit-worker', (m) =>
      Boolean(m?.volumes.includes('public')),
    )
    .const()

  const bridgeAddr = hasWorkerPublic
    ? await sdk.host
        .getBridgeAddress(effects, {
          packageId: 'bitcoin-audit-worker',
          hostId: 'worker-api',
          internalPort: 8787,
          ssl: false,
        })
        .const()
    : null

  if (!hasWorkerPublic || !bridgeAddr) {
    const waitingSub = sdk.SubContainer.of(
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
      subcontainer: waitingSub,
      exec: {
        command: [
          '/bin/bash',
          '-c',
          'trap "exit 0" TERM INT; while true; do sleep 5 & wait $!; done',
        ],
        env: {},
      },
      ready: {
        display: i18n('Review Bot Daemon'),
        fn: async () => ({
          result: 'loading',
          message: i18n(
            'Waiting for Bitcoin Audit Worker (>= 0.1.0:0) with public volume...',
          ),
        }),
        gracePeriod: 15_000,
      },
      requires: [],
    })
  }

  const botSub = sdk.SubContainer.of(
    effects,
    { imageId: 'bitcoin-review-bot' },
    sdk.Mounts.of()
      .mountVolume({
        volumeId: 'main',
        subpath: null,
        mountpoint: '/data',
        readonly: false,
      })
      .mountDependency({
        dependencyId: 'bitcoin-audit-worker',
        volumeId: 'public',
        subpath: null,
        mountpoint: '/run/audit-worker',
        readonly: true,
      }),
    'bitcoin-review-bot-sub',
  )

  return sdk.Daemons.of(effects).addDaemon('primary', {
    subcontainer: botSub,
    exec: {
      command: sdk.useEntrypoint(),
      env: buildDaemonEnv(store, {
        workerUrl: `http://${bridgeAddr}`,
        workerTokenFile: '/run/audit-worker/credentials.json',
      }),
    },
    ready: {
      display: i18n('Review Bot Daemon'),
      fn: async () => {
        const check = await botSub.exec([
          '/bin/bash',
          '-c',
          'test -f /data/config.toml && test -f /run/secrets/github-app.pem && pgrep -u bot -f "bitcoin_review_bot.*sync-upstream" >/dev/null',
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
