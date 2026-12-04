import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import {
  buildDaemonEnv,
  hasRequiredCredentials,
  hasRequiredRepoConfig,
} from '../configBuilder'
import { i18n } from '../i18n'

export const runDryRun = sdk.Action.withoutInput(
  'run-dry-run',

  async () => ({
    name: i18n('Run Dry-Run Check'),
    description: i18n(
      'Execute sync-upstream --dry-run to verify git sync, GitHub auth, and pending queue without spending AI tokens or opening PRs.',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  async ({ effects }) => {
    const store = await storeJson.read().once()
    if (!store || !hasRequiredCredentials(store)) {
      throw new Error(
        i18n('Configure Credentials before running a dry-run check.'),
      )
    }
    if (!hasRequiredRepoConfig(store)) {
      throw new Error(
        i18n('Configure Pipeline & Sync before running a dry-run check.'),
      )
    }

    const mounts = sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    })

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-review-bot' },
      mounts,
      'dry-run-check',
      async (sub) => {
        const res = await sub.exec(
          [
            '/usr/local/bin/entrypoint.sh',
            'python3',
            '-m',
            'bitcoin_review_bot',
            '--config',
            '/data/config.toml',
            'sync-upstream',
            '--dry-run',
          ],
          { env: buildDaemonEnv(store) },
        )
        const stdout = typeof res.stdout === 'string' ? res.stdout : ''
        const stderr = typeof res.stderr === 'string' ? res.stderr : ''
        output = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n\n')
        if (!output) {
          output = `Exit code: ${res.exitCode}`
        }
      },
    )

    return {
      version: '1',
      title: i18n('Dry-Run Output'),
      message: i18n('Completed sync-upstream --dry-run.'),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'dry-run.log',
      },
    }
  },
)
