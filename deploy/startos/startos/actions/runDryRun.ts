import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import {
  buildDaemonEnv,
  hasRequiredCredentials,
  hasRequiredRepoConfig,
} from '../configBuilder'
import { i18n } from '../i18n'

const DRY_RUN_TIMEOUT_MS = 3_600_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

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

    const workerReady = Boolean(hasWorkerPublic && bridgeAddr)
    if (!workerReady && !store.workerFailOpen) {
      throw new Error(
        i18n(
          'Install and start Bitcoin Audit Worker (>= 0.1.0:0) first, or enable Audit Worker Fail-Open in Configure Pipeline & Sync.',
        ),
      )
    }

    const workerOpts = workerReady
      ? {
          workerUrl: `http://${bridgeAddr}`,
          workerTokenFile: '/run/audit-worker/credentials.json',
        }
      : undefined

    let mounts = sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    })
    if (workerReady) {
      mounts = mounts.mountDependency({
        dependencyId: 'bitcoin-audit-worker',
        volumeId: 'public',
        subpath: null,
        mountpoint: '/run/audit-worker',
        readonly: true,
      })
    }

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
            '-u',
            '-m',
            'bitcoin_review_bot',
            '--config',
            '/data/config.toml',
            'sync-upstream',
            '--dry-run',
          ],
          {
            env: {
              ...buildDaemonEnv(store, workerOpts),
              PYTHONUNBUFFERED: '1',
            },
            timeout: DRY_RUN_TIMEOUT_MS,
          },
        )
        const stdout = toText(res.stdout).trim()
        const stderr = toText(res.stderr).trim()
        const parts = [stdout, stderr].filter(Boolean)
        if (res.exitCode !== 0) {
          const statusBits = [`Exit code: ${res.exitCode}`]
          if (res.exitSignal) statusBits.push(`signal: ${res.exitSignal}`)
          if (res.timedOutAfter !== null) {
            statusBits.push(`timed out after ${res.timedOutAfter}ms`)
          }
          parts.push(statusBits.join(', '))
        }
        output = parts.join('\n\n') || `Exit code: ${res.exitCode}`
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
