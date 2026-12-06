import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import {
  buildDaemonEnv,
  hasRequiredCredentials,
  hasRequiredRepoConfig,
} from '../configBuilder'
import { i18n } from '../i18n'

const CHECK_CREDITS_TIMEOUT_MS = 60_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const checkCredits = sdk.Action.withoutInput(
  'check-credits',

  async () => ({
    name: i18n('Check AI Credits & Quotas'),
    description: i18n(
      'Query live DeepSeek balance and Antigravity (agy) 5-hour / weekly quotas for all configured LLMs without spending any tokens.',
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
        i18n('Configure Credentials before checking AI credits and quotas.'),
      )
    }
    if (!hasRequiredRepoConfig(store)) {
      throw new Error(
        i18n(
          'Configure Pipeline & Sync before checking AI credits and quotas.',
        ),
      )
    }

    const mounts = sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    })

    let output = ''
    let ready = false
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-review-bot' },
      mounts,
      'check-credits',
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
            'check-credits',
            '--all',
          ],
          {
            env: {
              ...buildDaemonEnv(store),
              PYTHONUNBUFFERED: '1',
            },
            timeout: CHECK_CREDITS_TIMEOUT_MS,
          },
        )
        ready = res.exitCode === 0
        const stdout = toText(res.stdout).trim()
        const stderr = toText(res.stderr).trim()
        const parts = [stdout, stderr].filter(Boolean)
        if (res.exitCode !== 0 && res.exitCode !== 1) {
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
      title: i18n('AI Credits & Quotas'),
      message: ready
        ? i18n('All required LLM backends passed credit and quota checks.')
        : i18n(
            'One or more LLM backends are below floor or unavailable (audits paused).',
          ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'ai-credits.txt',
      },
    }
  },
)
