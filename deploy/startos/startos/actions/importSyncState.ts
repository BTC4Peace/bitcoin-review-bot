import { sdk } from '../sdk'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

function parseStateJson(raw: string): string {
  const trimmed = raw.trim()
  let text = trimmed
  if (!trimmed.startsWith('{')) {
    try {
      text = Buffer.from(trimmed.replace(/\s+/g, ''), 'base64').toString('utf8').trim()
    } catch {
      throw new Error(
        i18n('Invalid JSON: expected a JSON object matching direct_sync_state.json.'),
      )
    }
  }
  const parsed: unknown = JSON.parse(text)
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(
      i18n('Invalid JSON: expected a JSON object matching direct_sync_state.json.'),
    )
  }
  return JSON.stringify(parsed, null, 2) + '\n'
}

const inputSpec = InputSpec.of({
  stateJson: Value.text({
    name: i18n('Sync State JSON'),
    description: i18n('Paste the full contents of direct_sync_state.json.'),
    required: true,
    default: null,
    masked: false,
    placeholder: '{"last_seen_sha": "...", ...} or base64-encoded JSON',
  }),
})

export const importSyncState = sdk.Action.withInput(
  'import-sync-state',

  async () => ({
    name: i18n('Import Sync State'),
    description: i18n(
      'Paste direct_sync_state.json from another machine (e.g. Windows) to migrate cleanly with zero duplicate PRs.',
    ),
    warning: i18n(
      'This overwrites /data/work/direct_sync_state.json inside the service volume.',
    ),
    allowedStatuses: 'only-stopped',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => null,

  async ({ effects, input }) => {
    const normalized = parseStateJson(input.stateJson)
    const mounts = sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    })

    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-review-bot' },
      mounts,
      'import-sync-state',
      async (sub) => {
        await sub.execFail(
          [
            '/bin/bash',
            '-c',
            [
              'set -euo pipefail',
              'if [ "$(id -u)" = "0" ]; then',
              '  if [ -d /data ] && [ ! -L /data ] && [ "$(stat -c %u /data)" = "0" ]; then chown bot:bot /data; fi',
              '  if [ -e /data/work ] && [ ! -L /data/work ] && [ "$(stat -c %u /data/work)" = "0" ]; then chown -R bot:bot /data/work; fi',
              '  exec gosu bot /bin/bash -c \'set -euo pipefail; umask 077; mkdir -p /data/work; tmp="$(mktemp /data/work/.direct_sync_state.json.XXXXXX)"; printf "%s" "$STATE_PAYLOAD" > "$tmp"; mv -f "$tmp" /data/work/direct_sync_state.json\'',
              'fi',
              'umask 077; mkdir -p /data/work; tmp="$(mktemp /data/work/.direct_sync_state.json.XXXXXX)"; printf "%s" "$STATE_PAYLOAD" > "$tmp"; mv -f "$tmp" /data/work/direct_sync_state.json',
            ].join('\n'),
          ],
          { env: { STATE_PAYLOAD: normalized } },
        )
      },
    )

    return {
      version: '1',
      title: i18n('Sync State Imported'),
      message: i18n('Saved /data/work/direct_sync_state.json successfully.'),
      result: null,
    }
  },
)
