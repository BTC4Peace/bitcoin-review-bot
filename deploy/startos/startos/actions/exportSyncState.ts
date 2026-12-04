import { sdk } from '../sdk'
import { i18n } from '../i18n'

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const exportSyncState = sdk.Action.withoutInput(
  'export-sync-state',

  async () => ({
    name: i18n('Export Sync State'),
    description: i18n(
      'View, copy, or download /data/work/direct_sync_state.json for backup or migrating to another machine.',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  async ({ effects }) => {
    const mounts = sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: true,
    })

    let content = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-review-bot' },
      mounts,
      'export-sync-state',
      async (sub) => {
        const res = await sub.exec([
          '/bin/bash',
          '-c',
          'test -f /data/work/direct_sync_state.json && cat /data/work/direct_sync_state.json',
        ])
        if (res.exitCode !== 0) {
          throw new Error(
            i18n(
              'No sync state file found at /data/work/direct_sync_state.json yet.',
            ),
          )
        }
        content = toText(res.stdout).trim()
      },
    )

    if (!content) {
      throw new Error(
        i18n(
          'No sync state file found at /data/work/direct_sync_state.json yet.',
        ),
      )
    }

    try {
      content = JSON.stringify(JSON.parse(content), null, 2) + '\n'
    } catch {
      // Return raw contents if non-JSON
    }

    return {
      version: '1',
      title: i18n('Sync State Export'),
      message: i18n('Contents of /data/work/direct_sync_state.json.'),
      result: {
        type: 'multiline',
        value: content,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'direct_sync_state.json',
      },
    }
  },
)
