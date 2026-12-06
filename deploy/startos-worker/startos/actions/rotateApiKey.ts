import { randomBytes } from 'node:crypto'
import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { writePublicCredentials } from '../fileModels/publicCredentials.json'
import { i18n } from '../i18n'

export const rotateApiKey = sdk.Action.withoutInput(
  'rotate-api-key',

  async () => ({
    name: i18n('Rotate Worker API Key'),
    description: i18n(
      'Generate a fresh 64-hex Bearer token, update public/credentials.json atomically, and refresh the bridge interface.',
    ),
    warning: i18n(
      'Dependent services such as Bitcoin Review Bot must be restarted to load the new Bearer token.',
    ),
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  async ({ effects }) => {
    const newApiKey = randomBytes(32).toString('hex')
    await writePublicCredentials(effects, newApiKey)
    await storeJson.merge(effects, { apiKey: newApiKey })

    return {
      version: '1',
      title: i18n('Worker API Key Rotated'),
      message: i18n(
        'Generated a new Bearer token and updated public/credentials.json atomically. Restart dependent services if already running.',
      ),
      result: null,
    }
  },
)
