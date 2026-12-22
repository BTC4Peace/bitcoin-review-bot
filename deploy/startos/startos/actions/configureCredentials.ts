import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { usesDeepseekBackend } from '../configBuilder'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

function normalizePem(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  if (trimmed.includes('-----BEGIN ')) {
    return trimmed.replace(/\\n/g, '\n').replace(/\r\n/g, '\n').trim()
  }
  try {
    const decoded = Buffer.from(trimmed.replace(/\s+/g, ''), 'base64')
      .toString('utf8')
      .trim()
    if (decoded.includes('-----BEGIN ')) {
      return decoded.replace(/\r\n/g, '\n').trim()
    }
  } catch {
    // Fall through to validation error below
  }
  throw new Error(
    'Invalid GitHub App private key: paste either the raw PEM (or \\n-escaped PEM) or base64-encoded PEM.',
  )
}

const inputSpec = InputSpec.of({
  ghToken: Value.text({
    name: i18n('GitHub Token (GH_TOKEN)'),
    description: i18n(
      'Personal Access Token for pushing mirror branches to your fork repo. Leave blank to keep saved token.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'github_pat_... or ghp_...',
  }),
  deepseekApiKey: Value.text({
    name: i18n('DeepSeek API Key'),
    description: i18n(
      'API key for deepseek-v4-pro (only required if a pipeline role uses DeepSeek API). Leave blank to keep saved key.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'sk-...',
  }),
  appClientId: Value.text({
    name: i18n('GitHub App Client ID'),
    description: i18n(
      'GitHub App client ID used to open and comment on PRs.',
    ),
    required: true,
    default: null,
    masked: false,
    placeholder: 'Iv23li...',
  }),
  githubAppPem: Value.text({
    name: i18n('GitHub App Private Key (.pem)'),
    description: i18n(
      'Full PEM contents (raw or base64-encoded). Leave blank to keep saved key.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'Base64-encoded PEM or -----BEGIN RSA PRIVATE KEY-----...',
  }),
  geminiApiKey: Value.text({
    name: i18n('Gemini API Key (optional)'),
    description: i18n(
      'Optional GEMINI_API_KEY for non-interactive agy auth. Leave blank to use Google account OAuth or keep saved key.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'AIza... (optional)',
  }),
})

export const configureCredentials = sdk.Action.withInput(
  'configure-credentials',

  async () => ({
    name: i18n('Configure Credentials'),
    description: i18n(
      'Set GitHub PAT, DeepSeek API key, GitHub App Client ID, and GitHub App private key (.pem). Leave secret fields blank to keep existing values.',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  // Never echo saved secrets back into the UI form
  async () => {
    const existing = await storeJson.read().once()
    return existing?.appClientId ? { appClientId: existing.appClientId } : null
  },

  async ({ effects, input }) => {
    const existing = await storeJson.read().once()
    const ghToken = (input.ghToken ?? '').trim() || existing?.ghToken || ''
    const deepseekApiKey =
      (input.deepseekApiKey ?? '').trim() || existing?.deepseekApiKey || ''
    const appClientId = input.appClientId.trim()
    const newPemRaw = (input.githubAppPem ?? '').trim()
    const githubAppPem = newPemRaw
      ? normalizePem(newPemRaw)
      : existing?.githubAppPem || ''
    const geminiApiKey =
      (input.geminiApiKey ?? '').trim() || existing?.geminiApiKey || ''

    const requiresDeepseek = usesDeepseekBackend(existing)
    if (
      !ghToken ||
      (requiresDeepseek && !deepseekApiKey) ||
      !appClientId ||
      !githubAppPem
    ) {
      throw new Error(
        requiresDeepseek
          ? i18n(
              'Missing required credentials: GH_TOKEN, DeepSeek API Key, GitHub App Client ID, and GitHub App private key (.pem) must all be set.',
            )
          : i18n(
              'Missing required credentials: GH_TOKEN, GitHub App Client ID, and GitHub App private key (.pem) must all be set.',
            ),
      )
    }

    await storeJson.merge(effects, {
      ghToken,
      deepseekApiKey,
      appClientId,
      githubAppPem,
      geminiApiKey,
    })

    return {
      version: '1',
      title: i18n('Credentials Saved'),
      message: i18n(
        'Credentials updated in encrypted StartOS storage. Restart the service if already running.',
      ),
      result: null,
    }
  },
)
