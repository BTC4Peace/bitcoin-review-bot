import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const HTTPS_URL_PATTERN = /^https:\/\/[^\s/$.?#].[^\s]*$/i

const BACKEND_CHOICES = {
  deepseek_api: i18n('DeepSeek API'),
  openai_compat: i18n('OpenAI-Compatible HTTPS API'),
  agy_cli: i18n('Antigravity CLI (agy)'),
} as const

const inputSpec = InputSpec.of({
  llmEnabled: Value.toggle({
    name: i18n('Enable Part 2 LLM Ephyra Author'),
    description: i18n(
      'Keep OFF for 100% zero-LLM continuous fuzzing. Enable only for bounded opt-in Ephyra harness hill-climbing.',
    ),
    default: false,
  }),
  llmBackend: Value.select({
    name: i18n('LLM Author Backend'),
    default: 'deepseek_api',
    values: BACKEND_CHOICES,
  }),
  llmModel: Value.text({
    name: i18n('LLM Model Name'),
    required: true,
    default: 'deepseek-reasoner',
    masked: false,
  }),
  llmApiUrl: Value.text({
    name: i18n('LLM API Base / Completions URL'),
    description: i18n('HTTPS endpoint used by deepseek_api or openai_compat.'),
    required: true,
    default: 'https://api.deepseek.com/chat/completions',
    masked: false,
  }),
  llmApiKey: Value.text({
    name: i18n('LLM API Key (optional)'),
    description: i18n(
      'API key for deepseek_api or openai_compat. Leave blank to keep saved key.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'Leave blank to keep saved API key',
  }),
  geminiApiKey: Value.text({
    name: i18n('Gemini API Key for agy (optional)'),
    description: i18n(
      'Optional GEMINI_API_KEY for non-interactive agy CLI execution. Leave blank to keep saved key.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'Leave blank to keep saved key',
  }),
  llmMaxRounds: Value.number({
    name: i18n('Max Campaign Hill-Climb Rounds'),
    required: true,
    default: 8,
    integer: true,
    min: 1,
    max: 32,
  }),
  llmMaxUsd: Value.number({
    name: i18n('Max Campaign USD Spend Cap'),
    required: true,
    default: 3,
    integer: false,
    min: 0.05,
    max: 100,
  }),
  llmFlatRoundsStop: Value.number({
    name: i18n('Early-Stop Flat Rounds'),
    description: i18n(
      'Stop early after this many consecutive rounds with zero new failures and <0.5% coverage gain.',
    ),
    required: true,
    default: 2,
    integer: true,
    min: 1,
    max: 10,
  }),
  llmMinBalance: Value.number({
    name: i18n('Min DeepSeek Balance Floor (USD)'),
    required: true,
    default: 1,
    integer: false,
    min: 0,
    max: 10000,
  }),
  llmMinQuota5h: Value.number({
    name: i18n('Min Antigravity 5h Quota Fraction'),
    required: true,
    default: 0.6,
    integer: false,
    min: 0,
    max: 1,
  }),
  llmMinQuotaWeekly: Value.number({
    name: i18n('Min Antigravity Weekly Quota Fraction'),
    required: true,
    default: 0.3,
    integer: false,
    min: 0,
    max: 1,
  }),
  llmUseG1Credits: Value.toggle({
    name: i18n('Allow Antigravity Paid AI Credits'),
    description: i18n(
      'Keep OFF to prevent spending paid personal AI credits when subscription quota is low.',
    ),
    default: false,
  }),
  llmDailyScheduleEnabled: Value.toggle({
    name: i18n('Enable Daily Scheduled LLM Campaign'),
    default: false,
  }),
  llmDailyHourUtc: Value.number({
    name: i18n('Daily Campaign Hour (UTC)'),
    required: true,
    default: 4,
    integer: true,
    min: 0,
    max: 23,
  }),
})

export const configureLlmAuthor = sdk.Action.withInput(
  'configure-llm-author',

  async () => ({
    name: i18n('Configure LLM Harness Author'),
    description: i18n(
      'Configure optional Part 2 bounded LLM Ephyra harness hill-climbing (disabled by default), backends, API keys, and spend/quota caps.',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => {
    const s = await storeJson.read().once()
    if (!s) return null
    return {
      llmEnabled: s.llmEnabled,
      llmBackend: s.llmBackend,
      llmModel: s.llmModel,
      llmApiUrl: s.llmApiUrl,
      llmMaxRounds: s.llmMaxRounds,
      llmMaxUsd: s.llmMaxUsd,
      llmFlatRoundsStop: s.llmFlatRoundsStop,
      llmMinBalance: s.llmMinBalance,
      llmMinQuota5h: s.llmMinQuota5h,
      llmMinQuotaWeekly: s.llmMinQuotaWeekly,
      llmUseG1Credits: s.llmUseG1Credits,
      llmDailyScheduleEnabled: s.llmDailyScheduleEnabled,
      llmDailyHourUtc: s.llmDailyHourUtc,
    }
  },

  async ({ effects, input }) => {
    const llmApiUrl = input.llmApiUrl.trim()
    if (!HTTPS_URL_PATTERN.test(llmApiUrl)) {
      throw new Error(i18n('LLM API URL must be a valid https:// URL.'))
    }

    const existing = await storeJson.read().once()
    const llmApiKey =
      (input.llmApiKey ?? '').trim() || existing?.llmApiKey || ''
    const geminiApiKey =
      (input.geminiApiKey ?? '').trim() || existing?.geminiApiKey || ''

    await storeJson.merge(effects, {
      llmEnabled: input.llmEnabled,
      llmBackend: input.llmBackend,
      llmModel: input.llmModel.trim() || 'deepseek-reasoner',
      llmApiUrl,
      llmApiKey,
      geminiApiKey,
      llmMaxRounds: Math.max(1, Math.min(32, Math.trunc(input.llmMaxRounds))),
      llmMaxUsd: Math.max(0.05, Math.min(100, Number(input.llmMaxUsd))),
      llmFlatRoundsStop: Math.max(
        1,
        Math.min(10, Math.trunc(input.llmFlatRoundsStop)),
      ),
      llmMinBalance: Math.max(0, Math.min(10000, Number(input.llmMinBalance))),
      llmMinQuota5h: Math.max(0, Math.min(1, Number(input.llmMinQuota5h))),
      llmMinQuotaWeekly: Math.max(
        0,
        Math.min(1, Number(input.llmMinQuotaWeekly)),
      ),
      llmUseG1Credits: input.llmUseG1Credits,
      llmDailyScheduleEnabled: input.llmDailyScheduleEnabled,
      llmDailyHourUtc: Math.max(
        0,
        Math.min(23, Math.trunc(input.llmDailyHourUtc)),
      ),
    })

    return {
      version: '1',
      title: i18n('LLM Harness Author Updated'),
      message: i18n(
        'Part 2 LLM harness author settings saved. Restart the service if already running to apply changes.',
      ),
      result: null,
    }
  },
)
