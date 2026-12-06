import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const HTTPS_URL_PATTERN = /^https:\/\/[^\s/$.?#].[^\s]*$/i

const inputSpec = InputSpec.of({
  upstreamUrl: Value.text({
    name: i18n('Default Upstream Git URL'),
    description: i18n(
      'HTTPS git repository URL used as the default clone source.',
    ),
    required: true,
    default: 'https://github.com/bitcoin/bitcoin.git',
    masked: false,
  }),
  ragTopK: Value.number({
    name: i18n('Default RAG Top-K Matches'),
    description: i18n(
      'Maximum historical bug matches returned per /v1/analyze request (1 to 20).',
    ),
    required: true,
    default: 5,
    integer: true,
    min: 1,
    max: 20,
  }),
  triageMinConfidence: Value.number({
    name: i18n('RAG Triage Min Confidence'),
    description: i18n(
      'Minimum triage confidence threshold when indexing bugs.jsonl (0.0 to 1.0).',
    ),
    required: true,
    default: 0.8,
    integer: false,
    min: 0,
    max: 1,
  }),
})

export const configureWorker = sdk.Action.withInput(
  'configure-worker',

  async () => ({
    name: i18n('Configure Worker'),
    description: i18n(
      'Set the default upstream git URL, RAG top-K limit, and historical bug triage confidence threshold.',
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
      upstreamUrl: s.upstreamUrl,
      ragTopK: s.ragTopK,
      triageMinConfidence: s.triageMinConfidence,
    }
  },

  async ({ effects, input }) => {
    const upstreamUrl = input.upstreamUrl.trim()
    if (!HTTPS_URL_PATTERN.test(upstreamUrl)) {
      throw new Error(
        i18n('Default Upstream Git URL must be a valid https:// URL.'),
      )
    }

    const ragTopK = Math.max(1, Math.min(20, Math.trunc(input.ragTopK)))
    const triageMinConfidence = Math.max(
      0,
      Math.min(1, Number(input.triageMinConfidence)),
    )

    await storeJson.merge(effects, {
      upstreamUrl,
      ragTopK,
      triageMinConfidence,
    })

    return {
      version: '1',
      title: i18n('Worker Configuration Updated'),
      message: i18n('Worker settings saved.'),
      result: null,
    }
  },
)
