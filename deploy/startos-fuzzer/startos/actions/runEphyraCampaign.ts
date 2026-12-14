import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const CAMPAIGN_TIMEOUT_MS = 30_000
const TARGET_NAME_PATTERN = /^[A-Za-z0-9_.-]{1,128}$/

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

const inputSpec = InputSpec.of({
  subsystem: Value.text({
    name: i18n('Target Subsystem (optional)'),
    description: i18n(
      'Subsystem name (e.g. cluster_mempool). Leave blank to auto-select from uncovered fork-diff code.',
    ),
    required: false,
    default: null,
    masked: false,
    placeholder: 'Auto-select from fork-diff if blank',
  }),
  backend: Value.select({
    name: i18n('Author Backend Override'),
    default: 'default',
    values: {
      default: i18n('Use Configured Default Backend'),
      deepseek_api: i18n('DeepSeek API'),
      openai_compat: i18n('OpenAI-Compatible HTTPS API'),
      agy_cli: i18n('Antigravity CLI (agy)'),
    },
  }),
  force: Value.toggle({
    name: i18n('Force Run'),
    description: i18n(
      'Bypass non-critical cooldowns (credit/quota gates and worker preemption still apply).',
    ),
    default: false,
  }),
})

export const runEphyraCampaign = sdk.Action.withInput(
  'run-ephyra-campaign',

  async () => ({
    name: i18n('Run Ephyra LLM Campaign'),
    description: i18n(
      'Trigger an opt-in bounded Part 2 LLM Ephyra harness hill-climbing campaign via POST /v1/campaign/run.',
    ),
    warning: null,
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => ({
    subsystem: null,
    backend: 'default' as const,
    force: false,
  }),

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''
    const subsystem = (input.subsystem ?? '').trim()

    if (
      subsystem &&
      (!TARGET_NAME_PATTERN.test(subsystem) ||
        subsystem === '.' ||
        subsystem === '..' ||
        subsystem.startsWith('-'))
    ) {
      throw new Error(i18n('Invalid subsystem name.'))
    }

    const payload = {
      subsystem,
      backend: input.backend === 'default' ? '' : input.backend,
      force: input.force,
    }

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-fuzz-lab' },
      sdk.Mounts.of(),
      'run-ephyra-campaign',
      async (sub) => {
        const res = await sub.exec(
          [
            'python3',
            '-c',
            [
              'import json, os, sys, urllib.error, urllib.request',
              'headers = {"Content-Type": "application/json"}',
              'tok = os.environ.get("FUZZ_LAB_API_KEY", "").strip()',
              'if tok:',
              '    headers["Authorization"] = f"Bearer {tok}"',
              'data = os.environ.get("CAMPAIGN_PAYLOAD", "{}").encode("utf-8")',
              'req = urllib.request.Request("http://127.0.0.1:8790/v1/campaign/run", data=data, headers=headers, method="POST")',
              'try:',
              '    with urllib.request.urlopen(req, timeout=20) as resp:',
              '        body = resp.read().decode("utf-8", "replace")',
              'except urllib.error.HTTPError as exc:',
              '    body = exc.read().decode("utf-8", "replace")',
              '    print(f"HTTP {exc.code}: {body}", file=sys.stderr)',
              '    sys.exit(1)',
              'print(json.dumps(json.loads(body), indent=2))',
            ].join('\n'),
          ],
          {
            env: {
              ...(apiKey ? { FUZZ_LAB_API_KEY: apiKey } : {}),
              CAMPAIGN_PAYLOAD: JSON.stringify(payload),
            },
            timeout: CAMPAIGN_TIMEOUT_MS,
          },
        )
        const stdout = toText(res.stdout).trim()
        const stderr = toText(res.stderr).trim()
        output =
          [stdout, stderr].filter(Boolean).join('\n\n') ||
          `Exit code: ${res.exitCode}`
        if (res.exitCode !== 0) {
          throw new Error(output)
        }
      },
    )

    return {
      version: '1',
      title: i18n('Ephyra LLM Campaign Triggered'),
      message: i18n(
        'Submitted Part 2 Ephyra LLM campaign request via POST /v1/campaign/run.',
      ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'ephyra-campaign.json',
      },
    }
  },
)
