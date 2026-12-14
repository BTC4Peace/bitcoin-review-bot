import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const CREDITS_TIMEOUT_MS = 30_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const checkCredits = sdk.Action.withoutInput(
  'check-credits',

  async () => ({
    name: i18n('Check LLM Credits & Quotas'),
    description: i18n(
      'Run a zero-token credit and quota check for the configured Part 2 LLM backend via GET /v1/credits.',
    ),
    warning: null,
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  async ({ effects }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''

    let output = ''
    let ok = false
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-fuzz-lab' },
      sdk.Mounts.of(),
      'check-credits',
      async (sub) => {
        const res = await sub.exec(
          [
            'python3',
            '-c',
            [
              'import json, os, sys, urllib.error, urllib.request',
              'headers = {}',
              'tok = os.environ.get("FUZZ_LAB_API_KEY", "").strip()',
              'if tok:',
              '    headers["Authorization"] = f"Bearer {tok}"',
              'req = urllib.request.Request("http://127.0.0.1:8790/v1/credits", headers=headers, method="GET")',
              'try:',
              '    with urllib.request.urlopen(req, timeout=20) as resp:',
              '        body = resp.read().decode("utf-8", "replace")',
              'except urllib.error.HTTPError as exc:',
              '    body = exc.read().decode("utf-8", "replace")',
              '    print(f"HTTP {exc.code}: {body}", file=sys.stderr)',
              '    sys.exit(2)',
              'parsed = json.loads(body)',
              'print(json.dumps(parsed, indent=2))',
              'sys.exit(0 if parsed.get("ok") else 1)',
            ].join('\n'),
          ],
          {
            env: apiKey ? { FUZZ_LAB_API_KEY: apiKey } : {},
            timeout: CREDITS_TIMEOUT_MS,
          },
        )
        ok = res.exitCode === 0
        const stdout = toText(res.stdout).trim()
        const stderr = toText(res.stderr).trim()
        output =
          [stdout, stderr].filter(Boolean).join('\n\n') ||
          `Exit code: ${res.exitCode}`
        if (res.exitCode === 2) {
          throw new Error(output)
        }
      },
    )

    return {
      version: '1',
      title: i18n('LLM Credits & Quotas'),
      message: ok
        ? i18n('Configured LLM backend credits and quotas are above floor.')
        : i18n(
            'Configured LLM backend is disabled, unavailable, or below credit/quota floor.',
          ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'fuzz-lab-credits.json',
      },
    }
  },
)
