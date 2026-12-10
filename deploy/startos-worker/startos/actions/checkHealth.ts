import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const HEALTH_TIMEOUT_MS = 15_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const checkHealth = sdk.Action.withoutInput(
  'check-health',

  async () => ({
    name: i18n('Check Worker Health & Index'),
    description: i18n(
      'Query live /v1/health status including RAG index readiness, dynamic sanitizer/TSan/fuzz/compile-matrix build state, idle fuzzer status, ccache usage, advertised suites, and clone status.',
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
    let ready = false

    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-audit-worker' },
      sdk.Mounts.of(),
      'check-health',
      async (sub) => {
        const res = await sub.exec(
          [
            'python3',
            '-c',
            [
              'import json, os, sys, urllib.error, urllib.request',
              'headers = {}',
              'tok = os.environ.get("WORKER_API_KEY", "").strip()',
              'if tok:',
              '    headers["Authorization"] = f"Bearer {tok}"',
              'req = urllib.request.Request("http://127.0.0.1:8787/v1/health", headers=headers)',
              'try:',
              '    with urllib.request.urlopen(req, timeout=10) as resp:',
              '        body = resp.read().decode("utf-8", "replace")',
              'except urllib.error.HTTPError as exc:',
              '    body = exc.read().decode("utf-8", "replace")',
              'try:',
              '    parsed = json.loads(body)',
              '    print(json.dumps(parsed, indent=2))',
              '    sys.exit(0 if parsed.get("ready") else 1)',
              'except Exception:',
              '    print(body)',
              '    sys.exit(1)',
            ].join('\n'),
          ],
          {
            env: apiKey ? { WORKER_API_KEY: apiKey } : {},
            timeout: HEALTH_TIMEOUT_MS,
          },
        )
        ready = res.exitCode === 0
        const stdout = toText(res.stdout).trim()
        const stderr = toText(res.stderr).trim()
        output = [stdout, stderr].filter(Boolean).join('\n\n') || `Exit code: ${res.exitCode}`
      },
    )

    return {
      version: '1',
      title: i18n('Worker Health & Index'),
      message: ready
        ? i18n('Worker is ready.')
        : i18n('Worker is not ready yet.'),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'worker-health.json',
      },
    }
  },
)
