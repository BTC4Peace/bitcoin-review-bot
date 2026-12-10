import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const WARMUP_TIMEOUT_MS = 30_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const warmUpBuild = sdk.Action.withoutInput(
  'warm-up-build',

  async () => ({
    name: i18n('Warm Up Dynamic Build'),
    description: i18n(
      'Trigger multi-stage background compilation of upstream Bitcoin Core (/data/build, /data/build-fuzz, /data/build-fuzz-nosan, /data/build-valgrind, /data/build-tsan, /data/build-nowallet, and /data/build-gcc) with ccache via POST /v1/dynamic/warmup.',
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
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-audit-worker' },
      sdk.Mounts.of(),
      'warm-up-build',
      async (sub) => {
        const res = await sub.exec(
          [
            'python3',
            '-c',
            [
              'import json, os, sys, urllib.error, urllib.request',
              'headers = {"Content-Type": "application/json"}',
              'tok = os.environ.get("WORKER_API_KEY", "").strip()',
              'if tok:',
              '    headers["Authorization"] = f"Bearer {tok}"',
              'req = urllib.request.Request("http://127.0.0.1:8787/v1/dynamic/warmup", data=b"{}", headers=headers, method="POST")',
              'try:',
              '    with urllib.request.urlopen(req, timeout=20) as resp:',
              '        body = resp.read().decode("utf-8", "replace")',
              'except urllib.error.HTTPError as exc:',
              '    body = exc.read().decode("utf-8", "replace")',
              '    print(f"HTTP {exc.code}: {body}", file=sys.stderr)',
              '    sys.exit(1)',
              'try:',
              '    parsed = json.loads(body)',
              '    print(json.dumps(parsed, indent=2))',
              'except Exception:',
              '    print(body, file=sys.stderr)',
              '    sys.exit(1)',
            ].join('\n'),
          ],
          {
            env: apiKey ? { WORKER_API_KEY: apiKey } : {},
            timeout: WARMUP_TIMEOUT_MS,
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
      title: i18n('Dynamic Build Warm-Up'),
      message: i18n(
        'Triggered background dynamic build warm-up via /v1/dynamic/warmup.',
      ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'worker-warmup.json',
      },
    }
  },
)
