import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const REINDEX_TIMEOUT_MS = 30_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const rebuildIndex = sdk.Action.withoutInput(
  'rebuild-index',

  async () => ({
    name: i18n('Rebuild Historical Bug Index'),
    description: i18n(
      'Trigger an atomic rebuild of the FAISS vector index from the bundled historical bug dataset via POST /v1/reindex.',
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
      'rebuild-index',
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
              'req = urllib.request.Request("http://127.0.0.1:8787/v1/reindex", data=b"{}", headers=headers, method="POST")',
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
              '    if parsed.get("status") == "error":',
              '        sys.exit(1)',
              'except Exception:',
              '    print(body, file=sys.stderr)',
              '    sys.exit(1)',
            ].join('\n'),
          ],
          {
            env: apiKey ? { WORKER_API_KEY: apiKey } : {},
            timeout: REINDEX_TIMEOUT_MS,
          },
        )
        const stdout = toText(res.stdout).trim()
        const stderr = toText(res.stderr).trim()
        output = [stdout, stderr].filter(Boolean).join('\n\n') || `Exit code: ${res.exitCode}`
        if (res.exitCode !== 0) {
          throw new Error(output)
        }
      },
    )

    return {
      version: '1',
      title: i18n('Historical Bug Index Rebuild'),
      message: i18n('Triggered FAISS index rebuild via /v1/reindex.'),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'worker-reindex.json',
      },
    }
  },
)
