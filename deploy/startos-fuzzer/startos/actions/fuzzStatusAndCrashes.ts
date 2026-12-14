import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const STATUS_TIMEOUT_MS = 30_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

export const fuzzStatusAndCrashes = sdk.Action.withoutInput(
  'fuzz-status-and-crashes',

  async () => ({
    name: i18n('Fuzz Status & Private Crashes'),
    description: i18n(
      'Inspect live fuzzing status, active SHA/override, engine states, 60/40 Tier A/B stats, and private crash records in /data/crashes/.',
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
      { imageId: 'bitcoin-fuzz-lab' },
      sdk.Mounts.of(),
      'fuzz-status-and-crashes',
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
              'def get_json(path):',
              '    req = urllib.request.Request(f"http://127.0.0.1:8790{path}", headers=headers, method="GET")',
              '    try:',
              '        with urllib.request.urlopen(req, timeout=15) as resp:',
              '            return json.loads(resp.read().decode("utf-8", "replace"))',
              '    except urllib.error.HTTPError as exc:',
              '        body = exc.read().decode("utf-8", "replace")',
              '        print(f"HTTP {exc.code}: {body}", file=sys.stderr)',
              '        sys.exit(1)',
              'status_data = get_json("/v1/status")',
              'crashes_data = get_json("/v1/crashes")',
              'print(json.dumps({"status": status_data, "private_crashes": crashes_data}, indent=2))',
            ].join('\n'),
          ],
          {
            env: apiKey ? { FUZZ_LAB_API_KEY: apiKey } : {},
            timeout: STATUS_TIMEOUT_MS,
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
      title: i18n('Fuzz Status & Private Crashes'),
      message: i18n(
        'Retrieved live Bitcoin Fuzz Lab status and private crash records.',
      ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'fuzz-lab-status.json',
      },
    }
  },
)
