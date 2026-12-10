import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const FUZZ_STATUS_TIMEOUT_MS = 30_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

const inputSpec = InputSpec.of({
  action: Value.select({
    name: i18n('Idle Fuzzer Action'),
    description: i18n(
      'Inspect idle fuzzer status and private /data/fuzz_crashes/, or start/stop idle-time fuzzing.',
    ),
    default: 'status',
    values: {
      status: i18n('Inspect Status & Private Crashes'),
      start: i18n('Start / Resume Idle Fuzzer'),
      stop: i18n('Pause / Stop Idle Fuzzer'),
    },
  }),
})

export const fuzzStatusAndCrashes = sdk.Action.withInput(
  'fuzz-status-and-crashes',

  async () => ({
    name: i18n('Fuzz Status & Private Crashes'),
    description: i18n(
      'Inspect idle-time master fuzzer metrics, discovered corpus seed counts, and strictly private local crash artifacts in /data/fuzz_crashes/.',
    ),
    warning: null,
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => ({
    action: 'status' as const,
  }),

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-audit-worker' },
      sdk.Mounts.of(),
      'fuzz-status-and-crashes',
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
              'action = os.environ.get("WORKER_IDLE_ACTION", "status").strip() or "status"',
              'def call(path, method="GET", data=None):',
              '    req = urllib.request.Request(f"http://127.0.0.1:8787{path}", data=data, headers=headers, method=method)',
              '    try:',
              '        with urllib.request.urlopen(req, timeout=15) as resp:',
              '            return json.loads(resp.read().decode("utf-8", "replace"))',
              '    except urllib.error.HTTPError as exc:',
              '        body = exc.read().decode("utf-8", "replace")',
              '        print(f"HTTP {exc.code}: {body}", file=sys.stderr)',
              '        sys.exit(1)',
              'idle_res = call("/v1/dynamic/fuzz/idle", method="POST", data=json.dumps({"action": action}).encode("utf-8"))',
              'crashes_res = call("/v1/dynamic/fuzz/crashes", method="GET")',
              'print(json.dumps({"idle_fuzzer": idle_res, "private_crashes": crashes_res}, indent=2))',
            ].join('\n'),
          ],
          {
            env: {
              ...(apiKey ? { WORKER_API_KEY: apiKey } : {}),
              WORKER_IDLE_ACTION: input.action,
            },
            timeout: FUZZ_STATUS_TIMEOUT_MS,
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
        'Retrieved idle fuzzer status and private local crash records.',
      ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'worker-fuzz-status.json',
      },
    }
  },
)
