import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const DRY_RUN_SUBMIT_TIMEOUT_MS = 60_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

const inputSpec = InputSpec.of({
  mode: Value.select({
    name: i18n('Dry-Run Suite Mode'),
    description: i18n(
      'Choose whether to benchmark all enabled Phase 3 suites or only suites triggered by the commit diff.',
    ),
    default: 'full',
    values: {
      full: i18n('Full Phase 3 Benchmark (All Enabled Suites)'),
      auto: i18n('Auto (Diff-Scoped Suites Only)'),
    },
  }),
  commitSha: Value.text({
    name: i18n('Commit SHA (optional)'),
    description: i18n(
      'Optional upstream commit SHA to benchmark (7-40 hex chars). Leave blank to auto-pick the latest upstream C++ merge commit.',
    ),
    required: false,
    default: null,
    masked: false,
    placeholder: 'Leave blank for latest upstream C++ merge',
  }),
})

export const runDynamicDryRun = sdk.Action.withInput(
  'run-dynamic-dry-run',

  async () => ({
    name: i18n('Run Dynamic Dry-Run'),
    description: i18n(
      'Queue a zero-LLM dynamic test benchmark directly on the worker via POST /v1/dynamic/dry-run to verify suite completion and wall-clock timings within your configured timeouts.',
    ),
    warning: null,
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => ({
    mode: 'full' as const,
    commitSha: null,
  }),

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''
    const commitSha = (input.commitSha ?? '').trim()

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-audit-worker' },
      sdk.Mounts.of(),
      'run-dynamic-dry-run',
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
              'payload = {"mode": os.environ.get("DRY_RUN_MODE", "full").strip() or "full"}',
              'sha = os.environ.get("DRY_RUN_SHA", "").strip()',
              'if sha:',
              '    payload["commit_sha"] = sha',
              'req = urllib.request.Request(',
              '    "http://127.0.0.1:8787/v1/dynamic/dry-run",',
              '    data=json.dumps(payload).encode("utf-8"),',
              '    headers=headers,',
              '    method="POST",',
              ')',
              'try:',
              '    with urllib.request.urlopen(req, timeout=50) as resp:',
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
            env: {
              ...(apiKey ? { WORKER_API_KEY: apiKey } : {}),
              DRY_RUN_MODE: input.mode,
              DRY_RUN_SHA: commitSha,
            },
            timeout: DRY_RUN_SUBMIT_TIMEOUT_MS,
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
      title: i18n('Dynamic Dry-Run Queued'),
      message: i18n(
        'Queued zero-LLM dynamic dry-run via /v1/dynamic/dry-run. Watch worker logs or Check Worker Health & Index for live progress and per-suite timings.',
      ),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'worker-dry-run.json',
      },
    }
  },
)
