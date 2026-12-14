import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const OVERRIDE_TIMEOUT_MS = 30_000
const SHA_40_PATTERN = /^[0-9a-fA-F]{40}$/

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

const inputSpec = InputSpec.of({
  action: Value.select({
    name: i18n('Override Action'),
    description: i18n(
      'Pin fuzzing temporarily to a specific PR, branch, or commit SHA via POST /v1/override, or cancel an active override.',
    ),
    default: 'start',
    values: {
      start: i18n('Start / Update Override'),
      cancel: i18n('Cancel Active Override'),
    },
  }),
  refType: Value.select({
    name: i18n('Reference Type'),
    default: 'pr',
    values: {
      pr: i18n('Pull Request Number'),
      branch: i18n('Branch Name'),
      sha: i18n('Commit SHA (40-hex)'),
    },
  }),
  ref: Value.text({
    name: i18n('PR Number, Branch, or Commit SHA'),
    description: i18n(
      'Required when starting an override (e.g. 42, my-branch, or a 40-hex commit SHA). Ignored on cancel.',
    ),
    required: false,
    default: null,
    masked: false,
    placeholder: '42',
  }),
  durationS: Value.number({
    name: i18n('Override Duration (seconds)'),
    description: i18n(
      'Auto-revert back to configured target branch after this duration (60 to 86400).',
    ),
    required: true,
    default: 3600,
    integer: true,
    min: 60,
    max: 86400,
  }),
})

export const fuzzSpecificRef = sdk.Action.withInput(
  'fuzz-specific-ref',

  async () => ({
    name: i18n('Fuzz Specific PR / Branch / SHA'),
    description: i18n(
      'Temporarily focus fuzzing on a specific PR, branch, or 40-hex commit SHA via POST /v1/override, or cancel back to default target branch.',
    ),
    warning: null,
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => ({
    action: 'start' as const,
    refType: 'pr' as const,
    ref: null,
    durationS: 3600,
  }),

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''
    const refVal = (input.ref ?? '').trim()

    let payload: Record<string, unknown>
    if (input.action === 'cancel') {
      payload = { action: 'cancel' }
    } else {
      if (!refVal) {
        throw new Error(
          i18n(
            'PR number, branch, or 40-hex SHA is required to start override.',
          ),
        )
      }
      if (input.refType === 'pr' && !/^[1-9][0-9]*$/.test(refVal)) {
        throw new Error(i18n('PR number must be a positive integer.'))
      }
      if (input.refType === 'sha' && !SHA_40_PATTERN.test(refVal)) {
        throw new Error(i18n('Commit SHA must be a 40-character hex string.'))
      }
      if (
        input.refType === 'branch' &&
        (refVal.startsWith('-') || /\s/.test(refVal) || refVal.includes('..'))
      ) {
        throw new Error(i18n('Invalid git branch name.'))
      }
      payload = {
        action: 'start',
        ref_type: input.refType,
        ref: refVal,
        duration_s: Math.max(60, Math.min(86400, Math.trunc(input.durationS))),
      }
    }

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-fuzz-lab' },
      sdk.Mounts.of(),
      'fuzz-specific-ref',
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
              'data = os.environ.get("OVERRIDE_PAYLOAD", "{}").encode("utf-8")',
              'req = urllib.request.Request("http://127.0.0.1:8790/v1/override", data=data, headers=headers, method="POST")',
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
              OVERRIDE_PAYLOAD: JSON.stringify(payload),
            },
            timeout: OVERRIDE_TIMEOUT_MS,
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
      title:
        input.action === 'cancel'
          ? i18n('Override Cancelled')
          : i18n('Override Scheduled'),
      message:
        input.action === 'cancel'
          ? i18n('Cancelled target override via POST /v1/override.')
          : i18n('Submitted target override via POST /v1/override.'),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'fuzz-lab-override.json',
      },
    }
  },
)
