import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const CLEAR_TIMEOUT_MS = 60_000

function toText(value: string | Buffer | null | undefined): string {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  return ''
}

const inputSpec = InputSpec.of({
  clearEphyraBuild: Value.toggle({
    name: i18n('Clear Ephyra Builds (/data/build_ephyra_*)'),
    default: false,
  }),
  clearFuzzNosanBuild: Value.toggle({
    name: i18n('Clear libFuzzer-nosan Build (/data/build_fuzz_nosan)'),
    default: true,
  }),
  clearFuzzSanBuild: Value.toggle({
    name: i18n('Clear libFuzzer-san Build (/data/build_fuzz_san)'),
    default: true,
  }),
  clearAflBuild: Value.toggle({
    name: i18n('Clear AFL++ Builds (/data/build_afl*)'),
    default: false,
  }),
  clearHfuzzBuild: Value.toggle({
    name: i18n('Clear Honggfuzz Build (/data/build_hfuzz)'),
    default: false,
  }),
  clearValgrindBuild: Value.toggle({
    name: i18n('Clear Valgrind Build (/data/build_valgrind)'),
    default: false,
  }),
  clearCcache: Value.toggle({
    name: i18n('Clear ccache (/data/ccache)'),
    default: false,
  }),
  clearWork: Value.toggle({
    name: i18n('Clear Engine Workspaces (/data/work)'),
    default: false,
  }),
  clearQaAssets: Value.toggle({
    name: i18n('Clear Cached QA Assets (/data/qa-assets)'),
    default: false,
  }),
  clearCrashes: Value.toggle({
    name: i18n('Clear Private Crash Vault (/data/crashes)'),
    default: false,
  }),
  clearCustomHarnesses: Value.toggle({
    name: i18n('Clear Promoted Custom Harnesses (/data/harnesses/custom)'),
    default: false,
  }),
})

export const clearCache = sdk.Action.withInput(
  'clear-cache',

  async () => ({
    name: i18n('Clear Fuzz Lab Cache'),
    description: i18n(
      'Delete selected build directories, ccache, workspaces, or corpora via POST /v1/cache/clear (crashes and custom harnesses are preserved by default).',
    ),
    warning: i18n(
      'Clearing builds or ccache forces affected engines to recompile on the next cycle.',
    ),
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => ({
    clearEphyraBuild: false,
    clearFuzzNosanBuild: true,
    clearFuzzSanBuild: true,
    clearAflBuild: false,
    clearHfuzzBuild: false,
    clearValgrindBuild: false,
    clearCcache: false,
    clearWork: false,
    clearQaAssets: false,
    clearCrashes: false,
    clearCustomHarnesses: false,
  }),

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''

    const payloadJson = JSON.stringify({
      clear_ephyra_build: input.clearEphyraBuild,
      clear_fuzz_nosan_build: input.clearFuzzNosanBuild,
      clear_fuzz_san_build: input.clearFuzzSanBuild,
      clear_afl_build: input.clearAflBuild,
      clear_hfuzz_build: input.clearHfuzzBuild,
      clear_valgrind_build: input.clearValgrindBuild,
      clear_ccache: input.clearCcache,
      clear_work: input.clearWork,
      clear_qa_assets: input.clearQaAssets,
      clear_crashes: input.clearCrashes,
      clear_custom_harnesses: input.clearCustomHarnesses,
    })

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-fuzz-lab' },
      sdk.Mounts.of(),
      'clear-cache',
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
              'data = os.environ.get("CLEAR_PAYLOAD", "{}").encode("utf-8")',
              'req = urllib.request.Request("http://127.0.0.1:8790/v1/cache/clear", data=data, headers=headers, method="POST")',
              'try:',
              '    with urllib.request.urlopen(req, timeout=45) as resp:',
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
              CLEAR_PAYLOAD: payloadJson,
            },
            timeout: CLEAR_TIMEOUT_MS,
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
      title: i18n('Fuzz Lab Cache Cleared'),
      message: i18n('Cleared selected directories via POST /v1/cache/clear.'),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'fuzz-lab-clear-cache.json',
      },
    }
  },
)
