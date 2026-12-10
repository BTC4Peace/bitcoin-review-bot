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
  clearBuild: Value.toggle({
    name: i18n('Clear Primary Build Directory (/data/build)'),
    default: true,
  }),
  clearFuzzBuild: Value.toggle({
    name: i18n('Clear Fuzz Build Directory (/data/build-fuzz)'),
    default: true,
  }),
  clearCcache: Value.toggle({
    name: i18n('Clear ccache Directory (/data/ccache)'),
    default: true,
  }),
  clearFuzzCorpora: Value.toggle({
    name: i18n('Clear Cached Fuzz Seed Corpora (/data/fuzz_corpora)'),
    default: false,
  }),
  clearTsanBuild: Value.toggle({
    name: i18n('Clear TSan Build Directory (/data/build-tsan)'),
    default: false,
  }),
  clearNowalletBuild: Value.toggle({
    name: i18n('Clear No-Wallet Build Directory (/data/build-nowallet)'),
    default: false,
  }),
  clearGccBuild: Value.toggle({
    name: i18n('Clear GCC Build Directory (/data/build-gcc)'),
    default: false,
  }),
  clearFuzzNosanBuild: Value.toggle({
    name: i18n('Clear Fuzz-NoSan Build Directory (/data/build-fuzz-nosan)'),
    default: false,
  }),
  clearValgrindBuild: Value.toggle({
    name: i18n('Clear Valgrind Fuzz Build Directory (/data/build-valgrind)'),
    default: false,
  }),
  clearCovBuild: Value.toggle({
    name: i18n('Clear Coverage Fuzz Build Directory (/data/build-cov)'),
    default: false,
  }),
  clearFuzzDiscovered: Value.toggle({
    name: i18n('Clear Discovered Fuzz Seeds (/data/fuzz_discovered)'),
    default: false,
  }),
  clearMutation: Value.toggle({
    name: i18n('Clear Mutation Workspace (/data/mutation)'),
    default: false,
  }),
})

export const clearBuildCache = sdk.Action.withInput(
  'clear-build-cache',

  async () => ({
    name: i18n('Clear Dynamic Build Cache'),
    description: i18n(
      'Delete selected dynamic build, fuzz build, ccache, or seed corpora directories via POST /v1/dynamic/clear-cache.',
    ),
    warning: i18n(
      'Clearing /data/build, /data/build-fuzz, or /data/ccache forces subsequent PRs to recompile affected targets.',
    ),
    allowedStatuses: 'only-running',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => ({
    clearBuild: true,
    clearFuzzBuild: true,
    clearCcache: true,
    clearFuzzCorpora: false,
    clearTsanBuild: false,
    clearNowalletBuild: false,
    clearGccBuild: false,
    clearFuzzNosanBuild: false,
    clearValgrindBuild: false,
    clearCovBuild: false,
    clearFuzzDiscovered: false,
    clearMutation: false,
  }),

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    const apiKey = store?.apiKey?.trim() || ''

    const payloadJson = JSON.stringify({
      clear_build: input.clearBuild,
      clear_fuzz_build: input.clearFuzzBuild,
      clear_ccache: input.clearCcache,
      clear_fuzz_corpora: input.clearFuzzCorpora,
      clear_tsan_build: input.clearTsanBuild,
      clear_nowallet_build: input.clearNowalletBuild,
      clear_gcc_build: input.clearGccBuild,
      clear_fuzz_nosan_build: input.clearFuzzNosanBuild,
      clear_valgrind_build: input.clearValgrindBuild,
      clear_cov_build: input.clearCovBuild,
      clear_fuzz_discovered: input.clearFuzzDiscovered,
      clear_mutation: input.clearMutation,
    })

    let output = ''
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-audit-worker' },
      sdk.Mounts.of(),
      'clear-build-cache',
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
              'data = os.environ.get("WORKER_CLEAR_PAYLOAD", "{}").encode("utf-8")',
              'req = urllib.request.Request("http://127.0.0.1:8787/v1/dynamic/clear-cache", data=data, headers=headers, method="POST")',
              'try:',
              '    with urllib.request.urlopen(req, timeout=45) as resp:',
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
              WORKER_CLEAR_PAYLOAD: payloadJson,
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
      title: i18n('Dynamic Build Cache Cleared'),
      message: i18n('Cleared selected build caches via /v1/dynamic/clear-cache.'),
      result: {
        type: 'multiline',
        value: output,
        copyable: true,
        qr: false,
        masked: false,
        filename: 'worker-clear-cache.json',
      },
    }
  },
)
