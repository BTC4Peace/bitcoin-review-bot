import { i18n } from './i18n'
import { sdk } from './sdk'
import { storeJson } from './fileModels/store.json'

export const main = sdk.setupMain(async ({ effects }) => {
  console.info(i18n('Starting Bitcoin Audit Worker'))

  const store = await storeJson.read().const(effects)
  if (!store || !store.apiKey.trim()) {
    return sdk.Daemons.of(effects)
  }

  const workerSub = sdk.SubContainer.of(
    effects,
    { imageId: 'bitcoin-audit-worker' },
    sdk.Mounts.of()
      .mountVolume({
        volumeId: 'main',
        subpath: null,
        mountpoint: '/data',
        readonly: false,
      })
      .mountVolume({
        volumeId: 'public',
        subpath: null,
        mountpoint: '/run/worker-public',
        readonly: true,
      }),
    'bitcoin-audit-worker-sub',
  )

  const buildJobs = Math.max(1, Math.min(64, Math.trunc(store.buildJobs)))
  const ccacheMaxGb = Math.max(5, Math.min(500, Math.trunc(store.ccacheMaxGb)))
  const functionalJobs = Math.max(
    1,
    Math.min(32, Math.trunc(store.functionalJobs)),
  )
  const flakeRuns = Math.max(1, Math.min(50, Math.trunc(store.flakeRuns)))
  const unitRuns = Math.max(1, Math.min(50, Math.trunc(store.unitRuns)))
  const fuzzJobs = Math.max(1, Math.min(16, Math.trunc(store.fuzzJobs)))
  const fuzzRssLimitMb = Math.max(
    512,
    Math.min(16384, Math.trunc(store.fuzzRssLimitMb)),
  )
  const fuzzSeconds = Math.max(5, Math.min(300, Math.trunc(store.fuzzSeconds)))
  const fuzzDeepSeconds = Math.max(
    5,
    Math.min(600, Math.trunc(store.fuzzDeepSeconds)),
  )
  const dynamicTimeoutS = Math.max(
    120,
    Math.min(10800, Math.trunc(store.dynamicTimeoutS)),
  )
  const tsanCtestJobs = Math.max(
    1,
    Math.min(16, Math.trunc(store.tsanCtestJobs)),
  )
  const tsanFunctionalJobs = Math.max(
    1,
    Math.min(8, Math.trunc(store.tsanFunctionalJobs)),
  )
  const maxWorkerRamGb = Math.max(
    0,
    Math.min(512, Math.trunc(store.maxWorkerRamGb)),
  )
  const minHostFreeRamGb = Math.max(
    0,
    Math.min(256, Math.trunc(store.minHostFreeRamGb)),
  )
  const webhookTimeoutS = Math.max(
    1,
    Math.min(30, Math.trunc(store.webhookTimeoutS)),
  )
  const webhookUrl = store.webhookUrl.trim()

  return sdk.Daemons.of(effects).addDaemon('worker-api', {
    subcontainer: workerSub,
    exec: {
      command: sdk.useEntrypoint(),
      env: {
        WORKER_HOST: '0.0.0.0',
        WORKER_PORT: '8787',
        WORKER_AUTH_MODE: 'bearer',
        WORKER_TOKEN_FILE: '/run/worker-public/credentials.json',
        WORKER_CLONE_DIR: '/data/clone',
        WORKER_RAG_INDEX_DIR: '/data/rag_index',
        WORKER_DEFAULT_REPO_URL:
          store.upstreamUrl.trim() || 'https://github.com/bitcoin/bitcoin.git',
        WORKER_RAG_TOP_K: String(
          Math.max(1, Math.min(20, Math.trunc(store.ragTopK))),
        ),
        WORKER_TRIAGE_MIN_CONFIDENCE: String(store.triageMinConfidence),
        WORKER_DYNAMIC_ENABLED: store.dynamicEnabled ? 'true' : 'false',
        WORKER_WORKTREE_DIR: '/data/worktrees/dynamic',
        WORKER_BUILD_DIR: '/data/build',
        WORKER_FUZZ_BUILD_DIR: '/data/build-fuzz',
        WORKER_CCACHE_DIR: '/data/ccache',
        WORKER_FUZZ_CORPORA_DIR: '/data/fuzz_corpora',
        WORKER_TMP_DIR: '/data/tmp',
        WORKER_TSAN_BUILD_DIR: '/data/build-tsan',
        WORKER_TSAN_LIBCXX_DIR: '/opt/tsan-libcxx',
        WORKER_NOWALLET_BUILD_DIR: '/data/build-nowallet',
        WORKER_GCC_BUILD_DIR: '/data/build-gcc',
        WORKER_FUZZ_NOSAN_BUILD_DIR: '/data/build-fuzz-nosan',
        WORKER_VALGRIND_BUILD_DIR: '/data/build-valgrind',
        WORKER_COV_BUILD_DIR: '/data/build-cov',
        WORKER_FUZZ_DISCOVERED_DIR: '/data/fuzz_discovered',
        WORKER_FUZZ_CRASHES_DIR: '/data/fuzz_crashes',
        WORKER_MUTATION_DIR: '/data/mutation',
        WORKER_BUILD_JOBS: String(buildJobs),
        WORKER_LINK_JOBS: '2',
        WORKER_CCACHE_MAX_GB: String(ccacheMaxGb),
        WORKER_CTEST_JOBS: String(buildJobs),
        WORKER_UNIT_RUNS: String(unitRuns),
        WORKER_FUNCTIONAL_JOBS: String(functionalJobs),
        WORKER_FUNCTIONAL_SCOPE: store.functionalScope,
        WORKER_FLAKE_RUNS: String(flakeRuns),
        WORKER_FUZZ_ENABLED: store.fuzzEnabled ? 'true' : 'false',
        WORKER_FUZZ_JOBS: String(fuzzJobs),
        WORKER_FUZZ_RSS_LIMIT_MB: String(fuzzRssLimitMb),
        WORKER_FUZZ_SECONDS: String(fuzzSeconds),
        WORKER_FUZZ_DEEP_SECONDS: String(fuzzDeepSeconds),
        WORKER_DYNAMIC_TIMEOUT_S: String(dynamicTimeoutS),
        WORKER_MUTATION_ENABLED: store.mutationEnabled ? 'true' : 'false',
        WORKER_TSAN_ENABLED: store.tsanEnabled ? 'true' : 'false',
        WORKER_TSAN_CTEST_JOBS: String(tsanCtestJobs),
        WORKER_TSAN_FUNCTIONAL_JOBS: String(tsanFunctionalJobs),
        WORKER_CLANG_TIDY_ENABLED: store.clangTidyEnabled ? 'true' : 'false',
        WORKER_ALT_MACRO_PROBES_ENABLED: store.altMacroProbesEnabled
          ? 'true'
          : 'false',
        WORKER_COMPILE_MATRIX_ENABLED: store.compileMatrixEnabled
          ? 'true'
          : 'false',
        WORKER_VALGRIND_FUZZ_ENABLED: store.valgrindFuzzEnabled
          ? 'true'
          : 'false',
        WORKER_VALGRIND_NEW_SEEDS_ONLY: store.valgrindNewSeedsOnly
          ? 'true'
          : 'false',
        WORKER_FUZZ_COVERAGE_ENABLED: store.fuzzCoverageEnabled
          ? 'true'
          : 'false',
        WORKER_IDLE_FUZZ_ENABLED: store.idleFuzzEnabled ? 'true' : 'false',
        WORKER_REPRO_VERIFY_ENABLED: store.reproVerifyEnabled
          ? 'true'
          : 'false',
        WORKER_MAX_RAM_GB: String(maxWorkerRamGb),
        WORKER_MIN_HOST_FREE_RAM_GB: String(minHostFreeRamGb),
        WORKER_STARTUP_WARMUP_DELAY_S: '30',
        WORKER_WEBHOOK_TIMEOUT_S: String(webhookTimeoutS),
        ...(webhookUrl ? { WORKER_WEBHOOK_URL: webhookUrl } : {}),
        HF_HOME: '/opt/audit-worker/hf_cache',
        HF_HUB_OFFLINE: '1',
      },
    },
    ready: {
      display: i18n('Worker API'),
      fn: async () => {
        const check = await workerSub.exec([
          'python3',
          '-c',
          [
            'import json, sys, urllib.error, urllib.request',
            'headers = {}',
            'try:',
            '    with open("/run/worker-public/credentials.json", "r", encoding="utf-8") as fh:',
            '        tok = str(json.load(fh).get("apiKey") or "").strip()',
            '    if tok:',
            '        headers["Authorization"] = f"Bearer {tok}"',
            'except Exception:',
            '    pass',
            'req = urllib.request.Request("http://127.0.0.1:8787/v1/health?minimal=1", headers=headers)',
            'try:',
            '    with urllib.request.urlopen(req, timeout=5) as resp:',
            '        body = resp.read().decode("utf-8", "replace")',
            'except urllib.error.HTTPError as exc:',
            '    if exc.code == 401:',
            '        sys.exit(2)',
            '    body = exc.read().decode("utf-8", "replace")',
            'except Exception:',
            '    sys.exit(2)',
            'try:',
            '    data = json.loads(body)',
            'except Exception:',
            '    sys.exit(2)',
            'if data.get("ready"):',
            '    sys.exit(0)',
            'if data.get("status") == "error":',
            '    err = (data.get("rag") or {}).get("error") or ""',
            '    if err:',
            '        print(err[:240])',
            '    sys.exit(3)',
            'sys.exit(1)',
          ].join('\n'),
        ])

        if (check.exitCode === 0) {
          return {
            result: 'success',
            message: i18n('Static + RAG worker ready'),
          }
        }
        if (check.exitCode === 3) {
          const detail =
            typeof check.stdout === 'string'
              ? check.stdout.trim()
              : Buffer.isBuffer(check.stdout)
                ? check.stdout.toString('utf8').trim()
                : ''
          return {
            result: 'failure',
            message: detail
              ? `${i18n('Worker RAG index error')}: ${detail}`
              : i18n('Worker RAG index error'),
          }
        }
        if (check.exitCode === 1) {
          return {
            result: 'loading',
            message: i18n('Building historical bug index...'),
          }
        }
        return {
          result: 'loading',
          message: i18n('Starting Bitcoin Audit Worker...'),
        }
      },
      gracePeriod: 30_000,
    },
    requires: [],
  })
})
