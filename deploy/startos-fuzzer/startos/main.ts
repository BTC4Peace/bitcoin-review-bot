import { i18n } from './i18n'
import { sdk } from './sdk'
import { storeJson } from './fileModels/store.json'

export const main = sdk.setupMain(async ({ effects }) => {
  console.info(i18n('Starting Bitcoin Fuzz Lab'))

  const store = await storeJson.read().const(effects)
  if (!store || !store.targetRepoUrl.trim() || !store.apiKey.trim()) {
    return sdk.Daemons.of(effects)
  }

  const gatewayIp = await sdk.getOsIp(effects)

  let hasWorkerPublic = false
  try {
    hasWorkerPublic = Boolean(
      await sdk
        .getServiceManifest(effects, 'bitcoin-audit-worker', (m) =>
          Boolean(m?.volumes.includes('public')),
        )
        .const(),
    )
  } catch {
    hasWorkerPublic = false
  }

  let bridgeAddr: string | null = null
  if (hasWorkerPublic) {
    try {
      bridgeAddr = await sdk.host
        .getBridgeAddress(effects, {
          packageId: 'bitcoin-audit-worker',
          hostId: 'worker-api',
          internalPort: 8787,
          ssl: false,
        })
        .const()
    } catch {
      bridgeAddr = null
    }
  }

  const workerReady = Boolean(hasWorkerPublic && bridgeAddr)

  let mounts = sdk.Mounts.of()
    .mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    })
    .mountVolume({
      volumeId: 'crashes',
      subpath: null,
      mountpoint: '/data/crashes',
      readonly: false,
    })
    .mountVolume({
      volumeId: 'harnesses',
      subpath: null,
      mountpoint: '/data/harnesses',
      readonly: false,
    })

  if (workerReady) {
    mounts = mounts.mountDependency({
      dependencyId: 'bitcoin-audit-worker',
      volumeId: 'public',
      subpath: null,
      mountpoint: '/run/audit-worker',
      readonly: true,
    })
  }

  const fuzzerSub = sdk.SubContainer.of(
    effects,
    { imageId: 'bitcoin-fuzz-lab' },
    mounts,
    'bitcoin-fuzz-lab-sub',
  )

  const pollIntervalS = Math.max(
    60,
    Math.min(86400, Math.trunc(store.pollIntervalS)),
  )
  const forkTierAWeight = Math.max(
    0,
    Math.min(1, Number(store.forkTierAWeight)),
  )
  const slotDurationS = Math.max(
    15,
    Math.min(7200, Math.trunc(store.slotDurationS)),
  )
  const replayIntervalSlots = Math.max(
    1,
    Math.min(32, Math.trunc(store.replayIntervalSlots)),
  )
  const ephyraTestsPerSlot = Math.max(
    10,
    Math.min(1000000, Math.trunc(store.ephyraTestsPerSlot)),
  )
  const ephyraFailuresCap = Math.max(
    1,
    Math.min(100, Math.trunc(store.ephyraFailuresCap)),
  )
  const fuzzCores = Math.max(1, Math.min(32, Math.trunc(store.fuzzCores)))
  const buildJobs = Math.max(1, Math.min(64, Math.trunc(store.buildJobs)))
  const linkJobs = Math.max(1, Math.min(16, Math.trunc(store.linkJobs)))
  const ccacheMaxGb = Math.max(5, Math.min(500, Math.trunc(store.ccacheMaxGb)))
  const maxRamGb = Math.max(0, Math.min(512, Math.trunc(store.maxRamGb)))
  const minHostFreeRamGb = Math.max(
    0,
    Math.min(256, Math.trunc(store.minHostFreeRamGb)),
  )
  const fuzzRssLimitMb = Math.max(
    512,
    Math.min(16384, Math.trunc(store.fuzzRssLimitMb)),
  )
  const auditWorkerPollS = Math.max(
    1,
    Math.min(60, Number(store.auditWorkerPollS)),
  )
  const webhookTimeoutS = Math.max(
    1,
    Math.min(30, Number(store.webhookTimeoutS)),
  )
  const llmMaxRounds = Math.max(1, Math.min(32, Math.trunc(store.llmMaxRounds)))
  const llmMaxUsd = Math.max(0.05, Math.min(100, Number(store.llmMaxUsd)))
  const llmFlatRoundsStop = Math.max(
    1,
    Math.min(10, Math.trunc(store.llmFlatRoundsStop)),
  )
  const llmMinBalance = Math.max(
    0,
    Math.min(10000, Number(store.llmMinBalance)),
  )
  const llmMinQuota5h = Math.max(0, Math.min(1, Number(store.llmMinQuota5h)))
  const llmMinQuotaWeekly = Math.max(
    0,
    Math.min(1, Number(store.llmMinQuotaWeekly)),
  )
  const llmDailyHourUtc = Math.max(
    0,
    Math.min(23, Math.trunc(store.llmDailyHourUtc)),
  )

  const llmApiKey = store.llmApiKey.trim()
  const geminiApiKey = store.geminiApiKey.trim()
  const webhookUrl = store.webhookUrl.trim()

  const env: Record<string, string> = {
    HOME: '/data/home',
    EPHYRA_DIR: '/opt/ephyra',
    CARGO_HOME: '/opt/ephyra/.cargo',
    CARGO_NET_OFFLINE: 'true',
    FUZZ_LAB_HOST: '0.0.0.0',
    FUZZ_LAB_PORT: '8790',
    FUZZ_LAB_AUTH_MODE: 'proxy',
    STARTOS_GATEWAY_IP: gatewayIp,
    FUZZ_LAB_API_KEY: store.apiKey,
    FUZZ_LAB_TARGET_REPO_URL: store.targetRepoUrl.trim(),
    FUZZ_LAB_TARGET_BRANCH: store.targetBranch.trim() || 'master',
    FUZZ_LAB_UPSTREAM_REPO_URL:
      store.upstreamRepoUrl.trim() || 'https://github.com/bitcoin/bitcoin.git',
    FUZZ_LAB_UPSTREAM_BRANCH: store.upstreamBranch.trim() || 'master',
    FUZZ_LAB_QA_ASSETS_URL:
      store.qaAssetsUrl.trim() ||
      'https://github.com/bitcoin-core/qa-assets.git',
    FUZZ_LAB_POLL_INTERVAL_S: String(pollIntervalS),
    FUZZ_LAB_FORK_TIER_A_WEIGHT: String(forkTierAWeight),
    FUZZ_LAB_EPHYRA_ENABLED: store.ephyraEnabled ? 'true' : 'false',
    FUZZ_LAB_AFL_ENABLED: store.aflEnabled ? 'true' : 'false',
    FUZZ_LAB_HONGGFUZZ_ENABLED: store.honggfuzzEnabled ? 'true' : 'false',
    FUZZ_LAB_LIBFUZZER_ENABLED: store.libfuzzerEnabled ? 'true' : 'false',
    FUZZ_LAB_VALGRIND_REPLAY_ENABLED: store.valgrindReplayEnabled
      ? 'true'
      : 'false',
    FUZZ_LAB_SLOT_DURATION_S: String(slotDurationS),
    FUZZ_LAB_REPLAY_INTERVAL_SLOTS: String(replayIntervalSlots),
    FUZZ_LAB_EPHYRA_TESTS_PER_SLOT: String(ephyraTestsPerSlot),
    FUZZ_LAB_EPHYRA_FAILURES_CAP: String(ephyraFailuresCap),
    FUZZ_LAB_FUZZ_CORES: String(fuzzCores),
    FUZZ_LAB_BUILD_JOBS: String(buildJobs),
    FUZZ_LAB_LINK_JOBS: String(linkJobs),
    FUZZ_LAB_CCACHE_MAX_GB: String(ccacheMaxGb),
    FUZZ_LAB_MAX_RAM_GB: String(maxRamGb),
    FUZZ_LAB_MIN_HOST_FREE_RAM_GB: String(minHostFreeRamGb),
    FUZZ_LAB_FUZZ_RSS_LIMIT_MB: String(fuzzRssLimitMb),
    FUZZ_LAB_AUDIT_WORKER_POLL_S: String(auditWorkerPollS),
    FUZZ_LAB_WEBHOOK_TIMEOUT_S: String(webhookTimeoutS),
    FUZZ_LAB_LLM_ENABLED: store.llmEnabled ? 'true' : 'false',
    FUZZ_LAB_LLM_BACKEND: store.llmBackend,
    FUZZ_LAB_LLM_MODEL: store.llmModel.trim() || 'deepseek-reasoner',
    FUZZ_LAB_LLM_API_URL:
      store.llmApiUrl.trim() || 'https://api.deepseek.com/chat/completions',
    FUZZ_LAB_LLM_API_KEY_ENV:
      store.llmBackend === 'openai_compat'
        ? 'FUZZ_LAB_LLM_API_KEY'
        : 'DEEPSEEK_API_KEY',
    FUZZ_LAB_LLM_AGY_CLI_PATH: '/usr/local/bin/agy',
    FUZZ_LAB_LLM_MAX_ROUNDS: String(llmMaxRounds),
    FUZZ_LAB_LLM_MAX_USD: String(llmMaxUsd),
    FUZZ_LAB_LLM_FLAT_ROUNDS_STOP: String(llmFlatRoundsStop),
    FUZZ_LAB_LLM_MIN_BALANCE: String(llmMinBalance),
    FUZZ_LAB_LLM_MIN_QUOTA_5H: String(llmMinQuota5h),
    FUZZ_LAB_LLM_MIN_QUOTA_WEEKLY: String(llmMinQuotaWeekly),
    FUZZ_LAB_LLM_USE_G1_CREDITS: store.llmUseG1Credits ? 'true' : 'false',
    FUZZ_LAB_LLM_DAILY_SCHEDULE_ENABLED: store.llmDailyScheduleEnabled
      ? 'true'
      : 'false',
    FUZZ_LAB_LLM_DAILY_HOUR_UTC: String(llmDailyHourUtc),
    FUZZ_LAB_DATA_DIR: '/data',
    FUZZ_LAB_CLONE_DIR: '/data/clone',
    FUZZ_LAB_WORKTREES_DIR: '/data/worktrees',
    FUZZ_LAB_CCACHE_DIR: '/data/ccache',
    FUZZ_LAB_QA_ASSETS_DIR: '/data/qa-assets',
    FUZZ_LAB_CORPORA_DIR: '/data/corpora',
    FUZZ_LAB_CRASHES_DIR: '/data/crashes',
    FUZZ_LAB_HARNESSES_DIR: '/data/harnesses',
    FUZZ_LAB_COVERAGE_DIR: '/data/coverage',
    FUZZ_LAB_WORK_DIR: '/data/work',
    FUZZ_LAB_TMP_DIR: '/data/tmp',
    FUZZ_LAB_EPHYRA_DIR: '/opt/ephyra',
  }

  if (webhookUrl) {
    env.FUZZ_LAB_WEBHOOK_URL = webhookUrl
  }
  if (llmApiKey) {
    env.DEEPSEEK_API_KEY = llmApiKey
    env.FUZZ_LAB_LLM_API_KEY = llmApiKey
  }
  if (geminiApiKey) {
    env.GEMINI_API_KEY = geminiApiKey
  }
  if (workerReady && bridgeAddr) {
    env.FUZZ_LAB_AUDIT_WORKER_URL = `http://${bridgeAddr}`
    env.FUZZ_LAB_AUDIT_WORKER_TOKEN_FILE = '/run/audit-worker/credentials.json'
  }

  return sdk.Daemons.of(effects).addDaemon('primary', {
    subcontainer: fuzzerSub,
    exec: {
      command: sdk.useEntrypoint(),
      env,
    },
    ready: {
      display: i18n('Fuzz Lab Server'),
      fn: async () => {
        const check = await fuzzerSub.exec([
          'python3',
          '-c',
          [
            'import json, sys, urllib.error, urllib.request',
            'req = urllib.request.Request("http://127.0.0.1:8790/v1/health")',
            'try:',
            '    with urllib.request.urlopen(req, timeout=5) as resp:',
            '        body = resp.read().decode("utf-8", "replace")',
            'except urllib.error.HTTPError as exc:',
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
            '    sys.exit(3)',
            'sys.exit(1)',
          ].join('\n'),
        ])

        if (check.exitCode === 0) {
          return {
            result: 'success',
            message: i18n('Bitcoin Fuzz Lab ready'),
          }
        }
        if (check.exitCode === 3) {
          return {
            result: 'failure',
            message: i18n('Bitcoin Fuzz Lab reported an error'),
          }
        }
        return {
          result: 'loading',
          message: i18n('Starting Bitcoin Fuzz Lab...'),
        }
      },
      gracePeriod: 30_000,
    },
    requires: [],
  })
})
