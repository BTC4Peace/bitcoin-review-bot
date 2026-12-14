import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const HTTPS_URL_PATTERN = /^https:\/\/[^\s/$.?#].[^\s]*$/i

const inputSpec = InputSpec.of({
  targetRepoUrl: Value.text({
    name: i18n('Target Repository URL'),
    description: i18n(
      'HTTPS git repository URL of the Bitcoin Core fork to fuzz continuously.',
    ),
    required: true,
    default: null,
    masked: false,
    placeholder: 'https://github.com/your-owner/your-fork.git',
  }),
  targetBranch: Value.text({
    name: i18n('Target Branch'),
    description: i18n('Primary branch on the target repository to track.'),
    required: true,
    default: 'master',
    masked: false,
  }),
  upstreamRepoUrl: Value.text({
    name: i18n('Upstream Repository URL'),
    description: i18n(
      'HTTPS git repository URL for upstream Bitcoin Core (used to compute fork-diff Tier A targets).',
    ),
    required: true,
    default: 'https://github.com/bitcoin/bitcoin.git',
    masked: false,
  }),
  upstreamBranch: Value.text({
    name: i18n('Upstream Branch'),
    required: true,
    default: 'master',
    masked: false,
  }),
  qaAssetsUrl: Value.text({
    name: i18n('QA Assets Repository URL'),
    description: i18n(
      'HTTPS git repository URL for bitcoin-core/qa-assets seed corpora and fuzz dictionaries.',
    ),
    required: true,
    default: 'https://github.com/bitcoin-core/qa-assets.git',
    masked: false,
  }),
  pollIntervalS: Value.number({
    name: i18n('Git Sync Interval (seconds)'),
    description: i18n(
      'How often to fetch target and upstream repositories (60 to 86400).',
    ),
    required: true,
    default: 3600,
    integer: true,
    min: 60,
    max: 86400,
  }),
  forkTierAWeight: Value.number({
    name: i18n('Tier A Fork-Diff Slot Weight'),
    description: i18n(
      'Fraction of fuzz slots allocated to fork-divergent and recently modified targets (0.0 to 1.0; default 0.60).',
    ),
    required: true,
    default: 0.6,
    integer: false,
    min: 0,
    max: 1,
  }),
  ephyraEnabled: Value.toggle({
    name: i18n('Enable Ephyra Property Fuzzer'),
    description: i18n(
      'Run Ephyra cluster-mempool and promoted custom Rust harnesses.',
    ),
    default: true,
  }),
  aflEnabled: Value.toggle({
    name: i18n('Enable AFL++ (afl-clang-lto + CMPLOG)'),
    default: true,
  }),
  honggfuzzEnabled: Value.toggle({
    name: i18n('Enable Honggfuzz (hfuzz-clang)'),
    description: i18n(
      'Auto-probed on startup for container seccomp/ptrace support.',
    ),
    default: true,
  }),
  libfuzzerEnabled: Value.toggle({
    name: i18n('Enable libFuzzer-nosan'),
    default: true,
  }),
  valgrindReplayEnabled: Value.toggle({
    name: i18n('Enable Valgrind Replay'),
    description: i18n(
      'Replay newly merged seeds under Valgrind alongside ASan/UBSan/IntegerSan/LSan.',
    ),
    default: true,
  }),
  slotDurationS: Value.number({
    name: i18n('Engine Slot Duration (seconds)'),
    description: i18n(
      'Time slice per engine slot in round-robin rotation (15 to 7200).',
    ),
    required: true,
    default: 900,
    integer: true,
    min: 15,
    max: 7200,
  }),
  replayIntervalSlots: Value.number({
    name: i18n('Cross-Engine Replay Interval (slots)'),
    description: i18n(
      'Run corpus merge and sanitizer/Valgrind replay after this many slots (1 to 32).',
    ),
    required: true,
    default: 4,
    integer: true,
    min: 1,
    max: 32,
  }),
  ephyraTestsPerSlot: Value.number({
    name: i18n('Ephyra Tests Per Slot'),
    required: true,
    default: 2000,
    integer: true,
    min: 10,
    max: 1000000,
  }),
  ephyraFailuresCap: Value.number({
    name: i18n('Ephyra Failures Cap Per Run'),
    required: true,
    default: 5,
    integer: true,
    min: 1,
    max: 100,
  }),
  fuzzCores: Value.number({
    name: i18n('Fuzz Worker Cores'),
    required: true,
    default: 2,
    integer: true,
    min: 1,
    max: 32,
  }),
  buildJobs: Value.number({
    name: i18n('CMake Compile Jobs'),
    required: true,
    default: 4,
    integer: true,
    min: 1,
    max: 64,
  }),
  linkJobs: Value.number({
    name: i18n('CMake Link Jobs'),
    required: true,
    default: 2,
    integer: true,
    min: 1,
    max: 16,
  }),
  ccacheMaxGb: Value.number({
    name: i18n('ccache Max Size (GB)'),
    required: true,
    default: 40,
    integer: true,
    min: 5,
    max: 500,
  }),
  maxRamGb: Value.number({
    name: i18n('Max Subprocess Group RAM (GB)'),
    description: i18n(
      'Hard RSS cap per active build/fuzzer subprocess group (0 to disable).',
    ),
    required: true,
    default: 12,
    integer: true,
    min: 0,
    max: 512,
  }),
  minHostFreeRamGb: Value.number({
    name: i18n('Min Host Free RAM Reserve (GB)'),
    description: i18n(
      'Minimum host MemAvailable reserved for StartOS and sibling services (0 to disable).',
    ),
    required: true,
    default: 12,
    integer: true,
    min: 0,
    max: 256,
  }),
  fuzzRssLimitMb: Value.number({
    name: i18n('libFuzzer RSS Limit Per Process (MB)'),
    required: true,
    default: 4096,
    integer: true,
    min: 512,
    max: 16384,
  }),
  auditWorkerPollS: Value.number({
    name: i18n('Audit Worker Preemption Poll Interval (seconds)'),
    description: i18n(
      'How frequently to poll optional bitcoin-audit-worker /v1/health (1 to 60).',
    ),
    required: true,
    default: 5,
    integer: false,
    min: 1,
    max: 60,
  }),
  webhookUrl: Value.text({
    name: i18n('Discord Crash Webhook URL (optional)'),
    description: i18n(
      'Optional HTTPS webhook for metadata-only alerts on newly discovered crashes. Leave blank to keep saved URL.',
    ),
    required: false,
    default: null,
    masked: true,
    placeholder: 'https://discord.com/api/webhooks/...',
  }),
  clearWebhook: Value.toggle({
    name: i18n('Clear Saved Webhook URL'),
    default: false,
  }),
  webhookTimeoutS: Value.number({
    name: i18n('Webhook HTTP Timeout (seconds)'),
    required: true,
    default: 10,
    integer: false,
    min: 1,
    max: 30,
  }),
})

export const configureFuzzer = sdk.Action.withInput(
  'configure-fuzzer',

  async () => ({
    name: i18n('Configure Fuzzer'),
    description: i18n(
      'Configure target fork repository, upstream comparison source, Part 1 fuzzing engines, resource guardrails, and optional redacted crash webhook.',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => {
    const s = await storeJson.read().once()
    if (!s) return null
    return {
      ...(s.targetRepoUrl ? { targetRepoUrl: s.targetRepoUrl } : {}),
      targetBranch: s.targetBranch,
      upstreamRepoUrl: s.upstreamRepoUrl,
      upstreamBranch: s.upstreamBranch,
      qaAssetsUrl: s.qaAssetsUrl,
      pollIntervalS: s.pollIntervalS,
      forkTierAWeight: s.forkTierAWeight,
      ephyraEnabled: s.ephyraEnabled,
      aflEnabled: s.aflEnabled,
      honggfuzzEnabled: s.honggfuzzEnabled,
      libfuzzerEnabled: s.libfuzzerEnabled,
      valgrindReplayEnabled: s.valgrindReplayEnabled,
      slotDurationS: s.slotDurationS,
      replayIntervalSlots: s.replayIntervalSlots,
      ephyraTestsPerSlot: s.ephyraTestsPerSlot,
      ephyraFailuresCap: s.ephyraFailuresCap,
      fuzzCores: s.fuzzCores,
      buildJobs: s.buildJobs,
      linkJobs: s.linkJobs,
      ccacheMaxGb: s.ccacheMaxGb,
      maxRamGb: s.maxRamGb,
      minHostFreeRamGb: s.minHostFreeRamGb,
      fuzzRssLimitMb: s.fuzzRssLimitMb,
      auditWorkerPollS: s.auditWorkerPollS,
      clearWebhook: false,
      webhookTimeoutS: s.webhookTimeoutS,
    }
  },

  async ({ effects, input }) => {
    const targetRepoUrl = input.targetRepoUrl.trim()
    const upstreamRepoUrl = input.upstreamRepoUrl.trim()
    const qaAssetsUrl = input.qaAssetsUrl.trim()
    if (
      !HTTPS_URL_PATTERN.test(targetRepoUrl) ||
      !HTTPS_URL_PATTERN.test(upstreamRepoUrl) ||
      !HTTPS_URL_PATTERN.test(qaAssetsUrl)
    ) {
      throw new Error(
        i18n(
          'Target, Upstream, and QA Assets URLs must all be valid https:// URLs.',
        ),
      )
    }

    const existing = await storeJson.read().once()
    const newWebhook = (input.webhookUrl ?? '').trim()
    let webhookUrl = input.clearWebhook ? '' : existing?.webhookUrl || ''
    if (newWebhook) {
      if (!HTTPS_URL_PATTERN.test(newWebhook)) {
        throw new Error(i18n('Webhook URL must be a valid https:// URL.'))
      }
      webhookUrl = newWebhook
    }

    await storeJson.merge(effects, {
      targetRepoUrl,
      targetBranch: input.targetBranch.trim() || 'master',
      upstreamRepoUrl,
      upstreamBranch: input.upstreamBranch.trim() || 'master',
      qaAssetsUrl,
      pollIntervalS: Math.max(
        60,
        Math.min(86400, Math.trunc(input.pollIntervalS)),
      ),
      forkTierAWeight: Math.max(0, Math.min(1, Number(input.forkTierAWeight))),
      ephyraEnabled: input.ephyraEnabled,
      aflEnabled: input.aflEnabled,
      honggfuzzEnabled: input.honggfuzzEnabled,
      libfuzzerEnabled: input.libfuzzerEnabled,
      valgrindReplayEnabled: input.valgrindReplayEnabled,
      slotDurationS: Math.max(
        15,
        Math.min(7200, Math.trunc(input.slotDurationS)),
      ),
      replayIntervalSlots: Math.max(
        1,
        Math.min(32, Math.trunc(input.replayIntervalSlots)),
      ),
      ephyraTestsPerSlot: Math.max(
        10,
        Math.min(1000000, Math.trunc(input.ephyraTestsPerSlot)),
      ),
      ephyraFailuresCap: Math.max(
        1,
        Math.min(100, Math.trunc(input.ephyraFailuresCap)),
      ),
      fuzzCores: Math.max(1, Math.min(32, Math.trunc(input.fuzzCores))),
      buildJobs: Math.max(1, Math.min(64, Math.trunc(input.buildJobs))),
      linkJobs: Math.max(1, Math.min(16, Math.trunc(input.linkJobs))),
      ccacheMaxGb: Math.max(5, Math.min(500, Math.trunc(input.ccacheMaxGb))),
      maxRamGb: Math.max(0, Math.min(512, Math.trunc(input.maxRamGb))),
      minHostFreeRamGb: Math.max(
        0,
        Math.min(256, Math.trunc(input.minHostFreeRamGb)),
      ),
      fuzzRssLimitMb: Math.max(
        512,
        Math.min(16384, Math.trunc(input.fuzzRssLimitMb)),
      ),
      auditWorkerPollS: Math.max(
        1,
        Math.min(60, Number(input.auditWorkerPollS)),
      ),
      webhookUrl,
      webhookTimeoutS: Math.max(1, Math.min(30, Number(input.webhookTimeoutS))),
    })

    return {
      version: '1',
      title: i18n('Fuzzer Configuration Saved'),
      message: i18n(
        'Bitcoin Fuzz Lab Part 1 configuration saved. Restart the service if already running to apply changes.',
      ),
      result: null,
    }
  },
)
