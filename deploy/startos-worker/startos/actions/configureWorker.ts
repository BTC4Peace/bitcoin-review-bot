import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const HTTPS_URL_PATTERN = /^https:\/\/[^\s/$.?#].[^\s]*$/i

const FUNCTIONAL_SCOPE_CHOICES = {
  candidate: i18n('Candidate & Changed Scripts (CI-Complementing)'),
  full: i18n('Full --extended Suite (Always)'),
} as const

const inputSpec = InputSpec.of({
  upstreamUrl: Value.text({
    name: i18n('Default Upstream Git URL'),
    description: i18n(
      'HTTPS git repository URL used as the default clone source.',
    ),
    required: true,
    default: 'https://github.com/bitcoin/bitcoin.git',
    masked: false,
  }),
  ragTopK: Value.number({
    name: i18n('Default RAG Top-K Matches'),
    description: i18n(
      'Maximum historical bug matches returned per /v1/analyze request (1 to 20).',
    ),
    required: true,
    default: 5,
    integer: true,
    min: 1,
    max: 20,
  }),
  triageMinConfidence: Value.number({
    name: i18n('RAG Triage Min Confidence'),
    description: i18n(
      'Minimum triage confidence threshold when indexing bugs.jsonl (0.0 to 1.0).',
    ),
    required: true,
    default: 0.8,
    integer: false,
    min: 0,
    max: 1,
  }),
  dynamicEnabled: Value.toggle({
    name: i18n('Enable Dynamic Sanitizer & Fuzz Verification'),
    description: i18n(
      'Compile PR changes with Clang 23 + ASan/UBSan/IntegerSan and execute uncapped CTest, unit stress, functional, flake, and libFuzzer suites.',
    ),
    default: true,
  }),
  buildJobs: Value.number({
    name: i18n('Parallel Compile & CTest Jobs'),
    description: i18n(
      'Maximum parallel compiler and CTest worker jobs (1 to 64).',
    ),
    required: true,
    default: 8,
    integer: true,
    min: 1,
    max: 64,
  }),
  ccacheMaxGb: Value.number({
    name: i18n('ccache Max Size (GB)'),
    description: i18n(
      'Maximum persistent ccache size in gigabytes inside /data/ccache (5 to 500).',
    ),
    required: true,
    default: 80,
    integer: true,
    min: 5,
    max: 500,
  }),
  functionalJobs: Value.number({
    name: i18n('Functional Test Runner Jobs'),
    description: i18n(
      'Parallel workers for Bitcoin Core functional_all test_runner.py (1 to 32).',
    ),
    required: true,
    default: 6,
    integer: true,
    min: 1,
    max: 32,
  }),
  functionalScope: Value.select({
    name: i18n('Functional Test Scope'),
    description: i18n(
      'Choose whether functional_all runs only candidate/changed functional scripts (escalating to full --extended when test_framework or test_runner changes) or always runs the full suite.',
    ),
    default: 'candidate',
    values: FUNCTIONAL_SCOPE_CHOICES,
  }),
  flakeRuns: Value.number({
    name: i18n('Functional Flake Stress Runs'),
    description: i18n(
      'Number of repeated executions per modified functional test script (1 to 50).',
    ),
    required: true,
    default: 10,
    integer: true,
    min: 1,
    max: 50,
  }),
  unitRuns: Value.number({
    name: i18n('Unit Suite Stress Runs'),
    description: i18n(
      'Number of repeated executions per modified Boost/Qt unit test suite (1 to 50).',
    ),
    required: true,
    default: 5,
    integer: true,
    min: 1,
    max: 50,
  }),
  fuzzEnabled: Value.toggle({
    name: i18n('Enable libFuzzer Smoke Verification'),
    description: i18n(
      'Build /data/build-fuzz with libFuzzer + sanitizers and run modified or mapped fuzz targets.',
    ),
    default: true,
  }),
  fuzzJobs: Value.number({
    name: i18n('libFuzzer Parallel Jobs'),
    description: i18n(
      'Parallel libFuzzer worker processes per target (1 to 16; default 2 to keep peak RAM bounded).',
    ),
    required: true,
    default: 2,
    integer: true,
    min: 1,
    max: 16,
  }),
  fuzzRssLimitMb: Value.number({
    name: i18n('libFuzzer RSS Limit Per Process (MB)'),
    description: i18n(
      'Per-process libFuzzer -rss_limit_mb cap in megabytes (512 to 16384; default 4096).',
    ),
    required: true,
    default: 4096,
    integer: true,
    min: 512,
    max: 16384,
  }),
  fuzzSeconds: Value.number({
    name: i18n('Fuzz Smoke Seconds Per Target'),
    description: i18n(
      'libFuzzer max_total_time in seconds per target for mixed PRs (5 to 300).',
    ),
    required: true,
    default: 180,
    integer: true,
    min: 5,
    max: 300,
  }),
  fuzzDeepSeconds: Value.number({
    name: i18n('Deep Fuzz Seconds Per Target'),
    description: i18n(
      'libFuzzer max_total_time in seconds per target for high-risk subsystems and fuzz-only PRs (5 to 600).',
    ),
    required: true,
    default: 300,
    integer: true,
    min: 5,
    max: 600,
  }),
  dynamicTimeoutS: Value.number({
    name: i18n('Dynamic Job Overall Timeout (seconds)'),
    description: i18n(
      'Maximum wall-clock seconds allowed for a single dynamic verification job (120 to 10800).',
    ),
    required: true,
    default: 3600,
    integer: true,
    min: 120,
    max: 10800,
  }),
  mutationEnabled: Value.toggle({
    name: i18n('Enable Diff-Scoped C++ Mutation Testing'),
    description: i18n(
      'Run coverage-guided bcore-mutation testing across changed production C++ hunks (advisory).',
    ),
    default: true,
  }),
  tsanEnabled: Value.toggle({
    name: i18n('Enable True ThreadSanitizer (TSan)'),
    description: i18n(
      'Compile and run ctest + concurrency functional tests against pre-built instrumented libc++ (/opt/tsan-libcxx).',
    ),
    default: false,
  }),
  tsanCtestJobs: Value.number({
    name: i18n('TSan Parallel CTest Jobs'),
    description: i18n(
      'Parallel ctest jobs under ThreadSanitizer (1 to 16; default 2 because TSan uses 5-10x normal RAM).',
    ),
    required: true,
    default: 2,
    integer: true,
    min: 1,
    max: 16,
  }),
  tsanFunctionalJobs: Value.number({
    name: i18n('TSan Parallel Functional Test Jobs'),
    description: i18n(
      'Parallel concurrency functional scripts under ThreadSanitizer (1 to 8; default 1 to cap concurrent TSan bitcoind daemons).',
    ),
    required: true,
    default: 1,
    integer: true,
    min: 1,
    max: 8,
  }),
  clangTidyEnabled: Value.toggle({
    name: i18n('Enable Diff-Scoped clang-tidy'),
    description: i18n(
      'Run clang-tidy strictly on changed C++ diff hunks using compile_commands.json (advisory).',
    ),
    default: true,
  }),
  altMacroProbesEnabled: Value.toggle({
    name: i18n('Enable Alternate-Macro Syntax Probes'),
    description: i18n(
      'Run advisory single-TU Clang -fsyntax-only probes across alternate macro configurations (AFL++, debug-off, no-ZMQ, USDT, no-wallet, no-DBus, no-QR) with lazy Head-vs-Base diffing.',
    ),
    default: true,
  }),
  compileMatrixEnabled: Value.toggle({
    name: i18n('Enable Secondary Compile Matrix (No-Wallet & GCC)'),
    description: i18n(
      'Verify ENABLE_WALLET=OFF and GCC/g++ native-linker builds alongside the primary Clang ASan/UBSan build.',
    ),
    default: false,
  }),
  valgrindFuzzEnabled: Value.toggle({
    name: i18n('Enable Valgrind Fuzz Seed Replay'),
    description: i18n(
      'Replay mapped fuzz target corpora under Valgrind in /data/build-valgrind for MSan-class uninitialized read detection.',
    ),
    default: true,
  }),
  valgrindNewSeedsOnly: Value.toggle({
    name: i18n('Replay Only New Fuzz Seeds Under Valgrind'),
    description: i18n(
      'Skip valgrind_fuzz when fuzz_smoke merges 0 new seeds, and replay only newly discovered seeds otherwise (static qa-assets covered by CI).',
    ),
    default: true,
  }),
  fuzzCoverageEnabled: Value.toggle({
    name: i18n('Enable LLVM Diff Fuzz Coverage'),
    description: i18n(
      'Collect source-based llvm-cov diff coverage over changed lines to guide mutation testing and report uncovered hunks.',
    ),
    default: true,
  }),
  idleFuzzEnabled: Value.toggle({
    name: i18n('Enable Preemptible Idle-Time Master Fuzzer'),
    description: i18n(
      'Run low-priority libfuzzer-nosan exploration + ASan replay on master when idle; crashes are stored strictly locally in /data/fuzz_crashes/.',
    ),
    default: true,
  }),
  reproVerifyEnabled: Value.toggle({
    name: i18n('Enable Phase 3b PoC Repro Verification'),
    description: i18n(
      'Allow the companion worker to compile and execute bounded base-vs-head PoC reproductions via /v1/dynamic/repro.',
    ),
    default: true,
  }),
  maxWorkerRamGb: Value.number({
    name: i18n('Max Worker Subprocess RAM (GB)'),
    description: i18n(
      'Hard physical RSS cap in GB for any active build/test subprocess group before OOM-guard terminates it (0 to disable; default 28).',
    ),
    required: true,
    default: 28,
    integer: true,
    min: 0,
    max: 512,
  }),
  minHostFreeRamGb: Value.number({
    name: i18n('Min Host Free RAM Reserve (GB)'),
    description: i18n(
      'Minimum host MemAvailable in GB always reserved for StartOS, Tor, and Bitcoin Core before OOM-guard terminates worker children (0 to disable; default 12).',
    ),
    required: true,
    default: 12,
    integer: true,
    min: 0,
    max: 256,
  }),
  webhookUrl: Value.text({
    name: i18n('Error Notification Webhook URL (optional)'),
    description: i18n(
      'Optional HTTPS Discord-compatible webhook URL for worker/infra errors (warm-up failures, HTTP 500s, OOM-GUARD kills, and job timeouts; normal PR test failures do not alert). Leave blank to keep saved URL.',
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
    description: i18n(
      'HTTP timeout for webhook alert delivery (1 to 30 seconds).',
    ),
    required: true,
    default: 10,
    integer: true,
    min: 1,
    max: 30,
  }),
})

export const configureWorker = sdk.Action.withInput(
  'configure-worker',

  async () => ({
    name: i18n('Configure Worker'),
    description: i18n(
      'Set the default upstream git URL, RAG parameters, and dynamic sanitizer, ccache, test, and fuzzing options.',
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
      upstreamUrl: s.upstreamUrl,
      ragTopK: s.ragTopK,
      triageMinConfidence: s.triageMinConfidence,
      dynamicEnabled: s.dynamicEnabled,
      buildJobs: s.buildJobs,
      ccacheMaxGb: s.ccacheMaxGb,
      functionalJobs: s.functionalJobs,
      functionalScope: s.functionalScope,
      flakeRuns: s.flakeRuns,
      unitRuns: s.unitRuns,
      fuzzEnabled: s.fuzzEnabled,
      fuzzJobs: s.fuzzJobs,
      fuzzRssLimitMb: s.fuzzRssLimitMb,
      fuzzSeconds: s.fuzzSeconds,
      fuzzDeepSeconds: s.fuzzDeepSeconds,
      dynamicTimeoutS: s.dynamicTimeoutS,
      mutationEnabled: s.mutationEnabled,
      tsanEnabled: s.tsanEnabled,
      tsanCtestJobs: s.tsanCtestJobs,
      tsanFunctionalJobs: s.tsanFunctionalJobs,
      clangTidyEnabled: s.clangTidyEnabled,
      altMacroProbesEnabled: s.altMacroProbesEnabled,
      compileMatrixEnabled: s.compileMatrixEnabled,
      valgrindFuzzEnabled: s.valgrindFuzzEnabled,
      valgrindNewSeedsOnly: s.valgrindNewSeedsOnly,
      fuzzCoverageEnabled: s.fuzzCoverageEnabled,
      idleFuzzEnabled: s.idleFuzzEnabled,
      reproVerifyEnabled: s.reproVerifyEnabled,
      maxWorkerRamGb: s.maxWorkerRamGb,
      minHostFreeRamGb: s.minHostFreeRamGb,
      clearWebhook: false,
      webhookTimeoutS: s.webhookTimeoutS,
    }
  },

  async ({ effects, input }) => {
    const upstreamUrl = input.upstreamUrl.trim()
    if (!HTTPS_URL_PATTERN.test(upstreamUrl)) {
      throw new Error(
        i18n('Default Upstream Git URL must be a valid https:// URL.'),
      )
    }
    const existing = await storeJson.read().once()
    const newWebhook = (input.webhookUrl ?? '').trim()
    let webhookUrl = input.clearWebhook ? '' : existing?.webhookUrl || ''
    if (newWebhook) {
      if (!HTTPS_URL_PATTERN.test(newWebhook)) {
        throw new Error(
          i18n('Error Notification Webhook URL must be a valid https:// URL.'),
        )
      }
      webhookUrl = newWebhook
    }

    const ragTopK = Math.max(1, Math.min(20, Math.trunc(input.ragTopK)))
    const triageMinConfidence = Math.max(
      0,
      Math.min(1, Number(input.triageMinConfidence)),
    )
    const buildJobs = Math.max(1, Math.min(64, Math.trunc(input.buildJobs)))
    const ccacheMaxGb = Math.max(5, Math.min(500, Math.trunc(input.ccacheMaxGb)))
    const functionalJobs = Math.max(
      1,
      Math.min(32, Math.trunc(input.functionalJobs)),
    )
    const flakeRuns = Math.max(1, Math.min(50, Math.trunc(input.flakeRuns)))
    const unitRuns = Math.max(1, Math.min(50, Math.trunc(input.unitRuns)))
    const fuzzJobs = Math.max(1, Math.min(16, Math.trunc(input.fuzzJobs)))
    const fuzzRssLimitMb = Math.max(
      512,
      Math.min(16384, Math.trunc(input.fuzzRssLimitMb)),
    )
    const fuzzSeconds = Math.max(5, Math.min(300, Math.trunc(input.fuzzSeconds)))
    const fuzzDeepSeconds = Math.max(
      5,
      Math.min(600, Math.trunc(input.fuzzDeepSeconds)),
    )
    const dynamicTimeoutS = Math.max(
      120,
      Math.min(10800, Math.trunc(input.dynamicTimeoutS)),
    )
    const tsanCtestJobs = Math.max(
      1,
      Math.min(16, Math.trunc(input.tsanCtestJobs)),
    )
    const tsanFunctionalJobs = Math.max(
      1,
      Math.min(8, Math.trunc(input.tsanFunctionalJobs)),
    )
    const maxWorkerRamGb = Math.max(
      0,
      Math.min(512, Math.trunc(input.maxWorkerRamGb)),
    )
    const minHostFreeRamGb = Math.max(
      0,
      Math.min(256, Math.trunc(input.minHostFreeRamGb)),
    )
    const webhookTimeoutS = Math.max(
      1,
      Math.min(30, Math.trunc(input.webhookTimeoutS)),
    )

    await storeJson.merge(effects, {
      upstreamUrl,
      ragTopK,
      triageMinConfidence,
      dynamicEnabled: input.dynamicEnabled,
      buildJobs,
      ccacheMaxGb,
      functionalJobs,
      functionalScope: input.functionalScope,
      flakeRuns,
      unitRuns,
      fuzzEnabled: input.fuzzEnabled,
      fuzzJobs,
      fuzzRssLimitMb,
      fuzzSeconds,
      fuzzDeepSeconds,
      dynamicTimeoutS,
      mutationEnabled: input.mutationEnabled,
      tsanEnabled: input.tsanEnabled,
      tsanCtestJobs,
      tsanFunctionalJobs,
      clangTidyEnabled: input.clangTidyEnabled,
      altMacroProbesEnabled: input.altMacroProbesEnabled,
      compileMatrixEnabled: input.compileMatrixEnabled,
      valgrindFuzzEnabled: input.valgrindFuzzEnabled,
      valgrindNewSeedsOnly: input.valgrindNewSeedsOnly,
      fuzzCoverageEnabled: input.fuzzCoverageEnabled,
      idleFuzzEnabled: input.idleFuzzEnabled,
      reproVerifyEnabled: input.reproVerifyEnabled,
      maxWorkerRamGb,
      minHostFreeRamGb,
      webhookUrl,
      webhookTimeoutS,
    })

    return {
      version: '1',
      title: i18n('Worker Configuration Updated'),
      message: i18n('Worker settings saved.'),
      result: null,
    }
  },
)
