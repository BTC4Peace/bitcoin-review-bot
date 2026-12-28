export const DEFAULT_LANG = 'en_US'

const dict = {
  // main
  'Starting Bitcoin Audit Worker': 0,
  'Worker API': 1,
  'Static + RAG worker ready': 2,
  'Worker RAG index error': 3,
  'Building historical bug index...': 4,
  'Starting Bitcoin Audit Worker...': 5,

  // configureWorker
  'Configure Worker': 6,
  'Set the default upstream git URL, RAG parameters, and dynamic sanitizer, ccache, test, and fuzzing options.': 7,
  'Default Upstream Git URL': 8,
  'HTTPS git repository URL used as the default clone source.': 9,
  'Default RAG Top-K Matches': 10,
  'Maximum historical bug matches returned per /v1/analyze request (1 to 20).': 11,
  'RAG Triage Min Confidence': 12,
  'Minimum triage confidence threshold when indexing bugs.jsonl (0.0 to 1.0).': 13,
  'Enable Dynamic Sanitizer & Fuzz Verification': 14,
  'Compile PR changes with Clang 19 + ASan/UBSan/IntegerSan and execute uncapped CTest, unit stress, functional, flake, and libFuzzer suites.': 15,
  'Parallel Compile & CTest Jobs': 16,
  'Maximum parallel compiler and CTest worker jobs (1 to 64).': 17,
  'ccache Max Size (GB)': 18,
  'Maximum persistent ccache size in gigabytes inside /data/ccache (5 to 500).': 19,
  'Functional Test Runner Jobs': 20,
  'Parallel workers for Bitcoin Core functional_all test_runner.py (1 to 32).': 21,
  'Functional Flake Stress Runs': 22,
  'Number of repeated executions per modified functional test script (1 to 50).': 23,
  'Unit Suite Stress Runs': 24,
  'Number of repeated executions per modified Boost/Qt unit test suite (1 to 50).': 25,
  'Enable libFuzzer Smoke Verification': 26,
  'Build /data/build-fuzz with libFuzzer + sanitizers and run modified or mapped fuzz targets.': 27,
  'Fuzz Smoke Seconds Per Target': 28,
  'libFuzzer max_total_time in seconds per target for mixed PRs (5 to 300).': 29,
  'Deep Fuzz Seconds Per Target': 30,
  'libFuzzer max_total_time in seconds per target for high-risk subsystems and fuzz-only PRs (5 to 600).': 31,
  'Dynamic Job Overall Timeout (seconds)': 32,
  'Maximum wall-clock seconds allowed for a single dynamic verification job (120 to 10800).': 33,
  'Enable Diff-Scoped C++ Mutation Testing': 34,
  'Run coverage-guided bcore-mutation testing across changed production C++ hunks (advisory).': 35,
  'Enable True ThreadSanitizer (TSan)': 36,
  'Compile and run ctest + concurrency functional tests against pre-built instrumented libc++ (/opt/tsan-libcxx).': 37,
  'Enable Diff-Scoped clang-tidy': 38,
  'Run clang-tidy strictly on changed C++ diff hunks using compile_commands.json (advisory).': 39,
  'Enable Secondary Compile Matrix (No-Wallet & GCC)': 40,
  'Verify ENABLE_WALLET=OFF and GCC/g++ native-linker builds alongside the primary Clang ASan/UBSan build.': 41,
  'Enable Valgrind Fuzz Seed Replay': 42,
  'Replay mapped fuzz target corpora under Valgrind in /data/build-valgrind for MSan-class uninitialized read detection.': 43,
  'Enable LLVM Diff Fuzz Coverage': 44,
  'Collect source-based llvm-cov diff coverage over changed lines to guide mutation testing and report uncovered hunks.': 45,
  'Enable Preemptible Idle-Time Master Fuzzer': 46,
  'Run low-priority libfuzzer-nosan exploration + ASan replay on master when idle; crashes are stored strictly locally in /data/fuzz_crashes/.': 47,
  'Default Upstream Git URL must be a valid https:// URL.': 48,
  'Worker Configuration Updated': 49,
  'Worker settings saved.': 50,

  // checkHealth
  'Check Worker Health & Index': 51,
  'Query live /v1/health status including RAG index readiness, dynamic sanitizer/TSan/fuzz/compile-matrix build state, idle fuzzer status, ccache usage, advertised suites, and clone status.': 52,
  'Worker Health & Index': 53,
  'Worker is ready.': 54,
  'Worker is not ready yet.': 55,

  // rebuildIndex
  'Rebuild Historical Bug Index': 56,
  'Trigger an atomic rebuild of the FAISS vector index from the bundled historical bug dataset via POST /v1/reindex.': 57,
  'Historical Bug Index Rebuild': 58,
  'Triggered FAISS index rebuild via /v1/reindex.': 59,

  // warmUpBuild
  'Warm Up Dynamic Build': 60,
  'Trigger multi-stage background compilation of upstream Bitcoin Core (/data/build, /data/build-fuzz, /data/build-fuzz-nosan, /data/build-valgrind, /data/build-tsan, /data/build-nowallet, and /data/build-gcc) with ccache via POST /v1/dynamic/warmup.': 61,
  'Dynamic Build Warm-Up': 62,
  'Triggered background dynamic build warm-up via /v1/dynamic/warmup.': 63,

  // clearBuildCache
  'Clear Primary Build Directory (/data/build)': 64,
  'Clear Fuzz Build Directory (/data/build-fuzz)': 65,
  'Clear ccache Directory (/data/ccache)': 66,
  'Clear Cached Fuzz Seed Corpora (/data/fuzz_corpora)': 67,
  'Clear TSan Build Directory (/data/build-tsan)': 68,
  'Clear No-Wallet Build Directory (/data/build-nowallet)': 69,
  'Clear GCC Build Directory (/data/build-gcc)': 70,
  'Clear Fuzz-NoSan Build Directory (/data/build-fuzz-nosan)': 71,
  'Clear Valgrind Fuzz Build Directory (/data/build-valgrind)': 72,
  'Clear Coverage Fuzz Build Directory (/data/build-cov)': 73,
  'Clear Discovered Fuzz Seeds (/data/fuzz_discovered)': 74,
  'Clear Mutation Workspace (/data/mutation)': 75,
  'Clear Dynamic Build Cache': 76,
  'Delete selected dynamic build, fuzz build, ccache, or seed corpora directories via POST /v1/dynamic/clear-cache.': 77,
  'Clearing /data/build, /data/build-fuzz, or /data/ccache forces subsequent PRs to recompile affected targets.': 78,
  'Dynamic Build Cache Cleared': 79,
  'Cleared selected build caches via /v1/dynamic/clear-cache.': 80,

  // fuzzStatusAndCrashes
  'Idle Fuzzer Action': 81,
  'Inspect idle fuzzer status and private /data/fuzz_crashes/, or start/stop idle-time fuzzing.': 82,
  'Inspect Status & Private Crashes': 83,
  'Start / Resume Idle Fuzzer': 84,
  'Pause / Stop Idle Fuzzer': 85,
  'Fuzz Status & Private Crashes': 86,
  'Inspect idle-time master fuzzer metrics, discovered corpus seed counts, and strictly private local crash artifacts in /data/fuzz_crashes/.': 87,
  'Retrieved idle fuzzer status and private local crash records.': 88,

  // rotateApiKey
  'Rotate Worker API Key': 89,
  'Generate a fresh 64-hex Bearer token, update public/credentials.json atomically, and refresh the bridge interface.': 90,
  'Dependent services such as Bitcoin Review Bot must be restarted to load the new Bearer token.': 91,
  'Worker API Key Rotated': 92,
  'Generated a new Bearer token and updated public/credentials.json atomically. Restart dependent services if already running.': 93,

  // runDynamicDryRun
  'Dry-Run Suite Mode': 94,
  'Choose whether to benchmark all enabled Phase 3 suites or only suites triggered by the commit diff.': 95,
  'Full Phase 3 Benchmark (All Enabled Suites)': 96,
  'Auto (Diff-Scoped Suites Only)': 97,
  'Commit SHA (optional)': 98,
  'Optional upstream commit SHA to benchmark (7-40 hex chars). Leave blank to auto-pick the latest upstream C++ merge commit.': 99,
  'Run Dynamic Dry-Run': 100,
  'Queue a zero-LLM dynamic test benchmark directly on the worker via POST /v1/dynamic/dry-run to verify suite completion and wall-clock timings within your configured timeouts.': 101,
  'Dynamic Dry-Run Queued': 102,
  'Queued zero-LLM dynamic dry-run via /v1/dynamic/dry-run. Watch worker logs or Check Worker Health & Index for live progress and per-suite timings.': 103,

  // RAM guard & TSan/fuzz resource caps
  'libFuzzer Parallel Jobs': 104,
  'Parallel libFuzzer worker processes per target (1 to 16; default 2 to keep peak RAM bounded).': 105,
  'libFuzzer RSS Limit Per Process (MB)': 106,
  'Per-process libFuzzer -rss_limit_mb cap in megabytes (512 to 16384; default 4096).': 107,
  'TSan Parallel CTest Jobs': 108,
  'Parallel ctest jobs under ThreadSanitizer (1 to 16; default 2 because TSan uses 5-10x normal RAM).': 109,
  'TSan Parallel Functional Test Jobs': 110,
  'Parallel concurrency functional scripts under ThreadSanitizer (1 to 8; default 1 to cap concurrent TSan bitcoind daemons).': 111,
  'Max Worker Subprocess RAM (GB)': 112,
  'Hard physical RSS cap in GB for any active build/test subprocess group before OOM-guard terminates it (0 to disable; default 28).': 113,
  'Min Host Free RAM Reserve (GB)': 114,
  'Minimum host MemAvailable in GB always reserved for StartOS, Tor, and Bitcoin Core before OOM-guard terminates worker children (0 to disable; default 12).': 115,

  // Webhook notifications
  'Error Notification Webhook URL (optional)': 116,
  'Optional HTTPS Discord-compatible webhook URL for worker/infra errors (warm-up failures, HTTP 500s, OOM-GUARD kills, and job timeouts; normal PR test failures do not alert). Leave blank to keep saved URL.': 117,
  'Clear Saved Webhook URL': 118,
  'Webhook HTTP Timeout (seconds)': 119,
  'HTTP timeout for webhook alert delivery (1 to 30 seconds).': 120,
  'Error Notification Webhook URL must be a valid https:// URL.': 121,

  // CI-complementing profile options
  'Functional Test Scope': 122,
  'Choose whether functional_all runs only candidate/changed functional scripts (escalating to full --extended when test_framework or test_runner changes) or always runs the full suite.': 123,
  'Candidate & Changed Scripts (CI-Complementing)': 124,
  'Full --extended Suite (Always)': 125,
  'Replay Only New Fuzz Seeds Under Valgrind': 126,
  'Skip valgrind_fuzz when fuzz_smoke merges 0 new seeds, and replay only newly discovered seeds otherwise (static qa-assets covered by CI).': 127,

  // Phase 3b PoC repro verification
  'Enable Phase 3b PoC Repro Verification': 128,
  'Allow the companion worker to compile and execute bounded base-vs-head PoC reproductions via /v1/dynamic/repro.': 129,

  // Alternate-macro syntax probes
  'Enable Alternate-Macro Syntax Probes': 130,
  'Run advisory single-TU Clang -fsyntax-only probes across alternate macro configurations (AFL++, debug-off, no-ZMQ, USDT, no-wallet, no-DBus, no-QR) with lazy Head-vs-Base diffing.': 131,
} as const

/**
 * Plumbing. DO NOT EDIT.
 */
export type I18nKey = keyof typeof dict
export type LangDict = Record<(typeof dict)[I18nKey], string>
export default dict
