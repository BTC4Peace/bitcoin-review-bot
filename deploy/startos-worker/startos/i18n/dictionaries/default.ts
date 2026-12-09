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
  'Dynamic Job Overall Timeout (seconds)': 30,
  'Maximum wall-clock seconds allowed for a single dynamic verification job (120 to 7200).': 31,
  'Default Upstream Git URL must be a valid https:// URL.': 32,
  'Worker Configuration Updated': 33,
  'Worker settings saved.': 34,

  // checkHealth
  'Check Worker Health & Index': 35,
  'Query live /v1/health status including RAG index readiness, dynamic sanitizer/fuzz build state, ccache usage, advertised suites, and clone status.': 36,
  'Worker Health & Index': 37,
  'Worker is ready.': 38,
  'Worker is not ready yet.': 39,

  // rebuildIndex
  'Rebuild Historical Bug Index': 40,
  'Trigger an atomic rebuild of the FAISS vector index from the bundled historical bug dataset via POST /v1/reindex.': 41,
  'Historical Bug Index Rebuild': 42,
  'Triggered FAISS index rebuild via /v1/reindex.': 43,

  // warmUpBuild
  'Warm Up Dynamic Build': 44,
  'Trigger a two-stage background compilation of upstream Bitcoin Core (/data/build and /data/build-fuzz) with Clang 19, ASan/UBSan, and ccache via POST /v1/dynamic/warmup.': 45,
  'Dynamic Build Warm-Up': 46,
  'Triggered background dynamic build warm-up via /v1/dynamic/warmup.': 47,

  // clearBuildCache
  'Clear Primary Build Directory (/data/build)': 48,
  'Clear Fuzz Build Directory (/data/build-fuzz)': 49,
  'Clear ccache Directory (/data/ccache)': 50,
  'Clear Cached Fuzz Seed Corpora (/data/fuzz_corpora)': 51,
  'Clear Dynamic Build Cache': 52,
  'Delete selected dynamic build, fuzz build, ccache, or seed corpora directories via POST /v1/dynamic/clear-cache.': 53,
  'Clearing /data/build, /data/build-fuzz, or /data/ccache forces subsequent PRs to recompile affected targets.': 54,
  'Dynamic Build Cache Cleared': 55,
  'Cleared selected build caches via /v1/dynamic/clear-cache.': 56,

  // rotateApiKey
  'Rotate Worker API Key': 57,
  'Generate a fresh 64-hex Bearer token, update public/credentials.json atomically, and refresh the bridge interface.': 58,
  'Dependent services such as Bitcoin Review Bot must be restarted to load the new Bearer token.': 59,
  'Worker API Key Rotated': 60,
  'Generated a new Bearer token and updated public/credentials.json atomically. Restart dependent services if already running.': 61,
} as const

/**
 * Plumbing. DO NOT EDIT.
 */
export type I18nKey = keyof typeof dict
export type LangDict = Record<(typeof dict)[I18nKey], string>
export default dict
