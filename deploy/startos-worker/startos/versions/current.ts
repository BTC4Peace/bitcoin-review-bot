import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.3.0:16',
  releaseNotes: {
    en_US:
      'Fix mutation_test Boost.Test --run_test filter (probe --list_content, drop missing/redundant suites, join with colon); collapse fuzz_smoke into single-pass libFuzzer replay+mutation with 1200s per-target cap; raise fuzz_coverage per-target timeout to 300s and preserve partial .profraw results; exclude single-threaded secp256k1.* from tsan_verify unless src/secp256k1/ changed.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
