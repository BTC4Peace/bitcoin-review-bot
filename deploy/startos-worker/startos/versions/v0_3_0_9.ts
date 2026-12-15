import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_9 = VersionInfo.of({
  version: '0.3.0:9',
  releaseNotes: {
    en_US:
      'Fix standalone FUZZ_NONDETERMINISM=1 check in fuzz_smoke (pass explicit seed files up to 128 seeds without libFuzzer -runs=* flags to primary /data/build/bin/fuzz) and log per-target/nondeterminism failure tails in suite completion logs.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
