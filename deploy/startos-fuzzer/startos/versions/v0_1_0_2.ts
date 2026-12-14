import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_2 = VersionInfo.of({
  version: '0.1.0:2',
  releaseNotes: {
    en_US:
      'Fix qa-assets initial sync timeout (replace --filter=blob:none lazy promisor clone with single shallow --no-checkout --sparse clone and 1800s timeout for fuzz_corpora/fuzz_dicts) and pin CARGO_BUILD_JOBS to buildJobs during Ephyra compiles.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
