import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_13 = VersionInfo.of({
  version: '0.3.0:13',
  releaseNotes: {
    en_US:
      'Keep 100% of valid fuzz targets on wide header PRs while auto-budgeting Stage B live fuzz time across targets (preserving downstream valgrind_fuzz/fuzz_coverage/mutation_test budget), raise valgrind_timeout_s to 900s with smooth seed scaling for >10 targets, and raise StartOS max Dynamic Job Overall Timeout to 10800s (3h).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
