import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_8 = VersionInfo.of({
  version: '0.3.0:8',
  releaseNotes: {
    en_US:
      'Strip fuzz:/unit:/functional: prefixes from mutation_planner candidate test IDs so fuzz_smoke, valgrind_fuzz, fuzz_coverage, unit_stress, flake_stress, tsan_verify, and mutation_test execute mapped candidates cleanly; avoid forwarding unvalidated fuzz targets when 0 targets match; include bench_sanity and lint_check in Run Dynamic Dry-Run.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
