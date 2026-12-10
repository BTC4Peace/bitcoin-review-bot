import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_1 = VersionInfo.of({
  version: '0.3.0:1',
  releaseNotes: {
    en_US:
      'Raise functional_all default timeout from 1800s to 2700s (scaling with dynamicTimeoutS * 0.6), parse test_runner.py stdout progress when results.csv is absent on timeout so partial pass/total counts are reported accurately, and prevent a per-suite timeout from short-circuiting unrelated downstream Phase 3 suites while overall job budget remains.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
