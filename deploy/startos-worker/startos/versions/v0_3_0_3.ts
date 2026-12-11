import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_3 = VersionInfo.of({
  version: '0.3.0:3',
  releaseNotes: {
    en_US:
      'Harden TSan and heavy Phase 3 suites against host OOM/starvation on StartOS: decouple TSan concurrency (tsanCtestJobs=2, tsanFunctionalJobs=1, TSan link=1, scaled timeout-factor), lower fuzz ceiling (fuzzJobs=2 x 4096MB), add a 0.5s Linux /proc physical RSS + host MemAvailable watchdog and pre-suite memory gate (28GB cap / 12GB host reserve), set child oom_score_adj=+900 and universal nice -n 15 + ionice -c 3 across all suites, stream live TSan progress + failure tails, and add a 30s startup warm-up grace delay.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
