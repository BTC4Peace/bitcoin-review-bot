import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_2 = VersionInfo.of({
  version: '0.3.0:2',
  releaseNotes: {
    en_US:
      'Add C++/CMake build-tree fingerprint stamp (.built_cpp_tree_sha) to prevent stale-binary reuse on pure-Python PRs, add zero-LLM Run Dynamic Dry-Run action (POST /v1/dynamic/dry-run), stream live CTest/functional_all progress into worker logs and /v1/health (active_job_progress + last_completed_job per-suite timings), and silence repetitive HTTP 200 poll logs.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
