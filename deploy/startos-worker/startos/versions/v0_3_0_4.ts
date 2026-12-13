import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_4 = VersionInfo.of({
  version: '0.3.0:4',
  releaseNotes: {
    en_US:
      'Scope feature_dbcrash.py under ASan to DB/chainstate/storage PRs (matching upstream ASan CI), run full Phase 3 dynamic verification on target-base patch_text submissions, run 10x concurrent flake_stress before functional_all (with RAM guard) so modified functional tests are never starved, refine non-C++ lint/CI/contrib classification while preserving functional-tested contrib dirs and C++/CMake/suppression files, and split Valgrind build vs replay timeouts while bumping valgrind_timeout_s to 600s.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
