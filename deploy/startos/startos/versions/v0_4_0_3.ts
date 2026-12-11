import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_3 = VersionInfo.of({
  version: '0.4.0:3',
  releaseNotes: {
    en_US:
      'Audit and compile P1 cherry-picks against the target base branch and park semantic compile conflicts on the rolling conflict issue (aborting before LLMs with zero tokens spent and retrying when target master advances on C/C++/CMake files), sharpen Test Auditor whole-file cumulative allocator checks, align non-C++ lint/CI/contrib suite skips with the worker (preserving functional-tested contrib dirs, .clang-tidy, and sanitizer suppressions), and add a bounded 120s finalization grace window on long dynamic polls.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
