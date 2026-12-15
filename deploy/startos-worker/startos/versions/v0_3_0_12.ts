import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_12 = VersionInfo.of({
  version: '0.3.0:12',
  releaseNotes: {
    en_US:
      'Treat depends/-only PRs as non-src (skipping system-library dynamic C++ builds/tests while keeping cmake/, CMakeLists.txt, and mixed depends+src PRs in full verification).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
