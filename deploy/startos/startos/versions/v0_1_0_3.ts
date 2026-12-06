import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_3 = VersionInfo.of({
  version: '0.1.0:3',
  releaseNotes: {
    en_US:
      'Add zero-token pre-audit credit/quota guards (DeepSeek USD balance floor, Antigravity 5h/weekly quota floors, useG1Credits=false) and a live Check AI Credits & Quotas UI action.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
