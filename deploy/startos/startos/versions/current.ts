import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.1.0:0',
  releaseNotes: {
    en_US:
      'Initial StartOS 0.4.2 package for bitcoin-review-bot (sync-upstream with DeepSeek V4 Pro + Antigravity CLI).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
