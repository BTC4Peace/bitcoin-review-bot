import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_6 = VersionInfo.of({
  version: '0.4.0:6',
  releaseNotes: {
    en_US:
      'Add optional Discord-compatible HTTPS webhook notifications (masked in Configure Pipeline & Sync) for new PR/merge pickup, Ready PR / Draft PR / Rolling Conflict Issue posts, and deduplicated once-per-outage LLM credit/quota margin alerts.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
