import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_1 = VersionInfo.of({
  version: '0.1.0:1',
  releaseNotes: {
    en_US:
      'Add deduplicated once-per-outage Discord webhook alert when Part 2 LLM credit/quota check drops below configured margin (reusing the configured webhook URL).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
