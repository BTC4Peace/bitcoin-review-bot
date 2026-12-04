import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.1.0:1',
  releaseNotes: {
    en_US:
      'Add Export Sync State action (one-click copy/download of direct_sync_state.json while running), default fallback_on_failure to OFF with UI toggle, increase dry-run and initial clone timeout to 1 hour, and enable unbuffered real-time logs.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
