import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.4.0:8',
  releaseNotes: {
    en_US:
      'Pause dynamic_timeout_s while an audit-worker job is queued or warming up so cold/warm startup builds never eat into PR verification budgets, bounded by a separate 4-hour queue wait safety cap (dynamic_queue_wait_timeout_s) with periodic wait status logging.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
