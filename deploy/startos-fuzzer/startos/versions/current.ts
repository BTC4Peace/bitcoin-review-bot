import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.1.0:4',
  releaseNotes: {
    en_US:
      'Add read-only CPU/system thermal, load, and memory telemetry (inline on build preset & fuzz slot logs, active-only 60s sampling into bounded /data/telemetry.jsonl, live & recent_summary stats in /v1/status, the web dashboard, and the Fuzz Status & Private Crashes action).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
