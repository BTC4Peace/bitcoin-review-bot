import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_11 = VersionInfo.of({
  version: '0.3.0:11',
  releaseNotes: {
    en_US:
      'Add read-only CPU/system thermal, load, and memory telemetry (inline on suite/warm-up logs, active-only 60s sampling into bounded /data/telemetry.jsonl, per-job peak summaries, and recent_summary stats in /v1/health and the Check Worker Health & Index action).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
