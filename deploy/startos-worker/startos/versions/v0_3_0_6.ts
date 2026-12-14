import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_6 = VersionInfo.of({
  version: '0.3.0:6',
  releaseNotes: {
    en_US:
      'Add optional Discord-compatible HTTPS error notification webhook (masked in Configure Worker) alerting on worker/infra errors only (warm-up failures, RAG index errors, HTTP 500s, OOM-GUARD kills, and job timeouts; normal PR test failures do not alert).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
