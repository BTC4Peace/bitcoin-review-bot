import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_1 = VersionInfo.of({
  version: '0.1.0:1',
  releaseNotes: {
    en_US:
      'Fix upstream mutant_rag BugIndex initialization and manifest.json isolation, fix nested MutationContext extraction for bcore-mutation-plan, and surface RAG error details in health checks.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
