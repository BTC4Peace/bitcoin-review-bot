import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_0 = VersionInfo.of({
  version: '0.2.0:0',
  releaseNotes: {
    en_US:
      'Integrate secret-less Bitcoin Audit Worker companion service (tree-sitter-cpp static AST/test mapping + offline BGE/FAISS historical bug RAG), dedicated Test & Harness Auditor stage, non-blocking GitHub Actions CI check-runs ingestion, and smart AST-based round caps.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
