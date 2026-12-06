import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_0 = VersionInfo.of({
  version: '0.1.0:0',
  releaseNotes: {
    en_US:
      'Initial StartOS release of Bitcoin Audit Worker with tree-sitter C++ static AST analysis, test mapping, and offline BAAI/bge-base-en-v1.5 FAISS historical bug RAG.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
