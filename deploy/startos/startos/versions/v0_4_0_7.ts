import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_7 = VersionInfo.of({
  version: '0.4.0:7',
  releaseNotes: {
    en_US:
      'Handle git-subtree upstream merges (such as libmultiprocess, secp256k1, minisketch, and leveldb updates) by replaying the merge commit with cherry-pick -m 1 across both direct_sync and conflict_resolver (with -m --first-parent diff extraction and one-time auto-retry for previously blocked subtree entries).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
