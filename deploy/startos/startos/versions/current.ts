import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.1.0:2',
  releaseNotes: {
    en_US:
      'Neutralize cross-repo GitHub issue/PR/discussion URLs, owner/repo#N refs, and @mentions in mirrored PR bodies and AI review comments to eliminate upstream timeline noise, plus add BITCOIN_REVIEW_BOT_DISABLE_GH opt-out.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
