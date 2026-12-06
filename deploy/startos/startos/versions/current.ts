import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.2.0:1',
  releaseNotes: {
    en_US:
      'Make help_wanted_label optional (blank to disable) and expose Help Wanted Label in Configure Pipeline & Sync defaulting to blank (disabled).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
