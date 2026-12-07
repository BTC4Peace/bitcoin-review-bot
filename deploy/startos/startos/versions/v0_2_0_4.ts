import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_4 = VersionInfo.of({
  version: '0.2.0:4',
  releaseNotes: {
    en_US:
      'Allow bounded same-file surgical extra_edits for code-move conflicts (e.g., moved functions smuggling unmerged upstream blocks), automatically retry skipped conflicts whenever master advances on their conflicted files, and maintain a single rolling GitHub tracking issue for blocked upstream merges (auto-closed once cleared).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
