import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_6 = VersionInfo.of({
  version: '0.2.0:6',
  releaseNotes: {
    en_US:
      'Improve audit comment and Draft PR conflict banner readability: add a 2-line Top Verdict Callout, fold unaffected review categories into one line, collapse Cross-Audit Reconciliation into <details>, group resolver summary bullets by commit SHA with N-of-M commit counts, and keep fenced git range-diff blocks free of inline backtick artifacts.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
