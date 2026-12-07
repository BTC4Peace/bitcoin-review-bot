import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_5 = VersionInfo.of({
  version: '0.2.0:5',
  releaseNotes: {
    en_US:
      'Skip Markdown link/ref sanitization on raw JSON conflict-resolver responses (mode="resolve") so C++ comments containing GitHub PR URLs or @tags are preserved verbatim, and add a safe unique line-trimmed fallback in apply_extra_edits.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
