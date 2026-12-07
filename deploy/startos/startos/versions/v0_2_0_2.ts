import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_2 = VersionInfo.of({
  version: '0.2.0:2',
  releaseNotes: {
    en_US:
      'Tighten Test & Harness Auditor prompt scoping and timeouts (180s soft / 240s hard), and add a one-line companion audit_worker summary inside the collapsed Token Usage & Review Stats block.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
