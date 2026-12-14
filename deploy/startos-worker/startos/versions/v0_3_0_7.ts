import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_7 = VersionInfo.of({
  version: '0.3.0:7',
  releaseNotes: {
    en_US:
      'Raise bench_sanity timeout from 180s to 600s so bench_bitcoin -sanity-check completes reliably under -O1 ASan/UBSan/IntegerSan without false timeout failures.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
