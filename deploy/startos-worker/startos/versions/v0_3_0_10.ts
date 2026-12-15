import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_10 = VersionInfo.of({
  version: '0.3.0:10',
  releaseNotes: {
    en_US:
      'Run standalone /data/build/bin/fuzz replay in fuzz_smoke with Bitcoin Core dynamic fuzz determinism active (unset FUZZ_NONDETERMINISM so CheckGlobals does not false-positive SIGABRT on clean upstream targets like i2p/rpc).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
