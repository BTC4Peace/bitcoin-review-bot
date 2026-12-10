import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_0 = VersionInfo.of({
  version: '0.2.0:0',
  releaseNotes: {
    en_US:
      'Add Mode B zero-compromise dynamic verification on Debian Trixie with Clang 19, lld, ccache (50 GB), ASan/UBSan/IntegerSan, 100% Bitcoin Core targets (Qt6, IPC, ZMQ, Kernel), uncapped CTest/functional/flake stress, parallel libFuzzer with qa-assets seed corpora, Draft PR compile checks, and Warm Up / Clear Build Cache UI actions.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
