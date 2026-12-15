import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_3 = VersionInfo.of({
  version: '0.1.0:3',
  releaseNotes: {
    en_US:
      'Install capnproto, libcapnp-dev, and libzmq3-dev so all C++ fuzz presets build cleanly; fix Ephyra suite discovery for case-studies/bitcoin/cluster-mempool; add build-failure & skipped-slot backoff and expose per-preset build_errors in /v1/status and the dashboard.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
