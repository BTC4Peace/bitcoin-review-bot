import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_0 = VersionInfo.of({
  version: '0.3.0:0',
  releaseNotes: {
    en_US:
      'Add Mode B zero-compromise dynamic verification & fuzzing integration: Strict Skip Matrix suite selection, Clang ASan/UBSan + 100% CTest + 308 functional/extended + 10x flake + parallel libFuzzer reporting in <dynamic_verification>, deterministic help-wanted gate on failures or timeouts, shared Draft PR compile gate with 1 bounded compiler-feedback retry, and P1/P2 vs P3 trust gating.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
