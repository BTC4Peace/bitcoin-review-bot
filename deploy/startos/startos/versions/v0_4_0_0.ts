import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_0 = VersionInfo.of({
  version: '0.4.0:0',
  releaseNotes: {
    en_US:
      'Add Phase 3 Deep Dynamic Assurance & Ephyra-ready integration: backwards-compatible suites_available negotiation (>=0.1.0:0), <mutation_testing> and <fuzz_coverage> formatting and prompts, TSan/Valgrind/clang-tidy/nowallet_compile/gcc_compile reporting with advisory vs hard-gating semantics, Draft PR nowallet/gcc compile-feedback retry, nested subsystem test/fuzz regex fix (PR #65), and DeepSeek leaked DSML/tool-call XML guard (PR #66).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
