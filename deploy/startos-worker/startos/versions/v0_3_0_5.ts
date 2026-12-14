import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_5 = VersionInfo.of({
  version: '0.3.0:5',
  releaseNotes: {
    en_US:
      'Add target-base patch-aware /v1/analyze (capabilities: analyze_patch) and harden Phase 3 dynamic test rigor: fix fuzz_coverage standalone invocation and multi-line llvm-cov region parsing, fix mutation_test logging, sparse-coverage starvation (25% floor), and targeted functional-test mutant killing, fix clang_tidy warning_count logging, auto-probe LSan (detect_leaks=1) on unit/fuzz/bench binaries with Qt leak-safe handling, expand safe TSan functional prefixes (excluding libstdc++ IPC/ZMQ), add bench_sanity and fast ruff/py_compile/conflict-marker lint_check suites, and add candidate unit/functional stress fallback when production C++ changes without modified tests.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
