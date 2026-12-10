import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_0 = VersionInfo.of({
  version: '0.3.0:0',
  releaseNotes: {
    en_US:
      'Add Phase 3 deep dynamic assurance and Ephyra-ready sandbox: diff-scoped bcore-mutation + llvm-cov diff coverage, true ThreadSanitizer with pre-built instrumented LLVM 19 libc++, 2-stage deep/idle libfuzzer-nosan + ASan replay + fuzz_dicts + crash auto-minimization + Valgrind MSan-class replay, diff-scoped clang-tidy, secondary compile matrix (ENABLE_WALLET=OFF + GCC), 2-tier priority queue with /v1/dynamic/eval-harness, private local crash storage (/data/fuzz_crashes/), and Phase 2 DWARF -O1 -g -fno-omit-frame-pointer + nested subsystem regex fixes.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
