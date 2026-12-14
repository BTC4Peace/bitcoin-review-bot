import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_1_0_0 = VersionInfo.of({
  version: '0.1.0:0',
  releaseNotes: {
    en_US:
      'Initial StartOS release of Bitcoin Fuzz Lab with 24/7 multi-engine fuzzing (Ephyra, AFL++, Honggfuzz, libFuzzer), ASan/UBSan/IntegerSan/LSan/Valgrind replay, 60/40 fork-diff target planning, private crash vault, optional audit-worker preemption, and opt-in bounded LLM Ephyra harness hill-climbing.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
