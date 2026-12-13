import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_4 = VersionInfo.of({
  version: '0.4.0:4',
  releaseNotes: {
    en_US:
      'Harden DeepSeek/OpenAI-compat final-round audit recovery: strengthen FINAL_ROUND_NUDGE to forbid XML/DSML/JSON tool calls when tools are disabled, merge consecutive user nudges in OpenAICompatProvider (avoiding DeepSeek reasoner 400 errors on retry), broaden leaked tool-call detection (bare DSML, <function=...>, <arg_key>, </invoke>, JSON/Python repo tool calls), and automatically retry once (or fail cleanly) when an audit stage returns a malformed stub without review structure.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
