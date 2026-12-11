import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_2 = VersionInfo.of({
  version: '0.4.0:2',
  releaseNotes: {
    en_US:
      'Broaden leaked tool-call XML/DSML detection in providers/base.py (covering DeepSeek native tool_calls_begin/end tokens, bare <invoke name=...>, <parameter name=...>, <tool_calls>, and <function_call>) and trigger the bounded no-tools retry when stripped output is only a short non-review preamble stub.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
