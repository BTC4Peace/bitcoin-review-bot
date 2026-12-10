import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_1 = VersionInfo.of({
  version: '0.4.0:1',
  releaseNotes: {
    en_US:
      'Add Re-Review Target PR StartOS action (and queue-rereview / sync-upstream --rereview-pr CLI support) for immediate Priority-0 re-review of a specific open target-repo PR with optional dynamic verification and prior-comment collapsing without modifying PR labels; also enable dynamic verification and prior-comment collapsing on bot-opened PRs labeled needs-audit.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
