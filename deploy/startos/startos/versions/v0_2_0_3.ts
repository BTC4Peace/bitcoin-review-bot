import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_2_0_3 = VersionInfo.of({
  version: '0.2.0:3',
  releaseNotes: {
    en_US:
      'Add hunk-only diff3 AI conflict resolution for conflicting upstream cherry-picks into Draft PRs with collapsible git range-diff banners, automatic resolution drop and fresh Phase 1 audit once prerequisite PRs merge into the target base, and StartOS UI controls (defaulting to ON with agy_cli).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
