import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_15 = VersionInfo.of({
  version: '0.3.0:15',
  releaseNotes: {
    en_US:
      'Fix bcore-mutation analyze integer --timeout flag (preventing exit code 2 on float strings) and surface non-zero analyze CLI errors; set CCACHE_COMPILERCHECK=content across all build environments to preserve ccache across container rebuilds; reuse git worktrees in-place to preserve file mtimes and drastically cut warm-up and incremental PR build times.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
