import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '0.3.0:2',
  releaseNotes: {
    en_US:
      'Add a C++/CMake build-tree fingerprint stamp (.built_cpp_tree_sha) to /data/build so pure-Python test/framework PRs only reuse warm binaries when the compiled binaries match the PR worktree C++ tree (preventing cross-PR stale-binary test failures such as PR #67 -> PR #68 interface_ipc_mining.py).',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
