import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_3_0_14 = VersionInfo.of({
  version: '0.3.0:14',
  releaseNotes: {
    en_US:
      'Add -max_len=65536 to fuzz_smoke Stage A corpus replay, scope --checkaddrman=5 to PRs that touch addrman/netaddress files, and skip 180s deep-fuzz escalation when high-risk header diffs contain only #include/forward-declaration/comment (IWYU) edits.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
