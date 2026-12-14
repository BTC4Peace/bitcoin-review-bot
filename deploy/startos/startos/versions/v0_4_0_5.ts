import { IMPOSSIBLE, VersionInfo } from '@start9labs/start-sdk'

export const v0_4_0_5 = VersionInfo.of({
  version: '0.4.0:5',
  releaseNotes: {
    en_US:
      'Upgrade audit quality, test coverage integration, and review readability: add <overlapping_open_prs> prerequisite hints, target-base patch-aware static analysis with automatic upstream SHA fallback, specialized Audit A/B adversarial lenses, smart Test Auditor gating, bench_sanity + lint_check dynamic suite support (15 suites), adaptive routine vs help-wanted review length with collapsible Minor Nits, conditional Key Lines to Double-Check, no redundant passing dynamic-stats prose, and deterministic Line-3 Dynamic status callout injection.',
  },
  migrations: {
    up: async () => {},
    down: IMPOSSIBLE,
  },
})
