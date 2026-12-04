# StartOS Package Changelog

All notable changes to the `bitcoin-review-bot` StartOS (`.s9pk`) package are documented here.
Versioning follows StartOS Extended Versioning (`<bot_version>:<pkg_rev>`).

## 0.1.0:1

- Added **Actions -> Export Sync State** (read-only mount, works while running, one-click copy or download of `direct_sync_state.json`).
- Exposed **Fallback on Single-Model Failure** toggle in **Configure Pipeline & Sync**, defaulting to OFF (`fallback_on_failure = false`) so incomplete dual-model runs abort and retry cleanly on the next poll cycle.
- Increased **Run Dry-Run Check** and initial git clone/fetch timeouts to 1 hour (`3600s`) with improved exit-signal/timeout reporting.
- Enabled unbuffered Python output (`PYTHONUNBUFFERED=1`) for real-time StartOS service logs and added automatic cleanup for interrupted initial clones.

## 0.1.0:0

- Initial StartOS 0.4.2+ `.s9pk` package for `bitcoin-review-bot` (`sync-upstream` daemon with DeepSeek API + Antigravity CLI).
- Added UI actions for **Configure Credentials**, **Configure Pipeline & Sync**, **Import Sync State**, and **Run Dry-Run Check**, with critical startup tasks requiring credentials and repository configuration.
