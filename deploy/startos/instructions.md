# Bitcoin Review Bot on StartOS

Automated dual-model Bitcoin Core code audit bot (`sync-upstream`) running as an isolated StartOS 0.4 service.

## First-Time Setup

1. Open **Actions -> Configure Credentials** and enter:
   - `GH_TOKEN` (GitHub PAT for pushing mirror branches to your fork repo)
   - `DEEPSEEK_API_KEY` (DeepSeek API key)
   - `GitHub App Client ID`
   - `GitHub App Private Key (.pem)` (raw or base64-encoded PEM)
   - Optionally `GEMINI_API_KEY` (for non-interactive `agy` auth; leave blank to authenticate `agy` interactively via Google OAuth).
2. Open **Actions -> Configure Pipeline & Sync** and set:
   - `Target Repository` (`owner/repo`) and `Fork Repository` (`your-owner/your-fork`)
   - `Branch Prefix`, optional `Trusted Authors`, AI backend roles, models, timeouts, and rate limits.
3. *(Optional, for migrating from another machine with zero duplicate PRs)* Stop your existing bot, then open **Actions -> Import Sync State** and paste your existing `direct_sync_state.json` (raw or base64-encoded). You can export it back anytime (even while running) via **Actions -> Export Sync State**.
4. If using Antigravity (`agy_cli`) with a Google subscription instead of `GEMINI_API_KEY`, authenticate once over local SSH:
   ```bash
   start-cli package attach bitcoin-review-bot
   HOME=/data/home agy
   ```
5. Run **Actions -> Check AI Credits & Quotas** to inspect live DeepSeek USD balance and Antigravity 5-hour/weekly quotas, then **Actions -> Run Dry-Run Check** to verify git sync and GitHub connectivity, then **Start** the service.
6. View live audit progress anytime under **Logs** (accessible remotely over Tor Browser).
