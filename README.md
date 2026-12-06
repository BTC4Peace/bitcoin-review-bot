# bitcoin-review-bot

Standalone, zero-dependency Python **Bitcoin AI code review** for Linux, Windows, and StartOS 0.4+.

Checks out changes in a hardened detached git clone, runs a **blind dual-model audit + independent verification judge** with read-only repository tools, and publishes sanitized reviews back.

### Modes
- **`sync-upstream` (recommended):** Tracks upstream `bitcoin/bitcoin` locally, audits new merges and open contributor PRs on your target repo, pushes mirror branches to your fork via `GH_TOKEN`, and opens/updates reviews via a GitHub App.
- **`poll-once` / `review-pr`:** Polls an existing `needs-audit` PR queue on GitHub or reviews a single PR on demand.

## Architecture

```mermaid
flowchart LR
    SRC["Upstream Git / Open PRs\n(sync-upstream or poll-once)"] --> BOT["bitcoin-review-bot"]
    BOT -->|1. checkout| GIT["Isolated Detached Git Clone"]
    BOT -->|2a. blind Audit A| A["DeepSeek API\n(isolated python -I worker)"]
    BOT -->|2b. blind Audit B| B["Antigravity CLI (agy)\n(read-only stream-json + sandbox)"]
    A --> JUDGE["3. Verification Judge\n(cross-checks claims vs repo)"]
    B --> JUDGE
    JUDGE -->|4. sanitized review + triage| GH["GitHub PR\n(comments + labels)"]
```

### Pipeline Stages

Every stage (`audit_a`, `audit_b`, `judge`) is **modular**: assign any `[backends.<name>]` profile in `config.toml` (`deepseek_api` / `openai_compat` or `agy_cli`) or override per run with `--audit-a`, `--audit-b`, and `--judge`.

1. **Audit A** — Blind pass in an isolated `python -I` worker with path-jailed read-only tools (`read_file`, `grep_code`, `list_dir`).
2. **Audit B** — Blind pass running `agy` in read-only `stream-json` + `--sandbox` mode with explicit deny rules for shell commands, writes, web, and MCP.
3. **Verification Judge** — Independently verifies claims from Audit A and Audit B against the repository before emitting the final review. When `fallback_on_failure = false`, any stage failure aborts cleanly without posting a degraded single-model review; when `true`, it degrades gracefully with a warning banner.
4. **Publishing & Housekeeping** — Strips unsafe HTML/Markdown embeds and local filesystem paths, enforces GitHub's `65,000`-char limit, caches completed audits locally on publish failure, collapses superseded bot reviews on target PRs, and cleans up stale fork branches daily.

## Requirements

- **Python 3.11+** (`dependencies = []`)
- **`git`** on `PATH`
- **`openssl`** on `PATH` (required for GitHub App JWT signing in `sync-upstream`)
- **`gh` (GitHub CLI)** optional — automatically falls back to stdlib HTTPS REST (`urllib.request`)

## Installation

```bash
pip install --no-deps -e .
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python -m bitcoin_review_bot --help
```

## Credentials & Configuration

| Secret | Purpose |
| --- | --- |
| `GH_TOKEN` | GitHub PAT for pushing mirror branches to your fork (or polling/commenting in `poll-once`). Stripped from all AI subprocesses. |
| `DEEPSEEK_API_KEY` | Official DeepSeek API key for `deepseek_api`. |
| GitHub App Client ID + `.pem` | Required for `sync-upstream` to open audited PRs, post reviews, and manage labels on `target_repo` (`chmod 600` on Linux). |
| `GEMINI_API_KEY` *(optional)* | Non-interactive API key auth for `agy_cli` (omit to use Google account OAuth). |

- **Windows:** Store tokens encrypted in Windows Credential Manager via `cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass` (and same for `DEEPSEEK_API_KEY`). Set `BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1` in isolated test runs.
- **Linux:** Store secrets in a `0600` environment file (see [deploy/systemd/env.example](deploy/systemd/env.example)).
- **StartOS:** Entered directly via **Actions → Configure Credentials** in encrypted StartOS storage.

Copy [config.example.toml](config.example.toml) to `config.toml` (gitignored) and fill in your repositories, strictly disjoint `clone_dir` and `work_dir`, `[pipeline]` roles, and `[direct_sync]` settings — see inline comments in [config.example.toml](config.example.toml) for all options. Switching target repositories requires only editing `config.toml` (or **Configure Pipeline & Sync** on StartOS).

Validate your config before running:

```bash
python -c "from pathlib import Path; from bitcoin_review_bot.config import load_config; print(load_config(Path('config.toml')))"
```

## CLI Usage

```bash
# Direct upstream sync: dry-run check (zero AI tokens spent, no PRs opened)
bitcoin-review-bot --config config.toml sync-upstream --dry-run

# Direct upstream sync: continuous polling loop (e.g. every 5 minutes)
bitcoin-review-bot --config config.toml sync-upstream --interval 300

# Queue mode: single poll-and-review cycle or fixed-interval loop
bitcoin-review-bot --config config.toml poll-once
bitcoin-review-bot --config config.toml poll-once --interval 300

# Review one PR on demand, optionally overriding stage backends
bitcoin-review-bot --config config.toml review-pr 123 --judge deepseek_api
```

## Deployment

- **StartOS 0.4.2+ (`.s9pk` — self-hosting):** Build `bitcoin-review-bot_x86_64.s9pk` via `.github/workflows/build-s9pk.yml` (or locally in `deploy/startos/`), sideload it onto StartOS, and configure credentials, repositories, and state import from the StartOS UI. See [deploy/startos/README.md](deploy/startos/README.md) and [deploy/startos/instructions.md](deploy/startos/instructions.md).
- **Linux (`systemd`):** Hardened service/timer units live in [`deploy/systemd/`](deploy/systemd/) (`bitcoin-review-bot-poll.service`, `bitcoin-review-bot-poll.timer`, `env.example`).
- **Windows Task Scheduler:** Helper scripts and XML template live in [`deploy/windows/`](deploy/windows/) (`install-tasks.ps1`, `uninstall-tasks.ps1`, `bitcoin-review-bot-poll.xml`).

## Running Tests

```bash
# Unit test suite
PYTHONPATH=src python -m unittest discover -s tests/unit -v

# End-to-end test suite (local mocks + shims, zero network access required)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## Future Goals

- Implement a full test-suite companion
- Expanded AI backend support (Claude, OpenAI, Grok, ...)
- Upgrade the 2 blind Audit + Judge into several dedicated roles-audits
- 2nd companion for bug hunting

## Next version 2.0 WIP
- Full test-suite companion running in parallel with Bitcoin's CI before auditing
 - Aiming to cover what the current CI doesn't do or can't do
 - Will be launched as an iterative release


## License

MIT — see [LICENSE](LICENSE).
