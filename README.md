# bitcoin-review-bot

Standalone, cross-platform (Windows & Debian Linux) local post-merge **Bitcoin Core AI code reviewer bot** with **zero external Python dependencies** and **zero open inbound ports**.

Designed to pair with a lightweight GitHub Actions queue producer (such as [`BTC4Peace/bitcoin-agentic-workflow`](https://github.com/BTC4Peace/bitcoin-agentic-workflow)): GitHub Actions opens isolated review PRs (`review/base-*`..`review/merge-*`) when merges land on Bitcoin Core and sends a contentless `ntfy` wake-up ping. This bot runs on your local machine or home server (e.g. a Start9 Server One Debian VM), checks out the code in a hardened detached clone, runs a **blind dual-model audit + independent verification judge**, and posts a sanitized review back to GitHub.

## Architecture

```mermaid
flowchart LR
    GHA["GitHub Actions\n(creates review PR + needs-audit)"] -->|contentless ping| NTFY["ntfy.sh / self-hosted ntfy\n(HTTPS SSE)"]
    NTFY -->|outbound SSE wake-up| BOT["bitcoin-review-bot\n(watch / poll-once)"]
    BOT -->|1. poll queue & checkout| GIT["Isolated Detached Git Clone"]
    BOT -->|2a. blind Audit A| DS["DeepSeek API\n(isolated python -I worker)"]
    BOT -->|2b. blind Audit B| AGY["Antigravity CLI (agy)\n(--mode=plan --sandbox)"]
    DS --> JUDGE["3. Verification Judge\n(agy / Gemini Neon)"]
    AGY --> JUDGE
    JUDGE -->|4. sanitized comment + label swap| GH["GitHub PR\n(needs-audit -> audited)"]
```

### Pipeline Stages

1. **Audit A (`deepseek_api`)** — Blind first-pass audit via DeepSeek Reasoner inside an isolated `python -I` subshell with path-jailed read-only repository tools (`read_file`, `grep_code`, `list_dir`).
2. **Audit B (`agy_cli`)** — Independent blind audit via Antigravity CLI (`agy`) in read-only `--mode=plan --sandbox` from an empty working directory.
3. **Verification Judge (`agy_cli`)** — Independently verifies every claimed finding from Audit A and Audit B against the repository before producing the final grounded review. Automatically degrades gracefully if one auditor fails (`fallback_on_failure = true`).
4. **Publishing & Triage** — Strips unsafe Markdown/HTML embeds, enforces GitHub's comment size cap (`65,000` chars), posts the review, removes `needs-audit`, adds `audited`, and attaches `help wanted` if a high/critical issue is confirmed.

## Requirements

- **Python 3.11+** standard library only (`dependencies = []` — zero third-party runtime packages).
- **`git`** installed and available on `PATH`.
- **`gh` (GitHub CLI)** optional (recommended) — automatically falls back to stdlib HTTPS REST (`urllib.request`) when unavailable.
- **Antigravity CLI (`agy`)** authenticated via your official Google AI Pro login (`agy --version`) if using the `agy_cli` backend.

## Installation

Install in editable mode without pulling external packages:

```bash
pip install --no-deps -e .
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python -m bitcoin_review_bot --help
```

## Credentials & Environment Variables

Secrets are **never** stored in `config.toml`. The bot resolves secrets from environment variables first, and on **Windows** automatically falls back to **Windows Credential Manager** (Generic Credentials under `bitcoin-review-bot/<VAR_NAME>`):

| Variable | Credential Manager Target | Purpose |
| --- | --- | --- |
| `GH_TOKEN` | `bitcoin-review-bot/GH_TOKEN` | Fine-grained GitHub PAT scoped **only** to the target repository (`Pull requests: Read & write`, `Issues: Read & write`, `Contents: Read` if private). Kept strictly in the outer bot process and stripped from all AI subprocesses. |
| `DEEPSEEK_API_KEY` | `bitcoin-review-bot/DEEPSEEK_API_KEY` | Official DeepSeek API key for `deepseek_api` (Audit A). |
| `NTFY_TOKEN` | `bitcoin-review-bot/NTFY_TOKEN` | Optional Bearer token for subscribing to a protected `ntfy` topic. |

### Windows (Recommended: Windows Credential Manager)

Store secrets encrypted at rest with `cmdkey` instead of plaintext User environment variables:

```powershell
cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass:<your-fine-grained-pat>
cmdkey /generic:bitcoin-review-bot/DEEPSEEK_API_KEY /user:token /pass:<your-deepseek-api-key>
# Optional (only if your ntfy topic requires auth):
cmdkey /generic:bitcoin-review-bot/NTFY_TOKEN /user:token /pass:<your-ntfy-token>
```

Set `BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1` to disable Credential Manager lookups (for example, in isolated test environments).

### Linux / Debian

Store credentials in a root- or service-owned `0600` environment file (see `deploy/systemd/env.example`).

## Configuration (`config.toml`)

1. Copy `config.example.toml` to `config.toml` (ignored by Git):

   ```bash
   cp config.example.toml config.toml
   ```

2. Edit `config.toml`:
   - Set `[repository].owner_repo` to your target `owner/repo`.
   - Set `[repository].clone_dir` and `[repository].work_dir` — they **must be strictly disjoint** (neither inside the other) and outside personal files.
   - Set `[ntfy].url` and `[ntfy].topic` to match your GitHub Actions workflow secrets.
   - Optionally customize `[pipeline]` backend assignments (`deepseek_api`, `agy_cli`, `gemini_api`, `grok_cli`, or any OpenAI-compatible endpoint).

3. Validate your configuration:

   ```bash
   python -c "from pathlib import Path; from bitcoin_review_bot.config import load_config; print(load_config(Path('config.toml')))"
   ```

## CLI Usage

```bash
# 1. Run a startup catch-up poll, then listen to outbound ntfy SSE wake-ups (?since=none)
bitcoin-review-bot --config config.toml watch

# 2. Run a single GitHub queue poll-and-review cycle (used by OS fallback timers)
bitcoin-review-bot --config config.toml poll-once

# 3. Review one specific PR number on demand (refuses cross-repository fork PRs)
bitcoin-review-bot --config config.toml review-pr 123
```

You can also run via `python -m bitcoin_review_bot --config config.toml <subcommand>`.

## Deployment

### Windows Task Scheduler

Helper scripts and Task Scheduler 1.2 XML templates are in `deploy/windows/`:

- `deploy/windows/install-tasks.ps1` — Registers `BitcoinReviewBot-PollOnce` (periodic offline catch-up) and optionally `-InstallWatch` (`BitcoinReviewBot-Watch` at logon).
- `deploy/windows/uninstall-tasks.ps1` — Cleanly removes the scheduled tasks.
- `deploy/windows/bitcoin-review-bot-poll.xml` & `deploy/windows/bitcoin-review-bot-watch.xml` — Importable XML templates.

```powershell
.\deploy\windows\install-tasks.ps1 -ConfigPath "C:\bitcoin-review-bot\config.toml" -WorkingDir "C:\bitcoin-review-bot" -InstallWatch
```

### Debian / Start9 Server One VM (`systemd`)

Hardened unit files (`NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`) live in `deploy/systemd/`:

- `deploy/systemd/bitcoin-review-bot-watch.service` — Always-on `watch` daemon.
- `deploy/systemd/bitcoin-review-bot-poll.service` — Oneshot `poll-once` fallback service.
- `deploy/systemd/bitcoin-review-bot-poll.timer` — Persistent 10-minute fallback timer to catch anything missed while offline.
- `deploy/systemd/env.example` — Template for `/etc/bitcoin-review-bot/env` (`chmod 600`).

```bash
sudo cp deploy/systemd/env.example /etc/bitcoin-review-bot/env
sudo chmod 600 /etc/bitcoin-review-bot/env
sudo cp deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bitcoin-review-bot-watch.service bitcoin-review-bot-poll.timer
```

## Switching Target Repositories

To move from `BTC4Peace/bitcoin-agentic-workflow` to any other repository, update only `config.toml`:

- `[repository].owner_repo`
- `[repository].clone_dir` and `[repository].work_dir`
- Optionally `[repository].queue_label`, `reviewed_label`, `help_wanted_label`, and `[ntfy].topic`

No Python code changes are needed.

## Running Tests

```bash
# Unit test suite
PYTHONPATH=src python -m unittest discover -s tests/unit -v

# End-to-end test suite (local mocks + shims, zero network access required)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## Security Model

- **Zero Inbound Ports**: Connects outbound only via HTTPS SSE (`?since=none`) — no webhooks, reverse proxies, or port forwarding.
- **Zero Payload Trust**: Incoming `ntfy` SSE `message` events only trigger an authoritative GitHub poll; message payloads are never trusted or executed.
- **Cross-Repository Fork Blocking**: Enforces `isCrossRepository == false` in both `poll-once` and `review-pr`.
- **Hardened Git Isolation**: Dedicated detached clone with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `--no-ext-diff`, and `--no-textconv`.
- **Read-Only AI Sandboxing**: `agy` runs with `--mode=plan --sandbox` from an empty `cwd` (preventing repo `AGENTS.md`/`GEMINI.md` auto-loading); `deepseek_api` runs in an isolated `python -I` subshell with path-jailed tools blocking symlinks, reparse points, `.git`, NTFS ADS, and reserved device names.
- **Secret Stripping & Redaction**: `GH_TOKEN`, `GITHUB_TOKEN`, `NTFY_*`, and sibling API keys are stripped from AI subprocesses and automatically redacted from logs.
- **Prompt Injection & Output Sanitization**: Diff/audit XML tags are escaped, external PR comments are never fetched, `sanitize_markdown` strips image/HTML embeds, and comments are capped at `65,000` characters.

## License

MIT — see [LICENSE](LICENSE).
