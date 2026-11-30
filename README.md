# bitcoin-review-bot

Standalone, cross-platform (Windows & Debian Linux) local post-merge **Bitcoin Core AI code reviewer bot**.

Designed to pair with a lightweight GitHub Actions queue producer (such as [`BTC4Peace/bitcoin-agentic-workflow`](https://github.com/BTC4Peace/bitcoin-agentic-workflow)): GitHub Actions opens isolated review PRs (`review/base-*`..`review/merge-*`) with the `needs-audit` label when merges land on Bitcoin Core. This bot polls GitHub from your local machine or home server (e.g. a Start9 Server One Debian VM), checks out the code in a hardened detached clone, runs a **blind dual-model audit + independent verification judge**, and posts a sanitized review back to GitHub.

## Architecture

```mermaid
flowchart LR
    GHA["GitHub Actions\n(creates review PR + needs-audit)"] --> GHQ["GitHub PR Queue\n(needs-audit label)"]
    GHQ -->|periodic poll-once / --interval| BOT["bitcoin-review-bot"]
    BOT -->|1. checkout| GIT["Isolated Detached Git Clone"]
    BOT -->|2a. blind Audit A| DS["DeepSeek API\n(isolated python -I worker)"]
    BOT -->|2b. blind Audit B| AGY["Antigravity CLI (agy)\n(read-only stream-json + sandbox)"]
    DS --> JUDGE["3. Verification Judge\n(agy / Gemini Neon)"]
    AGY --> JUDGE
    JUDGE -->|4. sanitized comment + label swap| GH["GitHub PR\n(needs-audit -> audited)"]
```

### Pipeline Stages

Every stage (`audit_a`, `audit_b`, and `judge`) is **modular**: assign any configured `[backends.<name>]` profile in `config.toml` or override any role on the CLI (`--audit-a`, `--audit-b`, `--judge`). Supported backends currently include **DeepSeek (`deepseek_api` / `openai_compat`)** and **Gemini 4 Neon via Antigravity CLI (`agy_cli`)**, and you can define multiple named profiles (e.g. `deepseek_reasoner`, `deepseek_chat`, `gemini-4-neon-high`, `gemini-4-neon-medium`).

1. **Audit A** (default: `deepseek_api`) — Blind first-pass audit. With `deepseek_api`, runs inside an isolated `python -I` subshell with path-jailed read-only repository tools (`read_file`, `grep_code`, `list_dir`).
2. **Audit B** (default: `agy_cli`) — Independent blind audit. With `agy_cli`, runs Antigravity CLI (`agy`) in read-only `stream-json` + `--sandbox` mode with explicit deny rules for commands, writes, web, and MCP from an empty working directory.
3. **Verification Judge** (default: `agy_cli`, easily swappable to `deepseek_api`) — Independently verifies every claimed finding from Audit A and Audit B against the repository before producing the final grounded review. Automatically degrades gracefully if one auditor or the Judge fails (`fallback_on_failure = true`), preferring the non-Judge auditor when Judge fails.
4. **Publishing & Triage** — Strips unsafe Markdown/HTML embeds and local `file://`/filesystem paths, enforces GitHub's comment size cap (`65,000` chars), posts the review, removes `needs-audit`, adds `audited`, and attaches `help wanted` if a high/critical issue is confirmed.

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

| Variable | Credential Manager Target | Purpose |
| --- | --- | --- |
| `GH_TOKEN` | `bitcoin-review-bot/GH_TOKEN` | Fine-grained GitHub PAT scoped **only** to the target repository (`Pull requests: Read & write`, `Issues: Read & write`, `Contents: Read` if private). Kept strictly in the outer bot process and stripped from all AI subprocesses. |
| `DEEPSEEK_API_KEY` | `bitcoin-review-bot/DEEPSEEK_API_KEY` | Official DeepSeek API key for `deepseek_api` (Audit A). |

### Windows (Recommended: Windows Credential Manager)

Store secrets encrypted at rest with `cmdkey` (omit the value after `/pass` so `cmdkey` prompts interactively and your keys are never saved in PowerShell history):

```powershell
cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass
cmdkey /generic:bitcoin-review-bot/DEEPSEEK_API_KEY /user:token /pass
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
   - Assign any configured `[backends.<name>]` profile to `audit_a`, `audit_b`, and `judge` under `[pipeline]`. For example, to run **DeepSeek Audit A + Gemini 4 Neon Audit B + DeepSeek Judge**:

     ```toml
     [pipeline]
     audit_a = "deepseek_api"
     audit_b = "agy_cli"
     judge = "deepseek_api"
     ```

3. Validate your configuration:

   ```bash
   python -c "from pathlib import Path; from bitcoin_review_bot.config import load_config; print(load_config(Path('config.toml')))"
   ```

## CLI Usage

```bash
# 1. Run a single GitHub queue poll-and-review cycle (recommended for OS timers)
bitcoin-review-bot --config config.toml poll-once

# 2. Poll continuously on a fixed interval (e.g. every 300 seconds / 5 minutes; Ctrl+C to stop)
bitcoin-review-bot --config config.toml poll-once --interval 300

# 3. Review one specific PR number on demand (refuses cross-repository fork PRs)
bitcoin-review-bot --config config.toml review-pr 123

# 4. Override any stage backend per run without editing config.toml
bitcoin-review-bot --config config.toml review-pr 123 --judge deepseek_api
bitcoin-review-bot --config config.toml review-pr 123 --audit-a deepseek_api --audit-b agy_cli --judge deepseek_api

# 5. Direct upstream sync mode (tracks bitcoin/bitcoin:master locally, audits first,
#    pushes mirror/pr-* to your fork via GH_TOKEN, opens audited PRs on target_repo via GitHub App)
bitcoin-review-bot --config config.toml sync-upstream --dry-run
bitcoin-review-bot --config config.toml sync-upstream --interval 300
```

You can also run via `python -m bitcoin_review_bot --config config.toml <subcommand>`.

## Deployment

### Windows Task Scheduler

Helper scripts and a Task Scheduler 1.2 XML template live in `deploy/windows/`:

- `deploy/windows/install-tasks.ps1` — Registers `BitcoinReviewBot-PollOnce` (polls every 5 minutes by default; customizable with `-PollIntervalMinutes`).
- `deploy/windows/uninstall-tasks.ps1` — Cleanly removes the scheduled task.
- `deploy/windows/bitcoin-review-bot-poll.xml` — Importable XML template.

```powershell
.\deploy\windows\install-tasks.ps1 -ConfigPath "C:\bitcoin-review-bot\config.toml" -WorkingDir "C:\bitcoin-review-bot"
```

### Debian / Start9 Server One VM (`systemd`)

Hardened unit files (`NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`) live in `deploy/systemd/`:

- `deploy/systemd/bitcoin-review-bot-poll.service` — Oneshot `poll-once` service.
- `deploy/systemd/bitcoin-review-bot-poll.timer` — Persistent 5-minute timer (catches anything queued while offline).
- `deploy/systemd/env.example` — Template for `/etc/bitcoin-review-bot/env` (`chmod 600`).

```bash
sudo cp deploy/systemd/env.example /etc/bitcoin-review-bot/env
sudo chmod 600 /etc/bitcoin-review-bot/env
sudo cp deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bitcoin-review-bot-poll.timer
```

## Switching Target Repositories

To swap, update only `config.toml`:

- `[repository].owner_repo`
- `[repository].clone_dir` and `[repository].work_dir`
- Optionally `[repository].queue_label`, `reviewed_label`, and `help_wanted_label`

No Python code changes are needed.

## Running Tests

```bash
# Unit test suite
PYTHONPATH=src python -m unittest discover -s tests/unit -v

# End-to-end test suite (local mocks + shims, zero network access required)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## License

MIT — see [LICENSE](LICENSE).
