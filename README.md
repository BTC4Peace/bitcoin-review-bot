# bitcoin-review-bot

Standalone, zero-dependency Python **Bitcoin AI code review** for Linux, Windows, and StartOS 0.4+.

Checks out changes in a hardened detached git clone, runs a **blind dual-model audit + independent verification judge** with read-only repository tools, and publishes sanitized reviews back.

### Modes
- **`sync-upstream` (recommended):** Tracks upstream `bitcoin/bitcoin` locally, audits new merges and open contributor PRs on your target repo, pushes mirror branches to your fork via `GH_TOKEN`, and opens/updates reviews via a GitHub App.
- **`poll-once` / `review-pr`:** Polls an existing `needs-audit` PR queue on GitHub or reviews a single PR on demand.

## Architecture

```mermaid
flowchart LR
    SRC["Upstream Git / Open PRs\n(sync-upstream or poll-once)"] --> BOT["bitcoin-review-bot\n(stdlib-only + secrets)"]
    BOT -->|1. checkout + non-blocking CI| GIT["Isolated Detached Git Clone"]
    BOT -->|2. static + RAG (fail-closed)| WRK["bitcoin-audit-worker\n(secret-less AST + FAISS RAG)"]
    WRK -->|"static_analysis + historical_bugs"| PIPE
    subgraph PIPE["Parallel Blind Audits (per-backend lock)"]
        A["Audit A (DeepSeek API)"]
        B["Audit B (agy CLI)"]
        T["Test Auditor (agy CLI)\nwhen test/ touched"]
    end
    A --> JUDGE["3. Verification Judge\n(cross-checks claims vs repo)"]
    B --> JUDGE
    T --> JUDGE
    JUDGE -->|4. sanitized review + triage| GH["GitHub PR\n(comments + labels)"]
```

### Pipeline Stages

Every stage (`audit_a`, `audit_b`, `judge`, and optional `test_auditor`) is **modular**: assign any `[backends.<name>]` profile in `config.toml` (`deepseek_api` / `openai_compat` or `agy_cli`) or override `audit_a` / `audit_b` / `judge` per run with `--audit-a`, `--audit-b`, and `--judge`.

1. **Preflight & Secret-less Companion Worker (`bitcoin-audit-worker`)** — Before spending AI tokens, `check-credits` / pipeline preflight verifies LLM balances/quotas and companion worker readiness (`GET /v1/health`). When `[audit_worker]` is configured (`fail_open = false` by default), `/v1/analyze` runs deterministic `tree-sitter-cpp` AST/test-mapping and CPU-only FAISS historical bug retrieval (`BAAI/bge-base-en-v1.5`, zero LLM calls, zero secrets) and injects bounded, XML-escaped `<static_analysis>` and `<historical_bugs>` hypotheses. Static changed-function facts also drive smart round caps on `src/` changes that do not modify production C++ code.
2. **Non-Blocking CI Check-Runs (`sync-upstream` target PRs)** — For open target-repo PRs, a single non-blocking `GET /repos/{target_repo}/commits/{head_sha}/check-runs` call summarizes passed, pending, and failed GitHub Actions checks into `<ci_status>` without ever polling or blocking.
3. **Audit A** — Blind pass in an isolated `python -I` worker with path-jailed read-only tools (`read_file`, `grep_code`, `list_dir`).
4. **Audit B** — Blind pass running `agy` in read-only `stream-json` + `--sandbox` mode with explicit deny rules for shell commands, writes, web, and MCP.
5. **Test & Harness Auditor** — Optional specialist stage (`test_auditor = "agy_cli"`, `test_max_rounds = 8` by default) triggered automatically when a PR modifies `test/`, `*/test/*`, or `*_test.cpp` / `*_tests.cpp` / `*_tests.py` files, checking `MAX_NODES`/port bounds, mock cleanup, polling races, and weakened assertions. Stages sharing a backend name serialize cleanly via a per-backend lock while distinct backends run in parallel.
6. **Verification Judge** — Independently verifies claims from Audit A, Audit B, and Test Auditor (`<test_audit>`) against the repository before emitting the final review. When `fallback_on_failure = false`, any stage failure aborts cleanly without posting a degraded review; when `true`, it degrades gracefully with accumulated warning banners.
7. **Publishing & Housekeeping** — Strips unsafe HTML/Markdown embeds and local filesystem paths, enforces GitHub's `65,000`-char limit, caches completed audits locally on publish failure, collapses superseded bot reviews on target PRs, and cleans up stale fork branches daily.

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

- **StartOS 0.4.2+ (`.s9pk` — self-hosting):** Build `bitcoin-audit-worker_x86_64.s9pk` via `.github/workflows/build-worker-s9pk.yml` (see [deploy/startos-worker/README.md](deploy/startos-worker/README.md)) and `bitcoin-review-bot_x86_64.s9pk` via `.github/workflows/build-s9pk.yml` (or locally in `deploy/startos/`). Install and start `bitcoin-audit-worker` first so its bridge API and read-only `credentials.json` are ready for `bitcoin-review-bot` (`0.2.0:0`). See [deploy/startos/README.md](deploy/startos/README.md) and [deploy/startos/instructions.md](deploy/startos/instructions.md).
- **Linux (`systemd`):** Hardened service/timer units live in [`deploy/systemd/`](deploy/systemd/) (`bitcoin-review-bot-poll.service`, `bitcoin-review-bot-poll.timer`, `env.example`).
- **Windows Task Scheduler:** Helper scripts and XML template live in [`deploy/windows/`](deploy/windows/) (`install-tasks.ps1`, `uninstall-tasks.ps1`, `bitcoin-review-bot-poll.xml`).

## Running Tests

```bash
# Core bot unit test suite (stdlib-only)
PYTHONPATH=src python -m unittest discover -s tests/unit -v

# Companion audit worker unit test suite
PYTHONPATH=companion python -m unittest discover -s companion/tests -v

# End-to-end test suite (local mocks + shims, zero network access required)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## Future Goals

- Expanded AI backend support (Claude, OpenAI, Grok, ...)
- Upgrade the 2 blind Audit + Judge into several dedicated role-audits (Phase 1 introduces the dedicated `Test & Harness Auditor`)
- 2nd companion for bug hunting

## Next version 2.0 WIP

- Full test-suite companion running in parallel with Bitcoin's CI before auditing
  - Aiming to cover what the current CI doesn't do or can't do
  - Launched as an iterative release:
    - **Phase 1 (Complete):** Secret-less `bitcoin-audit-worker` companion (`tree-sitter-cpp` static AST/test-mapping + CPU-only FAISS historical bug RAG), `Test & Harness Auditor`, and non-blocking CI check-run ingestion.
    - **Phase 2:** Warm `ccache` incremental C++ builds and targeted `test_bitcoin` / `test_runner.py` execution inside the companion worker via the reserved `suites` contract and `/data/ccache` + `/data/build` layout.
    - **Phase 3:** Targeted mutation testing and time-boxed differential fuzzing (`/data/fuzz_corpora`).

## Credits & Acknowledgements

- **Bruno Garcia (`brunoerg`)** for upstream Bitcoin Core static AST analysis and historical bug RAG tooling used by `bitcoin-audit-worker`:
  - [`brunoerg/bcore-mutation-plan`](https://github.com/brunoerg/bcore-mutation-plan) (pinned at commit `1dffae0184cc6188ba6f247effd507579ad4ab5a`, MIT per `pyproject.toml`) — `tree-sitter-cpp` AST/call-graph analysis and candidate test mapping.
  - [`brunoerg/bcore-mutation-rag`](https://github.com/brunoerg/bcore-mutation-rag) (pinned at commit `d6a6facfa2915adad115bd0cfa84814f9c8701ed`, no explicit license file declared upstream) — Bitcoin Core historical bug dataset (`data/bugs.jsonl`) and FAISS retrieval pipeline.
  - See [deploy/startos-worker/THIRD_PARTY_NOTICES.md](deploy/startos-worker/THIRD_PARTY_NOTICES.md) for full companion third-party dependency notices.
- **Upstream Open-Source Foundations**:
  - **Tree-sitter** & **`tree-sitter-cpp`** — incremental C++ parsing.
  - **FAISS** (Meta AI) — dense vector similarity search.
  - **Sentence-Transformers** (UKPLab) & **BAAI** (`BAAI/bge-base-en-v1.5`) — offline 512-token / 768-dim bi-encoder embeddings.
  - **Start9 Labs** (`@start9labs/start-sdk`) — StartOS service packaging framework.

## License

MIT — see [LICENSE](LICENSE).
