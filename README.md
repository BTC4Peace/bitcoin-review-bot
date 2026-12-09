# bitcoin-review-bot

Standalone, zero-dependency Python **Bitcoin AI code review & dynamic verification** system for Linux, Windows, and StartOS 0.4+.

Checks out merges and open PRs in a detached git clone, runs **static AST/test-mapping + historical bug RAG + full-sanitizer C++/functional/fuzz dynamic verification** via a companion worker, executes a **blind dual-model audit + specialist test auditor + verification judge**, and publishes reviews back to GitHub.

### Modes
- **`sync-upstream` (recommended):** Tracks upstream `bitcoin/bitcoin` locally, audits new merges (with optional AI conflict resolution into compile-checked Draft PRs) and open contributor PRs on `target_repo`, pushes mirror branches to your fork, and publishes reviews & labels via a GitHub App.
- **`poll-once` / `review-pr`:** Polls an existing `needs-audit` PR queue on GitHub or reviews a single PR on demand.

## Architecture

```mermaid
flowchart LR
    SRC["Upstream Git / Open PRs<br/>(sync-upstream or poll-once)"] --> BOT["bitcoin-review-bot 0.3.0<br/>(stdlib-only + secrets)"]
    BOT -->|"1. checkout + non-blocking CI"| GIT["Isolated Detached Git Clone"]
    BOT -->|"2. static + RAG (fail-closed)"| WRK["bitcoin-audit-worker 0.2.0<br/>(secret-less AST + FAISS + Mode B)"]
    BOT -->|"3. Mode B dynamic + fuzz<br/>(P1 upstream + P2 trusted only)"| WRK
    subgraph PIPE["4. Parallel Blind Audits (per-backend lock)"]
        A["Audit A (DeepSeek API)"]
        B["Audit B (agy CLI)"]
        T["Test Auditor (agy CLI)<br/>when test/ touched"]
    end
    GIT -->|"diff + ci_status"| PIPE
    WRK -->|"static + historical_bugs + dynamic_verification"| PIPE
    A --> JUDGE["5. Verification Judge<br/>(cross-checks claims vs repo)"]
    B --> JUDGE
    T --> JUDGE
    JUDGE -->|"6. deterministic failure gate<br/>+ sanitized review & triage"| GH["GitHub PR<br/>(comments + labels)"]
```

### Pipeline Stages

Every AI stage (`audit_a`, `audit_b`, `judge`, `test_auditor`, `conflict_resolver`) is **modular**: assign any `[backends.<name>]` profile in `config.toml` (`deepseek_api` / `openai_compat` or `agy_cli`) or override `audit_a` / `audit_b` / `judge` per run with `--audit-a`, `--audit-b`, and `--judge`.

1. **Preflight & Secret-less Companion Worker (`bitcoin-audit-worker`)** — When `[audit_worker]` is configured, `POST /v1/analyze` runs deterministic `tree-sitter-cpp` AST/test-mapping and CPU-only FAISS historical bug retrieval (`BAAI/bge-base-en-v1.5`) and injects bounded, XML-escaped `<static_analysis>` and `<historical_bugs>` hypotheses. Static changed-function facts also drive smart round caps on `src/` changes that do not modify production C++ code.
2. **Mode B: Zero-Compromise Dynamic Verification & Fuzzing (`bitcoin-audit-worker 0.2.0+`)** — When `dynamic_enabled = true`, trusted PRs submit an asynchronous verification job in an isolated git worktree:
   - **Sanitizer & Assertion Stack:** Compiles `bitcoind`, `bitcoin-node` (IPC/multiprocess), `bitcoin-qt` (Qt6 GUI), `bitcoin-cli`, `bitcoin-tx`, `bitcoin-util`, `bitcoin-wallet`, `bitcoin`, `bitcoin-chainstate`, `libbitcoinkernel`, `test_bitcoin`, `test_bitcoin-qt`, `test_kernel`, `bench_bitcoin`, and `fuzz` with `-DSANITIZERS=address,float-divide-by-zero,integer,undefined`, `-ftrivial-auto-var-init=pattern`, `-DARENA_DEBUG -DDEBUG_LOCKORDER -DDEBUG_LOCKCONTENTION -DRPC_DOC_CHECK -DABORT_ON_FAILED_ASSUME`, upstream `test/sanitizer_suppressions/ubsan`, and `llvm-symbolizer`. Surfaces new Clang warnings introduced in changed files (`diff_warnings`).
   - **Suites & Skip Matrix:** Skips a suite *only* when the code/binaries it tests are byte-identical (e.g., pure docs/translations or standalone `.py` tests skipping C++ builds):
     - **`ctest_all`** — 100% of CMake `ctest -j8 --no-tests=error` (`test_bitcoin`, headless `test_bitcoin-qt` via `QT_QPA_PLATFORM=minimal`, `test_kernel`, `secp256k1`, `ipc_test`).
     - **`unit_stress`** — `5×` extra repeats (`--catch_system_error=no`) on all modified `*_tests.cpp` Boost suites (and `test_bitcoin-qt` when Qt tests change).
     - **`functional_all`** — 100% of all functional + `--extended` tests (`feature_pruning.py`, `feature_dbcrash.py`, `feature_index_prune.py`, `feature_utxo_abort_on_error.py`, `interface_ipc*.py`, `interface_zmq.py`, `interface_gui.py`, `tool_rpcauth.py`, `tool_utils.py`, `tool_bitcoin_chainstate.py`, and expanded `tool_bench_sanity_check.py`).
     - **`flake_stress`** — `10×` concurrent runs on all modified `test/functional/*.py` files via `test_runner.py` (shared `create_cache.py` + unique `--portseed` per run; flags `skipped_all` anomalies).
     - **`fuzz_smoke`** — Dedicated `/data/build-fuzz` (`-DBUILD_FOR_FUZZING=ON -DSANITIZERS=fuzzer,address,undefined,float-divide-by-zero,integer`) running all modified + mapped fuzz targets in parallel (`-j4`, `30s` each / `60s` for pure fuzz PRs, `-rss_limit_mb=8000 -reload=0`) with lazily sparse-fetched `bitcoin-core/qa-assets` seed corpora.
3. **AI Conflict Resolution, Compile Gate & Auto-Dropper** — When an upstream merge conflicts with `target_base`:
   - Resolves `diff3` conflict hunks (plus bounded same-file `extra_edits`) while strictly guarding protected consensus paths (`conflict_protected_paths`) and rejecting binary/file-scope violations.
   - **`draft_compile_check` Gate:** Before pushing or auditing, compiles the locally-resolved patch across all targets inside `bitcoin-audit-worker`. On compile failure, feeds the exact `clang++` error tail (`<compile_error>`) back to `conflict_resolver` for **1 bounded retry**; if retry #1 still fails compilation, records the merge in `pending_conflicts` and updates a single rolling GitHub tracking issue.
   - Opens compiled resolutions as **Draft PRs** with a commit-grouped resolver summary and collapsible `git range-diff`. On subsequent cycles, automatically retries `pending_conflicts` whenever `target_base` advances (auto-closing the tracking issue once empty) and **auto-drops** conflict resolutions + re-audits cleanly + promotes Draft → Ready for Review once prerequisite merges land on `target_base`.
4. **Non-Blocking CI Check-Runs (`sync-upstream` target PRs)** — For open target-repo PRs, a single non-blocking `GET /repos/{target_repo}/commits/{head_sha}/check-runs` call summarizes passed, pending, and failed GitHub Actions checks into `<ci_status>` without polling or blocking.
5. **Audit A, Audit B & Test & Harness Auditor** —
   - **Audit A:** Blind pass in an isolated `python -I` worker.
   - **Audit B:** Blind pass running `agy` in read-only `stream-json` + `--sandbox` mode.
   - **Test & Harness Auditor:** Specialist stage triggered when a PR modifies `test/`, `*/test/*`, or `*_test.cpp` / `*_tests.cpp` / `*_tests.py` files, checking `MAX_NODES`/port bounds, mock cleanup, polling races, and weakened assertions. Stages sharing a backend serialize cleanly via a per-backend lock while distinct backends run in parallel.
6. **Verification Judge & Deterministic Anti-Faulty-PR Gate** — Independently verifies claims from Audits and `<dynamic_verification>` against the repository before emitting a concise top verdict callout and review. **Deterministic enforcement:** if any dynamic build, sanitizer check, CTest, functional/extended test, flake run, fuzz target, or timeout fails, the bot deterministically forces the `help wanted` label and prepends a `❌ Dynamic Verification Failed` banner—regardless of LLM output. If the dynamic worker is unreachable on a trusted PR, fail-open adds a visible `⚠️ Dynamic Verification Unavailable` warning.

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

Copy [config.example.toml](config.example.toml) to `config.toml` (gitignored) and fill in your repositories, strictly disjoint `clone_dir` and `work_dir`, `[pipeline]` roles, `[direct_sync]` settings, and optional `[audit_worker]` (including Mode B `dynamic_*`) settings — see inline comments in [config.example.toml](config.example.toml) for all options. Switching target repositories requires only editing `config.toml` (or **Configure Pipeline & Sync** on StartOS).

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

- **StartOS 0.4.2+ (`.s9pk` — self-hosting):** Build `bitcoin-audit-worker_x86_64.s9pk` (`0.2.0:0`) via `.github/workflows/build-worker-s9pk.yml` (see [deploy/startos-worker/README.md](deploy/startos-worker/README.md)) and `bitcoin-review-bot_x86_64.s9pk` (`0.3.0:0`) via `.github/workflows/build-s9pk.yml` (or locally in `deploy/startos/`). Install and start `bitcoin-audit-worker` first so its bridge API, read-only `credentials.json`, and background build warm-up are ready for `bitcoin-review-bot` (`0.3.0:0`, backwards-compatible with worker `>=0.1.0:0`). Use **Warm Up Build Tree** / **Clear Build Cache** / **Check Worker Health & Index** actions in StartOS to manage `/data/build`, `/data/build-fuzz`, and the `50 GB` `ccache`. See [deploy/startos/README.md](deploy/startos/README.md) and [deploy/startos/instructions.md](deploy/startos/instructions.md).
- **Linux (`systemd`):** Hardened service/timer units live in [`deploy/systemd/`](deploy/systemd/) (`bitcoin-review-bot-poll.service`, `bitcoin-review-bot-poll.timer`, `env.example`).
- **Windows Task Scheduler:** Helper scripts and XML template live in [`deploy/windows/`](deploy/windows/) (`install-tasks.ps1`, `uninstall-tasks.ps1`, `bitcoin-review-bot-poll.xml`).

## Running Tests

```bash
# Core bot unit test suite + StartOS i18n parity (stdlib-only)
PYTHONPATH=src BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1 python -m unittest discover -s tests/unit -v

# Companion audit worker unit + cross-package loopback contract tests
PYTHONPATH=companion python -m unittest discover -s companion/tests -v

# End-to-end test suite (local mocks + shims, zero network access required)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## Roadmap

- **Phase 1 (Complete):** Secret-less `bitcoin-audit-worker` companion (`tree-sitter-cpp` static AST/test-mapping + CPU-only FAISS historical bug RAG), `Test & Harness Auditor`, non-blocking CI check-run ingestion, and hunk-only + bounded same-file AI conflict resolution with Draft PRs, auto-retry, rolling tracking issue, and auto-dropper.
- **Phase 2 (Complete):** Dynamic verification & fuzzing — full-target ASan/UBSan/IntegerSan/Lockorder builds, benchmark sanity tests, `5×` unit stress, `10×` flake stress, parallel libFuzzer with `qa-assets` corpora.
- **Phase 3 (Planned):**
  - Targeted mutation testing on changed production C++ functions.
  - Expanded AI backend support (Claude, OpenAI, Grok, etc.) and additional specialist role auditors.
  - Dedicated bug-hunting companion.

## Credits & Acknowledgements

- **Bruno Garcia (`brunoerg`)** for upstream Bitcoin Core static AST analysis and historical bug RAG tooling:
  - [`brunoerg/bcore-mutation-plan`](https://github.com/brunoerg/bcore-mutation-plan) — `tree-sitter-cpp` AST/call-graph analysis and candidate test mapping.
  - [`brunoerg/bcore-mutation-rag`](https://github.com/brunoerg/bcore-mutation-rag) — Bitcoin Core historical bug dataset (`data/bugs.jsonl`) and FAISS retrieval pipeline.
  - See [deploy/startos-worker/THIRD_PARTY_NOTICES.md](deploy/startos-worker/THIRD_PARTY_NOTICES.md) for full companion third-party dependency notices.
- **Upstream Open-Source Foundations**:
  - **Bitcoin Core** & **`bitcoin-core/qa-assets`** — CMake/CTest/functional test runners, sanitizer suppressions, and fuzz seed corpora.
  - **LLVM / Clang / `lld` / libFuzzer** — C++20 compiler, sanitizers (ASan/UBSan/IntegerSan), symbolizer, and coverage-guided fuzzing.
  - **Tree-sitter** & **`tree-sitter-cpp`** — incremental C++ parsing.
  - **FAISS** (Meta AI) — dense vector similarity search.
  - **Sentence-Transformers** (UKPLab) & **BAAI** (`BAAI/bge-base-en-v1.5`) — offline 512-token / 768-dim bi-encoder embeddings.
  - **Start9 Labs** (`@start9labs/start-sdk`) — StartOS service packaging framework.

## License

MIT — see [LICENSE](LICENSE).
