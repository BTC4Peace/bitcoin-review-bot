# bitcoin-review-bot

Automated Bitcoin Core code review, dynamic verification, and continuous fuzzing suite for Linux, Windows, Docker, and StartOS 0.4+.

The repository contains three services that work together or independently:

- **`bitcoin-review-bot`:** Tracks upstream merges and open PRs on `target_repo`, runs blind dual-model audits plus a Test & Harness Auditor and Verification Judge, handles optional merge-conflict resolution into compile-checked Draft PRs, and publishes reviews to GitHub.
- **`bitcoin-audit-worker`:** Runs static AST/test mapping, historical bug RAG, full-sanitizer/TSan/Valgrind builds, unit/functional/flake tests, targeted libFuzzer runs, LLVM diff coverage, and diff-scoped C++ mutation testing on each PR.
- **`bitcoin-fuzz-lab`:** Runs continuous 24/7 fuzzing against your target branch using Ephyra, AFL++, Honggfuzz, and libFuzzer, stores deduplicated crashes privately, pauses automatically when `bitcoin-audit-worker` is busy, and supports opt-in bounded LLM harness generation.

## Architecture

```mermaid
flowchart LR
    SRC["Upstream Git and Open PRs\n(sync-upstream or poll-once)"] --> BOT["bitcoin-review-bot"]
    BOT -->|"1. checkout + check-runs"| GIT["Isolated Git Clone"]
    BOT -->|"2. patch-aware static + RAG"| WRK["bitcoin-audit-worker"]
    BOT -->|"3. 11 default (15 toggleable) suites"| WRK
    subgraph PIPE["4. Parallel Blind Audits"]
        A["Audit A (Control Flow & Compat)"]
        B["Audit B (Security & Concurrency)"]
        T["Test & Harness Auditor"]
    end
    GIT -->|"diff + ci_status + open_prs"| PIPE
    WRK -->|"static + RAG + dynamic + mutation + cov"| PIPE
    A --> JUDGE["5. Verification Judge"]
    B --> JUDGE
    T --> JUDGE
    JUDGE -->|"6. failure gate + triage"| GH["GitHub PR"]
    FUZZ["bitcoin-fuzz-lab\n(Ephyra / AFL++ / Honggfuzz / libFuzzer)"] -.->|"pauses while worker is active"| WRK
```

## Review Modes

- **`sync-upstream` (recommended):** Tracks upstream `bitcoin/bitcoin` locally, cherry-picks new merges (handling `git-subtree` updates and optional AI conflict resolution into compile-checked Draft PRs), audits open contributor PRs on `target_repo`, supports Priority-0 manual PR re-reviews, pushes mirror branches to your fork, and publishes reviews via a GitHub App.
- **`poll-once` / `review-pr`:** Polls a `needs-audit` PR queue on GitHub or reviews a single PR on demand.

## Pipeline Stages

Every AI stage (`audit_a`, `audit_b`, `judge`, `test_auditor`, `conflict_resolver`) can be assigned to any `[backends.<name>]` profile in `config.toml` (`deepseek_api` / `openai_compat` or `agy_cli`) or overridden per run with `--audit-a`, `--audit-b`, and `--judge`.

1. **Preflight, Quotas & Companion Analysis (`bitcoin-audit-worker`)**
   - Checks configured provider credits/quotas before starting an audit and sends a webhook alert if remaining margin drops below configured floors.
   - `POST /v1/analyze` runs target-base patch-aware `tree-sitter-cpp` AST/test mapping and CPU FAISS historical bug retrieval (`BAAI/bge-base-en-v1.5`), waiting automatically if the worker is indexing or syncing its clone.
2. **Dynamic Verification & Deep Assurance (`bitcoin-audit-worker`, trusted PRs only)**
   - Runs an 11-suite CI-complementing default profile (with 4 additional CI-delegated suites toggleable in config/env) in a reused isolated git worktree under a skip matrix (skipping suites only for unaffected paths such as docs, CI, or `depends/`), with host RAM guards, `CCACHE_COMPILERCHECK=content`, and passive CPU/NVMe thermal telemetry.
   - **Sanitizers & Assertions:** Full Bitcoin Core targets compiled with Clang + ASan, UBSan, IntegerSan, Float-Div-By-Zero, auto-probed LSan (`test_bitcoin`/`fuzz`/`bench_bitcoin`), `ARENA_DEBUG`, `DEBUG_LOCKORDER`, `DEBUG_LOCKCONTENTION`, `RPC_DOC_CHECK`, and `ABORT_ON_FAILED_ASSUME`.
   - **Unit, Functional & Fast Checks:** `ctest_all` (excluding unchanged `^secp256k1\.`), `unit_stress` (`5x` modified/candidate unit suites), `flake_stress` (`10x` modified/candidate functional tests), `functional_all` (candidate-scoped to modified/candidate scripts under ASan by default, escalating to the full `--extended` sweep when `test_framework` or `test_runner.py` changes or `functional_scope = "full"`, with `feature_dbcrash.py` running on a non-ASan GCC build when available), `draft_compile_check`, and `lint_check` (`py_compile`, conflict markers, `ruff`).
   - **Fuzzing, Valgrind, Coverage, Tidy & Mutation:** `fuzz_smoke` (single-pass libFuzzer with `180s` normal / `300s` deep budgets on coverage-reachable targets, `qa-assets` corpora, standalone determinism check, and crash minimization), parallel new-seed-only `valgrind_fuzz` (replaying newly merged seeds and skipping cleanly when `0` new seeds are merged), parallel `fuzz_coverage` (`llvm-cov` diff line coverage, advisory), diff-scoped `clang_tidy` (advisory), and diff-scoped `mutation_test` via `bcore-mutation` with Boost.Test `--list_content` probing and unit/functional kill fallback (advisory).
   - **CI-Delegated Toggleable Suites (Disabled by Default):** `bench_sanity`, `tsan_verify` (TSan-instrumented `libc++` across CTest + concurrency functional scripts), `nowallet_compile`, and `gcc_compile` are disabled by default when GitHub CI covers them, and remain toggleable via `dynamic_suites` and worker environment variables for repositories without CI.
   - `review-bot` pauses `dynamic_timeout_s` while a job waits in `queued` or `warming` state during worker warm-up.
3. **Conflict Resolution, Compile Gate & Auto-Dropper**
   - Resolves `diff3` cherry-pick conflicts (plus bounded same-file edits) outside `conflict_protected_paths`, compile-checks against `target_base` (`draft_compile_check`, `nowallet_compile`, `gcc_compile`) with one retry on compile error, and tracks unresolved conflicts on a rolling GitHub issue.
   - Compiled resolutions open as Draft PRs with `<overlapping_open_prs>` hints and automatically promote to clean Ready PRs once prerequisite PRs land on `target_base`.
4. **Blind Audits, Non-Blocking CI & Test Auditor**
   - Reads target-repo GitHub `check-runs` (`<ci_status>`) without blocking, then runs blind `Audit A` (control-flow/compatibility lens) and `Audit B` (security/invariants/concurrency lens).
   - Large prompts passed to `agy` CLI are automatically staged as read-only files via `--add-dir` so stdin limits do not truncate diffs, audits, or dynamic reports.
   - The **Test & Harness Auditor** runs when test files change, dynamic verification fails, or mutation/coverage produces actionable leads.
5. **Verification Judge & Failure Gate**
   - Reconciles all audits against the repository and formats a compact brief for `Triage: routine` or a findings-first report for `Triage: help-wanted` with collapsible `Minor Nits` and `Cross-Review Reconciliation`.
   - Any hard-gating dynamic failure or timeout forces `help-wanted` and prepends a failure banner; worker outages fall back with an unavailability banner.
6. **Post-Review Auditor (Optional QA Stage)**
   - Runs strictly post-publish and fail-open when `[pipeline].post_review_auditor` is set (e.g. `"agy_cli"`), never modifying GitHub comments or blocking publishing.
   - Combines deterministic hygiene checks (formatting, leaked staged context filenames, `[Bug]`/`Triage` consistency, citation line-bounds, dynamic/worker anomalies) with a bounded read-only review of the published comment, diff, draft audits, and bounded worker logs/telemetry, persisting redacted `.json`/`.md` reports under `work_dir/post_reviews/` (retained via `post_review_retain_reports`).

## Continuous Fuzzing (`bitcoin-fuzz-lab`)

`bitcoin-fuzz-lab` runs continuous fuzzing against your target branch outside PR review jobs:

- **Multi-Engine Round-Robin (Part 1, no LLM required):** Cycles time-sliced slots across Ephyra, AFL++ (`afl-clang-lto` + CMPLOG), Honggfuzz (auto-probed for container seccomp support), and libFuzzer-nosan, merging corpora across engines and replaying new inputs under ASan/UBSan/IntegerSan/LSan + Valgrind + nondeterminism checks.
- **60/40 Target Planner:** Allocates 60% of slots to fork-divergent or recently modified subsystems and 40% to broad Bitcoin Core coverage.
- **Private Crash Vault & Webhooks:** Deduplicated crash artifacts stay local under `/data/crashes/`; optional webhooks send redacted metadata-only alerts.
- **Opt-In LLM Ephyra Hill-Climber (Part 2):** Disabled by default (`llm_enabled = false`); enforces credit/quota checks, round/USD caps, and staging confinement under `/data/harnesses/staging/`.
- **Worker Preemption:** Automatically pauses fuzzing within seconds whenever `bitcoin-audit-worker` is warming up or running a PR job.

## Webhook Notifications

All three services support optional webhook alerts (e.g. Discord or generic JSON webhooks):

- **`bitcoin-review-bot`:** New PR detected, Draft/Ready PR or rolling conflict issue posted, AI credit/quota margin exhausted, and color-coded Post-Review Auditor Discord Embeds (`GOOD`/`ATTENTION`/`FLAW`, optionally routed to `[webhook].post_review_url_env = "POST_REVIEW_WEBHOOK_URL"` or `post_review_url` with automatic fallback to `WEBHOOK_URL`).
- **`bitcoin-audit-worker`:** Infrastructure errors (warm-up failures, HTTP 500s, OOM-GUARD kills, job timeouts).
- **`bitcoin-fuzz-lab`:** Private crash findings, Ephyra harness alerts, and quota/error alerts.

## Requirements

- **Python 3.11+** (core bot requires no third-party Python packages)
- **`git`** on `PATH`
- **`openssl`** on `PATH` (for GitHub App JWT signing in `sync-upstream`)
- **`gh` (GitHub CLI)** optional — falls back to Python `urllib.request`
- **`agy` CLI** optional — required only when using the `agy_cli` backend

## Installation

```bash
pip install --no-deps -e .
# Or run directly from source:
PYTHONPATH=src python -m bitcoin_review_bot --help
```

## Credentials & Configuration

| Secret | Purpose |
| --- | --- |
| `GH_TOKEN` | GitHub PAT for pushing mirror branches (or polling/commenting in `poll-once`). Stripped from all AI subprocesses. |
| `DEEPSEEK_API_KEY` | DeepSeek API key for `deepseek_api` (`deepseek-flash`, `deepseek-chat`, `deepseek-reasoner`). |
| GitHub App Client ID + `.pem` | Required for `sync-upstream` to open PRs and post reviews on `target_repo` (`chmod 600` on Linux). |
| `GEMINI_API_KEY` *(optional)* | Non-interactive API key auth for `agy_cli` (omit to use Google account OAuth). |
| `AUDIT_WORKER_API_KEY` *(optional)* | Bearer token for `bitcoin-audit-worker` outside StartOS proxy auth. |
| `WEBHOOK_URL` *(optional)* | Outbound webhook endpoint for status/error notifications. |
| `POST_REVIEW_WEBHOOK_URL` *(optional)* | Dedicated Discord webhook URL for Post-Review Auditor Embeds (falls back to `WEBHOOK_URL`). |

- **Windows:** Store tokens encrypted via `cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass` (and same for `DEEPSEEK_API_KEY`). Set `BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1` in isolated test runs.
- **Linux / Docker / StartOS:** Use a `0600` env file ([deploy/systemd/env.example](deploy/systemd/env.example)), Docker `.env` ([deploy/docker/](deploy/docker/)), or **Actions -> Configure Credentials** on StartOS.

Copy [config.example.toml](config.example.toml) to `config.toml` (gitignored), set disjoint `clone_dir` and `work_dir`, and validate:

```bash
python -c "from pathlib import Path; from bitcoin_review_bot.config import load_config; print(load_config(Path('config.toml')))"
```

## CLI Usage

```bash
# Direct upstream sync: dry-run check or continuous polling loop
bitcoin-review-bot --config config.toml sync-upstream --dry-run
bitcoin-review-bot --config config.toml sync-upstream --interval 300

# Queue a Priority-0 manual re-review (full or LLM-only) and check AI credits/quotas
bitcoin-review-bot --config config.toml queue-rereview 123
bitcoin-review-bot --config config.toml queue-rereview 123 --no-dynamic
bitcoin-review-bot --config config.toml check-credits --all

# Queue mode or single-PR review on demand
bitcoin-review-bot --config config.toml poll-once --interval 300
bitcoin-review-bot --config config.toml review-pr 123 --judge deepseek_api
```

## Deployment

- **StartOS 0.4+ (`.s9pk`):**
  - `bitcoin-audit-worker` via `.github/workflows/build-worker-s9pk.yml` — see [deploy/startos-worker/README.md](deploy/startos-worker/README.md).
  - `bitcoin-review-bot` via `.github/workflows/build-s9pk.yml` — see [deploy/startos/README.md](deploy/startos/README.md).
  - `bitcoin-fuzz-lab` via `.github/workflows/build-fuzzer-s9pk.yml` — see [deploy/startos-fuzzer/README.md](deploy/startos-fuzzer/README.md).
  - Optional custom StartOS Registry publishing via `.github/workflows/publish-registry.yml`.
- **Docker Compose:**
  - Review bot + audit worker stack in [`deploy/docker/`](deploy/docker/).
  - Standalone fuzz lab stack in [`deploy/docker-fuzzer/`](deploy/docker-fuzzer/).
- **Linux (`systemd`):** Service/timer units in [`deploy/systemd/`](deploy/systemd/).
- **Windows Task Scheduler:** Install/uninstall scripts and XML templates in [`deploy/windows/`](deploy/windows/).

## Running Tests

```bash
# Core bot unit tests + config/deploy parity
PYTHONPATH=src BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1 python -m unittest discover -s tests/unit -v

# Audit worker unit + loopback HTTP tests
PYTHONPATH=companion python -m unittest discover -s companion/tests -v

# Fuzz lab unit tests
PYTHONPATH=fuzzer python -m unittest discover -s fuzzer/tests -v

# End-to-end tests (local mocks + shims)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## Credits & Acknowledgements

- **Bruno Garcia (`brunoerg`)** for upstream Bitcoin Core analysis, RAG, mutation, and fuzzing tooling:
  - [`brunoerg/bcore-mutation-plan`](https://github.com/brunoerg/bcore-mutation-plan) — `tree-sitter-cpp` AST/call-graph analysis and candidate test mapping.
  - [`brunoerg/bcore-mutation-rag`](https://github.com/brunoerg/bcore-mutation-rag) — Bitcoin Core historical bug dataset (`data/bugs.jsonl`) and FAISS retrieval.
  - [`brunoerg/bcore-mutation`](https://github.com/brunoerg/bcore-mutation) — diff-scoped C++ mutation testing.
  - [`brunoerg/ephyra`](https://github.com/brunoerg/ephyra) — property-based Bitcoin Core fuzzing and harness workflows.
  - See [deploy/startos-worker/THIRD_PARTY_NOTICES.md](deploy/startos-worker/THIRD_PARTY_NOTICES.md) for companion third-party notices.
- **Upstream Open-Source Projects:** **Bitcoin Core** & `bitcoin-core/qa-assets`, **LLVM / Clang / `lld` / libFuzzer / `clang-tidy`**, **AFL++**, **Honggfuzz**, **GCC**, **Valgrind**, **Ruff**, **Tree-sitter** (`tree-sitter-cpp`), **FAISS**, **Sentence-Transformers** & **BAAI** (`BAAI/bge-base-en-v1.5`), and **Start9 Labs** (`@start9labs/start-sdk`).

## License

MIT — see [LICENSE](LICENSE).
