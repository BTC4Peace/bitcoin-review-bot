# bitcoin-review-bot

Automated Bitcoin code review, dynamic verification, PoC reproduction, and continuous fuzzing suite.

The repository contains three services that work together or independently:

- **`bitcoin-review-bot`:** Tracks upstream merges and open PRs on `target_repo`, runs blind multi-pass audits (`Audit A`, `Audit B`, optional `Checklist Auditor`, and `Test Auditor`), a `Judge`, optional `Challenger`, optional `Repro Verifier` & `Active Breaker`, Conflict Resolver/Auditor, and Post-Review Auditor, and publishes reviews to GitHub.
- **`bitcoin-audit-worker`:** Runs target-base patch-aware static AST/test mapping, historical bug RAG, full-sanitizer/Valgrind builds, unit/functional/flake tests, coverage-filtered libFuzzer runs, LLVM diff coverage, RAM-aware parallel `clang-tidy`, diff-scoped C++ mutation testing, and base-vs-head PoC verification.
- **`bitcoin-fuzz-lab`:** Runs continuous 24/7 fuzzing against your target branch using Ephyra, AFL++, Honggfuzz, and libFuzzer, pauses automatically when `bitcoin-audit-worker` is busy, and supports opt-in bounded LLM harness generation.

## Architecture

```mermaid
flowchart LR
    SRC["Upstream Git and Open PRs\n(sync-upstream or poll-once)"] --> BOT["bitcoin-review-bot"]
    BOT -->|"1. checkout + check-runs + open PRs"| GIT["Isolated Git Clone"]
    BOT -->|"2. patch-aware static + RAG"| WRK["bitcoin-audit-worker"]
    BOT -->|"3. 11 default (15 toggleable) suites"| WRK
    subgraph PIPE["4. Blind Audits"]
        A["Audit A (Control Flow & Contract)"]
        B["Audit B (Security & Concurrency)"]
        C["Audit C (Subsystem Checklists)"]
        T["Test & Harness Auditor"]
    end
    GIT -->|"diff + ci_status + open_prs"| PIPE
    WRK -->|"static + RAG + dynamic + mutation + cov"| PIPE
    A --> JUDGE["5. Verification Judge"]
    B --> JUDGE
    C --> JUDGE
    T --> JUDGE
    JUDGE -->|"6. optional gap check"| CH["Challenger + Reconcile"]
    CH -->|"7. optional base-vs-head PoC & probes"| REPRO["Repro Verifier & Active Breaker"]
    REPRO -->|"verified / disproved / differential / seeds"| WRK
    REPRO -->|"reconcile + citation check"| GH["GitHub PR & Conflict Tracker"]
    GH -.->|"8. optional post-publish QA"| QA["Post-Review Auditor -> webhook notification"]
    FUZZ["bitcoin-fuzz-lab\n(Ephyra / AFL++ / Honggfuzz / libFuzzer)"] -.->|"pauses while worker is active"| WRK
```

## Review Modes

- **`sync-upstream` (recommended):** Tracks upstream `bitcoin/bitcoin` locally, cherry-picks new merges (handling `git-subtree` updates, optional conflict resolution into compile-checked Draft PRs, and hybrid blocker attribution on a rolling conflict issue), audits open contributor PRs on `target_repo`, supports Priority-0 manual PR re-reviews, pushes mirror branches to your fork, and publishes reviews via a GitHub App.
- **`poll-once` / `review-pr`:** Polls a `needs-audit` PR queue on GitHub or reviews a single PR on demand.

## Pipeline Stages

Every AI stage (`audit_a`, `audit_b`, `checklist_auditor`, `test_auditor`, `judge`, `challenger`, `conflict_resolver`, `conflict_auditor`, `repro_verifier`, `active_breaker`, `post_review_auditor`) can be assigned to any `[backends.<name>]` profile in `config.toml` (for example, `agy_cli_xhigh` for core audit/judge/challenger/active-breaker roles and `agy_cli` for helper stages), or overridden per run with `--audit-a`, `--audit-b`, `--judge`, `--checklist-auditor`, `--challenger`, and `--active-breaker`.

1. **Preflight, Quotas & Companion Analysis (`bitcoin-audit-worker`)**
   - Checks configured provider credits/quotas before starting an audit and sends a webhook alert if remaining margin drops below configured floors.
   - `POST /v1/analyze` runs target-base patch-aware `tree-sitter-cpp` AST/test mapping and CPU FAISS historical bug retrieval (`BAAI/bge-base-en-v1.5`), waiting automatically if the worker is indexing or syncing its clone.
2. **Dynamic Verification & Deep Assurance (`bitcoin-audit-worker`, trusted PRs only)**
   - Runs an 11-suite CI-complementing default profile (with 4 additional CI-delegated suites toggleable in config/env) in a reused isolated git worktree under a path-aware skip matrix (skipping suites only for unaffected paths such as docs, CI, or `depends/`), with warm-up preemption between stages, host RAM guards, `CCACHE_COMPILERCHECK=content`, per-job log ring buffers, and passive CPU/NVMe thermal telemetry.
   - **Sanitizers & Assertions:** Full Bitcoin Core targets compiled with Clang + ASan, UBSan, IntegerSan, Float-Div-By-Zero, auto-probed LSan (`test_bitcoin`/`fuzz`/`bench_bitcoin`), `ARENA_DEBUG`, `DEBUG_LOCKORDER`, `DEBUG_LOCKCONTENTION`, `RPC_DOC_CHECK`, and `ABORT_ON_FAILED_ASSUME`. Any diff compiler warnings are surfaced directly in the review header (`build N warn`).
   - **Unit, Functional & Fast Checks:** `ctest_all` (excluding unchanged `^secp256k1\.`), `unit_stress` (`5x` modified/candidate unit suites), `flake_stress` (`10x` modified/candidate functional tests), `functional_all` (candidate-scoped to modified/candidate scripts under ASan by default, escalating to the full `--extended` sweep when `test_framework` or `test_runner.py` changes or `functional_scope = "full"`, with `feature_dbcrash.py` running on a non-ASan GCC build when available), `draft_compile_check`, and `lint_check` (`py_compile`, conflict markers, `ruff`).
   - **Fuzzing, Valgrind, Coverage, Tidy & Mutation:** Coverage-guided fuzz reachability pre-filter feeding `fuzz_smoke` (capped to top `12` reachable targets with adaptive budgets, `qa-assets` corpora, standalone determinism check, and crash minimization), parallel new-seed-only `valgrind_fuzz` (with adaptive slow-replay seed caps, skipping cleanly when `0` new seeds are merged), parallel `fuzz_coverage` (`llvm-cov` diff line coverage, advisory), RAM-aware parallel diff-scoped `clang_tidy` (scaling workers to live host memory, advisory), and diff-scoped `mutation_test` via `bcore-mutation` with Boost.Test `--list_content` probing and unit/functional kill fallback (advisory).
   - **CI-Delegated Toggleable Suites (Disabled by Default):** `bench_sanity`, `tsan_verify` (TSan-instrumented `libc++` across CTest + concurrency functional scripts), `nowallet_compile`, and `gcc_compile` are disabled by default when GitHub CI covers them, and remain toggleable via `dynamic_suites` and worker environment variables for repositories without CI.
   - `review-bot` pauses `dynamic_timeout_s` while a job waits in `queued` or `warming` state during worker warm-up.
3. **Conflict Resolution, Hybrid Conflict Auditor & Auto-Dropper**
   - Resolves `diff3` cherry-pick conflicts (plus bounded same-file edits) outside `conflict_protected_paths`, compile-checks against `target_base` (`draft_compile_check`, `nowallet_compile`, `gcc_compile`) with one compile-feedback retry, and enriches `<overlapping_open_prs>` with both file-overlapping PRs and recent open upstream-ancestor PRs.
   - Compiled resolutions open as Draft PRs and automatically promote to clean Ready PRs once prerequisite PRs land on `target_base`.
   - Unresolved textual conflicts and target-base compile failures are parked on a single rolling GitHub tracking issue. An optional fail-open **Hybrid Conflict Auditor** (`pipeline.conflict_auditor`) combines deterministic git-ancestor ranking, file overlaps, and compiler diagnostic header extraction (`note:` / `In file included from`) with a bounded read-only LLM check to attach validated clickable `#N` blockers and concise 1-sentence root-cause explanations.
   - Blocker-aware retry suppression skips wasted compile retries on unrelated `master` merges while a confirmed blocker PR remains open (with a watched-file safety valve), and semantic body hashing avoids redundant GitHub edits and duplicate webhook alerts.
4. **Blind Audits, Checklists & Test Auditor**
   - Extracts full-function `-W` diff context while automatically capping individual oversized functions (such as `AppInitMain()`) to `-U15` so large enclosing functions do not inflate token usage across tool rounds.
   - Reads target-repo GitHub `check-runs` (`<ci_status>`) without blocking, then runs blind `Audit A` (control flow, callers, and public contracts) and `Audit B` (security, invariants, concurrency, and state).
   - When `pipeline.checklist_auditor` is set, **Audit C** runs matched Bitcoin Core subsystem checklists (using packaged baselines in `src/bitcoin_review_bot/checklists/`, or optional local overrides via `pipeline.checklists_dir` — mounted read-only at `/data/checklists` in Docker).
   - Large prompts passed to `agy` CLI are automatically staged as read-only files via `--add-dir` so stdin limits do not truncate diffs, audits, or dynamic reports.
   - When `pipeline.test_auditor` is set, the **Test & Harness Auditor** runs on every PR to check test changes, harness invariants, mutation/coverage leads, and missing regression tests for production diffs.
5. **Judge, Challenger, Repro Verifier, Active Breaker & Citation Check**
   - The **Judge** tries to disprove each claim against the repo (checking base-vs-PR attribution, caller reachability, concrete triggers, and safety assumptions from the audits).
   - **Optional Challenger (`pipeline.challenger`):** Runs after Judge Pass 1 to look for missed bugs, wrongly dropped findings, or false safety assumptions. If it reports concrete gaps, one bounded Judge reconciliation pass integrates or refutes them before Phase 3b.
   - **Optional PoC Repro Verifier (`pipeline.repro_verifier`):** For actionable `[Bug]`/`[Risk]` findings (skipping `*(mutation-survivor)*` coverage gaps and already-confirmed Phase 3a dynamic failures/warnings), generates a minimal Boost unit test, functional Python test, or fuzz input and runs it on **head** and **base** via `POST /v1/dynamic/verify-repro`. A Judge pass then updates the review from the results, attaching collapsible `Verified Repro` snippets for confirmed regressions and dropping disproved false positives.
   - **Optional Active Breaker (`pipeline.active_breaker` / `active_breaker_enabled`):** On non-trivial `src/` C++ PRs (even when static audits find zero bugs), runs up to `2` compiled/Python/fuzz probes (`3` on high-risk subsystems) targeting audit safety assumptions, 0-hit fuzz coverage lines (harvesting coverage-increasing seeds into `/data/fuzz_discovered/`), Head-vs-Base differential equivalence, and caller-valid boundary checks. Hits are reconciled by the Judge, and security-sensitive reproductions are held privately.
   - Before publishing, a deterministic citation check verifies cited `file:line` references against HEAD (with one bounded repair pass if mismatches are found). Formats a compact brief for `Triage: routine` or a findings-first report for `Triage: help-wanted`; any hard-gating dynamic failure or timeout forces `help-wanted` and adds a failure banner.
6. **Post-Review Auditor (Optional QA Stage)**
   - Runs post-publish or on security holds (fail-open, once per hold) when `[pipeline].post_review_auditor` is set, never modifying GitHub comments or blocking publishing.
   - Combines deterministic hygiene checks (formatting, leaked staged context filenames, `[Bug]`/`Triage` consistency, citation line-bounds, stage round/token anomalies, and dynamic/worker telemetry) with a bounded read-only audit of the published comment, diff, draft audits, and per-job worker logs/telemetry, persisting redacted `.json`/`.md` reports under `work_dir/post_reviews/` (retained via `post_review_retain_reports`).

## Continuous Fuzzing (`bitcoin-fuzz-lab`)

`bitcoin-fuzz-lab` runs continuous fuzzing against your target branch outside PR review jobs:

- **Multi-Engine Round-Robin (Part 1, no LLM required):** Cycles time-sliced slots across Ephyra, AFL++ (`afl-clang-lto` + CMPLOG), Honggfuzz (auto-probed for container seccomp support), and libFuzzer-nosan, merging corpora across engines and replaying new inputs under ASan/UBSan/IntegerSan/LSan + Valgrind + nondeterminism checks.
- **60/40 Target Planner:** Allocates 60% of slots to fork-divergent or recently modified subsystems and 40% to broad Bitcoin Core coverage.
- **Local Crash Vault & Webhooks:** Deduplicated crash artifacts stay local under `/data/crashes/`; optional webhooks send redacted metadata-only alerts.
- **Opt-In LLM Ephyra Hill-Climber (Part 2):** Disabled by default (`llm_enabled = false`); enforces credit/quota checks, round/USD caps, and staging confinement under `/data/harnesses/staging/`.
- **Worker Preemption:** Automatically pauses fuzzing within seconds whenever `bitcoin-audit-worker` is warming up or running a PR job.

## Webhook Notifications

All three services support optional webhook alerts:

- **`bitcoin-review-bot`:** New PR detected, Draft/Ready PR posted, rolling conflict issue updates, AI credit/quota margin exhausted, and Post-Review Auditor optionally routed to a webhook.
- **`bitcoin-audit-worker`:** Infrastructure and OOM-guard errors.
- **`bitcoin-fuzz-lab`:** Fuzz findings, Ephyra harness alerts, and quota/error alerts.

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
| `DEEPSEEK_API_KEY` *(optional)* | DeepSeek API key — required only if a configured pipeline stage uses `deepseek_api`. |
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

# Queue a Priority-0 manual re-review (full or LLM-only), rebase a bot PR, and check AI credits/quotas
bitcoin-review-bot --config config.toml queue-rereview 123
bitcoin-review-bot --config config.toml queue-rereview 123 --no-dynamic
bitcoin-review-bot --config config.toml rebase-pr 123 --rereview
bitcoin-review-bot --config config.toml check-credits --all

# Inspect or manage held security reviews and pending queues (offline)
bitcoin-review-bot --config config.toml list-held
bitcoin-review-bot --config config.toml queue-publish-held <HOLD_ID>
bitcoin-review-bot --config config.toml queue-dismiss-held <HOLD_ID>
bitcoin-review-bot --config config.toml cancel-rereview 123

# Queue mode or single-PR review on demand
bitcoin-review-bot --config config.toml poll-once --interval 300
bitcoin-review-bot --config config.toml review-pr 123 --judge deepseek_api
```

## Deployment

- **StartOS (`.s9pk`):**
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
  - [`brunoerg/bcore-mutation-rag`](https://github.com/brunoerg/bcore-mutation-rag) — Bitcoin Core historical bug dataset (`data/bitcoin-core/bugs.jsonl`) and FAISS retrieval.
  - [`brunoerg/bcore-mutation`](https://github.com/brunoerg/bcore-mutation) — diff-scoped C++ mutation testing.
  - [`brunoerg/ephyra`](https://github.com/brunoerg/ephyra) — property-based Bitcoin Core fuzzing and harness workflows.
  - See [deploy/startos-worker/THIRD_PARTY_NOTICES.md](deploy/startos-worker/THIRD_PARTY_NOTICES.md) for companion third-party notices.
- **Upstream Open-Source Projects:** **Bitcoin Core** & `bitcoin-core/qa-assets`, **LLVM / Clang / `lld` / libFuzzer / `clang-tidy`**, **AFL++**, **Honggfuzz**, **GCC**, **Valgrind**, **Ruff**, **Tree-sitter** (`tree-sitter-cpp`), **FAISS**, **Sentence-Transformers** & **BAAI** (`BAAI/bge-base-en-v1.5`), and **Start9 Labs** (`@start9labs/start-sdk`).

## License

MIT — see [LICENSE](LICENSE).
