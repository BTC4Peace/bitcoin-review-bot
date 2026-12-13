# bitcoin-review-bot

Standalone Python **Bitcoin AI code review & dynamic verification** system for Linux, Windows, Docker, and StartOS 0.4+.

Checks out merges and open PRs in a detached git clone, runs **target-base AST/test-mapping + historical bug RAG + full-sanitizer, TSan, Valgrind, fuzzing, coverage, and mutation verification** via a companion worker, executes a **blind dual-model audit + smart Test & Harness Auditor + Verification Judge**, and publishes compact, triage-ready reviews to GitHub.

### Modes
- **`sync-upstream` (recommended):** Tracks upstream `bitcoin/bitcoin` locally, audits new merges (with optional AI conflict resolution into compile-checked Draft PRs) and open contributor PRs on `target_repo`, supports Priority-0 manual PR re-reviews, pushes mirror branches to your fork, and publishes reviews via a GitHub App.
- **`poll-once` / `review-pr`:** Polls a `needs-audit` PR queue on GitHub or reviews a single PR on demand.

## Architecture

```mermaid
flowchart LR
    SRC["Upstream Git / Open PRs<br/>(sync-upstream or poll-once)"] --> BOT["bitcoin-review-bot 0.4.0<br/>(stdlib-only + secrets)"]
    BOT -->|"1. checkout + non-blocking check-runs"| GIT["Isolated Detached Git Clone"]
    BOT -->|"2. patch-aware static + RAG"| WRK["bitcoin-audit-worker 0.3.0<br/>(AST + FAISS + Phase 3)"]
    BOT -->|"3. dynamic, TSan, Valgrind,<br/>fuzz, coverage & mutation"| WRK
    subgraph PIPE["4. Parallel Blind Audits (per-backend lock)"]
        A["Audit A (Control Flow & Compat)"]
        B["Audit B (Security & Concurrency)"]
        T["Test Auditor (smart-triggered)"]
    end
    GIT -->|"diff + ci_status + open_prs"| PIPE
    WRK -->|"static + RAG + dynamic + mutation + cov"| PIPE
    A --> JUDGE["5. Verification Judge<br/>(verifies claims vs repo)"]
    B --> JUDGE
    T --> JUDGE
    JUDGE -->|"6. deterministic failure gate<br/>+ Dynamic callout & triage"| GH["GitHub PR<br/>(adaptive review comment)"]
```

### Pipeline Stages

Every AI stage (`audit_a`, `audit_b`, `judge`, `test_auditor`, `conflict_resolver`) is **modular**: assign any `[backends.<name>]` profile in `config.toml` (`deepseek_api` / `openai_compat` or `agy_cli`) or override `audit_a` / `audit_b` / `judge` per run with `--audit-a`, `--audit-b`, and `--judge`.

1. **Preflight, Quotas & Companion Analysis (`bitcoin-audit-worker`)** — When `[audit_worker]` is configured, `POST /v1/analyze` runs target-base patch-aware `tree-sitter-cpp` AST/test-mapping (with upstream SHA fallback on older workers) and CPU-only FAISS historical bug retrieval (`BAAI/bge-base-en-v1.5`), injecting bounded `<static_analysis>` and `<historical_bugs>` hypotheses.
2. **Dynamic Verification & Deep Assurance (`bitcoin-audit-worker 0.3.0+`, trusted PRs only)** — Runs up to 15 suites in an isolated git worktree under a strict skip matrix (skipping suites only when unaffected) and host memory/priority watchdogs:
   - **Sanitizers & Assertions:** Full Bitcoin Core targets compiled with Clang + ASan, UBSan, IntegerSan, Float-Div-By-Zero, auto-probed LSan (`test_bitcoin`/`fuzz`/`bench_bitcoin`), `ARENA_DEBUG`, `DEBUG_LOCKORDER`, `DEBUG_LOCKCONTENTION`, `RPC_DOC_CHECK`, and `ABORT_ON_FAILED_ASSUME`.
   - **Unit, Functional & Fast Checks:** `ctest_all`, `unit_stress` (`5×` modified or candidate unit suites), `flake_stress` (`10×` modified or candidate functional tests), `functional_all` (`--extended`, scoping `feature_dbcrash.py` to DB/chainstate PRs under ASan), `bench_sanity`, and `lint_check` (`py_compile`, conflict markers, `ruff`).
   - **Concurrency & Compiler Matrix:** `tsan_verify` (TSan-instrumented `libc++` across CTest + concurrency functional suites), `nowallet_compile`, `gcc_compile`, and diff-scoped `clang_tidy` (advisory).
   - **Deep Fuzzing, Coverage & Mutation:** `fuzz_smoke` (2-stage nosan libFuzzer + ASan replay with `qa-assets` corpora, crash minimization, `FUZZ_NONDETERMINISM=1`, private `/data/fuzz_crashes/` + idle fuzzing), `valgrind_fuzz`, `fuzz_coverage` (`llvm-cov` diff line coverage, advisory), and diff-scoped `mutation_test` via `bcore-mutation` with unit/functional kill fallback (advisory).
3. **Conflict Resolution, Compile Gate & Auto-Dropper** — Resolves `diff3` cherry-pick conflicts (plus bounded same-file `extra_edits`) outside `conflict_protected_paths`, compile-checks against the target base (`draft_compile_check`, `nowallet_compile`, `gcc_compile`) with 1 bounded `<compile_error>` retry, and parks broken resolutions or semantic compile conflicts on a rolling GitHub tracking issue. Compiled resolutions open as Draft PRs with `<overlapping_open_prs>` prerequisite hints and auto-drop to pristine Ready PRs once prerequisites land on `target_base`.
4. **Blind Audits, Non-Blocking CI & Smart Test Auditor** — Ingests target-repo GitHub `check-runs` (`<ci_status>`) without blocking, then runs blind `Audit A` (isolated `python -I`, control-flow/compatibility lens) and `Audit B` (`agy` sandboxed `stream-json`, security/invariants/concurrency lens). The specialist **Test & Harness Auditor** runs when test files change, dynamic verification fails, or mutation/coverage produces actionable leads (checking cumulative allocator bounds, cleanup, races, and assertions).
5. **Verification Judge & Deterministic Gate** — Cross-checks claims against the repo and formats an adaptive review: compact brief on `Triage: routine`, findings-first on `Triage: help-wanted`, collapsible `Minor Nits` and reconciliation, conditional `Key Lines to Double-Check`, and a deterministic `Dynamic:` status line in the top callout. Any hard-gating dynamic failure or timeout deterministically forces `help_wanted` and prepends a `❌ Dynamic Verification Failed` banner; worker outages fail open with `⚠️ Dynamic Verification Unavailable`.

## Requirements

- **Python 3.11+** (`dependencies = []`)
- **`git`** on `PATH`
- **`openssl`** on `PATH` (for GitHub App JWT signing in `sync-upstream`)
- **`gh` (GitHub CLI)** optional — falls back to stdlib HTTPS REST (`urllib.request`)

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
| `DEEPSEEK_API_KEY` | Official DeepSeek API key for `deepseek_api`. |
| GitHub App Client ID + `.pem` | Required for `sync-upstream` to open PRs and post reviews on `target_repo` (`chmod 600` on Linux). |
| `GEMINI_API_KEY` *(optional)* | Non-interactive API key auth for `agy_cli` (omit to use Google account OAuth). |

- **Windows:** Store tokens encrypted via `cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass` (and same for `DEEPSEEK_API_KEY`). Set `BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1` in isolated test runs.
- **Linux / Docker / StartOS:** Use a `0600` env file ([deploy/systemd/env.example](deploy/systemd/env.example)), Docker `.env` ([deploy/docker/](deploy/docker/)), or **Actions → Configure Credentials** on StartOS.

Copy [config.example.toml](config.example.toml) to `config.toml` (gitignored), set strictly disjoint `clone_dir` and `work_dir`, and validate:

```bash
python -c "from pathlib import Path; from bitcoin_review_bot.config import load_config; print(load_config(Path('config.toml')))"
```

## CLI Usage

```bash
# Direct upstream sync: dry-run check or continuous polling loop
bitcoin-review-bot --config config.toml sync-upstream --dry-run
bitcoin-review-bot --config config.toml sync-upstream --interval 300

# Queue a Priority-0 manual re-review for a specific target PR, or check AI credits/quotas
bitcoin-review-bot --config config.toml queue-rereview 123
bitcoin-review-bot --config config.toml check-credits --all

# Queue mode or single-PR review on demand
bitcoin-review-bot --config config.toml poll-once --interval 300
bitcoin-review-bot --config config.toml review-pr 123 --judge deepseek_api
```

## Deployment

- **StartOS 0.4.2+ (`.s9pk` — self-hosting):** Build `bitcoin-audit-worker` (`0.3.0:5`) via `.github/workflows/build-worker-s9pk.yml` and `bitcoin-review-bot` (`0.4.0:5`) via `.github/workflows/build-s9pk.yml` (with optional custom StartOS Registry publishing via `.github/workflows/publish-registry.yml`). Install and start `bitcoin-audit-worker` first; manage builds, dry-runs, private fuzz crashes, quotas, and manual PR re-reviews directly from StartOS **Actions**. See [deploy/startos/README.md](deploy/startos/README.md) and [deploy/startos-worker/README.md](deploy/startos-worker/README.md).
- **Docker Compose:** Portable 2-container setup mirroring the StartOS bridge architecture lives in [`deploy/docker/`](deploy/docker/).
- **Linux (`systemd`):** Hardened service/timer units live in [`deploy/systemd/`](deploy/systemd/).
- **Windows Task Scheduler:** Install/uninstall scripts and XML template live in [`deploy/windows/`](deploy/windows/).

## Running Tests

```bash
# Core bot unit tests + StartOS config/i18n parity (stdlib-only)
PYTHONPATH=src BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER=1 python -m unittest discover -s tests/unit -v

# Companion worker unit + loopback contract tests
PYTHONPATH=companion python -m unittest discover -s companion/tests -v

# End-to-end test suite (local mocks + shims)
PYTHONPATH=src python -m unittest discover -s tests/e2e -v
```

## Roadmap

- **Phase 1 (Complete):** `bitcoin-audit-worker` (AST/test-mapping + FAISS bug RAG), `Test & Harness Auditor`, non-blocking `check-runs`, and AI conflict resolution with Draft PRs, tracking issue, and auto-dropper.
- **Phase 2 (Complete):** Full-target ASan/UBSan/IntegerSan/Lockorder builds, `ctest_all`, `functional_all`, `unit_stress`, `flake_stress`, and parallel libFuzzer with `qa-assets` corpora.
- **Phase 3 (Complete):** Diff-scoped `bcore-mutation` + `llvm-cov`, TSan (`libc++`), Valgrind fuzzing, 2-stage + idle fuzzing with private crash storage, `clang-tidy`, `nowallet`/`gcc` compile matrix, auto-probed LSan, `bench_sanity`, `lint_check`, manual PR re-reviews, and adaptive low-noise reviews.
- **Next (Planned):** Expanded AI backend providers (Claude, OpenAI, etc.) and dedicated autonomous bug-hunting / Ephyra-ready sandbox workflows.

## Credits & Acknowledgements

- **Bruno Garcia (`brunoerg`)** for upstream Bitcoin Core analysis, RAG, and mutation tooling:
  - [`brunoerg/bcore-mutation-plan`](https://github.com/brunoerg/bcore-mutation-plan) — `tree-sitter-cpp` AST/call-graph analysis and candidate test mapping.
  - [`brunoerg/bcore-mutation-rag`](https://github.com/brunoerg/bcore-mutation-rag) — Bitcoin Core historical bug dataset (`data/bugs.jsonl`) and FAISS retrieval.
  - [`brunoerg/bcore-mutation`](https://github.com/brunoerg/bcore-mutation) — diff-scoped C++ mutation testing.
  - See [deploy/startos-worker/THIRD_PARTY_NOTICES.md](deploy/startos-worker/THIRD_PARTY_NOTICES.md) for companion third-party notices.
- **Upstream Open-Source Foundations:** **Bitcoin Core** & `bitcoin-core/qa-assets`, **LLVM / Clang / `lld` / libFuzzer / `clang-tidy`**, **GCC**, **Valgrind**, **Ruff**, **Tree-sitter** (`tree-sitter-cpp`), **FAISS**, **Sentence-Transformers** & **BAAI** (`BAAI/bge-base-en-v1.5`), and **Start9 Labs** (`@start9labs/start-sdk`).

## License

MIT — see [LICENSE](LICENSE).
