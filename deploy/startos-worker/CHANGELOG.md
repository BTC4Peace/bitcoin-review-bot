# StartOS Package Changelog

All notable changes to the `bitcoin-audit-worker` StartOS (`.s9pk`) package are documented here.
Versioning follows StartOS Extended Versioning (`<worker_version>:<pkg_rev>`).

## 0.3.0:2

- Added a C++/CMake source-tree fingerprint stamp (`/data/build/.built_cpp_tree_sha`, computed over `src/`, `cmake/`, `CMakeLists.txt`, `CMakePresets.json`, plus any patched/untracked changes) written after successful `targets=["all"]` primary builds and cleared on failed primary builds.
- Guarded the pure-Python (`functional_only` / `framework_or_util`) primary build-skip fast path so warm binaries are reused only when their C++ tree stamp matches the target worktree; otherwise an incremental `ccache` rebuild runs first, preventing stale-binary mismatches across consecutive PRs on different base commits.
- Added **Actions → Run Dynamic Dry-Run** (`POST /v1/dynamic/dry-run`) to queue a zero-LLM dynamic test benchmark (`full` or `auto` mode, optional commit SHA or latest upstream C++ merge) directly on the worker.
- Improved worker log readability and live progress visibility: silenced repetitive HTTP `200` poll logs (`GET /v1/health`, `GET /v1/dynamic/jobs/...`, `GET /v1/dynamic/fuzz/crashes`) to `DEBUG`, added an `on_line` streaming callback to `_run_subprocess` for live `ctest_all`/`functional_all` progress logs (`PYTHONUNBUFFERED=1`), added `[warmup]` and `[job ...]` per-suite timing logs, and exposed `active_job_progress` and `last_completed_job` per-suite timings in `GET /v1/health`.

## 0.3.0:1

- Raised `functional_all` per-suite timeout default from `1800s` to `2700s` (and scaled it to `max(2700s, dynamicTimeoutS * 0.6)` in `server.py`) so full `--extended` sanitizer runs have sufficient headroom when `dynamicTimeoutS` is increased.
- Added stdout progress fallback parsing in `_run_functional_all` so timed-out runs report actual partial `passed/total` counts (e.g., `445/507`) when `test_runner.py` exits before writing `results.csv`.
- Stopped per-suite timeouts from short-circuiting unrelated downstream Phase 3 suites (`flake_stress`, `tsan_verify`, `fuzz_smoke`, `valgrind_fuzz`, `fuzz_coverage`, `mutation_test`) while overall job budget remains, while still marking the overall job `timed_out` whenever any hard-gating suite times out.

## 0.3.0:0

- Added Phase 3 Deep Dynamic Assurance & Ephyra-Ready Sandbox (`bitcoin-audit-worker 0.3.0`):
  - Multi-stage Docker build bundling `brunoerg/bcore-mutation` (`6b14252e8d7e0d6edb4b2fbdc694e43102d2509b`), pre-built TSan-instrumented LLVM 19 `libc++`/`libc++abi` (`/opt/tsan-libcxx`), `clang-tidy`, `g++`, and `valgrind`.
  - Bundled Phase 2 PR #65 fixes: `-O1 -g -fno-omit-frame-pointer` + `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` on primary `/data/build`, full DWARF debug info across fuzz/TSan/Valgrind trees, and nested subsystem test/fuzz path regexes.
  - Added 6 Phase 3 engines: diff-scoped coverage-guided `bcore-mutation` + `llvm-cov` diff coverage, true ThreadSanitizer (`tsan_verify`), 2-stage deep/idle fuzzing (`libfuzzer-nosan` + ASan replay, `fuzz_dicts/`, crash auto-minimization, `valgrind_fuzz`, `FUZZ_NONDETERMINISM=1`, `--checkaddrman=5`), diff-scoped `clang_tidy`, secondary compile matrix (`nowallet_compile` + `gcc_compile`), and 2-tier priority queue + `POST /v1/dynamic/eval-harness`.
  - Added private local crash storage (`/data/fuzz_crashes/`), `GET /v1/dynamic/fuzz/crashes`, `POST /v1/dynamic/fuzz/idle`, and the **Fuzz Status & Private Crashes** StartOS UI action (`actions/fuzzStatusAndCrashes.ts`).
  - Updated hardware defaults (`ccacheMaxGb=80`, `dynamicTimeoutS=3600`, `fuzzSeconds=60`, `fuzzDeepSeconds=180`) and rolling `/data/*` directory provisioning in `entrypoint.sh`.

## 0.2.0:0

- Added Mode B Zero-Compromise Dynamic Verification (`bitcoin-audit-worker 0.2.0`):
  - Upgraded container base to `python:3.12-slim-trixie` with Clang, `lld`, `llvm` (`llvm-symbolizer`), `libclang-rt-dev`, CMake, Ninja, `ccache` (`50 GB`), Boost, Event, SQLite, ZMQ, Cap'n Proto, Qt6 (`QT_QPA_PLATFORM=minimal`), QRencode, `pyzmq`, and `pycapnp`.
  - Added isolated `/data/worktrees/dynamic`, `/data/build`, `/data/build-fuzz`, `/data/ccache`, `/data/fuzz_corpora`, and `/data/tmp` workspaces with two-stage background warm-up and startup `/data/tmp` cleanup.
  - Added async dynamic verification endpoints (`/v1/dynamic/jobs`, `/v1/dynamic/jobs/{job_id}`, `/v1/dynamic/warmup`, `/v1/dynamic/clear-cache`) executing 100% Bitcoin Core targets under ASan + UBSan + IntegerSan + Float-Div-By-Zero + `ARENA_DEBUG`/`DEBUG_LOCKORDER`/`DEBUG_LOCKCONTENTION`/`RPC_DOC_CHECK`/`ABORT_ON_FAILED_ASSUME`, uncapped `ctest_all`, `unit_stress` (`5x`), `functional_all` (`--extended` across all 308+ tests), `flake_stress` (`10x`), parallel `fuzz_smoke` with lazy `qa-assets` corpora, and `draft_compile_check`.
  - Added StartOS configuration fields and UI actions for **Warm Up Dynamic Build** and **Clear Dynamic Build Cache**.

## 0.1.0:1

- Fixed `mutant_rag.index.BugIndex` initialization to call `BugIndex.create(embedder)` (passing both `embedder_name` and `dim`) and moved worker metadata to `worker_manifest.json` so `mutant_rag`'s `manifest.json` is never overwritten.
- Fixed `bcore-mutation-plan` `MutationContext` extraction to pass `PRMetadata` / `PlannerConfig(limits=ContextLimits(...))` and read nested `production_files`, `LineRange`, `Enum`, and `evidence` fields.
- Logged RAG build exceptions and surfaced `rag.error` details in the StartOS `worker-api` health check.

## 0.1.0:0

- Initial StartOS 0.4.2+ `.s9pk` package for the secret-less `bitcoin-audit-worker` companion service (`0.1.0`).
- Bundled CPU-only PyTorch, `faiss-cpu`, `sentence-transformers`, `tree-sitter-cpp`, pinned `bcore-mutation-plan` (`1dffae0184cc6188ba6f247effd507579ad4ab5a`), pinned `bcore-mutation-rag` (`d6a6facfa2915adad115bd0cfa84814f9c8701ed`), `data/bugs.jsonl`, and pre-cached offline `BAAI/bge-base-en-v1.5` weights.
- Configured bridge-only Bearer-authenticated `worker-api` interface (`@start9labs/start-sdk` `^4.0.0`), automatic 64-hex `apiKey` generation with atomic `0644` `public/credentials.json`, non-root `worker` execution, and lean backups (`startos` and `public` volumes only).
- Added UI actions for **Configure Worker**, **Check Worker Health & Index**, **Rebuild Historical Bug Index**, and **Rotate Worker API Key**.
