# StartOS Package Changelog

All notable changes to the `bitcoin-audit-worker` StartOS (`.s9pk`) package are documented here.
Versioning follows StartOS Extended Versioning (`<worker_version>:<pkg_rev>`).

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
