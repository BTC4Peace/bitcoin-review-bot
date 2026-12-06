# StartOS Package Changelog

All notable changes to the `bitcoin-audit-worker` StartOS (`.s9pk`) package are documented here.
Versioning follows StartOS Extended Versioning (`<worker_version>:<pkg_rev>`).

## 0.1.0:1

- Fixed `mutant_rag.index.BugIndex` initialization to call `BugIndex.create(embedder)` (passing both `embedder_name` and `dim`) and moved worker metadata to `worker_manifest.json` so `mutant_rag`'s `manifest.json` is never overwritten.
- Fixed `bcore-mutation-plan` `MutationContext` extraction to pass `PRMetadata` / `PlannerConfig(limits=ContextLimits(...))` and read nested `production_files`, `LineRange`, `Enum`, and `evidence` fields.
- Logged RAG build exceptions and surfaced `rag.error` details in the StartOS `worker-api` health check.

## 0.1.0:0

- Initial StartOS 0.4.2+ `.s9pk` package for the secret-less `bitcoin-audit-worker` companion service (`0.1.0`).
- Bundled CPU-only PyTorch, `faiss-cpu`, `sentence-transformers`, `tree-sitter-cpp`, pinned `bcore-mutation-plan` (`1dffae0184cc6188ba6f247effd507579ad4ab5a`), pinned `bcore-mutation-rag` (`d6a6facfa2915adad115bd0cfa84814f9c8701ed`), `data/bugs.jsonl`, and pre-cached offline `BAAI/bge-base-en-v1.5` weights.
- Configured bridge-only Bearer-authenticated `worker-api` interface (`@start9labs/start-sdk` `^4.0.0`), automatic 64-hex `apiKey` generation with atomic `0644` `public/credentials.json`, non-root `worker` execution, and lean backups (`startos` and `public` volumes only).
- Added UI actions for **Configure Worker**, **Check Worker Health & Index**, **Rebuild Historical Bug Index**, and **Rotate Worker API Key**.
