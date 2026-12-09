# Bitcoin Audit Worker on StartOS

Secret-less static C++ AST analysis and historical Bitcoin Core bug RAG companion service for **Bitcoin Review Bot**.

## Architecture Notes

- **Zero secrets**: This service never holds GitHub tokens, GitHub App keys, or LLM API keys.
- **Internal bridge only**: The `worker-api` endpoint is strictly local/bridge-only between StartOS containers using an auto-generated Bearer token (`credentials.json` on the `public` volume). It is not exposed on Tor or the public internet.
- **Offline embeddings**: The `BAAI/bge-base-en-v1.5` embedding model is bundled inside the image and runs completely offline.

## First-Time Setup

1. Install and **Start** `Bitcoin Audit Worker`.
2. On first boot, the worker builds its local FAISS vector index from the bundled historical bug dataset. Wait for the **Worker API** health check to turn green (`Static + RAG worker ready`). Meanwhile, background dynamic build warm-up compiles `/data/build` and `/data/build-fuzz` with Clang, `ccache`, and sanitizers.
3. Install or upgrade **Bitcoin Review Bot (`>= 0.2.0:0`)**, which automatically connects to `Bitcoin Audit Worker` over the StartOS internal bridge.

## Service Actions

- **Configure Worker**: Set the default upstream git clone URL (`https://github.com/bitcoin/bitcoin.git`), RAG parameters (`rag_top_k`, `triage_min_confidence`), and dynamic sanitizer, ccache, test, and fuzzing settings.
- **Check Worker Health & Index**: Inspect live `/v1/health` JSON (RAG readiness, dynamic build warm-up state, ccache size, advertised suites, and `/data/clone` presence).
- **Rebuild Historical Bug Index**: Trigger an atomic rebuild of the FAISS index in `/data/rag_index` via `POST /v1/reindex`.
- **Warm Up Dynamic Build**: Trigger two-stage background compilation of upstream Bitcoin Core (`/data/build` and `/data/build-fuzz`) via `POST /v1/dynamic/warmup`.
- **Clear Dynamic Build Cache**: Delete selected `/data/build`, `/data/build-fuzz`, `/data/ccache`, or `/data/fuzz_corpora` directories via `POST /v1/dynamic/clear-cache`.
- **Rotate Worker API Key**: Generate a fresh 64-hex Bearer token, atomically update `credentials.json` on the `public` volume, and refresh the StartOS bridge interface. Restart **Bitcoin Review Bot** after rotating if it is already running.
