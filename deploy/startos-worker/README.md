# bitcoin-audit-worker StartOS 0.4 Package

StartOS 0.4.2+ (`.s9pk`) service package for the secret-less **`bitcoin-audit-worker`** companion service in [`BTC4Peace/bitcoin-review-bot`](https://github.com/BTC4Peace/bitcoin-review-bot).

## Architecture & Security Model

- **Secret-less**: Never stores or receives GitHub PATs, GitHub App keys, DeepSeek keys, or Gemini keys.
- **Bridge-only internal API**: Listens on port `8787` behind StartOS's bridge-only `worker-api` host with Bearer authentication (`proxy.auth.type = "bearer"`). Not exported to LAN or Tor.
- **Shared read-only credentials**: Generates a 64-hex API key on first init and writes `credentials.json` (`0644`) to the `public` volume so dependent services (`bitcoin-review-bot >= 0.2.0:0`) can mount it read-only.
- **Offline embeddings**: Pre-caches `BAAI/bge-base-en-v1.5` (512-token / 768-dim) in `/opt/audit-worker/hf_cache` at image build time and runs with `HF_HUB_OFFLINE=1`.
- **Lean backups**: `backups.ts` backs up `startos` and `public` only, intentionally excluding `main` (`/data/clone`, `/data/rag_index`, and reserved Phase 2–3 `/data/ccache`, `/data/build`, `/data/fuzz_corpora` directories).

## Layout

- `Dockerfile` & `entrypoint.sh`: Debian Trixie Python 3.12 container with Clang, `lld`, `llvm`, `libclang-rt-dev`, CMake, Ninja, `ccache`, Boost/Event/SQLite/ZMQ/Cap'n Proto/Qt6/QRencode, `pyzmq`, `pycapnp`, `git`, `gosu`, CPU-only `torch`, `faiss-cpu`, `sentence-transformers`, `tree-sitter-cpp`, pinned `bcore-mutation-plan` and `bcore-mutation-rag`, pre-cached `BAAI/bge-base-en-v1.5`, and non-root `worker` user.
- `startos/fileModels/store.json.ts`: Stores `apiKey`, `upstreamUrl`, `ragTopK`, `triageMinConfidence`, and dynamic build/test/fuzz configuration on the `startos` volume.
- `startos/fileModels/publicCredentials.json.ts`: Manages `credentials.json` on the `public` volume for dependent services.
- `startos/interfaces.ts`: Configures the bridge-only Bearer-authenticated `worker-api` port binding.
- `startos/actions/`: UI actions for **Configure Worker**, **Check Worker Health & Index**, **Rebuild Historical Bug Index**, **Warm Up Dynamic Build**, **Clear Dynamic Build Cache**, and **Rotate Worker API Key**.
- `startos/main.ts`: Runs `bitcoin-audit-worker` as non-root `worker` with `/v1/health` readiness checks (`worker-api`).

## Building

Run the `.github/workflows/build-worker-s9pk.yml` GitHub Actions workflow (`workflow_dispatch`) to produce `bitcoin-audit-worker_x86_64.s9pk`, or locally on Linux with Docker Buildx, Node.js, and `start-cli`:

```bash
cd deploy/startos-worker
npm install
make x86_64
```

## Credits & Acknowledgements

- **Bruno Garcia (`brunoerg`)** for upstream Bitcoin Core static AST analysis and historical bug RAG tooling:
  - [`brunoerg/bcore-mutation-plan`](https://github.com/brunoerg/bcore-mutation-plan) (pinned at commit `1dffae0184cc6188ba6f247effd507579ad4ab5a`, MIT per `pyproject.toml`) — `tree-sitter-cpp` AST/call-graph analysis and test mapping.
  - [`brunoerg/bcore-mutation-rag`](https://github.com/brunoerg/bcore-mutation-rag) (pinned at commit `d6a6facfa2915adad115bd0cfa84814f9c8701ed`, no explicit license file declared upstream) — Bitcoin Core historical bug dataset (`data/bugs.jsonl`) and FAISS retrieval pipeline.
  - See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full third-party dependency notices bundled in the worker image.
- **Upstream Open-Source Foundations**:
  - **Tree-sitter** & **`tree-sitter-cpp`** — incremental C++ parsing.
  - **FAISS** (Meta AI) — dense vector similarity search.
  - **Sentence-Transformers** (UKPLab) & **BAAI** (`BAAI/bge-base-en-v1.5`) — offline bi-encoder embeddings.
  - **Start9 Labs** (`@start9labs/start-sdk`) — StartOS service packaging framework.
