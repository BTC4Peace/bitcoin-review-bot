# Bitcoin Fuzz Lab (Docker Compose)

Standalone Docker Compose deployment for `bitcoin-fuzz-lab` providing 24/7 continuous multi-engine Bitcoin Core fuzzing (Ephyra, AFL++, Honggfuzz, libFuzzer-nosan + ASan/UBSan/IntegerSan/LSan + Valgrind replay) and opt-in bounded LLM Ephyra harness hill-climbing.

## Quick Start

1. Copy the example environment and config files:

```bash
cd deploy/docker-fuzzer
cp .env.example .env
cp config.example.toml config.toml
```

2. Generate a Bearer token and set `FUZZ_LAB_API_KEY` in `.env`:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

3. Edit `config.toml` and set `[target].target_repo_url` to your HTTPS Bitcoin Core fork URL (for example `https://github.com/your-owner/your-fork.git`).

4. Build and start the container:

```bash
docker compose up -d --build
```

5. Open the local status dashboard on `http://127.0.0.1:8790/` (or query protected API routes with `Authorization: Bearer <FUZZ_LAB_API_KEY>`).

## Optional Co-Location with `bitcoin-audit-worker`

To pause fuzzing automatically whenever `bitcoin-audit-worker` is running or warming a PR audit job, set `FUZZ_LAB_AUDIT_WORKER_URL` and `AUDIT_WORKER_API_KEY` in `.env` (and connect both services to a shared Docker network or host gateway). Leaving `FUZZ_LAB_AUDIT_WORKER_URL` blank runs `bitcoin-fuzz-lab` completely standalone.

## Volumes

- `fuzz_main` (`/data`): git clones, worktrees, ccache, qa-assets, build artifacts, and planner state.
- `fuzz_crashes` (`/data/crashes`): private deduplicated crash vault (`metadata.json`, `trace.txt`, `reproducer.bin` / `ephyra_replay.txt`).
- `fuzz_harnesses` (`/data/harnesses`): Part 2 LLM staging and promoted custom Ephyra Rust harnesses.
- `fuzz_home` (`/data/home`): isolated home directory (also stores `agy` OAuth state if using `agy_cli`).
