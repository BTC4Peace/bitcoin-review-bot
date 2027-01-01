# 2-Container Docker Compose Deployment (Linux & Windows Docker Desktop)

Mirrors the two-service StartOS architecture (`bitcoin-audit-worker` + `bitcoin-review-bot`) using Docker Compose over a private bridge network (`audit_net`).

- **`bitcoin-audit-worker`**: Isolated Linux container with Clang 23 + ASan/UBSan/TSan `libc++` + Valgrind + `bcore-mutation` + FAISS RAG + `0.3.0:3` physical RAM watchdog & TSan caps. Exposes `/v1/health` and API strictly on the private Docker network and `127.0.0.1:8787` (Bearer auth).
- **`bitcoin-review-bot`**: Secret-bearing container (`GH_TOKEN`, `DEEPSEEK_API_KEY`, read-only GitHub App `.pem`, persistent `agy` login in `bot_data:/data/home`). Waits automatically via `depends_on: condition: service_healthy` until the worker's RAG index is ready.

## 1. Windows Docker Desktop (WSL2) One-Time RAM Tuning

On a 32 GB Windows laptop, WSL2 defaults to a 16 GB RAM cap. To run full Phase 3 (including TSan) comfortably without touching swap, create `%USERPROFILE%\.wslconfig`:

```ini
[wsl2]
memory=22GB
swap=4GB
```

Then restart WSL2 (`wsl --shutdown`) and reopen Docker Desktop. *(Skip this step on native Linux.)*

## 2. Configure Local Secrets & Config (Gitignored)

```bash
cd deploy/docker
cp .env.example .env
cp config.example.toml config.toml
```

1. Generate a local Bearer token (`python3 -c "import secrets; print(secrets.token_hex(32))"`) and paste it into `AUDIT_WORKER_API_KEY` in `deploy/docker/.env`.
2. Fill in `GH_TOKEN`, `DEEPSEEK_API_KEY`, and `GITHUB_APP_PEM_HOST_PATH` in `deploy/docker/.env`.
3. Edit `deploy/docker/config.toml` with your `target_repo`, `fork_repo`, `app_client_id`, and `trusted_authors`.

## 3. Build & Start the Worker First

```bash
cd deploy/docker
docker compose build
# Reclaim ~5-6 GB of temporary multi-stage build layers:
docker builder prune -f

# Start worker first and watch RAG indexing + background warm-up:
docker compose up -d bitcoin-audit-worker
docker compose logs -f bitcoin-audit-worker
```

Check live health + warm-up + RAM headroom anytime:

```bash
curl -s http://127.0.0.1:8787/v1/health \
  -H "Authorization: Bearer <AUDIT_WORKER_API_KEY>" | python3 -m json.tool
```

## 4. Seed `direct_sync_state.json` & Authenticate `agy` (First Time Only)

If migrating from Start9 (or another machine), seed `last_seen_sha` into the `bot_data` volume **before** starting the bot loop so previously audited upstream merges are not re-audited:

```bash
# Create/seed /data/work/direct_sync_state.json inside the bot_data volume (runs as `bot` via entrypoint):
docker compose run --rm --no-deps bitcoin-review-bot bash -c '
  mkdir -p /data/work &&
  printf "{\"last_seen_sha\": \"<LATEST_AUDITED_UPSTREAM_SHA>\"}\n" > /data/work/direct_sync_state.json
'
```

Authenticate `agy` once inside the persistent `bot_data:/data/home` volume:

```bash
docker compose run --rm --no-deps bitcoin-review-bot agy login
```

Verify with a zero-token dry-run before starting the continuous service:

```bash
docker compose run --rm bitcoin-review-bot \
  python3 -u -m bitcoin_review_bot --config /data/config.toml sync-upstream --dry-run
```

## 5. Start Both Containers Together

```bash
docker compose up -d
docker compose logs -f
```

For local rebuilds that automatically embed `GIT_SHA` (with `-dirty` detection) and UTC `BUILD_TIME` into container build metadata and OCI labels, run the repo helper script from the repository root:

```powershell
# Windows PowerShell (full stack, bot-only leaving worker running, or force-refreshing `agy`):
.\scripts\docker-up.ps1
.\scripts\docker-up.ps1 --no-deps bitcoin-review-bot
.\scripts\docker-up.ps1 -RefreshAgy --no-deps bitcoin-review-bot
```

```bash
# Linux / macOS:
./scripts/docker-up.sh
./scripts/docker-up.sh --no-deps bitcoin-review-bot
./scripts/docker-up.sh --refresh-agy --no-deps bitcoin-review-bot
```

*(Plain `docker compose up -d --build` still works without env vars and automatically stamps the deterministic 12-char `src=` source fingerprint and UTC `built=` timestamp.)*

## 6. Useful Operations

- **Verify running container build identity (logs, `--version`, and `/v1/health`):**
  ```bash
  docker compose exec -u bot bitcoin-review-bot bitcoin-review-bot --version
  docker compose exec -u worker bitcoin-audit-worker bitcoin-audit-worker --version
  ```
  Compare the `src=` hash against your local checkout with `PYTHONPATH=src python3 -m bitcoin_review_bot --version`. Authenticated full `GET /v1/health` also returns `version` and `build.{git_sha, src_sha, built_at}` (while `?minimal=1` stays minimal).
- **Trigger a zero-LLM dynamic dry-run benchmark on the worker:**
  ```bash
  curl -X POST http://127.0.0.1:8787/v1/dynamic/dry-run \
    -H "Authorization: Bearer <AUDIT_WORKER_API_KEY>" \
    -H "Content-Type: application/json" \
    -d '{"mode":"full"}'
  ```
- **Queue a manual PR re-review (without touching labels):**
  ```bash
  docker compose exec -u bot bitcoin-review-bot \
    python3 -m bitcoin_review_bot --config /data/config.toml queue-rereview 67
  ```
- **Stop everything cleanly before handing back to Start9 or migrating to a Linux laptop:**
  ```bash
  docker compose down
  ```
- **Export `direct_sync_state.json` when moving to another machine:**
  ```bash
  docker compose run --rm --no-deps --user bot --entrypoint cat bitcoin-review-bot /data/work/direct_sync_state.json
  ```
