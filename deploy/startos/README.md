# bitcoin-review-bot StartOS 0.4 Package

StartOS 0.4.2+ (`.s9pk`) service package for [`BTC4Peace/bitcoin-review-bot`](https://github.com/BTC4Peace/bitcoin-review-bot).

## Layout
- `Dockerfile` & `entrypoint.sh`: Debian Bookworm Python 3.12 container with `git`, `openssl`, `agy`, and `bitcoin-review-bot`.
- `startos/fileModels/store.json.ts`: Stores credentials and configuration on the unmounted `startos` volume.
- `startos/actions/`: UI actions for credentials, pipeline settings, state import (`direct_sync_state.json`), and dry-run verification.
- `startos/main.ts`: Runs `bitcoin-review-bot sync-upstream --interval <N>` with persistent `/data` volume (`clone`, `work`, `secrets`, `home`).

## Building
Run the `.github/workflows/build-s9pk.yml` GitHub Actions workflow (`workflow_dispatch`) to produce `bitcoin-review-bot_x86_64.s9pk`, or locally on Linux with Docker Buildx, Node.js, and `start-cli`:

```bash
cd deploy/startos
npm install
make x86_64
```
