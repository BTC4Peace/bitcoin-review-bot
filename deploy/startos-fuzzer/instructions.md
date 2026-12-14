# Bitcoin Fuzz Lab on StartOS

Continuous 24/7 multi-engine fuzzing and opt-in Ephyra property-based harness hill-climbing for your Bitcoin Core fork.

## First-Time Setup

1. Install **Bitcoin Fuzz Lab**.
2. Open **Actions -> Configure Fuzzer** and set your **Target Repository URL** (HTTPS git URL for your Bitcoin Core fork, e.g. `https://github.com/your-owner/your-fork.git`) along with upstream URL, engine toggles, slot duration, and RAM guardrails.
3. **Start** the service and open the **Fuzz Lab Dashboard** UI (`port 8790`) to inspect live engine health, 60/40 Tier A/B stats, Ephyra coverage reports, and private crash records.

## Co-Location with Bitcoin Audit Worker

- `bitcoin-audit-worker` (`>=0.1.0:0`) is an **optional** dependency.
- When `bitcoin-audit-worker` is installed and running, Bitcoin Fuzz Lab automatically polls its `/v1/health` endpoint over the StartOS internal bridge and pauses fuzzing within ~5 seconds whenever a PR audit job is active or warming.
- If `bitcoin-audit-worker` is stopped or not installed, Bitcoin Fuzz Lab runs standalone without blocking.

## Private Crash Vault & Optional Alerts

- Crash artifacts (`metadata.json`, `trace.txt`, `reproducer.bin` / `ephyra_replay.txt`) are stored privately on the `crashes` volume (`/data/crashes/`) and are never auto-posted to public GitHub issues.
- If you configure an HTTPS Discord-compatible webhook URL, only newly discovered deduplicated crashes send a redacted metadata-only alert (no raw crash bytes or stack traces).

## Opt-In Part 2 LLM Harness Author

- Disabled by default (`Enable Part 2 LLM Ephyra Author = OFF`).
- Use **Actions -> Configure LLM Harness Author** to select `deepseek_api`, `openai_compat`, or `agy_cli`, set round/USD caps, and configure API keys.
- Use **Actions -> Check LLM Credits & Quotas** before running **Actions -> Run Ephyra LLM Campaign**.
