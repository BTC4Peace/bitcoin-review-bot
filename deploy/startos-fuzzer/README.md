# Bitcoin Fuzz Lab (StartOS)

StartOS service package (`bitcoin-fuzz-lab`) for 24/7 continuous multi-engine Bitcoin Core fuzzing and opt-in bounded Ephyra property-based harness hill-climbing.

## Features

- **Zero-LLM 24/7 Continuous Fuzzing (Part 1):** Time-sliced round-robin slots across Ephyra, AFL++ (`afl-clang-lto` + CMPLOG), Honggfuzz (auto-probed for container seccomp support), and libFuzzer-nosan, followed by cross-engine corpus merging and ASan/UBSan/IntegerSan/LSan + Valgrind + nondeterminism replay.
- **60/40 Fork-Diff Target Planner:** Allocates 60% of slots to fork-divergent or recently modified subsystems and 40% to general Bitcoin Core coverage.
- **Private Crash Vault:** Deduplicated crash artifacts stored privately on the `crashes` volume (`/data/crashes/`), with optional redacted metadata-only Discord webhook notifications.
- **Opt-In LLM Ephyra Hill-Climber (Part 2):** Disabled by default (`llmEnabled = false`). Enforces zero-token credit/quota checks, round/USD caps, secret-stripped build subprocesses, and staging confinement in `/data/harnesses/staging/`.
- **Audit Worker Preemption:** Optional dependency on `bitcoin-audit-worker` (`>=0.1.0:0`) that pauses fuzzing within seconds whenever an active or warming PR verification job is running, and fails open when stopped or absent.

## Build (Linux / CI)

```bash
cd deploy/startos-fuzzer
npm install --no-audit --no-fund
npx tsc --noEmit
npx prettier --config node_modules/@start9labs/start-sdk/prettier.config.json --check startos
make x86_64
```
