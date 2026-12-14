# Changelog

## 0.1.0:0

- Initial StartOS release of `bitcoin-fuzz-lab`.
- Part 1 zero-LLM 24/7 continuous round-robin fuzzing across Ephyra (`cluster-mempool` + custom harnesses), AFL++ (`afl-clang-lto` + CMPLOG), Honggfuzz (with seccomp auto-probe), and libFuzzer-nosan, plus cross-engine merge and ASan/UBSan/IntegerSan/LSan/Valgrind/`FUZZ_NONDETERMINISM=1` replay.
- 60/40 Tier A/B fork-diff target planner and private `/data/crashes/` vault with optional redacted Discord webhook alerts.
- Opt-in Part 2 bounded LLM Ephyra hill-climber (`deepseek_api`, `openai_compat`, `agy_cli`) with zero-token pre-campaign credit/quota gates and strict staging workspace confinement.
- Cooperative preemption via optional `bitcoin-audit-worker` bridge integration.
