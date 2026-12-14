"""Multi-engine fuzzing, Ephyra property-testing, and sanitizer/Valgrind replay runners."""

from __future__ import annotations

from bitcoin_fuzz_lab.engines.afl_engine import run_afl_slot
from bitcoin_fuzz_lab.engines.base import EngineSlotResult
from bitcoin_fuzz_lab.engines.ephyra_engine import (
    TIER1_SUITES,
    TIER2_SUITES,
    parse_ephyra_counterexamples,
    run_ephyra_slot,
)
from bitcoin_fuzz_lab.engines.honggfuzz_engine import (
    probe_honggfuzz_supported,
    reset_honggfuzz_probe_cache,
    run_honggfuzz_slot,
)
from bitcoin_fuzz_lab.engines.libfuzzer_engine import run_libfuzzer_slot
from bitcoin_fuzz_lab.engines.replay_engine import (
    build_sanitizer_env,
    probe_lsan_supported,
    reset_lsan_probe_cache,
    run_replay_slot,
)

__all__ = [
    "EngineSlotResult",
    "TIER1_SUITES",
    "TIER2_SUITES",
    "build_sanitizer_env",
    "parse_ephyra_counterexamples",
    "probe_honggfuzz_supported",
    "probe_lsan_supported",
    "reset_honggfuzz_probe_cache",
    "reset_lsan_probe_cache",
    "run_afl_slot",
    "run_ephyra_slot",
    "run_honggfuzz_slot",
    "run_libfuzzer_slot",
    "run_replay_slot",
]
