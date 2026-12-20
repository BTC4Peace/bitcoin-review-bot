"""Unit tests for WorkerLogRingBuffer log capture, collapsing, and UTF-8 capping."""

from __future__ import annotations

import logging
import threading
import unittest

from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer


def _make_record(
    msg: str,
    *,
    level: int = logging.INFO,
    logger_name: str = "bitcoin_audit_worker.dynamic",
) -> logging.LogRecord:
    return logging.LogRecord(
        name=logger_name,
        level=level,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=(),
        exc_info=None,
    )


class TestWorkerLogRingBuffer(unittest.TestCase):
    def test_ring_capacity_seq_and_emit_never_raises(self) -> None:
        buf = WorkerLogRingBuffer(maxlen=5, pre_job_cap=2)
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))

        self.assertEqual(buf.current_seq(), 0)
        for i in range(8):
            buf.emit(_make_record(f"line-{i}"))
        self.assertEqual(buf.current_seq(), 8)

        # Malformed LogRecord args must be swallowed without raising
        bad_record = logging.LogRecord(
            name="bitcoin_audit_worker.dynamic",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="%d %d",
            args=("not-an-int",),
            exc_info=None,
        )
        buf.emit(bad_record)
        self.assertEqual(buf.current_seq(), 8)

        snap = buf.snapshot_for_job(0)
        lines = snap.splitlines()
        self.assertEqual(len(lines), 5)
        self.assertTrue(lines[0].endswith("line-3"))
        self.assertTrue(lines[-1].endswith("line-7"))

    def test_pre_job_context_filters_warmup_and_warnings_with_cap(self) -> None:
        buf = WorkerLogRingBuffer(maxlen=200, pre_job_cap=3)
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))

        buf.emit(_make_record("ordinary pre-job info"))
        buf.emit(_make_record("[warmup] Stage 1/2: primary..."))
        buf.emit(_make_record("pre-job warning 1", level=logging.WARNING))
        buf.emit(_make_record("[warmup] Stage 1/2: primary DONE"))
        buf.emit(_make_record("pre-job error 2", level=logging.ERROR))
        start_seq = buf.current_seq()
        buf.emit(_make_record("[job abcd1234] START head=deadbeef"))

        snap = buf.snapshot_for_job(start_seq, "abcd1234")
        self.assertNotIn("ordinary pre-job info", snap)
        # pre_job_cap=3 keeps only the last 3 matching pre-job records
        self.assertNotIn("[warmup] Stage 1/2: primary...", snap)
        self.assertIn("pre-job warning 1", snap)
        self.assertIn("[warmup] Stage 1/2: primary DONE", snap)
        self.assertIn("pre-job error 2", snap)
        self.assertIn("[job abcd1234] START head=deadbeef", snap)

        buf_zero = WorkerLogRingBuffer(maxlen=50, pre_job_cap=0)
        buf_zero.emit(_make_record("[warmup] ignored when cap is 0"))
        s0 = buf_zero.current_seq()
        buf_zero.emit(_make_record("[job abcd1234] START"))
        snap_zero = buf_zero.snapshot_for_job(s0, "abcd1234")
        self.assertNotIn("[warmup]", snap_zero)
        self.assertEqual(snap_zero, "[job abcd1234] START")

    def test_job_window_excludes_other_job_tags_and_keeps_worker_signals(self) -> None:
        buf = WorkerLogRingBuffer()
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        start_seq = buf.current_seq()

        buf.emit(_make_record("[job job1] START head=aaaa1111"))
        buf.emit(_make_record("[job job2] ctest_all -> starting (jobs=8)"))
        buf.emit(_make_record("[job job10] functional_all -> starting (jobs=4)"))
        buf.emit(_make_record("planned 4 mutants", logger_name="mutation_planner.analysis"))
        buf.emit(_make_record("fuzz_coverage pre-filter: kept=['a'] filtered_out=['b'] pinned=[]"))
        buf.emit(_make_record("fuzz_smoke: auto-budgeted Stage B from 60s -> 30s/target"))
        buf.emit(_make_record("[OOM-GUARD] Host MemAvailable=1100MB < reserve=2048MB", level=logging.WARNING))
        buf.emit(_make_record("RAG index background refresh warning", level=logging.WARNING, logger_name="bitcoin_audit_worker.rag"))
        buf.emit(_make_record("LSan auto-probe (test_bitcoin): enabled"))
        buf.emit(_make_record("[job job1] DONE status=completed all_passed=True elapsed=1.2s/3600s"))

        snap = buf.snapshot_for_job(start_seq, "job1")
        self.assertIn("[job job1] START head=aaaa1111", snap)
        self.assertNotIn("[job job2]", snap)
        self.assertNotIn("[job job10]", snap)
        self.assertIn("mutation_planner.analysis: planned 4 mutants", snap)
        self.assertIn("fuzz_coverage pre-filter:", snap)
        self.assertIn("fuzz_smoke: auto-budgeted", snap)
        self.assertIn("[OOM-GUARD]", snap)
        self.assertIn("RAG index background refresh warning", snap)
        self.assertIn("LSan auto-probe (test_bitcoin): enabled", snap)
        self.assertIn("[job job1] DONE status=completed", snap)

    def test_collapses_repetitive_progress_ticks_and_preserves_important_lines(self) -> None:
        buf = WorkerLogRingBuffer()
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        start_seq = buf.current_seq()

        buf.emit(_make_record("[job j1] START head=1234"))
        # Single ctest tick (N == 1) must NOT collapse
        buf.emit(_make_record("[job j1] ctest_all: 1/100 (1s)"))
        buf.emit(_make_record("[job j1] ctest_all -> OK (100/100 passed, 10.0s)"))

        # 3 contiguous functional_all ticks (0 failed) -> collapse to 1 omitted line
        buf.emit(_make_record("[job j1] functional_all: 1/500 (1 passed, 0 skipped, 0 failed, 1s)"))
        buf.emit(_make_record("[job j1] functional_all: 25/500 (24 passed, 1 skipped, 0 failed, 20s)"))
        buf.emit(_make_record("[job j1] functional_all: 50/500 (49 passed, 1 skipped, 0 failed, 40s)"))

        # functional_all tick with non-zero failed must NOT be collapsed
        buf.emit(_make_record("[job j1] functional_all: 51/500 (49 passed, 1 skipped, 1 failed, 41s)"))

        # 2 contiguous tsan_verify ticks -> collapse, while lowercase failed tick at INFO is preserved
        buf.emit(_make_record("[job j1] tsan_verify: ctest 10/100 (wallet_test) (5s)"))
        buf.emit(_make_record("[job j1] tsan_verify: func 1/5 (p2p_ok.py passed) (8s)"))
        buf.emit(_make_record("[job j1] tsan_verify: func 2/5 (p2p_race.py failed) (12s)"))
        buf.emit(_make_record("[job j1] tsan_verify: func 3/5 (mempool.py passed) (15s)"))
        buf.emit(_make_record("[job j1] tsan_verify: func 4/5 (rpc.py passed) (18s)"))

        # Preserved markers must never collapse even if they resemble ticks or are warnings
        buf.emit(_make_record("[job j1] ctest_all: 99/100 (90s)", level=logging.WARNING))
        buf.emit(_make_record("[job j1] fuzz_coverage pre-filter: kept=['tx'] filtered_out=['db'] pinned=[]"))
        buf.emit(_make_record("[job j1] fuzz_smoke: [1/1] tx -> OK (seeds=10, runs=500, merged=0, 1.2s)"))
        buf.emit(_make_record("[job j1] lint_check -> SKIP (no python files)"))
        buf.emit(_make_record("[job j1] unit_stress -> FAIL (1 failed)"))
        buf.emit(_make_record("[job j1] build -> TIMEOUT (600.0s)"))
        buf.emit(_make_record("[job j1] DONE status=failed all_passed=False elapsed=100.0s/3600s"))

        snap = buf.snapshot_for_job(start_seq, "j1")
        self.assertIn("[job j1] ctest_all: 1/100 (1s)", snap)
        self.assertIn("[... 3 progress ticks omitted ...]", snap)
        self.assertIn("[job j1] functional_all: 51/500 (49 passed, 1 skipped, 1 failed, 41s)", snap)
        self.assertIn("[... 2 progress ticks omitted ...]", snap)
        self.assertIn("[job j1] tsan_verify: func 2/5 (p2p_race.py failed) (12s)", snap)
        self.assertIn("[WARNING] bitcoin_audit_worker.dynamic: [job j1] ctest_all: 99/100 (90s)", snap)
        self.assertIn("fuzz_coverage pre-filter:", snap)
        self.assertIn("fuzz_smoke: [1/1] tx -> OK", snap)
        self.assertIn("lint_check -> SKIP", snap)
        self.assertIn("unit_stress -> FAIL", snap)
        self.assertIn("build -> TIMEOUT", snap)
        self.assertIn("[job j1] DONE status=failed", snap)

    def test_utf8_byte_capping_preserves_tail_and_multibyte_boundaries(self) -> None:
        buf = WorkerLogRingBuffer(maxlen=500)
        start_seq = buf.current_seq()

        for i in range(50):
            buf.emit(_make_record(f"[job cap1] line-{i:02d} " + ("é🚀中" * 15)))
        buf.emit(_make_record("[job cap1] DONE status=completed all_passed=True elapsed=5.0s/3600s"))

        snap = buf.snapshot_for_job(start_seq, "cap1", max_bytes=400)
        encoded = snap.encode("utf-8")
        self.assertLessEqual(len(encoded), 400)
        self.assertTrue(snap.startswith("[... earlier log lines truncated ...]\n"))
        self.assertIn("[job cap1] DONE status=completed", snap)
        # Ensure strict UTF-8 round-trip (no replacement chars introduced)
        self.assertNotIn("\ufffd", snap)

        # Tiny max_bytes smaller than truncation notice must still stay <= max_bytes and valid UTF-8
        tiny = buf.snapshot_for_job(start_seq, "cap1", max_bytes=12)
        self.assertLessEqual(len(tiny.encode("utf-8")), 12)
        self.assertNotIn("\ufffd", tiny)
        self.assertEqual(buf.snapshot_for_job(start_seq, "cap1", max_bytes=0), "")

    def test_thread_safety_concurrent_emit_and_snapshot(self) -> None:
        buf = WorkerLogRingBuffer(maxlen=200, pre_job_cap=10)
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        errors: list[Exception] = []

        def writer(tid: int) -> None:
            try:
                for i in range(100):
                    buf.emit(_make_record(f"[job t{tid}] step {i}"))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def reader() -> None:
            try:
                for _ in range(50):
                    seq = buf.current_seq()
                    _ = buf.snapshot_for_job(max(0, seq - 20), "t0")
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
        threads.extend(threading.Thread(target=reader) for _ in range(2))
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])
        self.assertEqual(buf.current_seq(), 400)

    def test_pre_job_excludes_prior_job_warnings_and_benign_hf_offline_warning(self) -> None:
        buf = WorkerLogRingBuffer(maxlen=200, pre_job_cap=20)
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))

        # Benign HF offline-cache startup warning must be filtered out
        buf.emit(
            _make_record(
                "Could not reach the Hub (Cannot reach https://huggingface.co/api/models/BAAI/bge-base-en-v1.5: "
                "offline mode is enabled. To disable it, please unset the `HF_HUB_OFFLINE` environment variable.). "
                "Using cached commit hash for 'BAAI/bge-base-en-v1.5'.",
                level=logging.WARNING,
                logger_name="huggingface_hub.hf_api",
            )
        )
        # Real HF error must still be preserved
        buf.emit(
            _make_record(
                "Failed to load cached model weights",
                level=logging.ERROR,
                logger_name="huggingface_hub.hf_api",
            )
        )
        # Prior job's warning/error must NOT leak into a later job's pre_job context
        buf.emit(_make_record("[job prev1234] fuzz_smoke TIMEOUT tail", level=logging.WARNING))
        buf.emit(_make_record("[job prev1234] build failed", level=logging.ERROR))
        # Untagged daemon/warmup warning must still be preserved
        buf.emit(_make_record("[warmup] Stage 1/3: primary DONE"))
        buf.emit(_make_record("[OOM-GUARD] Host MemAvailable low", level=logging.WARNING))

        start_seq = buf.current_seq()
        buf.emit(_make_record("[job curr5678] START head=deadbeef"))
        buf.emit(_make_record("[job curr5678] DONE status=completed all_passed=True elapsed=2.0s/3600s"))

        snap = buf.snapshot_for_job(start_seq, "curr5678")
        self.assertNotIn("offline mode is enabled", snap)
        self.assertNotIn("[job prev1234]", snap)
        self.assertIn("Failed to load cached model weights", snap)
        self.assertIn("[warmup] Stage 1/3: primary DONE", snap)
        self.assertIn("[OOM-GUARD] Host MemAvailable low", snap)
        self.assertIn("[job curr5678] START head=deadbeef", snap)

    def test_pre_job_excludes_untagged_warnings_emitted_during_prior_job(self) -> None:
        buf = WorkerLogRingBuffer(maxlen=200, pre_job_cap=20)
        buf.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))

        # Normal prior job START..DONE span with untagged warnings inside must not bleed into next job
        buf.emit(_make_record("[warmup] Stage 1/4: primary DONE"))
        buf.emit(_make_record("[job 7b00a34f] START head=8325fe1fd8dd"))
        buf.emit(
            _make_record(
                "fuzz_coverage aborted: llvm-cov export JSON parse error: Extra data: line 1 column 2 (char 1)",
                level=logging.WARNING,
                logger_name="bitcoin_audit_worker.fuzz_deep",
            )
        )
        buf.emit(_make_record("[job 7b00a34f] DONE status=completed all_passed=True elapsed=945.3s/9000s"))
        # Genuine inter-job daemon warning emitted after prior job DONE is still preserved
        buf.emit(_make_record("[OOM-GUARD] Host MemAvailable low before idle", level=logging.WARNING))

        start_seq = buf.current_seq()
        buf.emit(_make_record("[job 5be7eeee] START head=90754f313162"))
        buf.emit(_make_record("[job 5be7eeee] DONE status=completed all_passed=True elapsed=610.1s/9000s"))

        snap = buf.snapshot_for_job(start_seq, "5be7eeee")
        self.assertIn("[warmup] Stage 1/4: primary DONE", snap)
        self.assertNotIn("7b00a34f", snap)
        self.assertNotIn("llvm-cov export JSON parse error", snap)
        self.assertIn("[OOM-GUARD] Host MemAvailable low before idle", snap)
        self.assertIn("[job 5be7eeee] START head=90754f313162", snap)

        # Ring-buffer wraparound: prior job's START rolled off leaving untagged warning + prior DONE
        buf_wrap = WorkerLogRingBuffer(maxlen=20, pre_job_cap=20)
        buf_wrap.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        buf_wrap.emit(_make_record("untagged warning from rolled-off job", level=logging.WARNING))
        buf_wrap.emit(_make_record("[job old11111] DONE status=completed all_passed=True elapsed=10.0s/9000s"))
        buf_wrap.emit(_make_record("inter-job warning after old11111", level=logging.WARNING))
        s_wrap = buf_wrap.current_seq()
        buf_wrap.emit(_make_record("[job new22222] START head=abcdef123456"))

        snap_wrap = buf_wrap.snapshot_for_job(s_wrap, "new22222")
        self.assertNotIn("untagged warning from rolled-off job", snap_wrap)
        self.assertIn("inter-job warning after old11111", snap_wrap)
        self.assertIn("[job new22222] START head=abcdef123456", snap_wrap)


if __name__ == "__main__":
    unittest.main()
