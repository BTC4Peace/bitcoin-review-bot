"""Pure-stdlib parallel E2E unittest runner for CI and local verification.

Discovers ``test_*.py`` files in ``--e2e-dir``, runs each file concurrently in an
isolated child process via ``ProcessPoolExecutor``, enforces zero failures, zero
errors, and zero skips, and prints full tracebacks on any non-zero outcome.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import contextlib
import io
import os
from pathlib import Path
import sys
import time
import unittest


def _run_e2e_file(file_path_str: str, e2e_dir_str: str) -> dict[str, object]:
    os.environ["BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER"] = "1"
    e2e_dir = str(Path(e2e_dir_str).resolve())
    if e2e_dir not in sys.path:
        sys.path.insert(0, e2e_dir)

    file_path = Path(file_path_str)
    buf = io.StringIO()
    started = time.monotonic()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        loader = unittest.TestLoader()
        suite = loader.discover(start_dir=e2e_dir, pattern=file_path.name)
        runner = unittest.TextTestRunner(stream=buf, verbosity=2)
        result = runner.run(suite)
    duration_s = round(time.monotonic() - started, 3)

    failures = [(str(test), tb) for test, tb in result.failures]
    errors = [(str(test), tb) for test, tb in result.errors]
    skipped = [(str(test), reason) for test, reason in result.skipped]

    return {
        "file": file_path.name,
        "tests_run": result.testsRun,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "duration_s": duration_s,
        "output": buf.getvalue(),
        "ok": result.wasSuccessful() and len(skipped) == 0 and result.testsRun > 0,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parallel E2E unittest runner.")
    parser.add_argument("--workers", type=int, default=4, help="Max concurrent worker processes (default: 4).")
    parser.add_argument("--e2e-dir", default="tests/e2e", help="Directory containing E2E test files.")
    parser.add_argument("--pattern", default="test_*.py", help="Filename glob pattern (default: test_*.py).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.workers <= 0:
        parser.error("--workers must be positive")

    repo_root = Path(__file__).resolve().parents[1]
    e2e_dir = Path(args.e2e_dir)
    if not e2e_dir.is_absolute():
        e2e_dir = repo_root / e2e_dir
    e2e_dir = e2e_dir.resolve()

    if not e2e_dir.is_dir():
        print(f"ERROR: E2E directory not found: {e2e_dir}", file=sys.stderr)
        return 1

    test_files = sorted(p for p in e2e_dir.glob(args.pattern) if p.is_file())
    if not test_files:
        print(f"ERROR: No test files matching {args.pattern!r} in {e2e_dir}", file=sys.stderr)
        return 1

    wall_start = time.monotonic()
    file_results: list[dict[str, object]] = []
    worker_crash_errors: list[tuple[str, str]] = []

    print(f"Running {len(test_files)} E2E test files with {args.workers} worker(s)...", flush=True)
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        future_to_file = {
            pool.submit(_run_e2e_file, str(tf), str(e2e_dir)): tf.name for tf in test_files
        }
        for fut in as_completed(future_to_file):
            fname = future_to_file[fut]
            try:
                res = fut.result()
            except Exception as exc:
                worker_crash_errors.append((fname, repr(exc)))
                print(f"[CRASH] {fname}: {exc!r}", flush=True)
                continue
            file_results.append(res)
            n_run = int(res["tests_run"])  # type: ignore[arg-type]
            n_fail = len(res["failures"])  # type: ignore[arg-type]
            n_err = len(res["errors"])  # type: ignore[arg-type]
            n_skip = len(res["skipped"])  # type: ignore[arg-type]
            dur = float(res["duration_s"])  # type: ignore[arg-type]
            tag = "PASS" if res["ok"] else "FAIL"
            print(
                f"[{tag}] {fname}: {n_run} tests "
                f"(failures={n_fail}, errors={n_err}, skipped={n_skip}) in {dur:.2f}s",
                flush=True,
            )

    wall_duration = time.monotonic() - wall_start
    file_results.sort(key=lambda r: str(r["file"]))

    total_run = sum(int(r["tests_run"]) for r in file_results)  # type: ignore[arg-type]
    total_failures = sum(len(r["failures"]) for r in file_results)  # type: ignore[arg-type]
    total_errors = sum(len(r["errors"]) for r in file_results)  # type: ignore[arg-type]
    total_skipped = sum(len(r["skipped"]) for r in file_results)  # type: ignore[arg-type]
    total_passed = total_run - total_failures - total_errors - total_skipped

    for res in file_results:
        failures = res["failures"]  # type: ignore[assignment]
        errors = res["errors"]  # type: ignore[assignment]
        skipped = res["skipped"]  # type: ignore[assignment]
        if failures or errors:
            print("\n" + "=" * 72, file=sys.stderr)
            print(f"FAILURES/ERRORS in {res['file']}:", file=sys.stderr)
            for test_name, tb in failures:
                print(f"\n--- FAIL: {test_name} ---\n{tb}", file=sys.stderr)
            for test_name, tb in errors:
                print(f"\n--- ERROR: {test_name} ---\n{tb}", file=sys.stderr)
        if skipped:
            print(f"\nSKIPPED in {res['file']}:", file=sys.stderr)
            for test_name, reason in skipped:
                print(f"  - {test_name}: {reason}", file=sys.stderr)

    print(
        f"\nSummary: {total_run} run, {total_passed} passed, {total_failures} failed, "
        f"{total_errors} errors, {total_skipped} skipped "
        f"in {wall_duration:.2f}s wall-clock ({len(test_files)} files)."
    )

    all_ok = (
        total_run > 0
        and total_failures == 0
        and total_errors == 0
        and total_skipped == 0
        and not worker_crash_errors
        and all(bool(r["ok"]) for r in file_results)
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
