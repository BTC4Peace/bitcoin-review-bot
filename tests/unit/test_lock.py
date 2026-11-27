"""Unit tests for bitcoin_review_bot.lock."""

from __future__ import annotations

import errno
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bitcoin_review_bot.lock import FileLock, LockBusyError

_SRC_DIR = Path(__file__).resolve().parents[2] / "src"


class FileLockTests(unittest.TestCase):
    def test_acquire_and_release_single_process(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "sub" / "review.lock"
            with FileLock(lock_path, blocking=False) as lock:
                self.assertTrue(lock_path.is_file())
                with self.assertRaises(LockBusyError):
                    FileLock(lock_path, blocking=False).acquire()
                self.assertIsNotNone(lock._fd)

            # Lock file stays on disk and can be re-acquired cleanly.
            self.assertTrue(lock_path.is_file())
            with FileLock(lock_path, blocking=False):
                pass

    def test_release_after_exception_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "review.lock"
            lock = FileLock(lock_path, blocking=False)
            with self.assertRaises(RuntimeError):
                with lock:
                    raise RuntimeError("boom")
            lock.release()  # idempotent second release
            with FileLock(lock_path, blocking=False):
                pass

    def test_cross_process_nonblocking_exclusion_and_release(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "cross.lock"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(_SRC_DIR)
            child_code = (
                "import sys, time; from pathlib import Path; "
                "from bitcoin_review_bot.lock import FileLock; "
                "lock = FileLock(Path(sys.argv[1]), blocking=False).acquire(); "
                "print('LOCKED', flush=True); "
                "time.sleep(float(sys.argv[2])); "
                "sys.exit(int(sys.argv[3]))"
            )
            with subprocess.Popen(
                [sys.executable, "-c", child_code, str(lock_path), "0.6", "2"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
            ) as proc:
                try:
                    assert proc.stdout is not None
                    line = proc.stdout.readline().strip()
                    self.assertEqual(line, "LOCKED")
                    with self.assertRaises(LockBusyError):
                        FileLock(lock_path, blocking=False).acquire()
                    rc = proc.wait(timeout=5)
                    self.assertEqual(rc, 2)
                    # Even though child exited nonzero without explicit release(), OS released lock.
                    with FileLock(lock_path, blocking=False):
                        pass
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_windows_seek_before_lock_and_unlock(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows msvcrt test")
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "win.lock"
            with (
                mock.patch("os.lseek", wraps=os.lseek) as spy_lseek,
                mock.patch("msvcrt.locking", wraps=__import__("msvcrt").locking) as spy_locking,
            ):
                with FileLock(lock_path, blocking=False):
                    pass
            # Seek to 0 occurs before both lock and unlock.
            zero_seeks = [c for c in spy_lseek.call_args_list if c.args[1:] == (0, os.SEEK_SET)]
            self.assertGreaterEqual(len(zero_seeks), 2)
            self.assertEqual(spy_locking.call_count, 2)

    def test_posix_flock_branch_via_mock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "posix.lock"
            fake_fcntl = SimpleNamespace(
                LOCK_EX=2,
                LOCK_NB=4,
                LOCK_UN=8,
                flock=mock.Mock(),
            )
            with (
                mock.patch("bitcoin_review_bot.lock._is_windows", return_value=False),
                mock.patch.dict(sys.modules, {"fcntl": fake_fcntl}),
            ):
                with FileLock(lock_path, blocking=False):
                    pass
                self.assertEqual(fake_fcntl.flock.call_count, 2)
                self.assertEqual(fake_fcntl.flock.call_args_list[0].args[1], 2 | 4)
                self.assertEqual(fake_fcntl.flock.call_args_list[1].args[1], 8)

                fake_fcntl.flock.reset_mock()
                fake_fcntl.flock.side_effect = BlockingIOError(errno.EAGAIN, "busy")
                with self.assertRaises(LockBusyError):
                    FileLock(lock_path, blocking=False).acquire()


if __name__ == "__main__":
    unittest.main()
