"""Cross-platform advisory file lock (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX)."""

from __future__ import annotations

import errno
import math
import os
import sys
import time
from pathlib import Path
from types import TracebackType

from bitcoin_review_bot.fs_utils import is_symlink_or_reparse, match_parent_owner_if_root


class LockBusyError(RuntimeError):
    """Raised when a non-blocking or timed lock cannot be acquired."""


def _is_windows() -> bool:
    return os.name == "nt"


class FileLock:
    """Cross-platform advisory file lock that never unlinks its backing file."""

    def __init__(
        self,
        lock_path: Path,
        *,
        blocking: bool = False,
        timeout_s: float | None = None,
        poll_interval_s: float = 0.05,
    ) -> None:
        if isinstance(poll_interval_s, bool) or not isinstance(poll_interval_s, (int, float)) or not math.isfinite(poll_interval_s) or poll_interval_s <= 0:
            raise ValueError(f"poll_interval_s must be > 0 (got {poll_interval_s!r}).")
        if timeout_s is not None and (
            isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s < 0
        ):
            raise ValueError(f"timeout_s must be None or >= 0 (got {timeout_s!r}).")

        self.lock_path = Path(lock_path)
        self.blocking = blocking
        self.timeout_s = float(timeout_s) if timeout_s is not None else None
        self.poll_interval_s = float(poll_interval_s)
        self._fd: int | None = None

    def acquire(self) -> FileLock:
        """Acquire the file lock, raising LockBusyError if unavailable."""
        if self._fd is not None:
            return self

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        if is_symlink_or_reparse(self.lock_path):
            raise OSError(errno.ELOOP, f"Refusing symlink lock file: {self.lock_path}")
        open_flags = os.O_CREAT | os.O_RDWR
        if not _is_windows():
            open_flags |= getattr(os, "O_NOFOLLOW", 0)
            open_flags |= getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(self.lock_path), open_flags, 0o600)
        if not _is_windows():
            match_parent_owner_if_root(fd, self.lock_path.parent)
        deadline = (
            time.monotonic() + self.timeout_s
            if self.blocking and self.timeout_s is not None
            else None
        )
        try:
            if _is_windows() and sys.platform == "win32":
                import msvcrt

                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EDEADLK, errno.EAGAIN) and getattr(exc, "winerror", None) != 33:
                            raise
                        if not self.blocking:
                            raise LockBusyError(f"Lock busy: {self.lock_path}") from exc
                        if deadline is not None and time.monotonic() >= deadline:
                            raise LockBusyError(f"Lock timed out after {self.timeout_s}s: {self.lock_path}") from exc
                        time.sleep(self.poll_interval_s)
            else:
                import fcntl

                if not self.blocking:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                            raise LockBusyError(f"Lock busy: {self.lock_path}") from exc
                        raise
                elif self.timeout_s is None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                else:
                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                                raise
                            if time.monotonic() >= deadline:  # type: ignore[operator]
                                raise LockBusyError(
                                    f"Lock timed out after {self.timeout_s}s: {self.lock_path}"
                                ) from exc
                            time.sleep(self.poll_interval_s)

            try:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            except OSError:
                pass

            self._fd = fd
            return self
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def release(self) -> None:
        """Release the lock and close the underlying file descriptor (idempotent)."""
        fd = self._fd
        self._fd = None
        if fd is None:
            return
        try:
            if _is_windows() and sys.platform == "win32":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> FileLock:
        return self.acquire()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.release()


__all__ = ["FileLock", "LockBusyError"]
