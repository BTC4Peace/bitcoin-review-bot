"""Regression tests for companion worker security, reliability, and structural hardening."""

from __future__ import annotations

import base64
import http.client
import io
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker import (
    dynamic_runner,
    fuzz_deep_runner,
    git_sync,
    mutation_runner,
    proc_utils,
    rag_engine,
    repro_runner,
    server as worker_server,
    static_analyzer,
    telemetry,
    tsan_matrix_runner,
    webhook,
)
from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
except ImportError:
    from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from tests.test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl


def _http_raw_request(port: int, raw_bytes: bytes) -> tuple[int, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(raw_bytes)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks: list[bytes] = []
        while True:
            data = sock.recv(65_536)
            if not data:
                break
            chunks.append(data)
    resp = b"".join(chunks)
    header_part, _, body_part = resp.partition(b"\r\n\r\n")
    status_line = header_part.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    parts = status_line.split(" ", 2)
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status_code, body_part


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    auto_ct: bool = True,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        req_headers = dict(headers or {})
        if auto_ct and body is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


class TestProcUtilsHardening(unittest.TestCase):
    def test_scrub_subprocess_env_strips_secrets_and_loader_vars_preserves_safe(self) -> None:
        raw_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/worker",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TERM": "xterm",
            "TZ": "UTC",
            "TMPDIR": "/tmp",
            "CCACHE_DIR": "/data/ccache",
            "ASAN_OPTIONS": "detect_leaks=0",
            "UBSAN_OPTIONS": "print_stacktrace=1",
            "LSAN_OPTIONS": "suppressions=/s",
            "TSAN_OPTIONS": "halt_on_error=1",
            "QT_QPA_PLATFORM": "offscreen",
            "PYTHONUNBUFFERED": "1",
            # Must all be stripped:
            "WORKER_API_KEY": "super-secret-1",
            "WORKER_WEBHOOK_URL": "https://discord.com/api/webhooks/1/abc",
            "WORKER_SOMETHING": "val",
            "MY_API_KEY": "k1",
            "APP_SECRET": "s1",
            "GITHUB_TOKEN": "ghp_123",
            "DB_PASSWORD": "pw1",
            "ROOT_PASSWD": "pw2",
            "ALERT_WEBHOOK": "https://example.com",
            "SSH_PRIVATE_KEY": "pem",
            "AWS_CREDENTIAL_FILE": "/creds",
            "HTTP_AUTH": "Basic xyz",
            "PROXY_BEARER": "tok",
            "LD_PRELOAD": "/tmp/evil.so",
            "PYTHONSTARTUP": "/tmp/evil.py",
            "BASH_ENV": "/tmp/evil.sh",
        }
        cleaned = proc_utils.scrub_subprocess_env(raw_env)
        for keep in (
            "PATH",
            "HOME",
            "LANG",
            "LC_ALL",
            "TERM",
            "TZ",
            "TMPDIR",
            "CCACHE_DIR",
            "ASAN_OPTIONS",
            "UBSAN_OPTIONS",
            "LSAN_OPTIONS",
            "TSAN_OPTIONS",
            "QT_QPA_PLATFORM",
            "PYTHONUNBUFFERED",
        ):
            self.assertIn(keep, cleaned)
        for strip in (
            "WORKER_API_KEY",
            "WORKER_WEBHOOK_URL",
            "WORKER_SOMETHING",
            "MY_API_KEY",
            "APP_SECRET",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "ROOT_PASSWD",
            "ALERT_WEBHOOK",
            "SSH_PRIVATE_KEY",
            "AWS_CREDENTIAL_FILE",
            "HTTP_AUTH",
            "PROXY_BEARER",
            "LD_PRELOAD",
            "PYTHONSTARTUP",
            "BASH_ENV",
        ):
            self.assertNotIn(strip, cleaned)

    def test_run_subprocess_scrubs_default_and_passed_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            py_code = (
                "import json, os; "
                "keys = ['WORKER_API_KEY', 'MY_SECRET_TOKEN', 'LD_PRELOAD', 'SAFE_FLAG']; "
                "print(json.dumps({k: os.environ.get(k) for k in keys}))"
            )
            with mock.patch.dict(
                os.environ,
                {
                    "WORKER_API_KEY": "leaked-worker-key",
                    "MY_SECRET_TOKEN": "leaked-token",
                    "LD_PRELOAD": "/tmp/evil.so",
                    "SAFE_FLAG": "visible",
                },
                clear=False,
            ):
                rc1, out1, to1, _ = proc_utils._run_subprocess(
                    [sys.executable, "-c", py_code],
                    cwd=Path(tmp),
                    env=None,
                    timeout_s=15.0,
                    low_priority=False,
                )
            self.assertEqual(rc1, 0)
            self.assertFalse(to1)
            parsed1 = json.loads(out1.strip())
            self.assertIsNone(parsed1["WORKER_API_KEY"])
            self.assertIsNone(parsed1["MY_SECRET_TOKEN"])
            self.assertIsNone(parsed1["LD_PRELOAD"])
            self.assertEqual(parsed1["SAFE_FLAG"], "visible")

            explicit_env = dict(os.environ)
            explicit_env["WORKER_API_KEY"] = "explicit-secret"
            explicit_env["MY_SECRET_TOKEN"] = "explicit-tok"
            explicit_env["SAFE_FLAG"] = "explicit-ok"
            rc2, out2, to2, _ = proc_utils._run_subprocess(
                [sys.executable, "-c", py_code],
                cwd=Path(tmp),
                env=explicit_env,
                timeout_s=15.0,
                low_priority=False,
            )
            self.assertEqual(rc2, 0)
            self.assertFalse(to2)
            parsed2 = json.loads(out2.strip())
            self.assertIsNone(parsed2["WORKER_API_KEY"])
            self.assertIsNone(parsed2["MY_SECRET_TOKEN"])
            self.assertEqual(parsed2["SAFE_FLAG"], "explicit-ok")

    def test_run_subprocess_missing_binary_raises_file_not_found_before_wrappers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(
                    proc_utils,
                    "_wrap_low_priority",
                    side_effect=lambda cmd, enabled: ["nice", "-n", "19", *cmd],
                ),
                mock.patch.object(
                    proc_utils,
                    "_wrap_oom_score_adj",
                    side_effect=lambda cmd, adj: ["sh", "-c", 'exec "$@"', "_"],
                ),
                mock.patch("subprocess.Popen") as mock_popen,
            ):
                with self.assertRaises(FileNotFoundError):
                    proc_utils._run_subprocess(
                        ["definitely_missing_binary_xyz_999"],
                        cwd=Path(tmp),
                        timeout_s=5.0,
                        low_priority=True,
                        oom_score_adj=900,
                    )
                mock_popen.assert_not_called()

    def test_run_subprocess_caps_stdout_tail_while_streaming_all_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            streamed: list[str] = []
            # Print 2000 lines (~120 KiB total)
            py_code = "for i in range(2000): print(f'LINE_{i:04d}_' + 'x'*50)"
            rc, out, timed_out, _ = proc_utils._run_subprocess(
                [sys.executable, "-c", py_code],
                cwd=Path(tmp),
                timeout_s=20.0,
                low_priority=False,
                on_line=streamed.append,
                max_capture_bytes=4096,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(timed_out)
            self.assertEqual(len(streamed), 2000)
            self.assertLessEqual(len(out.encode("utf-8")), 4096 + 256)
            self.assertIn("LINE_1999_", out)
            self.assertNotIn("LINE_0000_", out)

    def test_check_ram_guard_tracks_global_active_child_pids(self) -> None:
        observed_pids: list[int] = []

        def fake_rss_reader(pid: int) -> float:
            observed_pids.append(pid)
            return 20_000.0 if pid in (77777, 88888) else 100.0

        proc_utils.register_active_child_pid(77777)
        try:
            tripped, reason = proc_utils.check_ram_guard(
                88888,
                max_ram_gb=28.0,
                min_host_free_ram_gb=0.0,
                read_rss_fn=fake_rss_reader,
                read_host_memory_fn=lambda: (64_000.0, 48_000.0),
            )
        finally:
            proc_utils.unregister_active_child_pid(77777)

        self.assertTrue(tripped)
        self.assertIn("child_rss", reason)
        self.assertIn(77777, observed_pids)
        self.assertIn(88888, observed_pids)

    def test_kill_process_group_kills_bfs_descendants(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4242
        killed: list[tuple[int, int]] = []
        with (
            mock.patch.object(proc_utils, "_collect_descendant_pids", return_value=[4242, 4243, 4244]),
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(os, "killpg", create=True),
            mock.patch.object(os, "kill", side_effect=lambda p, s: killed.append((p, s))),
            mock.patch.object(time, "sleep"),
        ):
            proc_utils._kill_process_group(fake_proc)
        killed_pids = {p for p, _ in killed}
        self.assertTrue({4242, 4243, 4244}.issubset(killed_pids))

    def test_run_subprocess_reaps_orphans_only_when_present_on_posix(self) -> None:
        class _FakeProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode = 0
                self.stdout = io.StringIO("ok\n")

            def wait(self, timeout: float | None = None) -> int:
                _ = timeout
                return 0

            def poll(self) -> int:
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Normal exit with no live orphans (only proc.pid returned): no killpg, no os.kill, no kill_fn, no warning
            fake_clean = _FakeProc(50010)
            mock_kill_fn = mock.MagicMock()
            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(proc_utils, "_resolve_executable", return_value="echo"),
                mock.patch("subprocess.Popen", return_value=fake_clean),
                mock.patch.object(proc_utils, "_collect_descendant_pids", return_value={50010}),
                mock.patch.object(os, "killpg", create=True) as m_killpg,
                mock.patch.object(os, "kill") as m_kill,
                self.assertNoLogs("bitcoin_audit_worker.proc_utils", level="WARNING"),
            ):
                rc, out, to, _ = proc_utils._run_subprocess(
                    ["echo", "ok"],
                    cwd=Path(tmp),
                    low_priority=False,
                    oom_score_adj=None,
                    max_ram_gb=0.0,
                    min_host_free_ram_gb=0.0,
                    kill_fn=mock_kill_fn,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(out, "ok\n")
            self.assertFalse(to)
            m_killpg.assert_not_called()
            m_kill.assert_not_called()
            mock_kill_fn.assert_not_called()

            # 2. Normal exit with live orphans remaining: SIGKILLs process group + orphan PIDs, logs warning, never calls kill_fn or kills proc.pid
            fake_orphan = _FakeProc(50020)
            mock_kill_fn2 = mock.MagicMock()
            sigkill = getattr(proc_utils.signal, "SIGKILL", proc_utils.signal.SIGTERM)
            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(proc_utils, "_resolve_executable", return_value="echo"),
                mock.patch("subprocess.Popen", return_value=fake_orphan),
                mock.patch.object(proc_utils, "_collect_descendant_pids", return_value={50020, 50021, 50022}),
                mock.patch.object(os, "killpg", create=True) as m_killpg2,
                mock.patch.object(os, "kill") as m_kill2,
                self.assertLogs("bitcoin_audit_worker.proc_utils", level="WARNING") as cm_log,
            ):
                rc2, _, to2, _ = proc_utils._run_subprocess(
                    ["echo", "ok"],
                    cwd=Path(tmp),
                    low_priority=False,
                    oom_score_adj=None,
                    max_ram_gb=0.0,
                    min_host_free_ram_gb=0.0,
                    kill_fn=mock_kill_fn2,
                )
            self.assertEqual(rc2, 0)
            self.assertFalse(to2)
            m_killpg2.assert_called_once_with(50020, sigkill)
            killed_calls = [c.args for c in m_kill2.call_args_list]
            self.assertEqual(killed_calls, [(50021, sigkill), (50022, sigkill)])
            mock_kill_fn2.assert_not_called()
            self.assertTrue(any("orphaned" in msg.lower() for msg in cm_log.output))

            # 3. Normal exit where orphan holds proc.stdout open: reaps promptly instead of stalling 5s, drains cleanly, logs once
            pipe_released = threading.Event()

            class _BlockingPipe:
                def __init__(self) -> None:
                    self._emitted = False

                def read(self, _n: int = -1) -> str:
                    if not self._emitted:
                        self._emitted = True
                        return "before-orphan\n"
                    pipe_released.wait(timeout=5.0)
                    return ""

                def close(self) -> None:
                    pass

            class _PipeHoldProc(_FakeProc):
                def __init__(self, pid: int) -> None:
                    super().__init__(pid)
                    self.stdout = _BlockingPipe()  # type: ignore[assignment]

            fake_pipe_hold = _PipeHoldProc(50030)

            def _release_on_killpg(pgid: int, sig: int) -> None:
                _ = (pgid, sig)
                pipe_released.set()

            t0 = time.monotonic()
            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(proc_utils, "_resolve_executable", return_value="echo"),
                mock.patch("subprocess.Popen", return_value=fake_pipe_hold),
                mock.patch.object(proc_utils, "_collect_descendant_pids", return_value={50030, 50031}),
                mock.patch.object(os, "killpg", side_effect=_release_on_killpg, create=True) as m_killpg3,
                mock.patch.object(os, "kill") as m_kill3,
                self.assertLogs("bitcoin_audit_worker.proc_utils", level="WARNING") as cm_log3,
            ):
                rc3, out3, to3, _ = proc_utils._run_subprocess(
                    ["echo", "ok"],
                    cwd=Path(tmp),
                    low_priority=False,
                    oom_score_adj=None,
                    max_ram_gb=0.0,
                    min_host_free_ram_gb=0.0,
                )
            wall_s = time.monotonic() - t0
            self.assertEqual(rc3, 0)
            self.assertEqual(out3, "before-orphan\n")
            self.assertFalse(to3)
            self.assertLess(wall_s, 3.0)
            m_killpg3.assert_called_once_with(50030, sigkill)
            m_kill3.assert_called_once_with(50031, sigkill)
            self.assertEqual(len(cm_log3.output), 1)

            # 4. _collect_descendant_pids skips zombie ('Z') and dead ('X'/'x') processes in /proc
            fake_proc_root = Path(tmp) / "fake_proc"
            (fake_proc_root / "60001").mkdir(parents=True)
            (fake_proc_root / "60001" / "stat").write_text("60001 (child) S 1 60000 60000 0\n", encoding="ascii")
            (fake_proc_root / "60002").mkdir(parents=True)
            (fake_proc_root / "60002" / "stat").write_text("60002 (zombie) Z 1 60000 60000 0\n", encoding="ascii")
            (fake_proc_root / "60003").mkdir(parents=True)
            (fake_proc_root / "60003" / "stat").write_text("60003 (dead) X 1 60000 60000 0\n", encoding="ascii")
            (fake_proc_root / "60005").mkdir(parents=True)
            (fake_proc_root / "60005" / "stat").write_text("60005 (dead2) x 1 60000 60000 0\n", encoding="ascii")
            (fake_proc_root / "60004").mkdir(parents=True)
            (fake_proc_root / "60004" / "stat").write_text("60004 (other) S 1 99999 99999 0\n", encoding="ascii")
            orig_path_cls = proc_utils.Path

            def _fake_path(arg: object, *rest: object) -> Path:
                if str(arg) == "/proc" and not rest:
                    return fake_proc_root
                return orig_path_cls(arg, *rest)  # type: ignore[arg-type]

            with mock.patch.object(proc_utils, "Path", side_effect=_fake_path):
                found = proc_utils._collect_descendant_pids((60000,))
            self.assertEqual(found, {60000, 60001})

    def test_wrap_max_file_size_and_short_job_tmp_dir(self) -> None:
        # 1. POSIX wrapping emits 512-byte blocks via sh -c ulimit -f; 0/negative/Windows are no-ops
        with (
            mock.patch.object(os, "name", "posix"),
            mock.patch("shutil.which", return_value="/bin/sh"),
        ):
            wrapped_512 = proc_utils._wrap_max_file_size(["ctest", "-j2"], 512)
            self.assertEqual(wrapped_512[:2], ["/bin/sh", "-c"])
            self.assertIn("ulimit -f 1048576", wrapped_512[2])
            self.assertIn('exec "$@"', wrapped_512[2])
            self.assertEqual(wrapped_512[4:], ["ctest", "-j2"])

            wrapped_256 = proc_utils._wrap_max_file_size(["test_bitcoin"], 256)
            self.assertIn("ulimit -f 524288", wrapped_256[2])

            self.assertEqual(proc_utils._wrap_max_file_size(["ctest"], 0), ["ctest"])
            self.assertEqual(proc_utils._wrap_max_file_size(["ctest"], -5), ["ctest"])

        with mock.patch.object(os, "name", "nt"):
            self.assertEqual(proc_utils._wrap_max_file_size(["ctest"], 512), ["ctest"])

        # 2. _run_subprocess invokes wrap_max_file_size_fn ONLY when max_file_size_mb > 0 and AFTER binary check
        seen_fsize_calls: list[tuple[list[str], int]] = []

        def fake_fsize_wrap(cmd: list[str], mb: int) -> list[str]:
            seen_fsize_calls.append((list(cmd), mb))
            return list(cmd)

        with tempfile.TemporaryDirectory() as tmp:
            rc, out, to, _ = proc_utils._run_subprocess(
                [sys.executable, "-c", "print('capped')"],
                cwd=Path(tmp),
                low_priority=False,
                oom_score_adj=None,
                max_ram_gb=0.0,
                min_host_free_ram_gb=0.0,
                max_file_size_mb=512,
                wrap_max_file_size_fn=fake_fsize_wrap,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(to)
            self.assertEqual(out.strip(), "capped")
            self.assertEqual(len(seen_fsize_calls), 1)
            self.assertEqual(seen_fsize_calls[0][1], 512)

            # Uncapped (None) does not invoke wrapper
            seen_fsize_calls.clear()
            rc_u, _, _, _ = proc_utils._run_subprocess(
                [sys.executable, "-c", "print('uncapped')"],
                cwd=Path(tmp),
                low_priority=False,
                oom_score_adj=None,
                max_ram_gb=0.0,
                min_host_free_ram_gb=0.0,
                max_file_size_mb=None,
                wrap_max_file_size_fn=fake_fsize_wrap,
            )
            self.assertEqual(rc_u, 0)
            self.assertEqual(seen_fsize_calls, [])

            # Missing binary raises FileNotFoundError BEFORE wrapper runs
            with self.assertRaises(FileNotFoundError):
                proc_utils._run_subprocess(
                    ["missing_binary_for_fsize_test_xyz"],
                    cwd=Path(tmp),
                    low_priority=False,
                    oom_score_adj=None,
                    max_file_size_mb=512,
                    wrap_max_file_size_fn=fake_fsize_wrap,
                )
            self.assertEqual(seen_fsize_calls, [])

        # 3. short_job_tmp_dir truncates long/dirty job IDs well under Linux SUN_LEN (107 bytes)
        long_path = proc_utils.short_job_tmp_dir(
            Path("/data/tmp"),
            "abcdef0123456789_very_long_job_id/../bad",
            "mut",
        )
        self.assertEqual(long_path.parent, Path("/data/tmp"))
        self.assertEqual(long_path.name, "abcdef012345_mut")
        self.assertLess(len(str(long_path)), 32)
        empty_path = proc_utils.short_job_tmp_dir(Path("/data/tmp"), "", "ct")
        self.assertTrue(empty_path.name.endswith("_ct"))
        self.assertLess(len(empty_path.name), 16)


class TestGitSyncHardening(unittest.TestCase):
    def test_validate_repo_url_hardening(self) -> None:
        # Valid HTTPS
        self.assertEqual(
            git_sync.validate_repo_url("https://github.com/bitcoin/bitcoin.git"),
            "https://github.com/bitcoin/bitcoin.git",
        )
        # Userinfo rejected
        for bad in (
            "https://user:pass@github.com/bitcoin/bitcoin.git",
            "https://token@github.com/bitcoin/bitcoin.git",
            "https://github.com:99999/bitcoin/bitcoin.git",
            "https://127.0.0.1/bitcoin/bitcoin.git",
            "https://10.0.0.1/bitcoin/bitcoin.git",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/bitcoin/bitcoin.git",
            "https://[::ffff:127.0.0.1]/bitcoin/bitcoin.git",
            "https://localhost/bitcoin/bitcoin.git",
            "https://service.local/repo.git",
            "https://meta.internal/repo.git",
            "https://intranet/repo.git",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    git_sync.validate_repo_url(bad, allow_local_repos=False)

        # file:// remote host rejected even when allow_local_repos=True
        with self.assertRaises(ValueError):
            git_sync.validate_repo_url("file://evil.example/share/repo", allow_local_repos=True)
        # file:// with empty or localhost netloc allowed when allow_local_repos=True
        self.assertTrue(
            git_sync.validate_repo_url("file:///tmp/repo", allow_local_repos=True).startswith("file://")
        )
        self.assertTrue(
            git_sync.validate_repo_url("file://localhost/tmp/repo", allow_local_repos=True).startswith("file://")
        )
        # allowed_repo_hosts enforcement
        self.assertEqual(
            git_sync.validate_repo_url(
                "https://github.com/bitcoin/bitcoin.git",
                allowed_repo_hosts=("github.com",),
            ),
            "https://github.com/bitcoin/bitcoin.git",
        )
        with self.assertRaises(ValueError):
            git_sync.validate_repo_url(
                "https://gitlab.com/bitcoin/bitcoin.git",
                allowed_repo_hosts=("github.com",),
            )

    def test_reject_unsafe_patch_text(self) -> None:
        safe_patch = (
            "diff --git a/src/validation.cpp b/src/validation.cpp\n"
            "--- a/src/validation.cpp\n"
            "+++ b/src/validation.cpp\n"
            "@@ -1 +1 @@\n"
            "-int x = 1;\n"
            "+int x = 2;\n"
        )
        git_sync.reject_unsafe_patch_text(safe_patch)

        unsafe_patches = [
            "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            "diff --git a/sub b/sub\nnew file mode 160000\n--- /dev/null\n+++ b/sub\n@@ -0,0 +1 @@\n+Subproject commit deadbeef\n",
            "diff --git a/.git/config b/.git/config\n--- a/.git/config\n+++ b/.git/config\n",
            "diff --git a/.gitattributes b/.gitattributes\n--- a/.gitattributes\n+++ b/.gitattributes\n",
            "diff --git a/.gitmodules b/.gitmodules\n--- a/.gitmodules\n+++ b/.gitmodules\n",
            'diff --git "a/\\056git/hooks/pre-commit" "b/\\056git/hooks/pre-commit"\n',
            "diff --git a/../escape.cpp b/../escape.cpp\n",
            "diff --git a/src/foo.cpp b/src/foo.cpp\nrename to .git/hooks/post-checkout\n",
            "diff --git a/src/foo.cpp b/src/foo.cpp\x00\n",
        ]
        for bad in unsafe_patches:
            with self.subTest(bad=bad[:60]):
                with self.assertRaises(ValueError):
                    git_sync.reject_unsafe_patch_text(bad)

    def test_isolated_git_env_and_run_git_flags(self) -> None:
        env_https = git_sync.isolated_git_env(
            {
                "PATH": "/usr/bin",
                "WORKER_API_KEY": "secret",
                "GIT_SSH": "/tmp/evil",
                "GIT_ASKPASS": "/tmp/ask",
                "GIT_CONFIG_KEY_0": "core.sshCommand",
            },
            allow_local_repos=False,
        )
        self.assertNotIn("WORKER_API_KEY", env_https)
        self.assertNotIn("GIT_SSH", env_https)
        self.assertNotIn("GIT_ASKPASS", env_https)
        self.assertNotIn("GIT_CONFIG_KEY_0", env_https)
        self.assertEqual(env_https["GIT_ALLOW_PROTOCOL"], "https")

        env_local = git_sync.isolated_git_env({"PATH": "/usr/bin"}, allow_local_repos=True)
        self.assertEqual(env_local["GIT_ALLOW_PROTOCOL"], "https:file")

        captured_cmds: list[list[str]] = []

        def fake_subproc_run(cmd, **kwargs):
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("subprocess.run", side_effect=fake_subproc_run):
                git_sync.run_git(["status"], cwd=Path(tmp), allow_local_repos=False)
                git_sync.run_git(["status"], cwd=Path(tmp), allow_local_repos=True)

        cmd_no_local, cmd_local = captured_cmds
        for expected_flag in (
            "core.symlinks=false",
            "http.followRedirects=false",
            "protocol.allow=never",
            "protocol.https.allow=always",
            "submodule.recurse=false",
        ):
            self.assertIn(expected_flag, cmd_no_local)
            self.assertIn(expected_flag, cmd_local)
        self.assertNotIn("protocol.file.allow=always", cmd_no_local)
        self.assertIn("protocol.file.allow=always", cmd_local)

    def test_corruption_markers_tightened_and_active_worktrees_block_wipe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clone_dir = root / "clone"
            clone_dir.mkdir()
            git_sync.run_git(["init"], cwd=clone_dir, check=True)
            gm = git_sync.GitCloneManager(clone_dir, allow_local_repos=True)
            self.assertFalse(gm._should_reclone_on_error(git_sync.GitSyncError("broken pipe", stderr="broken pipe")))
            self.assertFalse(gm._should_reclone_on_error(git_sync.GitSyncError("packfile timeout", stderr="packfile timeout")))
            self.assertFalse(gm._should_reclone_on_error(git_sync.GitSyncError("bad object in URL", stderr="connection refused")))
            self.assertTrue(
                gm._should_reclone_on_error(
                    git_sync.GitSyncError("git failed", stderr="fatal: bad object HEAD")
                )
            )
            # Active linked worktree must block reclone/wipe
            wt_dir = root / "active_wt"
            wt_dir.mkdir()
            admin_dir = clone_dir / ".git" / "worktrees" / "dynamic"
            admin_dir.mkdir(parents=True)
            (admin_dir / "gitdir").write_text(str(wt_dir / ".git") + "\n", encoding="utf-8")
            self.assertTrue(gm._has_active_worktrees())
            self.assertFalse(
                gm._should_reclone_on_error(
                    git_sync.GitSyncError("git failed", stderr="fatal: bad object HEAD")
                )
            )
            with mock.patch.object(gm, "_is_valid_git_repo", return_value=False):
                with self.assertRaises(git_sync.GitSyncError):
                    gm._ensure_clone_ready("https://github.com/bitcoin/bitcoin.git")
            self.assertTrue(clone_dir.exists())

    def test_per_request_repo_url_does_not_mutate_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            clone_dir = root / "clone"
            default_url = upstream.as_uri()
            gm = git_sync.GitCloneManager(
                clone_dir,
                default_repo_url=default_url,
                allow_local_repos=True,
            )
            with _sandbox_safe_file_transport(upstream, pr_sha):
                gm.sync_and_checkout(default_url, base_sha, head_sha)
                origin_before = git_sync.run_git(
                    ["remote", "get-url", "origin"], cwd=clone_dir, check=True
                ).stdout.strip()
                alt_url = f"{default_url}#"
                gm.sync_and_checkout(alt_url, base_sha, head_sha)
                origin_after = git_sync.run_git(
                    ["remote", "get-url", "origin"], cwd=clone_dir, check=True
                ).stdout.strip()
            self.assertEqual(origin_before, origin_after)


class TestReproAndEvalHardening(unittest.TestCase):
    def test_cpp_repro_validator_hardening_and_digit_separators(self) -> None:
        # C++14 digit separator accepted
        spec = repro_runner.validate_repro_spec(
            {
                "mode": "boost_unit",
                "target_file": "src/test/validation_tests.cpp",
                "test_case_name": "audit_repro_digit_sep",
                "test_code": "int64_t val = 1'000'000;\nBOOST_CHECK(val == 1'000'000);",
                "includes": ['#include <cstdint>'],
            }
        )
        self.assertEqual(spec["test_case_name"], "audit_repro_digit_sep")

        bad_snippets = [
            '#include <iostream>\nBOOST_CHECK(true);',
            '#define EVIL 1\nBOOST_CHECK(true);',
            '%:include <unistd.h>\nBOOST_CHECK(true);',
            '<% BOOST_CHECK(true); %>',
            '??=define X 1\nBOOST_CHECK(true);',
            'int x = 1; \\\nBOOST_CHECK(x);',
            'asm("nop");',
            '__asm__ volatile("nop");',
            'posix_spawn(nullptr, "/bin/sh", nullptr, nullptr, nullptr, nullptr);',
            'syscall(1);',
            'dlopen("libc.so", 0);',
            'dlsym(nullptr, "system");',
            'vfork();',
            'execvpe("/bin/sh", nullptr, nullptr);',
            'fexecve(0, nullptr, nullptr);',
            'std::ifstream f("/etc/passwd");',
            'std::filesystem::remove_all("/data");',
            'fopen("/etc/passwd", "r");',
            'BOOST_CHECK(true); } void break_out() {',
        ]
        for snippet in bad_snippets:
            with self.subTest(snippet=snippet[:40]):
                with self.assertRaises(ValueError):
                    repro_runner.validate_repro_spec(
                        {
                            "mode": "boost_unit",
                            "target_file": "src/test/validation_tests.cpp",
                            "test_case_name": "audit_repro_bad",
                            "test_code": snippet,
                        }
                    )

        for bad_inc in (
            "#include <netinet/in.h>",
            "#include <arpa/inet.h>",
            "#include <spawn.h>",
            "#include <dlfcn.h>",
            "#include <sys/syscall.h>",
            "#include <fstream>",
            "#include <filesystem>",
            '#include "util/sock.h"',
            '#include "util/subprocess.h"',
            '#include "netbase.h"',
        ):
            with self.subTest(bad_inc=bad_inc):
                with self.assertRaises(ValueError):
                    repro_runner.validate_repro_spec(
                        {
                            "mode": "boost_unit",
                            "target_file": "src/test/validation_tests.cpp",
                            "test_case_name": "audit_repro_bad_inc",
                            "test_code": "BOOST_CHECK(true);",
                            "includes": [bad_inc],
                        }
                    )

    def test_inject_boost_test_case_skips_commented_and_ifdef_suite_end(self) -> None:
        source = (
            "BOOST_FIXTURE_TEST_SUITE(validation_tests, TestingSetup)\n"
            "// BOOST_AUTO_TEST_SUITE_END()\n"
            "/* BOOST_AUTO_TEST_SUITE_END() */\n"
            "#if 0\n"
            "BOOST_AUTO_TEST_SUITE_END()\n"
            "#endif\n"
            "BOOST_AUTO_TEST_CASE(existing) { BOOST_CHECK(true); }\n"
            "BOOST_AUTO_TEST_SUITE_END()\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "validation_tests.cpp"
            p.write_text(source, encoding="utf-8")
            suite_name = repro_runner._inject_boost_test_case(
                p,
                test_case_name="audit_repro_nested_ok",
                test_code="BOOST_CHECK(true);",
                includes=(),
            )
            self.assertEqual(suite_name, "validation_tests")
            updated = p.read_text(encoding="utf-8")
            # Injected right before the real final BOOST_AUTO_TEST_SUITE_END(), AFTER #endif
            self.assertGreater(
                updated.index("audit_repro_nested_ok"),
                updated.index("#endif"),
            )
            self.assertLess(
                updated.index("audit_repro_nested_ok"),
                updated.rindex("BOOST_AUTO_TEST_SUITE_END()"),
            )

    def test_python_validator_fail_closed_aliases_and_blocked_modules(self) -> None:
        repro_runner.validate_python_test_code("x = 1 + 2\nassert x == 3\n")
        bad_py = [
            "def broken(:\n  pass\n",  # SyntaxError must fail closed
            "import os as o\no.system('id')\n",
            "from os import popen as p\np('id')\n",
            "from os import posix_spawn\n",
            "import os\nos.fork()\n",
            "import importlib\nimportlib.import_module('subprocess')\n",
            "import ctypes\n",
            "eval('1+1')\n",
            "exec('pass')\n",
            "compile('1', '', 'eval')\n",
            "import runpy\n",
            "import code\n",
            "import asyncio\n",
            "import multiprocessing\n",
            "import ftplib\n",
            "import smtplib\n",
            "import ssl\n",
            "import xmlrpc.client\n",
            "import webbrowser\n",
            "import sys\nsys.modules['os']\n",
            "getattr(__builtins__, 'eval')\n",
        ]
        for snippet in bad_py:
            with self.subTest(snippet=snippet.strip()):
                with self.assertRaises(ValueError):
                    repro_runner.validate_python_test_code(snippet)

    def test_eval_harness_validates_functional_script_and_narrows_crash_heuristic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            (wt / "test" / "functional").mkdir(parents=True)
            cfg = dynamic_runner.DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            gm = git_sync.GitCloneManager(root / "clone", allow_local_repos=True)
            with mock.patch.object(gm, "prepare_worktree", return_value=wt):
                # 1. Malicious functional_script rejected before execution
                with mock.patch("bitcoin_audit_worker.fuzz_deep_runner._exec_subproc") as mock_exec:
                    with self.assertRaises(ValueError):
                        fuzz_deep_runner.run_eval_harness(
                            job_id="eval1",
                            repo_url="https://github.com/bitcoin/bitcoin.git",
                            head_sha="a" * 40,
                            mode="functional_script",
                            target="mempool_test",
                            payload_bytes=b"import ctypes\nprint('pwn')\n",
                            timeout_s=10.0,
                            config=cfg,
                            git_manager=gm,
                        )
                mock_exec.assert_not_called()

                # 2. Benign "ERROR:" output with exit code 0 is NOT a crash
                with mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner._exec_subproc",
                    return_value=(0, "ERROR: expected rpc error message", False, 0.2),
                ):
                    res_benign = fuzz_deep_runner.run_eval_harness(
                        job_id="eval2",
                        repo_url="https://github.com/bitcoin/bitcoin.git",
                        head_sha="a" * 40,
                        mode="functional_script",
                        target="mempool_test",
                        payload_bytes=b"print('ok')\n",
                        timeout_s=10.0,
                        config=cfg,
                        git_manager=gm,
                    )
                self.assertEqual(res_benign["status"], "completed")
                self.assertFalse(res_benign["eval_result"]["crashed"])

                # 3. ASan crash marker IS a crash
                with mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner._exec_subproc",
                    return_value=(1, "==123==ERROR: AddressSanitizer: heap-buffer-overflow", False, 0.2),
                ):
                    res_crash = fuzz_deep_runner.run_eval_harness(
                        job_id="eval3",
                        repo_url="https://github.com/bitcoin/bitcoin.git",
                        head_sha="a" * 40,
                        mode="functional_script",
                        target="mempool_test",
                        payload_bytes=b"print('boom')\n",
                        timeout_s=10.0,
                        config=cfg,
                        git_manager=gm,
                    )
                self.assertEqual(res_crash["status"], "completed")
                self.assertTrue(res_crash["eval_result"]["crashed"])

    def test_repro_high_risk_prefixes_and_target_mapping(self) -> None:
        for path in (
            "src/coins.cpp",
            "src/node/blockstorage.cpp",
            "src/primitives/transaction.cpp",
            "src/addrman.cpp",
            "src/secp256k1/src/secp256k1.c",
            "src/psbt.cpp",
            "src/pow.cpp",
            "src/serialize.h",
            "src/streams.h",
        ):
            self.assertTrue(mutation_runner.is_high_risk_cpp_path(path), msg=path)

        for target in (
            "src/test/mempool_tests.cpp",
            "src/test/miniscript_tests.cpp",
            "src/test/coins_tests.cpp",
            "src/test/addrman_tests.cpp",
            "src/test/peerman_tests.cpp",
            "src/test/txvalidation_tests.cpp",
            "src/test/script_p2sh_tests.cpp",
            "src/test/denialofservice_tests.cpp",
            "src/test/sighash_tests.cpp",
            "src/test/key_tests.cpp",
        ):
            self.assertTrue(repro_runner._target_maps_to_high_risk(target), msg=target)

    def test_repro_spoofed_changed_files_cannot_skip_base_rebuild_and_clears_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            cfg = dynamic_runner.DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            cfg.build_dir.mkdir(parents=True)
            sha_marker = cfg.build_dir / ".built_cpp_tree_sha"
            sha_marker.write_text("stale-sha", encoding="utf-8")

            gm = git_sync.GitCloneManager(root / "clone", allow_local_repos=True)
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with (
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._ensure_configured_and_built",
                        side_effect=[(True, False, False, "", 0.1), (True, False, False, "", 0.1)],
                    ) as mock_build,
                    mock.patch(
                        "bitcoin_audit_worker.repro_runner._exec_subproc",
                        side_effect=[
                            (139, "", False, 0.1),
                            (0, "ok", False, 0.1),
                        ],
                    ),
                ):
                    res = repro_runner.run_repro_verification(
                        job_id="jobspoof1",
                        repo_url=upstream.as_uri(),
                        base_sha=base_sha,
                        head_sha=head_sha,
                        mode="functional_py",
                        target_file="",
                        test_case_name="",
                        test_code="print('check')\n",
                        # Spoofed Python-only changed_files while git diff actually modifies src/validation.cpp!
                        changed_files=("test/functional/mempool_limit.py",),
                        config=cfg,
                        git_manager=gm,
                    )
            # Base rebuild MUST NOT be skipped (2 builds: head + base)
            self.assertEqual(mock_build.call_count, 2)
            # Stale .built_cpp_tree_sha marker must be cleared unconditionally
            self.assertFalse(sha_marker.exists())
            # Exit code 139 (128 + 11 = SIGSEGV) must be detected as crash signature
            self.assertIn("SIGSEGV", res["repro_result"]["crash_signature"])

    def test_repro_collects_node_stderr_for_crash_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            node0 = tdir / "node0"
            node0.mkdir()
            (node0 / "stderr").write_text(
                "==999==ERROR: AddressSanitizer: stack-buffer-overflow on 0x1\n",
                encoding="utf-8",
            )
            collected = repro_runner._collect_node_stderrs(tdir)
            self.assertIn("node0/stderr", collected)
            sig = repro_runner._extract_crash_signature(collected)
            self.assertIn("AddressSanitizer", sig)


class TestRunnerBugsAndPathHardening(unittest.TestCase):
    def test_lint_check_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            (wt / "good.py").write_text("x = 1\n", encoding="utf-8")
            (wt / "-evil.py").write_text("x = 1\n", encoding="utf-8")
            outside = root / "outside.py"
            outside.write_text("x = 1\n", encoding="utf-8")

            cfg = dynamic_runner.DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            runner = dynamic_runner.DynamicRunner(cfg, git_sync.GitCloneManager(root / "clone"))
            recorded_cmds: list[list[str]] = []
            recorded_envs: list[dict[str, str] | None] = []

            def fake_subproc(cmd, **kwargs):
                recorded_cmds.append(list(cmd))
                recorded_envs.append(kwargs.get("env"))
                return 0, "", False, 0.1

            with mock.patch.dict(os.environ, {"WORKER_API_KEY": "secret-lint"}, clear=False):
                with (
                    mock.patch("bitcoin_audit_worker.dynamic_runner._run_subprocess", side_effect=fake_subproc),
                    mock.patch(
                        "bitcoin_audit_worker.dynamic_runner.run_git",
                        return_value=subprocess.CompletedProcess(["git"], 0, "", ""),
                    ),
                ):
                    res, timed_out = runner._run_lint_check(
                        wt,
                        changed_files=["good.py", "-evil.py", "../outside.py"],
                        base_sha="a" * 40,
                        head_sha="b" * 40,
                        deadline=time.monotonic() + 30.0,
                    )
            self.assertFalse(timed_out)
            self.assertTrue(res["ok"])
            self.assertEqual(res["files_checked"], 1)
            self.assertGreaterEqual(len(recorded_cmds), 1)
            py_cmd = recorded_cmds[0]
            self.assertIn("-I", py_cmd)
            self.assertIn("--", py_cmd)
            self.assertTrue(all("-evil.py" not in a and "outside.py" not in a for a in py_cmd))
            if len(recorded_cmds) >= 2:
                self.assertIn("--", recorded_cmds[1])
            for env_d in recorded_envs:
                self.assertIsNotNone(env_d)
                self.assertNotIn("WORKER_API_KEY", env_d or {})

    def test_dynamic_runner_unit_stress_flake_summary_oom_and_iwyu_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            (wt / "test" / "functional").mkdir(parents=True)
            (wt / "test" / "functional" / "mempool_ok.py").write_text("print('ok')\n", encoding="utf-8")
            build = root / "build"
            (build / "bin").mkdir(parents=True)
            (build / "bin" / "test_bitcoin").write_text("", encoding="utf-8")
            (build / "test" / "functional").mkdir(parents=True)
            (build / "test" / "functional" / "test_runner.py").write_text("", encoding="utf-8")

            cfg = dynamic_runner.DynamicConfig(
                worktree_dir=wt,
                build_dir=build,
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                unit_runs=10,
                flake_runs=4,
            )
            runner = dynamic_runner.DynamicRunner(cfg, git_sync.GitCloneManager(root / "clone"))

            # _run_unit_stress compares against runs_target (min(10, 5)=5 for candidates) and filters unsafe flags
            with (
                mock.patch("bitcoin_audit_worker.dynamic_runner.probe_lsan_supported", return_value=False),
                mock.patch(
                    "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                    return_value=(0, "*** No errors detected", False, 0.1),
                ),
            ):
                u_res, u_to = runner._run_unit_stress(
                    wt,
                    [],
                    time.monotonic() + 30.0,
                    candidate_unit_tests=["validation_tests", "-bad_flag"],
                )
            self.assertFalse(u_to)
            self.assertTrue(u_res["ok"])
            self.assertEqual(u_res["runs_per_suite"], 5)
            self.assertEqual([r["suite"] for r in u_res["results"]], ["validation_tests"])
            self.assertEqual(u_res["results"][0]["runs"], 5)

            # _run_flake_stress reports runs_per_file == cfg.flake_runs and rejects bad filenames
            def fake_flake_subproc(cmd, **kwargs):
                for arg in cmd:
                    if isinstance(arg, str) and arg.startswith("--resultsfile="):
                        csv_p = Path(arg.split("=", 1)[1])
                        csv_p.write_text(
                            "TEST,STATUS,DURATION\n"
                            + "".join("mempool_ok.py,Passed,1\n" for _ in range(4)),
                            encoding="utf-8",
                        )
                return 0, "ALL PASSED", False, 0.1

            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                side_effect=fake_flake_subproc,
            ):
                f_res, f_to = runner._run_flake_stress(
                    wt,
                    [],
                    "jobflake1",
                    time.monotonic() + 30.0,
                    candidate_functional_tests=["mempool_ok.py", "-bad.py", "../escape.py"],
                )
            self.assertFalse(f_to)
            self.assertTrue(f_res["ok"])
            self.assertEqual(f_res["runs_per_file"], 4)
            self.assertEqual([r["test"] for r in f_res["results"]], ["mempool_ok.py"])

            # _summarize_completed_job uses total_mutants & _extract_oom_guard_detail checks failure_tail
            dm = dynamic_runner.DynamicJobManager(
                cfg,
                git_sync.GitCloneManager(root / "clone"),
            )
            try:
                summary = dm._summarize_completed_job(
                    {
                        "job_id": "j1",
                        "status": "completed",
                        "all_passed": True,
                        "elapsed_s": 1.5,
                        "suites": {
                            "mutation_test": {
                                "ran": True,
                                "ok": True,
                                "total_mutants": 12,
                                "killed": 10,
                                "survived": 2,
                                "kill_rate": 0.8333,
                            }
                        },
                    }
                )
            finally:
                dm.shutdown()
            self.assertEqual(summary["suite_timings"]["mutation_test"]["tested"], 12)
            self.assertEqual(summary["suite_timings"]["mutation_test"]["killed"], 10)

            # _extract_oom_guard_detail inspects failure_tail
            oom_detail = dynamic_runner.DynamicJobManager._extract_oom_guard_detail(
                {
                    "suites": {
                        "unit_stress": {
                            "oom_guarded": True,
                            "failure_tail": "[OOM-GUARD] RAM watchdog triggered: RSS 30GB > 28GB",
                        }
                    }
                }
            )
            self.assertIn("[OOM-GUARD]", oom_detail)

            # _is_iwyu_or_comment_only_diff rejects bare '}' and mid-line code between block comments
            diff_bare_brace = (
                "diff --git a/src/foo.cpp b/src/foo.cpp\n"
                "@@ -1,2 +1,2 @@\n"
                "+}\n"
            )
            diff_sandwich = (
                "diff --git a/src/foo.cpp b/src/foo.cpp\n"
                "@@ -1,2 +1,2 @@\n"
                "+/* c1 */ dangerous_call(); /* c2 */\n"
            )
            diff_pure_comment = (
                "diff --git a/src/foo.cpp b/src/foo.cpp\n"
                "@@ -1,2 +1,2 @@\n"
                "+/* pure comment */\n"
                "+#include <vector>\n"
            )
            with mock.patch(
                "bitcoin_audit_worker.dynamic_runner.run_git",
                side_effect=[
                    subprocess.CompletedProcess(["git"], 0, diff_bare_brace, ""),
                    subprocess.CompletedProcess(["git"], 0, diff_sandwich, ""),
                    subprocess.CompletedProcess(["git"], 0, diff_pure_comment, ""),
                ],
            ):
                self.assertFalse(
                    dynamic_runner._is_iwyu_or_comment_only_diff(wt, "a" * 40, "b" * 40, ["src/foo.cpp"])
                )
                self.assertFalse(
                    dynamic_runner._is_iwyu_or_comment_only_diff(wt, "a" * 40, "b" * 40, ["src/foo.cpp"])
                )
                self.assertTrue(
                    dynamic_runner._is_iwyu_or_comment_only_diff(wt, "a" * 40, "b" * 40, ["src/foo.cpp"])
                )

    def test_mutation_and_tsan_runner_hardening(self) -> None:
        # _parse_boost_list_content ignores non-tree startup log lines
        raw_list = (
            "INFO: initializing secp256k1 context\n"
            "WARNING: something benign\n"
            "validation_tests*\n"
            "    connect_block_test*\n"
            "bad line with spaces*\n"
            "mempool_tests*\n"
        )
        suites = mutation_runner._parse_boost_list_content(raw_list)
        self.assertEqual(
            suites,
            {"validation_tests", "validation_tests/connect_block_test", "mempool_tests"},
        )

        # _filter_and_format_boost_run_tests rejects leading dash / bad chars even without --list_content
        filtered = mutation_runner._filter_and_format_boost_run_tests(
            ["-bad_suite", "good_suite", "bad;cmd"],
            None,
        )
        self.assertEqual(filtered, ["good_suite"])

        # Env scrubbing in mutation & tsan runners
        dummy_cfg = dynamic_runner.DynamicConfig(
            ccache_dir=Path("/tmp/cc"),
            ccache_max_gb=10,
            tmp_dir=Path("/tmp"),
        )
        with mock.patch.dict(os.environ, {"WORKER_API_KEY": "secret-mut", "MY_TOKEN": "t"}, clear=False):
            m_env = mutation_runner._mutation_env(dummy_cfg)
            t_env = tsan_matrix_runner._base_ccache_env(dummy_cfg)
        self.assertNotIn("WORKER_API_KEY", m_env)
        self.assertNotIn("MY_TOKEN", m_env)
        self.assertNotIn("WORKER_API_KEY", t_env)
        self.assertNotIn("MY_TOKEN", t_env)

        # _TIDY_DIAG_RE ignores note:
        self.assertIsNone(
            tsan_matrix_runner._TIDY_DIAG_RE.match("src/foo.cpp:10:5: note: expanded from macro [bugprone-x]")
        )
        self.assertIsNotNone(
            tsan_matrix_runner._TIDY_DIAG_RE.match("src/foo.cpp:10:5: warning: bad cast [bugprone-x]")
        )
        self.assertIsNotNone(
            tsan_matrix_runner._TIDY_DIAG_RE.match("src/foo.cpp:10:5: error: use after free [clang-analyzer-x]")
        )

        # compile_commands.json tu_path containment & leading-dash check via run_clang_tidy
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            (wt / "src").mkdir(parents=True)
            (wt / "src" / "a.cpp").write_text('#include "a.h"\nint f() { return 1; }\n', encoding="utf-8")
            (wt / "src" / "a.h").write_text("int x;\n", encoding="utf-8")
            outside = root / "evil.cpp"
            outside.write_text('#include "a.h"\n', encoding="utf-8")
            build_dir = root / "build"
            build_dir.mkdir()
            cc = build_dir / "compile_commands.json"
            cc.write_text(
                json.dumps(
                    [
                        {"directory": str(wt), "file": str(wt / "src" / "a.cpp")},
                        {"directory": str(wt), "file": str(outside)},
                        {"directory": str(wt), "file": "-flag.cpp"},
                    ]
                ),
                encoding="utf-8",
            )
            tidy_cfg = dynamic_runner.DynamicConfig(
                worktree_dir=wt,
                build_dir=build_dir,
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
            )
            tidy_cmds: list[list[str]] = []

            def fake_tidy_exec(cmd, **kwargs):
                tidy_cmds.append(list(cmd))
                return 0, "", False, 0.1

            diff_out = "diff --git a/src/a.h b/src/a.h\n+++ b/src/a.h\n@@ -1,1 +1,1 @@\n+int x;\n"
            with (
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner.shutil.which", return_value="/usr/bin/clang-tidy"),
                mock.patch(
                    "bitcoin_audit_worker.tsan_matrix_runner.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, diff_out, ""),
                ),
                mock.patch("bitcoin_audit_worker.tsan_matrix_runner._exec_subproc", side_effect=fake_tidy_exec),
            ):
                tidy_res, tidy_to = tsan_matrix_runner.run_clang_tidy(
                    wt,
                    ["src/a.h"],
                    "a" * 40,
                    "b" * 40,
                    tidy_cfg,
                    deadline=time.monotonic() + 30.0,
                )
            self.assertFalse(tidy_to)
            self.assertTrue(tidy_res["ran"])
            self.assertEqual(len(tidy_cmds), 1)
            cmd_str = " ".join(tidy_cmds[0])
            self.assertIn("a.cpp", cmd_str)
            self.assertNotIn("evil.cpp", cmd_str)
            self.assertNotIn("-flag.cpp", cmd_str)

    def test_fuzz_deep_runner_target_validation_oom_and_preemptible_large_stdout(self) -> None:
        self.assertTrue(fuzz_deep_runner.is_safe_fuzz_target("tx_pool"))
        self.assertTrue(fuzz_deep_runner.is_safe_fuzz_target("script_assets_test"))
        for bad_target in ("", "../escape", "-flag", "a/b", "foo..bar", ".hidden", "x" * 129):
            self.assertFalse(fuzz_deep_runner.is_safe_fuzz_target(bad_target), msg=bad_target)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            fuzz_build = root / "build-fuzz"
            (fuzz_build / "bin").mkdir(parents=True)
            (fuzz_build / "bin" / "fuzz").write_text("", encoding="utf-8")
            crashes_dir = root / "crashes"
            cfg = dynamic_runner.DynamicConfig(
                worktree_dir=wt,
                build_dir=root / "build",
                fuzz_build_dir=fuzz_build,
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "corpora",
                tmp_dir=root / "tmp",
                fuzz_crashes_dir=crashes_dir,
                fuzz_discovered_dir=root / "discovered",
            )

            # Unsafe target refused in _save_private_crash
            dummy_art = root / "crash-art"
            dummy_art.write_bytes(b"abc")
            with self.assertRaises(ValueError):
                fuzz_deep_runner._save_private_crash(
                    fuzz_crashes_dir=crashes_dir,
                    target="../escape",
                    commit_sha="a" * 40,
                    reproduced=True,
                    artifact_path=dummy_art,
                    repro_command="FUZZ=x ./fuzz",
                    stack_tail="boom",
                )

            # OOM_GUARD_RETURN_CODE (-9) in run_deep_fuzz must NOT be recorded as a crash
            with (
                mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner.ensure_fuzz_corpus_and_dicts",
                    return_value=(None, None),
                ),
                mock.patch(
                    "bitcoin_audit_worker.fuzz_deep_runner._exec_subproc",
                    return_value=(proc_utils.OOM_GUARD_RETURN_CODE, "RAM guard tripped", False, 1.0),
                ),
            ):
                df, _df_to = fuzz_deep_runner.run_deep_fuzz(
                    wt,
                    ["tx_pool", "../escape"],
                    seconds_per_target=5,
                    head_sha="a" * 40,
                    fuzz_bin=fuzz_build / "bin" / "fuzz",
                    config=cfg,
                    job_id="jobdf1",
                    deadline=time.monotonic() + 30.0,
                    corpora_lock=threading.Lock(),
                )
            self.assertTrue(df["oom_guarded"])
            self.assertEqual([r["target"] for r in df["results"]], ["tx_pool"])
            self.assertFalse(df["results"][0]["minimized_reproducer"]["reproduced"])
            self.assertEqual(df["results"][0]["minimized_reproducer"]["artifact_path"], "")
            self.assertFalse(crashes_dir.exists() and any(crashes_dir.iterdir()))

            # IdleFuzzerController._run_preemptible drains >100 KiB stdout without pipe deadlock
            ctrl = fuzz_deep_runner.IdleFuzzerController(cfg)
            rc, out, preempted = ctrl._run_preemptible(
                [sys.executable, "-c", "for i in range(2500): print(f'FUZZ_{i:04d}_' + 'a'*50)"],
                cwd=root,
                env={"PATH": os.environ.get("PATH", ""), "WORKER_API_KEY": "must-not-leak"},
                timeout_s=15.0,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(preempted)
            self.assertIn("FUZZ_2499_", out)


class TestServerRagLogTelemetryWebhookStaticHardening(unittest.TestCase):
    def test_server_proxy_mode_origin_ct_smuggling_and_input_caps(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = rag_engine.RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)

            token = "hardened-worker-secret-token"
            cfg = worker_server.WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="proxy",
                api_key=token,
                gateway_ip="10.0.3.1",
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                allow_local_repos=True,
            )
            srv = worker_server.build_server(cfg, rag_engine=rag, start_rag=False)
            port = srv.server_address[1]
            stop = threading.Event()
            th = threading.Thread(
                target=worker_server.serve_until_stopped,
                args=(srv,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            th.start()
            auth_hdr = {"Authorization": f"Bearer {token}"}
            try:
                # 1. Proxy mode unauthenticated GET /v1/health returns MINIMAL payload only
                code, body = _http_call(port, "GET", "/v1/health")
                self.assertEqual(code, 200)
                self.assertEqual(body, {"status": "ok", "ready": True})

                # Authenticated GET /v1/health returns full payload
                code, full_health = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                self.assertEqual(code, 200)
                self.assertIn("version", full_health)
                self.assertIn("dynamic", full_health)

                # Proxy mode rejects unauthenticated POSTs and GET /v1/dynamic/*
                for method, path in (
                    ("POST", "/v1/analyze"),
                    ("POST", "/v1/reindex"),
                    ("POST", "/v1/dynamic/warmup"),
                    ("GET", "/v1/dynamic/fuzz/crashes"),
                    ("GET", "/v1/dynamic/jobs/abc"),
                ):
                    code, _ = _http_call(
                        port,
                        method,
                        path,
                        body=b"{}" if method == "POST" else None,
                    )
                    self.assertEqual(code, 401, msg=f"{method} {path} should require Bearer in proxy mode")

                # 2. Origin header rejected with 403
                code, _ = _http_call(
                    port,
                    "GET",
                    "/v1/health",
                    headers={**auth_hdr, "Origin": "https://evil.example"},
                )
                self.assertEqual(code, 403)

                # 3. Non-JSON Content-Type rejected with 415
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/reindex",
                    headers={**auth_hdr, "Content-Type": "text/plain"},
                    body=b'{"async": true}',
                    auto_ct=False,
                )
                self.assertEqual(code, 415)

                # 4. Transfer-Encoding rejected with 501
                code, _ = _http_raw_request(
                    port,
                    (
                        f"POST /v1/reindex HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {token}\r\n"
                        f"Transfer-Encoding: chunked\r\n"
                        f"Content-Type: application/json\r\n\r\n"
                        f"2\r\n{{}}\r\n0\r\n\r\n"
                    ).encode("ascii"),
                )
                self.assertEqual(code, 501)

                # 5. Conflicting duplicate Content-Length rejected with 400
                code, _ = _http_raw_request(
                    port,
                    (
                        f"POST /v1/reindex HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {token}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: 2\r\n"
                        f"Content-Length: 10\r\n\r\n"
                        f"{{}}"
                    ).encode("ascii"),
                )
                self.assertEqual(code, 400)

                # 6. Short read rejected with 400
                code, _ = _http_raw_request(
                    port,
                    (
                        f"POST /v1/reindex HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {token}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: 100\r\n\r\n"
                        f"{{}}"
                    ).encode("ascii"),
                )
                self.assertEqual(code, 400)

                # 7. Input caps & unsafe patch / script validation
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/analyze",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "base_sha": "a" * 40,
                            "head_sha": "b" * 40,
                            "pr_title": "x" * 1025,
                            "suites": ["static"],
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 400)

                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/analyze",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "base_sha": "a" * 40,
                            "head_sha": "a" * 40,
                            "patch_text": "diff --git a/l b/l\nnew file mode 120000\n",
                            "suites": ["static"],
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 400)

                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/jobs",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "base_sha": "a" * 40,
                            "head_sha": "b" * 40,
                            "suites": ["ctest_all"],
                            "changed_files": [f"src/f{i}.cpp" for i in range(2001)],
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 400)

                bad_script_b64 = base64.b64encode(b"import ctypes\n").decode("ascii")
                code, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/eval-harness",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "head_sha": "a" * 40,
                            "mode": "functional_script",
                            "target": "mempool_test",
                            "payload_b64": bad_script_b64,
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code, 400)
            finally:
                stop.set()
                th.join(timeout=5.0)

    def test_server_main_strips_secrets_and_safe_env_parsers_and_token_cap(self) -> None:
        # Bad numeric env vars fall back safely
        with mock.patch.dict(
            os.environ,
            {
                "WORKER_PORT": "not-an-int",
                "WORKER_DYNAMIC_TIMEOUT_S": "NaN",
                "WORKER_WEBHOOK_TIMEOUT_S": "inf",
            },
            clear=False,
        ):
            cfg = worker_server.parse_args([])
        self.assertEqual(cfg.port, worker_server.DEFAULT_PORT)
        self.assertEqual(cfg.dynamic_timeout_s, 3600.0)
        self.assertEqual(cfg.webhook_timeout_s, 10.0)

        # Oversized token file (> 16 KiB) rejected
        with tempfile.TemporaryDirectory() as tmp:
            big_tok = Path(tmp) / "big.token"
            big_tok.write_text("x" * (worker_server.MAX_TOKEN_FILE_BYTES + 10), encoding="utf-8")
            self.assertEqual(worker_server.load_auth_token(token_file=big_tok), "")

        # main() strips WORKER_API_KEY and WORKER_WEBHOOK_URL from os.environ after parse_args
        root_logger = logging.getLogger()
        before_handlers = {id(h) for h in root_logger.handlers}
        seen_in_build: dict[str, object] = {}

        def fake_build(cfg_arg, **kwargs):
            seen_in_build["api_key"] = cfg_arg.api_key
            seen_in_build["webhook_url"] = cfg_arg.webhook_url
            seen_in_build["env_api_key"] = os.environ.get("WORKER_API_KEY")
            seen_in_build["env_webhook"] = os.environ.get("WORKER_WEBHOOK_URL")
            return mock.MagicMock()

        try:
            with mock.patch.dict(
                os.environ,
                {
                    "WORKER_API_KEY": "env-secret-api-key",
                    "WORKER_WEBHOOK_URL": "https://discord.com/api/webhooks/1/secret",
                },
                clear=False,
            ):
                with (
                    mock.patch("bitcoin_audit_worker.server.build_server", side_effect=fake_build),
                    mock.patch("bitcoin_audit_worker.server.serve_until_stopped"),
                ):
                    rc = worker_server.main(["--host", "127.0.0.1", "--port", "0", "--no-dynamic-enabled"])
            self.assertEqual(rc, 0)
            self.assertEqual(seen_in_build["api_key"], "env-secret-api-key")
            self.assertEqual(seen_in_build["webhook_url"], "https://discord.com/api/webhooks/1/secret")
            self.assertIsNone(seen_in_build["env_api_key"])
            self.assertIsNone(seen_in_build["env_webhook"])
        finally:
            for h in list(root_logger.handlers):
                if id(h) not in before_handlers:
                    root_logger.removeHandler(h)

    def test_rag_engine_sha256_tamper_online_rebuild_and_signature_check(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            index_dir = root / "rag_index"

            engine = rag_engine.RagEngine(
                index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            st1 = engine.start(async_=False)
            self.assertEqual(st1["state"], "ready")
            manifest = json.loads((index_dir / "worker_manifest.json").read_text(encoding="utf-8"))
            self.assertIn("files_sha256", manifest)
            self.assertTrue(len(manifest["files_sha256"]) > 0)

            # Tamper with a persisted index file -> new RagEngine must detect mismatch & rebuild
            tampered_name = next(iter(manifest["files_sha256"]))
            (index_dir / tampered_name).write_bytes(b"TAMPERED")
            engine2 = rag_engine.RagEngine(
                index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            with mock.patch.object(engine2, "rebuild", wraps=engine2.rebuild) as spy_rebuild:
                st2 = engine2.start(async_=False)
            self.assertEqual(st2["state"], "ready")
            spy_rebuild.assert_called_once()  # Refused tampered cache and rebuilt cleanly
            self.assertNotEqual((index_dir / tampered_name).read_bytes(), b"TAMPERED")

            # Online async rebuild keeps state == "ready" while rebuilding
            gate = threading.Event()
            started_evt = threading.Event()
            orig_build = engine2._build_and_swap

            def slow_build() -> None:
                started_evt.set()
                gate.wait(timeout=5.0)
                orig_build()

            with mock.patch.object(engine2, "_build_and_swap", side_effect=slow_build):
                rb_status = engine2.rebuild(async_=True)
                self.assertTrue(started_evt.wait(timeout=3.0))
                self.assertEqual(rb_status["state"], "ready")
                self.assertTrue(rb_status["rebuilding"])
                gate.set()
                if engine2._build_thread is not None:
                    engine2._build_thread.join(timeout=5.0)

            # _call_retriever_search does NOT swallow TypeError raised inside search()
            class _BuggyRetriever:
                def __init__(self) -> None:
                    self.calls = 0

                def search(self, query, top_k=5, flt=None):
                    self.calls += 1
                    raise TypeError("internal bug inside retriever")

            br = _BuggyRetriever()
            with self.assertRaises(TypeError):
                rag_engine._call_retriever_search(br, "q", top_k=3, flt={"a": 1})
            self.assertEqual(br.calls, 1)

    def test_log_buffer_redactor_cap_ansi_and_access_log_exclusion(self) -> None:
        buf = WorkerLogRingBuffer(
            redactor=lambda s: s.replace("MY_SECRET", "[REDACTED]"),
        )
        buf.setFormatter(logging.Formatter("%(name)s: %(message)s"))

        # Normal job log with ANSI, newline injection, secret, and > 2KiB payload
        rec_job = logging.LogRecord(
            name="bitcoin_audit_worker.dynamic",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="\x1b[31msecret=MY_SECRET\r\ninjected\x1b[0m " + ("A" * 4000),
            args=(),
            exc_info=None,
        )
        # HTTP access log line from bitcoin_audit_worker should be excluded from job_window
        rec_http = logging.LogRecord(
            name="bitcoin_audit_worker",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg='127.0.0.1 - "POST /v1/analyze HTTP/1.1" 200 -',
            args=(),
            exc_info=None,
        )
        start_seq = buf.current_seq()
        buf.emit(rec_job)
        buf.emit(rec_http)

        snap = buf.snapshot_for_job(start_seq)
        lines = [ln for ln in snap.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        line = lines[0]
        self.assertNotIn("MY_SECRET", line)
        self.assertIn("[REDACTED]", line)
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\r", line)
        self.assertNotIn("\n", line)
        self.assertLessEqual(len(line.encode("utf-8")), 2048 + 32)

    def test_telemetry_rejects_bool_nan_inf(self) -> None:
        self.assertIsNone(telemetry._as_finite_float(True))
        self.assertIsNone(telemetry._as_finite_float(False))
        self.assertIsNone(telemetry._as_finite_float(float("nan")))
        self.assertIsNone(telemetry._as_finite_float(float("inf")))
        self.assertEqual(telemetry._as_finite_float(3.5), 3.5)

    def test_webhook_ssrf_allowed_mentions_redaction_and_no_double_call(self) -> None:
        # SSRF rejection
        for bad_url in (
            "https://127.0.0.1/api/webhooks/1/tok",
            "https://169.254.169.254/latest",
            "https://10.0.0.1/hook",
            "https://localhost/hook",
            "https://internal.local/hook",
            "https://user:pass@discord.com/api/webhooks/1/tok",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    webhook.validate_webhook_url(bad_url)

        # Valid discord canary/ptb/v10 URLs
        for ok_url in (
            "https://discord.com/api/webhooks/123/abc",
            "https://canary.discord.com/api/v10/webhooks/123/abc",
            "https://ptb.discord.com/api/webhooks/123/abc",
        ):
            self.assertEqual(webhook.validate_webhook_url(ok_url), ok_url)

        # Broadened redaction (canary/ptb/v10 + uppercase URL creds)
        redacted = webhook._redact_text(
            "hit https://canary.discord.com/api/v10/webhooks/99/SECRET_TOK and HTTPS://USER:PASS@example.com/x"
        )
        self.assertNotIn("SECRET_TOK", redacted)
        self.assertNotIn("PASS", redacted)
        self.assertIn("[REDACTED_WEBHOOK]", redacted)
        self.assertIn("[REDACTED]@", redacted)

        # allowed_mentions present & TypeError inside http_post_fn does NOT double-call
        sent_payloads: list[dict] = []

        def fake_post(url: str, body: bytes, timeout_s: float) -> tuple[int, dict, str]:
            sent_payloads.append(json.loads(body.decode("utf-8")))
            return 204, {}, ""

        notifier = webhook.WorkerWebhookNotifier(
            "https://discord.com/api/webhooks/123/tok",
            http_post_fn=fake_post,
            async_dispatch=False,
        )
        self.assertTrue(
            notifier.notify_error(category="test", summary="hello", details="world")
        )
        self.assertEqual(len(sent_payloads), 1)
        self.assertEqual(sent_payloads[0]["allowed_mentions"], {"parse": []})

        call_count = 0

        def buggy_post(url: str, payload: dict, timeout_s: float):
            nonlocal call_count
            call_count += 1
            raise TypeError("internal post bug")

        notifier2 = webhook.WorkerWebhookNotifier(
            "https://discord.com/api/webhooks/123/tok",
            http_post_fn=buggy_post,
            max_retries=0,
            async_dispatch=False,
        )
        with self.assertRaises(TypeError):
            notifier2.notify_error(category="test", summary="boom", details="x")
        self.assertEqual(call_count, 1)

        # Async background queue dispatches and flushes cleanly
        async_received: list[dict] = []

        def async_post(url: str, payload: dict, timeout_s: float) -> tuple[int, dict, str]:
            async_received.append(payload)
            return 204, {}, ""

        notifier3 = webhook.WorkerWebhookNotifier(
            "https://discord.com/api/webhooks/123/tok",
            http_post_fn=async_post,
            async_dispatch=True,
        )
        try:
            self.assertTrue(
                notifier3.notify_error(category="async_test", summary="queued", details="ok")
            )
            notifier3.flush(timeout_s=5.0)
            self.assertEqual(len(async_received), 1)
        finally:
            notifier3.shutdown(timeout_s=5.0)

    def test_static_analyzer_safe_casts_and_caps(self) -> None:
        self.assertEqual(static_analyzer._safe_int("not-int", 7), 7)
        self.assertEqual(static_analyzer._safe_int(True, 7), 7)
        self.assertEqual(static_analyzer._safe_int("42", 7), 42)
        self.assertEqual(static_analyzer._safe_finite_float(float("nan"), 0.5), 0.5)
        self.assertEqual(static_analyzer._safe_finite_float(float("inf"), 0.5), 0.5)
        self.assertEqual(static_analyzer._safe_finite_float(True, 0.5), 0.5)
        self.assertEqual(static_analyzer._safe_finite_float(1.25, 0.5), 1.25)

    def test_server_concurrent_connection_cap_and_reverse_shutdown_order(self) -> None:
        # 1. Reverse shutdown order: HTTP server shuts down BEFORE dynamic_manager & webhook_notifier
        order: list[str] = []

        class _FakeServer:
            def __init__(self) -> None:
                self.dynamic_manager = mock.MagicMock()
                self.dynamic_manager.shutdown.side_effect = lambda: order.append("dynamic_shutdown")
                self.webhook_notifier = mock.MagicMock()
                self.webhook_notifier.shutdown.side_effect = lambda: order.append("webhook_shutdown")
                self._stop = threading.Event()

            def serve_forever(self, poll_interval: float = 0.25) -> None:
                self._stop.wait(timeout=5.0)

            def shutdown(self) -> None:
                order.append("http_shutdown")
                self._stop.set()

            def server_close(self) -> None:
                order.append("http_close")

        stop_evt = threading.Event()
        stop_evt.set()
        worker_server.serve_until_stopped(_FakeServer(), stop_event=stop_evt, install_signals=False)  # type: ignore[arg-type]
        self.assertEqual(
            order,
            ["http_shutdown", "http_close", "dynamic_shutdown", "webhook_shutdown"],
        )

        # 2. Saturated connection semaphore immediately rejects with HTTP 503
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = rag_engine.RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            cfg = worker_server.WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="proxy",
                api_key="cap-tok",
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
            )
            srv = worker_server.WorkerHTTPServer(
                ("127.0.0.1", 0),
                worker_server.WorkerRequestHandler,
                config=cfg,
                git_manager=git_sync.GitCloneManager(cfg.clone_dir),
                static_analyzer=static_analyzer.StaticAnalyzer(),
                rag_engine=rag,
                max_concurrent_connections=1,
            )
            port = srv.server_address[1]
            stop = threading.Event()
            th = threading.Thread(
                target=worker_server.serve_until_stopped,
                args=(srv,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            th.start()
            try:
                # Hold the only connection slot
                self.assertTrue(srv._conn_semaphore.acquire(blocking=False))
                try:
                    code, _ = _http_raw_request(
                        port,
                        f"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"),
                    )
                    self.assertEqual(code, 503)
                finally:
                    srv._conn_semaphore.release()
            finally:
                stop.set()
                th.join(timeout=5.0)

    def test_wrap_max_vmem_and_oom_guard_hook_invocation_and_isolation(self) -> None:
        # 1. POSIX formatting with MALLOC_ARENA_MAX=2, arena=0, non-positive MB, missing sh, Windows no-op
        with (
            mock.patch.object(proc_utils.os, "name", "posix"),
            mock.patch.object(proc_utils.shutil, "which", return_value="/bin/sh"),
        ):
            wrapped = proc_utils._wrap_max_vmem(["python3", "test_runner.py"], 4096)
            self.assertEqual(wrapped[:2], ["/bin/sh", "-c"])
            self.assertIn("ulimit -v 4194304 2>/dev/null || true;", wrapped[2])
            self.assertIn("export MALLOC_ARENA_MAX=2;", wrapped[2])
            self.assertTrue(wrapped[2].endswith('exec "$@"'))
            self.assertEqual(wrapped[3:], ["vmem-guard", "python3", "test_runner.py"])

            wrapped_no_arena = proc_utils._wrap_max_vmem(
                ["bitcoind"],
                2048,
                malloc_arena_max=0,
            )
            self.assertIn("ulimit -v 2097152 2>/dev/null || true;", wrapped_no_arena[2])
            self.assertNotIn("MALLOC_ARENA_MAX", wrapped_no_arena[2])
            self.assertEqual(wrapped_no_arena[3:], ["vmem-guard", "bitcoind"])

            self.assertEqual(proc_utils._wrap_max_vmem(["echo", "ok"], 0), ["echo", "ok"])
            self.assertEqual(proc_utils._wrap_max_vmem(["echo", "ok"], -1), ["echo", "ok"])

        with (
            mock.patch.object(proc_utils.os, "name", "posix"),
            mock.patch.object(proc_utils.shutil, "which", return_value=None),
        ):
            self.assertEqual(proc_utils._wrap_max_vmem(["echo", "ok"], 4096), ["echo", "ok"])

        with mock.patch.object(proc_utils.os, "name", "nt"):
            self.assertEqual(proc_utils._wrap_max_vmem(["echo", "ok"], 4096), ["echo", "ok"])

        # 2. _run_subprocess forwards max_vmem_mb to wrap_max_vmem_fn only when > 0
        with tempfile.TemporaryDirectory() as tmp:
            vmem_calls: list[tuple[list[str], int]] = []

            def spy_vmem(cmd, mb):
                vmem_calls.append((list(cmd), int(mb)))
                return list(cmd)

            rc, _out, to, _ = proc_utils._run_subprocess(
                [sys.executable, "-c", "print('ok')"],
                cwd=Path(tmp),
                low_priority=False,
                oom_score_adj=None,
                max_vmem_mb=3072,
                wrap_max_vmem_fn=spy_vmem,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(to)
            self.assertEqual(len(vmem_calls), 1)
            self.assertEqual(vmem_calls[0][1], 3072)

            vmem_calls.clear()
            proc_utils._run_subprocess(
                [sys.executable, "-c", "print('ok')"],
                cwd=Path(tmp),
                low_priority=False,
                oom_score_adj=None,
                max_vmem_mb=0,
                wrap_max_vmem_fn=spy_vmem,
            )
            self.assertEqual(vmem_calls, [])

            # 3. set_oom_guard_hook runs strictly BEFORE kill_fn and survives hook exceptions
            events: list[str] = []
            seen_reasons: list[str] = []
            oom_reason = "[OOM-GUARD] Terminated subprocess group (pgid=1): host_avail=1400MB dropped below reserve=2048MB"

            def fake_hook(reason: str) -> None:
                events.append("hook")
                seen_reasons.append(reason)

            def fake_kill(proc, *, force: bool = False) -> None:
                events.append(f"kill:{force}")
                proc_utils._kill_process_group(proc, force=force)

            prev = proc_utils.set_oom_guard_hook(fake_hook)
            try:
                self.assertIsNone(prev)
                rc_oom, out_oom, to_oom, _ = proc_utils._run_subprocess(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    cwd=Path(tmp),
                    timeout_s=10.0,
                    low_priority=False,
                    oom_score_adj=None,
                    max_ram_gb=8.0,
                    min_host_free_ram_gb=2.0,
                    poll_interval_s=0.02,
                    read_host_memory_fn=lambda: (12_000.0, 1_400.0),
                    check_ram_guard_fn=lambda _pid, **_kw: (True, oom_reason),
                    kill_fn=fake_kill,
                )
            finally:
                restored = proc_utils.set_oom_guard_hook(prev)
            self.assertIs(restored, fake_hook)
            self.assertEqual(rc_oom, proc_utils.OOM_GUARD_RETURN_CODE)
            self.assertFalse(to_oom)
            self.assertIn("[OOM-GUARD]", out_oom)
            self.assertEqual(events, ["hook", "kill:True"])
            self.assertEqual(seen_reasons, [oom_reason])

            # 4. Raising inside the OOM-GUARD hook never blocks killer(proc, force=True)
            killed_after_boom: list[bool] = []

            def exploding_hook(_reason: str) -> None:
                raise RuntimeError("telemetry disk full")

            def kill_after_boom(proc, *, force: bool = False) -> None:
                killed_after_boom.append(force)
                proc_utils._kill_process_group(proc, force=force)

            prev2 = proc_utils.set_oom_guard_hook(exploding_hook)
            try:
                rc_boom, out_boom, _to_boom, _ = proc_utils._run_subprocess(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    cwd=Path(tmp),
                    timeout_s=10.0,
                    low_priority=False,
                    oom_score_adj=None,
                    max_ram_gb=8.0,
                    min_host_free_ram_gb=2.0,
                    poll_interval_s=0.02,
                    read_host_memory_fn=lambda: (12_000.0, 1_400.0),
                    check_ram_guard_fn=lambda _pid, **_kw: (True, oom_reason),
                    kill_fn=kill_after_boom,
                )
            finally:
                proc_utils.set_oom_guard_hook(prev2)
            self.assertEqual(rc_boom, proc_utils.OOM_GUARD_RETURN_CODE)
            self.assertIn("[OOM-GUARD]", out_boom)
            self.assertEqual(killed_after_boom, [True])


if __name__ == "__main__":
    unittest.main()
