"""Tier 5 white-box adversarial unit tests covering edge cases and bug regressions."""

from __future__ import annotations

import errno
import http.server
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bitcoin_review_bot.backends.deepseek_api import DeepSeekApiBackend
from bitcoin_review_bot.config import BackendConfig, ConfigError, NtfyConfig, load_config
from bitcoin_review_bot.git_ops import build_diff_context, isolated_git_env, run_git
from bitcoin_review_bot.github_client import GitHubClient, GitHubClientError
from bitcoin_review_bot.http_client import _NoRedirectHandler
from bitcoin_review_bot.lock import FileLock, LockBusyError
from bitcoin_review_bot.models import StageRequest, TokenUsage
from bitcoin_review_bot.ntfy_client import NtfySubscriber
from bitcoin_review_bot.prompt import assemble_review_markdown, detect_help_wanted, format_stats_table
from bitcoin_review_bot.providers.base import BaseProvider, ToolCall, TurnResult, run_provider_stage
from bitcoin_review_bot.tools import execute_tool, resolve_repo_path, tool_grep_code, tool_read_file

_SRC_DIR = Path(__file__).resolve().parents[2] / "src"

_BASE_TOML = """
[repository]
owner_repo = "BTC4Peace/bitcoin-agentic-workflow"
clone_dir = "./clones/bitcoin"
work_dir = "./work"

[ntfy]
url = "{ntfy_url}"
topic = "btc-review-wakeup"

[pipeline]
audit_a = "deepseek_api"
audit_b = "agy_cli"
judge = "agy_cli"

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-chat"
api_url = "{api_url}"
api_key_env = "DEEPSEEK_API_KEY"

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-neon"
cli_path = "agy"
sandbox = true
"""


def _git_commit_file(repo: Path, rel_path: str, content: str, message: str) -> str:
    target = repo / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    run_git(["add", "--", rel_path], cwd=repo)
    run_git(["commit", "-m", message], cwd=repo)
    return run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()


def _init_repo(repo: Path) -> str:
    run_git(["init"], cwd=repo)
    run_git(["config", "user.name", "Test Bot"], cwd=repo)
    run_git(["config", "user.email", "test@example.com"], cwd=repo)
    return _git_commit_file(repo, "README.md", "initial\n", "Initial commit")


class _StubbornToolProvider(BaseProvider):
    def __init__(self, turns: list[TurnResult]) -> None:
        self._turns = list(turns)
        self.allow_tools_history: list[bool] = []
        self.nudges: list[str] = []

    def init_conversation(self, system_prompt: str, user_content: str) -> None:
        return None

    def call_turn(self, *, allow_tools: bool, timeout_s=None, deadline_monotonic=None) -> TurnResult:
        self.allow_tools_history.append(allow_tools)
        return self._turns.pop(0)

    def append_tool_results(self, turn: TurnResult, results: list[tuple[ToolCall, str]]) -> None:
        return None

    def append_final_nudge(self, nudge_text: str) -> None:
        self.nudges.append(nudge_text)


class Tier5AdversarialUnitTests(unittest.TestCase):
    def test_build_diff_context_non_ascii_src_filename_sets_touches_src_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            base_sha = _init_repo(repo)
            _git_commit_file(repo, "doc/über.md", "über doc\n", "Add non-ASCII doc")
            merge_sha = _git_commit_file(repo, "src/café.cpp", "int cafe() { return 1; }\n", "Add non-ASCII src")

            payload = build_diff_context(repo, base_sha, merge_sha)

            self.assertTrue(payload.touches_src)
            self.assertEqual(payload.changed_files, ("doc/über.md", "src/café.cpp"))
            self.assertIn("src/café.cpp", payload.diff_stat)
            self.assertIn("src/café.cpp", payload.diff)
            self.assertNotIn("\\303", payload.diff_stat)
            self.assertNotIn('"src/caf', payload.diff_stat)

    def test_isolated_git_env_blocks_git_config_system_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evil_sys = root / "evil_system.gitconfig"
            evil_sys.write_text("[core]\n\thooksPath = /evil/hooks\n[user]\n\tname = Attacker\n", encoding="utf-8")

            proc = run_git(
                ["config", "--list", "--show-origin"],
                cwd=root,
                env={
                    "PATH": isolated_git_env()["PATH"],
                    "GIT_CONFIG_SYSTEM": str(evil_sys),
                },
            )
            self.assertEqual(
                proc.stdout.splitlines(),
                [
                    "command line:\tcore.fsmonitor=false",
                    "command line:\tcore.hookspath=/dev/null",
                ],
            )

    def test_config_rejects_url_userinfo_and_ntfy_query_fragment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid_ntfy = "https://ntfy.example.com"
            valid_api = "https://api.deepseek.com/v1/chat/completions"
            bad_cases = [
                ("ntfy_userpass", "https://user:secret@ntfy.example.com", valid_api),
                ("ntfy_useronly", "https://user@ntfy.example.com", valid_api),
                ("ntfy_query", "https://ntfy.example.com?foo=bar", valid_api),
                ("ntfy_fragment", "https://ntfy.example.com#frag", valid_api),
                ("ntfy_bare_q", "https://ntfy.example.com?", valid_api),
                ("ntfy_bare_hash", "https://ntfy.example.com#", valid_api),
                ("api_userpass", valid_ntfy, "https://user:secret@api.deepseek.com/v1/chat/completions"),
                ("api_useronly", valid_ntfy, "https://user@api.deepseek.com/v1/chat/completions"),
            ]
            for idx, (label, ntfy_url, api_url) in enumerate(bad_cases):
                with self.subTest(label=label):
                    cfg_path = root / f"bad_{idx}.toml"
                    cfg_path.write_text(
                        _BASE_TOML.format(ntfy_url=ntfy_url, api_url=api_url).lstrip(),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError):
                        load_config(cfg_path)

    def test_file_lock_blocking_timeout_and_eventual_acquire(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "review.lock"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(_SRC_DIR)
            child_code = (
                "import sys, time; from pathlib import Path; "
                "from bitcoin_review_bot.lock import FileLock; "
                "lock = FileLock(Path(sys.argv[1]), blocking=False).acquire(); "
                "print('LOCKED', flush=True); "
                "time.sleep(0.45); "
                "lock.release()"
            )
            with subprocess.Popen(
                [sys.executable, "-c", child_code, str(lock_path)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
            ) as proc:
                try:
                    assert proc.stdout is not None
                    self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
                    with self.assertRaises(LockBusyError):
                        FileLock(lock_path, blocking=True, timeout_s=0.12, poll_interval_s=0.02).acquire()

                    with FileLock(lock_path, blocking=True, timeout_s=2.0, poll_interval_s=0.02):
                        pass
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

            # Mocked POSIX blocking=True timed-wait retry + timeout branches
            posix_lock_path = Path(td) / "posix_timed.lock"
            attempts = {"n": 0}

            def _flock_retry(_fd: int, flags: int) -> None:
                if flags == (2 | 4):
                    attempts["n"] += 1
                    if attempts["n"] <= 2:
                        raise BlockingIOError(errno.EAGAIN, "busy")

            fake_fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=_flock_retry)
            with (
                mock.patch("bitcoin_review_bot.lock._is_windows", return_value=False),
                mock.patch.dict(sys.modules, {"fcntl": fake_fcntl}),
                mock.patch("bitcoin_review_bot.lock.time.sleep") as mock_sleep,
            ):
                with FileLock(posix_lock_path, blocking=True, timeout_s=1.0, poll_interval_s=0.01):
                    pass
                self.assertEqual(attempts["n"], 3)
                self.assertEqual(mock_sleep.call_count, 2)

            fake_fcntl_busy = SimpleNamespace(
                LOCK_EX=2,
                LOCK_NB=4,
                LOCK_UN=8,
                flock=mock.Mock(side_effect=BlockingIOError(errno.EAGAIN, "busy")),
            )
            with (
                mock.patch("bitcoin_review_bot.lock._is_windows", return_value=False),
                mock.patch.dict(sys.modules, {"fcntl": fake_fcntl_busy}),
                mock.patch("bitcoin_review_bot.lock.time.monotonic", side_effect=[100.0, 100.05, 100.2]),
                mock.patch("bitcoin_review_bot.lock.time.sleep"),
            ):
                with self.assertRaises(LockBusyError):
                    FileLock(posix_lock_path, blocking=True, timeout_s=0.1, poll_interval_s=0.01).acquire()

    def test_ntfy_chunked_sse_stream_302_redirect_refusal_and_oversized_line_recovery(self) -> None:
        # 1. Live HTTP/1.1 Transfer-Encoding: chunked SSE stream
        def _chunk(data: bytes) -> bytes:
            return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"

        class _ChunkedHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(_chunk(b'event: open\ndata: {"event":"open"}\n\n'))
                self.wfile.write(_chunk(b'event: message\ndata: {"event":"message"}\n\n'))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

            def log_message(self, *args: object) -> None:
                return None

        srv_chunked = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ChunkedHandler)
        srv_chunked.daemon_threads = True
        t_chunked = threading.Thread(target=srv_chunked.serve_forever, daemon=True)
        t_chunked.start()
        try:
            wakeups: list[str] = []
            cfg = NtfyConfig(
                url=f"http://127.0.0.1:{srv_chunked.server_address[1]}",
                topic="chunked-topic",
                token_env="",
                socket_timeout_s=5.0,
            )
            sub = NtfySubscriber(cfg, on_wakeup=lambda: wakeups.append("woke"))
            self.assertTrue(sub.listen_once())
            self.assertEqual(wakeups, ["woke"])
        finally:
            srv_chunked.shutdown()
            srv_chunked.server_close()
            t_chunked.join(timeout=2)

        # 2. 302 redirect refusal (never contacts trap, never leaks NTFY_TOKEN in run_forever)
        trap_hits: list[str] = []

        class _TrapHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                trap_hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return None

        srv_trap = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrapHandler)
        srv_trap.daemon_threads = True
        t_trap = threading.Thread(target=srv_trap.serve_forever, daemon=True)
        t_trap.start()
        trap_url = f"http://127.0.0.1:{srv_trap.server_address[1]}/steal"

        mode_state = {"reqs": 0}

        class _RedirectAndRecoverHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                mode_state["reqs"] += 1
                if self.path.startswith("/redir/"):
                    self.send_response(302)
                    self.send_header("Location", trap_url)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if mode_state["reqs"] == 1:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"data: " + (b"X" * 40) + b"\n")
                    self.wfile.flush()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"event: message\ndata: recovered\n\n")
                self.wfile.flush()

            def log_message(self, *args: object) -> None:
                return None

        srv_main = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectAndRecoverHandler)
        srv_main.daemon_threads = True
        t_main = threading.Thread(target=srv_main.serve_forever, daemon=True)
        t_main.start()
        try:
            base = f"http://127.0.0.1:{srv_main.server_address[1]}"
            sub_302 = NtfySubscriber(
                NtfyConfig(
                    url=base,
                    topic="redir",
                    token_env="NTFY_T5_TOK",
                    socket_timeout_s=5.0,
                    reconnect_initial_s=0.05,
                    reconnect_max_s=0.1,
                ),
            )
            with mock.patch.dict(os.environ, {"NTFY_T5_TOK": "ntfy_t5_secret_xyz"}, clear=False):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    sub_302.listen_once()
                self.assertEqual(ctx.exception.code, 302)
                ctx.exception.close()
            self.assertEqual(trap_hits, [])

            # Also test run_forever() 302 handling + token redaction when stopping on 2nd attempt
            stderr_302 = io.StringIO()
            stop_302 = threading.Event()
            sub_302_loop = NtfySubscriber(
                NtfyConfig(
                    url=base,
                    topic="redir",
                    token_env="NTFY_T5_TOK",
                    socket_timeout_s=5.0,
                    reconnect_initial_s=0.02,
                    reconnect_max_s=0.05,
                ),
                stop_event=stop_302,
            )
            orig_wait = stop_302.wait

            def _stop_after_first_wait(timeout: float | None = None) -> bool:
                stop_302.set()
                return orig_wait(0)

            with (
                mock.patch.dict(os.environ, {"NTFY_T5_TOK": "ntfy_t5_secret_xyz"}, clear=False),
                mock.patch.object(stop_302, "wait", side_effect=_stop_after_first_wait),
                mock.patch("sys.stderr", stderr_302),
            ):
                sub_302_loop.run_forever()
            self.assertEqual(trap_hits, [])
            self.assertIn("302", stderr_302.getvalue())
            self.assertNotIn("ntfy_t5_secret_xyz", stderr_302.getvalue())

            # 3. Oversized SSE line recovery via run_forever()
            mode_state["reqs"] = 0
            recovered: list[str] = []
            stop_rec = threading.Event()
            stderr_rec = io.StringIO()

            def _on_wake() -> None:
                recovered.append("ok")
                stop_rec.set()

            sub_rec = NtfySubscriber(
                NtfyConfig(
                    url=base,
                    topic="oversize",
                    token_env="",
                    socket_timeout_s=5.0,
                    reconnect_initial_s=0.02,
                    reconnect_max_s=0.05,
                ),
                on_wakeup=_on_wake,
                stop_event=stop_rec,
                max_line_bytes=16,
            )
            with mock.patch("sys.stderr", stderr_rec):
                sub_rec.run_forever()
            self.assertEqual(recovered, ["ok"])
            self.assertGreaterEqual(mode_state["reqs"], 2)
            self.assertIn("MAX_LINE_BYTES", stderr_rec.getvalue())
        finally:
            srv_main.shutdown()
            srv_main.server_close()
            t_main.join(timeout=2)
            srv_trap.shutdown()
            srv_trap.server_close()
            t_trap.join(timeout=2)

    def test_provider_stage_rejects_stubborn_tool_calls_on_nudge_and_deepseek_missing_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            work = Path(tmp) / "work"
            repo.mkdir()
            work.mkdir()

            stubborn = _StubbornToolProvider(
                [
                    TurnResult(text="", tool_calls=[ToolCall(id="c1", name="list_dir", args={})]),
                    # Final nudge (allow_tools=False) returns tool_calls + empty text
                    TurnResult(text="   ", tool_calls=[ToolCall(id="c2", name="read_file", args={"path": "x"})]),
                ]
            )
            with mock.patch("bitcoin_review_bot.providers.base.execute_tool", return_value="ok") as spy_tool:
                with self.assertRaises(RuntimeError) as ctx:
                    run_provider_stage(
                        stubborn,
                        repo_root=repo,
                        system_prompt="sys",
                        user_content="usr",
                        max_rounds=1,
                        stage_label="Audit A",
                    )
            self.assertIn("empty final review", str(ctx.exception))
            self.assertEqual(stubborn.allow_tools_history, [True, False])
            # Only round 1 (allow_tools=True) executed tools; final nudge round must NOT execute tools
            self.assertEqual(spy_tool.call_count, 1)

            req = StageRequest(
                stage_name="Audit A",
                mode="audit",
                system_prompt="sys",
                user_content="usr",
                repo_root=repo,
                work_dir=work,
                max_rounds=5,
                soft_timeout_s=10.0,
                hard_timeout_s=20.0,
            )

            no_url_backend = DeepSeekApiBackend(
                "compat",
                BackendConfig(name="compat", kind="openai_compat", model="qwen", api_url="", api_key_env="K"),
            )
            res_no_url = no_url_backend.run_stage(req)
            self.assertFalse(res_no_url.ok)
            self.assertIn("missing api_url", res_no_url.error)

            no_model_backend = DeepSeekApiBackend(
                "compat",
                BackendConfig(
                    name="compat",
                    kind="openai_compat",
                    model="",
                    api_url="https://llm.example.com/v1/chat/completions",
                    api_key_env="K",
                ),
            )
            res_no_model = no_model_backend.run_stage(req)
            self.assertFalse(res_no_model.ok)
            self.assertIn("missing model", res_no_model.error)

            # TimeoutExpired cleanup kills child and calls communicate()
            fake_proc = mock.MagicMock()
            fake_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd=["python"], timeout=20.0),
                ("", ""),
            ]
            ds_backend = DeepSeekApiBackend(
                "ds",
                BackendConfig(
                    name="ds",
                    kind="deepseek_api",
                    model="deepseek-chat",
                    api_url="https://api.deepseek.com/chat/completions",
                    api_key_env="DEEPSEEK_API_KEY",
                ),
            )
            with (
                mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-test-timeout"}, clear=False),
                mock.patch("bitcoin_review_bot.backends.deepseek_api.subprocess.Popen", return_value=fake_proc),
            ):
                res_to = ds_backend.run_stage(req)
            self.assertFalse(res_to.ok)
            self.assertIn("hard timeout", res_to.error)
            fake_proc.kill.assert_called_once()
            self.assertEqual(fake_proc.communicate.call_count, 2)

    def test_github_rest_update_pr_labels_fails_fast_on_401_and_refuses_302_redirect(self) -> None:
        # 1. REST update_pr_labels fails fast on 401 and 403 without calling ensure_label
        for code, reason in ((401, "Unauthorized"), (403, "Forbidden")):
            with self.subTest(code=code):
                err = urllib.error.HTTPError(
                    "https://api.github.com/repos/o/r/issues/1/labels",
                    code,
                    reason,
                    Message(),
                    io.BytesIO(json.dumps({"message": reason}).encode("utf-8")),
                )
                fake_opener = mock.MagicMock()
                fake_opener.open.side_effect = [err]
                with (
                    mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_t5"}, clear=False),
                    mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
                    mock.patch("urllib.request.build_opener", return_value=fake_opener),
                ):
                    client = GitHubClient("o/r")
                    with self.assertRaises(GitHubClientError) as ctx:
                        client.update_pr_labels(1, add=["audited", "help wanted"])
                self.assertIn(str(code), str(ctx.exception))
                self.assertEqual(fake_opener.open.call_count, 1)

        # 2. _NoRedirectHandler refuses live 302 redirect without contacting trap or leaking GH_TOKEN
        trap_requests: list[dict[str, str]] = []

        class _TrapHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                trap_requests.append({k: v for k, v in self.headers.items()})
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return None

        srv_trap = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrapHandler)
        srv_trap.daemon_threads = True
        t_trap = threading.Thread(target=srv_trap.serve_forever, daemon=True)
        t_trap.start()
        trap_url = f"http://127.0.0.1:{srv_trap.server_address[1]}/steal"

        class _RedirHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.send_response(302)
                self.send_header("Location", trap_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return None

        srv_redir = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirHandler)
        srv_redir.daemon_threads = True
        t_redir = threading.Thread(target=srv_redir.serve_forever, daemon=True)
        t_redir.start()
        try:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv_redir.server_address[1]}/repos/o/r/issues/1/labels",
                data=b"{}",
                headers={"Authorization": "Bearer ghp_secret_t5"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx302:
                opener.open(req, timeout=5)
            self.assertEqual(ctx302.exception.code, 302)
            ctx302.exception.close()
            self.assertEqual(trap_requests, [])

            # Also verify GitHubClient._rest_request installs _NoRedirectHandler and raises GitHubClientError on 302
            orig_build_opener = urllib.request.build_opener

            def _proxy_opener(*handlers: object) -> urllib.request.OpenerDirector:
                self.assertTrue(any(isinstance(h, _NoRedirectHandler) for h in handlers))
                # Use plain HTTPHandler for local test server while keeping _NoRedirectHandler
                no_redir = [h for h in handlers if isinstance(h, _NoRedirectHandler)]
                return orig_build_opener(*no_redir)

            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_t5"}, clear=False),
                mock.patch("urllib.request.build_opener", side_effect=_proxy_opener),
                mock.patch.object(
                    GitHubClient,
                    "_rest_base_url",
                    return_value=f"http://127.0.0.1:{srv_redir.server_address[1]}",
                ),
            ):
                with self.assertRaises(GitHubClientError) as gh_ctx:
                    GitHubClient("o/r")._rest_request("POST", "/repos/o/r/issues/1/labels", "ghp_secret_t5", payload={})
            self.assertIn("302", str(gh_ctx.exception))
            self.assertNotIn("ghp_secret_t5", str(gh_ctx.exception))
            self.assertEqual(trap_requests, [])
        finally:
            srv_redir.shutdown()
            srv_redir.server_close()
            t_redir.join(timeout=2)
            srv_trap.shutdown()
            srv_trap.server_close()
            t_trap.join(timeout=2)

    def test_tools_windows_reserved_names_ads_dotgit_case_single_file_regex_and_huge_start_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / ".Git").mkdir()
            (repo / ".Git" / "HEAD").write_text("ref: refs/heads/master\n", encoding="utf-8")
            (repo / "src" / "one.cpp").write_text(
                "int foo_1 = 10;\nint bar = 20;\nint foo_42 = 30;\n",
                encoding="utf-8",
            )

            for bad_name in ("NUL", "src/NUL", "src/one.cpp:stream"):
                with self.subTest(bad_name=bad_name):
                    out = execute_tool(repo, "read_file", {"path": bad_name})
                    self.assertTrue(out.startswith("Error:"), msg=out)

            for ads_path in ("src/one.cpp:stream", "src/one.cpp::$DATA", "src:secret", ".git:secret"):
                with self.subTest(ads_path=ads_path):
                    with self.assertRaises(ValueError):
                        resolve_repo_path(repo, ads_path)

            if os.name == "nt":
                with open(f"{repo / 'src' / 'one.cpp'}:secret", "w", encoding="utf-8") as fh:
                    fh.write("FILE_ADS_SECRET\n")
                with open(f"{repo / 'src'}:secret", "w", encoding="utf-8") as fh:
                    fh.write("SRCDIR_ADS_SECRET\n")
                with open(f"{repo / '.git'}:secret", "w", encoding="utf-8") as fh:
                    fh.write("DOTGIT_ADS_SECRET\n")

            for ads_target, needle in (
                ("src/one.cpp:secret", "ADS_SECRET"),
                ("src:secret", "ADS_SECRET"),
                (".git:secret", "ADS_SECRET"),
                ("src/one.cpp::$DATA", "foo_1"),
            ):
                for tool_name, tool_args in (
                    ("read_file", {"path": ads_target}),
                    ("grep_code", {"pattern": needle, "path": ads_target}),
                    ("grep_code", {"pattern": r"ADS_SECRET|foo_\d+", "regex": True, "path": ads_target}),
                    ("list_dir", {"path": ads_target}),
                ):
                    with self.subTest(ads_target=ads_target, tool_name=tool_name, tool_args=tool_args):
                        out = execute_tool(repo, tool_name, tool_args)
                        self.assertTrue(out.startswith("Error:"), msg=out)
                        self.assertIn("Colons", out, msg=out)

            with self.assertRaises(ValueError):
                resolve_repo_path(repo, ".Git/HEAD")

            grep_single = tool_grep_code(repo, {"pattern": r"foo_\d+", "regex": True, "path": "src/one.cpp"})
            self.assertEqual(grep_single, "src/one.cpp:1:int foo_1 = 10;\nsrc/one.cpp:3:int foo_42 = 30;")

            huge_out = tool_read_file(repo, {"path": "src/one.cpp", "start_line": 10**100})
            self.assertIn("past EOF", huge_out)

    def test_prompt_tiny_max_chars_and_triage_punctuation_boundaries(self) -> None:
        stats = format_stats_table("Audit A", "deepseek-chat", TokenUsage(prompt=10, total=10), 1.0, 1)
        out = assemble_review_markdown("Hello world " * 50, stats, max_chars=250)
        self.assertLessEqual(len(out), 250)

        self.assertTrue(detect_help_wanted("6. Verdict\nTriage: help-wanted."))
        self.assertTrue(detect_help_wanted("6. Verdict\nTriage: help-wanted!"))
        self.assertTrue(detect_help_wanted("6. Verdict\nTriage: help-wanted, follow-up"))
        self.assertFalse(detect_help_wanted("6. Verdict\nTriage: help-wanted-ish"))
        self.assertFalse(detect_help_wanted("6. Verdict\nTriage: help-wanted_2"))


if __name__ == "__main__":
    unittest.main()
