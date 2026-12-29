"""Tests for companion HTTP API server, auth modes, validation, and concurrency."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker.git_sync import GitCloneManager
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import (
    MAX_CONCURRENT_CONNECTIONS,
    MAX_REQUEST_BYTES,
    WorkerConfig,
    WorkerHTTPServer,
    build_server,
    normalize_ip,
    parse_args,
    serve_until_stopped,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer

try:
    from test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl
except ImportError:
    from tests.test_git_sync import _create_local_repo, _sandbox_safe_file_transport
    from tests.test_rag_engine import _make_fake_mutant_rag, _write_bugs_jsonl


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        req_headers = dict(headers or {})
        if body is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


class _BlockingStaticAnalyzer(StaticAnalyzer):
    """Test analyzer tracking overlapping execution inside clone_lock()."""

    def __init__(self, delay_s: float = 0.1) -> None:
        self.delay_s = delay_s
        self.active = 0
        self.max_concurrent = 0
        self._guard = threading.Lock()

    def analyze(self, repo_path, base_sha, head_sha, *, pr_meta=None):
        with self._guard:
            self.active += 1
            self.max_concurrent = max(self.max_concurrent, self.active)
        try:
            time.sleep(self.delay_s)
            return {
                "analysis_complete": True,
                "analysis_limitations": [],
                "warnings": [],
                "file_counts_by_class": {"production_cpp": 1},
                "has_prod_cpp_changes": True,
                "changed_prod_functions_count": 1,
                "changed_functions": [
                    {
                        "file": "src/validation.cpp",
                        "name": "ConnectBlock",
                        "short_name": "ConnectBlock",
                        "enclosing_scope": "",
                        "kind": "function_definition",
                        "start_line": 1,
                        "end_line": 3,
                        "changed_lines": [1],
                        "rpc_name": "",
                        "snippet": "int ConnectBlock() { return 2; }",
                    }
                ],
                "affected_classes": [],
                "changed_string_literals": [],
                "candidate_tests": {"unit": [], "functional": [], "fuzz": []},
                "unattributed_changes": [],
            }
        finally:
            with self._guard:
                self.active -= 1


class TestWorkerServer(unittest.TestCase):
    def test_normalize_ip_ipv4_mapped(self) -> None:
        self.assertEqual(normalize_ip("::ffff:127.0.0.1"), "127.0.0.1")
        self.assertEqual(normalize_ip("::ffff:10.0.3.1"), "10.0.3.1")
        self.assertEqual(normalize_ip("0:0:0:0:0:0:0:1"), "::1")

    def test_bearer_auth_health_analyze_and_reindex(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, _pr_sha = _create_local_repo(root)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)

            token_file = root / "credentials.json"
            secret_token = "super-secret-worker-token-123456"
            token_file.write_text(json.dumps({"apiKey": secret_token}), encoding="utf-8")

            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                token_file=token_file,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                allow_local_repos=True,
            )
            rag = RagEngine(
                cfg.rag_index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            sa = _BlockingStaticAnalyzer(delay_s=0.05)

            server = build_server(
                cfg,
                git_manager=gm,
                static_analyzer=sa,
                rag_engine=rag,
                start_rag=False,
            )
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(
                target=serve_until_stopped,
                args=(server,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            t.start()
            try:
                with _sandbox_safe_file_transport(upstream, _pr_sha):
                    auth_hdr = {"Authorization": f"Bearer {secret_token}"}

                    # 1. Missing/wrong auth -> 401
                    code, body = _http_call(port, "GET", "/v1/health")
                    self.assertEqual(code, 401)
                    self.assertEqual(body, {"error": "unauthorized"})

                    code, _ = _http_call(
                        port,
                        "GET",
                        "/v1/health",
                        headers={"Authorization": "Bearer wrong-token"},
                    )
                    self.assertEqual(code, 401)

                    # 2. Health while idle -> 503
                    code, body = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                    self.assertEqual(code, 503)
                    self.assertFalse(body["ready"])
                    self.assertEqual(body["status"], "indexing")

                    # 3. /v1/analyze with rag while not ready -> 503
                    analyze_payload = {
                        "repo_url": upstream.as_uri(),
                        "base_sha": base_sha,
                        "head_sha": head_sha,
                        "pr_number": 10,
                        "pr_title": "Test PR",
                        "suites": ["static", "rag"],
                        "rag_top_k": 3,
                    }
                    code, body = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps(analyze_payload).encode("utf-8"),
                    )
                    self.assertEqual(code, 503)

                    # 4. /v1/analyze with suites=["static"] only works even before RAG is ready
                    code, body = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps({**analyze_payload, "suites": ["static"]}).encode("utf-8"),
                    )
                    self.assertEqual(code, 200)
                    self.assertIsNotNone(body["static"])
                    self.assertIsNone(body["rag"])

                    # 5. Trigger /v1/reindex synchronously -> 200 ok, then /v1/health -> 200 ready
                    code, body = _http_call(
                        port,
                        "POST",
                        "/v1/reindex",
                        headers=auth_hdr,
                        body=json.dumps({"async": False}).encode("utf-8"),
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(body["status"], "ok")

                    code, body = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                    self.assertEqual(code, 200)
                    self.assertTrue(body["ready"])
                    self.assertTrue(body["clone"]["present"])
                    self.assertIsInstance(body.get("build"), dict)
                    self.assertRegex(body["build"].get("src_sha", ""), r"^[0-9a-f]{12}$")
                    self.assertIn("git_sha", body["build"])
                    self.assertIn("built_at", body["build"])

                    # 5b. Authenticated GET /v1/health?minimal=1 skips dynamic_manager.status()
                    with unittest.mock.patch.object(
                        server.dynamic_manager,
                        "status",
                        side_effect=AssertionError("dynamic_manager.status must not be called for ?minimal=1"),
                    ):
                        code_min, body_min = _http_call(port, "GET", "/v1/health?minimal=1", headers=auth_hdr)
                    self.assertEqual(code_min, 200)
                    self.assertEqual(
                        body_min,
                        {"status": "ok", "ready": True, "rag": {"state": "ready", "error": ""}},
                    )
                    self.assertNotIn("dynamic", body_min)
                    self.assertNotIn("build", body_min)
                    self.assertNotIn("version", body_min)

                    # 6. Full static + rag analyze
                    code, body = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps(analyze_payload).encode("utf-8"),
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(body["schema_version"], "1.0")
                    self.assertEqual(body["static"]["changed_prod_functions_count"], 1)
                    self.assertTrue(body["rag"]["enabled"])
                    self.assertGreaterEqual(len(body["rag"]["matches"]), 1)

                    # 7. Validation errors: unsupported suite, bad SHA, bad URL, > 64KB
                    code, body = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps({**analyze_payload, "suites": ["static", "fuzz"]}).encode(
                            "utf-8"
                        ),
                    )
                    self.assertEqual(code, 400)
                    self.assertEqual(body["supported_suites"], ["static", "rag"])

                    code, _ = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps({**analyze_payload, "base_sha": "short"}).encode("utf-8"),
                    )
                    self.assertEqual(code, 400)

                    code, _ = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps({**analyze_payload, "repo_url": "ext::evil"}).encode("utf-8"),
                    )
                    self.assertEqual(code, 400)

                    oversized = b'{"pad":"' + (b"x" * (MAX_REQUEST_BYTES + 10)) + b'"}'
                    code, _ = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=oversized,
                    )
                    self.assertEqual(code, 413)

                    # 8. Concurrent requests serialize across clone_lock()
                    results: list[int] = []

                    def run_req() -> None:
                        c, _b = _http_call(
                            port,
                            "POST",
                            "/v1/analyze",
                            headers=auth_hdr,
                            body=json.dumps(analyze_payload).encode("utf-8"),
                        )
                        results.append(c)

                    threads = [threading.Thread(target=run_req) for _ in range(3)]
                    for th in threads:
                        th.start()
                    for th in threads:
                        th.join(timeout=15.0)
                    self.assertEqual(results, [200, 200, 200])
                    self.assertEqual(sa.max_concurrent, 1)

                    # 9. Bearer token redaction on error paths & NaN/Infinity timeout_s rejection
                    code, err_ana = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps({**analyze_payload, "repo_url": f"ext::{secret_token}"}).encode("utf-8"),
                    )
                    self.assertEqual(code, 400)
                    self.assertNotIn(secret_token, err_ana["error"])
                    self.assertIn("[REDACTED]", err_ana["error"])

                    code, err_dyn = _http_call(
                        port,
                        "POST",
                        "/v1/dynamic/jobs",
                        headers=auth_hdr,
                        body=json.dumps(
                            {
                                "repo_url": f"ext::{secret_token}",
                                "base_sha": base_sha,
                                "head_sha": head_sha,
                                "suites": ["ctest_all"],
                            }
                        ).encode("utf-8"),
                    )
                    self.assertEqual(code, 400)
                    self.assertNotIn(secret_token, err_dyn["error"])
                    self.assertIn("[REDACTED]", err_dyn["error"])

                    from unittest import mock
                    from bitcoin_audit_worker.dynamic_runner import DynamicConflictError

                    with mock.patch.object(
                        server.dynamic_manager,
                        "start_warmup",
                        side_effect=DynamicConflictError(f"busy token {secret_token}"),
                    ):
                        code, err_wu = _http_call(port, "POST", "/v1/dynamic/warmup", headers=auth_hdr, body=b"{}")
                    self.assertEqual(code, 409)
                    self.assertNotIn(secret_token, err_wu["error"])
                    self.assertIn("[REDACTED]", err_wu["error"])

                    for bad_t in ("NaN", "Infinity", "-Infinity"):
                        raw_eval = (
                            f'{{"head_sha": "{head_sha}", "mode": "fuzz_inputs", '
                            f'"target": "tx_pool", "timeout_s": {bad_t}, "payload_b64": "eA=="}}'
                        ).encode("utf-8")
                        code, err_ev = _http_call(
                            port,
                            "POST",
                            "/v1/dynamic/eval-harness",
                            headers=auth_hdr,
                            body=raw_eval,
                        )
                        self.assertEqual(code, 400)
                        self.assertIn("timeout_s", err_ev["error"])
            finally:
                stop.set()
                t.join(timeout=5.0)

    def test_proxy_mode_trusts_loopback_and_fails_closed_when_bearer_unconfigured(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)

            # Proxy mode trusts 127.0.0.1 without Bearer token.
            cfg_proxy = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="proxy",
                gateway_ip="10.0.3.1",
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
            )
            rag = RagEngine(
                cfg_proxy.rag_index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            server = build_server(cfg_proxy, rag_engine=rag, start_rag=False)
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(
                target=serve_until_stopped,
                args=(server,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            t.start()
            try:
                code, body = _http_call(port, "GET", "/v1/health")
                self.assertEqual(code, 200)
                self.assertTrue(body["ready"])
                self.assertNotIn("build", body)
                self.assertNotIn("version", body)
            finally:
                stop.set()
                t.join(timeout=5.0)

            # Bearer mode with NO configured token fails closed (401).
            cfg_no_token = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                clone_dir=root / "clone2",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
            )
            server2 = build_server(cfg_no_token, rag_engine=rag, start_rag=False)
            port2 = server2.server_address[1]
            stop2 = threading.Event()
            t2 = threading.Thread(
                target=serve_until_stopped,
                args=(server2,),
                kwargs={"stop_event": stop2, "install_signals": False},
                daemon=True,
            )
            t2.start()
            try:
                code, _ = _http_call(
                    port2,
                    "GET",
                    "/v1/health",
                    headers={"Authorization": "Bearer anything"},
                )
                self.assertEqual(code, 401)
            finally:
                stop2.set()
                t2.join(timeout=5.0)

    def test_analyze_patch_text_applies_cleans_clone_and_advertises_capability(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, _pr_sha = _create_local_repo(root)
            patch_proc = subprocess.run(
                ["git", "diff", f"{base_sha}..{head_sha}"],
                cwd=str(upstream),
                capture_output=True,
                text=True,
                check=True,
            )
            patch_text = patch_proc.stdout
            self.assertTrue(bool(patch_text.strip()))

            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)

            observed_calls: list[tuple[str, str, str]] = []

            class _RecordingStaticAnalyzer(StaticAnalyzer):
                def analyze(self, repo_path, b_sha, h_sha, *, pr_meta=None):  # noqa: ANN001
                    diff_out = subprocess.run(
                        ["git", "diff", f"{b_sha}..{h_sha}"],
                        cwd=str(repo_path),
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout
                    observed_calls.append((b_sha, h_sha, diff_out))
                    return _BlockingStaticAnalyzer(delay_s=0.0).analyze(repo_path, b_sha, h_sha, pr_meta=pr_meta)

            token = "patch-test-token"
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                api_key=token,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                allow_local_repos=True,
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            server = build_server(
                cfg,
                git_manager=gm,
                static_analyzer=_RecordingStaticAnalyzer(),
                rag_engine=rag,
                start_rag=False,
            )
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(
                target=serve_until_stopped,
                args=(server,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            t.start()
            auth_hdr = {"Authorization": f"Bearer {token}"}
            try:
                with _sandbox_safe_file_transport(upstream, _pr_sha):
                    code, health = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                    self.assertEqual(code, 200)
                    self.assertIn("analyze_patch", health.get("capabilities", []))
                    self.assertIn("worker_log_summary", health.get("capabilities", []))

                    # Apply patch_text on base_sha..base_sha -> analyzes patched commit and resets clone afterward
                    code, res = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps(
                            {
                                "repo_url": upstream.as_uri(),
                                "base_sha": base_sha,
                                "head_sha": base_sha,
                                "patch_text": patch_text,
                            }
                        ).encode("utf-8"),
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(res["patch_applied"])
                    self.assertEqual(len(observed_calls), 1)
                    self.assertEqual(observed_calls[0][0], base_sha)
                    self.assertNotEqual(observed_calls[0][1], base_sha)
                    self.assertTrue(bool(observed_calls[0][2].strip()))

                    # Verify /data/clone was cleanly reset back to base_sha
                    clone_head = subprocess.run(
                        ["git", "rev-parse", "HEAD"],
                        cwd=str(cfg.clone_dir),
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout.strip().lower()
                    self.assertEqual(clone_head, base_sha.lower())
                    clone_status = subprocess.run(
                        ["git", "status", "--porcelain"],
                        cwd=str(cfg.clone_dir),
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout.strip()
                    self.assertEqual(clone_status, "")

                    # Corrupt patch returns 400 and leaves clone clean
                    code, bad = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers=auth_hdr,
                        body=json.dumps(
                            {
                                "repo_url": upstream.as_uri(),
                                "base_sha": base_sha,
                                "head_sha": base_sha,
                                "patch_text": "diff --git a/no_such_file.cpp b/no_such_file.cpp\n--- a/no_such_file.cpp\n+++ b/no_such_file.cpp\n@@ -1 +1 @@\n-foo\n+bar\n",
                            }
                        ).encode("utf-8"),
                    )
                    self.assertEqual(code, 400)
                    self.assertIn("patch_text failed to apply", bad.get("error", ""))
            finally:
                stop.set()
                t.join(timeout=5.0)

    def test_send_json_ignores_client_disconnect(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        from bitcoin_audit_worker.server import WorkerRequestHandler

        for exc_cls in (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            handler = WorkerRequestHandler.__new__(WorkerRequestHandler)
            handler.server = SimpleNamespace(_resolved_token=lambda: None)
            handler.send_response = mock.MagicMock()
            handler.send_header = mock.MagicMock()
            handler.end_headers = mock.MagicMock()
            handler.wfile = SimpleNamespace(write=mock.MagicMock(side_effect=exc_cls("peer closed")))
            handler.connection = SimpleNamespace(shutdown=mock.MagicMock())
            # Must swallow client disconnect cleanly without raising or shutting down an already-closed peer
            handler._send_json(200, {"ready": True})
            handler.connection.shutdown.assert_not_called()

    def test_analyze_returns_503_busy_when_clone_lock_held(self) -> None:
        from unittest import mock

        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="proxy",
                api_key="busy-lock-token",
                gateway_ip="10.0.3.1",
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            server = build_server(cfg, git_manager=gm, rag_engine=rag, start_rag=False)
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(
                target=serve_until_stopped,
                args=(server,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            t.start()
            held = threading.Event()
            release = threading.Event()

            def hold_clone() -> None:
                with gm.clone_lock():
                    held.set()
                    release.wait(timeout=5.0)

            holder = threading.Thread(target=hold_clone, daemon=True)
            holder.start()
            try:
                self.assertTrue(held.wait(timeout=2.0))
                with mock.patch("bitcoin_audit_worker.server.ANALYZE_CLONE_LOCK_TIMEOUT_S", 0.05):
                    code, body = _http_call(
                        port,
                        "POST",
                        "/v1/analyze",
                        headers={"Authorization": "Bearer busy-lock-token"},
                        body=json.dumps(
                            {
                                "repo_url": "https://github.com/bitcoin/bitcoin.git",
                                "base_sha": "a" * 40,
                                "head_sha": "b" * 40,
                                "suites": ["static"],
                            }
                        ).encode("utf-8"),
                    )
                self.assertEqual(code, 503)
                self.assertEqual(body.get("status"), "busy")
                self.assertTrue(body.get("retryable"))
            finally:
                release.set()
                holder.join(timeout=5.0)
                stop.set()
                t.join(timeout=5.0)

    def test_build_server_and_main_wire_worker_log_ring_buffer(self) -> None:
        import logging
        from unittest import mock
        from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer
        from bitcoin_audit_worker.server import main

        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            rag = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            rag.start(async_=False)
            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="proxy",
                dynamic_enabled=False,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
            )
            lb = WorkerLogRingBuffer()
            server = build_server(
                cfg,
                rag_engine=rag,
                log_buffer=lb,
                start_rag=False,
            )
            try:
                self.assertIs(server.dynamic_manager.log_buffer, lb)
                self.assertIs(server.dynamic_manager.runner.log_buffer, lb)
            finally:
                server.dynamic_manager.shutdown()
                server.server_close()

        # Verify main() instantiates WorkerLogRingBuffer, sets formatter, attaches to root logger, and passes to build_server
        root_logger = logging.getLogger()
        before_handlers = set(id(h) for h in root_logger.handlers)
        captured: dict[str, object] = {}

        def fake_build_server(cfg_arg, **kwargs):
            captured["cfg"] = cfg_arg
            captured["kwargs"] = kwargs
            return mock.MagicMock()

        try:
            with (
                mock.patch("bitcoin_audit_worker.server.build_server", side_effect=fake_build_server),
                mock.patch("bitcoin_audit_worker.server.serve_until_stopped"),
            ):
                rc = main(["--host", "127.0.0.1", "--port", "0", "--no-dynamic-enabled"])
            self.assertEqual(rc, 0)
            passed_buf = captured["kwargs"]["log_buffer"]  # type: ignore[index]
            self.assertIsInstance(passed_buf, WorkerLogRingBuffer)
            self.assertIn(passed_buf, root_logger.handlers)
            self.assertIsNotNone(passed_buf.formatter)
            self.assertEqual(
                passed_buf.formatter._fmt,
                "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            )
        finally:
            for h in list(root_logger.handlers):
                if id(h) not in before_handlers:
                    root_logger.removeHandler(h)

    def test_worker_config_defaults_and_parse_args_env_cli_overrides(self) -> None:
        from unittest import mock

        # 1. WorkerConfig defaults & to_dynamic_config() propagation
        wcfg = WorkerConfig()
        self.assertEqual(wcfg.fuzz_seconds, 180)
        self.assertEqual(wcfg.fuzz_deep_seconds, 300)
        self.assertEqual(wcfg.functional_scope, "candidate")
        self.assertTrue(wcfg.valgrind_new_seeds_only)
        self.assertFalse(wcfg.tsan_enabled)
        self.assertFalse(wcfg.compile_matrix_enabled)
        dcfg = wcfg.to_dynamic_config()
        self.assertEqual(dcfg.fuzz_seconds_per_target, 180)
        self.assertEqual(dcfg.fuzz_deep_seconds, 300)
        self.assertEqual(dcfg.fuzz_pure_seconds_per_target, 300)
        self.assertEqual(dcfg.functional_scope, "candidate")
        self.assertTrue(dcfg.valgrind_new_seeds_only)
        self.assertFalse(dcfg.tsan_enabled)
        self.assertFalse(dcfg.compile_matrix_enabled)

        # 2. parse_args() defaults with clean env
        clean_env_keys = (
            "WORKER_FUZZ_SECONDS",
            "WORKER_FUZZ_DEEP_SECONDS",
            "WORKER_FUNCTIONAL_SCOPE",
            "WORKER_VALGRIND_NEW_SEEDS_ONLY",
            "WORKER_TSAN_ENABLED",
            "WORKER_COMPILE_MATRIX_ENABLED",
        )
        with mock.patch.dict("os.environ", {k: "" for k in clean_env_keys}, clear=False):
            # Pop so os.environ.get(..., default) triggers
            import os

            for k in clean_env_keys:
                os.environ.pop(k, None)
            parsed_def = parse_args([])
        self.assertEqual(parsed_def.fuzz_seconds, 180)
        self.assertEqual(parsed_def.fuzz_deep_seconds, 300)
        self.assertEqual(parsed_def.functional_scope, "candidate")
        self.assertTrue(parsed_def.valgrind_new_seeds_only)
        self.assertFalse(parsed_def.tsan_enabled)
        self.assertFalse(parsed_def.compile_matrix_enabled)

        # 3. Environment variable overrides
        with mock.patch.dict(
            "os.environ",
            {
                "WORKER_FUZZ_SECONDS": "240",
                "WORKER_FUZZ_DEEP_SECONDS": "420",
                "WORKER_FUNCTIONAL_SCOPE": "full",
                "WORKER_VALGRIND_NEW_SEEDS_ONLY": "false",
                "WORKER_TSAN_ENABLED": "true",
                "WORKER_COMPILE_MATRIX_ENABLED": "true",
            },
            clear=False,
        ):
            parsed_env = parse_args([])
        self.assertEqual(parsed_env.fuzz_seconds, 240)
        self.assertEqual(parsed_env.fuzz_deep_seconds, 420)
        self.assertEqual(parsed_env.functional_scope, "full")
        self.assertFalse(parsed_env.valgrind_new_seeds_only)
        self.assertTrue(parsed_env.tsan_enabled)
        self.assertTrue(parsed_env.compile_matrix_enabled)

        # 4. CLI flags override env vars
        with mock.patch.dict(
            "os.environ",
            {
                "WORKER_FUZZ_SECONDS": "240",
                "WORKER_FUZZ_DEEP_SECONDS": "420",
                "WORKER_FUNCTIONAL_SCOPE": "full",
                "WORKER_VALGRIND_NEW_SEEDS_ONLY": "false",
                "WORKER_TSAN_ENABLED": "true",
                "WORKER_COMPILE_MATRIX_ENABLED": "true",
            },
            clear=False,
        ):
            parsed_cli = parse_args(
                [
                    "--fuzz-seconds",
                    "120",
                    "--fuzz-deep-seconds",
                    "360",
                    "--functional-scope",
                    "candidate",
                    "--valgrind-new-seeds-only",
                    "--no-tsan-enabled",
                    "--no-compile-matrix-enabled",
                ]
            )
        self.assertEqual(parsed_cli.fuzz_seconds, 120)
        self.assertEqual(parsed_cli.fuzz_deep_seconds, 360)
        self.assertEqual(parsed_cli.functional_scope, "candidate")
        self.assertTrue(parsed_cli.valgrind_new_seeds_only)
        self.assertFalse(parsed_cli.tsan_enabled)
        self.assertFalse(parsed_cli.compile_matrix_enabled)

        # 5. WORKER_FLAKE_JOBS / --flake-jobs optional override & min(2, functional_jobs) default
        with mock.patch.dict("os.environ", {}, clear=False):
            os.environ.pop("WORKER_FLAKE_JOBS", None)
            cfg_def = parse_args(["--functional-jobs", "6"])
            self.assertIsNone(cfg_def.flake_jobs)
            self.assertEqual(cfg_def.to_dynamic_config().flake_jobs, 2)

            cfg_one = parse_args(["--functional-jobs", "1"])
            self.assertIsNone(cfg_one.flake_jobs)
            self.assertEqual(cfg_one.to_dynamic_config().flake_jobs, 1)

        with mock.patch.dict("os.environ", {"WORKER_FLAKE_JOBS": "3"}, clear=False):
            cfg_env_fj = parse_args(["--functional-jobs", "6"])
            self.assertEqual(cfg_env_fj.flake_jobs, 3)
            self.assertEqual(cfg_env_fj.to_dynamic_config().flake_jobs, 3)

            cfg_cli_fj = parse_args(["--functional-jobs", "6", "--flake-jobs", "0"])
            self.assertEqual(cfg_cli_fj.flake_jobs, 1)
            self.assertEqual(cfg_cli_fj.to_dynamic_config().flake_jobs, 1)

        with mock.patch.dict("os.environ", {"WORKER_FLAKE_JOBS": "not-an-int"}, clear=False):
            cfg_bad_fj = parse_args(["--functional-jobs", "6"])
            self.assertIsNone(cfg_bad_fj.flake_jobs)
            self.assertEqual(cfg_bad_fj.to_dynamic_config().flake_jobs, 2)

    def test_worker_http_server_listen_backlog_exceeds_default_and_concurrency_cap(self) -> None:
        self.assertGreaterEqual(WorkerHTTPServer.request_queue_size, MAX_CONCURRENT_CONNECTIONS)
        self.assertGreaterEqual(WorkerHTTPServer.request_queue_size, 64)

    def test_health_and_verify_repro_differential_and_harvest_forwarding(self) -> None:
        from unittest import mock

        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, _pr_sha = _create_local_repo(root)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)

            token_file = root / "credentials.json"
            secret_token = "diff-repro-token-999"
            token_file.write_text(json.dumps({"apiKey": secret_token}), encoding="utf-8")

            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                token_file=token_file,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                allow_local_repos=True,
                dynamic_enabled=True,
                repro_verify_enabled=True,
            )
            rag = RagEngine(
                cfg.rag_index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            sa = _BlockingStaticAnalyzer(delay_s=0.01)
            server = build_server(
                cfg,
                git_manager=gm,
                static_analyzer=sa,
                rag_engine=rag,
                start_rag=False,
            )
            port = server.server_address[1]
            stop = threading.Event()
            t = threading.Thread(
                target=serve_until_stopped,
                args=(server,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            t.start()
            try:
                auth_hdr = {"Authorization": f"Bearer {secret_token}"}
                code_reidx, _ = _http_call(
                    port,
                    "POST",
                    "/v1/reindex",
                    headers=auth_hdr,
                    body=json.dumps({"async": False}).encode("utf-8"),
                )
                self.assertEqual(code_reidx, 200)
                code_h, body_h = _http_call(port, "GET", "/v1/health", headers=auth_hdr)
                self.assertEqual(code_h, 200)
                self.assertTrue(body_h.get("differential_repro_supported"))
                self.assertIn("differential_repro", body_h.get("capabilities", []))
                self.assertTrue(body_h["dynamic"].get("differential_repro_supported"))

                # Reject differential=True on fuzz_input with 400
                code_bad, _ = _http_call(
                    port,
                    "POST",
                    "/v1/dynamic/verify-repro",
                    headers=auth_hdr,
                    body=json.dumps(
                        {
                            "repo_url": upstream.as_uri(),
                            "base_sha": base_sha,
                            "head_sha": head_sha,
                            "mode": "fuzz_input",
                            "fuzz_target": "strprintf",
                            "input_b64": "YWJj",
                            "differential": True,
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(code_bad, 400)

                # Forward differential=True and harvest_fuzz_seed=True to submit_repro_job
                captured_kwargs: dict[str, object] = {}

                def fake_submit(spec_dict: dict[str, object]) -> dict[str, object]:
                    captured_kwargs.update(spec_dict)
                    return {"job_id": "repro_fake_1", "status": "queued"}

                with mock.patch.object(
                    server.dynamic_manager,
                    "submit_repro_job",
                    side_effect=fake_submit,
                ):
                    code_ok, body_ok = _http_call(
                        port,
                        "POST",
                        "/v1/dynamic/verify-repro",
                        headers=auth_hdr,
                        body=json.dumps(
                            {
                                "repo_url": upstream.as_uri(),
                                "base_sha": base_sha,
                                "head_sha": head_sha,
                                "mode": "functional_py",
                                "test_code": "print('DIFF_OUT:x=1')\n",
                                "differential": True,
                                "harvest_fuzz_seed": True,
                            }
                        ).encode("utf-8"),
                    )
                self.assertEqual(code_ok, 202)
                self.assertEqual(body_ok["job_id"], "repro_fake_1")
                self.assertTrue(captured_kwargs["differential"])
                self.assertTrue(captured_kwargs["harvest_fuzz_seed"])
            finally:
                stop.set()
                t.join(timeout=5.0)
                server.server_close()

    def test_timeout_scale_env_cli_clamping_and_dynamic_config_scaling(self) -> None:
        from bitcoin_audit_worker.server import MAX_TIMEOUT_SCALE, MIN_TIMEOUT_SCALE

        # Default (unset) keeps 1.0x across every internal sub-suite timeout
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg_def = parse_args([])
        self.assertEqual(cfg_def.timeout_scale, 1.0)
        dcfg_def = cfg_def.to_dynamic_config()
        self.assertEqual(dcfg_def.ctest_timeout_s, 1200.0)
        self.assertEqual(dcfg_def.unit_timeout_s, 300.0)
        self.assertEqual(dcfg_def.flake_timeout_s, 1200.0)
        self.assertEqual(dcfg_def.fuzz_timeout_s, 1200.0)
        self.assertEqual(dcfg_def.tsan_timeout_s, 1200.0)
        self.assertEqual(dcfg_def.clang_tidy_timeout_s, 120.0)
        self.assertEqual(dcfg_def.compile_matrix_timeout_s, 600.0)
        self.assertEqual(dcfg_def.valgrind_timeout_s, 900.0)
        self.assertEqual(dcfg_def.fuzz_coverage_target_timeout_s, 300.0)
        self.assertEqual(dcfg_def.mutation_timeout_s, 1200.0)
        self.assertEqual(dcfg_def.mutation_mutant_timeout_s, 90.0)
        self.assertEqual(dcfg_def.bench_sanity_timeout_s, 600.0)
        self.assertEqual(dcfg_def.lint_timeout_s, 60.0)
        self.assertEqual(dcfg_def.functional_timeout_factor, 2)

        # WORKER_TIMEOUT_SCALE=1.5 scales internal sub-suite caps & timeout factor without
        # double-scaling overall_timeout_s or functional_timeout_s
        with mock.patch.dict(
            os.environ,
            {"WORKER_DYNAMIC_TIMEOUT_S": "13500", "WORKER_TIMEOUT_SCALE": "1.5"},
            clear=True,
        ):
            cfg_scaled = parse_args([])
        self.assertEqual(cfg_scaled.timeout_scale, 1.5)
        dcfg = cfg_scaled.to_dynamic_config()
        self.assertEqual(dcfg.overall_timeout_s, 13500.0)
        self.assertEqual(dcfg.functional_timeout_s, 8100.0)
        self.assertEqual(dcfg.ctest_timeout_s, 1800.0)
        self.assertEqual(dcfg.unit_timeout_s, 450.0)
        self.assertEqual(dcfg.flake_timeout_s, 1800.0)
        self.assertEqual(dcfg.fuzz_timeout_s, 1800.0)
        self.assertEqual(dcfg.tsan_timeout_s, 1800.0)
        self.assertEqual(dcfg.clang_tidy_timeout_s, 180.0)
        self.assertEqual(dcfg.compile_matrix_timeout_s, 900.0)
        self.assertEqual(dcfg.valgrind_timeout_s, 1350.0)
        self.assertEqual(dcfg.fuzz_coverage_target_timeout_s, 450.0)
        self.assertEqual(dcfg.mutation_timeout_s, 1800.0)
        self.assertEqual(dcfg.mutation_mutant_timeout_s, 135.0)
        self.assertEqual(dcfg.bench_sanity_timeout_s, 900.0)
        self.assertEqual(dcfg.lint_timeout_s, 90.0)
        self.assertEqual(dcfg.functional_timeout_factor, 3)

        # Clamping bounds (low, high, non-finite) and functional_timeout_factor floor (>= 2)
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg_lo = parse_args(["--timeout-scale", "0.1"])
            cfg_hi = parse_args(["--timeout-scale", "99.0"])
            cfg_nan = parse_args(["--timeout-scale", "nan"])
        self.assertEqual(cfg_lo.timeout_scale, MIN_TIMEOUT_SCALE)
        self.assertEqual(cfg_lo.to_dynamic_config().functional_timeout_factor, 2)
        self.assertEqual(cfg_lo.to_dynamic_config().fuzz_coverage_target_timeout_s, 150.0)
        self.assertEqual(cfg_hi.timeout_scale, MAX_TIMEOUT_SCALE)
        self.assertEqual(cfg_hi.to_dynamic_config().fuzz_coverage_target_timeout_s, 1500.0)
        self.assertEqual(cfg_nan.timeout_scale, 1.0)
        self.assertEqual(cfg_nan.to_dynamic_config().fuzz_coverage_target_timeout_s, 300.0)

    def test_version_cli_flag_and_startup_log_include_build_info(self) -> None:
        import io
        from bitcoin_audit_worker import __version__
        from bitcoin_audit_worker import server as srv_mod
        from bitcoin_audit_worker.version import BuildInfo

        fake_info = BuildInfo(
            version=__version__,
            git_sha="23763b9",
            src_sha="9f8e7d6c5b4a",
            built_at="2026-12-29T01:30:00Z",
        )
        expected_banner = (
            f"bitcoin-audit-worker {__version__} "
            "(git=23763b9, src=9f8e7d6c5b4a, built=2026-12-29T01:30:00Z)"
        )
        # Normal arg parsing must not eagerly compute build info unless -V/--version is passed
        with mock.patch(
            "bitcoin_audit_worker.version.get_build_info",
            side_effect=AssertionError("get_build_info should be lazy"),
        ):
            parsed_cfg = parse_args(["--host", "127.0.0.1", "--port", "8787"])
        self.assertEqual(parsed_cfg.port, 8787)

        for flag in ("--version", "-V"):
            out = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"COLUMNS": "40"}, clear=False),
                mock.patch("bitcoin_audit_worker.version.get_build_info", return_value=fake_info),
                mock.patch("sys.stdout", out),
            ):
                with self.assertRaises(SystemExit) as cm:
                    parse_args([flag])
            self.assertEqual(cm.exception.code, 0)
            self.assertEqual(out.getvalue().strip(), expected_banner)
            self.assertNotIn("\n", out.getvalue().strip())

        # main() startup log includes build=...
        with (
            mock.patch("bitcoin_audit_worker.version.get_build_info", return_value=fake_info),
            mock.patch.object(srv_mod, "build_server", return_value=mock.Mock()),
            mock.patch.object(srv_mod, "serve_until_stopped", return_value=None),
            self.assertLogs("bitcoin_audit_worker", level="INFO") as logs,
        ):
            rc = srv_mod.main(["--host", "127.0.0.1", "--port", "8787"])
        self.assertEqual(rc, 0)
        joined_logs = "\n".join(logs.output)
        self.assertIn(
            f"Listening on 127.0.0.1:8787 (build={__version__} "
            "(git=23763b9, src=9f8e7d6c5b4a, built=2026-12-29T01:30:00Z)",
            joined_logs,
        )


if __name__ == "__main__":
    unittest.main()
