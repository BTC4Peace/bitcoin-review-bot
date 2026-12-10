"""Tests for companion HTTP API server, auth modes, validation, and concurrency."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from bitcoin_audit_worker.git_sync import GitCloneManager
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import (
    MAX_REQUEST_BYTES,
    WorkerConfig,
    build_server,
    normalize_ip,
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


if __name__ == "__main__":
    unittest.main()
