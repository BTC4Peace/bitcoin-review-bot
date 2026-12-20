"""Hypothesis HTTP property fuzzer against a real loopback WorkerHTTPServer."""

from __future__ import annotations

import http.client
import json
import string
import subprocess
import tempfile
import threading
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import quote

from bitcoin_audit_worker.git_sync import GitCloneManager, GitSyncError, run_git
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import (
    MAX_REQUEST_BYTES,
    WorkerConfig,
    build_server,
    serve_until_stopped,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer

try:
    from tests.property._profiles import given, hypothesis, st
except ImportError:
    from _profiles import given, hypothesis, st


def _make_fake_mutant_rag() -> types.ModuleType:
    mod = types.ModuleType("mutant_rag")
    mod.CONFIRMED = "confirmed"

    @dataclass
    class Query:
        code: str
        function_name: str
        subsystem: str

    @dataclass
    class RetrievalFilter:
        exclude_commits: list[str]

    class HashingEmbedder:
        dim = 64

    def load_records(path: Path) -> list[dict[str, Any]]:
        return [
            json.loads(line)
            for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def is_indexable(rec: dict[str, Any], allowed_labels: set[str], triage_min_confidence: float = 0.8) -> bool:
        return (
            rec.get("triage_verdict") == "real_bug"
            and float(rec.get("triage_confidence", 0.0)) >= triage_min_confidence
        ) or rec.get("label") in allowed_labels

    class BugIndex:
        def __init__(self) -> None:
            self.records: list[dict[str, Any]] = []

        def upsert(self, records: list[dict[str, Any]], embedder: Any = None) -> None:
            self.records = list(records)

        def save(self, directory: Path) -> None:
            Path(directory).mkdir(parents=True, exist_ok=True)
            (Path(directory) / "index.json").write_text(json.dumps(self.records), encoding="utf-8")

        @classmethod
        def load(cls, directory: Path) -> BugIndex:
            inst = cls()
            inst.records = json.loads((Path(directory) / "index.json").read_text(encoding="utf-8"))
            return inst

    class Retriever:
        def __init__(self, index: BugIndex, embedder: Any = None) -> None:
            self.index = index
            self.embedder = embedder

        def search(self, query: Query, top_k: int = 5, flt: RetrievalFilter | None = None) -> list[dict[str, Any]]:
            excluded = set(flt.exclude_commits) if flt else set()
            hits = [
                {"record": rec, "score": 0.9}
                for rec in self.index.records
                if rec.get("commit_sha") not in excluded
            ]
            return hits[:top_k]

    mod.Query = Query
    mod.RetrievalFilter = RetrievalFilter
    mod.HashingEmbedder = HashingEmbedder
    mod.load_records = load_records
    mod.is_indexable = is_indexable
    mod.BugIndex = BugIndex
    mod.Retriever = Retriever
    return mod


def _write_bugs_jsonl(path: Path) -> None:
    rows = [
        {
            "record_id": "bug-prop-1",
            "commit_sha": "1" * 40,
            "file_path": "src/validation.cpp",
            "function_name": "ConnectBlock",
            "subsystem": "validation",
            "subject": "Check block bounds",
            "label": "confirmed",
            "triage_verdict": "real_bug",
            "triage_confidence": 0.95,
            "triage_bug_pattern": "bounds-check",
            "triage_reason": "Missing bounds check",
            "diff_excerpt": "diff --git a/src/validation.cpp b/src/validation.cpp",
        }
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _create_local_repo(root: Path) -> tuple[Path, str, str]:
    upstream = root / "upstream"
    upstream.mkdir(parents=True, exist_ok=True)
    run_git(["init", "-b", "main"], cwd=upstream, check=True)
    run_git(["config", "user.email", "test@example.com"], cwd=upstream, check=True)
    run_git(["config", "user.name", "Test User"], cwd=upstream, check=True)
    (upstream / "src").mkdir(parents=True, exist_ok=True)
    (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() { return 1; }\n", encoding="utf-8")
    run_git(["add", "."], cwd=upstream, check=True)
    run_git(["commit", "-m", "base"], cwd=upstream, check=True)
    base_sha = run_git(["rev-parse", "HEAD"], cwd=upstream, check=True).stdout.strip()

    (upstream / "src" / "validation.cpp").write_text("int ConnectBlock() { return 2; }\n", encoding="utf-8")
    run_git(["add", "."], cwd=upstream, check=True)
    run_git(["commit", "-m", "head"], cwd=upstream, check=True)
    head_sha = run_git(["rev-parse", "HEAD"], cwd=upstream, check=True).stdout.strip()
    return upstream, base_sha, head_sha


def _make_fast_static_analyzer() -> StaticAnalyzer:
    def _build_ctx(repo_path: Path, base_sha: str, head_sha: str, pr_meta: Any, cfg: Any) -> dict[str, Any]:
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
                    "end_line": 1,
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

    return StaticAnalyzer(build_context_fn=_build_ctx)


_URL_SAFE_CHARS = string.ascii_letters + string.digits + "-_."
_HEADER_SAFE_CHARS = string.ascii_letters + string.digits + " -_.:/="


@unittest.skipIf(hypothesis is None, "hypothesis not installed")
class TestPropertyWorkerHttp(unittest.TestCase):
    _tmpdir_obj: tempfile.TemporaryDirectory[str]
    _port: int
    _secret: str
    _stop: threading.Event
    _thread: threading.Thread
    _dm: Any
    _upstream_uri: str
    _base_sha: str
    _head_sha: str
    _git_patcher: Any
    _subproc_patcher: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir_obj = tempfile.TemporaryDirectory()
        root = Path(cls._tmpdir_obj.name)
        upstream, base_sha, head_sha = _create_local_repo(root)
        cls._upstream_uri = upstream.as_uri()
        cls._base_sha = base_sha
        cls._head_sha = head_sha

        bundle_dir = root / "_bundles"
        bundle_dir.mkdir(exist_ok=True)
        main_bundle = bundle_dir / "main.bundle"
        run_git(["bundle", "create", str(main_bundle), "main"], cwd=upstream, check=True)
        real_run_git = run_git

        def _offline_run_git(
            args: list[str],
            *,
            cwd: Path,
            timeout_s: float = 600.0,
            env: Any = None,
            check: bool = True,
            allow_local_repos: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            arg_list = list(args)
            if arg_list and arg_list[0] == "clone":
                url = arg_list[-2]
                if url != upstream.as_uri():
                    if check:
                        raise GitSyncError("network clone disabled in HTTP property test")
                    return subprocess.CompletedProcess(["git", *arg_list], 128, "", "network disabled")
                target = Path(arg_list[-1])
                target.mkdir(parents=True, exist_ok=True)
                real_run_git(["init"], cwd=target, timeout_s=timeout_s, env=env, check=True)
                real_run_git(["remote", "add", "origin", "--", url], cwd=target, timeout_s=timeout_s, env=env, check=True)
                real_run_git(["bundle", "unbundle", str(main_bundle)], cwd=target, timeout_s=timeout_s, env=env, check=True)
                return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
            if arg_list and arg_list[0] == "fetch":
                ref = arg_list[-1]
                if ref == upstream.as_uri() or ref in (base_sha, head_sha):
                    real_run_git(["bundle", "unbundle", str(main_bundle)], cwd=cwd, timeout_s=timeout_s, env=env, check=True)
                    return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
                if check:
                    raise GitSyncError(f"ref not found: {ref}")
                return subprocess.CompletedProcess(["git", *arg_list], 128, "", "not found")
            return real_run_git(
                arg_list,
                cwd=cwd,
                timeout_s=timeout_s,
                env=env,
                check=check,
                allow_local_repos=allow_local_repos,
            )

        cls._git_patcher = mock.patch("bitcoin_audit_worker.git_sync.run_git", side_effect=_offline_run_git)
        cls._subproc_patcher = mock.patch(
            "bitcoin_audit_worker.dynamic_runner._run_subprocess",
            return_value=(0, "Done 1 runs in 0 second(s)\n", False, 0.01),
        )
        cls._git_patcher.start()
        cls._subproc_patcher.start()

        bugs_path = root / "bugs.jsonl"
        _write_bugs_jsonl(bugs_path)
        cls._secret = "prop-fuzz-bearer-secret-987654321"
        token_file = root / "credentials.json"
        token_file.write_text(json.dumps({"apiKey": cls._secret}), encoding="utf-8")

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
            worktree_dir=root / "wt",
            build_dir=root / "build",
            fuzz_build_dir=root / "build-fuzz",
            ccache_dir=root / "ccache",
            fuzz_corpora_dir=root / "fuzz_corpora",
            tmp_dir=root / "tmp",
        )
        rag = RagEngine(
            cfg.rag_index_dir,
            bugs_jsonl_path=bugs_path,
            embedder_name="hashing",
            use_hashing_embedder=True,
            mutant_rag_mod=_make_fake_mutant_rag(),
        )
        rag.start(async_=False)
        gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
        sa = _make_fast_static_analyzer()
        server = build_server(
            cfg,
            git_manager=gm,
            static_analyzer=sa,
            rag_engine=rag,
            start_rag=False,
            start_dynamic_warmup=False,
        )
        cls._port = server.server_address[1]
        cls._dm = server.dynamic_manager
        cls._stop = threading.Event()
        cls._thread = threading.Thread(
            target=serve_until_stopped,
            args=(server,),
            kwargs={"stop_event": cls._stop, "install_signals": False},
            daemon=True,
        )
        cls._thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop.set()
        cls._thread.join(timeout=5.0)
        cls._dm.shutdown()
        cls._subproc_patcher.stop()
        cls._git_patcher.stop()
        cls._tmpdir_obj.cleanup()

    def _raw_http(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=10.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, list(resp.getheaders()), raw
        finally:
            conn.close()

    def _assert_no_secret_leak(self, resp_headers: list[tuple[str, str]], raw_body: bytes) -> None:
        text = raw_body.decode("utf-8", errors="replace")
        self.assertNotIn(self._secret, text)
        for hk, hv in resp_headers:
            self.assertNotIn(self._secret, hk)
            self.assertNotIn(self._secret, hv)

    def test_fuzz_all_endpoints_auth_no_500_and_post_fuzz_health(self) -> None:
        # 1. Baseline health check must be 200 OK.
        code, hdrs, raw = self._raw_http(
            "GET",
            "/v1/health",
            headers={"Authorization": f"Bearer {self._secret}"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw.decode("utf-8"))["ready"])
        self._assert_no_secret_leak(hdrs, raw)

        json_scalar = st.one_of(
            st.none(),
            st.booleans(),
            st.integers(min_value=-1000, max_value=1000),
            st.floats(allow_nan=False, allow_infinity=False),
            st.text(max_size=80),
            st.sampled_from(
                [
                    "../etc/passwd",
                    "ext::evil",
                    "a\x00b",
                    "shortsha",
                    self._base_sha,
                    self._head_sha,
                    self._upstream_uri,
                    "x" * 1500,
                ]
            ),
        )
        fuzz_dict = st.dictionaries(
            keys=st.sampled_from(
                [
                    "repo_url",
                    "base_sha",
                    "head_sha",
                    "pr_number",
                    "pr_title",
                    "patch_text",
                    "suites",
                    "rag_top_k",
                    "priority",
                    "has_prod_cpp_changes",
                    "changed_files",
                    "candidate_tests",
                    "mode",
                    "target_file",
                    "test_case_name",
                    "test_code",
                    "includes",
                    "fuzz_target",
                    "input_b64",
                    "input_builder",
                    "target",
                    "timeout_s",
                    "payload_b64",
                ]
            ),
            values=st.one_of(
                json_scalar,
                st.lists(json_scalar, max_size=5),
                st.dictionaries(st.text(max_size=12), st.lists(json_scalar, max_size=3), max_size=3),
            ),
            max_size=8,
        )
        auth_strategy = st.sampled_from(
            [
                ("valid", f"Bearer {self._secret}"),
                ("missing", ""),
                ("wrong", "Bearer wrong-token-value"),
                ("malformed", "Basic dXNlcjpwYXNz"),
                ("empty_bearer", "Bearer "),
            ]
        )
        raw_body_strategy = st.one_of(
            fuzz_dict.map(lambda d: json.dumps(d).encode("utf-8")),
            st.just(b""),
            st.just(b"{bad json"),
            st.just(b'{"timeout_s": NaN, "head_sha": "short"}'),
            st.just(b"\xff\xfe\xfd\x00\x80"),
            st.just(b'{"pad": "' + (b"A" * (MAX_REQUEST_BYTES + 64)) + b'"}'),
            st.binary(min_size=0, max_size=200),
        )

        @given(
            endpoint=st.sampled_from(
                [
                    "GET /v1/health",
                    "GET /v1/dynamic/jobs/<id>",
                    "POST /v1/analyze",
                    "POST /v1/dynamic/jobs",
                    "POST /v1/dynamic/verify-repro",
                    "POST /v1/dynamic/eval-harness",
                ]
            ),
            job_id=st.text(alphabet=_URL_SAFE_CHARS, min_size=1, max_size=24),
            auth_case=auth_strategy,
            bad_auth_text=st.text(alphabet=_HEADER_SAFE_CHARS, min_size=1, max_size=40),
            send_origin=st.booleans(),
            content_type=st.sampled_from(["application/json", "text/plain", ""]),
            raw_body=raw_body_strategy,
        )
        def _run_http_fuzz(
            endpoint: str,
            job_id: str,
            auth_case: tuple[str, str],
            bad_auth_text: str,
            send_origin: bool,
            content_type: str,
            raw_body: bytes,
        ) -> None:
            auth_kind, auth_val = auth_case
            if auth_kind == "wrong" and bad_auth_text != self._secret:
                eff_auth = f"Bearer {bad_auth_text}"
            else:
                eff_auth = auth_val

            headers: dict[str, str] = {}
            if eff_auth:
                headers["Authorization"] = eff_auth
            if send_origin:
                headers["Origin"] = "https://untrusted.example"

            if endpoint == "GET /v1/health":
                method, path, body = "GET", "/v1/health", None
            elif endpoint == "GET /v1/dynamic/jobs/<id>":
                method, path, body = "GET", f"/v1/dynamic/jobs/{quote(job_id, safe='')}", None
            else:
                method = "POST"
                path = endpoint.split(" ", 1)[1]
                body = raw_body
                if content_type:
                    headers["Content-Type"] = content_type

            status, resp_hdrs, resp_body = self._raw_http(method, path, headers=headers, body=body)
            self.assertNotEqual(status, 500, msg=f"HTTP 500 on {method} {path}: {resp_body!r}")
            self._assert_no_secret_leak(resp_hdrs, resp_body)

            if send_origin:
                self.assertEqual(status, 403)
            elif auth_kind != "valid":
                self.assertIn(status, {401, 403})

        _run_http_fuzz()

        # 2. Server remains healthy after fuzzing completes.
        code_after, hdrs_after, raw_after = self._raw_http(
            "GET",
            "/v1/health",
            headers={"Authorization": f"Bearer {self._secret}"},
        )
        self.assertEqual(code_after, 200)
        self.assertTrue(json.loads(raw_after.decode("utf-8"))["ready"])
        self._assert_no_secret_leak(hdrs_after, raw_after)


if __name__ == "__main__":
    unittest.main()
