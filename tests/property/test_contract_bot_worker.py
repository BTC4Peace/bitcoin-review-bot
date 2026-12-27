"""Pure-stdlib unmocked loopback contract tests between AuditWorkerClient and WorkerHTTPServer."""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import types
import unittest
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.repro_runner import FuzzedDataProviderBuilder
from bitcoin_audit_worker.server import (
    WorkerConfig,
    build_server,
    serve_until_stopped,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer
from bitcoin_review_bot.audit_worker import (
    AuditWorkerClient,
    format_dynamic_verification,
    format_fuzz_coverage,
    format_mutation_testing,
)
from bitcoin_review_bot.config import AuditWorkerConfig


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
            "record_id": "bug-contract-1",
            "commit_sha": "1" * 40,
            "file_path": "src/validation.cpp",
            "function_name": "ConnectBlockVerify",
            "subsystem": "validation",
            "subject": "Fix UTXO check in ConnectBlockVerify",
            "label": "confirmed",
            "triage_verdict": "real_bug",
            "triage_confidence": 0.95,
            "triage_bug_pattern": "missing-check",
            "triage_reason": "Missing validation check",
            "diff_excerpt": "diff --git a/src/validation.cpp b/src/validation.cpp",
        }
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _create_contract_repo(root: Path) -> tuple[Path, str, str]:
    upstream = root / "upstream"
    upstream.mkdir(parents=True, exist_ok=True)
    run_git(["init", "-b", "main"], cwd=upstream, check=True)
    run_git(["config", "user.email", "contract@example.com"], cwd=upstream, check=True)
    run_git(["config", "user.name", "Contract User"], cwd=upstream, check=True)

    (upstream / "src" / "node").mkdir(parents=True, exist_ok=True)
    (upstream / "src" / "test").mkdir(parents=True, exist_ok=True)
    (upstream / "src" / "validation.cpp").write_text(
        "int ConnectBlockVerify(int x) {\n    return x + 1;\n}\n",
        encoding="utf-8",
    )
    (upstream / "src" / "node" / "miner.cpp").write_text(
        "int ConnectBlockVerify(int x);\nint Mine() { return ConnectBlockVerify(10); }\n",
        encoding="utf-8",
    )
    (upstream / "src" / "test" / "validation_tests.cpp").write_text(
        "int ConnectBlockVerify(int x);\nvoid TestCase() { (void)ConnectBlockVerify(20); }\n",
        encoding="utf-8",
    )
    run_git(["add", "."], cwd=upstream, check=True)
    run_git(["commit", "-m", "base"], cwd=upstream, check=True)
    base_sha = run_git(["rev-parse", "HEAD"], cwd=upstream, check=True).stdout.strip()

    (upstream / "src" / "validation.cpp").write_text(
        "int ConnectBlockVerify(int x) {\n    return x + 2;\n}\n",
        encoding="utf-8",
    )
    run_git(["add", "."], cwd=upstream, check=True)
    run_git(["commit", "-m", "head"], cwd=upstream, check=True)
    head_sha = run_git(["rev-parse", "HEAD"], cwd=upstream, check=True).stdout.strip()
    return upstream, base_sha, head_sha


@contextmanager
def _sandbox_safe_file_transport(upstream: Path):
    """Ensure git clone/fetch works even when Windows MSYS2 sh.exe blocks file://."""
    real_run_git = run_git
    bundle_dir = upstream.parent / "_bundles"
    bundle_dir.mkdir(exist_ok=True)
    main_bundle = bundle_dir / "main.bundle"
    real_run_git(["bundle", "create", str(main_bundle), "main"], cwd=upstream, check=True)

    probe_dir = bundle_dir / "_probe_clone"
    probe = real_run_git(
        ["clone", "--no-checkout", "--", upstream.as_uri(), str(probe_dir)],
        cwd=bundle_dir,
        check=False,
        allow_local_repos=True,
    )
    if probe.returncode == 0:
        yield
        return

    def _patched_run_git(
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
            target = Path(arg_list[-1])
            url = arg_list[-2]
            target.mkdir(parents=True, exist_ok=True)
            real_run_git(["init"], cwd=target, timeout_s=timeout_s, env=env, check=True)
            real_run_git(["remote", "add", "origin", "--", url], cwd=target, timeout_s=timeout_s, env=env, check=True)
            real_run_git(["bundle", "unbundle", str(main_bundle)], cwd=target, timeout_s=timeout_s, env=env, check=True)
            return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
        if arg_list and arg_list[0] == "fetch":
            real_run_git(["bundle", "unbundle", str(main_bundle)], cwd=cwd, timeout_s=timeout_s, env=env, check=True)
            return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
        return real_run_git(
            arg_list,
            cwd=cwd,
            timeout_s=timeout_s,
            env=env,
            check=check,
            allow_local_repos=allow_local_repos,
        )

    with mock.patch("bitcoin_audit_worker.git_sync.run_git", side_effect=_patched_run_git):
        yield


class TestContractBotWorker(unittest.TestCase):
    def _start_worker(
        self,
        root: Path,
        *,
        secret_token: str = "contract-loopback-secret-123456",  # noqa: S107
        static_analyzer: StaticAnalyzer | None = None,
    ) -> dict[str, Any]:
        upstream, base_sha, head_sha = _create_contract_repo(root)
        bugs_path = root / "bugs.jsonl"
        _write_bugs_jsonl(bugs_path)

        token_file = root / "credentials.json"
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
            worktree_dir=root / "wt",
            build_dir=root / "build",
            fuzz_build_dir=root / "build-fuzz",
            ccache_dir=root / "ccache",
            fuzz_corpora_dir=root / "fuzz_corpora",
            tmp_dir=root / "tmp",
            dynamic_timeout_s=60.0,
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
        sa = static_analyzer or StaticAnalyzer(
            build_context_fn=lambda *_args, **_kwargs: {
                "analysis_complete": True,
                "analysis_limitations": [],
                "warnings": [],
                "file_counts_by_class": {"production_cpp": 1},
                "has_prod_cpp_changes": True,
                "changed_prod_functions_count": 1,
                "changed_functions": [
                    {
                        "file": "src/validation.cpp",
                        "name": "ConnectBlockVerify",
                        "short_name": "ConnectBlockVerify",
                        "enclosing_scope": "",
                        "kind": "function_definition",
                        "start_line": 1,
                        "end_line": 3,
                        "changed_lines": [2],
                        "rpc_name": "",
                        "snippet": "int ConnectBlockVerify(int x) { return x + 2; }",
                    }
                ],
                "affected_classes": [],
                "changed_string_literals": [],
                "candidate_tests": {"unit": [], "functional": [], "fuzz": []},
                "unattributed_changes": [],
            }
        )
        server = build_server(
            cfg,
            git_manager=gm,
            static_analyzer=sa,
            rag_engine=rag,
            start_rag=False,
            start_dynamic_warmup=False,
        )
        port = server.server_address[1]
        stop = threading.Event()
        thread = threading.Thread(
            target=serve_until_stopped,
            args=(server,),
            kwargs={"stop_event": stop, "install_signals": False},
            daemon=True,
        )
        thread.start()
        return {
            "upstream": upstream,
            "base_sha": base_sha,
            "head_sha": head_sha,
            "token_file": token_file,
            "secret": secret_token,
            "dm": server.dynamic_manager,
            "port": port,
            "stop": stop,
            "thread": thread,
        }

    def _stop_worker(self, ctx: dict[str, Any]) -> None:
        ctx["stop"].set()
        ctx["thread"].join(timeout=5.0)
        ctx["dm"].shutdown()

    def _make_client(
        self,
        port: int,
        token_file: Path,
        *,
        max_static_bytes: int = 24_000,
        max_dynamic_bytes: int = 20_000,
        max_mutation_bytes: int = 12_000,
        max_coverage_bytes: int = 8_000,
    ) -> AuditWorkerClient:
        return AuditWorkerClient(
            AuditWorkerConfig(
                url=f"http://127.0.0.1:{port}",
                token_file=token_file,
                health_timeout_s=5.0,
                timeout_s=15.0,
                dynamic_enabled=True,
                dynamic_timeout_s=30.0,
                dynamic_poll_interval_s=0.02,
                max_static_bytes=max_static_bytes,
                max_dynamic_bytes=max_dynamic_bytes,
                max_mutation_bytes=max_mutation_bytes,
                max_coverage_bytes=max_coverage_bytes,
            )
        )

    def test_contract_analyze_with_lexical_in_tree_callers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._start_worker(Path(tmp))
            try:
                client = self._make_client(ctx["port"], ctx["token_file"], max_static_bytes=12_000)
                with _sandbox_safe_file_transport(ctx["upstream"]):
                    res = client.analyze(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                        pr_number=55,
                        pr_title="Modify ConnectBlockVerify",
                    )

                self.assertTrue(res.ok, msg=res.error)
                self.assertTrue(res.has_prod_cpp_changes)
                self.assertEqual(res.changed_prod_functions_count, 1)
                self.assertIn("### In-Tree Callers", res.static_markdown)
                self.assertIn("`ConnectBlockVerify`", res.static_markdown)
                self.assertIn("[prod] `src/node/miner.cpp:2`", res.static_markdown)
                self.assertIn("[test] `src/test/validation_tests.cpp:2`", res.static_markdown)
                self.assertLessEqual(len(res.static_markdown.encode("utf-8")), 12_000)

                tight_client = self._make_client(ctx["port"], ctx["token_file"], max_static_bytes=180)
                with _sandbox_safe_file_transport(ctx["upstream"]):
                    tight_res = tight_client.analyze(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                    )
                self.assertTrue(tight_res.ok)
                self.assertLessEqual(len(tight_res.static_markdown.encode("utf-8")), 180)
            finally:
                self._stop_worker(ctx)

    def test_contract_verify_repro_fuzz_input_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            secret = "contract-repro-secret-token-777888"
            ctx = self._start_worker(Path(tmp), secret_token=secret)
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])
                builder_code = (
                    "def build_input(fdp):\n"
                    "    fdp.add_bool(True)\n"
                    "    fdp.add_integral(42, 0, 100)\n"
                    "    fdp.add_bytes(b'POC_PAYLOAD')\n"
                    "    return fdp.finish()\n"
                )
                expected_builder = FuzzedDataProviderBuilder()
                expected_builder.add_bool(True)
                expected_builder.add_integral(42, 0, 100)
                expected_builder.add_bytes(b"POC_PAYLOAD")
                expected_wire = expected_builder.finish()

                captured_inputs: list[bytes] = []

                def _fake_fuzz_subproc(
                    cmd: list[str] | tuple[str, ...],
                    *,
                    cwd: Path,
                    env: Any = None,
                    timeout_s: float = 600.0,
                    low_priority: bool = False,
                ) -> tuple[int, str, bool, float]:
                    cmd_list = list(cmd)
                    exe = Path(cmd_list[0]).name
                    if cmd_list[:2] == ["cmake", "--build"]:
                        return 0, "[1/1] Built fuzz\n", False, 0.05
                    if exe.startswith("fuzz"):
                        if env and env.get("PRINT_ALL_FUZZ_TARGETS_AND_ABORT") == "1":
                            return 0, "tx_pool\n", False, 0.02
                        captured_inputs.append(Path(cmd_list[-1]).read_bytes())
                        head_sha_now = run_git(["rev-parse", "HEAD"], cwd=cwd, check=True).stdout.strip()
                        if head_sha_now == ctx["head_sha"]:
                            return (
                                1,
                                f"==42==ERROR: AddressSanitizer: heap-buffer-overflow leaked {secret}\n",
                                False,
                                0.05,
                            )
                        return 0, "Done 1 runs in 0 second(s)\n", False, 0.05
                    return 0, "", False, 0.02

                with _sandbox_safe_file_transport(ctx["upstream"]):
                    with mock.patch(
                        "bitcoin_audit_worker.dynamic_runner._run_subprocess",
                        side_effect=_fake_fuzz_subproc,
                    ):
                        repro_res = client.run_repro_verification(
                            ctx["upstream"].as_uri(),
                            ctx["base_sha"],
                            ctx["head_sha"],
                            mode="fuzz_input",
                            fuzz_target="tx_pool",
                            input_builder=builder_code,
                            changed_files=["src/validation.cpp"],
                            timeout_s=30.0,
                        )

                self.assertTrue(repro_res.ok, msg=repro_res.error)
                self.assertTrue(repro_res.ran)
                self.assertEqual(repro_res.mode, "fuzz_input")
                self.assertEqual(repro_res.fuzz_target, "tx_pool")
                self.assertEqual(repro_res.outcome, "REPRODUCED_REGRESSION")
                self.assertTrue(repro_res.head_compile_ok)
                self.assertFalse(repro_res.head_passed)
                self.assertTrue(repro_res.base_ran)
                self.assertTrue(repro_res.base_passed)
                self.assertTrue(repro_res.deterministic_security_sensitive)
                self.assertEqual(captured_inputs, [expected_wire, expected_wire])
                self.assertIn("[REDACTED]", repro_res.head_output_tail)
                for field in (
                    repro_res.head_output_tail,
                    repro_res.head_error_tail,
                    repro_res.base_output_tail,
                    repro_res.base_error_tail,
                    repro_res.crash_signature,
                    repro_res.deterministic_security_reason,
                    repro_res.error,
                ):
                    self.assertNotIn(secret, field)
            finally:
                self._stop_worker(ctx)

    def test_contract_split_mutation_accounting_and_fuzz_coverage_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._start_worker(Path(tmp))
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])
                dm = ctx["dm"]

                def _fake_run_job(
                    *,
                    job_id: str,
                    repo_url: str,
                    base_sha: str,
                    head_sha: str,
                    **_kwargs: Any,
                ) -> dict[str, Any]:
                    return {
                        "job_id": job_id,
                        "status": "completed",
                        "all_passed": True,
                        "failure_summary": "",
                        "elapsed_s": 1.25,
                        "error": "",
                        "build": {
                            "ran": True,
                            "ok": True,
                            "targets": ["test_bitcoin"],
                            "elapsed_s": 0.5,
                            "diff_warnings": ["src/validation.cpp:2:5: warning: unused variable"],
                            "error_tail": "",
                        },
                        "suites": {
                            "mutation_test": {
                                "ran": True,
                                "ok": True,
                                "total_mutants": 6,
                                "killed": 5,
                                "killed_by_unit": 3,
                                "killed_by_functional": 2,
                                "isolated_unit_mode": True,
                                "survived": 1,
                                "timeout": 0,
                                "unviable": 0,
                                "mutation_score": 5 / 6,
                                "coverage_guided": True,
                                "timed_out": False,
                                "elapsed_s": 0.4,
                                "survivors": [
                                    {
                                        "id": 7,
                                        "file_path": "src/validation.cpp",
                                        "operator": "ArithmeticOperator",
                                        "command_to_test": "test_bitcoin --run_test=validation_tests",
                                        "diff": "@@ -2 +2 @@\n-return x + 2;\n+return x - 2;",
                                    }
                                ],
                                "functional_only_kills": [
                                    {
                                        "id": 4,
                                        "file_path": "src/validation.cpp",
                                        "operator": "RelationalOperator",
                                        "killed_by_scripts": ["feature_block.py"],
                                        "diff": "@@ -2 +2 @@\n-return x + 2;\n+return x + 3;",
                                    }
                                ],
                            },
                            "fuzz_coverage": {
                                "ran": True,
                                "ok": True,
                                "changed_lines_total": 10,
                                "changed_lines_covered": 8,
                                "coverage_pct": 80.0,
                                "timed_out": False,
                                "elapsed_s": 0.3,
                                "targets_checked": ["tx_pool", "script_ops"],
                                "targets_reaching_changed_files": ["tx_pool"],
                                "targets_filtered_out": ["script_ops"],
                                "prefilter_complete": True,
                                "error": "1 candidate target had 0 hits",
                                "uncovered_hunks": [
                                    {"file": "src/validation.cpp", "lines": [42, 43]},
                                ],
                            },
                        },
                    }

                with mock.patch.object(dm.runner, "run_job", side_effect=_fake_run_job):
                    dyn_res = client.run_dynamic_job(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                        pr_number=77,
                        has_prod_cpp_changes=True,
                        suites=["mutation_test", "fuzz_coverage"],
                        changed_files=["src/validation.cpp"],
                        candidate_fuzz_targets=["tx_pool", "script_ops"],
                    )

                self.assertTrue(dyn_res.ok, msg=dyn_res.error)
                self.assertTrue(dyn_res.ran)
                self.assertTrue(dyn_res.all_passed)
                self.assertEqual(dyn_res.survivors_count, 1)
                self.assertEqual(dyn_res.uncovered_lines_count, 2)

                self.assertIn("killed=5 (3 unit + 2 func)", dyn_res.mutation_markdown)
                self.assertIn("### Surviving Mutants", dyn_res.mutation_markdown)
                self.assertIn("Mutant #7", dyn_res.mutation_markdown)
                self.assertIn("### Functional-Only Kills", dyn_res.mutation_markdown)
                self.assertIn("`feature_block.py`", dyn_res.mutation_markdown)

                self.assertIn("coverage=8/10 (80.0%)", dyn_res.coverage_markdown)
                self.assertIn("reachable=1/2", dyn_res.coverage_markdown)
                self.assertIn("Reachability pre-filter: 1/2 candidate target(s) reached changed files", dyn_res.coverage_markdown)
                self.assertIn("`script_ops`", dyn_res.coverage_markdown)
                self.assertIn("1 candidate target had 0 hits", dyn_res.coverage_markdown)
                self.assertIn("`src/validation.cpp`: lines 42, 43", dyn_res.coverage_markdown)

                self.assertIn("Diff compiler warnings (1):", dyn_res.markdown)
                self.assertIn("build 1 warn", dyn_res.summary_line)
                self.assertIn("cov 8/10 (80%)", dyn_res.summary_line)

                # Verify strict byte-cap enforcement on all three formatters directly.
                fake_payload = {
                    "status": "completed",
                    "all_passed": True,
                    "elapsed_s": 1.0,
                    "build": {
                        "ran": True,
                        "ok": True,
                        "diff_warnings": ["warn"] * 30,
                    },
                    "suites": {
                        "mutation_test": {
                            "ran": True,
                            "killed": 5,
                            "killed_by_unit": 3,
                            "killed_by_functional": 2,
                            "survived": 1,
                            "survivors": [
                                {
                                    "id": i,
                                    "file_path": "src/validation.cpp",
                                    "operator": "Op",
                                    "diff": "x" * 200,
                                }
                                for i in range(10)
                            ],
                        },
                        "fuzz_coverage": {
                            "ran": True,
                            "changed_lines_total": 100,
                            "changed_lines_covered": 10,
                            "coverage_pct": 10.0,
                            "uncovered_hunks": [
                                {"file": f"src/file_{i}.cpp", "lines": list(range(1, 30))}
                                for i in range(10)
                            ],
                        },
                    },
                }
                dyn_md, _ = format_dynamic_verification(fake_payload, max_bytes=220)
                mut_md = format_mutation_testing(fake_payload, max_bytes=220)
                cov_md = format_fuzz_coverage(fake_payload, max_bytes=220)
                self.assertLessEqual(len(dyn_md.encode("utf-8")), 220)
                self.assertLessEqual(len(mut_md.encode("utf-8")), 220)
                self.assertLessEqual(len(cov_md.encode("utf-8")), 220)
            finally:
                self._stop_worker(ctx)

    def test_contract_differential_repro_and_seed_harvest_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._start_worker(Path(tmp))
            try:
                client = self._make_client(ctx["port"], ctx["token_file"])
                pf = client.check_health()
                self.assertTrue(pf.ok, msg=pf.reason)
                self.assertIs(client.differential_repro_supported(), True)

                captured_calls: list[dict[str, Any]] = []

                def fake_repro_run(**kwargs: Any) -> dict[str, Any]:
                    captured_calls.append(dict(kwargs))
                    is_diff = bool(kwargs.get("differential", False))
                    want_harvest = bool(kwargs.get("harvest_fuzz_seed", False))
                    return {
                        "job_id": kwargs["job_id"],
                        "job_type": "verify_repro",
                        "priority": "high",
                        "status": "completed",
                        "all_passed": True,
                        "failure_summary": "",
                        "repo_url": kwargs["repo_url"],
                        "base_sha": kwargs["base_sha"],
                        "head_sha": kwargs["head_sha"],
                        "patch_applied": False,
                        "elapsed_s": 0.4,
                        "error": "",
                        "repro_result": {
                            "mode": kwargs["mode"],
                            "target_file": kwargs.get("target_file", ""),
                            "test_case_name": kwargs.get("test_case_name", ""),
                            "fuzz_target": kwargs.get("fuzz_target", ""),
                            "outcome": "DIFFERENTIAL_EQUIVALENT" if is_diff else "NOT_REPRODUCED",
                            "differential": is_diff,
                            "seed_harvested": want_harvest,
                            "repro_command": "python3 test/functional/audit_repro_tmp.py",
                            "crash_signature": "",
                            "deterministic_security_sensitive": False,
                            "deterministic_security_reason": "",
                            "head_result": {"compile_ok": True, "passed": True, "output_tail": "DIFF_OUT:x=1"},
                            "base_result": {"ran": is_diff, "compile_ok": True, "passed": True, "output_tail": "DIFF_OUT:x=1"},
                            "elapsed_s": 0.4,
                        },
                    }

                with mock.patch(
                    "bitcoin_audit_worker.repro_runner.run_repro_verification",
                    side_effect=fake_repro_run,
                ):
                    res_diff = client.run_repro_verification(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                        mode="functional_py",
                        test_code="print('DIFF_OUT:x=1')\n",
                        changed_files=["src/validation.cpp"],
                        differential=True,
                        harvest_fuzz_seed=False,
                    )
                    res_fuzz = client.run_repro_verification(
                        ctx["upstream"].as_uri(),
                        ctx["base_sha"],
                        ctx["head_sha"],
                        mode="fuzz_input",
                        fuzz_target="tx_pool",
                        input_b64="YWJj",
                        changed_files=["src/validation.cpp"],
                        differential=False,
                        harvest_fuzz_seed=True,
                    )

                self.assertEqual(len(captured_calls), 2)
                self.assertTrue(captured_calls[0]["differential"])
                self.assertFalse(captured_calls[0]["harvest_fuzz_seed"])
                self.assertEqual(res_diff.outcome, "DIFFERENTIAL_EQUIVALENT")
                self.assertTrue(res_diff.differential)
                self.assertFalse(res_diff.seed_harvested)

                self.assertFalse(captured_calls[1]["differential"])
                self.assertTrue(captured_calls[1]["harvest_fuzz_seed"])
                self.assertEqual(res_fuzz.outcome, "NOT_REPRODUCED")
                self.assertFalse(res_fuzz.differential)
                self.assertTrue(res_fuzz.seed_harvested)
            finally:
                self._stop_worker(ctx)


if __name__ == "__main__":
    unittest.main()
