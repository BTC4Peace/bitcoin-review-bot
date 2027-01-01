"""Tests for rag_engine indexing, state machine, atomic swap, and search bounds."""

from __future__ import annotations

import json
import tempfile
import types
import unittest
from dataclasses import dataclass
from pathlib import Path

from bitcoin_audit_worker.rag_engine import (
    MAX_DIFF_EXCERPT_CHARS,
    MAX_QUERIED_FUNCTIONS,
    RagEngine,
    RagNotReadyError,
)


def _make_fake_mutant_rag():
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

    def load_records(path: Path):
        out = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def is_indexable(rec, allowed_labels, triage_min_confidence=0.8):
        verdict = rec.get("triage_verdict")
        conf = float(rec.get("triage_confidence", 0.0))
        label = rec.get("label")
        return (
            verdict == "real_bug" and conf >= triage_min_confidence
        ) or label in allowed_labels

    class BugIndex:
        def __init__(self) -> None:
            self.records: list[dict] = []

        def upsert(self, records, embedder=None) -> None:
            self.records = list(records)

        def save(self, directory: Path) -> None:
            Path(directory).mkdir(parents=True, exist_ok=True)
            (Path(directory) / "index.json").write_text(
                json.dumps(self.records),
                encoding="utf-8",
            )

        @classmethod
        def load(cls, directory: Path) -> "BugIndex":
            inst = cls()
            inst.records = json.loads((Path(directory) / "index.json").read_text(encoding="utf-8"))
            return inst

    class Retriever:
        queried_calls: list[dict] = []

        def __init__(self, index: BugIndex, embedder=None) -> None:
            self.index = index
            self.embedder = embedder

        def search(self, query: Query, top_k: int = 5, flt: RetrievalFilter | None = None):
            Retriever.queried_calls.append(
                {
                    "function_name": query.function_name,
                    "subsystem": query.subsystem,
                    "exclude": list(flt.exclude_commits) if flt else [],
                }
            )
            excluded = set(flt.exclude_commits) if flt else set()
            hits = []
            for i, rec in enumerate(self.index.records):
                if rec["commit_sha"] in excluded:
                    continue
                score = 0.9 - (i * 0.05)
                if query.function_name and query.function_name in rec.get("function_name", ""):
                    score += 0.08
                hits.append({"record": rec, "score": score})
            hits.sort(key=lambda h: h["score"], reverse=True)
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
            "record_id": "bug-1",
            "commit_sha": "1" * 40,
            "file_path": "src/validation.cpp",
            "function_name": "ConnectBlock",
            "subsystem": "validation",
            "subject": "Fix UTXO check in ConnectBlock",
            "label": "unreviewed",
            "triage_verdict": "real_bug",
            "triage_confidence": 0.92,
            "triage_bug_pattern": "missing-check",
            "triage_reason": "Missing validation check",
            "diff_excerpt": "d" * 1600,
        },
        {
            "record_id": "bug-2",
            "commit_sha": "2" * 40,
            "file_path": "src/net_processing.cpp",
            "function_name": "ProcessMessage",
            "subsystem": "net",
            "subject": "Guard peer message bounds",
            "label": "confirmed",
            "triage_verdict": "real_bug",
            "triage_confidence": 0.85,
            "triage_bug_pattern": "bounds-check",
            "triage_reason": "Out-of-bounds read",
            "diff_excerpt": "diff-snippet-2",
        },
        {
            "record_id": "bug-low-conf",
            "commit_sha": "3" * 40,
            "file_path": "src/wallet/wallet.cpp",
            "function_name": "RefactorFoo",
            "subsystem": "wallet",
            "subject": "Refactor",
            "label": "unreviewed",
            "triage_verdict": "real_bug",
            "triage_confidence": 0.40,
            "diff_excerpt": "low-conf",
        },
        {
            "record_id": "bug-excluded-commit",
            "commit_sha": "a" * 40,
            "file_path": "src/validation.cpp",
            "function_name": "ConnectBlock",
            "subsystem": "validation",
            "subject": "Same commit as base_sha",
            "label": "confirmed",
            "triage_verdict": "real_bug",
            "triage_confidence": 0.99,
            "diff_excerpt": "should be excluded",
        },
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


class TestRagEngine(unittest.TestCase):
    def test_indexing_warm_reload_search_and_atomic_rebuild(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            index_dir = root / "rag_index"

            engine = RagEngine(
                index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            self.assertEqual(engine.state, "idle")
            with self.assertRaises(RagNotReadyError):
                engine.search_for_functions([], base_sha="a" * 40, head_sha="b" * 40)

            engine.start(async_=True)
            self.assertTrue(engine.wait_until_ready(timeout_s=5.0))
            status = engine.status()
            self.assertEqual(status["state"], "ready")
            self.assertEqual(status["records"], 3)
            self.assertTrue((index_dir / "worker_manifest.json").is_file())
            self.assertTrue((index_dir / "index.json").is_file())

            # Warm reload from disk when manifest matches dataset_sha256.
            engine2 = RagEngine(
                index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            warm = engine2.start(async_=True)
            self.assertEqual(warm["state"], "ready")
            self.assertEqual(warm["records"], 3)

            # Query > 16 functions (20 prod + 5 test) -> only 16 highest-signal prod functions queried.
            fake_mod.Retriever.queried_calls.clear()
            fns = [
                {
                    "file": "src/test/foo_tests.cpp",
                    "name": f"test_{i}",
                    "changed_lines": [1, 2, 3, 4],
                    "snippet": "void test() {}",
                }
                for i in range(5)
            ] + [
                {
                    "file": "src/validation.cpp",
                    "name": "ConnectBlock" if i == 0 else f"ProdFn_{i}",
                    "changed_lines": [10],
                    "snippet": "int f() { return 1; }",
                }
                for i in range(20)
            ]
            res = engine2.search_for_functions(
                fns,
                base_sha="a" * 40,
                head_sha="b" * 40,
                top_k=2,
            )
            self.assertTrue(res["enabled"])
            self.assertEqual(res["queried_functions"], MAX_QUERIED_FUNCTIONS)
            self.assertEqual(len(fake_mod.Retriever.queried_calls), MAX_QUERIED_FUNCTIONS)
            self.assertTrue(
                all(
                    not c["function_name"].startswith("test_")
                    for c in fake_mod.Retriever.queried_calls
                )
            )
            self.assertEqual(len(res["matches"]), 2)
            record_ids = [m["record_id"] for m in res["matches"]]
            self.assertEqual(len(record_ids), len(set(record_ids)))
            self.assertNotIn("bug-excluded-commit", record_ids)
            self.assertLessEqual(len(res["matches"][0]["diff_excerpt"]), MAX_DIFF_EXCERPT_CHARS)

            # Atomic rebuild leaves no staging/backup leftovers.
            rebuilt = engine2.rebuild(async_=False)
            self.assertEqual(rebuilt["state"], "ready")
            leftovers = [p.name for p in root.iterdir() if p.name.startswith(".rag_index.")]
            self.assertEqual(leftovers, [])

    def test_upstream_bug_index_create_and_manifest_isolation(self) -> None:
        """Regression: real mutant_rag.BugIndex requires (embedder_name, dim) and owns manifest.json."""
        mod = types.ModuleType("mutant_rag")
        mod.CONFIRMED = "confirmed_bug"

        class HashingEmbedder:
            name = "hashing-64"
            dim = 64

        class UpstreamBugIndex:
            def __init__(self, embedder_name: str, dim: int) -> None:
                self.embedder_name = embedder_name
                self.dim = dim
                self.records: list[dict] = []

            @classmethod
            def create(cls, embedder) -> "UpstreamBugIndex":
                return cls(embedder.name, embedder.dim)

            def upsert(self, records, embedder) -> None:
                if embedder.name != self.embedder_name or embedder.dim != self.dim:
                    raise RuntimeError("embedder mismatch")
                self.records = list(records)

            def save(self, directory: Path) -> None:
                d = Path(directory)
                d.mkdir(parents=True, exist_ok=True)
                (d / "manifest.json").write_text(
                    json.dumps(
                        {
                            "embedder": self.embedder_name,
                            "dim": self.dim,
                            "text_format_version": 2,
                            "count": len(self.records),
                        }
                    ),
                    encoding="utf-8",
                )
                (d / "metadata.jsonl").write_text(
                    "\n".join(json.dumps(r) for r in self.records) + "\n",
                    encoding="utf-8",
                )

            @classmethod
            def load(cls, directory: Path) -> "UpstreamBugIndex":
                d = Path(directory)
                m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
                if m.get("text_format_version") != 2:
                    raise RuntimeError(f"bad text_format_version: {m.get('text_format_version')}")
                inst = cls(m["embedder"], m["dim"])
                inst.records = [
                    json.loads(line)
                    for line in (d / "metadata.jsonl").read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                return inst

        mod.HashingEmbedder = HashingEmbedder
        mod.BugIndex = UpstreamBugIndex
        mod.load_records = lambda p: [
            json.loads(line) for line in Path(p).read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        mod.is_indexable = lambda rec, allowed, triage_min_confidence=0.8: True

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bugs_path = root / "bugs.jsonl"
            _write_bugs_jsonl(bugs_path)
            index_dir = root / "rag_index"

            engine = RagEngine(
                index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=mod,
            )
            status = engine.start(async_=False)
            self.assertEqual(status["state"], "ready", msg=status.get("error"))
            self.assertEqual(status["records"], 4)
            # Both manifests coexist without clobbering each other.
            upstream_manifest = json.loads((index_dir / "manifest.json").read_text(encoding="utf-8"))
            worker_manifest = json.loads((index_dir / "worker_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(upstream_manifest["text_format_version"], 2)
            self.assertEqual(upstream_manifest["dim"], 64)
            self.assertEqual(worker_manifest["records"], 4)

            # Warm reload uses worker_manifest.json + UpstreamBugIndex.load().
            engine2 = RagEngine(
                index_dir,
                bugs_jsonl_path=bugs_path,
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=mod,
            )
            warm = engine2.start(async_=False)
            self.assertEqual(warm["state"], "ready")
            self.assertEqual(warm["records"], 4)

    def test_missing_bugs_jsonl_sets_error_state(self) -> None:
        fake_mod = _make_fake_mutant_rag()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            engine = RagEngine(
                root / "rag_index",
                bugs_jsonl_path=root / "does_not_exist.jsonl",
                embedder_name="hashing",
                use_hashing_embedder=True,
                mutant_rag_mod=fake_mod,
            )
            status = engine.start(async_=False)
            self.assertEqual(status["state"], "error")
            self.assertIn("bugs.jsonl", status["error"])

    def test_resolve_bugs_jsonl_path_prefers_bitcoin_core_subdir_over_legacy(self) -> None:
        from unittest import mock

        from bitcoin_audit_worker.rag_engine import resolve_bugs_jsonl_path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            pkg_dir = root / "mutant_rag"
            pkg_dir.mkdir(parents=True)
            fake_init = pkg_dir / "__init__.py"
            fake_init.write_text("", encoding="utf-8")
            fake_mod = types.ModuleType("mutant_rag")
            fake_mod.__file__ = str(fake_init)

            legacy_bugs = root / "data" / "bugs.jsonl"
            legacy_bugs.parent.mkdir(parents=True, exist_ok=True)
            legacy_bugs.write_text("{}\n", encoding="utf-8")

            with (
                mock.patch.dict("os.environ", {"WORKER_BUGS_JSONL": ""}),
                mock.patch("bitcoin_audit_worker.rag_engine.DEFAULT_BUGS_JSONL", root / "absent.jsonl"),
            ):
                # Legacy layout still resolves when bitcoin-core subdir is absent
                self.assertEqual(resolve_bugs_jsonl_path(mutant_rag_mod=fake_mod), legacy_bugs)

                # New bcore-mutation-rag >= 19b31fa layout (data/bitcoin-core/bugs.jsonl) takes precedence
                bc_bugs = root / "data" / "bitcoin-core" / "bugs.jsonl"
                bc_bugs.parent.mkdir(parents=True, exist_ok=True)
                bc_bugs.write_text("{}\n", encoding="utf-8")
                self.assertEqual(resolve_bugs_jsonl_path(mutant_rag_mod=fake_mod), bc_bugs)


if __name__ == "__main__":
    unittest.main()
