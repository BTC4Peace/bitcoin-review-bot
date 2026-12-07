"""Unit and real-git integration tests for bitcoin_review_bot.conflict_resolver."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Callable

from bitcoin_review_bot.backends.base import ReviewerBackend
from bitcoin_review_bot.conflict_resolver import (
    ConflictBailout,
    apply_hunk_resolutions,
    cherry_pick_with_auto_resolve,
    inspect_unmerged_files,
    parse_diff3_hunks,
    parse_resolver_json,
)
from bitcoin_review_bot.git_ops import run_git
from bitcoin_review_bot.models import StageRequest, StageResult, TokenUsage


class _FakeResolverBackend(ReviewerBackend):
    def __init__(
        self,
        responder: Callable[[StageRequest], StageResult],
        name: str = "agy_cli",
        model: str = "fake-resolver",
    ) -> None:
        self._responder = responder
        self._name = name
        self._model = model
        self.requests: list[StageRequest] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def model(self) -> str:
        return self._model

    def run_stage(self, req: StageRequest) -> StageResult:
        self.requests.append(req)
        return self._responder(req)


def _git_commit(
    repo: Path,
    files: dict[str, str | bytes | None],
    msg: str,
    *,
    author_name: str = "Alice Upstream",
    author_email: str = "alice@example.com",
    author_date: str = "2026-12-01T12:00:00+00:00",
) -> str:
    for rel, content in files.items():
        p = repo / rel
        if content is None:
            if p.exists():
                p.unlink()
            run_git(["rm", "--", rel], cwd=repo)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(content, encoding="utf-8")
            run_git(["add", "--", rel], cwd=repo)
    run_git(
        ["commit", "-m", msg],
        cwd=repo,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": author_name,
            "GIT_AUTHOR_EMAIL": author_email,
            "GIT_AUTHOR_DATE": author_date,
        },
    )
    return run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()


def _init_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    run_git(["init", "-b", "master"], cwd=repo)
    run_git(["config", "user.name", "Test Bot"], cwd=repo)
    run_git(["config", "user.email", "bot@example.com"], cwd=repo)
    return _git_commit(repo, files, "Initial commit")


class ConflictResolverUnitTests(unittest.TestCase):
    def test_parse_diff3_hunks_and_strict_hunk_only_splice(self) -> None:
        raw = (
            "line_1\n"
            "line_2\n"
            "<<<<<<< HEAD\n"
            "int x = 1;\n"
            "||||||| parent of abcdef\n"
            "int x = 1;\n"
            "#ifdef FUZZ_MSAN\n"
            "    old_msan();\n"
            "#endif\n"
            "=======\n"
            "int x = 2;\n"
            "#ifdef FUZZ_MSAN\n"
            "    new_msan();\n"
            "#endif\n"
            ">>>>>>> abcdef (Update x)\n"
            "tail_1\n"
            "tail_2\n"
        )
        hunks = parse_diff3_hunks("src/test/fuzz/fuzz.cpp", raw)
        self.assertEqual(len(hunks), 1)
        h = hunks[0]
        self.assertEqual(h.id, "hunk_0")
        self.assertEqual(h.start_line, 2)
        self.assertEqual(h.end_line, 14)
        self.assertEqual(h.ours, "int x = 1;\n")
        self.assertIn("old_msan()", h.base)
        self.assertIn("new_msan()", h.theirs)
        self.assertEqual(h.context_before, "line_1\nline_2\n")
        self.assertEqual(h.context_after, "tail_1\ntail_2\n")

        spliced = apply_hunk_resolutions(raw, hunks, {"hunk_0": "int x = 2;"})
        self.assertEqual(spliced, "line_1\nline_2\nint x = 2;\ntail_1\ntail_2\n")

        # Leftover conflict markers in replacement MUST raise ConflictBailout
        with self.assertRaises(ConflictBailout):
            apply_hunk_resolutions(raw, hunks, {"hunk_0": "<<<<<<< HEAD\nint x = 2;"})

        # Missing hunk id MUST raise ConflictBailout
        with self.assertRaises(ConflictBailout):
            apply_hunk_resolutions(raw, hunks, {})

        # Non-diff3 2-way conflict (missing |||||||) MUST raise ConflictBailout
        two_way = "<<<<<<< HEAD\na\n=======\nb\n>>>>>>> c\n"
        with self.assertRaises(ConflictBailout):
            parse_diff3_hunks("a.cpp", two_way)

    def test_parse_resolver_json_variants_and_errors(self) -> None:
        fenced = (
            "```json\n"
            + json.dumps(
                {
                    "abort": False,
                    "reason": "",
                    "resolutions": [
                        {
                            "id": "hunk_0",
                            "replacement": "int y = 3;",
                            "rationale": "Preserved ours while adopting upstream update.",
                        }
                    ],
                }
            )
            + "\n```"
        )
        abort, reason, reps, rats = parse_resolver_json(fenced)
        self.assertFalse(abort)
        self.assertEqual(reason, "")
        self.assertEqual(reps, {"hunk_0": "int y = 3;"})
        self.assertEqual(len(rats), 1)

        abort2, reason2, reps2, rats2 = parse_resolver_json(
            json.dumps({"abort": True, "reason": "Semantic ambiguity"})
        )
        self.assertTrue(abort2)
        self.assertEqual(reason2, "Semantic ambiguity")
        self.assertEqual(reps2, {})
        self.assertEqual(rats2, [])

        for bad in ("", "not json at all", "[]", '{"abort": false, "resolutions": []}'):
            with self.subTest(bad=bad):
                with self.assertRaises(ConflictBailout):
                    parse_resolver_json(bad)

    def test_real_git_four_commit_pr_with_fuzz_msan_conflict_and_range_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            work = root / "work"
            work.mkdir()

            base_fuzz = (
                "// Header untouched\n"
                "void RunFuzz() {\n"
                "    SetupCore();\n"
                "    RunTarget();\n"
                "}\n"
                "// Footer untouched\n"
            )
            c0 = _init_repo(repo, {"src/test/fuzz/fuzz.cpp": base_fuzz, "doc/notes.txt": "v0\n"})

            # Prerequisite PR #A merged on upstream ONLY (not yet merged into target_base = c0)
            fuzz_with_msan = (
                "// Header untouched\n"
                "void RunFuzz() {\n"
                "    SetupCore();\n"
                "#ifdef FUZZ_MSAN\n"
                "    InitMsan();\n"
                "#endif\n"
                "    RunTarget();\n"
                "}\n"
                "// Footer untouched\n"
            )
            c_prereq = _git_commit(repo, {"src/test/fuzz/fuzz.cpp": fuzz_with_msan}, "Merge #35911: fuzz msan")

            # Incoming PR #B has 4 commits on top of c_prereq; commit #2 conflicts with c0
            run_git(["checkout", "-b", "pr_b", c_prereq], cwd=repo)
            _git_commit(
                repo,
                {"doc/notes.txt": "v1\n"},
                "Commit 1: update notes",
                author_name="Bob Dev",
                author_email="bob@example.com",
                author_date="2026-12-02T10:00:00+00:00",
            )
            fuzz_b2 = (
                "// Header untouched\n"
                "void RunFuzz() {\n"
                "    SetupCoreV2();\n"
                "#ifdef FUZZ_MSAN\n"
                "    InitMsan();\n"
                "#endif\n"
                "    RunTarget();\n"
                "}\n"
                "// Footer untouched\n"
            )
            c_b2 = _git_commit(
                repo,
                {"src/test/fuzz/fuzz.cpp": fuzz_b2},
                "Commit 2: switch to SetupCoreV2 (#12345)",
                author_name="Carol Conflict",
                author_email="carol@example.com",
                author_date="2026-12-03T11:30:00+00:00",
            )
            _git_commit(
                repo,
                {"doc/extra.txt": "step3\n"},
                "Commit 3: add extra doc",
                author_name="Bob Dev",
                author_email="bob@example.com",
            )
            c_b4 = _git_commit(
                repo,
                {"doc/extra.txt": "step3\nstep4\n"},
                "Commit 4: append step4",
                author_name="Bob Dev",
                author_email="bob@example.com",
            )

            # Create a real 2-parent merge commit on upstream master (base=c_prereq, head=merge)
            run_git(["checkout", "master"], cwd=repo)
            run_git(["merge", "--no-ff", "pr_b", "-m", "Merge bitcoin/bitcoin#37000: fuzz update"], cwd=repo)
            c_merge = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            def _responder(req: StageRequest) -> StageResult:
                self.assertEqual(req.stage_name, "Conflict Resolver")
                self.assertIn("SetupCoreV2()", req.user_content)
                self.assertIn("InitMsan()", req.user_content)
                return StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake-resolver",
                    body=json.dumps(
                        {
                            "abort": False,
                            "reason": "",
                            "resolutions": [
                                {
                                    "id": "hunk_0",
                                    "replacement": "    SetupCoreV2();\n",
                                    "rationale": "Applied SetupCoreV2() on target base without unmerged FUZZ_MSAN block.",
                                }
                            ],
                        }
                    ),
                    usage=TokenUsage(prompt=100, completion=40, total=140),
                    elapsed_s=1.25,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

            backend = _FakeResolverBackend(_responder)
            res = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_prereq,
                head_sha=c_merge,
                target_base_sha=c0,
                backend=backend,
                work_dir=work,
                sanitize_msg_fn=lambda m: m.replace("#12345", "`#12345`"),
            )

            self.assertTrue(res.ok, res.error)
            self.assertFalse(res.empty)
            self.assertEqual(res.conflict_files, ("src/test/fuzz/fuzz.cpp",))
            self.assertEqual(res.resolved_commits, 1)
            self.assertEqual(len(backend.requests), 1)
            self.assertIn("SetupCoreV2()", res.range_diff)
            self.assertEqual(len(res.rationales), 1)
            self.assertIn(c_b2[:12], res.rationales[0])

            # Verify all 4 commits replayed on top of c0 and untouched lines preserved byte-for-byte
            replayed = run_git(
                ["rev-list", "--reverse", f"{c0}..{res.resolved_head_sha}"],
                cwd=repo,
            ).stdout.splitlines()
            self.assertEqual(len(replayed), 4)
            final_fuzz = (repo / "src/test/fuzz/fuzz.cpp").read_text(encoding="utf-8")
            self.assertEqual(
                final_fuzz,
                "// Header untouched\n"
                "void RunFuzz() {\n"
                "    SetupCoreV2();\n"
                "    RunTarget();\n"
                "}\n"
                "// Footer untouched\n",
            )
            self.assertEqual((repo / "doc/extra.txt").read_text(encoding="utf-8"), "step3\nstep4\n")

            # Verify commit #2 preserved original author/date + sanitization + auto-resolved trailer
            orig_meta = run_git(["log", "-1", "--format=%an|%ae|%aI", c_b2], cwd=repo).stdout.strip()
            c2_meta = run_git(["log", "-1", "--format=%an|%ae|%aI", replayed[1]], cwd=repo).stdout.strip()
            self.assertEqual(c2_meta, orig_meta)
            self.assertTrue(c2_meta.startswith("Carol Conflict|carol@example.com|2026-12-03T11:30:00"))
            c2_msg = run_git(["log", "-1", "--format=%B", replayed[1]], cwd=repo).stdout
            self.assertIn("`#12345`", c2_msg)
            self.assertIn(f"(cherry picked from commit {c_b2})", c2_msg)
            self.assertIn(
                "[Auto-resolved merge conflict against target base in: src/test/fuzz/fuzz.cpp]",
                c2_msg,
            )
            # Silence unused var lint
            self.assertTrue(c_b4)

    def test_guardrail_bailouts_protected_binary_structural_limits_and_abort(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            work.mkdir()

            def _make_conflict_repo(
                name: str,
                base_files: dict[str, str | bytes],
                target_files: dict[str, str | bytes | None],
                upstream_files: dict[str, str | bytes | None],
            ) -> tuple[Path, str, str, str]:
                repo = root / name
                repo.mkdir(parents=True)
                run_git(["init", "-b", "master"], cwd=repo)
                run_git(["config", "user.name", "Test Bot"], cwd=repo)
                run_git(["config", "user.email", "bot@example.com"], cwd=repo)
                c_base = _git_commit(repo, base_files, "base")
                run_git(["checkout", "-b", "target", c_base], cwd=repo)
                c_target = _git_commit(repo, target_files, "target diverge")
                run_git(["checkout", "-b", "upstream", c_base], cwd=repo)
                c_up = _git_commit(repo, upstream_files, "upstream change")
                return repo, c_base, c_up, c_target

            never_called = _FakeResolverBackend(
                lambda req: self.fail("Backend should not be called on guardrail bailout")
            )

            # 1. Protected path (src/validation.cpp and src/consensus/tx_check.cpp)
            for p_path in ("src/validation.cpp", "src/consensus/tx_check.cpp"):
                repo, c_base, c_up, c_target = _make_conflict_repo(
                    f"prot_{Path(p_path).stem}",
                    {p_path: "a\n"},
                    {p_path: "target\n"},
                    {p_path: "upstream\n"},
                )
                res = cherry_pick_with_auto_resolve(
                    repo,
                    base_sha=c_base,
                    head_sha=c_up,
                    target_base_sha=c_target,
                    backend=never_called,
                    work_dir=work,
                )
                self.assertFalse(res.ok)
                self.assertIn("protected path", res.error.lower())
                # Repo must be clean after bailout
                self.assertEqual(run_git(["status", "--porcelain"], cwd=repo).stdout.strip(), "")

            # 2. Binary file conflict
            repo_bin, c_base, c_up, c_target = _make_conflict_repo(
                "binary",
                {"data/blob.bin": b"\x00\x01\x02"},
                {"data/blob.bin": b"\x00\x01\x99"},
                {"data/blob.bin": b"\x00\x01\x77"},
            )
            res_bin = cherry_pick_with_auto_resolve(
                repo_bin,
                base_sha=c_base,
                head_sha=c_up,
                target_base_sha=c_target,
                backend=never_called,
                work_dir=work,
            )
            self.assertFalse(res_bin.ok)
            self.assertIn("binary", res_bin.error.lower())
            self.assertEqual(run_git(["status", "--porcelain"], cwd=repo_bin).stdout.strip(), "")

            # 3. Structural modify/delete conflict (DU)
            repo_del, c_base, c_up, c_target = _make_conflict_repo(
                "struct_du",
                {"doc/a.txt": "line\n"},
                {"doc/a.txt": None},
                {"doc/a.txt": "modified\n"},
            )
            res_del = cherry_pick_with_auto_resolve(
                repo_del,
                base_sha=c_base,
                head_sha=c_up,
                target_base_sha=c_target,
                backend=never_called,
                work_dir=work,
            )
            self.assertFalse(res_del.ok)
            self.assertIn("structural conflict", res_del.error.lower())
            self.assertEqual(run_git(["status", "--porcelain"], cwd=repo_del).stdout.strip(), "")

            # 4. Exceeding max_files
            repo_mf, c_base, c_up, c_target = _make_conflict_repo(
                "max_files",
                {"a.txt": "0\n", "b.txt": "0\n"},
                {"a.txt": "t\n", "b.txt": "t\n"},
                {"a.txt": "u\n", "b.txt": "u\n"},
            )
            res_mf = cherry_pick_with_auto_resolve(
                repo_mf,
                base_sha=c_base,
                head_sha=c_up,
                target_base_sha=c_target,
                backend=never_called,
                work_dir=work,
                max_files=1,
            )
            self.assertFalse(res_mf.ok)
            self.assertIn("touches 2 files", res_mf.error.lower())

            # 5. Exceeding max_hunks
            base_2h = "h1_0\n" + "".join(f"mid_{i}\n" for i in range(15)) + "h2_0\n"
            tgt_2h = "h1_t\n" + "".join(f"mid_{i}\n" for i in range(15)) + "h2_t\n"
            up_2h = "h1_u\n" + "".join(f"mid_{i}\n" for i in range(15)) + "h2_u\n"
            repo_mh, c_base, c_up, c_target = _make_conflict_repo(
                "max_hunks",
                {"a.txt": base_2h},
                {"a.txt": tgt_2h},
                {"a.txt": up_2h},
            )
            res_mh = cherry_pick_with_auto_resolve(
                repo_mh,
                base_sha=c_base,
                head_sha=c_up,
                target_base_sha=c_target,
                backend=never_called,
                work_dir=work,
                max_hunks=1,
            )
            self.assertFalse(res_mh.ok)
            self.assertIn("2 hunks", res_mh.error.lower())

            # 6. AI abort, malformed JSON, and leftover conflict markers all bail out cleanly
            for label, body, err_needle in (
                ("abort", json.dumps({"abort": True, "reason": "Too risky"}), "too risky"),
                ("bad_json", "not valid json", "invalid json"),
                (
                    "markers",
                    json.dumps(
                        {
                            "abort": False,
                            "resolutions": [{"id": "hunk_0", "replacement": "<<<<<<< HEAD\nbad\n"}],
                        }
                    ),
                    "conflict markers",
                ),
            ):
                with self.subTest(label=label):
                    repo_ai, c_base, c_up, c_target = _make_conflict_repo(
                        f"ai_{label}",
                        {"doc/f.txt": "0\n"},
                        {"doc/f.txt": "t\n"},
                        {"doc/f.txt": "u\n"},
                    )
                    b = _FakeResolverBackend(
                        lambda req, text=body: StageResult(
                            stage_name=req.stage_name,
                            backend_name="agy_cli",
                            model="fake",
                            body=text,
                            usage=TokenUsage(),
                            elapsed_s=0.1,
                            rounds_used=1,
                            help_wanted=False,
                            ok=True,
                        )
                    )
                    res_ai = cherry_pick_with_auto_resolve(
                        repo_ai,
                        base_sha=c_base,
                        head_sha=c_up,
                        target_base_sha=c_target,
                        backend=b,
                        work_dir=work,
                    )
                    self.assertFalse(res_ai.ok)
                    self.assertIn(err_needle, res_ai.error.lower())
                    self.assertEqual(run_git(["status", "--porcelain"], cwd=repo_ai).stdout.strip(), "")

    def test_inspect_unmerged_files_rejects_clean_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "clean"
            _init_repo(repo, {"a.txt": "hi\n"})
            with self.assertRaises(ConflictBailout):
                inspect_unmerged_files(repo)


if __name__ == "__main__":
    unittest.main()
